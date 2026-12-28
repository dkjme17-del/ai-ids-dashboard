"""Core runtime for the AI-IDS dashboard.

Loads the trained XGBoost model, replays the CICIDS2017 test split as a live
stream of alerts, computes per-alert SHAP contributions with XGBoost's native
pred_contribs and writes French explanations (Gemini API first, local Ollama
fallback, then a deterministic template).
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from datetime import datetime
from pathlib import Path

import joblib
import numpy as np
import xgboost as xgb

from flow_meter import Flow, FlowAggregator, PcapReader

BASE = Path(__file__).resolve().parent
ART = BASE / "artifacts"


def _load_dotenv(path: Path) -> None:
    """Minimal .env loader (no dependency): KEY=VALUE, existing env wins."""
    if not path.is_file():
        return
    try:
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value
    except OSError:
        pass


_load_dotenv(BASE / ".env")

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
LLM_PREFERENCE = ["qwen3:8b", "qwen2.5-coder:7b"]
GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models"
DEFAULT_GEMINI_MODEL = "gemini-3.8-flash"
SYSTEM_PROMPT = (
    "Tu es un analyste SOC francophone. Tu expliques les alertes réseau de façon claire, "
    "prudente et actionnable, sans jargon inutile. Tu ne dis jamais que tu es une IA."
)


def _gemini_key() -> str | None:
    return os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or None


def _gemini_model() -> str:
    return os.environ.get("GEMINI_MODEL", DEFAULT_GEMINI_MODEL)


def _env_float(name: str, default: float, low: float, high: float) -> float:
    """Read a bounded float from the environment, tolerating bad values."""
    try:
        value = float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default
    return max(low, min(high, value))


ALERT_INTERVAL_S = 1.2
try:
    HISTORY = max(200, min(50_000, int(os.environ.get("ALERT_HISTORY_LIMIT", "10000"))))
except ValueError:
    HISTORY = 10_000

SEVERITY = {"Normal": "SAFE", "DoS": "CRITICAL", "Probe": "HIGH", "R2L": "MEDIUM", "U2R": "CRITICAL"}

DEFAULT_THRESHOLDS = {
    "Normal": 0.50,
    "DoS": 0.85,
    "Probe": 0.80,
    "R2L": 0.75,
    "U2R": 0.85,
}

FEATURE_LABELS = {
    "destination_port": "Port destination",
    "flow_duration": "Durée du flux",
    "total_fwd_packets": "Paquets sortants",
    "total_backward_packets": "Paquets entrants",
    "total_length_of_fwd_packets": "Octets sortants",
    "total_length_of_bwd_packets": "Octets entrants",
    "fwd_packet_length_max": "Taille max sortante",
    "fwd_packet_length_min": "Taille min sortante",
    "fwd_packet_length_mean": "Taille moy. sortante",
    "fwd_packet_length_std": "Écart-type sortant",
    "bwd_packet_length_max": "Taille max entrante",
    "bwd_packet_length_min": "Taille min entrante",
    "bwd_packet_length_mean": "Taille moy. entrante",
    "bwd_packet_length_std": "Écart-type entrant",
    "flow_bytes_s": "Débit octets/s",
    "flow_packets_s": "Débit paquets/s",
    "flow_iat_mean": "Intervalle moy.",
    "flow_iat_std": "Intervalle écart-type",
    "flow_iat_max": "Intervalle max",
    "flow_iat_min": "Intervalle min",
    "fwd_iat_total": "IAT sortant total",
    "fwd_iat_mean": "IAT sortant moy.",
    "fwd_iat_std": "IAT sortant écart-type",
    "fwd_iat_max": "IAT sortant max",
    "fwd_iat_min": "IAT sortant min",
    "bwd_iat_total": "IAT entrant total",
    "bwd_iat_mean": "IAT entrant moy.",
    "bwd_iat_std": "IAT entrant écart-type",
    "bwd_iat_max": "IAT entrant max",
    "bwd_iat_min": "IAT entrant min",
    "fwd_psh_flags": "Flag PSH sortant",
    "fwd_urg_flags": "Flag URG sortant",
    "fwd_header_length": "En-tête sortant",
    "bwd_header_length": "En-tête entrant",
    "fwd_packets_s": "Paquets sortants/s",
    "bwd_packets_s": "Paquets entrants/s",
    "min_packet_length": "Taille min paquet",
    "max_packet_length": "Taille max paquet",
    "packet_length_mean": "Taille moy. paquet",
    "packet_length_std": "Écart-type paquet",
    "packet_length_variance": "Variance paquet",
    "fin_flag_count": "Flags FIN",
    "syn_flag_count": "Flags SYN",
    "rst_flag_count": "Flags RST",
    "psh_flag_count": "Flags PSH",
    "ack_flag_count": "Flags ACK",
    "urg_flag_count": "Flags URG",
    "cwe_flag_count": "Flags CWE",
    "ece_flag_count": "Flags ECE",
    "down_up_ratio": "Ratio descendant/ascendant",
    "average_packet_size": "Taille moyenne globale",
    "avg_fwd_segment_size": "Segment sortant moy.",
    "avg_bwd_segment_size": "Segment entrant moy.",
    "subflow_fwd_packets": "Sous-flux sortants",
    "subflow_fwd_bytes": "Sous-flux octets sortants",
    "subflow_bwd_packets": "Sous-flux entrants",
    "subflow_bwd_bytes": "Sous-flux octets entrants",
    "init_win_bytes_forward": "Fenêtre TCP sortante",
    "init_win_bytes_backward": "Fenêtre TCP entrante",
    "act_data_pkt_fwd": "Paquets de données sortants",
    "min_seg_size_forward": "Taille min segment",
    "active_mean": "Actif moy.",
    "active_std": "Actif écart-type",
    "active_max": "Actif max",
    "active_min": "Actif min",
    "idle_mean": "Inactif moy.",
    "idle_std": "Inactif écart-type",
    "idle_max": "Inactif max",
    "idle_min": "Inactif min",
}

ACTIONS = {
    "DoS": [
        {"id": "block_ip", "icon": "🚫", "label": "Bloquer l'IP source",
         "desc": "iptables -A INPUT -s {ip} -j DROP", "auto": True, "risk": "HIGH", "duration": "Permanent"},
        {"id": "rate_limit", "icon": "⏱", "label": "Limiter le débit (rate-limit)",
         "desc": "tc qdisc add dev eth0 root tbf rate 1mbit", "auto": True, "risk": "LOW", "duration": "24h"},
        {"id": "alert_admin", "icon": "📧", "label": "Alerter l'administrateur",
         "desc": "Envoi email + SMS d'urgence", "auto": False, "risk": "NONE", "duration": "Immédiat"},
        {"id": "capture", "icon": "📦", "label": "Capturer le trafic",
         "desc": "tcpdump -i eth0 host {ip} -w dump.pcap", "auto": False, "risk": "NONE", "duration": "10 min"},
    ],
    "Probe": [
        {"id": "block_ip", "icon": "🚫", "label": "Bloquer l'IP source",
         "desc": "iptables -A INPUT -s {ip} -j DROP", "auto": False, "risk": "HIGH", "duration": "1h"},
        {"id": "honeypot", "icon": "🍯", "label": "Rediriger vers honeypot",
         "desc": "iptables -t nat -A PREROUTING -s {ip} -j REDIRECT", "auto": True, "risk": "LOW", "duration": "Session"},
        {"id": "port_close", "icon": "🔒", "label": "Fermer les ports exposés",
         "desc": "ufw deny from {ip} to any", "auto": True, "risk": "MEDIUM", "duration": "Permanent"},
        {"id": "log_scan", "icon": "🔍", "label": "Analyser les logs réseau",
         "desc": "grep {ip} /var/log/syslog | tail -100", "auto": False, "risk": "NONE", "duration": "Immédiat"},
    ],
    "R2L": [
        {"id": "block_ip", "icon": "🚫", "label": "Bloquer l'IP source",
         "desc": "iptables -A INPUT -s {ip} -j DROP", "auto": True, "risk": "HIGH", "duration": "Permanent"},
        {"id": "revoke_sess", "icon": "🔑", "label": "Révoquer la session active",
         "desc": "pkill -u {session} && logout {ip}", "auto": True, "risk": "MEDIUM", "duration": "Immédiat"},
        {"id": "2fa_force", "icon": "🛡", "label": "Forcer re-auth 2FA",
         "desc": "Invalider tous les tokens actifs", "auto": False, "risk": "LOW", "duration": "Immédiat"},
        {"id": "audit", "icon": "📋", "label": "Audit des accès récents",
         "desc": "last | grep {ip} | head -20", "auto": False, "risk": "NONE", "duration": "5 min"},
    ],
    "U2R": [
        {"id": "kill_proc", "icon": "💀", "label": "Tuer le processus suspect",
         "desc": "kill -9 $(lsof -ti:{port})", "auto": False, "risk": "HIGH", "duration": "Immédiat"},
        {"id": "block_ip", "icon": "🚫", "label": "Isoler la machine source",
         "desc": "iptables -I INPUT 1 -s {ip} -j DROP", "auto": False, "risk": "HIGH", "duration": "Permanent"},
        {"id": "snapshot", "icon": "📸", "label": "Snapshot forensique",
         "desc": "dd if=/dev/sda | gzip > forensic.img.gz", "auto": False, "risk": "NONE", "duration": "~20 min"},
        {"id": "rollback", "icon": "⏪", "label": "Rollback système",
         "desc": "Restaurer depuis le dernier backup sain", "auto": False, "risk": "MEDIUM", "duration": "~5 min"},
    ],
    "Normal": [],
}

ADVICE = {
    "Normal": "Aucune action n'est requise.",
    "DoS": "Un blocage automatique de la source protège la bande passante.",
    "Probe": "Une redirection vers un honeypot permet d'observer la reconnaissance sans exposer les services.",
    "R2L": "La révocation de la session et une ré-authentification forte sont recommandées.",
    "U2R": "L'isolation immédiate de l'hôte et une capture forensique sont recommandées.",
}


def humanize(name: str) -> str:
    return name.replace("_", " ").strip().capitalize()


def template_explanation(alert: dict) -> str:
    conf = alert["confidence"] * 100
    top = alert["shap"][:2]
    factors = " et ".join(f"« {t['feature']} » ({t['value']:+.2f})" for t in top)
    if not factors:
        factors = "les caractéristiques du flux"
    base = (
        f"Le modèle XGBoost identifie un flux {alert['type']} avec une confiance de {conf:.1f} %. "
        f"Les principaux facteurs sont {factors}. {ADVICE[alert['type']]}"
    )
    if alert.get("low_confidence"):
        threshold_pct = alert.get("threshold", DEFAULT_THRESHOLDS.get(alert["type"], 0.80)) * 100
        return (
            f"{base} Confiance sous le seuil calibré ({threshold_pct:.0f} %) : "
            "actions automatiques désactivées, validation analyste requise."
        )
    if alert["type"] == "U2R":
        return f"{base} Classe rare (U2R) : validation humaine obligatoire avant isolation."
    return base


class LLMUnavailable(RuntimeError):
    pass


class HostBehaviorTracker:
    """Sliding 60-second behavioral context per source IP (slow scan & burst detection)."""

    def __init__(self, window_s: float = 60.0) -> None:
        self.window_s = window_s
        self._events: dict[str, deque[tuple[float, int, bool, int]]] = {}

    def observe(self, src_ip: str, ts: float, dst_port: int, has_rst: bool, nbytes: int) -> dict:
        q = self._events.setdefault(src_ip, deque())
        if q and ts < q[-1][0] - self.window_s:
            q.clear()
        cutoff = ts - self.window_s
        while q and q[0][0] < cutoff:
            q.popleft()
        q.append((ts, dst_port, has_rst, nbytes))
        if len(self._events) > 2000:
            stale = [ip for ip, dq in self._events.items() if not dq][:500]
            for ip in stale:
                self._events.pop(ip, None)
        total = len(q)
        unique_ports = len({ev[1] for ev in q if ev[1] > 0})
        rst_count = sum(1 for ev in q if ev[2])
        rst_ratio = round(rst_count / total, 2) if total else 0.0
        return {
            "flows_60s": total,
            "unique_ports_60s": unique_ports,
            "rst_ratio_60s": rst_ratio,
            "slow_scan_detected": unique_ports >= 15,
        }

    def reset(self) -> None:
        self._events.clear()


class Engine:
    def __init__(self) -> None:
        self.meta = json.loads((ART / "meta.json").read_text(encoding="utf-8"))
        self.model_meta = json.loads((ART / "model_meta.json").read_text(encoding="utf-8"))
        metrics_path = ART / "metrics.json"
        metrics_data = json.loads(metrics_path.read_text(encoding="utf-8")) if metrics_path.is_file() else {}
        raw_thresholds = self.model_meta.get("thresholds") or metrics_data.get("thresholds") or {}
        self.thresholds = {
            c: float(raw_thresholds.get(c, DEFAULT_THRESHOLDS.get(c, 0.80)))
            for c in self.meta["classes"]
        }
        self.model = joblib.load(ART / "model.joblib")
        self.booster = self.model.get_booster()
        anomaly_path = ART / "anomaly_model.joblib"
        self.anomaly_model = joblib.load(anomaly_path) if anomaly_path.is_file() else None
        self.anomaly_threshold = float(
            self.model_meta.get("anomaly_threshold", metrics_data.get("anomaly_threshold", -0.08))
        )
        with np.load(ART / "dataset.npz") as data:
            self.X_test = data["X_test"].copy()
            self.y_test = data["y_test"].copy()
        self.classes = self.meta["classes"]
        self.features = self.meta["features"]
        self.idx_of = {f: i for i, f in enumerate(self.features)}
        self.n_features = len(self.features)

        self.rng = np.random.default_rng(7)
        self.replay = self.rng.permutation(len(self.X_test))
        self.ptr = 0
        self.next_id = 0
        self.running = True

        self.lock = threading.RLock()
        self.llm_lock = threading.Lock()
        self.alerts: dict[int, dict] = {}
        self.order: deque[int] = deque()
        self.by_type = {c: 0 for c in self.classes}
        self.stats = {"total": 0, "threats": 0, "blocked": 0, "resolved": 0}
        self.source_mode = "replay"
        self.captured_flows_log: list[dict] = []
        self.ip_tracker = HostBehaviorTracker(window_s=60.0)
        self.feedback_count = 0

        self.llm_status = {"available": None, "model": None, "checked_at": 0.0}
        self.llm_cache: dict[int, dict] = {}
        self.started_at = time.time()

        self._thread = threading.Thread(target=self._loop, daemon=True, name="ids-replay")

    # ------------------------------------------------------------------ stream
    def start(self) -> None:
        if not self._thread.is_alive():
            self._thread.start()

    def _loop(self) -> None:
        self.emit()
        while True:
            time.sleep(ALERT_INTERVAL_S)
            if self.running:
                self.emit()

    def _next_row(self) -> tuple[int, np.ndarray]:
        if self.ptr >= len(self.replay):
            self.replay = self.rng.permutation(len(self.X_test))
            self.ptr = 0
        idx = int(self.replay[self.ptr])
        self.ptr += 1
        return idx, self.X_test[idx]

    def _shap(self, row: np.ndarray, cls: int, k: int = 8) -> list[dict]:
        dm = xgb.DMatrix(row.reshape(1, -1))
        contribs = self.booster.predict(dm, pred_contribs=True)
        if contribs.ndim == 3:
            values = contribs[0, cls, :]
        elif contribs.ndim == 2:
            values = contribs[0, :]
        else:
            raise RuntimeError(f"Unexpected SHAP shape {contribs.shape}")
        feats = values[: self.n_features]
        order = np.argsort(-np.abs(feats))[:k]
        seen: set[str] = set()
        out = []
        for j in order:
            name = self.features[int(j)]
            label = FEATURE_LABELS.get(name, humanize(name))
            if label in seen:
                label = f"{label} ({name})"
            seen.add(label)
            out.append({"feature": label, "value": round(float(feats[int(j)]), 3)})
        return out

    def _ip(self, row_idx: int, attack: bool) -> str:
        r = np.random.default_rng(90_000 + row_idx)
        if attack:
            net = ["203.0.113", "198.51.100", "192.0.2"][int(r.integers(0, 3))]
            return f"{net}.{int(r.integers(1, 254))}"
        return f"10.{int(r.integers(0, 4))}.{int(r.integers(0, 256))}.{int(r.integers(1, 255))}"

    def _protocol(self, row: np.ndarray) -> str:
        j = self.idx_of.get("protocol")
        if j is None:
            return "TCP"
        return {6: "TCP", 17: "UDP", 1: "ICMP"}.get(int(row[j]), "TCP")

    def _port(self, row: np.ndarray) -> int:
        j = self.idx_of.get("destination_port")
        if j is None:
            return 80
        port = int(row[j])
        return port if 1 <= port <= 65535 else 80

    def _bytes(self, row: np.ndarray) -> tuple[int, int]:
        total = 0.0
        for name in ("total_length_of_fwd_packets", "total_length_of_bwd_packets"):
            j = self.idx_of.get(name)
            if j is not None:
                total += float(row[j])
        packets = 0.0
        for name in ("total_fwd_packets", "total_backward_packets"):
            j = self.idx_of.get(name)
            if j is not None:
                packets += float(row[j])
        return max(0, int(round(total))), max(0, int(round(packets)))

    def _anomaly_score(self, row: np.ndarray) -> tuple[float | None, bool]:
        if self.anomaly_model is None:
            return None, False
        score = round(float(self.anomaly_model.decision_function(row.reshape(1, -1))[0]), 4)
        return score, bool(score < self.anomaly_threshold)

    def _build_actions_and_severity(self, cls: str, confidence: float) -> tuple[list[dict], str, bool, float]:
        threshold = self.thresholds.get(cls, DEFAULT_THRESHOLDS.get(cls, 0.80))
        low_confidence = cls != "Normal" and confidence < threshold
        actions = [dict(a) for a in ACTIONS[cls]]
        if low_confidence:
            for a in actions:
                a["auto"] = False
            severity = "LOW"
        else:
            severity = SEVERITY[cls]
        return actions, severity, low_confidence, round(threshold, 4)

    def emit(self) -> dict:
        with self.lock:
            row_idx, row = self._next_row()
            proba = self.model.predict_proba(row.reshape(1, -1))[0]
            pred = int(np.argmax(proba))
            cls = self.classes[pred]
            conf = round(float(proba[pred]), 4)
            actions, severity, low_confidence, threshold = self._build_actions_and_severity(cls, conf)
            shap = self._shap(row, pred)
            nbytes, npackets = self._bytes(row)
            alert_id = self.next_id
            self.next_id += 1

            anom_score, _ = self._anomaly_score(row)
            ip_addr = self._ip(row_idx, pred != 0)
            port_num = self._port(row)
            ip_ctx = self.ip_tracker.observe(ip_addr, time.time(), port_num, False, nbytes)

            alert = {
                "id": alert_id,
                "time": datetime.now().strftime("%H:%M:%S"),
                "ip": ip_addr,
                "port": port_num,
                "protocol": self._protocol(row),
                "type": cls,
                "severity": severity,
                "confidence": conf,
                "threshold": threshold,
                "low_confidence": low_confidence,
                "anomaly_score": anom_score,
                "anomaly_detected": False,
                "ip_context": ip_ctx,
                "analyst_feedback": None,
                "bytes": nbytes,
                "packets": npackets,
                "shap": shap,
                "explanation": "",
                "llm_source": "template",
                "actions": actions,
                "ground_truth": self.classes[int(self.y_test[row_idx])],
                "_features": row.astype(np.float32).tolist(),
            }
            alert["explanation"] = template_explanation(alert)

            self.alerts[alert_id] = alert
            self.order.appendleft(alert_id)
            while len(self.order) > HISTORY:
                old = self.order.pop()
                self.alerts.pop(old, None)
                self.llm_cache.pop(old, None)

            self.stats["total"] += 1
            self.stats["threats"] += 1 if pred != 0 else 0
            self.stats["blocked"] += 1 if any(a["auto"] for a in actions) else 0
            self.by_type[cls] += 1
            return alert

    def ingest_flow(self, flow: Flow, source_label: str = "PCAP réel") -> dict:
        with self.lock:
            row = flow.to_feature_vector(self.features)
            nbytes = sum(flow.fwd_lens) + sum(flow.bwd_lens)
            npackets = len(flow.fwd_lens) + len(flow.bwd_lens)
            has_rst = any(f & 0x04 for f in (flow.fwd_flags + flow.bwd_flags))
            ip_ctx = self.ip_tracker.observe(flow.src_ip, flow.last_time, flow.dst_port, has_rst, nbytes)

            proba = self.model.predict_proba(row.reshape(1, -1))[0]
            pred = int(np.argmax(proba))
            cls = self.classes[pred]
            conf = round(float(proba[pred]), 4)
            orphan_teardown = flow.is_orphan_tcp_teardown and not ip_ctx["slow_scan_detected"]

            # 1) Filter mid-stream 2-packet TCP FIN/ACK close fragments (prevents false Slowloris hits on slice edges)
            if orphan_teardown and cls != "Normal":
                pred = 0
                cls = "Normal"
                conf = round(max(float(proba[0]), 0.98), 4)

            # 2) Sliding 60s behavioral correlation: slow multi-port scan from same source IP
            slow_scan_escalated = False
            if cls == "Normal" and ip_ctx["slow_scan_detected"] and "Probe" in self.classes:
                pred = self.classes.index("Probe")
                cls = "Probe"
                conf = max(conf, 0.78)
                slow_scan_escalated = True

            actions, severity, low_confidence, threshold = self._build_actions_and_severity(cls, conf)
            if slow_scan_escalated:
                low_confidence = True
                severity = "LOW"
                for a in actions:
                    a["auto"] = False

            # 3) Stage-2 unsupervised IsolationForest anomaly check for unknown zero-day deviations
            anom_score, is_anom = self._anomaly_score(row)
            anomaly_detected = bool(cls == "Normal" and not orphan_teardown and is_anom)
            if anomaly_detected:
                low_confidence = True
                severity = "LOW"
                actions = [{**dict(a), "auto": False} for a in ACTIONS["Probe"] if not a["auto"]]

            shap = self._shap(row, pred)
            proto_name = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(flow.protocol, f"P{flow.protocol}")

            alert_id = self.next_id
            self.next_id += 1

            alert = {
                "id": alert_id,
                "time": datetime.now().strftime("%H:%M:%S"),
                "ip": flow.src_ip,
                "port": flow.dst_port,
                "protocol": proto_name,
                "type": cls,
                "severity": severity,
                "confidence": conf,
                "threshold": threshold,
                "low_confidence": low_confidence,
                "anomaly_score": anom_score,
                "anomaly_detected": anomaly_detected,
                "ip_context": ip_ctx,
                "analyst_feedback": None,
                "bytes": nbytes,
                "packets": npackets,
                "shap": shap,
                "explanation": "",
                "llm_source": "template",
                "actions": actions,
                "ground_truth": source_label,
                "_features": row.astype(np.float32).tolist(),
            }
            base_expl = template_explanation(alert)
            if slow_scan_escalated:
                base_expl += (
                    f" Corrélation 60 s : {ip_ctx['unique_ports_60s']} ports distincts visés par {flow.src_ip} "
                    "(scan lent suspecté, validation analyste requise)."
                )
            elif anomaly_detected:
                base_expl += (
                    f" Détecteur IsolationForest (score {anom_score:+.3f} < {self.anomaly_threshold:+.3f}) : "
                    "profil statistique atypique sur ce réseau, à vérifier."
                )
            alert["explanation"] = base_expl

            self.alerts[alert_id] = alert
            self.order.appendleft(alert_id)
            while len(self.order) > HISTORY:
                old = self.order.pop()
                self.alerts.pop(old, None)
                self.llm_cache.pop(old, None)

            is_threat = pred != 0 or anomaly_detected
            self.stats["total"] += 1
            self.stats["threats"] += 1 if is_threat else 0
            self.stats["blocked"] += 1 if any(a["auto"] for a in actions) else 0
            self.by_type[cls] += 1

            # Log for Phase 2 profiling
            if len(self.captured_flows_log) < 5000:
                features_dict = flow.extract_features()
                features_dict["predicted_type"] = cls
                features_dict["src_ip"] = flow.src_ip
                features_dict["dst_ip"] = flow.dst_ip
                self.captured_flows_log.append(features_dict)

            return alert

    def ingest_pcap(self, pcap_path: Path | str) -> list[dict]:
        # Automatically pause synthetic CICIDS2017 replay when analyzing real network traffic
        with self.lock:
            self.running = False
        reader = PcapReader(pcap_path)
        agg = FlowAggregator()
        flows: list[Flow] = []
        for pkt in reader.read_packets():
            expired = agg.process_packet(pkt)
            flows.extend(expired)
        flows.extend(agg.flush())

        alerts = [self.ingest_flow(f, source_label="PCAP réel") for f in flows]
        self.source_mode = "PCAP réel"
        return alerts

    def export_captured_flows(self) -> list[dict]:
        with self.lock:
            return list(self.captured_flows_log)

    # ------------------------------------------------------------------- reads
    @staticmethod
    def _public(alert: dict) -> dict:
        return {k: v for k, v in alert.items() if not k.startswith("_")}

    def list_alerts(
        self,
        limit: int = 0,
        offset: int = 0,
        since_id: int | None = None,
    ) -> list[dict]:
        with self.lock:
            ids = [
                i for i in self.order
                if i in self.alerts and (since_id is None or i > since_id)
            ]
            if offset > 0:
                ids = ids[offset:]
            if limit and limit > 0:
                ids = ids[:limit]
            return [self._public(self.alerts[i]) for i in ids]

    def get_alert(self, alert_id: int) -> dict | None:
        with self.lock:
            alert = self.alerts.get(alert_id)
            return self._public(alert) if alert else None

    def get_stats(self) -> dict:
        with self.lock:
            return {
                **self.stats,
                "by_type": dict(self.by_type),
                "model": "XGBoost",
                "anomaly_detector": bool(self.anomaly_model),
                "feedback_count": self.feedback_count,
                "mode": self.source_mode,
                "captured_flows": len(self.captured_flows_log),
            }

    def health(self) -> dict:
        llm = self.llm_state()
        return {
            "status": "ok",
            "running": self.running,
            "alerts": len(self.order),
            "uptime_s": round(time.time() - self.started_at, 1),
            "model": {
                "name": "XGBoost",
                "classes": self.classes,
                "features": self.n_features,
                "thresholds": self.thresholds,
                "anomaly_detector": bool(self.anomaly_model),
                "anomaly_threshold": self.anomaly_threshold if self.anomaly_model else None,
            },
            "dataset": {
                "source": self.meta["source"],
                "test_rows": int(len(self.X_test)),
            },
            "llm": llm,
        }

    # ------------------------------------------------------------------ actions
    def execute(self, alert_id: int, action_id: str) -> dict:
        with self.lock:
            alert = self.alerts.get(alert_id)
            if alert is None:
                raise KeyError(alert_id)
            action = next((a for a in alert["actions"] if a["id"] == action_id), None)
            if action is None:
                raise ValueError(action_id)
            command = (
                action["desc"]
                .replace("{ip}", alert["ip"])
                .replace("{port}", str(alert["port"]))
                .replace("{session}", "session_" + str(alert_id))
            )
            self.stats["resolved"] += 1
            return {
                "status": "done",
                "alert_id": alert_id,
                "action_id": action_id,
                "label": action["label"],
                "command": command,
                "executed_at": datetime.now().isoformat(timespec="seconds"),
                "simulated": True,
            }

    def _persist_feedback_record(self, record: dict) -> bool:
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
        candidates = [
            ART / "live-features" / "analyst_feedback.jsonl",
            Path(tempfile.gettempdir()) / "aiids_analyst_feedback.jsonl",
        ]
        for path in candidates:
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("a", encoding="utf-8") as fh:
                    fh.write(line)
                return True
            except OSError:
                continue
        return False

    def record_feedback(self, alert_id: int, verdict: str) -> dict:
        if verdict not in {"false_positive", "confirmed_threat"}:
            raise ValueError("verdict must be 'false_positive' or 'confirmed_threat'")
        with self.lock:
            alert = self.alerts.get(alert_id)
            if alert is None:
                raise KeyError(alert_id)

            prev_type = alert.get("original_type") or alert["type"]
            prev_was_threat = alert["type"] != "Normal" or bool(alert.get("anomaly_detected"))
            raw_feats = alert.get("_features") or []
            feat_map = {
                self.features[i]: float(raw_feats[i])
                for i in range(min(len(self.features), len(raw_feats)))
            }

            if verdict == "false_positive":
                if prev_was_threat:
                    self.stats["threats"] = max(0, self.stats["threats"] - 1)
                if alert["type"] != "Normal":
                    self.by_type[alert["type"]] = max(0, self.by_type.get(alert["type"], 1) - 1)
                    self.by_type["Normal"] = self.by_type.get("Normal", 0) + 1
                alert["original_type"] = prev_type
                alert["type"] = "Normal"
                alert["severity"] = "SAFE"
                alert["low_confidence"] = False
                alert["anomaly_detected"] = False
                alert["actions"] = []
                alert["analyst_feedback"] = "false_positive"
                alert["explanation"] = (
                    f"Corrigé par l'analyste : faux positif (initialement {prev_type}). "
                    "Flux enregistré dans analyst_feedback.jsonl pour le prochain ré-entraînement."
                )
            else:
                if not prev_was_threat:
                    self.stats["threats"] += 1
                alert["original_type"] = prev_type
                alert["low_confidence"] = False
                alert["severity"] = SEVERITY.get(alert["type"], "HIGH")
                if alert["severity"] == "SAFE":
                    alert["severity"] = "HIGH"
                alert["analyst_feedback"] = "confirmed_threat"

            self.feedback_count += 1
            snapshot = self._public(alert)

        saved = self._persist_feedback_record(
            {
                "recorded_at": datetime.now().isoformat(timespec="seconds"),
                "alert_id": alert_id,
                "verdict": verdict,
                "original_type": prev_type,
                "ip": snapshot["ip"],
                "port": snapshot["port"],
                "protocol": snapshot["protocol"],
                "features": feat_map,
            }
        )
        return {
            "status": "ok",
            "verdict": verdict,
            "feedback_saved": saved,
            "alert": snapshot,
        }

    # -------------------------------------------------------------------- LLM
    def llm_state(self) -> dict:
        """Describe available providers. Gemini needs no network probe."""
        now = time.time()
        with self.lock:
            cached = (
                self.llm_status["available"] is not None
                and now - self.llm_status["checked_at"] < 30
            )
            ollama_available = self.llm_status["available"]
            ollama_model = self.llm_status["model"]
        if not cached:
            ollama_available, ollama_model = self._probe_ollama()
            with self.lock:
                self.llm_status = {
                    "available": ollama_available,
                    "model": ollama_model,
                    "checked_at": now,
                }

        gemini_key = _gemini_key()
        gemini_model = _gemini_model()
        provider = "gemini" if gemini_key else ("ollama" if ollama_available else None)
        return {
            "provider": provider,
            "available": bool(gemini_key) or bool(ollama_available),
            "model": gemini_model if gemini_key else ollama_model,
            "gemini": {"configured": bool(gemini_key), "model": gemini_model},
            "ollama": {"available": bool(ollama_available), "model": ollama_model},
        }

    @staticmethod
    def _probe_ollama() -> tuple[bool, str | None]:
        try:
            with urllib.request.urlopen(f"{OLLAMA_URL}/api/tags", timeout=_env_float("OLLAMA_PROBE_TIMEOUT", 1.5, 0.2, 10)) as r:
                tags = json.loads(r.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            return False, None
        names = [m.get("name", "") for m in tags.get("models", [])]
        for pref in LLM_PREFERENCE:
            if pref in names:
                return True, pref
        return (True, names[0]) if names else (False, None)

    @staticmethod
    def _gemini_post(model: str, payload: dict, key: str, timeout: float) -> dict:
        url = f"{GEMINI_URL}/{urllib.parse.quote(model, safe='')}:generateContent"
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "x-goog-api-key": key},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))

    def _gemini_generate(self, prompt: str, system: str) -> tuple[str, str]:
        key = _gemini_key()
        if not key:
            raise LLMUnavailable("clé Gemini absente")
        model = _gemini_model()
        payload = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0.3, "maxOutputTokens": 400},
        }
        # Flash models support disabling thinking; keep answers short and cheap.
        if "flash" in model.lower():
            payload["generationConfig"]["thinkingConfig"] = {"thinkingBudget": 0}

        t0 = time.time()
        try:
            data = self._gemini_post(model, payload, key, timeout=_env_float("GEMINI_TIMEOUT", 60, 5, 300))
        except urllib.error.HTTPError as exc:
            if exc.code != 400 or "thinkingConfig" not in payload["generationConfig"]:
                raise
            payload["generationConfig"].pop("thinkingConfig", None)
            data = self._gemini_post(model, payload, key, timeout=_env_float("GEMINI_TIMEOUT", 60, 5, 300))

        candidates = data.get("candidates") or []
        if not candidates:
            blocked = (data.get("promptFeedback") or {}).get("blockReason")
            raise LLMUnavailable(f"réponse bloquée ({blocked})" if blocked else "réponse vide")
        candidate = candidates[0]
        parts = (candidate.get("content") or {}).get("parts") or []
        text = "".join(
            part.get("text", "") for part in parts
            if part.get("text") and not part.get("thought")
        ).strip()
        if not text:
            raise LLMUnavailable(f"réponse vide ({candidate.get('finishReason', 'inconnu')})")
        return text, f"Gemini {model} ({time.time() - t0:.1f}s)"

    @staticmethod
    def _ollama_generate(prompt: str, system: str, model: str) -> tuple[str, str]:
        payload = {
            "model": model,
            "prompt": "/no_think\n" + prompt,
            "system": system,
            "stream": False,
            "keep_alive": "10m",
            "options": {"temperature": 0.3, "num_predict": 200},
        }
        # qwen3 spends its token budget on hidden reasoning unless thinking is off.
        if model.startswith("qwen3"):
            payload["think"] = False
        req = urllib.request.Request(
            f"{OLLAMA_URL}/api/generate",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        t0 = time.time()
        with urllib.request.urlopen(req, timeout=_env_float("OLLAMA_TIMEOUT", 120, 5, 600)) as r:
            body = json.loads(r.read().decode("utf-8"))
        text = (body.get("response") or "").strip()
        if not text:
            raise LLMUnavailable("réponse vide du modèle local")
        return text, f"{model} ({time.time() - t0:.0f}s)"

    def _generate(self, alert: dict) -> tuple[str, str]:
        state = self.llm_state()
        shap_txt = "; ".join(
            f"{s['feature']} {s['value']:+.2f}" for s in alert["shap"][:6]
        )
        actions_txt = "; ".join(a["label"] for a in alert["actions"]) or "aucune"
        prompt = (
            "Alerte IDS produite par un modèle XGBoost entraîné sur CICIDS2017.\n"
            f"Type prédit : {alert['type']}\n"
            f"Confiance : {alert['confidence'] * 100:.1f} %\n"
            f"Adresse source (simulée) : {alert['ip']}, port {alert['port']}, protocole {alert['protocol']}\n"
            f"Indicateurs SHAP (positif = pousse vers le type prédit) : {shap_txt}\n"
            f"Actions proposées : {actions_txt}\n\n"
            "Rédige exactement 3 courts paragraphes en français : (1) ce que fait ce type d'attaque, "
            "(2) pourquoi le modèle a alerté en citant deux indicateurs, (3) deux ou trois actions concrètes "
            "pour une PME. Maximum 120 mots. Pas de titres, pas de listes, pas de Markdown, pas d'astérisques."
        )

        errors: list[str] = []
        if state["gemini"]["configured"]:
            try:
                return self._gemini_generate(prompt, SYSTEM_PROMPT)
            except Exception as exc:
                errors.append(f"Gemini {type(exc).__name__}")
        if state["ollama"]["available"] and state["ollama"]["model"]:
            try:
                return self._ollama_generate(prompt, SYSTEM_PROMPT, state["ollama"]["model"])
            except Exception as exc:
                errors.append(f"Ollama {type(exc).__name__}")
        raise LLMUnavailable("; ".join(errors) or "aucun fournisseur LLM configuré")

    def explain(self, alert_id: int) -> dict:
        with self.lock:
            alert = self.alerts.get(alert_id)
            if alert is None:
                raise KeyError(alert_id)
            cached = self.llm_cache.get(alert_id)
            if cached:
                return {**self._public(alert), **cached}
            snapshot = self._public(alert)

        with self.llm_lock:
            try:
                text, source = self._generate(alert)
            except Exception as exc:
                text = template_explanation(snapshot)
                source = f"SHAP + règles (LLM indisponible : {type(exc).__name__})"
            result = {"explanation": text, "llm_source": source}
            with self.lock:
                if alert_id in self.alerts:
                    self.alerts[alert_id]["explanation"] = text
                    self.alerts[alert_id]["llm_source"] = source
                self.llm_cache[alert_id] = result
            return {**snapshot, **result}

    # ------------------------------------------------------------------ control
    def set_running(self, running: bool) -> dict:
        with self.lock:
            self.running = running
        return {"running": running}

    def reset(self) -> dict:
        with self.lock:
            self.alerts.clear()
            self.order.clear()
            self.llm_cache.clear()
            self.stats = {"total": 0, "threats": 0, "blocked": 0, "resolved": 0}
            self.by_type = {c: 0 for c in self.classes}
            self.source_mode = "replay"
            self.captured_flows_log.clear()
            self.ip_tracker.reset()
            self.next_id = 0
            self.replay = self.rng.permutation(len(self.X_test))
            self.ptr = 0
        return {"status": "reset"}


engine = Engine()
