"""Live Network Sniffer & PCAP Analyzer for AI-IDS (Phase 1).

Captures real network traffic from live interfaces (Windows SIO_RCVALL / Linux AF_PACKET)
or parses existing .pcap files, groups packets into bidirectional flows, extracts the 69
features, and pushes them to the AI-IDS engine for real-time threat detection.

Zero external dependencies (uses standard socket, struct, urllib).

Usage:
  # Analyze a PCAP capture file:
  python live_sniff.py --pcap capture.pcap

  # Live capture on Windows (specify local IP):
  python live_sniff.py --ip 192.168.1.50

  # Live capture on Linux (specify interface):
  python live_sniff.py --interface eth0
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from datetime import datetime, timezone

from flow_meter import Flow, FlowAggregator, PacketInfo, PcapReader

BASE = Path(__file__).resolve().parent


def _load_dotenv(path: Path) -> None:
    if not path.is_file():
        return
    try:
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key, value = key.strip(), value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value
    except OSError:
        pass


_load_dotenv(BASE / ".env")

API_URL = os.environ.get("AIIDS_API_URL", "http://127.0.0.1:8000")
API_TOKEN = os.environ.get("API_TOKEN", "")


class FeatureLogger:
    """Append-only JSONL logger for passive Phase 1 flow profiling.

    A new file is opened for each UTC day. This keeps the 24-hour capture easy
    to archive and prevents one unbounded file from growing indefinitely.
    """

    def __init__(self, directory: Path, prefix: str = "live_features") -> None:
        self.directory = Path(directory)
        self.prefix = prefix
        self._day: str | None = None
        self._handle = None
        self.records = 0

    def _open_for(self, day: str):
        if self._handle is not None and self._day == day:
            return self._handle
        self.close()
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self.directory / f"{self.prefix}_{day}.jsonl"
        self._handle = path.open("a", encoding="utf-8", buffering=1)
        self._day = day
        return self._handle

    def write(self, flow: Flow, captured_at: float | None = None) -> None:
        captured_at = time.time() if captured_at is None else captured_at
        dt = datetime.fromtimestamp(captured_at, tz=timezone.utc)
        record = {
            "captured_at": dt.isoformat(),
            "src_ip": flow.src_ip,
            "dst_ip": flow.dst_ip,
            "src_port": flow.src_port,
            "dst_port": flow.dst_port,
            "protocol": flow.protocol,
            "packet_count": len(flow.fwd_lens) + len(flow.bwd_lens),
            "features": flow.extract_features(),
        }
        handle = self._open_for(dt.strftime("%Y-%m-%d"))
        handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
        self.records += 1

    def close(self) -> None:
        if self._handle is not None:
            self._handle.close()
            self._handle = None
            self._day = None


def _process_expired(
    flows: list[Flow],
    feature_logger: FeatureLogger,
    *,
    verbose: bool = True,
) -> int:
    """Persist expired flows without invoking the detection engine."""
    for flow in flows:
        feature_logger.write(flow)
        if verbose:
            proto_name = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(flow.protocol, str(flow.protocol))
            duration = flow.last_time - flow.start_time
            print(
                f"[FLUX] {flow.src_ip}:{flow.src_port} -> "
                f"{flow.dst_ip}:{flow.dst_port} ({proto_name}) | "
                f"{len(flow.fwd_lens) + len(flow.bwd_lens)} pkts | {duration:.3f}s"
            )
    return len(flows)


def send_pcap_to_api(pcap_path: Path, api_url: str = API_URL, token: str = API_TOKEN) -> dict:
    """Uploads a PCAP file to the AI-IDS FastAPI backend."""
    data = pcap_path.read_bytes()
    req = urllib.request.Request(
        f"{api_url.rstrip('/')}/api/pcap",
        data=data,
        headers={
            "Content-Type": "application/vnd.tcpdump.pcap",
            **({"X-API-Token": token} if token else {}),
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode("utf-8"))


def parse_raw_ip_packet(raw_pkt: bytes, ts: float) -> PacketInfo | None:
    """Parses an IPv4 packet buffer from a raw socket."""
    if len(raw_pkt) < 20:
        return None
    version_ihl = raw_pkt[0]
    if (version_ihl >> 4) != 4:
        return None
    ihl = (version_ihl & 0x0F) * 4
    if len(raw_pkt) < ihl:
        return None

    total_len, _, _, ttl, proto = struct.unpack("!HHHBB", raw_pkt[2:10])
    src_ip = socket.inet_ntoa(raw_pkt[12:16])
    dst_ip = socket.inet_ntoa(raw_pkt[16:20])

    l4_data = raw_pkt[ihl:]
    src_port, dst_port, tcp_flags, win_size, l4_hdr_len = 0, 0, 0, 0, 0

    if proto == 6 and len(l4_data) >= 20:  # TCP
        src_port, dst_port, _, _, offset_flags, win_size = struct.unpack("!HHIIHH", l4_data[:16])
        l4_hdr_len = ((offset_flags >> 12) & 0x0F) * 4
        tcp_flags = offset_flags & 0x01FF
    elif proto == 17 and len(l4_data) >= 8:  # UDP
        src_port, dst_port, ulen, _ = struct.unpack("!HHHH", l4_data[:8])
        l4_hdr_len = 8
    elif proto == 1:  # ICMP
        l4_hdr_len = 8

    payload_len = max(0, total_len - ihl - l4_hdr_len)
    return PacketInfo(
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=proto,
        total_len=total_len,
        header_len=ihl + l4_hdr_len,
        payload_len=payload_len,
        tcp_flags=tcp_flags,
        win_size=win_size,
    )


def live_capture(
    bind_ip: str | None = None,
    interface: str | None = None,
    max_packets: int = 0,
    duration_s: float = 0,
    features_log: Path | str = Path("artifacts/live-features"),
) -> None:
    """Captures live packets and passively logs completed flows as JSONL."""
    is_windows = platform.system() == "Windows"
    aggregator = FlowAggregator(flow_timeout_s=15.0)
    feature_logger = FeatureLogger(Path(features_log))
    started_at = time.monotonic()
    packet_count = 0
    flow_count = 0

    if is_windows:
        if not bind_ip:
            # Auto-detect local IP
            s_probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s_probe.connect(("8.8.8.8", 80))
                bind_ip = s_probe.getsockname()[0]
            finally:
                s_probe.close()
        print(f"[+] Démarrage de l'écoute sur l'adresse IP locale {bind_ip}...")
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            sock.bind((bind_ip, 0))
            sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        except PermissionError as exc:
            if "sock" in locals():
                sock.close()
            raise SystemExit(
                "[!] Capture Windows refusée (WinError 10013). "
                "Relancez PowerShell en tant qu'administrateur. "
                "Pour un vrai port miroir, utilisez plutôt Npcap/dumpcap : "
                "SOCK_RAW/SIO_RCVALL ne capture généralement que le trafic de cette machine."
            ) from exc
        except OSError as exc:
            if "sock" in locals():
                sock.close()
            raise SystemExit(
                f"[!] Impossible d'activer la capture Windows sur {bind_ip} : {exc}. "
                "Vérifiez que cette adresse IP appartient bien à une interface locale."
            ) from exc
    else:
        iface = interface or "eth0"
        print(f"[+] Démarrage de l'écoute sur l'interface {iface} (Linux AF_PACKET)...")
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        sock.bind((iface, 0))

    print("[*] Écoute passive active. Appuyez sur Ctrl+C pour arrêter.")
    print(f"[*] Journal JSONL : {Path(features_log).resolve()}")
    try:
        while True:
            raw_data = sock.recv(65535)
            ts = time.time()
            pkt = parse_raw_ip_packet(raw_data if is_windows else raw_data[14:], ts)
            if not pkt:
                continue
            packet_count += 1
            expired = aggregator.process_packet(pkt)
            flow_count += _process_expired(expired, feature_logger)
            elapsed = time.monotonic() - started_at
            if (max_packets and packet_count >= max_packets) or (duration_s and elapsed >= duration_s):
                break
    except KeyboardInterrupt:
        print("\n[*] Arrêt de la capture demandé par l'utilisateur.")
    finally:
        flow_count += _process_expired(aggregator.flush(), feature_logger, verbose=False)
        feature_logger.close()
        if is_windows:
            try:
                sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            except OSError:
                pass
        sock.close()
        print(f"[*] Capture terminée : {packet_count} paquets, {flow_count} flux journalisés.")


def _find_dumpcap() -> str | None:
    found = shutil.which("dumpcap")
    if found:
        return found
    win_default = Path(r"C:\Program Files\Wireshark\dumpcap.exe")
    if win_default.is_file():
        return str(win_default)
    return None


def _api_post_json(path: str, payload: dict | None, api_url: str, token: str) -> None:
    data = json.dumps(payload).encode("utf-8") if payload is not None else b""
    req = urllib.request.Request(
        f"{api_url.rstrip('/')}{path}",
        data=data,
        headers={
            "Content-Type": "application/json",
            **({"X-API-Token": token} if token else {}),
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10):
        pass


def live_wifi_stream(
    interface: str = "Wi-Fi",
    slice_s: int = 15,
    api_url: str = API_URL,
    token: str = API_TOKEN,
    reset_first: bool = True,
) -> None:
    """Continuously captures live interface slices via dumpcap and streams them to /api/pcap."""
    dumpcap = _find_dumpcap()
    if not dumpcap:
        print("[!] Wireshark dumpcap introuvable. Installez Wireshark/Npcap.", file=sys.stderr)
        sys.exit(1)

    try:
        _api_post_json("/api/control", {"running": False}, api_url, token)
        if reset_first:
            _api_post_json("/api/reset", None, api_url, token)
    except Exception as exc:
        print(f"[!] API inaccessible sur {api_url} : {exc}", file=sys.stderr)
        sys.exit(1)

    fd, tmp_raw = tempfile.mkstemp(prefix="aiids_live_", suffix=".pcap")
    os.close(fd)
    slice_path = Path(tmp_raw)
    print(f"[+] Écoute temps réel active sur '{interface}' (fenêtres de {slice_s}s) → {api_url}")
    print("[*] Le rejeu fictif CICIDS2017 est coupé. Appuyez sur Ctrl+C pour arrêter.")
    try:
        while True:
            proc = subprocess.run(
                [dumpcap, "-Q", "-i", interface, "-F", "pcap", "-a", f"duration:{slice_s}", "-w", str(slice_path)],
                check=False,
            )
            if proc.returncode != 0 or not slice_path.is_file() or slice_path.stat().st_size <= 24:
                continue
            res = send_pcap_to_api(slice_path, api_url=api_url, token=token)
            now_s = datetime.now().strftime("%H:%M:%S")
            print(
                f"[{now_s}] +{res.get('flows_detected', 0):3d} flux réels | "
                f"{res.get('threats_detected', 0)} alerte(s)"
            )
    except KeyboardInterrupt:
        print("\n[*] Arrêt de l'écoute temps réel.")
    finally:
        slice_path.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="AI-IDS Live Sniffer & PCAP Ingestor")
    parser.add_argument("--pcap", help="Chemin vers un fichier .pcap à analyser")
    parser.add_argument(
        "--live-wifi",
        action="store_true",
        help="Écoute temps réel continue via Wireshark dumpcap vers le Dashboard",
    )
    parser.add_argument(
        "--slice-seconds",
        type=int,
        default=15,
        help="Durée en secondes de chaque tranche en mode --live-wifi (défaut: 15)",
    )
    parser.add_argument(
        "--no-reset",
        action="store_true",
        help="Ne pas vider les alertes existantes au démarrage de --live-wifi",
    )
    parser.add_argument("--ip", help="Adresse IP locale à écouter (Windows)")
    parser.add_argument("--interface", help="Nom de l'interface réseau (ex: Wi-Fi, eth0)")
    parser.add_argument("--api", default=API_URL, help="URL de l'API AI-IDS")
    parser.add_argument("--token", default=API_TOKEN, help="Jeton d'authentification X-API-Token")
    parser.add_argument(
        "--features-log",
        default="artifacts/live-features",
        help="Dossier des journaux JSONL quotidiens (défaut: artifacts/live-features)",
    )
    parser.add_argument(
        "--duration-hours",
        type=float,
        default=24.0,
        help="Durée maximale de la capture live en heures (0 = illimitée)",
    )
    parser.add_argument(
        "--max-packets",
        type=int,
        default=0,
        help="Arrêt après ce nombre de paquets (0 = illimité)",
    )
    args = parser.parse_args()

    if args.live_wifi:
        iface = args.interface or ("Wi-Fi" if platform.system() == "Windows" else "eth0")
        live_wifi_stream(
            interface=iface,
            slice_s=max(3, min(120, args.slice_seconds)),
            api_url=args.api,
            token=args.token,
            reset_first=not args.no_reset,
        )
    elif args.pcap:
        path = Path(args.pcap)
        if not path.is_file():
            print(f"[!] Fichier introuvable : {path}", file=sys.stderr)
            sys.exit(1)
        print(f"[+] Envoi du fichier {path.name} à l'API {args.api}...")
        try:
            res = send_pcap_to_api(path, api_url=args.api, token=args.token)
            print(f"[✓] Analyse terminée : {res.get('flows_detected', 0)} flux détectés, {res.get('threats_detected', 0)} menace(s) identifiée(s).")
            for a in res.get("alerts", [])[:5]:
                print(f"    - Alerte #{a['id']} : {a['type']} ({a['confidence']*100:.1f}%) depuis {a['ip']}:{a['port']}")
        except Exception as e:
            print(f"[!] Erreur lors de l'envoi à l'API : {e}", file=sys.stderr)
            sys.exit(1)
    else:
        if args.duration_hours < 0:
            parser.error("--duration-hours doit être positif ou nul")
        live_capture(
            bind_ip=args.ip,
            interface=args.interface,
            max_packets=max(0, args.max_packets),
            duration_s=args.duration_hours * 3600.0,
            features_log=args.features_log,
        )


if __name__ == "__main__":
    main()

