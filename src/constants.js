export const ATTACKS = ["DoS", "Probe", "R2L", "U2R", "Normal"];

export const ATTACK_COLORS = {
  DoS: "#ff4d4d",
  Probe: "#ff9900",
  R2L: "#cc44ff",
  U2R: "#ff44aa",
  Normal: "#00e5a0",
};

export const SEVERITY = {
  DoS: "CRITICAL",
  Probe: "HIGH",
  R2L: "MEDIUM",
  U2R: "CRITICAL",
  Normal: "SAFE",
};

export const SEVERITY_COLOR = {
  CRITICAL: "#ff4d4d",
  HIGH: "#ff9900",
  MEDIUM: "#ffdd00",
  LOW: "#00c8ff",
  SAFE: "#00e5a0",
};

export const DEFAULT_THRESHOLDS = {
  Normal: 0.50,
  DoS: 0.85,
  Probe: 0.80,
  R2L: 0.75,
  U2R: 0.85,
};

export const RISK_COLOR = {
  HIGH: "#ff4d4d",
  MEDIUM: "#ff9900",
  LOW: "#00c8ff",
  NONE: "#4a7a9b",
};

export const SHAP_FEATURES = [
  "dst_port",
  "duration",
  "flag_SYN",
  "src_bytes",
  "protocol",
  "count",
  "srv_count",
];

// Docker builds disable the fabricated fallback; the pilot replays CICIDS2017.
export const DEMO_MODE = import.meta.env?.VITE_DEMO_MODE !== "false";
export const DEMO_FALLBACK = import.meta.env?.VITE_DEMO_FALLBACK !== "false";

// U2R actions intentionally have auto: false (human-in-the-loop required for rare class / host isolation).
export const ACTIONS_MAP = {
  DoS: [
    { id: "block_ip",    icon: "🚫", label: "Bloquer l'IP source",           desc: "iptables -A INPUT -s {ip} -j DROP",                  auto: true,  risk: "HIGH",   duration: "Permanent" },
    { id: "rate_limit",  icon: "⏱",  label: "Limiter le débit (rate-limit)", desc: "tc qdisc add dev eth0 root tbf rate 1mbit",          auto: true,  risk: "LOW",    duration: "24h" },
    { id: "alert_admin", icon: "📧", label: "Alerter l'administrateur",      desc: "Envoi email + SMS d'urgence",                        auto: false, risk: "NONE",   duration: "Immédiat" },
    { id: "capture",     icon: "📦", label: "Capturer le trafic",            desc: "tcpdump -i eth0 host {ip} -w dump.pcap",             auto: false, risk: "NONE",   duration: "10 min" },
  ],
  Probe: [
    { id: "block_ip",    icon: "🚫", label: "Bloquer l'IP source",           desc: "iptables -A INPUT -s {ip} -j DROP",                  auto: false, risk: "HIGH",   duration: "1h" },
    { id: "honeypot",    icon: "🍯", label: "Rediriger vers honeypot",       desc: "iptables -t nat -A PREROUTING -s {ip} -j REDIRECT",  auto: true,  risk: "LOW",    duration: "Session" },
    { id: "port_close",  icon: "🔒", label: "Fermer les ports exposés",      desc: "ufw deny from {ip} to any",                          auto: true,  risk: "MEDIUM", duration: "Permanent" },
    { id: "log_scan",    icon: "🔍", label: "Analyser les logs réseau",      desc: "grep {ip} /var/log/syslog | tail -100",              auto: false, risk: "NONE",   duration: "Immédiat" },
  ],
  R2L: [
    { id: "block_ip",    icon: "🚫", label: "Bloquer l'IP source",           desc: "iptables -A INPUT -s {ip} -j DROP",                  auto: true,  risk: "HIGH",   duration: "Permanent" },
    { id: "revoke_sess", icon: "🔑", label: "Révoquer la session active",    desc: "pkill -u {session} && logout {ip}",                  auto: true,  risk: "MEDIUM", duration: "Immédiat" },
    { id: "2fa_force",   icon: "🛡",  label: "Forcer re-auth 2FA",           desc: "Invalider tous les tokens actifs",                   auto: false, risk: "LOW",    duration: "Immédiat" },
    { id: "audit",       icon: "📋", label: "Audit des accès récents",      desc: "last | grep {ip} | head -20",                        auto: false, risk: "NONE",   duration: "5 min" },
  ],
  U2R: [
    { id: "kill_proc",   icon: "💀", label: "Tuer le processus suspect",    desc: "kill -9 $(lsof -ti:{port})",                         auto: false, risk: "HIGH",   duration: "Immédiat" },
    { id: "block_ip",    icon: "🚫", label: "Isoler la machine source",      desc: "iptables -I INPUT 1 -s {ip} -j DROP",               auto: false, risk: "HIGH",   duration: "Permanent" },
    { id: "snapshot",    icon: "📸", label: "Snapshot forensique",          desc: "dd if=/dev/sda | gzip > forensic.img.gz",            auto: false, risk: "NONE",   duration: "~20 min" },
    { id: "rollback",    icon: "⏪", label: "Rollback système",             desc: "Restaurer depuis le dernier backup sain",            auto: false, risk: "MEDIUM", duration: "~5 min" },
  ],
  Normal: [],
};

export function generatePacket(id) {
  const type = Math.random() < 0.72 ? "Normal" : ATTACKS[Math.floor(Math.random() * 4)];
  const confidence = 0.7 + Math.random() * 0.29;
  const threshold = DEFAULT_THRESHOLDS[type] ?? 0.8;
  const lowConfidence = type !== "Normal" && confidence < threshold;
  const actions = (ACTIONS_MAP[type] || []).map((a) => ({
    ...a,
    auto: lowConfidence ? false : a.auto,
  }));

  return {
    id,
    type,
    severity: lowConfidence ? "LOW" : SEVERITY[type],
    ip: `192.168.${Math.floor(Math.random() * 5)}.${Math.floor(Math.random() * 255)}`,
    port: [80, 443, 22, 4444, 8080, 3306][Math.floor(Math.random() * 6)],
    protocol: ["TCP", "UDP", "ICMP"][Math.floor(Math.random() * 3)],
    bytes: Math.floor(Math.random() * 9000) + 100,
    time: new Date().toLocaleTimeString(),
    confidence,
    threshold,
    low_confidence: lowConfidence,
    actions,
    shap: SHAP_FEATURES
      .map((f) => ({ feature: f, value: (Math.random() * 0.8 - 0.2).toFixed(2) }))
      .sort((a, b) => Math.abs(b.value) - Math.abs(a.value)),
    explanation:
      type === "Normal"
        ? "Trafic réseau standard. Aucune anomalie détectée."
        : type === "DoS"
          ? "Taux de connexions anormalement élevé. Flood TCP/SYN probable visant à saturer les ressources du serveur."
          : type === "Probe"
            ? "Scan de ports détecté (Nmap SYN scan). L'attaquant cartographie les services exposés."
            : type === "R2L"
              ? "Tentatives d'authentification répétées depuis une IP distante. Possible brute-force SSH."
              : "Tentative d'escalade de privilèges suspectée. Classe rare (U2R) : validation humaine requise.",
  };
}
