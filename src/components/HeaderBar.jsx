import { DEMO_MODE, DEMO_FALLBACK } from "../constants";
import { PulseDot } from "./Primitives";

export default function HeaderBar({
  running,
  apiOnline,
  apiError,
  stats,
  uploadingPcap,
  pcapStatus,
  onClearPcapStatus,
  pcapInputRef,
  onPcapUpload,
  onExportFlows,
  onToggleRunning,
  onReset,
}) {
  const isRealPcap = stats.mode === "PCAP réel";
  const apiDotColor =
    apiOnline === null ? "#4a7a9b" : apiOnline ? "#00c8ff" : apiError ? "#ff4d4d" : "#ff9900";
  const apiTextColor = apiOnline ? "#00c8ff" : apiError ? "#ff4d4d" : "#ff9900";
  const apiLabel =
    apiOnline === null
      ? "API…"
      : apiOnline
        ? "API XGBoost"
        : apiError
          ? "TOKEN INVALIDE"
          : DEMO_FALLBACK
            ? "MODE DÉMO"
            : "API HORS LIGNE";

  return (
    <>
      <header className="header-bar">
        <div className="header-left">
          <div className="header-brand">
            AI<span style={{ color: "#ff4d4d" }}>–</span>IDS
          </div>
          <div className="header-divider" />
          <div className="header-subtitle">INTELLIGENT INTRUSION DETECTION SYSTEM</div>
          <div style={{ display: "flex", alignItems: "center", gap: 5 }}>
            <PulseDot color={running ? "#00e5a0" : "#ff4d4d"} />
            <span style={{ fontSize: 10, color: running ? "#00e5a0" : "#ff4d4d" }}>
              {running ? "FLUX" : "PAUSE"}
            </span>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 5 }}>
            <span style={{ width: 6, height: 6, borderRadius: "50%", background: apiDotColor }} />
            <span style={{ fontSize: 9, color: apiTextColor, letterSpacing: "0.08em" }}>
              {apiLabel}
            </span>
          </div>
          {DEMO_MODE && (
            <span
              title={
                isRealPcap
                  ? "Flux extraits d'une capture réseau réelle (.pcap)."
                  : "Flux CICIDS2017 rejoués, IP synthétiques, actions simulées. Aucun trafic réel n'est analysé ni bloqué."
              }
              style={{
                fontSize: 8,
                color: isRealPcap ? "#00e5a0" : "#ffb84d",
                border: `1px solid ${isRealPcap ? "#00e5a055" : "#5a3a00"}`,
                background: isRealPcap ? "rgba(0,229,160,0.1)" : "rgba(255,153,0,0.08)",
                padding: "2px 6px",
                borderRadius: 3,
                letterSpacing: "0.08em",
                cursor: "help",
              }}
            >
              {isRealPcap ? "RÉSEAU · PCAP RÉEL" : "CICIDS2017 · REJOUÉ"}
            </span>
          )}
        </div>

        <div className="header-actions">
          <input
            ref={pcapInputRef}
            type="file"
            accept=".pcap"
            onChange={onPcapUpload}
            style={{ display: "none" }}
          />
          <button
            className="btn"
            onClick={() => pcapInputRef.current?.click()}
            disabled={uploadingPcap || !apiOnline}
            title="Uploader une capture Wireshark/tcpdump (.pcap, max 25 Mo) pour analyser le trafic réseau réel"
            style={{
              background: "#0c2338",
              color: "#00c8ff",
              border: "1px solid #00c8ff66",
              fontWeight: 600,
            }}
          >
            {uploadingPcap ? "⏳ Analyse..." : "📁 Analyser PCAP réel"}
          </button>
          {stats.captured_flows > 0 && (
            <button
              className="btn"
              onClick={onExportFlows}
              title="Exporter les flux capturés pour la Phase 2 (profilage/baseline)"
              style={{ background: "#0d2b20", color: "#00e5a0", border: "1px solid #00e5a066" }}
            >
              📥 Exporter ({stats.captured_flows})
            </button>
          )}
          <button
            className="btn"
            onClick={onToggleRunning}
            style={{
              background: running ? "#1a2d45" : "#1a3a1a",
              color: running ? "#ff9900" : "#00e5a0",
              border: `1px solid ${running ? "#ff9900" : "#00e5a0"}`,
            }}
          >
            {running ? "⏸ Pause" : "▶ Resume"}
          </button>
          <button
            className="btn"
            onClick={onReset}
            style={{ background: "#1a1a2d", color: "#cc44ff", border: "1px solid #cc44ff" }}
          >
            ↺ Reset
          </button>
        </div>
      </header>

      {pcapStatus && (
        <div
          className="status-banner"
          style={{
            background:
              pcapStatus.type === "success"
                ? "rgba(0,229,160,0.12)"
                : pcapStatus.type === "info"
                  ? "rgba(0,200,255,0.1)"
                  : "rgba(255,77,77,0.15)",
            borderBottom: `1px solid ${
              pcapStatus.type === "success"
                ? "#00e5a055"
                : pcapStatus.type === "info"
                  ? "#00c8ff55"
                  : "#ff4d4d55"
            }`,
            color:
              pcapStatus.type === "success"
                ? "#00e5a0"
                : pcapStatus.type === "info"
                  ? "#00c8ff"
                  : "#ff8a8a",
          }}
        >
          <span>{pcapStatus.message}</span>
          <button
            onClick={onClearPcapStatus}
            aria-label="Fermer la notification PCAP"
            style={{
              background: "transparent",
              border: "none",
              color: "inherit",
              cursor: "pointer",
              fontSize: 11,
            }}
          >
            ✕
          </button>
        </div>
      )}

      {DEMO_MODE && !isRealPcap && (
        <div
          className="status-banner"
          style={{
            background: "rgba(255,153,0,0.08)",
            borderBottom: "1px solid rgba(255,153,0,0.35)",
            color: "#ffb84d",
          }}
        >
          <span>
            MODE PILOTE — flux CICIDS2017 rejoués, IP synthétiques, actions simulées. Aucun trafic
            réel n&apos;est analysé ni bloqué (uploadez un fichier .pcap pour tester sur trafic réel).
          </span>
        </div>
      )}

      {apiError && (
        <div
          role="alert"
          className="status-banner"
          style={{
            background: "rgba(255,77,77,0.12)",
            borderBottom: "1px solid rgba(255,77,77,0.4)",
            color: "#ff8a8a",
          }}
        >
          <span>
            ACCÈS API REFUSÉ — {apiError} Vérifie API_TOKEN (backend/.env en local, .env Docker en
            conteneur).
          </span>
        </div>
      )}
    </>
  );
}
