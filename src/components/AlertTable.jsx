import { ATTACK_COLORS, SEVERITY, SEVERITY_COLOR, ACTIONS_MAP } from "../constants";
import { Bar } from "./Primitives";

const COLUMNS = ["#", "IP SOURCE", "PORT", "PROTO", "TYPE", "SÉVÉRITÉ", "RÉSOLU", "SCORE"];

export default function AlertTable({ packets, selected, resolvedMap, mode, onSelect }) {
  const streamTitle =
    mode === "PCAP réel" ? "FLUX RÉSEAU — CAPTURE PCAP RÉELLE" : "FLUX RÉSEAU — REJEU CICIDS2017";

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 10, overflow: "hidden" }}>
      <div className="panel" style={{ padding: "10px 14px" }}>
        <div className="section-title" style={{ marginBottom: 8 }}>
          DISTRIBUTION DES ATTAQUES
        </div>
        <div style={{ display: "flex", gap: 6 }}>
          {Object.entries(ATTACK_COLORS).map(([type, color]) => {
            const pct = packets.length
              ? ((packets.filter((p) => p.type === type).length / packets.length) * 100).toFixed(0)
              : 0;
            return (
              <div key={type} style={{ flex: 1 }}>
                <div style={{ fontSize: 9, color, marginBottom: 3 }}>{type}</div>
                <Bar pct={Number(pct)} color={color} />
                <div style={{ fontSize: 9, color: "#4a7a9b", marginTop: 2 }}>{pct}%</div>
              </div>
            );
          })}
        </div>
      </div>

      <div className="panel" style={{ flex: 1, overflow: "hidden", display: "flex", flexDirection: "column" }}>
        <div
          style={{
            padding: "8px 14px",
            borderBottom: "1px solid #1a2d45",
            display: "flex",
            justifyContent: "space-between",
          }}
        >
          <span className="section-title">{streamTitle}</span>
          <span style={{ fontSize: 9, color: "#1e3a5f" }}>Cliquer sur une ligne pour analyser →</span>
        </div>

        <div className="table-grid" style={{ padding: "5px 14px", borderBottom: "1px solid #1a2d45" }}>
          {COLUMNS.map((h) => (
            <div key={h} style={{ fontSize: 8, color: "#2a4a6b", letterSpacing: "0.1em" }}>
              {h}
            </div>
          ))}
        </div>

        <div style={{ flex: 1, overflowY: "auto" }}>
          {packets.map((p, i) => {
            const sev = p.severity || SEVERITY[p.type] || "MEDIUM";
            const sevColor = SEVERITY_COLOR[sev] || "#ffdd00";
            const isSel = selected?.id === p.id;
            const res = resolvedMap[p.id] || {};
            const acts = p.actions?.length ? p.actions : ACTIONS_MAP[p.type] || [];
            const done = Object.values(res).filter((v) => v === "done").length;
            const allDone = acts.length > 0 && done === acts.length;

            return (
              <div
                key={p.id}
                className="row table-grid"
                onClick={() => onSelect(p)}
                style={{
                  padding: "6px 14px",
                  background: isSel
                    ? "rgba(0,200,255,0.07)"
                    : i % 2 === 0
                      ? "transparent"
                      : "rgba(255,255,255,0.01)",
                  borderLeft: isSel ? "2px solid #00c8ff" : "2px solid transparent",
                }}
              >
                <span style={{ fontSize: 9, color: "#2a4a6b" }}>{p.id}</span>
                <span style={{ fontSize: 10, color: "#7aa8c8" }}>{p.ip}</span>
                <span style={{ fontSize: 10, color: "#4a7a9b" }}>{p.port}</span>
                <span style={{ fontSize: 9, color: "#3a5a7b" }}>{p.protocol}</span>
                <span style={{ fontSize: 10, color: ATTACK_COLORS[p.type], fontWeight: 600 }}>
                  {p.type}
                </span>
                <span style={{ fontSize: 9 }}>
                  <span
                    title={
                      p.low_confidence
                        ? "Confiance sous le seuil calibré : validation manuelle requise"
                        : undefined
                    }
                    style={{
                      background: `${sevColor}22`,
                      color: sevColor,
                      padding: "1px 5px",
                      borderRadius: 2,
                      border: `1px solid ${sevColor}44`,
                    }}
                  >
                    {p.low_confidence ? "À VÉRIFIER" : sev}
                  </span>
                </span>
                <span
                  style={{
                    fontSize: 9,
                    color: allDone ? "#00e5a0" : done > 0 ? "#ff9900" : "#2a4a6b",
                  }}
                >
                  {p.type === "Normal"
                    ? "–"
                    : allDone
                      ? "✓ OK"
                      : done > 0
                        ? `${done}/${acts.length}`
                        : "–"}
                </span>
                <span style={{ fontSize: 10, color: p.low_confidence ? "#ff9900" : "#4a7a9b" }}>
                  {(p.confidence * 100).toFixed(0)}%
                </span>
              </div>
            );
          })}
          {packets.length === 0 && (
            <div style={{ padding: 24, textAlign: "center", color: "#2a4a6b", fontSize: 11 }}>
              En attente de trafic...
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
