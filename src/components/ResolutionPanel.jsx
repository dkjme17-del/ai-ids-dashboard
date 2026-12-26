import { ACTIONS_MAP, RISK_COLOR } from "../constants";
import { Bar } from "./Primitives";

export function ActionRow({ action, ip, port, status, onExecute }) {
  const done = status === "done";
  const running = status === "running";
  return (
    <div
      style={{
        background: done ? "rgba(0,229,160,0.05)" : "rgba(255,255,255,0.02)",
        border: `1px solid ${done ? "#00e5a044" : action.auto ? "#ff4d4d2a" : "#1a2d45"}`,
        borderRadius: 5,
        padding: "8px 10px",
        marginBottom: 5,
        transition: "all 0.2s",
      }}
    >
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          marginBottom: 4,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
          <span style={{ fontSize: 12 }}>{action.icon}</span>
          <span style={{ fontSize: 10, color: done ? "#00e5a0" : "#c8d8e8", fontWeight: 600 }}>
            {action.label}
          </span>
          {action.auto && !done && (
            <span
              style={{
                fontSize: 7,
                background: "#ff4d4d18",
                color: "#ff4d4d",
                border: "1px solid #ff4d4d33",
                padding: "1px 4px",
                borderRadius: 2,
                letterSpacing: "0.07em",
              }}
            >
              AUTO
            </span>
          )}
          {done && <span style={{ fontSize: 8, color: "#00e5a0" }}>✓ FAIT</span>}
        </div>
        <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
          {action.risk !== "NONE" && (
            <span style={{ fontSize: 8, color: RISK_COLOR[action.risk] }}>⚠ {action.risk}</span>
          )}
          {!done && (
            <button
              onClick={() => onExecute(action.id)}
              disabled={running}
              style={{
                background: running ? "#1a2d45" : action.auto ? "#ff4d4d" : "#1a3a5a",
                color: running ? "#4a7a9b" : "#fff",
                border: "none",
                borderRadius: 3,
                padding: "3px 10px",
                fontSize: 9,
                cursor: running ? "default" : "pointer",
                fontFamily: "inherit",
                letterSpacing: "0.05em",
                transition: "all 0.15s",
              }}
            >
              {running ? "···" : "▶ Exécuter"}
            </button>
          )}
        </div>
      </div>
      <div
        style={{
          fontSize: 8,
          color: "#2a4a6b",
          fontFamily: "monospace",
          background: "#090d14",
          padding: "3px 7px",
          borderRadius: 3,
        }}
      >
        {action.desc.replace(/\{ip\}/g, ip).replace(/\{port\}/g, port)}
      </div>
      <div style={{ marginTop: 3, fontSize: 8, color: "#2a4a6b" }}>⏱ {action.duration}</div>
    </div>
  );
}

export default function ResolutionPanel({ packet, resolved, onExecute, onAutoAll }) {
  const actions = packet.actions?.length ? packet.actions : ACTIONS_MAP[packet.type] || [];
  const autoActions = actions.filter((a) => a.auto);
  const manualActions = actions.filter((a) => !a.auto);
  const doneCount = Object.values(resolved).filter((v) => v === "done").length;
  const allAutoDone = autoActions.every((a) => resolved[a.id] === "done");

  if (packet.type === "Normal") {
    return (
      <div style={{ padding: "12px 14px" }}>
        <div className="section-title" style={{ marginBottom: 8 }}>
          ⚡ RÉSOLUTION AUTOMATIQUE
        </div>
        <div
          style={{
            background: "rgba(0,229,160,0.05)",
            border: "1px solid #00e5a044",
            borderRadius: 5,
            padding: "12px",
            textAlign: "center",
          }}
        >
          <div style={{ fontSize: 12, marginBottom: 4 }}>✅</div>
          <div style={{ fontSize: 11, color: "#00e5a0", marginBottom: 2 }}>
            Aucune action requise
          </div>
          <div style={{ fontSize: 9, color: "#4a7a9b" }}>Trafic normal — système sûr</div>
        </div>
      </div>
    );
  }

  return (
    <div style={{ padding: "12px 14px" }}>
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          marginBottom: 6,
        }}
      >
        <div className="section-title">⚡ RÉSOLUTION AUTOMATIQUE</div>
        <span
          style={{
            fontSize: 9,
            color: doneCount === actions.length ? "#00e5a0" : "#ff9900",
            fontWeight: 600,
          }}
        >
          {doneCount}/{actions.length}
        </span>
      </div>
      <div style={{ marginBottom: 10 }}>
        <Bar pct={actions.length ? (doneCount / actions.length) * 100 : 0} color="#00e5a0" />
      </div>

      {packet.low_confidence && (
        <div className="guard-notice">
          🛡 Confiance sous le seuil calibré ({((packet.threshold || 0.8) * 100).toFixed(0)}%) :
          actions automatiques suspendues pour éviter un faux positif.
        </div>
      )}

      {!packet.low_confidence && packet.type === "U2R" && (
        <div className="guard-notice">
          🛡 Garde-fou U2R (classe rare) : validation analyste obligatoire avant isolation de
          l&apos;hôte.
        </div>
      )}

      {!allAutoDone && autoActions.length > 0 && (
        <button onClick={onAutoAll} className="auto-resolve-btn">
          🤖 AUTO-RÉSOUDRE — {autoActions.length} actions critiques
        </button>
      )}

      {allAutoDone && autoActions.length > 0 && (
        <div
          style={{
            background: "rgba(0,229,160,0.07)",
            border: "1px solid #00e5a044",
            borderRadius: 4,
            padding: "7px",
            marginBottom: 10,
            textAlign: "center",
            fontSize: 9,
            color: "#00e5a0",
          }}
        >
          ✓ Toutes les actions automatiques appliquées
        </div>
      )}

      {autoActions.length > 0 && (
        <>
          <div style={{ fontSize: 8, color: "#ff4d4d88", letterSpacing: "0.1em", marginBottom: 6 }}>
            🔴 ACTIONS AUTOMATIQUES
          </div>
          {autoActions.map((a) => (
            <ActionRow
              key={a.id}
              action={a}
              ip={packet.ip}
              port={packet.port}
              status={resolved[a.id]}
              onExecute={onExecute}
            />
          ))}
        </>
      )}

      {manualActions.length > 0 && (
        <>
          <div
            style={{
              fontSize: 8,
              color: "#4a7a9b88",
              letterSpacing: "0.1em",
              margin: "10px 0 6px",
            }}
          >
            🔵 ACTIONS MANUELLES
          </div>
          {manualActions.map((a) => (
            <ActionRow
              key={a.id}
              action={a}
              ip={packet.ip}
              port={packet.port}
              status={resolved[a.id]}
              onExecute={onExecute}
            />
          ))}
        </>
      )}

      {doneCount > 0 && (
        <div
          style={{
            marginTop: 10,
            background: "#090d14",
            border: "1px solid #1a2d45",
            borderRadius: 4,
            padding: "8px 10px",
          }}
        >
          <div style={{ fontSize: 8, color: "#4a7a9b", marginBottom: 5, letterSpacing: "0.1em" }}>
            📋 JOURNAL
          </div>
          {Object.entries(resolved)
            .filter(([, v]) => v === "done")
            .map(([id]) => {
              const a = actions.find((x) => x.id === id);
              return a ? (
                <div
                  key={id}
                  style={{ fontSize: 8, color: "#00e5a0", marginBottom: 3, display: "flex", gap: 8 }}
                >
                  <span style={{ color: "#2a4a6b" }}>{new Date().toLocaleTimeString()}</span>
                  <span>
                    {a.icon} {a.label} — appliqué
                  </span>
                </div>
              ) : null;
            })}
        </div>
      )}
    </div>
  );
}
