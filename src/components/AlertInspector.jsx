import { ATTACK_COLORS, SEVERITY, SEVERITY_COLOR } from "../constants";
import { Bar, PulseDot } from "./Primitives";
import ResolutionPanel from "./ResolutionPanel";

export default function AlertInspector({
  selected,
  resolved,
  apiOnline,
  llmLoading,
  feedbackLoading,
  onClose,
  onExplain,
  onFeedback,
  onExecute,
  onAutoAll,
}) {
  const sev = selected.severity || SEVERITY[selected.type] || "MEDIUM";
  const sevColor = SEVERITY_COLOR[sev] || "#ffdd00";
  const shapMax = selected.shap?.length
    ? Math.max(1e-9, ...selected.shap.map((s) => Math.abs(parseFloat(s.value))))
    : 1;

  const badgeText = selected.anomaly_detected
    ? "ANOMALIE ZERO-DAY · À VÉRIFIER"
    : selected.low_confidence
      ? "SOUS SEUIL · À VÉRIFIER"
      : sev;

  const metadata = [
    ["IP", selected.ip],
    ["Port", selected.port],
    ["Protocole", selected.protocol],
    ["Bytes", selected.bytes],
    ["Heure", selected.time],
    [
      "Confiance",
      selected.threshold && selected.type !== "Normal"
        ? `${(selected.confidence * 100).toFixed(1)}% (seuil ${(selected.threshold * 100).toFixed(0)}%)`
        : `${(selected.confidence * 100).toFixed(1)}%`,
    ],
  ];

  const ipCtx = selected.ip_context;
  const showFeedbackActions =
    apiOnline &&
    !selected.analyst_feedback &&
    (selected.type !== "Normal" || selected.anomaly_detected);

  return (
    <aside className="side panel" aria-label="Analyse et résolution de l'alerte">
      <div
        className="inspector-section"
        style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}
      >
        <span className="section-title">ANALYSE & RÉSOLUTION</span>
        <button
          className="btn"
          onClick={onClose}
          aria-label="Fermer le panneau d'analyse"
          style={{
            background: "transparent",
            color: "#4a7a9b",
            border: "1px solid #1a2d45",
            padding: "3px 8px",
          }}
        >
          ✕
        </button>
      </div>

      <div className="inspector-section" style={{ padding: "12px 14px" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 10, flexWrap: "wrap" }}>
          <PulseDot color={ATTACK_COLORS[selected.type]} />
          <span
            style={{
              fontFamily: "'Orbitron',monospace",
              fontSize: 16,
              fontWeight: 700,
              color: ATTACK_COLORS[selected.type],
            }}
          >
            {selected.type}
          </span>
          <span
            style={{
              fontSize: 9,
              background: `${sevColor}22`,
              color: sevColor,
              padding: "2px 8px",
              borderRadius: 2,
              border: `1px solid ${sevColor}44`,
            }}
          >
            {badgeText}
          </span>
        </div>

        <div className="meta-grid">
          {metadata.map(([k, v]) => (
            <div key={k} className="meta-card">
              <div style={{ fontSize: 8, color: "#2a4a6b", marginBottom: 1 }}>{k}</div>
              <div style={{ fontSize: 11, color: "#7aa8c8" }}>{v}</div>
            </div>
          ))}
        </div>

        {(ipCtx || selected.anomaly_score != null) && (
          <div
            style={{
              marginTop: 8,
              background: "#090d14",
              border: "1px solid #1a2d45",
              borderRadius: 4,
              padding: "6px 9px",
              display: "flex",
              justifyContent: "space-between",
              gap: 6,
              flexWrap: "wrap",
              fontSize: 8.5,
              color: "#5d87a8",
            }}
          >
            {ipCtx && (
              <>
                <span>
                  🌐 60s : <strong style={{ color: "#9cc4e4" }}>{ipCtx.flows_60s}</strong> flux
                </span>
                <span>
                  Ports :{" "}
                  <strong
                    style={{ color: ipCtx.slow_scan_detected ? "#ff9900" : "#9cc4e4" }}
                  >
                    {ipCtx.unique_ports_60s}
                  </strong>
                </span>
                <span>
                  RST : <strong style={{ color: "#9cc4e4" }}>{Math.round(ipCtx.rst_ratio_60s * 100)}%</strong>
                </span>
              </>
            )}
            {selected.anomaly_score != null && (
              <span title="Score IsolationForest (positif = habituel, très négatif = anomalie hors profil)">
                IForest :{" "}
                <strong
                  style={{ color: selected.anomaly_detected ? "#ff9900" : "#00e5a0" }}
                >
                  {selected.anomaly_score >= 0 ? "+" : ""}
                  {Number(selected.anomaly_score).toFixed(3)}
                </strong>
              </span>
            )}
          </div>
        )}
      </div>

      {(showFeedbackActions || selected.analyst_feedback) && (
        <div className="inspector-section">
          <div className="section-title" style={{ marginBottom: 6 }}>
            🎯 FEEDBACK ANALYSTE (ACTIVE LEARNING)
          </div>
          {selected.analyst_feedback === "false_positive" && (
            <div
              style={{
                background: "rgba(0,229,160,0.08)",
                border: "1px solid #00e5a044",
                borderRadius: 4,
                padding: "6px 8px",
                fontSize: 8.5,
                color: "#00e5a0",
              }}
            >
              ✓ Reclassé en Normal (faux positif enregistré pour le prochain ré-entraînement).
            </div>
          )}
          {selected.analyst_feedback === "confirmed_threat" && (
            <div
              style={{
                background: "rgba(255,153,0,0.1)",
                border: "1px solid #ff990044",
                borderRadius: 4,
                padding: "6px 8px",
                fontSize: 8.5,
                color: "#ffb84d",
              }}
            >
              ✓ Menace confirmée par l&apos;analyste (enregistrée pour le prochain ré-entraînement).
            </div>
          )}
          {showFeedbackActions && (
            <div style={{ display: "flex", gap: 6 }}>
              <button
                type="button"
                disabled={feedbackLoading}
                onClick={() => onFeedback("false_positive")}
                style={{
                  flex: 1,
                  padding: "6px 8px",
                  background: "#0d261e",
                  color: "#00e5a0",
                  border: "1px solid #00e5a055",
                  borderRadius: 4,
                  fontSize: 8.5,
                  fontFamily: "inherit",
                  cursor: feedbackLoading ? "default" : "pointer",
                }}
              >
                ✅ Faux positif (Légitime)
              </button>
              {selected.low_confidence && selected.type !== "Normal" && (
                <button
                  type="button"
                  disabled={feedbackLoading}
                  onClick={() => onFeedback("confirmed_threat")}
                  style={{
                    flex: 1,
                    padding: "6px 8px",
                    background: "#2a1810",
                    color: "#ff9900",
                    border: "1px solid #ff990055",
                    borderRadius: 4,
                    fontSize: 8.5,
                    fontFamily: "inherit",
                    cursor: feedbackLoading ? "default" : "pointer",
                  }}
                >
                  ⚠ Confirmer menace
                </button>
              )}
            </div>
          )}
        </div>
      )}

      <div className="inspector-section">
        <div className="section-title" style={{ marginBottom: 8 }}>
          ⚡ XAI — SHAP VALUES
        </div>
        {selected.shap.slice(0, 4).map(({ feature, value }) => {
          const v = parseFloat(value);
          const color = v > 0 ? "#ff4d4d" : "#00e5a0";
          return (
            <div key={feature} style={{ marginBottom: 6 }}>
              <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 2 }}>
                <span style={{ fontSize: 9, color: "#7aa8c8" }}>{feature}</span>
                <span style={{ fontSize: 9, color }}>
                  {v > 0 ? "+" : ""}
                  {value}
                </span>
              </div>
              <Bar pct={Math.min((Math.abs(v) / shapMax) * 100, 100)} color={color} />
            </div>
          );
        })}
        <div style={{ fontSize: 8, color: "#2a4a6b", marginTop: 6 }}>
          Rouge = pousse vers le type prédit · Vert = l&apos;en écarte
        </div>
      </div>

      <div className="inspector-section">
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            marginBottom: 6,
          }}
        >
          <div className="section-title">🤖 ANALYSE IA</div>
          <span
            style={{
              fontSize: 8,
              color:
                selected.llm_source && selected.llm_source !== "template" ? "#00c8ff" : "#2a4a6b",
            }}
          >
            {!selected.llm_source || selected.llm_source === "template"
              ? "SHAP + règles"
              : selected.llm_source}
          </span>
        </div>
        <div
          style={{
            background: "#090d14",
            border: "1px solid #1a2d45",
            borderRadius: 4,
            padding: "8px 10px",
            fontSize: 9,
            color: "#7aa8c8",
            lineHeight: 1.7,
            whiteSpace: "pre-line",
          }}
        >
          <span style={{ color: "#00c8ff" }}>› </span>
          {llmLoading
            ? "Génération de l'analyse (Gemini, ou modèle local en repli)…"
            : selected.explanation}
        </div>
        {apiOnline && selected.type !== "Normal" && (
          <>
            <button
              onClick={onExplain}
              disabled={llmLoading}
              style={{
                width: "100%",
                marginTop: 7,
                padding: "6px",
                background: llmLoading ? "#0d1520" : "#0f2238",
                color: llmLoading ? "#2a4a6b" : "#00c8ff",
                border: "1px solid #1a3a5a",
                borderRadius: 4,
                fontSize: 9,
                fontFamily: "inherit",
                letterSpacing: "0.06em",
                cursor: llmLoading ? "default" : "pointer",
              }}
            >
              {llmLoading
                ? "⏳ Génération en cours…"
                : "🧠 Générer l'analyse LLM (Gemini / Ollama)"}
            </button>
            <div style={{ marginTop: 5, fontSize: 8, color: "#2a4a6b" }}>
              Gemini en priorité, repli Ollama local.
            </div>
          </>
        )}
        {!apiOnline && (
          <div style={{ marginTop: 6, fontSize: 8, color: "#2a4a6b" }}>
            LLM (Gemini / Ollama) disponible uniquement avec l&apos;API backend.
          </div>
        )}
      </div>

      <ResolutionPanel
        packet={selected}
        resolved={resolved}
        onExecute={onExecute}
        onAutoAll={onAutoAll}
      />
    </aside>
  );
}
