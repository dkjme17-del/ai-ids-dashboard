import { useState, useMemo } from "react";
import { ATTACK_COLORS, SEVERITY, SEVERITY_COLOR, ACTIONS_MAP } from "../constants";
import { Bar } from "./Primitives";

const COLUMNS = ["#", "HEURE", "IP SOURCE", "PORT", "PROTO", "TYPE", "SÉVÉRITÉ", "RÉSOLU", "SCORE"];

export default function AlertTable({ packets, selected, resolvedMap, mode, onSelect }) {
  const [filter, setFilter] = useState("ALL");
  const [search, setSearch] = useState("");
  const [pageSize, setPageSize] = useState(100);
  const [page, setPage] = useState(1);

  const streamTitle =
    mode === "PCAP réel"
      ? "HISTORIQUE COMPLET — CAPTURE PCAP RÉELLE"
      : "HISTORIQUE COMPLET — REJEU CICIDS2017";

  const counts = useMemo(() => {
    let threats = 0;
    let review = 0;
    let normal = 0;
    for (const p of packets) {
      if (p.type === "Normal" && !p.anomaly_detected) normal += 1;
      else threats += 1;
      if (p.low_confidence) review += 1;
    }
    return { all: packets.length, threats, review, normal };
  }, [packets]);

  const filteredPackets = useMemo(() => {
    const q = search.trim().toLowerCase();
    return packets.filter((p) => {
      if (filter === "THREATS" && p.type === "Normal" && !p.anomaly_detected) return false;
      if (filter === "REVIEW" && !p.low_confidence) return false;
      if (filter === "Normal" && (p.type !== "Normal" || p.anomaly_detected)) return false;
      if (["DoS", "Probe", "R2L", "U2R"].includes(filter) && p.type !== filter) return false;

      if (!q) return true;
      return (
        String(p.id).includes(q) ||
        (p.ip && p.ip.toLowerCase().includes(q)) ||
        String(p.port).includes(q) ||
        (p.protocol && p.protocol.toLowerCase().includes(q)) ||
        (p.type && p.type.toLowerCase().includes(q)) ||
        (p.time && p.time.toLowerCase().includes(q))
      );
    });
  }, [packets, filter, search]);

  const totalPages =
    pageSize > 0 ? Math.max(1, Math.ceil(filteredPackets.length / pageSize)) : 1;
  const safePage = Math.min(page, totalPages);
  const visiblePackets = useMemo(() => {
    if (pageSize <= 0) return filteredPackets;
    const start = (safePage - 1) * pageSize;
    return filteredPackets.slice(start, start + pageSize);
  }, [filteredPackets, pageSize, safePage]);

  const changeFilter = (next) => {
    setFilter(next);
    setPage(1);
  };

  const handleExportCsv = () => {
    const header = ["id", "heure", "ip_source", "port", "protocole", "type", "severite", "confiance_pct", "octets", "paquets"];
    const rows = filteredPackets.map((p) => [
      p.id,
      p.time || "",
      p.ip,
      p.port,
      p.protocol,
      p.type,
      p.low_confidence ? "A_VERIFIER" : (p.severity || SEVERITY[p.type] || ""),
      (p.confidence * 100).toFixed(1),
      p.bytes ?? 0,
      p.packets ?? "",
    ]);
    const csv = "\uFEFF" + [header, ...rows].map((r) => r.join(";")).join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `historique_ai_ids_${filteredPackets.length}_flux.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const pills = [
    { id: "ALL", label: `Tous (${counts.all})` },
    { id: "THREATS", label: `Menaces (${counts.threats})` },
    { id: "REVIEW", label: `À vérifier (${counts.review})` },
    { id: "Normal", label: `Normal (${counts.normal})` },
  ];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 10, overflow: "hidden" }}>
      <div className="panel" style={{ padding: "10px 14px" }}>
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            marginBottom: 8,
          }}
        >
          <span className="section-title">DISTRIBUTION DES ATTAQUES</span>
          <span style={{ fontSize: 8, color: "#2a4a6b" }}>
            Cliquer sur une classe pour filtrer tout l&apos;historique
          </span>
        </div>
        <div style={{ display: "flex", gap: 6 }}>
          {Object.entries(ATTACK_COLORS).map(([type, color]) => {
            const count = packets.filter((p) => p.type === type).length;
            const pct = packets.length ? ((count / packets.length) * 100).toFixed(0) : 0;
            const active = filter === type;
            return (
              <div
                key={type}
                onClick={() => changeFilter(filter === type ? "ALL" : type)}
                title={`Filtrer par ${type} (${count} flux)`}
                style={{
                  flex: 1,
                  cursor: "pointer",
                  padding: "4px 6px",
                  borderRadius: 4,
                  border: active ? `1px solid ${color}88` : "1px solid transparent",
                  background: active ? `${color}14` : "transparent",
                  transition: "all 0.15s",
                }}
              >
                <div style={{ fontSize: 9, color, marginBottom: 3, fontWeight: active ? 700 : 400 }}>
                  {type} <span style={{ color: "#4a7a9b", fontSize: 8 }}>({count})</span>
                </div>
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
            alignItems: "center",
            gap: 8,
            flexWrap: "wrap",
          }}
        >
          <span className="section-title">{streamTitle}</span>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <span style={{ fontSize: 9, color: "#4a7a9b" }}>
              Total en mémoire : <strong style={{ color: "#00c8ff" }}>{packets.length}</strong> flux
            </span>
            {filteredPackets.length > 0 && (
              <button
                type="button"
                onClick={handleExportCsv}
                className="filter-pill"
                title="Télécharger tout l'historique filtré au format CSV (Excel)"
                style={{ color: "#00e5a0", borderColor: "#00e5a044" }}
              >
                💾 CSV ({filteredPackets.length})
              </button>
            )}
          </div>
        </div>

        <div className="filter-bar">
          <div className="filter-pills" role="tablist" aria-label="Filtres d'historique">
            {pills.map((pill) => (
              <button
                key={pill.id}
                type="button"
                onClick={() => changeFilter(pill.id)}
                className={`filter-pill ${filter === pill.id ? "filter-pill--active" : ""}`}
              >
                {pill.label}
              </button>
            ))}
            {["DoS", "Probe", "R2L", "U2R"].includes(filter) && (
              <button
                type="button"
                onClick={() => changeFilter("ALL")}
                className="filter-pill filter-pill--active"
              >
                Classe : {filter} ✕
              </button>
            )}
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
            <div className="filter-pills" aria-label="Nombre de lignes affichées">
              {[
                { size: 100, label: "100/p" },
                { size: 500, label: "500/p" },
                { size: 0, label: "Tout afficher" },
              ].map((opt) => (
                <button
                  key={opt.size}
                  type="button"
                  onClick={() => {
                    setPageSize(opt.size);
                    setPage(1);
                  }}
                  className={`filter-pill ${pageSize === opt.size ? "filter-pill--active" : ""}`}
                >
                  {opt.label}
                </button>
              ))}
            </div>

            <div className="search-box">
              <span style={{ fontSize: 9, color: "#4a7a9b" }}>🔍</span>
              <input
                type="text"
                className="search-input"
                placeholder="Rechercher IP, port, proto, #id…"
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setPage(1);
                }}
                aria-label="Rechercher dans l'historique des flux"
              />
              {search && (
                <button
                  type="button"
                  onClick={() => {
                    setSearch("");
                    setPage(1);
                  }}
                  aria-label="Effacer la recherche"
                  style={{
                    background: "transparent",
                    border: "none",
                    color: "#4a7a9b",
                    cursor: "pointer",
                    fontSize: 10,
                  }}
                >
                  ✕
                </button>
              )}
            </div>
          </div>
        </div>

        <div className="table-grid" style={{ padding: "5px 14px", borderBottom: "1px solid #1a2d45" }}>
          {COLUMNS.map((h) => (
            <div key={h} style={{ fontSize: 8, color: "#2a4a6b", letterSpacing: "0.1em" }}>
              {h}
            </div>
          ))}
        </div>

        <div style={{ flex: 1, overflowY: "auto" }}>
          {visiblePackets.map((p, i) => {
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
                <span style={{ fontSize: 9, color: "#3d6285" }}>{p.time || "–"}</span>
                <span style={{ fontSize: 10, color: "#7aa8c8" }}>{p.ip}</span>
                <span style={{ fontSize: 10, color: "#4a7a9b" }}>{p.port}</span>
                <span style={{ fontSize: 9, color: "#3a5a7b" }}>{p.protocol}</span>
                <span
                  style={{
                    fontSize: 10,
                    color: p.anomaly_detected ? "#ff9900" : ATTACK_COLORS[p.type],
                    fontWeight: 600,
                  }}
                >
                  {p.anomaly_detected ? "Anomalie" : p.type}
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
          {packets.length > 0 && filteredPackets.length === 0 && (
            <div style={{ padding: 24, textAlign: "center", color: "#4a7a9b", fontSize: 10 }}>
              Aucun flux ne correspond au filtre actif.
            </div>
          )}
        </div>

        {pageSize > 0 && filteredPackets.length > pageSize && (
          <div
            style={{
              padding: "6px 14px",
              borderTop: "1px solid #1a2d45",
              background: "#0a111b",
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              fontSize: 9,
              color: "#4a7a9b",
            }}
          >
            <span>
              Lignes {(safePage - 1) * pageSize + 1}–
              {Math.min(safePage * pageSize, filteredPackets.length)} sur {filteredPackets.length}
            </span>
            <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
              <button
                type="button"
                className="filter-pill"
                disabled={safePage <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
              >
                ◀ Préc.
              </button>
              <span>
                Page {safePage} / {totalPages}
              </span>
              <button
                type="button"
                className="filter-pill"
                disabled={safePage >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              >
                Suiv. ▶
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
