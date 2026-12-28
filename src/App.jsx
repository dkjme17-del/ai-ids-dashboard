import { useState, useEffect, useRef } from "react";
import "./App.css";
import {
  getHealth,
  getAlerts,
  getStats,
  explainAlert,
  sendFeedback,
  executeAction,
  resetServer,
  setServerRunning,
  uploadPcap,
  exportFlows,
} from "./api";
import { ACTIONS_MAP, DEMO_MODE, DEMO_FALLBACK, generatePacket } from "./constants";
import HeaderBar from "./components/HeaderBar";
import StatsStrip from "./components/StatsStrip";
import AlertTable from "./components/AlertTable";
import AlertInspector from "./components/AlertInspector";

const INITIAL_STATS = { total: 0, threats: 0, blocked: 0, resolved: 0, captured_flows: 0, mode: "replay" };
const INITIAL_HISTORY = { DoS: [], Probe: [], R2L: [], U2R: [], Normal: [] };

export default function App() {
  const [packets, setPackets] = useState([]);
  const [selected, setSelected] = useState(null);
  const [running, setRunning] = useState(true);
  const [stats, setStats] = useState(INITIAL_STATS);
  const [history, setHistory] = useState(INITIAL_HISTORY);
  const [trafficSpark, setTrafficSpark] = useState(Array(20).fill(0));
  const [resolvedMap, setResolvedMap] = useState({});
  const [apiOnline, setApiOnline] = useState(null);
  const [apiError, setApiError] = useState(null);
  const [llmLoading, setLlmLoading] = useState(false);
  const [feedbackLoading, setFeedbackLoading] = useState(false);
  const [uploadingPcap, setUploadingPcap] = useState(false);
  const [pcapStatus, setPcapStatus] = useState(null);

  const pcapInputRef = useRef(null);
  const idRef = useRef(0);
  const lastIdRef = useRef(-1);
  const intervalRef = useRef(null);

  useEffect(() => {
    let stop = false;
    const check = async () => {
      try {
        await getHealth();
        if (!stop) {
          setApiOnline(true);
          setApiError(null);
        }
      } catch (err) {
        if (!stop) {
          setApiOnline(false);
          setApiError(err?.status === 401 ? err.message : null);
        }
      }
    };
    check();
    const timer = setInterval(check, 5000);
    return () => {
      stop = true;
      clearInterval(timer);
    };
  }, []);

  useEffect(() => {
    if (!running || (!apiOnline && !DEMO_FALLBACK)) {
      clearInterval(intervalRef.current);
      return;
    }

    if (apiOnline) {
      let cancelled = false;
      const poll = async () => {
        try {
          const isInitial = lastIdRef.current < 0;
          const [list, st] = await Promise.all([
            isInitial ? getAlerts(0) : getAlerts(0, { sinceId: lastIdRef.current }),
            getStats(),
          ]);
          if (cancelled) return;
          setStats({
            total: st.total,
            threats: st.threats,
            blocked: st.blocked,
            resolved: st.resolved,
            captured_flows: st.captured_flows || 0,
            mode: st.mode || "replay",
          });

          // Detect server reset
          if (!isInitial && st.total === 0) {
            lastIdRef.current = -1;
            setPackets([]);
            return;
          }

          const fresh = [...list].sort((a, b) => a.id - b.id);
          if (fresh.length) {
            lastIdRef.current = fresh[fresh.length - 1].id;
            setHistory((prev) => {
              const next = { ...prev };
              fresh.slice(-20).forEach((p) =>
                Object.keys(next).forEach((k) => {
                  next[k] = [...next[k], k === p.type ? 1 : 0].slice(-20);
                })
              );
              return next;
            });
            setTrafficSpark((prev) =>
              [...prev, ...fresh.slice(-20).map((a) => Math.floor(a.bytes / 100))].slice(-20)
            );
          }

          if (isInitial) {
            setPackets(list);
          } else if (list.length) {
            setPackets((prev) => {
              const seen = new Set(list.map((a) => a.id));
              return [...list, ...prev.filter((a) => !seen.has(a.id))].slice(0, 10000);
            });
          }
        } catch (err) {
          if (!cancelled) {
            setApiOnline(false);
            setApiError(err?.status === 401 ? err.message : null);
          }
        }
      };
      poll();
      intervalRef.current = setInterval(poll, 1200);
      return () => {
        cancelled = true;
        clearInterval(intervalRef.current);
      };
    }

    intervalRef.current = setInterval(() => {
      const p = generatePacket(++idRef.current);
      const hasAuto = p.actions.some((a) => a.auto);
      setPackets((prev) => [p, ...prev].slice(0, 10000));
      setStats((prev) => ({
        ...prev,
        total: prev.total + 1,
        threats: prev.threats + (p.type !== "Normal" ? 1 : 0),
        blocked: prev.blocked + (hasAuto ? 1 : 0),
      }));
      setHistory((prev) => {
        const next = { ...prev };
        Object.keys(next).forEach((k) => {
          next[k] = [...next[k].slice(-19), k === p.type ? 1 : 0];
        });
        return next;
      });
      setTrafficSpark((prev) => [...prev.slice(-19), Math.floor(Math.random() * 100) + 20]);
    }, 950);

    return () => clearInterval(intervalRef.current);
  }, [running, apiOnline]);

  const threatRate = stats.total ? ((stats.threats / stats.total) * 100).toFixed(1) : 0;

  const handleExecute = (packetId, actionId) => {
    if (!apiOnline && !DEMO_FALLBACK) {
      setResolvedMap((prev) => ({
        ...prev,
        [packetId]: { ...(prev[packetId] || {}), [actionId]: "error" },
      }));
      return;
    }
    setResolvedMap((prev) => ({
      ...prev,
      [packetId]: { ...(prev[packetId] || {}), [actionId]: "running" },
    }));
    if (apiOnline) {
      executeAction(packetId, actionId)
        .then(() => {
          setResolvedMap((prev) => ({
            ...prev,
            [packetId]: { ...(prev[packetId] || {}), [actionId]: "done" },
          }));
          setStats((prev) => ({ ...prev, resolved: prev.resolved + 1 }));
        })
        .catch(() => {
          setResolvedMap((prev) => ({
            ...prev,
            [packetId]: { ...(prev[packetId] || {}), [actionId]: "error" },
          }));
        });
      return;
    }
    setTimeout(() => {
      setResolvedMap((prev) => ({
        ...prev,
        [packetId]: { ...(prev[packetId] || {}), [actionId]: "done" },
      }));
      setStats((prev) => ({ ...prev, resolved: prev.resolved + 1 }));
    }, 700 + Math.random() * 700);
  };

  const handleAutoAll = (packet) => {
    const list = packet.actions?.length ? packet.actions : ACTIONS_MAP[packet.type] || [];
    list
      .filter((a) => a.auto)
      .forEach((a, i) => setTimeout(() => handleExecute(packet.id, a.id), i * 350));
  };

  const handleSelect = (p) => {
    setSelected((cur) => (cur?.id === p.id ? null : p));
  };

  const handleExplain = async () => {
    if (!selected || llmLoading || !apiOnline) return;
    const id = selected.id;
    setLlmLoading(true);
    try {
      const detail = await explainAlert(id);
      setSelected((cur) => (cur && cur.id === id ? { ...cur, ...detail } : cur));
      setApiError(null);
    } catch (err) {
      if (err?.status === 401) setApiError(err.message);
      setSelected((cur) =>
        cur && cur.id === id
          ? {
              ...cur,
              llm_source: err?.status === 401 ? "non autorisé" : "modèle local indisponible",
            }
          : cur
      );
    } finally {
      setLlmLoading(false);
    }
  };

  const handleFeedback = async (verdict) => {
    if (!selected || feedbackLoading || !apiOnline) return;
    const id = selected.id;
    setFeedbackLoading(true);
    try {
      const res = await sendFeedback(id, verdict);
      if (res?.alert) {
        setSelected((cur) => (cur && cur.id === id ? res.alert : cur));
        setPackets((prev) => prev.map((p) => (p.id === id ? res.alert : p)));
      }
      const st = await getStats();
      setStats({
        total: st.total,
        threats: st.threats,
        blocked: st.blocked,
        resolved: st.resolved,
        captured_flows: st.captured_flows || 0,
        mode: st.mode || "replay",
      });
    } catch (err) {
      setPcapStatus({
        type: "error",
        message: `Erreur feedback : ${err.message || "Échec"}`,
      });
    } finally {
      setFeedbackLoading(false);
    }
  };

  const handleReset = async () => {
    if (apiOnline) {
      try {
        await resetServer();
      } catch {
        setApiOnline(false);
      }
    }
    setPackets([]);
    setStats(INITIAL_STATS);
    setSelected(null);
    setResolvedMap({});
    setLlmLoading(false);
    setPcapStatus(null);
    setHistory(INITIAL_HISTORY);
    setTrafficSpark(Array(20).fill(0));
    idRef.current = 0;
    lastIdRef.current = -1;
  };

  const toggleRunning = async () => {
    const next = !running;
    setRunning(next);
    if (apiOnline) {
      try {
        await setServerRunning(next);
      } catch {
        setApiOnline(false);
      }
    }
  };

  const handlePcapUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploadingPcap(true);
    setPcapStatus({ type: "info", message: `Analyse de ${file.name} en cours...` });
    try {
      const buffer = await file.arrayBuffer();
      const res = await uploadPcap(buffer);
      setPcapStatus({
        type: "success",
        message: `✓ Analyse réussie (${file.name}) : ${res.flows_detected} flux réels extraits, ${res.threats_detected} menace(s) détectée(s) !`,
      });
      const [list, st] = await Promise.all([getAlerts(0), getStats()]);
      if (list.length) {
        lastIdRef.current = Math.max(...list.map((a) => a.id));
      }
      setPackets(list);
      setStats({
        total: st.total,
        threats: st.threats,
        blocked: st.blocked,
        resolved: st.resolved,
        captured_flows: st.captured_flows || 0,
        mode: st.mode || "PCAP réel",
      });
    } catch (err) {
      setPcapStatus({
        type: "error",
        message: `Erreur d'analyse PCAP : ${err.message || "Fichier invalide"}`,
      });
    } finally {
      setUploadingPcap(false);
      if (e.target) e.target.value = "";
    }
  };

  const handleExportFlows = async () => {
    try {
      const data = await exportFlows();
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `captured_flows_${Date.now()}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setPcapStatus({
        type: "error",
        message: `Erreur export : ${err.message || "Échec"}`,
      });
    }
  };

  const selResolved = selected ? resolvedMap[selected.id] || {} : {};
  const bannerCount =
    (DEMO_MODE && stats.mode !== "PCAP réel" ? 1 : 0) + (apiError ? 1 : 0) + (pcapStatus ? 1 : 0);

  return (
    <div className="app-shell">
      <HeaderBar
        running={running}
        apiOnline={apiOnline}
        apiError={apiError}
        stats={stats}
        uploadingPcap={uploadingPcap}
        pcapStatus={pcapStatus}
        onClearPcapStatus={() => setPcapStatus(null)}
        pcapInputRef={pcapInputRef}
        onPcapUpload={handlePcapUpload}
        onExportFlows={handleExportFlows}
        onToggleRunning={toggleRunning}
        onReset={handleReset}
      />

      <StatsStrip
        stats={stats}
        threatRate={threatRate}
        trafficSpark={trafficSpark}
        history={history}
      />

      <main
        className="main-grid"
        style={{
          gridTemplateColumns: selected ? "1fr 390px" : "1fr",
          height: `calc(100vh - ${135 + bannerCount * 26}px)`,
        }}
      >
        <AlertTable
          packets={packets}
          selected={selected}
          resolvedMap={resolvedMap}
          mode={stats.mode}
          onSelect={handleSelect}
        />

        {selected && (
          <AlertInspector
            selected={selected}
            resolved={selResolved}
            apiOnline={apiOnline}
            llmLoading={llmLoading}
            feedbackLoading={feedbackLoading}
            onClose={() => setSelected(null)}
            onExplain={handleExplain}
            onFeedback={handleFeedback}
            onExecute={(actionId) => handleExecute(selected.id, actionId)}
            onAutoAll={() => handleAutoAll(selected)}
          />
        )}
      </main>
    </div>
  );
}
