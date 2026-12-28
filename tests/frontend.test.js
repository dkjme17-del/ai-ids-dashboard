import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer } from "vite";

let vite;
let apiMod;
let constantsMod;
let HeaderBar;
let StatsStrip;
let AlertTable;
let AlertInspector;
let ResolutionPanel;
let App;

before(async () => {
  vite = await createServer({
    server: { middlewareMode: true },
    appType: "custom",
    logLevel: "error",
  });
  apiMod = await vite.ssrLoadModule("/src/api.js");
  constantsMod = await vite.ssrLoadModule("/src/constants.js");
  HeaderBar = (await vite.ssrLoadModule("/src/components/HeaderBar.jsx")).default;
  StatsStrip = (await vite.ssrLoadModule("/src/components/StatsStrip.jsx")).default;
  AlertTable = (await vite.ssrLoadModule("/src/components/AlertTable.jsx")).default;
  AlertInspector = (await vite.ssrLoadModule("/src/components/AlertInspector.jsx")).default;
  ResolutionPanel = (await vite.ssrLoadModule("/src/components/ResolutionPanel.jsx")).default;
  App = (await vite.ssrLoadModule("/src/App.jsx")).default;
});

after(async () => {
  if (vite) await vite.close();
});

describe("Constants & ML safety guards", () => {
  it("disables automatic remediation on rare U2R class", () => {
    const u2rActions = constantsMod.ACTIONS_MAP.U2R;
    assert.equal(u2rActions.length, 4);
    assert.ok(u2rActions.every((a) => a.auto === false));
  });

  it("generates coherent demo packets with threshold gating", () => {
    for (let i = 1; i <= 40; i++) {
      const pkt = constantsMod.generatePacket(i);
      assert.equal(pkt.id, i);
      assert.ok(constantsMod.ATTACKS.includes(pkt.type));
      if (pkt.low_confidence) {
        assert.equal(pkt.severity, "LOW");
        assert.ok(pkt.actions.every((a) => a.auto === false));
      }
    }
  });
});

describe("API client (src/api.js)", () => {
  const originalFetch = globalThis.fetch;

  after(() => {
    globalThis.fetch = originalFetch;
  });

  it("parses JSON responses on 200 OK", async () => {
    globalThis.fetch = async (url) => ({
      ok: true,
      status: 200,
      headers: { get: () => "req-123" },
      json: async () => ({ status: "ok", url }),
    });
    const res = await apiMod.getHealth();
    assert.equal(res.status, "ok");
    assert.equal(res.url, "/api/health");
  });

  it("throws ApiError with HTTP status, detail and X-Request-ID on failure", async () => {
    globalThis.fetch = async () => ({
      ok: false,
      status: 401,
      headers: { get: (h) => (h === "X-Request-ID" ? "req-auth-401" : null) },
      json: async () => ({ detail: "Token API invalide." }),
    });
    await assert.rejects(
      () => apiMod.getAlerts(10),
      (err) => {
        assert.equal(err.name, "ApiError");
        assert.equal(err.status, 401);
        assert.equal(err.message, "Token API invalide.");
        assert.equal(err.requestId, "req-auth-401");
        return true;
      }
    );
  });

  it("sends binary PCAP payload with tcpdump MIME type", async () => {
    let capturedOptions;
    globalThis.fetch = async (_url, options) => {
      capturedOptions = options;
      return {
        ok: true,
        status: 200,
        headers: { get: () => null },
        json: async () => ({ status: "ok", flows_detected: 3, threats_detected: 1 }),
      };
    };
    const buf = new Uint8Array([0xd4, 0xc3, 0xb2, 0xa1]).buffer;
    const res = await apiMod.uploadPcap(buf);
    assert.equal(res.flows_detected, 3);
    assert.equal(capturedOptions.method, "POST");
    assert.equal(capturedOptions.headers["Content-Type"], "application/vnd.tcpdump.pcap");
  });
});

describe("Modular React UI components", () => {
  const makeSampleDos = () => ({
    id: 7,
    type: "DoS",
    severity: "CRITICAL",
    ip: "203.0.113.45",
    port: 443,
    protocol: "TCP",
    bytes: 18420,
    time: "12:00:01",
    confidence: 0.982,
    threshold: 0.92,
    low_confidence: false,
    shap: [
      { feature: "Flags PSH", value: 1.42 },
      { feature: "Débit paquets/s", value: 0.91 },
    ],
    explanation: "Flood TCP détecté.",
    llm_source: "template",
    actions: constantsMod.ACTIONS_MAP.DoS,
  });

  it("renders StatsStrip KPIs", () => {
    const html = renderToStaticMarkup(
      React.createElement(StatsStrip, {
        stats: { total: 120, threats: 15, blocked: 9, resolved: 6 },
        threatRate: "12.5",
        trafficSpark: [10, 20, 30],
        history: { DoS: [0, 1], Probe: [1, 0], R2L: [0, 0], U2R: [0, 0], Normal: [1, 0] },
      })
    );
    assert.match(html, /PAQUETS ANALYSÉS/);
    assert.match(html, /12\.5%/);
    assert.match(html, /120/);
  });

  it("renders HeaderBar in both replay and real PCAP modes", () => {
    const html = renderToStaticMarkup(
      React.createElement(HeaderBar, {
        running: true,
        apiOnline: true,
        apiError: null,
        stats: { mode: "PCAP réel", captured_flows: 14 },
        uploadingPcap: false,
        pcapStatus: { type: "success", message: "14 flux extraits" },
        onClearPcapStatus: () => {},
        pcapInputRef: { current: null },
        onPcapUpload: () => {},
        onExportFlows: () => {},
        onToggleRunning: () => {},
        onReset: () => {},
      })
    );
    assert.match(html, /RÉSEAU · PCAP RÉEL/);
    assert.match(html, /Exporter \(14\)/);
    assert.match(html, /14 flux extraits/);
  });

  it("renders AlertTable with À VÉRIFIER badge on low-confidence alerts", () => {
    const sampleDos = makeSampleDos();
    const lowConfProbe = {
      ...sampleDos,
      id: 8,
      type: "Probe",
      severity: "LOW",
      confidence: 0.61,
      threshold: 0.84,
      low_confidence: true,
    };
    const html = renderToStaticMarkup(
      React.createElement(AlertTable, {
        packets: [sampleDos, lowConfProbe],
        selected: sampleDos,
        resolvedMap: {},
        mode: "PCAP réel",
        onSelect: () => {},
      })
    );
    assert.match(html, /CAPTURE PCAP RÉELLE/);
    assert.match(html, /CRITICAL/);
    assert.match(html, /À VÉRIFIER/);
    assert.match(html, /Menaces \(2\)/);
    assert.match(html, /À vérifier \(1\)/);
    assert.match(html, /Tout afficher/);
    assert.match(html, /CSV \(2\)/);
    assert.match(html, /Rechercher IP, port, proto/);
    assert.match(html, /12:00:01/);
  });

  it("renders AlertInspector & ResolutionPanel human-in-the-loop guards", () => {
    const sampleDos = {
      ...makeSampleDos(),
      anomaly_score: 0.142,
      ip_context: { flows_60s: 12, unique_ports_60s: 3, rst_ratio_60s: 0.25, slow_scan_detected: false },
    };
    // High-confidence DoS shows one-click AUTO-RÉSOUDRE, 60s IP context, IForest score & Analyst Feedback
    const dosHtml = renderToStaticMarkup(
      React.createElement(AlertInspector, {
        selected: sampleDos,
        resolved: {},
        apiOnline: true,
        llmLoading: false,
        feedbackLoading: false,
        onClose: () => {},
        onExplain: () => {},
        onFeedback: () => {},
        onExecute: () => {},
        onAutoAll: () => {},
      })
    );
    assert.match(dosHtml, /AUTO-RÉSOUDRE/);
    assert.match(dosHtml, /seuil 92%/);
    assert.match(dosHtml, /IForest/);
    assert.match(dosHtml, /Faux positif/);

    // U2R shows rare-class human validation guard and NO AUTO-RÉSOUDRE button
    const u2rPacket = {
      ...sampleDos,
      id: 9,
      type: "U2R",
      confidence: 0.96,
      threshold: 0.86,
      actions: constantsMod.ACTIONS_MAP.U2R,
    };
    const u2rHtml = renderToStaticMarkup(
      React.createElement(ResolutionPanel, {
        packet: u2rPacket,
        resolved: {},
        onExecute: () => {},
        onAutoAll: () => {},
      })
    );
    assert.match(u2rHtml, /Garde-fou U2R/);
    assert.doesNotMatch(u2rHtml, /AUTO-RÉSOUDRE/);
  });

  it("renders root App shell cleanly", () => {
    const html = renderToStaticMarkup(React.createElement(App));
    assert.match(html, /INTELLIGENT INTRUSION DETECTION SYSTEM/);
    assert.match(html, /En attente de trafic/);
  });
});
