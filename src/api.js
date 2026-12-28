// Same-origin by default: Vite proxies /api in dev, nginx proxies it in Docker.
// Set VITE_API_URL only to target a different backend directly.
const BASE = (import.meta.env.VITE_API_URL || "").replace(/\/$/, "");
const TOKEN = import.meta.env.VITE_API_TOKEN || "";

export class ApiError extends Error {
  constructor(status, message, requestId = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.requestId = requestId;
  }
}

async function request(path, { timeout = 8000, ...options } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (TOKEN) headers["X-API-Token"] = TOKEN;
  try {
    const res = await fetch(`${BASE}${path}`, { ...options, signal: controller.signal, headers });
    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const body = await res.json();
        if (body?.detail) detail = body.detail;
      } catch {
        // non-JSON error body
      }
      throw new ApiError(res.status, detail, res.headers.get("X-Request-ID"));
    }
    return await res.json();
  } catch (err) {
    if (err.name === "AbortError") {
      throw new ApiError(0, `Délai dépassé (${Math.round(timeout / 1000)} s)`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

export const getHealth = () => request("/api/health", { timeout: 4000 });

export const getAlerts = (limit = 0, { sinceId = null, offset = 0 } = {}) => {
  const params = new URLSearchParams();
  params.set("limit", String(limit));
  if (offset > 0) params.set("offset", String(offset));
  if (sinceId !== null && sinceId >= 0) params.set("since_id", String(sinceId));
  return request(`/api/alerts?${params.toString()}`, {
    timeout: limit === 0 && sinceId === null ? 15000 : 6000,
  });
};

export const getStats = () => request("/api/stats", { timeout: 5000 });

export const explainAlert = (id) =>
  request(`/api/alerts/${id}/explain`, { method: "POST", timeout: 200000 });

export const sendFeedback = (alertId, verdict) =>
  request(`/api/alerts/${alertId}/feedback`, {
    method: "POST",
    body: JSON.stringify({ verdict }),
  });

export const executeAction = (alertId, actionId) =>
  request("/api/actions", {
    method: "POST",
    timeout: 15000,
    body: JSON.stringify({ alert_id: alertId, action_id: actionId }),
  });

export const resetServer = () => request("/api/reset", { method: "POST" });

export const setServerRunning = (running) =>
  request("/api/control", {
    method: "POST",
    body: JSON.stringify({ running }),
  });

export const uploadPcap = (fileBytes) =>
  request("/api/pcap", {
    method: "POST",
    headers: { "Content-Type": "application/vnd.tcpdump.pcap" },
    body: fileBytes,
    timeout: 30000,
  });

export const exportFlows = () => request("/api/pcap/export", { timeout: 10000 });
