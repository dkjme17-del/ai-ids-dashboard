"""FastAPI service exposing the AI-IDS model, alerts, SHAP and actions.

Hardened for an on-prem pilot: shared API token, per-client rate limiting,
JSON request logs, request IDs and Kubernetes-style readiness. Authentication
is enforced whenever API_TOKEN is set; APP_ENV=production makes it mandatory.
"""
from __future__ import annotations

import json
import logging
import os
import re
import secrets
import sys
import tempfile
import threading
import time
import uuid
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from ids_core import engine

BASE = Path(__file__).resolve().parent

APP_ENV = os.environ.get("APP_ENV", "development").strip().lower()
IS_PROD = APP_ENV in {"production", "prod"}
DEFAULT_CORS = (
    "http://localhost:5173,http://127.0.0.1:5173,"
    "http://localhost:4173,http://127.0.0.1:4173"
)
TRUST_PROXY = os.environ.get("TRUST_PROXY", "").strip().lower() in {"1", "true", "yes", "on"}
PUBLIC_PATHS = {"/healthz"}
REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{8,64}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]{16,128}$")
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").strip().upper()
LOG_LEVEL = LOG_LEVEL if LOG_LEVEL in logging._nameToLevel else "INFO"


class JsonFormatter(logging.Formatter):
    """One JSON object per line, safe for Docker/systemd log collectors."""

    _EXTRA = (
        "event",
        "request_id",
        "method",
        "path",
        "status",
        "duration_ms",
        "client",
    )

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        for key in self._EXTRA:
            value = getattr(record, key, None)
            if value is not None:
                payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


def _build_logger() -> logging.Logger:
    logger = logging.getLogger("aiids")
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(JsonFormatter())
        logger.addHandler(handler)
        logger.setLevel(LOG_LEVEL)
        logger.propagate = False
    return logger


log = _build_logger()


def _expected_token() -> str:
    return (os.environ.get("API_TOKEN") or "").strip()


def _is_prod() -> bool:
    return os.environ.get("APP_ENV", "development").strip().lower() in {"production", "prod"}


def validate_security() -> None:
    """Fail closed in production; warn loudly in development."""
    token = _expected_token()
    if _is_prod():
        if not token:
            raise RuntimeError("API_TOKEN est obligatoire quand APP_ENV=production")
        if not TOKEN_RE.fullmatch(token) or token.lower().startswith("change-me"):
            raise RuntimeError(
                "API_TOKEN invalide : 16 à 128 caractères parmi A-Z a-z 0-9 . _ -"
            )
    elif not token:
        log.warning(
            "API_TOKEN absent : authentification désactivée (développement uniquement)",
            extra={"event": "insecure_mode"},
        )


def _client_ip(request: Request) -> str:
    if TRUST_PROXY:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            first = forwarded.split(",")[0].strip()
            if first:
                return first[:64]
    return request.client.host if request.client else "unknown"


def _limit(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, default))
    except (TypeError, ValueError):
        value = default
    return max(0, value)


class SlidingWindowLimiter:
    """In-memory per-key minute limiter. Adequate for one pilot instance."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window: float = 60.0) -> tuple[bool, int]:
        if limit <= 0:
            return True, 0
        now = time.monotonic()
        cutoff = now - window
        with self._lock:
            queue = self._hits.setdefault(key, deque())
            while queue and queue[0] < cutoff:
                queue.popleft()
            if len(queue) >= limit:
                return False, 0
            queue.append(now)
            remaining = limit - len(queue)
            if len(self._hits) > 5000:
                stale = [k for k, v in self._hits.items() if not v][:1000]
                for item in stale:
                    self._hits.pop(item, None)
        return True, remaining

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


limiter = SlidingWindowLimiter()


def reset_rate_limits() -> None:
    """Test/maintenance hook."""
    limiter.reset()


def _auth_error(request: Request) -> str | None:
    expected = _expected_token()
    if not expected:
        return None
    supplied = request.headers.get("x-api-token", "").strip()
    if not supplied:
        authorization = request.headers.get("authorization", "")
        if authorization.lower().startswith("bearer "):
            supplied = authorization[7:].strip()
    if not supplied:
        return "Token API manquant (X-API-Token ou Authorization: Bearer)."
    if not secrets.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
        return "Token API invalide."
    return None


@asynccontextmanager
async def lifespan(_: FastAPI):
    validate_security()
    engine.start()
    log.info(
        f"startup env={APP_ENV} auth={bool(_expected_token())} "
        f"gemini={bool(os.environ.get('GEMINI_API_KEY') or os.environ.get('GOOGLE_API_KEY'))}",
        extra={"event": "startup"},
    )
    yield
    log.info("shutdown", extra={"event": "shutdown"})


app = FastAPI(
    title="AI-IDS API",
    version="1.0.0",
    lifespan=lifespan,
    docs_url=None if IS_PROD else "/docs",
    redoc_url=None if IS_PROD else "/redoc",
    openapi_url=None if IS_PROD else "/openapi.json",
)

_origins = [
    origin.strip()
    for origin in os.environ.get("CORS_ORIGINS", DEFAULT_CORS).split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "X-API-Token", "Authorization", "X-Request-ID"],
    expose_headers=["X-Request-ID"],
    max_age=600,
)


@app.middleware("http")
async def guard(request: Request, call_next):
    path = request.url.path
    method = request.method
    request_id = request.headers.get("x-request-id", "")
    if not REQUEST_ID_RE.fullmatch(request_id):
        request_id = uuid.uuid4().hex
    client = _client_ip(request)
    started = time.perf_counter()

    if method != "OPTIONS" and path not in {"/ready", "/healthz"}:
        is_explain = method == "POST" and path.endswith("/explain")
        limit = _limit(
            "EXPLAIN_RATE_LIMIT_PER_MINUTE" if is_explain else "RATE_LIMIT_PER_MINUTE",
            6 if is_explain else 300,
        )
        allowed, _ = limiter.hit(f"{client}|{path.rsplit('/', 1)[-1] if is_explain else 'default'}", limit)
        if not allowed:
            log.warning(
                "rate limit exceeded",
                extra={
                    "event": "rate_limited",
                    "request_id": request_id,
                    "method": method,
                    "path": path,
                    "client": client,
                    "status": 429,
                },
            )
            response = JSONResponse(
                {"detail": "Trop de requêtes, réessayez dans une minute."},
                status_code=429,
                headers={"Retry-After": "60"},
            )
            response.headers["X-Request-ID"] = request_id
            return response

        if path.startswith("/api/") and path not in PUBLIC_PATHS:
            error = _auth_error(request)
            if error:
                log.warning(
                    "authentication failed",
                    extra={
                        "event": "auth_failed",
                        "request_id": request_id,
                        "method": method,
                        "path": path,
                        "client": client,
                        "status": 401,
                    },
                )
                response = JSONResponse(
                    {"detail": error},
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
                response.headers["X-Request-ID"] = request_id
                return response

    try:
        response = await call_next(request)
    except Exception:
        log.exception(
            "unhandled error",
            extra={
                "event": "error",
                "request_id": request_id,
                "method": method,
                "path": path,
                "client": client,
                "status": 500,
            },
        )
        raise

    duration_ms = round((time.perf_counter() - started) * 1000, 1)
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    if path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    log.info(
        "request",
        extra={
            "event": "request",
            "request_id": request_id,
            "method": method,
            "path": path,
            "status": response.status_code,
            "duration_ms": duration_ms,
            "client": client,
        },
    )
    return response


class ActionBody(BaseModel):
    alert_id: int
    action_id: str


class ControlBody(BaseModel):
    running: bool


class FeedbackBody(BaseModel):
    verdict: str


@app.get("/healthz")
def healthz() -> dict:
    """Liveness: proves the process is up, no model or LLM probe."""
    return {"status": "ok"}


@app.get("/ready")
def ready() -> dict:
    """Readiness: the model and dataset must be loaded before serving traffic."""
    try:
        if not getattr(engine, "model", None) or not engine.classes:
            raise RuntimeError("model not loaded")
    except Exception:
        raise HTTPException(status_code=503, detail="Modèle non chargé") from None
    return {
        "status": "ready",
        "model": "XGBoost",
        "classes": len(engine.classes),
        "features": engine.n_features,
        "alerts": len(engine.order),
        "uptime_s": round(time.time() - engine.started_at, 1),
    }


@app.get("/api/health")
def health() -> dict:
    return engine.health()


@app.get("/api/alerts")
def list_alerts(
    limit: int = Query(0, ge=0, le=50000),
    offset: int = Query(0, ge=0),
    since_id: int | None = Query(None),
) -> list[dict]:
    return engine.list_alerts(limit=limit, offset=offset, since_id=since_id)


@app.get("/api/alerts/{alert_id}")
def get_alert(alert_id: int) -> dict:
    alert = engine.get_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alerte inconnue")
    return alert


@app.post("/api/alerts/{alert_id}/explain")
def explain_alert(alert_id: int) -> dict:
    try:
        return engine.explain(alert_id)
    except KeyError:
        raise HTTPException(status_code=404, detail="Alerte inconnue") from None


@app.post("/api/alerts/{alert_id}/feedback")
def feedback_alert(alert_id: int, body: FeedbackBody) -> dict:
    try:
        return engine.record_feedback(alert_id, body.verdict)
    except KeyError:
        raise HTTPException(status_code=404, detail="Alerte inconnue") from None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None


@app.get("/api/stats")
def stats() -> dict:
    return engine.get_stats()


@app.post("/api/actions")
def run_action(body: ActionBody) -> dict:
    try:
        return engine.execute(body.alert_id, body.action_id)
    except KeyError:
        raise HTTPException(status_code=404, detail="Alerte inconnue") from None
    except ValueError:
        raise HTTPException(status_code=400, detail="Action inconnue pour cette alerte") from None


@app.post("/api/control")
def control(body: ControlBody) -> dict:
    return engine.set_running(body.running)


@app.post("/api/reset")
def reset() -> dict:
    return engine.reset()


def _max_pcap_bytes() -> tuple[int, int]:
    mb = max(1, min(100, _limit("MAX_PCAP_MB", 25) or 25))
    return mb * 1024 * 1024, mb


@app.post("/api/pcap")
async def upload_pcap(request: Request) -> dict:
    """Ingests a binary PCAP file, parses packets into flows and runs inference."""
    max_bytes, max_mb = _max_pcap_bytes()
    content_len = request.headers.get("content-length")
    if content_len and content_len.isdigit() and int(content_len) > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"Fichier PCAP trop volumineux (max {max_mb} Mo).",
        )
    body = await request.body()
    if not body:
        raise HTTPException(status_code=400, detail="Contenu PCAP vide")
    if len(body) > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"Fichier PCAP trop volumineux (max {max_mb} Mo).",
        )

    # Write to /tmp (tmpfs in Docker) so read_only root filesystem works seamlessly.
    fd, raw_path = tempfile.mkstemp(prefix="aiids_", suffix=".pcap")
    os.close(fd)
    temp_file = Path(raw_path)
    try:
        temp_file.write_bytes(body)
        alerts = engine.ingest_pcap(temp_file)
        threats_count = sum(1 for a in alerts if a["type"] != "Normal")
        log.info(
            f"pcap ingested: {len(alerts)} flows, {threats_count} threats",
            extra={"event": "pcap_ingested", "flows": len(alerts), "threats": threats_count},
        )
        return {
            "status": "ok",
            "flows_detected": len(alerts),
            "threats_detected": threats_count,
            "alerts": [engine._public(a) for a in alerts[:30]],
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Erreur d'analyse PCAP : {exc}") from exc
    except Exception as exc:
        log.exception("Erreur analyse PCAP", extra={"event": "pcap_error"})
        raise HTTPException(status_code=400, detail=f"Erreur d'analyse PCAP : {exc}") from exc
    finally:
        try:
            temp_file.unlink(missing_ok=True)
        except OSError:
            pass


@app.get("/api/pcap/export")
def export_flows() -> dict:
    """Exports captured real flows for Phase 2 profiling and re-training."""
    flows = engine.export_captured_flows()
    return {
        "status": "ok",
        "count": len(flows),
        "flows": flows,
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("api:app", host="127.0.0.1", port=8000, reload=False)
