"""Contract and security tests for the pilot API (no network, no LLM)."""
import json
import logging
import os

import pytest
from fastapi.testclient import TestClient

TOKEN = "test-token-0123456789abcdef"

os.environ["APP_ENV"] = "development"
os.environ["API_TOKEN"] = TOKEN
os.environ["TRUST_PROXY"] = "true"
os.environ["RATE_LIMIT_PER_MINUTE"] = "1000"
os.environ["EXPLAIN_RATE_LIMIT_PER_MINUTE"] = "1000"

import api  # noqa: E402  (environment must be set before import)


@pytest.fixture(scope="module")
def client():
    with TestClient(api.app) as test_client:
        api.engine.set_running(False)
        yield test_client


@pytest.fixture(autouse=True)
def reset_limiter():
    api.reset_rate_limits()
    yield
    api.reset_rate_limits()


def auth(token: str = TOKEN, ip: str = "192.0.2.10") -> dict:
    return {"X-API-Token": token, "X-Forwarded-For": ip}


def test_ready_is_public(client):
    response = client.get("/ready")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ready"
    assert body["classes"] > 0
    assert body["features"] > 0


def test_health_requires_token(client):
    assert client.get("/api/health").status_code == 401


def test_health_rejects_wrong_token(client):
    response = client.get("/api/health", headers=auth("wrong-token-000000000000"))
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_health_accepts_token_and_bearer(client):
    assert client.get("/api/health", headers=auth()).status_code == 200
    bearer = {"Authorization": f"Bearer {TOKEN}", "X-Forwarded-For": "192.0.2.11"}
    assert client.get("/api/health", headers=bearer).status_code == 200


def test_alerts_are_protected(client):
    assert client.get("/api/alerts?limit=5").status_code == 401
    response = client.get("/api/alerts?limit=5", headers=auth())
    assert response.status_code == 200
    assert isinstance(response.json(), list)


def test_default_rate_limit_returns_429(client, monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "2")
    headers = auth(ip="192.0.2.20")
    assert client.get("/api/stats", headers=headers).status_code == 200
    assert client.get("/api/stats", headers=headers).status_code == 200
    response = client.get("/api/stats", headers=headers)
    assert response.status_code == 429
    assert response.headers["Retry-After"] == "60"


def test_explain_rate_limit_is_stricter(client, monkeypatch):
    monkeypatch.setenv("EXPLAIN_RATE_LIMIT_PER_MINUTE", "1")
    monkeypatch.setattr(
        api.engine,
        "explain",
        lambda alert_id: {"id": alert_id, "explanation": "test", "llm_source": "test"},
    )
    headers = auth(ip="192.0.2.30")
    assert client.post("/api/alerts/1/explain", headers=headers).status_code == 200
    assert client.post("/api/alerts/1/explain", headers=headers).status_code == 429


def test_explain_contract(client, monkeypatch):
    monkeypatch.setattr(
        api.engine,
        "explain",
        lambda alert_id: {"id": alert_id, "explanation": "texte", "llm_source": "Gemini test"},
    )
    response = client.post("/api/alerts/9/explain", headers=auth(ip="192.0.2.40"))
    assert response.status_code == 200
    assert response.json()["llm_source"] == "Gemini test"
    assert response.headers["X-Request-ID"]


def test_production_requires_a_strong_token(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")

    monkeypatch.delenv("API_TOKEN", raising=False)
    with pytest.raises(RuntimeError):
        api.validate_security()

    monkeypatch.setenv("API_TOKEN", "short")
    with pytest.raises(RuntimeError):
        api.validate_security()

    monkeypatch.setenv("API_TOKEN", "change-me-with-at-least-16-characters")
    with pytest.raises(RuntimeError):
        api.validate_security()

    monkeypatch.setenv("API_TOKEN", TOKEN)
    api.validate_security()


def test_json_formatter_is_structured_and_hides_headers():
    record = logging.LogRecord("aiids", logging.INFO, __file__, 1, "request", None, None)
    record.event = "request"
    record.request_id = "abc123"
    record.status = 200
    record.duration_ms = 1.5
    record.client = "192.0.2.50"
    payload = json.loads(api.JsonFormatter().format(record))
    assert payload["status"] == 200
    assert payload["request_id"] == "abc123"
    assert "token" not in json.dumps(payload).lower()


def test_flow_meter_feature_vector_parity():
    from flow_meter import PacketInfo, Flow
    import numpy as np

    p = PacketInfo(
        timestamp=100.0, src_ip="192.168.1.1", dst_ip="10.0.0.1",
        src_port=1234, dst_port=80, protocol=6,
        total_len=60, header_len=40, payload_len=20, tcp_flags=2, win_size=65535,
    )
    flow = Flow(p)
    vec = flow.to_feature_vector(api.engine.features)
    assert len(vec) == 69
    assert np.all(np.isfinite(vec))


def test_pcap_export_endpoint(client):
    res = client.get("/api/pcap/export", headers=auth())
    assert res.status_code == 200
    assert res.json()["status"] == "ok"
    assert "flows" in res.json()


def test_pcap_upload_empty_returns_400(client):
    res = client.post("/api/pcap", content=b"", headers=auth())
    assert res.status_code == 400


def _build_minimal_pcap() -> bytes:
    """Construct a valid 1-packet Ethernet + IPv4 + TCP SYN classic PCAP buffer."""
    import socket
    import struct

    global_hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        40,
        1,
        0,
        64,
        6,
        0,
        socket.inet_aton("198.51.100.42"),
        socket.inet_aton("10.0.0.10"),
    )
    tcp_hdr = struct.pack("!HHIIHHHH", 54321, 443, 1000, 0, (5 << 12) | 0x02, 65535, 0, 0)
    frame = eth + ip_hdr + tcp_hdr
    pkt_hdr = struct.pack("<IIII", 1700000000, 0, len(frame), len(frame))
    return global_hdr + pkt_hdr + frame


def test_pcap_upload_valid_ingests_flow(client):
    pcap_bytes = _build_minimal_pcap()
    res = client.post(
        "/api/pcap",
        content=pcap_bytes,
        headers={**auth(ip="192.0.2.60"), "Content-Type": "application/vnd.tcpdump.pcap"},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["flows_detected"] == 1
    assert len(body["alerts"]) == 1
    assert body["alerts"][0]["ip"] == "198.51.100.42"


def test_pcap_upload_rejects_pcapng_and_bad_magic(client):
    pcapng = b"\x0a\x0d\x0d\x0a" + (b"\x00" * 28)
    res_ng = client.post("/api/pcap", content=pcapng, headers=auth(ip="192.0.2.61"))
    assert res_ng.status_code == 400
    assert "PCAPNG" in res_ng.json()["detail"]

    bad = b"NOT_A_PCAP_FILE_AT_ALL_0123456789"
    res_bad = client.post("/api/pcap", content=bad, headers=auth(ip="192.0.2.62"))
    assert res_bad.status_code == 400


def test_pcap_upload_oversized_returns_413(client, monkeypatch):
    monkeypatch.setenv("MAX_PCAP_MB", "1")
    oversized = b"\x00" * (1024 * 1024 + 64)
    res = client.post("/api/pcap", content=oversized, headers=auth(ip="192.0.2.63"))
    assert res.status_code == 413


def test_u2r_and_low_confidence_disable_auto_mitigation():
    import ids_core

    # U2R must never allow automatic remediation (human-in-the-loop required)
    u2r_actions, u2r_sev, u2r_low, _ = api.engine._build_actions_and_severity("U2R", 0.99)
    assert u2r_low is False
    assert u2r_sev == "CRITICAL"
    assert all(not a["auto"] for a in u2r_actions)
    assert all(not a["auto"] for a in ids_core.ACTIONS["U2R"])

    # Any attack below its calibrated threshold must suspend auto actions and downgrade severity
    dos_actions, dos_sev, dos_low, threshold = api.engine._build_actions_and_severity("DoS", 0.55)
    assert dos_low is True
    assert threshold >= 0.85
    assert dos_sev == "LOW"
    assert all(not a["auto"] for a in dos_actions)
