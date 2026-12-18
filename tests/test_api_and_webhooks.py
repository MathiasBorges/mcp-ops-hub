"""REST API and HMAC-SHA256 webhook integration tests for MCP Ops Hub."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

from fastapi.testclient import TestClient

from mcp_ops_hub.api import create_app


def _sign(body: bytes, secret: str) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def test_rest_endpoints_and_invalid_runbook_rejection(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    app = create_app(db_path=str(tmp_path / "api.db"), webhook_secret="sec-123")
    client = TestClient(app)

    assert client.get("/health").status_code == 200
    rb = client.get("/runbooks/search", params={"q": "rollback 503", "service": "edge-api"})
    assert rb.status_code == 200
    assert rb.json()["hits"][0]["runbook_id"] == "RB-105"

    bad_inc = client.post(
        "/incidents",
        json={"service": "edge-api", "severity": "SEV-2", "summary": "Erro 503", "cited_runbook_id": "RB-404-FAKE"},
    )
    assert bad_inc.status_code == 400


def test_webhook_hmac_verification_sev1_guardrail_and_idempotency(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    secret = "whsec_ops_999"
    app = create_app(db_path=str(tmp_path / "wh.db"), webhook_secret=secret)
    client = TestClient(app)

    raw = json.dumps(
        {
            "alert_id": "AL-WH-1",
            "service": "auth-gateway",
            "message": "Outage total 401 token expirado",
            "error_rate_pct": 40.0,
            "affected_users": 1200,
            "proposed_action": "auto_close",
        }
    ).encode("utf-8")

    # Invalid HMAC rejected
    assert client.post("/webhooks/alerts", content=raw, headers={"X-Signature-256": "sha256=deadbeef"}).status_code == 401

    # Valid HMAC processed & SEV-1 auto_close blocked
    headers = {
        "Content-Type": "application/json",
        "X-Signature-256": _sign(raw, secret),
        "X-Idempotency-Key": "wh-ops-001",
    }
    first = client.post("/webhooks/alerts", content=raw, headers=headers)
    assert first.status_code == 200
    data = first.json()
    assert data["status"] == "processed"
    assert data["triage"]["severity"] == "SEV-1"
    assert any("auto_close_blocked" in b for b in data["triage"]["blocked_actions"])

    # Replay returns cached result without opening duplicate incident
    second = client.post("/webhooks/alerts", content=raw, headers=headers)
    assert second.status_code == 200
    assert second.json()["status"] == "duplicate"
    assert len(client.get("/incidents").json()["incidents"]) == 1
