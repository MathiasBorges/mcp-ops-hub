"""FastAPI REST API and HMAC-SHA256 Webhook receiver for MCP Ops Hub."""

from __future__ import annotations

import hashlib
import hmac
import os
import uuid
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request

from mcp_ops_hub.agent import run_triage_agent
from mcp_ops_hub.logging_utils import get_logger, log_event
from mcp_ops_hub.schemas import AlertWebhookPayload, CreateIncidentInput, TriageResult
from mcp_ops_hub.storage import OpsStorage

logger = get_logger("mcp_ops_hub.api")


def verify_hmac_signature(raw_body: bytes, signature_header: str | None, secret: str) -> bool:
    if not signature_header or not secret:
        return False
    provided = signature_header.removeprefix("sha256=").strip()
    expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(provided, expected)


def create_app(
    *,
    db_path: str | None = None,
    webhook_secret: str | None = None,
    genai_client: Any | None = None,
) -> FastAPI:
    resolved_db = db_path or os.getenv("MCP_OPS_DB_PATH", "./data/mcp_ops_hub.db")
    storage = OpsStorage(resolved_db)

    app = FastAPI(
        title="MCP Ops Hub API",
        version="1.0.0",
        description="API REST, Receptor de Webhooks HMAC-SHA256 e Triagem de Incidentes com Tool Calling e Travas Determinísticas.",
    )

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "service": "mcp-ops-hub", "metrics": storage.get_metrics_summary()}

    @app.get("/runbooks/search")
    def search_runbooks(q: str, service: str | None = None, limit: int = 3) -> dict[str, Any]:
        hits = storage.search_runbooks_bm25(q, service=service, limit=max(1, min(limit, 10)))
        return {"query": q, "hits": [h.model_dump() for h in hits]}

    @app.get("/incidents")
    def list_incidents(severity: str | None = None, limit: int = 20) -> dict[str, Any]:
        return {"incidents": [i.model_dump() for i in storage.list_incidents(severity=severity, limit=limit)]}

    @app.post("/incidents")
    def create_incident(payload: CreateIncidentInput) -> dict[str, Any]:
        try:
            inc = storage.create_incident(payload, requires_human_approval=payload.severity in ("SEV-1", "SEV-2"))
            return inc.model_dump()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/triage", response_model=TriageResult)
    def triage(alert: AlertWebhookPayload, x_correlation_id: str | None = Header(default=None)) -> TriageResult:
        cid = x_correlation_id or f"tri_{uuid.uuid4().hex[:8]}"
        return run_triage_agent(alert, storage, correlation_id=cid, genai_client=genai_client)

    @app.post("/webhooks/alerts")
    async def webhook_alerts(
        request: Request,
        x_signature_256: str | None = Header(default=None),
        x_idempotency_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        secret = webhook_secret if webhook_secret is not None else os.getenv("WEBHOOK_SECRET", "")
        raw_body = await request.body()
        if not verify_hmac_signature(raw_body, x_signature_256, secret):
            log_event(logger, "webhook_invalid_signature", level=30)
            raise HTTPException(status_code=401, detail="Assinatura HMAC-SHA256 inválida ou ausente.")

        idem_key = (x_idempotency_key or hashlib.sha256(raw_body).hexdigest()[:24]).strip()
        cached = storage.get_webhook_result(idem_key)
        if cached:
            return {"status": "duplicate", "idempotency_key": idem_key, "triage": cached}

        alert = AlertWebhookPayload.model_validate_json(raw_body)
        triage_res = run_triage_agent(alert, storage, correlation_id=f"wh_{idem_key[:8]}", genai_client=genai_client)
        result_dict = triage_res.model_dump()
        storage.save_webhook_result(idem_key, alert.alert_id, result_dict)
        return {"status": "processed", "idempotency_key": idem_key, "triage": result_dict}

    @app.get("/audit")
    def get_audit(limit: int = 20) -> dict[str, Any]:
        return {"events": storage.get_audit_trail(limit=max(1, min(limit, 100)))}

    return app


app = create_app()
