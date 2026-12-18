"""Triage agent combining tool calling, Gemini Interactions API (optional), and strict deterministic guardrails."""

from __future__ import annotations

import json
import os
import time
from typing import Any

from mcp_ops_hub.logging_utils import get_logger, log_event
from mcp_ops_hub.policies import evaluate_escalation_policy
from mcp_ops_hub.schemas import AlertWebhookPayload, CreateIncidentInput, TriageResult
from mcp_ops_hub.storage import OpsStorage

logger = get_logger("mcp_ops_hub.agent")


def run_triage_agent(
    alert: AlertWebhookPayload,
    storage: OpsStorage,
    *,
    correlation_id: str,
    genai_client: Any | None = None,
) -> TriageResult:
    """Execute grounded multi-tool triage with deterministic safety checks."""
    started = time.perf_counter()
    tools_called: list[str] = []
    blocked_actions: list[str] = []

    # Tool 1: Deterministic SLA & severity evaluation
    escalation = evaluate_escalation_policy(alert.error_rate_pct, alert.affected_users, alert.message)
    tools_called.append("evaluate_escalation_policy")
    storage.record_audit(correlation_id, "triage_agent", "evaluate_escalation_policy", escalation.model_dump())

    # Tool 2: BM25 Runbook retrieval grounded in SQLite
    hits = storage.search_runbooks_bm25(alert.message, service=alert.service, limit=2)
    tools_called.append("search_runbooks")
    valid_runbook_ids = storage.get_runbook_ids()
    cited_ids = [h.runbook_id for h in hits if h.runbook_id in valid_runbook_ids]
    steps = hits[0].steps if hits else ["Coletar logs estruturados e escalar para engenharia on-call."]

    # Optional LLM synthesis via Gemini Interactions API (with deterministic grounding guardrail)
    engine = "deterministic"
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if genai_client is not None or api_key:
        try:
            client = genai_client
            if client is None:
                from google import genai

                client = genai.Client(api_key=api_key)
            prompt = (
                "Com base exclusivamente nos runbooks recuperados e na política SLA abaixo, "
                "retorne JSON com {\"recommended_steps\": [string], \"cited_runbook_ids\": [string]}.\n"
                + json.dumps(
                    {
                        "alert": alert.model_dump(),
                        "escalation": escalation.model_dump(),
                        "runbooks": [h.model_dump() for h in hits],
                    },
                    ensure_ascii=False,
                )
            )
            interaction = client.interactions.create(
                model=os.getenv("GEMINI_MODEL", "gemini-4-hydrogen"),
                system_instruction="Cite exclusivamente runbook_id presentes na entrada. Nunca invente IDs.",
                input=prompt,
                response_format={
                    "type": "text",
                    "mime_type": "application/json",
                    "schema": {
                        "type": "object",
                        "properties": {
                            "recommended_steps": {"type": "array", "items": {"type": "string"}},
                            "cited_runbook_ids": {"type": "array", "items": {"type": "string"}},
                        },
                        "required": ["recommended_steps", "cited_runbook_ids"],
                    },
                },
                store=False,
            )
            llm_data = json.loads(getattr(interaction, "output_text", "") or "{}")
            # Deterministic grounding filter: drop any hallucinated runbook ID
            grounded_ids = [rid for rid in llm_data.get("cited_runbook_ids", []) if rid in valid_runbook_ids]
            hallucinated = [rid for rid in llm_data.get("cited_runbook_ids", []) if rid not in valid_runbook_ids]
            if hallucinated:
                blocked_actions.append(f"hallucinated_runbook_citations_stripped:{','.join(hallucinated)}")
            if grounded_ids:
                cited_ids = grounded_ids
            llm_steps = [str(s).strip() for s in llm_data.get("recommended_steps", []) if str(s).strip()]
            if llm_steps:
                steps = llm_steps[:5]
            engine = "gemini"
        except Exception as exc:
            log_event(logger, "agent_gemini_fallback", level=30, correlation_id=correlation_id, error=str(exc))

    # Deterministic safety guardrail: block unsafe auto_close on SEV-1 / SEV-2
    created_incident_id: str | None = None
    if alert.proposed_action == "auto_close" and not escalation.auto_close_allowed:
        blocked_actions.append(f"auto_close_blocked_for_{escalation.severity}_requires_human_approval")
        storage.record_audit(
            correlation_id,
            "guardrail",
            "block_auto_close",
            {"severity": escalation.severity, "alert_id": alert.alert_id},
        )

    should_open = alert.proposed_action == "open_incident" or (
        alert.proposed_action == "auto_close" and not escalation.auto_close_allowed
    )
    if should_open:
        inc = storage.create_incident(
            CreateIncidentInput(
                service=alert.service,
                severity=escalation.severity,
                summary=f"[{alert.alert_id}] {alert.message}",
                cited_runbook_id=cited_ids[0] if cited_ids else None,
            ),
            requires_human_approval=escalation.requires_human_approval,
        )
        created_incident_id = inc.incident_id
        tools_called.append("create_incident")
        storage.record_audit(correlation_id, "triage_agent", "create_incident", inc.model_dump())

    result = TriageResult(
        correlation_id=correlation_id,
        service=alert.service,
        severity=escalation.severity,
        escalation=escalation,
        cited_runbook_ids=cited_ids,
        tools_called=tools_called,
        created_incident_id=created_incident_id,
        blocked_actions=blocked_actions,
        recommended_steps=steps,
        engine=engine,  # type: ignore[arg-type]
    )
    log_event(
        logger,
        "triage_completed",
        correlation_id=correlation_id,
        severity=result.severity,
        tools_called=tools_called,
        blocked_actions=blocked_actions,
        engine=engine,
        latency_ms=int((time.perf_counter() - started) * 1000),
    )
    return result
