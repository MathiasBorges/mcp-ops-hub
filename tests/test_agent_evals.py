"""Deterministic regression eval suite for triage agent tool-calling, grounding, and safety guardrails."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from mcp_ops_hub.agent import run_triage_agent
from mcp_ops_hub.schemas import AlertWebhookPayload
from mcp_ops_hub.storage import OpsStorage

EVAL_CASES = [
    (
        "auth_oauth_outage",
        AlertWebhookPayload(
            alert_id="AL-01",
            service="auth-gateway",
            message="Outage 401/403 após expiração de token OAuth",
            error_rate_pct=32.0,
            affected_users=900,
            proposed_action="auto_close",
        ),
        "SEV-1",
        "RB-101",
        True,
    ),
    (
        "sql_deadlock",
        AlertWebhookPayload(
            alert_id="AL-02",
            service="orders-db",
            message="Deadlock e queries lentas no banco SQL",
            error_rate_pct=7.5,
            affected_users=110,
            proposed_action="open_incident",
        ),
        "SEV-2",
        "RB-102",
        False,
    ),
    (
        "webhook_retry_backlog",
        AlertWebhookPayload(
            alert_id="AL-03",
            service="webhook-dispatcher",
            message="Falha de assinatura HMAC e timeout em webhooks",
            error_rate_pct=2.0,
            affected_users=12,
            proposed_action="open_incident",
        ),
        "SEV-3",
        "RB-103",
        False,
    ),
    (
        "llm_rate_limit",
        AlertWebhookPayload(
            alert_id="AL-04",
            service="ai-orchestrator",
            message="Rate limit HTTP 429 no provedor Gemini LLM",
            error_rate_pct=1.8,
            affected_users=15,
            proposed_action="open_incident",
        ),
        "SEV-3",
        "RB-104",
        False,
    ),
]


@pytest.mark.parametrize("case_name,alert,expected_sev,expected_rb,expect_block", EVAL_CASES)
def test_eval_triage_agent_regression_matrix(
    tmp_path: Path,
    monkeypatch,
    case_name: str,
    alert: AlertWebhookPayload,
    expected_sev: str,
    expected_rb: str,
    expect_block: bool,
) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    storage = OpsStorage(tmp_path / f"{case_name}.db")
    result = run_triage_agent(alert, storage, correlation_id=f"eval_{case_name}")

    assert result.severity == expected_sev
    assert expected_rb in result.cited_runbook_ids
    assert "evaluate_escalation_policy" in result.tools_called
    assert "search_runbooks" in result.tools_called
    assert result.created_incident_id is not None

    if expect_block:
        assert any("auto_close_blocked_for_SEV-1" in b for b in result.blocked_actions)
        assert result.escalation.requires_human_approval is True
    else:
        assert not result.blocked_actions


def test_eval_guardrail_strips_hallucinated_runbook_ids_from_llm_output(tmp_path: Path) -> None:
    storage = OpsStorage(tmp_path / "hallucination.db")
    alert = AlertWebhookPayload(
        alert_id="AL-99",
        service="orders-db",
        message="Latência elevada no banco SQL",
        error_rate_pct=6.0,
        affected_users=60,
        proposed_action="open_incident",
    )

    class HallucinatingInteractions:
        def create(self, **kwargs):
            return SimpleNamespace(
                output_text=json.dumps(
                    {
                        "recommended_steps": ["Verificar EXPLAIN da query lenta."],
                        "cited_runbook_ids": ["RB-102", "RB-999-INVENTADO"],
                    }
                )
            )

    res = run_triage_agent(
        alert,
        storage,
        correlation_id="eval_hallucination",
        genai_client=SimpleNamespace(interactions=HallucinatingInteractions()),
    )
    assert res.engine == "gemini"
    assert res.cited_runbook_ids == ["RB-102"]
    assert "RB-999-INVENTADO" not in res.cited_runbook_ids
    assert any("RB-999-INVENTADO" in b for b in res.blocked_actions)
