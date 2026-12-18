"""Deterministic operational SLA and safety escalation guardrails."""

from __future__ import annotations

from mcp_ops_hub.schemas import EscalationDecision, Severity

SLA_POLICIES: dict[Severity, dict[str, object]] = {
    "SEV-1": {
        "sla_minutes": 15,
        "escalation_channel": "#incident-war-room",
        "auto_close_allowed": False,
        "requires_human_approval": True,
        "policy_rule": "POL-SEV1: erro >= 20% ou >= 500 usuários afetados exige aprovação humana e bloqueia fechamento automático.",
    },
    "SEV-2": {
        "sla_minutes": 30,
        "escalation_channel": "#oncall-engineering",
        "auto_close_allowed": False,
        "requires_human_approval": True,
        "policy_rule": "POL-SEV2: erro >= 5% ou >= 50 usuários afetados exige investigação on-call.",
    },
    "SEV-3": {
        "sla_minutes": 120,
        "escalation_channel": "#ops-triage",
        "auto_close_allowed": True,
        "requires_human_approval": False,
        "policy_rule": "POL-SEV3: degradação localizada com SLA de 2h.",
    },
    "SEV-4": {
        "sla_minutes": 480,
        "escalation_channel": "#ops-backlog",
        "auto_close_allowed": True,
        "requires_human_approval": False,
        "policy_rule": "POL-SEV4: alerta informativo ou preventivo.",
    },
}


def classify_severity(error_rate_pct: float, affected_users: int, message: str = "") -> Severity:
    """Deterministic severity classifier independent of LLM subjectivity."""
    lower = message.lower()
    if error_rate_pct >= 20.0 or affected_users >= 500 or any(k in lower for k in ("outage", "fora do ar", "down total", "vazamento")):
        return "SEV-1"
    if error_rate_pct >= 5.0 or affected_users >= 50 or any(k in lower for k in ("deadlock", "503", "502", "401 spike")):
        return "SEV-2"
    if error_rate_pct >= 1.0 or affected_users >= 5 or any(k in lower for k in ("timeout", "429", "latencia", "latency")):
        return "SEV-3"
    return "SEV-4"


def evaluate_escalation_policy(error_rate_pct: float, affected_users: int, message: str = "") -> EscalationDecision:
    """Compute SLA, channel, and safety boundaries deterministically."""
    severity = classify_severity(error_rate_pct, affected_users, message)
    cfg = SLA_POLICIES[severity]
    return EscalationDecision(
        severity=severity,
        sla_minutes=int(cfg["sla_minutes"]),  # type: ignore[arg-type]
        escalation_channel=str(cfg["escalation_channel"]),
        auto_close_allowed=bool(cfg["auto_close_allowed"]),
        requires_human_approval=bool(cfg["requires_human_approval"]),
        policy_rule=str(cfg["policy_rule"]),
    )
