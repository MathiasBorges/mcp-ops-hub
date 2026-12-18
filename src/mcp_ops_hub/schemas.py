"""Pydantic v2 contracts for MCP tools, operational incidents, webhooks, and agent triage."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["SEV-1", "SEV-2", "SEV-3", "SEV-4"]
IncidentStatus = Literal["open", "investigating", "mitigated", "closed"]


class RunbookHit(BaseModel):
    runbook_id: str
    title: str
    service: str
    score: float = Field(ge=0.0)
    steps: list[str]
    owner_team: str


class IncidentRecord(BaseModel):
    incident_id: str
    service: str
    severity: Severity
    status: IncidentStatus
    summary: str
    cited_runbook_id: str | None = None
    requires_human_approval: bool = False
    created_at: str


class CreateIncidentInput(BaseModel):
    service: str = Field(min_length=2, max_length=60)
    severity: Severity
    summary: str = Field(min_length=5, max_length=400)
    cited_runbook_id: str | None = None


class EscalationDecision(BaseModel):
    severity: Severity
    sla_minutes: int = Field(gt=0)
    escalation_channel: str
    auto_close_allowed: bool
    requires_human_approval: bool
    policy_rule: str


class AlertWebhookPayload(BaseModel):
    alert_id: str = Field(min_length=2, max_length=80)
    service: str = Field(min_length=2, max_length=60)
    message: str = Field(min_length=5, max_length=600)
    error_rate_pct: float = Field(default=0.0, ge=0.0, le=100.0)
    affected_users: int = Field(default=0, ge=0)
    proposed_action: Literal["open_incident", "auto_close", "notify_only"] = "open_incident"


class TriageResult(BaseModel):
    correlation_id: str
    service: str
    severity: Severity
    escalation: EscalationDecision
    cited_runbook_ids: list[str]
    tools_called: list[str]
    created_incident_id: str | None = None
    blocked_actions: list[str] = Field(default_factory=list)
    recommended_steps: list[str] = Field(default_factory=list)
    engine: Literal["gemini", "deterministic"] = "deterministic"
