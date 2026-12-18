"""Official Python Model Context Protocol (MCP) server built with MCP SDK v2 (MCPServer)."""

from __future__ import annotations

import json
import os
import time
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer
except ImportError:  # pragma: no cover — fallback for mcp<2
    from mcp.server.fastmcp import FastMCP as MCPServer  # type: ignore[no-redef]

from mcp_ops_hub.logging_utils import get_logger, log_event
from mcp_ops_hub.policies import SLA_POLICIES, evaluate_escalation_policy as eval_policy_fn
from mcp_ops_hub.schemas import CreateIncidentInput, Severity
from mcp_ops_hub.storage import OpsStorage

logger = get_logger("mcp_ops_hub.mcp")


def build_mcp_server(db_path: str | None = None) -> tuple[MCPServer, OpsStorage]:
    """Create a configured MCPServer bound to SQLite storage."""
    resolved_db = db_path or os.getenv("MCP_OPS_DB_PATH", "./data/mcp_ops_hub.db")
    storage = OpsStorage(resolved_db)
    mcp = MCPServer("mcp-ops-hub")

    @mcp.tool()
    def search_runbooks(query: str, service: str | None = None, limit: int = 3) -> list[dict[str, Any]]:
        """Busca runbooks operacionais no SQLite usando BM25 e retorna passos e proprietários."""
        started = time.perf_counter()
        safe_limit = max(1, min(limit, 10))
        hits = storage.search_runbooks_bm25(query, service=service, limit=safe_limit)
        out = [h.model_dump() for h in hits]
        storage.record_audit("mcp", "mcp_tool", "search_runbooks", {"query": query, "hits": len(out)})
        log_event(logger, "mcp_tool_called", tool="search_runbooks", hits=len(out), latency_ms=int((time.perf_counter() - started) * 1000))
        return out

    @mcp.tool()
    def evaluate_escalation_policy(error_rate_pct: float, affected_users: int, message: str = "") -> dict[str, Any]:
        """Avalia deterministicamente severidade (SEV-1 a SEV-4), SLA e trava de aprovação humana."""
        decision = eval_policy_fn(error_rate_pct, affected_users, message)
        storage.record_audit("mcp", "mcp_tool", "evaluate_escalation_policy", decision.model_dump())
        log_event(logger, "mcp_tool_called", tool="evaluate_escalation_policy", severity=decision.severity)
        return decision.model_dump()

    @mcp.tool()
    def create_incident(
        service: str,
        severity: Severity,
        summary: str,
        cited_runbook_id: str | None = None,
    ) -> dict[str, Any]:
        """Cria um incidente tipado no SQLite validando existência do runbook citado e regras de aprovação."""
        payload = CreateIncidentInput(
            service=service,
            severity=severity,
            summary=summary,
            cited_runbook_id=cited_runbook_id,
        )
        requires_approval = severity in ("SEV-1", "SEV-2")
        record = storage.create_incident(payload, requires_human_approval=requires_approval)
        storage.record_audit("mcp", "mcp_tool", "create_incident", record.model_dump())
        log_event(logger, "mcp_tool_called", tool="create_incident", incident_id=record.incident_id, severity=severity)
        return record.model_dump()

    @mcp.tool()
    def list_incidents(severity: Severity | None = None, limit: int = 10) -> list[dict[str, Any]]:
        """Lista incidentes registrados no SQLite com filtro opcional de severidade."""
        safe_limit = max(1, min(limit, 50))
        items = storage.list_incidents(severity=severity, limit=safe_limit)
        return [i.model_dump() for i in items]

    @mcp.tool()
    def get_audit_trail(limit: int = 15) -> list[dict[str, Any]]:
        """Retorna a trilha imutável de auditoria das chamadas de ferramentas e decisões de triagem."""
        return storage.get_audit_trail(limit=max(1, min(limit, 100)))

    @mcp.resource("ops://policies/sla")
    def resource_sla_policies() -> str:
        """Políticas oficiais de SLA e escalonamento em JSON."""
        return json.dumps(SLA_POLICIES, indent=2, ensure_ascii=False)

    @mcp.resource("ops://metrics/summary")
    def resource_metrics_summary() -> str:
        """Resumo de contadores operacionais do SQLite."""
        return json.dumps(storage.get_metrics_summary(), indent=2, ensure_ascii=False)

    return mcp, storage


mcp_server, _default_storage = build_mcp_server()


def main() -> None:
    """Start the FastMCP server over stdio transport (compatible with Claude, Cursor, Antigravity, MCP Inspector)."""
    mcp_server.run(transport="stdio")


if __name__ == "__main__":
    main()
