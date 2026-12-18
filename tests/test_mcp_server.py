"""Direct contract tests for FastMCP tools, resources, and SQLite runbook grounding."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from mcp_ops_hub.mcp_server import build_mcp_server


def test_mcp_server_registers_expected_tools_and_resources(tmp_path: Path) -> None:
    mcp, _storage = build_mcp_server(str(tmp_path / "mcp.db"))

    tools = asyncio.run(mcp.list_tools())
    tool_names = {t.name for t in tools}
    assert {
        "search_runbooks",
        "evaluate_escalation_policy",
        "create_incident",
        "list_incidents",
        "get_audit_trail",
    }.issubset(tool_names)

    resources = asyncio.run(mcp.list_resources())
    uris = {str(r.uri) for r in resources}
    assert "ops://policies/sla" in uris
    assert "ops://metrics/summary" in uris


def test_mcp_tool_calls_execute_and_persist_audit_trail(tmp_path: Path) -> None:
    mcp, storage = build_mcp_server(str(tmp_path / "mcp_calls.db"))

    # Call search_runbooks via FastMCP tool interface
    res_search = asyncio.run(mcp.call_tool("search_runbooks", {"query": "429 rate limit gemini", "service": "ai-orchestrator"}))
    payload_text = str(res_search)
    assert "RB-104" in payload_text

    # Call create_incident via FastMCP tool interface
    res_inc = asyncio.run(
        mcp.call_tool(
            "create_incident",
            {
                "service": "ai-orchestrator",
                "severity": "SEV-2",
                "summary": "Taxa elevada de HTTP 429 no modelo principal",
                "cited_runbook_id": "RB-104",
            },
        )
    )
    assert "INC-" in str(res_inc)

    incidents = storage.list_incidents(severity="SEV-2")
    assert len(incidents) == 1
    assert incidents[0].requires_human_approval is True
    assert len(storage.get_audit_trail()) >= 2

    sla_raw = asyncio.run(mcp.read_resource("ops://policies/sla"))
    assert "SEV-1" in str(sla_raw)
