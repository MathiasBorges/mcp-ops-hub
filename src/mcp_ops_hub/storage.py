"""SQLite store seeded with synthetic operational runbooks, incidents, audit trail, and idempotency."""

from __future__ import annotations

import json
import math
import re
import sqlite3
import unicodedata
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mcp_ops_hub.schemas import CreateIncidentInput, IncidentRecord, RunbookHit

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS runbooks (
    runbook_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    service TEXT NOT NULL,
    keywords TEXT NOT NULL,
    steps_json TEXT NOT NULL,
    owner_team TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    service TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    summary TEXT NOT NULL,
    cited_runbook_id TEXT,
    requires_human_approval INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    correlation_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    details_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    idempotency_key TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    result_json TEXT NOT NULL,
    received_at TEXT NOT NULL
);
"""

SYNTHETIC_RUNBOOKS: list[dict[str, Any]] = [
    {
        "runbook_id": "RB-101",
        "title": "Falha de Autenticação OAuth / Token Expirado em APIs Externas",
        "service": "auth-gateway",
        "keywords": "401 403 token oauth expired auth signature unauthorized refresh",
        "steps": [
            "Verificar métrica de erro 401/403 no gateway nos últimos 10 minutos.",
            "Confirmar validade da chave de assinatura e rotação de secrets no cofre.",
            "Acionar renovação controlada de token sem derrubar sessões ativas.",
        ],
        "owner_team": "platform-security",
    },
    {
        "runbook_id": "RB-102",
        "title": "Latência Elevada e Lock Contention no Banco SQL",
        "service": "orders-db",
        "keywords": "sql sqlite postgres latency timeout deadlock slow query lock database",
        "steps": [
            "Identificar queries acima de 500ms e verificar plano de execução (EXPLAIN).",
            "Checar pool de conexões saturado e transações abertas sem commit.",
            "Aplicar índice faltante ou ativar modo somente leitura temporário em réplicas.",
        ],
        "owner_team": "data-platform",
    },
    {
        "runbook_id": "RB-103",
        "title": "Queda de Taxa de Sucesso em Webhooks e Fila de Retries",
        "service": "webhook-dispatcher",
        "keywords": "webhook hmac signature 429 retry queue timeout delivery backoff",
        "steps": [
            "Validar assinatura HMAC-SHA256 e cabeçalho X-Idempotency-Key do emissor.",
            "Inspecionar dead-letter queue para payloads com schema inválido.",
            "Reprocessar eventos com backoff exponencial garantindo idempotência.",
        ],
        "owner_team": "integrations",
    },
    {
        "runbook_id": "RB-104",
        "title": "Rate Limit (HTTP 429) e Timeout em Provedores de LLM",
        "service": "ai-orchestrator",
        "keywords": "llm gemini openai 429 rate limit timeout model fallback quota latency",
        "steps": [
            "Ativar fallback automático para modelo leve (ex.: gemini-3.5-flash-lite).",
            "Reduzir tamanho de contexto e limitar concorrência via circuit breaker.",
            "Se a indisponibilidade persistir, acionar modo determinístico seguro.",
        ],
        "owner_team": "ai-engineering",
    },
    {
        "runbook_id": "RB-105",
        "title": "Regressão Após Deploy e Procedimento de Rollback Seguro",
        "service": "edge-api",
        "keywords": "500 502 503 deploy rollback crash exception error spike release",
        "steps": [
            "Comparar taxa de erros 5xx antes e depois da última revisão publicada.",
            "Executar rollback imediato para a versão estável anterior.",
            "Abrir post-mortem e adicionar teste de regressão no pytest antes de novo deploy.",
        ],
        "owner_team": "sre-core",
    },
]


def _normalize(text: str) -> str:
    decomposed = unicodedata.normalize("NFD", text or "")
    return "".join(c for c in decomposed if unicodedata.category(c) != "Mn").lower()


def _tokenize(text: str) -> list[str]:
    return [t for t in re.findall(r"[a-z0-9][a-z0-9_-]*", _normalize(text)) if len(t) >= 2]


class OpsStorage:
    """SQLite repository for MCP Ops Hub with deterministic synthetic seeding."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)
            for rb in SYNTHETIC_RUNBOOKS:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO runbooks (runbook_id, title, service, keywords, steps_json, owner_team)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rb["runbook_id"],
                        rb["title"],
                        rb["service"],
                        rb["keywords"],
                        json.dumps(rb["steps"], ensure_ascii=False),
                        rb["owner_team"],
                    ),
                )

    def get_runbook_ids(self) -> set[str]:
        with self._connect() as conn:
            rows = conn.execute("SELECT runbook_id FROM runbooks").fetchall()
        return {str(r["runbook_id"]) for r in rows}

    def search_runbooks_bm25(self, query: str, *, service: str | None = None, limit: int = 3) -> list[RunbookHit]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM runbooks").fetchall()
        docs = [dict(r) for r in rows]
        if not docs:
            return []

        q_tokens = _tokenize(f"{query} {service or ''}")
        doc_tokens: list[list[str]] = []
        df: Counter[str] = Counter()
        for doc in docs:
            toks = (
                _tokenize(doc["service"]) * 3
                + _tokenize(doc["title"]) * 2
                + _tokenize(doc["keywords"]) * 2
                + _tokenize(" ".join(json.loads(doc["steps_json"])))
            )
            doc_tokens.append(toks)
            for u in set(toks):
                df[u] += 1

        n_docs = len(docs)
        avg_dl = sum(len(d) for d in doc_tokens) / max(n_docs, 1)
        k1, b = 1.5, 0.75

        scored: list[RunbookHit] = []
        for idx, doc in enumerate(docs):
            tf = Counter(doc_tokens[idx])
            dl = len(doc_tokens[idx]) or 1
            score = 0.0
            for qtok in q_tokens:
                freq = tf.get(qtok, 0)
                if freq > 0:
                    doc_f = df.get(qtok, 1)
                    idf = math.log(1.0 + (n_docs - doc_f + 0.5) / (doc_f + 0.5))
                    denom = freq + k1 * (1.0 - b + b * (dl / max(avg_dl, 1.0)))
                    score += idf * ((freq * (k1 + 1.0)) / denom)
            if service and _normalize(doc["service"]) == _normalize(service):
                score += 1.5
            if score > 0:
                scored.append(
                    RunbookHit(
                        runbook_id=doc["runbook_id"],
                        title=doc["title"],
                        service=doc["service"],
                        score=round(score, 4),
                        steps=json.loads(doc["steps_json"]),
                        owner_team=doc["owner_team"],
                    )
                )

        scored.sort(key=lambda h: (-h.score, h.runbook_id))
        return scored[:limit]

    def create_incident(self, payload: CreateIncidentInput, *, requires_human_approval: bool) -> IncidentRecord:
        if payload.cited_runbook_id and payload.cited_runbook_id not in self.get_runbook_ids():
            raise ValueError(f"runbook_id inexistente: {payload.cited_runbook_id}")
        inc_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
        now = datetime.now(timezone.utc).isoformat()
        record = IncidentRecord(
            incident_id=inc_id,
            service=payload.service,
            severity=payload.severity,
            status="open",
            summary=payload.summary,
            cited_runbook_id=payload.cited_runbook_id,
            requires_human_approval=requires_human_approval,
            created_at=now,
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO incidents
                (incident_id, service, severity, status, summary, cited_runbook_id, requires_human_approval, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.incident_id,
                    record.service,
                    record.severity,
                    record.status,
                    record.summary,
                    record.cited_runbook_id,
                    1 if record.requires_human_approval else 0,
                    record.created_at,
                ),
            )
        return record

    def list_incidents(self, *, severity: str | None = None, limit: int = 20) -> list[IncidentRecord]:
        with self._connect() as conn:
            if severity:
                rows = conn.execute(
                    "SELECT * FROM incidents WHERE severity = ? ORDER BY created_at DESC LIMIT ?",
                    (severity, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM incidents ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [
            IncidentRecord(
                incident_id=r["incident_id"],
                service=r["service"],
                severity=r["severity"],
                status=r["status"],
                summary=r["summary"],
                cited_runbook_id=r["cited_runbook_id"],
                requires_human_approval=bool(r["requires_human_approval"]),
                created_at=r["created_at"],
            )
            for r in rows
        ]

    def record_audit(self, correlation_id: str, actor: str, action: str, details: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_events (correlation_id, actor, action, details_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (correlation_id, actor, action, json.dumps(details, ensure_ascii=False), datetime.now(timezone.utc).isoformat()),
            )

    def get_audit_trail(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, correlation_id, actor, action, details_json, created_at FROM audit_events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "id": r["id"],
                "correlation_id": r["correlation_id"],
                "actor": r["actor"],
                "action": r["action"],
                "details": json.loads(r["details_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def get_metrics_summary(self) -> dict[str, Any]:
        with self._connect() as conn:
            total_rb = conn.execute("SELECT COUNT(*) FROM runbooks").fetchone()[0]
            total_inc = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            sev1 = conn.execute("SELECT COUNT(*) FROM incidents WHERE severity = 'SEV-1'").fetchone()[0]
            audits = conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
        return {
            "total_runbooks": total_rb,
            "total_incidents": total_inc,
            "sev1_incidents": sev1,
            "audit_events": audits,
        }

    def get_webhook_result(self, idempotency_key: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT result_json FROM webhook_deliveries WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
        return json.loads(row["result_json"]) if row else None

    def save_webhook_result(self, idempotency_key: str, alert_id: str, result: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO webhook_deliveries (idempotency_key, alert_id, result_json, received_at)
                VALUES (?, ?, ?, ?)
                """,
                (idempotency_key, alert_id, json.dumps(result, ensure_ascii=False), datetime.now(timezone.utc).isoformat()),
            )
