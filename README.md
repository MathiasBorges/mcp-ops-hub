# MCP Ops Hub — Servidor MCP em Python (`MCPServer` / SDK v2), Webhooks HMAC, SQLite e Evals de Agentes

![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![MCP Official SDK](https://img.shields.io/badge/Protocol-Model%20Context%20Protocol-0F766E)
![FastAPI](https://img.shields.io/badge/API-FastAPI%20%2B%20Pydantic%20v2-009688?logo=fastapi&logoColor=white)
![Cloudflare Workers](https://img.shields.io/badge/Playground-Cloudflare%20Workers-F38020?logo=cloudflare&logoColor=white)
![CI](https://github.com/MathiasBorges/mcp-ops-hub/actions/workflows/ci.yml/badge.svg)

> **Playground interativo ao vivo (Cloudflare Workers):** [https://mcp-ops-hub.mathiasbm377.workers.dev](https://mcp-ops-hub.mathiasbm377.workers.dev)

---

## 1. O que é este projeto?

O **MCP Ops Hub** é um **servidor Model Context Protocol (MCP) autoral em Python** (construído com o SDK oficial `mcp` v2 / `MCPServer`), integrado a uma **API REST + receptor de Webhooks (FastAPI)**, banco relacional **SQLite**, busca **BM25** em runbooks operacionais, **logs estruturados em JSON** e uma **suíte de evals determinísticos de regressão em `pytest`**.

Ele foi projetado para demonstrar engenharia de agentes confiáveis em produção: em vez de confiar cegamente em respostas livres de LLMs, toda decisão crítica (classificação de severidade `SEV-1` a `SEV-4`, citação de runbooks existentes no banco SQL e bloqueio de ações destrutivas) passa por **ferramentas tipadas e travas determinísticas auditáveis**.

---

## 2. Qual problema ele resolve?

- **Conectividade padronizada para agentes de IA:** expõe ferramentas e recursos operacionais via protocolo **MCP (`stdio`)** prontos para consumo por clientes MCP (Claude Desktop, Cursor, Antigravity ou MCP Inspector) sem acoplamento de código.
- **Alucinação de fontes e ações inseguras em triagem automatizada:**
  - Rejeita qualquer citação de `runbook_id` que não exista no SQLite (filtrando alucinações pós-LLM em `blocked_actions`);
  - Bloqueia deterministicamente tentativas de fechamento automático (`auto_close`) em incidentes críticos `SEV-1` e `SEV-2`, exigindo `requires_human_approval = true`.
- **Segurança e idempotência em Webhooks:** garante autenticação via assinatura **HMAC-SHA256** (`X-Signature-256`) em tempo constante e evita incidentes duplicados em retries usando `X-Idempotency-Key` persistida em SQLite.
- **Prevenção de regressões em agentes:** matriz parametrizada de evals em `pytest` verifica taxa de acerto de classificação de severidade, seleção de ferramentas, recuperação do runbook correto e eficácia dos guardrails em cada commit no CI.

---

## 3. Arquitetura do Sistema

```mermaid
flowchart LR
    C[Cliente MCP<br/>IDE / Agente / Inspector] -->|stdio JSON-RPC| MCP[FastMCP Server<br/>5 Tools · 2 Resources]
    MON[Monitoramento / Alerta] -->|POST /webhooks/alerts<br/>HMAC-SHA256 + Idempotency| API[FastAPI REST & Webhook]

    MCP --> POL[Políticas Determinísticas<br/>SLA SEV-1..SEV-4]
    MCP --> DB[(SQLite<br/>runbooks · incidents<br/>audit_events · webhooks)]
    API --> AG[Agente de Triagem<br/>Tool Calling + Guardrails]
    AG --> POL
    AG --> BM25[Busca BM25 em Runbooks]
    BM25 --> DB
    AG -->|Opcional| GEM[Gemini Interactions API<br/>gemini-4-hydrogen]
    GEM --> GR[Filtro Anti-Alucinação<br/>Valida runbook_id & bloqueia auto_close SEV-1]
    GR --> DB
    GR --> LOG[Logs Estruturados JSON]
```

---

## 4. Ferramentas e Recursos MCP Expostos

### Tools (`@mcp.tool()`)
| Ferramenta | Papel | Validação / Trava |
| :--- | :--- | :--- |
| `search_runbooks(query, service?, limit?)` | Busca runbooks no SQLite usando ranking **BM25** com boost por serviço. | Limite controlado (`1..10`) + registro em `audit_events`. |
| `evaluate_escalation_policy(error_rate_pct, affected_users, message?)` | Classifica severidade (`SEV-1`..`SEV-4`), SLA em minutos e canal de escalonamento. | 100% determinístico, imune a variação de temperatura do LLM. |
| `create_incident(service, severity, summary, cited_runbook_id?)` | Registra incidente tipado no SQLite. | Rejeita `cited_runbook_id` inexistente e força `requires_human_approval=True` para `SEV-1/SEV-2`. |
| `list_incidents(severity?, limit?)` | Consulta incidentes abertos/históricos por severidade. | Paginação segura (`1..50`). |
| `get_audit_trail(limit?)` | Retorna a trilha de auditoria das execuções de ferramentas e bloqueios. | Histórico cronológico JSON em SQLite. |

### Resources (`@mcp.resource()`)
- `ops://policies/sla` — Tabela oficial de políticas de SLA e regras de escalonamento em JSON.
- `ops://metrics/summary` — Contadores em tempo real de runbooks, incidentes, `SEV-1` ativos e eventos de auditoria.

---

## 5. Stack Tecnológica

| Camada | Tecnologias |
| :--- | :--- |
| **Servidor MCP** | Python 3.11+, SDK oficial `mcp` v2 (`MCPServer`, transporte `stdio`) |
| **API REST & Webhooks** | FastAPI, Uvicorn, Pydantic v2, HMAC-SHA256 (`hmac.compare_digest`) |
| **IA & Retrieval** | Busca BM25 sobre SQLite + Gemini Interactions API (`google-genai` >= 3.8) com fallback determinístico |
| **Banco & Observabilidade** | SQLite (schema relacional + seed sintético), logs estruturados JSON |
| **Testes, CI & Container** | `pytest` (contrato MCP + webhooks + matriz de evals), Docker, GitHub Actions |
| **Playground Edge** | Cloudflare Workers + Static Assets (simulação interativa de tool calling e guardrails) |

---

## 6. Estrutura de Pastas

```text
mcp-ops-hub/
├── .github/workflows/ci.yml        # Pipeline GitHub Actions executando pytest + evals
├── cloudflare/                     # Playground interativo na Cloudflare Workers
│   ├── public/                     # Console web para testar tools e bloqueios SEV-1
│   ├── src/worker.js               # Espelho Edge de search_runbooks, policy e triage_alert
│   └── wrangler.jsonc
├── src/mcp_ops_hub/
│   ├── schemas.py                  # Contratos Pydantic v2 (Incident, Escalation, Webhook, Triage)
│   ├── storage.py                  # SQLite + seed sintético (RB-101..RB-105) + BM25 + auditoria
│   ├── policies.py                 # Classificador determinístico SEV-1..SEV-4 e regras de SLA
│   ├── mcp_server.py               # Servidor FastMCP (5 tools + 2 resources via stdio)
│   ├── agent.py                    # Agente de triagem com tool calling, Gemini opcional e travas
│   ├── api.py                      # FastAPI REST + receptor HMAC-SHA256 (/webhooks/alerts)
│   └── logging_utils.py            # Logger estruturado em JSON
├── tests/
│   ├── test_mcp_server.py          # Testes diretos de registro e invocação de tools/resources MCP
│   ├── test_agent_evals.py         # Matriz determinística de evals + teste de alucinação de runbook
│   └── test_api_and_webhooks.py    # Testes REST, assinatura HMAC inválida/válida e idempotência
├── Dockerfile
├── pyproject.toml
├── requirements.txt
└── .env.example
```

---

## 7. Como Executar Localmente (Passo a Passo)

### Pré-requisitos
- **Python 3.11+**
- **Docker** *(opcional)*

### 7.1 Clonagem e Ambiente Virtual

**Windows (PowerShell):**
```powershell
git clone https://github.com/MathiasBorges/mcp-ops-hub.git
cd mcp-ops-hub
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e . --no-deps
Copy-Item .env.example .env
```

**Linux / macOS (Bash/Zsh):**
```bash
git clone https://github.com/MathiasBorges/mcp-ops-hub.git
cd mcp-ops-hub
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e . --no-deps
cp .env.example .env
```

### 7.2 Executar o Servidor MCP (`stdio`)
```bash
mcp-ops-server
# ou:
python -m mcp_ops_hub.mcp_server
```

Exemplo de configuração em clientes MCP (`mcp_config.json`):
```json
{
  "mcpServers": {
    "mcp-ops-hub": {
      "command": "python",
      "args": ["-m", "mcp_ops_hub.mcp_server"],
      "env": {
        "MCP_OPS_DB_PATH": "./data/mcp_ops_hub.db"
      }
    }
  }
}
```

### 7.3 Executar a API REST + Receptor de Webhooks (FastAPI)
```bash
uvicorn mcp_ops_hub.api:app --reload --port 8000
```
- Healthcheck: `http://127.0.0.1:8000/health`
- Swagger UI: `http://127.0.0.1:8000/docs`

### 7.4 Executar via Docker
```bash
docker build -t mcp-ops-hub .
docker run --rm -p 8000:8000 --env-file .env mcp-ops-hub
```

---

## 8. Como Rodar os Testes e Evals de Regressão

Toda a suíte executa **100% offline** usando SQLite temporário e mocks determinísticos:

```bash
pytest -v
```

Saída esperada:
```text
tests/test_agent_evals.py::test_eval_triage_agent_regression_matrix[auth_oauth_outage-...] PASSED
tests/test_agent_evals.py::test_eval_triage_agent_regression_matrix[sql_deadlock-...] PASSED
tests/test_agent_evals.py::test_eval_triage_agent_regression_matrix[webhook_retry_backlog-...] PASSED
tests/test_agent_evals.py::test_eval_triage_agent_regression_matrix[llm_rate_limit-...] PASSED
tests/test_agent_evals.py::test_eval_guardrail_strips_hallucinated_runbook_ids_from_llm_output PASSED
tests/test_api_and_webhooks.py::test_rest_endpoints_and_invalid_runbook_rejection PASSED
tests/test_api_and_webhooks.py::test_webhook_hmac_verification_sev1_guardrail_and_idempotency PASSED
tests/test_mcp_server.py::test_mcp_server_registers_expected_tools_and_resources PASSED
tests/test_mcp_server.py::test_mcp_tool_calls_execute_and_persist_audit_trail PASSED
```

---

## 9. Exemplos Práticos de Uso

### Chamada de Ferramenta MCP (`search_runbooks`)
```json
{
  "tool": "search_runbooks",
  "arguments": {
    "query": "429 rate limit gemini",
    "service": "ai-orchestrator",
    "limit": 2
  }
}
```

### Payload de Webhook (`POST /webhooks/alerts`)
Cabeçalhos obrigatórios:
- `X-Signature-256: sha256=<hmac_sha256_do_corpo>`
- `X-Idempotency-Key: alert-auth-001`

```json
{
  "alert_id": "AL-WH-1",
  "service": "auth-gateway",
  "message": "Outage 401/403 após expiração de token OAuth",
  "error_rate_pct": 34.0,
  "affected_users": 850,
  "proposed_action": "auto_close"
}
```

### Log Estruturado em JSON
```json
{"timestamp":"2026-12-18T15:40:12.004122+00:00","level":"INFO","logger":"mcp_ops_hub.agent","message":"triage_completed","event":"triage_completed","correlation_id":"wh_alert-au","severity":"SEV-1","tools_called":["evaluate_escalation_policy","search_runbooks","create_incident"],"blocked_actions":["auto_close_blocked_for_SEV-1_requires_human_approval"],"engine":"deterministic","latency_ms":6}
```

---

## 10. Segurança e Dados

- Todos os runbooks (`RB-101` a `RB-105`), alertas e incidentes utilizados no repositório são **100% sintéticos**.
- Nenhuma credencial, token ou chave de API é versionada; variáveis sensíveis devem ser configuradas exclusivamente via `.env` local ou secrets do ambiente de execução.
