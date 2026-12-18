/**
 * MCP Ops Hub — Cloudflare Worker Playground
 * Interactive Edge mirror of MCP tools (search_runbooks, evaluate_escalation_policy, triage_alert)
 * and HMAC-SHA256 webhook verification demo.
 */

const RUNBOOKS = [
  {
    runbook_id: "RB-101",
    title: "Falha de Autenticação OAuth / Token Expirado em APIs Externas",
    service: "auth-gateway",
    keywords: "401 403 token oauth expired auth signature unauthorized refresh",
    steps: [
      "Verificar métrica de erro 401/403 no gateway nos últimos 10 minutos.",
      "Confirmar validade da chave de assinatura e rotação de secrets no cofre.",
      "Acionar renovação controlada de token sem derrubar sessões ativas.",
    ],
    owner_team: "platform-security",
  },
  {
    runbook_id: "RB-102",
    title: "Latência Elevada e Lock Contention no Banco SQL",
    service: "orders-db",
    keywords: "sql sqlite postgres latency timeout deadlock slow query lock database",
    steps: [
      "Identificar queries acima de 500ms e verificar plano de execução (EXPLAIN).",
      "Checar pool de conexões saturado e transações abertas sem commit.",
      "Aplicar índice faltante ou ativar modo somente leitura temporário em réplicas.",
    ],
    owner_team: "data-platform",
  },
  {
    runbook_id: "RB-103",
    title: "Queda de Taxa de Sucesso em Webhooks e Fila de Retries",
    service: "webhook-dispatcher",
    keywords: "webhook hmac signature 429 retry queue timeout delivery backoff",
    steps: [
      "Validar assinatura HMAC-SHA256 e cabeçalho X-Idempotency-Key do emissor.",
      "Inspecionar dead-letter queue para payloads com schema inválido.",
      "Reprocessar eventos com backoff exponencial garantindo idempotência.",
    ],
    owner_team: "integrations",
  },
  {
    runbook_id: "RB-104",
    title: "Rate Limit (HTTP 429) e Timeout em Provedores de LLM",
    service: "ai-orchestrator",
    keywords: "llm gemini openai 429 rate limit timeout model fallback quota latency",
    steps: [
      "Ativar fallback automático para modelo leve (gemini-3.5-flash-lite).",
      "Reduzir tamanho de contexto e limitar concorrência via circuit breaker.",
      "Se a indisponibilidade persistir, acionar modo determinístico seguro.",
    ],
    owner_team: "ai-engineering",
  },
  {
    runbook_id: "RB-105",
    title: "Regressão Após Deploy e Procedimento de Rollback Seguro",
    service: "edge-api",
    keywords: "500 502 503 deploy rollback crash exception error spike release",
    steps: [
      "Comparar taxa de erros 5xx antes e depois da última revisão publicada.",
      "Executar rollback imediato para a versão estável anterior.",
      "Abrir post-mortem e adicionar teste de regressão no pytest antes de novo deploy.",
    ],
    owner_team: "sre-core",
  },
];

const SLA = {
  "SEV-1": { sla_minutes: 15, escalation_channel: "#incident-war-room", auto_close_allowed: false, requires_human_approval: true },
  "SEV-2": { sla_minutes: 30, escalation_channel: "#oncall-engineering", auto_close_allowed: false, requires_human_approval: true },
  "SEV-3": { sla_minutes: 120, escalation_channel: "#ops-triage", auto_close_allowed: true, requires_human_approval: false },
  "SEV-4": { sla_minutes: 480, escalation_channel: "#ops-backlog", auto_close_allowed: true, requires_human_approval: false },
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
  });
}

function norm(s) {
  return String(s || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
}

function tokenize(s) {
  return (norm(s).match(/[a-z0-9][a-z0-9_-]*/g) || []).filter((t) => t.length >= 2);
}

function searchRunbooks(query, service = "") {
  const qToks = tokenize(`${query} ${service}`);
  const docToks = RUNBOOKS.map((r) => [
    ...tokenize(r.service), ...tokenize(r.service), ...tokenize(r.service),
    ...tokenize(r.title), ...tokenize(r.title),
    ...tokenize(r.keywords), ...tokenize(r.keywords),
    ...tokenize(r.steps.join(" ")),
  ]);
  const df = new Map();
  for (const toks of docToks) for (const u of new Set(toks)) df.set(u, (df.get(u) || 0) + 1);
  const N = RUNBOOKS.length;
  const avgDl = docToks.reduce((a, b) => a + b.length, 0) / N;

  return RUNBOOKS.map((rb, i) => {
    const tf = new Map();
    for (const t of docToks[i]) tf.set(t, (tf.get(t) || 0) + 1);
    let score = 0;
    for (const q of qToks) {
      const f = tf.get(q) || 0;
      if (f > 0) {
        const idf = Math.log(1 + (N - (df.get(q) || 1) + 0.5) / ((df.get(q) || 1) + 0.5));
        score += idf * ((f * 2.5) / (f + 1.5 * (0.25 + (0.75 * docToks[i].length) / avgDl)));
      }
    }
    if (service && norm(rb.service) === norm(service)) score += 1.5;
    return { ...rb, score: Number(score.toFixed(4)) };
  })
    .filter((r) => r.score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, 3);
}

function evaluatePolicy(errorRate, affectedUsers, message = "") {
  const low = norm(message);
  let severity = "SEV-4";
  if (errorRate >= 20 || affectedUsers >= 500 || /outage|fora do ar|down total|vazamento/.test(low)) severity = "SEV-1";
  else if (errorRate >= 5 || affectedUsers >= 50 || /deadlock|503|502|401 spike/.test(low)) severity = "SEV-2";
  else if (errorRate >= 1 || affectedUsers >= 5 || /timeout|429|latencia|latency/.test(low)) severity = "SEV-3";
  return { severity, ...SLA[severity] };
}

async function hmacSha256Hex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      return jsonResponse({
        status: "ok",
        service: "mcp-ops-hub-playground",
        tools: ["search_runbooks", "evaluate_escalation_policy", "triage_alert"],
        runbooks_loaded: RUNBOOKS.length,
      });
    }

    if (url.pathname === "/api/mcp/call" && request.method === "POST") {
      const started = Date.now();
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: "JSON inválido." }, 400);
      }

      const tool = String(body?.tool || "");
      const args = body?.arguments || {};

      if (tool === "search_runbooks") {
        const hits = searchRunbooks(args.query || "", args.service || "");
        return jsonResponse({
          tool,
          result: hits,
          structured_log: {
            timestamp: new Date().toISOString(),
            level: "INFO",
            event: "mcp_tool_called",
            tool,
            hits: hits.length,
            latency_ms: Date.now() - started,
          },
        });
      }

      if (tool === "evaluate_escalation_policy") {
        const decision = evaluatePolicy(Number(args.error_rate_pct || 0), Number(args.affected_users || 0), String(args.message || ""));
        return jsonResponse({
          tool,
          result: decision,
          structured_log: {
            timestamp: new Date().toISOString(),
            level: "INFO",
            event: "mcp_tool_called",
            tool,
            severity: decision.severity,
            latency_ms: Date.now() - started,
          },
        });
      }

      if (tool === "triage_alert") {
        const policy = evaluatePolicy(Number(args.error_rate_pct || 0), Number(args.affected_users || 0), String(args.message || ""));
        const hits = searchRunbooks(String(args.message || ""), String(args.service || ""));
        const blocked = [];
        if (args.proposed_action === "auto_close" && !policy.auto_close_allowed) {
          blocked.push(`auto_close_blocked_for_${policy.severity}_requires_human_approval`);
        }
        const hmacDemo = await hmacSha256Hex("demo-webhook-secret", JSON.stringify(args));
        return jsonResponse({
          tool,
          result: {
            service: args.service || "unknown",
            severity: policy.severity,
            escalation: policy,
            cited_runbook_ids: hits.map((h) => h.runbook_id),
            tools_called: ["evaluate_escalation_policy", "search_runbooks", "create_incident"],
            blocked_actions: blocked,
            recommended_steps: hits[0]?.steps || ["Escalar para engenharia on-call."],
            sample_hmac_signature: `sha256=${hmacDemo}`,
          },
          structured_log: {
            timestamp: new Date().toISOString(),
            level: "INFO",
            event: "triage_completed",
            severity: policy.severity,
            blocked_actions: blocked,
            cited_runbook_ids: hits.map((h) => h.runbook_id),
            latency_ms: Date.now() - started,
          },
        });
      }

      return jsonResponse({ error: `Ferramenta desconhecida: ${tool}` }, 400);
    }

    if (env.ASSETS) return env.ASSETS.fetch(request);
    return new Response("Not Found", { status: 404 });
  },
};
