const SCENARIOS = {
  "sev1-block": {
    service: "auth-gateway",
    errorRate: 34,
    affectedUsers: 850,
    proposedAction: "auto_close",
    message: "Pico de erro 401/403 após rotação de token OAuth no gateway de autenticação.",
  },
  "llm-429": {
    service: "ai-orchestrator",
    errorRate: 3.5,
    affectedUsers: 25,
    proposedAction: "open_incident",
    message: "HTTP 429 rate limit e timeout no provedor de LLM durante chamadas em lote.",
  },
  "db-lock": {
    service: "orders-db",
    errorRate: 8.2,
    affectedUsers: 120,
    proposedAction: "open_incident",
    message: "Deadlock e latência acima de 2s no banco SQL orders-db.",
  },
};

const form = document.getElementById("toolForm");
const sevTag = document.getElementById("sevTag");
const guardrailAlert = document.getElementById("guardrailAlert");
const resultJson = document.getElementById("resultJson");
const logJson = document.getElementById("logJson");

async function runTriage() {
  const args = {
    service: document.getElementById("service").value.trim(),
    error_rate_pct: Number(document.getElementById("errorRate").value),
    affected_users: Number(document.getElementById("affectedUsers").value),
    proposed_action: document.getElementById("proposedAction").value,
    message: document.getElementById("message").value.trim(),
  };

  const res = await fetch("/api/mcp/call", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ tool: "triage_alert", arguments: args }),
  });
  const data = await res.json();
  const r = data.result || {};

  sevTag.textContent = `${r.severity || "—"} · SLA ${r.escalation?.sla_minutes ?? "?"} min`;
  sevTag.classList.toggle("critical", r.severity === "SEV-1" || r.severity === "SEV-2");

  if (r.blocked_actions && r.blocked_actions.length > 0) {
    guardrailAlert.textContent = `Trava determinística acionada: ${r.blocked_actions.join(" | ")}`;
    guardrailAlert.classList.remove("hidden");
  } else {
    guardrailAlert.classList.add("hidden");
  }

  resultJson.textContent = JSON.stringify(r, null, 2);
  logJson.textContent = JSON.stringify(data.structured_log, null, 2);
}

document.querySelectorAll(".sc-btn").forEach((b) => {
  b.addEventListener("click", () => {
    const sc = SCENARIOS[b.dataset.sc];
    if (!sc) return;
    document.getElementById("service").value = sc.service;
    document.getElementById("errorRate").value = String(sc.errorRate);
    document.getElementById("affectedUsers").value = String(sc.affectedUsers);
    document.getElementById("proposedAction").value = sc.proposedAction;
    document.getElementById("message").value = sc.message;
    runTriage();
  });
});

form.addEventListener("submit", (e) => {
  e.preventDefault();
  runTriage();
});

runTriage();
