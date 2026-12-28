const ARCH_STEPS = [
  {
    step: 0,
    label: "Overview",
    title: "Full 5-Worker Post-Quantum A2A + agent-license Topology",
    endpoint: "All 5 Cloudflare Workers · TLS 1.3 X25519MLKEM768",
    crypto: "MLDSA65-Ed25519 default (164 B FIPS 204 PQH-SEED per Worker)",
    invariants: "Isolated Worker secrets · Service Bindings transport · External agent-license PEP",
    summary:
      "Click any numbered step (1–10) or any Worker node in the diagram to trace how a user request crosses from acme.internal to partner-research.external, returns to Executor, bridges to an agent-license+jwt, and clears the external a2a-tool-checkpoint Worker.",
    nodes: ["user", "broker", "do", "d1", "orchestrator", "researcher", "executor", "checkpoint"],
    adrIdx: 0,
    adrId: "ADR-001",
  },
  {
    step: 1,
    label: "1. Root Grant",
    title: "Step 1 · User Root Grant & Orchestrator Trigger",
    endpoint: "POST /oauth/root-grant → POST orchestrator/a2a/start-chain",
    crypto: "MLDSA65-Ed25519 JWT (~5.6 KB) bound to Orchestrator cnf.jkt",
    invariants: "hop=0 · txn root created · Orchestrator JWKS discovered from /.well-known/jwks.json",
    summary:
      "Broker verifies Orchestrator's enrolled hybrid PQ key, allocates a status_list index in BrokerCoordinatorDO, and issues a short-lived root grant anchored to sub=user:alice and txn.",
    nodes: ["user", "broker", "orchestrator"],
    adrIdx: 1,
    adrId: "ADR-002",
  },
  {
    step: 2,
    label: "2. Exchange H1",
    title: "Step 2 · RFC 8693 Token Exchange (Orchestrator → Partner Researcher)",
    endpoint: "POST /oauth/token (grant_type=urn:ietf:params:oauth:grant-type:token-exchange)",
    crypto: "Caller authenticated by MLDSA65-Ed25519 DPoP proof · Atomic DO jti check",
    invariants: "aud==orchestrator · monotonic scope attenuation · forbid external writes · hybrid_pq tier",
    summary:
      "Orchestrator exchanges its root grant for a target-specific token scoped strictly to aud=researcher with narrowed scopes (docs.read, report.summarize) and act=[orchestrator].",
    nodes: ["orchestrator", "broker", "do"],
    adrIdx: 5,
    adrId: "ADR-006",
  },
  {
    step: 3,
    label: "3. Call Researcher",
    title: "Step 3 · Cross-Domain A2A Call (acme.internal → partner-research.external)",
    endpoint: "POST https://a2a-agent-researcher.thebes-labs.workers.dev/a2a/task",
    crypto: "Authorization: DPoP (~5.7 KB) + DPoP proof (~8.5 KB inline / ~5.0 KB kid_jku)",
    invariants: "cnf.jkt matches DPoP key · htm/htu/ath exact match · fail-closed dual Ed25519 + ML-DSA-65 verify",
    summary:
      "Orchestrator signs a fresh single-use DPoP proof binding method, canonical URL, and SHA-256(access_token) and invokes Partner Researcher across trust domains.",
    nodes: ["orchestrator", "researcher"],
    adrIdx: 2,
    adrId: "ADR-003",
  },
  {
    step: 4,
    label: "4. Status List",
    title: "Step 4 · Local Signed Token Status List & Atomic Replay Check",
    endpoint: "GET /statuslist (statuslist+jwt) + POST /api/dpop/check-replay",
    crypto: "MLDSA65-Ed25519 signed deflate-compressed bitstring (draft-ietf-oauth-status-list)",
    invariants: "DPoP jti single-use in BrokerCoordinatorDO · status_list bit[idx] == 0",
    summary:
      "Partner Researcher verifies revocation locally against the broker's signed Token Status List (low latency) while rejecting replayed DPoP proofs atomically via BrokerCoordinatorDO.",
    nodes: ["researcher", "broker", "do"],
    adrIdx: 6,
    adrId: "ADR-007",
  },
  {
    step: 5,
    label: "5. Exchange H2",
    title: "Step 5 · RFC 8693 Token Exchange (Partner Researcher → Executor)",
    endpoint: "POST /oauth/token (subject_token=hop1, aud=executor, scope=report.summarize)",
    crypto: "MLDSA65-Ed25519 DPoP by Partner Researcher · Re-bound cnf.jkt = researcher",
    invariants: "Acyclic act=[researcher → orchestrator] · hop=2 <= max_depth(3) · exp <= parent.exp",
    summary:
      "Partner Researcher cannot forward Orchestrator's token. It must exchange hop-1 at the Broker, which narrows scope further to report.summarize on reports:q4 and blocks cycles or write escalation.",
    nodes: ["researcher", "broker", "do"],
    adrIdx: 1,
    adrId: "ADR-002",
  },
  {
    step: 6,
    label: "6. Call Executor",
    title: "Step 6 · High-Privilege A2A Execution (Partner Researcher → Executor)",
    endpoint: "POST https://a2a-agent-executor.thebes-labs.workers.dev/a2a/execute",
    crypto: "MLDSA65-Ed25519 Access Token + DPoP proof bound to Partner Researcher key",
    invariants: "aud==executor · required scope report.summarize · min_crypto_tier=hybrid_pq",
    summary:
      "Partner Researcher invokes Executor with the narrowed hop-2 token and a fresh DPoP proof. Any attempt by Orchestrator to reuse hop-1 here fails with audience_mismatch.",
    nodes: ["researcher", "executor"],
    adrIdx: 3,
    adrId: "ADR-004",
  },
  {
    step: 7,
    label: "7. Sync Introspect",
    title: "Step 7 · Zero-Window Synchronous Introspection (Kill Switch Guard)",
    endpoint: "POST /oauth/introspect → BrokerCoordinatorDO.introspectToken(jti)",
    crypto: "Linearizable SQLite check inside BrokerCoordinatorDO",
    invariants: "Instant txn cascade revocation check (0ms cache window before privileged action)",
    summary:
      "Unlike Partner Researcher's cached Status List, high-privilege Executor queries /oauth/introspect synchronously so an operator txn kill switch blocks execution immediately.",
    nodes: ["executor", "broker", "do"],
    adrIdx: 6,
    adrId: "ADR-007",
  },
  {
    step: 8,
    label: "8. Audit Chain",
    title: "Step 8 · Linearized SHA-256 Hash Chain & Hybrid PQ Audit Checkpoint",
    endpoint: "BrokerCoordinatorDO.reserveAuditSlot → D1 audit_events + audit_checkpoints",
    crypto: "entry_hash = SHA-256(prev_hash | canonical_json) + MLDSA65-Ed25519 checkpoint JWT",
    invariants: "Monotonic seq · Tamper-evident chain replayable live via GET /api/audit/verify",
    summary:
      "Every grant, exchange, peer decision, replay catch, and revocation is sequenced atomically in BrokerCoordinatorDO, stored in D1, and signed with a post-quantum checkpoint.",
    nodes: ["broker", "do", "d1"],
    adrIdx: 7,
    adrId: "ADR-008",
  },
  {
    step: 9,
    label: "9. License Bridge",
    title: "Step 9 · A2A → agent-license Bridge (POST /v1/licenses/bridge)",
    endpoint: "Executor → Broker POST /v1/licenses/bridge (DPoP authenticated)",
    crypto: "Issues MLDSA65-Ed25519 agent-license+jwt (urn:agent-license:tool)",
    invariants: "a2a.aud==executor · tool actions subset of A2A scope · preserves txn, act chain & req_hash",
    summary:
      "Executor cannot mint its own tool license. It presents its verified Hop-2 A2A token and DPoP proof to the Broker, which mints a narrowed agent-license+jwt targeting a2a-tool-checkpoint.",
    nodes: ["executor", "broker", "do"],
    adrIdx: 8,
    adrId: "ADR-009",
  },
  {
    step: 10,
    label: "10. Tool Checkpoint",
    title: "Step 10 · External agent-license Checkpoint & OpenID AuthZEN 1.0",
    endpoint: "Executor → a2a-tool-checkpoint POST /v1/invoke (5th Isolated Worker)",
    crypto: "Agent-License + Executor-signed Agent-Justification (MLDSA65-Ed25519)",
    invariants: "7 spec checks · justification.jti replay · atomic DO budget · AuthZEN permit-bound-call",
    summary:
      "Checked strictly outside Executor: a2a-tool-checkpoint verifies license, justification, mandate basis/goal, atomic max_calls budget, and AuthZEN mandate policy before running the terminal tool.",
    nodes: ["executor", "checkpoint", "do"],
    adrIdx: 8,
    adrId: "ADR-009",
  },
];

const ATTACK_SCENARIOS = [
  {
    id: "confused_deputy",
    title: "1. Confused Deputy (Audience Forwarding)",
    expected: "audience_mismatch (403)",
    desc: "Orchestrator obtains a valid MLDSA65-Ed25519 token scoped strictly to Partner Researcher, then forwards it directly to Executor.",
  },
  {
    id: "stolen_token_wrong_dpop",
    title: "2. Stolen Token + Rogue Key (cnf.jkt)",
    expected: "dpop_jkt_mismatch (401)",
    desc: "A rogue caller steals Orchestrator's valid access token and signs a DPoP proof with its own ephemeral MLDSA65-Ed25519 keypair.",
  },
  {
    id: "dpop_replay",
    title: "3. DPoP Proof Replay (Atomic DO Guard)",
    expected: "dpop_replay_detected (401)",
    desc: "Orchestrator sends the exact same signed DPoP proof jti twice to Partner Researcher; BrokerCoordinatorDO rejects the second call atomically.",
  },
  {
    id: "scope_widening_external_write",
    title: "4. Scope Widening & External Write",
    expected: "scope_widening_denied (403)",
    desc: "External Partner Researcher attempts an RFC 8693 exchange requesting records.write beyond its granted read/summarize scope ceiling.",
  },
  {
    id: "delegation_cycle",
    title: "5. Delegation Cycle (A → B → A)",
    expected: "delegation_cycle_denied (403)",
    desc: "Partner Researcher tries to exchange its hop-1 token back toward Orchestrator, creating a cycle in the RFC 8693 act chain.",
  },
  {
    id: "mid_chain_revocation",
    title: "6. Mid-Chain txn Cascade Kill Switch",
    expected: "token_revoked (401) + Status List bit=1",
    desc: "Mints a valid unexpired hop-2 token for Executor, revokes the root txn via POST /oauth/revoke, and verifies instant rejection + Status List flip.",
  },
  {
    id: "pq_strip_and_downgrade",
    title: "7. Hybrid PQ Strip + EdDSA Downgrade",
    expected: "hybrid_signature_invalid + crypto_downgrade_denied",
    desc: "(A) Corrupts 1 byte in the ML-DSA-65 half leaving Ed25519 intact; (B) Attempts an EdDSA-only exchange against hybrid_pq domains.",
  },
  {
    id: "mandate_basis_mismatch",
    title: "8. agent-license Mandate Basis Lie",
    expected: "justification_mismatch (403)",
    desc: "Executor bridges a valid user_goal license from the A2A chain, then signs an Agent-Justification falsely claiming basis=user_request.",
  },
  {
    id: "agent_initiated_write_and_budget",
    title: "9. agent_initiated Write + Budget Cap",
    expected: "forbid-agent-initiated-writes + budget_exceeded (403)",
    desc: "(A) agent_initiated attempts a write verb (reports.write) blocked by AuthZEN; (B) Exceeds max_calls=1 license budget caught atomically in DO.",
  },
];

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function fetchJson(url, init = {}, timeoutMs = 20000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let res;
  try {
    res = await fetch(url, { ...init, signal: controller.signal });
  } catch (err) {
    if (err && err.name === "AbortError") {
      throw new Error(`Request to ${url} timed out after ${Math.round(timeoutMs / 1000)}s.`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
  const text = await res.text();
  let data;
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    throw new Error(`Unexpected non-JSON response (HTTP ${res.status}) from ${url}.`);
  }
  return { res, data };
}

function renderMarkdown(md) {
  const lines = md.split("\n");
  let html = "";
  let inList = false;
  let inTable = false;
  let inCode = false;
  let codeBuf = [];

  const fmtInline = (t) =>
    escapeHtml(t)
      .replace(/`([^`]+)`/g, "<code>$1</code>")
      .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
      .replace(/\*([^*]+)\*/g, "<em>$1</em>");

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.startsWith("```")) {
      if (inCode) {
        html += `<pre><code>${escapeHtml(codeBuf.join("\n"))}</code></pre>`;
        codeBuf = [];
        inCode = false;
      } else {
        inCode = true;
      }
      continue;
    }
    if (inCode) {
      codeBuf.push(line);
      continue;
    }

    if (line.trim().startsWith("|")) {
      const cells = line
        .trim()
        .replace(/^\||\|$/g, "")
        .split("|")
        .map((c) => c.trim());
      if (cells.every((c) => /^:?-+:?$/.test(c))) continue;
      if (!inTable) {
        html +=
          "<table><thead><tr>" +
          cells.map((c) => `<th>${fmtInline(c)}</th>`).join("") +
          "</tr></thead><tbody>";
        inTable = true;
      } else {
        html += "<tr>" + cells.map((c) => `<td>${fmtInline(c)}</td>`).join("") + "</tr>";
      }
      continue;
    } else if (inTable) {
      html += "</tbody></table>";
      inTable = false;
    }

    if (/^[-*]\s+/.test(line) || /^\d+\.\s+/.test(line)) {
      if (!inList) {
        html += "<ul>";
        inList = true;
      }
      html += `<li>${fmtInline(line.replace(/^([-*]|\d+\.)\s+/, ""))}</li>`;
      continue;
    } else if (inList) {
      html += "</ul>";
      inList = false;
    }

    if (line.startsWith("### ")) html += `<h3>${fmtInline(line.slice(4))}</h3>`;
    else if (line.startsWith("## ")) html += `<h2>${fmtInline(line.slice(3))}</h2>`;
    else if (line.startsWith("# ")) html += `<h1>${fmtInline(line.slice(2))}</h1>`;
    else if (line.trim()) html += `<p>${fmtInline(line)}</p>`;
  }
  if (inList) html += "</ul>";
  if (inTable) html += "</tbody></table>";
  return html;
}

const VALID_TABS = new Set(["flow", "arch", "attacks", "pq", "audit", "adrs"]);

function activateTab(tab, opts = {}) {
  const safeTab = VALID_TABS.has(tab) ? tab : "flow";
  document.querySelectorAll(".tab-pill").forEach((b) => {
    const isTarget = b.dataset.tab === safeTab;
    b.classList.toggle("active", isTarget);
    b.setAttribute("aria-selected", String(isTarget));
  });
  document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
  const panel = document.getElementById(`tab-${safeTab}`);
  if (panel) panel.classList.add("active");

  if (opts.updateHash !== false) {
    const nextHash =
      safeTab === "adrs" && typeof opts.adrSlug === "string"
        ? `#adrs/${opts.adrSlug}`
        : `#${safeTab}`;
    if (window.location.hash !== nextHash) {
      history.replaceState(null, "", nextHash);
    }
  }

  if (safeTab === "audit") loadAudit();
  if (safeTab === "adrs") loadAdrs(opts.adrIdx ?? 0, { updateHash: opts.updateHash });
}

// Tab navigation (Linear pill tab lift)
document.querySelectorAll(".tab-pill").forEach((btn) => {
  btn.addEventListener("click", () => activateTab(btn.dataset.tab));
});

const chainConfig = {
  alg: "MLDSA65-Ed25519",
  dpop_mode: "inline_jwk",
  mandate_type: "user_goal",
};

function setSegValue(segKey, value) {
  chainConfig[segKey] = value;
  const group = document.querySelector(`.segmented[data-seg="${segKey}"]`);
  if (!group) return;
  group.querySelectorAll(".seg-btn").forEach((b) => {
    const isActive = b.dataset.value === value;
    b.classList.toggle("active", isActive);
    b.setAttribute("aria-checked", String(isActive));
  });
}

document.querySelectorAll(".segmented[data-seg]").forEach((group) => {
  const key = group.dataset.seg;
  group.querySelectorAll(".seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => setSegValue(key, btn.dataset.value));
  });
});

document.querySelectorAll(".preset-btn[data-preset]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const p = btn.dataset.preset;
    if (p === "default") {
      setSegValue("alg", "MLDSA65-Ed25519");
      setSegValue("dpop_mode", "inline_jwk");
      setSegValue("mandate_type", "user_goal");
    } else if (p === "kid_jku") {
      setSegValue("alg", "MLDSA65-Ed25519");
      setSegValue("dpop_mode", "kid_jku");
      setSegValue("mandate_type", "user_goal");
    } else if (p === "downgrade") {
      setSegValue("alg", "EdDSA");
      setSegValue("dpop_mode", "inline_jwk");
      setSegValue("mandate_type", "user_goal");
    } else if (p === "direct") {
      setSegValue("alg", "MLDSA65-Ed25519");
      setSegValue("dpop_mode", "inline_jwk");
      setSegValue("mandate_type", "direct_request");
    }
    document.getElementById("btn-run-chain").click();
  });
});

let latestOverviewData = null;
let selectedWorkerKey = null;

function renderWorkerInspector(workerKey) {
  const panel = document.getElementById("worker-inspector");
  const grid = document.getElementById("topology-grid");

  if (!workerKey || !latestOverviewData) {
    selectedWorkerKey = null;
    panel.hidden = true;
    panel.innerHTML = "";
    grid.querySelectorAll(".node-card").forEach((el) => {
      el.classList.remove("is-selected");
      el.setAttribute("aria-pressed", "false");
    });
    return;
  }

  selectedWorkerKey = workerKey;
  grid.querySelectorAll(".node-card").forEach((el) => {
    const isHit = el.dataset.worker === workerKey;
    el.classList.toggle("is-selected", isHit);
    el.setAttribute("aria-pressed", String(isHit));
  });

  const data = latestOverviewData;
  let title = "";
  let subtitle = "";
  let archStep = 0;
  let metrics = [];
  let links = [];

  if (workerKey === "broker") {
    title = "a2a-broker";
    subtitle = "Authority Worker · BrokerCoordinatorDO + D1";
    archStep = 5;
    metrics = [
      ["Origin", data.broker.origin],
      ["Primary Key (kid)", data.broker.primary_kid || "n/a"],
      ["Transport PQ", data.broker.transport_pq],
    ];
    links = [
      ["/.well-known/openid-configuration", `${data.broker.origin}/.well-known/openid-configuration`],
      ["/.well-known/jwks.json", `${data.broker.origin}/.well-known/jwks.json`],
      ["/statuslist", `${data.broker.origin}/statuslist`],
      ["/health", `${data.broker.origin}/health`],
    ];
  } else if (workerKey === "checkpoint") {
    const cp = data.checkpoint || {};
    title = "Tool Checkpoint (a2a-tool-checkpoint)";
    subtitle = "External agent-license/v1+pq Policy Enforcement Point";
    archStep = 10;
    const policies = cp.authzen_configuration?.policies || [];
    metrics = [
      ["Origin", cp.origin || "n/a"],
      ["AuthZEN PDP", cp.authzen_configuration?.access_evaluation_endpoint || "n/a"],
      ["Mandate Policies", policies.join(", ") || "3 rules"],
    ];
    if (cp.origin) {
      links = [
        ["/.well-known/authzen-configuration", `${cp.origin}/.well-known/authzen-configuration`],
        ["/health", `${cp.origin}/health`],
      ];
    }
  } else {
    const ag = (data.agents || []).find((a) => a.role === workerKey || a.id === workerKey);
    if (!ag) {
      renderWorkerInspector(null);
      return;
    }
    title = ag.name;
    subtitle = ag.id;
    archStep = ag.role === "orchestrator" ? 2 : ag.role === "researcher" ? 3 : 6;
    const pinnedKey = ag.primary_kid || ag.primary_jkt || "n/a";
    metrics = [
      ["Origin", ag.origin],
      ["Pinned Key (kid / jkt)", pinnedKey],
      ["Algorithms", (ag.supported_algs || []).join(", ") || "n/a"],
    ];
    links = [
      ["/.well-known/agent-card.json", `${ag.origin}/.well-known/agent-card.json`],
      ["/.well-known/jwks.json", `${ag.origin}/.well-known/jwks.json`],
    ];
  }

  panel.hidden = false;
  panel.innerHTML = `
    <div class="trace-head">
      <div>
        <span class="trace-title">${escapeHtml(title)}</span>
        <div class="decision-plain">${escapeHtml(subtitle)}</div>
      </div>
      <div class="btn-group">
        <button type="button" class="btn-secondary btn-compact" id="btn-inspector-arch">View in Architecture &rarr;</button>
        <button type="button" class="btn-secondary btn-compact" id="btn-inspector-close">Close</button>
      </div>
    </div>
    <div class="metrics-grid">
      ${metrics
        .map(
          ([label, val]) =>
            `<div class="metric-cell"><span>${escapeHtml(label)}</span><strong title="${escapeHtml(val)}">${escapeHtml(val)}</strong></div>`
        )
        .join("")}
    </div>
    <div class="inspector-links">
      ${links
        .map(
          ([label, href]) =>
            `<a href="${escapeHtml(href)}" target="_blank" rel="noreferrer">${escapeHtml(label)} &#8599;</a>`
        )
        .join("")}
    </div>
  `;

  document.getElementById("btn-inspector-close").addEventListener("click", () => renderWorkerInspector(null));
  document.getElementById("btn-inspector-arch").addEventListener("click", () => {
    activateTab("arch");
    renderArchStep(archStep);
  });
}

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && selectedWorkerKey) {
    renderWorkerInspector(null);
  }
});

async function loadOverview(refresh = false) {
  const pill = document.getElementById("broker-health-pill");
  const grid = document.getElementById("topology-grid");
  try {
    const { data } = await fetchJson(`/api/overview${refresh ? "?refresh=1" : ""}`);
    latestOverviewData = data;
    const onlineCount = data.agents.filter((a) => a.online).length;
    const cpOnline = data.checkpoint?.online === true;
    const totalOnline = 1 + onlineCount + (cpOnline ? 1 : 0);
    pill.className = totalOnline === 5 ? "status-badge" : "status-badge status-exception";
    pill.innerHTML = `
      <span class="status-dot ${totalOnline === 5 ? "ok" : "deny"}"></span>
      <span>${totalOnline}/5 online</span>
    `;

    const brokerCard = `
      <button type="button" class="node-card" data-worker="broker" aria-pressed="false">
        <div class="node-head">
          <span class="node-name">a2a-broker</span>
          <span class="decision-plain">#${data.broker.stats.audit_seq}</span>
        </div>
        <div class="node-primary">Authority</div>
        <div class="node-secondary">${data.broker.stats.total_tokens} tokens &middot; ${data.broker.stats.revoked_tokens} revoked</div>
      </button>
    `;

    const roleOrder = { orchestrator: 0, researcher: 1, executor: 2 };
    const orderedAgents = [...(data.agents || [])].sort(
      (a, b) => (roleOrder[a.role] ?? 99) - (roleOrder[b.role] ?? 99)
    );

    const peerCards = orderedAgents
      .map(
        (ag) => `
      <button type="button" class="node-card" data-worker="${escapeHtml(ag.role)}" aria-pressed="false">
        <div class="node-head">
          <span class="node-name">${escapeHtml(ag.name)}</span>
          ${ag.online ? "" : `<span class="status-badge status-exception">Offline</span>`}
        </div>
        <div class="node-primary ${ag.trustDomain.includes("external") ? "accent-value" : ""}" title="${escapeHtml(ag.trustDomain)}">${escapeHtml(ag.trustDomain)}</div>
        <div class="node-secondary">${escapeHtml(ag.revocationMode)}</div>
      </button>
    `
      )
      .join("");

    const cpCard = `
      <button type="button" class="node-card" data-worker="checkpoint" aria-pressed="false">
        <div class="node-head">
          <span class="node-name">Tool Checkpoint</span>
          ${cpOnline ? "" : `<span class="status-badge status-exception">Offline</span>`}
        </div>
        <div class="node-primary" title="agent-license/v1+pq">agent-license/v1+pq</div>
        <div class="node-secondary">AuthZEN 1.0</div>
      </button>
    `;

    grid.setAttribute("aria-busy", "false");
    grid.innerHTML = brokerCard + peerCards + cpCard;

    grid.querySelectorAll(".node-card[data-worker]").forEach((card) => {
      card.addEventListener("click", () => {
        const key = card.dataset.worker;
        renderWorkerInspector(selectedWorkerKey === key ? null : key);
      });
    });

    if (selectedWorkerKey) {
      renderWorkerInspector(selectedWorkerKey);
    }
  } catch (err) {
    pill.className = "status-badge status-exception";
    pill.innerHTML = `<span class="status-dot deny"></span><span>Overview error</span>`;
    grid.setAttribute("aria-busy", "false");
    grid.innerHTML = `<div class="feature-card">Failed to load overview: ${escapeHtml(err.message)}</div>`;
  }
}

document.getElementById("btn-refresh-overview").addEventListener("click", () => loadOverview(true));

document.getElementById("btn-run-chain").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  const out = document.getElementById("chain-output");
  btn.disabled = true;
  out.innerHTML = `
    <div class="skeleton skeleton-hop"></div>
    <div class="skeleton skeleton-hop"></div>
    <div class="skeleton skeleton-hop"></div>
  `;

  try {
    const { data } = await fetchJson("/api/demo/run-chain", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        sub: document.getElementById("input-sub").value.trim() || "user:alice",
        alg: chainConfig.alg,
        dpop_mode: chainConfig.dpop_mode,
        mandate_type: chainConfig.mandate_type,
      }),
    });

    if (!data.ok) {
      out.innerHTML = `
        <div class="trace-panel">
          <div class="trace-head">
            <span class="trace-title">Chain blocked</span>
            <span class="status-badge status-exception">HTTP ${data.status}</span>
          </div>
          <pre>${escapeHtml(JSON.stringify(data, null, 2))}</pre>
        </div>
      `;
      loadOverview(false);
      return;
    }

    const hop1 = data.chain_result.hop_1;
    const hop2 = data.chain_result.downstream.hop_2;
    const exec = data.chain_result.downstream.executor;

    out.innerHTML = `
      <div class="trace-panel ok-border">
        <div class="trace-head">
          <span class="trace-title">
            <span class="status-dot ok"></span>
            3-Hop Chain Verified
          </span>
          <div class="btn-group">
            <span class="decision-plain">${escapeHtml(data.txn)} &middot; ${data.total_duration_ms} ms</span>
            <button class="btn-secondary btn-compact" id="btn-revoke-live-txn" data-txn="${escapeHtml(data.txn)}">
              Revoke txn
            </button>
          </div>
        </div>
        <div class="provenance-line">${escapeHtml((exec.delegation_chain || []).join("  →  "))}</div>
        <div id="live-revoke-status"></div>
      </div>

      ${renderHopCard("Hop 1 · Orchestrator → Partner Researcher", hop1, data.chain_result.downstream.researcher?.verification)}
      ${renderHopCard("Hop 2 · Partner Researcher → Executor", hop2, exec.verification)}
      ${renderCheckpointCard(exec.agent_license_checkpoint)}
    `;

    const revBtn = document.getElementById("btn-revoke-live-txn");
    if (revBtn) {
      revBtn.addEventListener("click", async () => {
        revBtn.disabled = true;
        const txn = revBtn.dataset.txn;
        const { data: rData } = await fetchJson("/oauth/revoke", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ txn, reason: "console_operator_kill_switch" }),
        });
        document.getElementById("live-revoke-status").innerHTML = `
          <div class="provenance-line" style="margin-top:8px;">
            Cascade revoked txn <strong>${escapeHtml(txn)}</strong>: ${rData.revoked_count} tokens invalidated across delegation tree (status_list indices: [${(rData.revoked_indices || []).join(", ")}]).
          </div>
        `;
        revBtn.textContent = "Revoked";
        loadOverview(false);
      });
    }

    loadOverview(false);
  } catch (err) {
    out.innerHTML = `<div class="trace-panel">Error: ${escapeHtml(err.message)}</div>`;
  } finally {
    btn.disabled = false;
  }
});

function renderHopCard(title, hop, peerVerif) {
  if (!hop) return "";
  return `
    <div class="trace-panel">
      <div class="trace-head">
        <span class="trace-title">${escapeHtml(title)}</span>
        <span class="decision-plain">${escapeHtml(hop.alg)} &middot; ${escapeHtml(hop.dpop_mode)}</span>
      </div>
      <div class="metrics-grid">
        <div class="metric-cell"><span>Authorization</span><strong>${hop.authorization_header_bytes} B</strong></div>
        <div class="metric-cell"><span>DPoP</span><strong>${hop.dpop_header_bytes} B</strong></div>
        <div class="metric-cell"><span>Combined</span><strong>${hop.combined_header_bytes} B</strong></div>
        <div class="metric-cell"><span>Broker Sign</span><strong>${hop.broker_sign_ms} ms</strong></div>
        <div class="metric-cell"><span>Peer Verify</span><strong>${peerVerif ? `${peerVerif.token_verify_ms}ms / ${peerVerif.dpop_verify_ms}ms` : "n/a"}</strong></div>
        <div class="metric-cell"><span>Revocation</span><strong>${peerVerif ? `${peerVerif.revocation_method} (${peerVerif.revocation_check_ms}ms)` : "n/a"}</strong></div>
      </div>
      <details>
        <summary>Access token (JWT)</summary>
        <pre>${escapeHtml(JSON.stringify(hop.decoded_token, null, 2))}</pre>
      </details>
      <details>
        <summary>DPoP proof &amp; AuthZEN trace</summary>
        <pre>${escapeHtml(JSON.stringify({ authzen: hop.authzen, dpop_header: hop.decoded_dpop?.header, dpop_payload: hop.decoded_dpop?.payload }, null, 2))}</pre>
      </details>
    </div>
  `;
}

function renderCheckpointCard(cp) {
  if (!cp) return "";
  const v = cp.checkpoint_response?.verification || {};
  const toolRes = cp.checkpoint_response?.tool_result || {};
  return `
    <div class="trace-panel ok-border">
      <div class="trace-head">
        <span class="trace-title">
          <span class="status-dot ${cp.decision === "allow" ? "ok" : "deny"}"></span>
          Hop 3 · Tool Checkpoint (a2a-tool-checkpoint)
        </span>
        <span class="decision-plain">${escapeHtml(v.mandate?.type || "user_goal")} &middot; ${escapeHtml((v.authzen?.context?.determining_policies || []).join(", "))}</span>
      </div>
      <div class="metrics-grid">
        <div class="metric-cell"><span>Agent-License</span><strong>${cp.license_bytes} B</strong></div>
        <div class="metric-cell"><span>Justification</span><strong>${cp.justification_bytes} B</strong></div>
        <div class="metric-cell"><span>Combined</span><strong>${cp.combined_license_header_bytes} B</strong></div>
        <div class="metric-cell"><span>Budget</span><strong>${v.budget_used ?? 1} / ${v.budget_max ?? "∞"}</strong></div>
        <div class="metric-cell"><span>Basis</span><strong>${escapeHtml(v.basis || "n/a")}</strong></div>
        <div class="metric-cell"><span>Verify</span><strong>${v.license_verify_ms ?? 0}ms / ${v.justification_verify_ms ?? 0}ms</strong></div>
      </div>
      <div class="provenance-line">${escapeHtml(toolRes.why_accepted || toolRes.summary || "")}</div>
      <details>
        <summary>Agent-License (JWT)</summary>
        <pre>${escapeHtml(JSON.stringify(cp.decoded_license, null, 2))}</pre>
      </details>
      <details>
        <summary>Agent-Justification &amp; AuthZEN</summary>
        <pre>${escapeHtml(JSON.stringify({ justification: cp.decoded_justification, authzen: v.authzen }, null, 2))}</pre>
      </details>
    </div>
  `;
}

// Attack Lab (full card clickable, badges only for exceptions)
function initAttackLab() {
  const grid = document.getElementById("attacks-grid");
  grid.innerHTML = ATTACK_SCENARIOS.map(
    (s) => `
      <div class="attack-card" id="attack-card-${s.id}" data-attack="${s.id}" role="button" tabindex="0" aria-label="Run ${escapeHtml(s.title)}">
        <div class="node-head">
          <h3 class="attack-title">${escapeHtml(s.title)}</h3>
          <span id="attack-status-${s.id}"></span>
        </div>
        <p class="attack-desc">${escapeHtml(s.desc)}</p>
        <div class="attack-foot">
          <code>${escapeHtml(s.expected)}</code>
          <span class="attack-cta" id="attack-cta-${s.id}">Run &rarr;</span>
        </div>
        <div id="attack-result-${s.id}"></div>
      </div>
    `
  ).join("");

  grid.querySelectorAll(".attack-card[data-attack]").forEach((card) => {
    const trigger = (e) => {
      if (e.target && e.target.closest("details")) return;
      runAttack(card.dataset.attack);
    };
    card.addEventListener("click", trigger);
    card.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        if (e.target && e.target.closest("details")) return;
        e.preventDefault();
        runAttack(card.dataset.attack);
      }
    });
  });
}

async function runAttack(id) {
  const statusEl = document.getElementById(`attack-status-${id}`);
  const ctaEl = document.getElementById(`attack-cta-${id}`);
  const resultEl = document.getElementById(`attack-result-${id}`);
  const card = document.getElementById(`attack-card-${id}`);
  if (card.classList.contains("is-running")) return;
  card.classList.add("is-running");
  statusEl.innerHTML = "";
  ctaEl.textContent = "Running…";

  try {
    const { data } = await fetchJson("/api/lab/attack", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scenario: id }),
    });
    if (data.blocked) {
      statusEl.innerHTML = `<span class="decision-ok">&#10003; Blocked &middot; ${data.duration_ms}ms</span>`;
      ctaEl.textContent = "Re-run →";
      card.classList.add("blocked");
    } else {
      statusEl.innerHTML = `<span class="status-badge status-exception">Unexpected</span>`;
      ctaEl.textContent = "Re-run →";
    }
    resultEl.innerHTML = `
      <details open>
        <summary>Response (${escapeHtml(data.actual_code || data.expected_code)})</summary>
        <pre>${escapeHtml(JSON.stringify(data, null, 2))}</pre>
      </details>
    `;
  } catch (err) {
    statusEl.innerHTML = `<span class="status-badge status-exception">Error</span>`;
    ctaEl.textContent = "Retry →";
    resultEl.innerHTML = `<pre>${escapeHtml(err.message)}</pre>`;
  } finally {
    card.classList.remove("is-running");
  }
}

document.getElementById("btn-run-all-attacks").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  btn.disabled = true;
  for (const s of ATTACK_SCENARIOS) {
    await runAttack(s.id);
  }
  btn.disabled = false;
  loadOverview(false);
});

// Benchmark Tab
document.getElementById("btn-run-benchmark").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  const out = document.getElementById("benchmark-output");
  btn.disabled = true;
  out.innerHTML = `
    <div class="console-body">
      <div class="skeleton skeleton-hop"></div>
      <div class="skeleton skeleton-hop"></div>
      <div class="skeleton skeleton-hop"></div>
    </div>
  `;
  try {
    const { data } = await fetchJson("/api/demo/benchmark");
    out.innerHTML = `
      <div class="console-body">
        <div class="provenance-line">Transport: ${escapeHtml(data.transport_tls)}</div>
        ${data.profiles
          .map((p) => {
            const pct = Math.min(
              100,
              Math.round((p.combined_inline_bytes / p.cf_total_header_limit_bytes) * 100)
            );
            return `
              <div class="trace-panel">
                <div class="trace-head">
                  <span class="trace-title">${escapeHtml(p.alg)}</span>
                  ${
                    p.quantum_safe
                      ? `<span class="${p.hybrid ? "decision-plain accent-value" : "decision-plain"}">${p.hybrid ? "Hybrid PQ (Default)" : "Pure FIPS 204 PQ"}</span>`
                      : `<span class="status-badge status-exception">Quantum-Vulnerable</span>`
                  }
                </div>
                <div class="metrics-grid">
                  <div class="metric-cell"><span>Authorization</span><strong>${p.authorization_header_bytes} B</strong></div>
                  <div class="metric-cell"><span>DPoP (inline)</span><strong>${p.dpop_inline_bytes} B</strong></div>
                  <div class="metric-cell"><span>DPoP (kid_jku)</span><strong>${p.dpop_kid_bytes} B</strong></div>
                  <div class="metric-cell"><span>Combined</span><strong>${p.combined_inline_bytes} B (${pct}% of 32 KB)</strong></div>
                  <div class="metric-cell"><span>Token Sign</span><strong>${p.token_sign_ms} ms</strong></div>
                  <div class="metric-cell"><span>DPoP Sign</span><strong>${p.dpop_sign_ms} ms</strong></div>
                </div>
                <div class="bar-track">
                  <div class="bar-fill ${p.quantum_safe ? "" : "muted-fill"}" style="width:${pct}%"></div>
                </div>
              </div>
            `;
          })
          .join("")}
      </div>
    `;
  } catch (err) {
    out.innerHTML = `<div class="trace-panel">Error: ${escapeHtml(err.message)}</div>`;
  } finally {
    btn.disabled = false;
  }
});

// Audit Tab (badges for deny exceptions only; full row clickable for inline inspection)
async function loadAudit() {
  const wrap = document.getElementById("audit-table-wrap");
  try {
    const { data } = await fetchJson("/api/audit?limit=40");
    if (!data.events.length) {
      wrap.innerHTML = `<div class="empty-state">No audit events yet. Run a chain or attack first.</div>`;
      return;
    }
    wrap.innerHTML = `
      <table>
        <thead>
          <tr>
            <th>Seq</th>
            <th>Event</th>
            <th>Decision</th>
            <th>Code</th>
            <th>Algorithm</th>
            <th>Caller &rarr; Target</th>
            <th>Entry Hash</th>
          </tr>
        </thead>
        <tbody>
          ${data.events
            .map(
              (ev, idx) => `
            <tr class="audit-row" data-audit-idx="${idx}" tabindex="0" aria-expanded="false">
              <td><code>#${ev.seq}</code></td>
              <td><code>${escapeHtml(ev.event_type)}</code></td>
              <td>
                ${
                  ev.decision === "deny"
                    ? `<span class="status-badge status-exception">deny</span>`
                    : `<span class="decision-plain">${escapeHtml(ev.decision)}</span>`
                }
              </td>
              <td><code>${escapeHtml(ev.code)}</code></td>
              <td><code>${escapeHtml(ev.alg)}</code></td>
              <td><code>${escapeHtml(ev.caller_agent.split("/").pop())} &rarr; ${escapeHtml(ev.target_agent.split("/").pop())}</code></td>
              <td><code>${escapeHtml(ev.entry_hash.slice(0, 14))}…</code></td>
            </tr>
            <tr class="audit-detail-row" id="audit-detail-${idx}" hidden>
              <td colspan="7"><pre>${escapeHtml(JSON.stringify({
                seq: ev.seq,
                ts: ev.ts,
                txn: ev.txn,
                jti: ev.jti,
                sub: ev.sub,
                hop: ev.hop,
                prev_hash: ev.prev_hash,
                entry_hash: ev.entry_hash,
                details: ev.details,
              }, null, 2))}</pre></td>
            </tr>
          `
            )
            .join("")}
        </tbody>
      </table>
    `;

    wrap.querySelectorAll("tr.audit-row").forEach((row) => {
      const toggle = () => {
        const idx = row.dataset.auditIdx;
        const detailRow = document.getElementById(`audit-detail-${idx}`);
        if (!detailRow) return;
        const isOpen = !detailRow.hidden;
        detailRow.hidden = isOpen;
        row.setAttribute("aria-expanded", String(!isOpen));
      };
      row.addEventListener("click", toggle);
      row.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          toggle();
        }
      });
    });
  } catch (err) {
    wrap.innerHTML = `<div class="feature-card">Failed to load audit log: ${escapeHtml(err.message)}</div>`;
  }
}

document.getElementById("btn-refresh-audit").addEventListener("click", loadAudit);
document.getElementById("btn-verify-audit").addEventListener("click", async () => {
  const banner = document.getElementById("audit-verify-banner");
  banner.innerHTML = `<div class="skeleton skeleton-row"></div>`;
  try {
    const { data: report } = await fetchJson("/api/audit/verify");
    banner.innerHTML = `
      <div class="trace-panel ok-border">
        <div class="trace-head">
          <span class="trace-title">
            <span class="status-dot ${report.ok ? "ok" : "deny"}"></span>
            ${report.ok ? "Hash chain verified" : "Audit verification failed"}
          </span>
          <span class="${report.ok ? "decision-ok" : "status-badge status-exception"}">${report.checked_events} events replayed</span>
        </div>
        <div class="provenance-line">Head: ${escapeHtml(report.head_hash)} &middot; Alg: ${escapeHtml(report.checkpoint_alg || "n/a")} &middot; Verified: ${String(report.checkpoint_verified)}</div>
        ${report.error ? `<div class="provenance-line">Error: ${escapeHtml(report.error)}</div>` : ""}
      </div>
    `;
  } catch (err) {
    banner.innerHTML = `<div class="trace-panel">Audit verify failed: ${escapeHtml(err.message)}</div>`;
  }
});

// ADR Explorer
let adrSelectFn = null;

async function loadAdrs(initialIdx = 0, opts = {}) {
  const list = document.getElementById("adr-list");
  const viewer = document.getElementById("adr-viewer");
  if (!window.__adrsLoaded) {
    try {
      const { data } = await fetchJson("/api/adrs");
      window.__adrsLoaded = true;
      window.__adrsData = data.adrs;

    adrSelectFn = (idx, syncHash = true) => {
      const safe = Math.max(0, Math.min(window.__adrsData.length - 1, idx));
      list.querySelectorAll(".adr-item").forEach((el, i) => el.classList.toggle("active", i === safe));
      viewer.innerHTML = renderMarkdown(window.__adrsData[safe].markdown);
      if (syncHash) {
        const slug = String(window.__adrsData[safe].id || `adr-${safe + 1}`).toLowerCase();
        const targetHash = `#adrs/${slug}`;
        if (window.location.hash !== targetHash) {
          history.replaceState(null, "", targetHash);
        }
      }
    };

    list.innerHTML = data.adrs
      .map(
        (a, idx) => `
        <button class="adr-item ${idx === 0 ? "active" : ""}" data-idx="${idx}">
          <small>${escapeHtml(a.id)} &middot; ${escapeHtml(a.status)}</small>
          <strong>${escapeHtml(a.title)}</strong>
        </button>
      `
      )
      .join("");

    list.querySelectorAll(".adr-item").forEach((btn) => {
      btn.addEventListener("click", () => adrSelectFn(Number(btn.dataset.idx), true));
    });
    } catch (err) {
      viewer.innerHTML = `<div class="feature-card">Failed to load ADRs: ${escapeHtml(err.message)}</div>`;
      return;
    }
  }
  if (adrSelectFn) adrSelectFn(initialIdx, opts.updateHash !== false);
}

function openAdrTab(idx) {
  activateTab("adrs", { adrIdx: idx, updateHash: true });
}

function syncTabFromHash() {
  const raw = window.location.hash.replace(/^#/, "").trim().toLowerCase();
  if (!raw) return;
  if (raw.startsWith("adrs/")) {
    const sub = raw.slice(5);
    const numMatch = sub.match(/(\d+)/);
    const adrIdx = numMatch ? Math.max(0, Number.parseInt(numMatch[1], 10) - 1) : 0;
    activateTab("adrs", { adrIdx, updateHash: false });
    return;
  }
  if (VALID_TABS.has(raw)) {
    activateTab(raw, { updateHash: false });
  }
}

// Interactive Architecture Diagram Controller
let activeArchStep = 0;

function renderArchStep(stepIdx) {
  activeArchStep = ((stepIdx % ARCH_STEPS.length) + ARCH_STEPS.length) % ARCH_STEPS.length;
  const s = ARCH_STEPS[activeArchStep];

  const pills = document.getElementById("arch-step-pills");
  pills.innerHTML = ARCH_STEPS.map(
    (item, i) => `
      <button class="arch-step-btn ${i === activeArchStep ? "active" : ""}" data-step="${i}">
        ${escapeHtml(item.label)}
      </button>
    `
  ).join("");

  pills.querySelectorAll("button[data-step]").forEach((btn) => {
    btn.addEventListener("click", () => renderArchStep(Number(btn.dataset.step)));
  });

  // Update SVG nodes
  const svg = document.getElementById("arch-svg");
  svg.querySelectorAll(".arch-node").forEach((nodeEl) => {
    const name = nodeEl.getAttribute("data-node");
    const isHit = s.nodes.includes(name);
    nodeEl.classList.toggle("is-active", activeArchStep !== 0 && isHit);
    nodeEl.classList.toggle("is-dimmed", activeArchStep !== 0 && !isHit);
  });

  // Update SVG edges & labels
  svg.querySelectorAll(".arch-edge").forEach((edgeEl) => {
    const edgeStep = Number(edgeEl.getAttribute("data-step"));
    const isHit = activeArchStep === 0 ? false : edgeStep === activeArchStep;
    edgeEl.classList.toggle("is-active", isHit);
    edgeEl.classList.toggle("is-dimmed", activeArchStep !== 0 && !isHit);
    edgeEl.setAttribute("marker-end", isHit ? "url(#arr-active)" : "url(#arr-muted)");
  });

  svg.querySelectorAll(".arch-edge-label").forEach((lblEl) => {
    const lblStep = Number(lblEl.getAttribute("data-step"));
    const isHit = activeArchStep !== 0 && lblStep === activeArchStep;
    lblEl.classList.toggle("is-active", isHit);
    lblEl.classList.toggle("is-dimmed", activeArchStep !== 0 && !isHit);
  });

  // Update detail strip
  const detail = document.getElementById("arch-step-detail");
  detail.innerHTML = `
    <div class="trace-head">
      <span class="trace-title">
        <span class="status-dot ${activeArchStep === 0 ? "ok" : "accent"}"></span>
        ${escapeHtml(s.title)}
      </span>
      <button class="btn-secondary btn-compact" id="btn-jump-adr">
        Read ${escapeHtml(s.adrId)} &rarr;
      </button>
    </div>
    <p class="card-copy" style="margin-bottom:10px;">${escapeHtml(s.summary)}</p>
    <div class="metrics-grid">
      <div class="metric-cell"><span>Endpoint / Transport</span><strong>${escapeHtml(s.endpoint)}</strong></div>
      <div class="metric-cell"><span>Cryptography</span><strong>${escapeHtml(s.crypto)}</strong></div>
      <div class="metric-cell"><span>Enforced Invariants</span><strong>${escapeHtml(s.invariants)}</strong></div>
    </div>
  `;

  document.getElementById("btn-jump-adr").addEventListener("click", () => openAdrTab(s.adrIdx));
}

function initArchitectureDiagram() {
  document.getElementById("btn-arch-prev").addEventListener("click", () => renderArchStep(activeArchStep - 1));
  document.getElementById("btn-arch-next").addEventListener("click", () => renderArchStep(activeArchStep + 1));

  // Clicking a Worker node jumps to its primary step in the diagram
  const nodeToStep = {
    user: 1,
    orchestrator: 2,
    researcher: 3,
    broker: 5,
    executor: 6,
    do: 7,
    d1: 8,
    checkpoint: 10,
  };
  document.querySelectorAll("#arch-svg .arch-node").forEach((el) => {
    el.addEventListener("click", () => {
      const targetStep = nodeToStep[el.getAttribute("data-node")] ?? 0;
      renderArchStep(targetStep);
    });
  });

  renderArchStep(0);
}

window.addEventListener("hashchange", syncTabFromHash);
initArchitectureDiagram();
initAttackLab();
syncTabFromHash();
loadOverview(false);
