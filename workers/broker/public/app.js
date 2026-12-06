const ATTACK_SCENARIOS = [
  {
    id: "confused_deputy",
    title: "1. Confused Deputy (Cross-Peer Audience Forwarding)",
    expected: "audience_mismatch (403)",
    desc: "Orchestrator gets a valid MLDSA65-Ed25519 token scoped ONLY to Partner Researcher, then tries to present it directly to Executor.",
  },
  {
    id: "stolen_token_wrong_dpop",
    title: "2. Stolen Token + Rogue Key (cnf.jkt Mismatch)",
    expected: "dpop_jkt_mismatch (401)",
    desc: "A rogue caller steals Orchestrator's valid access token and signs a fresh DPoP proof with its own ephemeral MLDSA65-Ed25519 private key.",
  },
  {
    id: "dpop_replay",
    title: "3. DPoP Proof Replay (Durable Object Atomic jti)",
    expected: "dpop_replay_detected (401)",
    desc: "Orchestrator sends the exact same signed DPoP proof jti twice to Partner Researcher; BrokerCoordinatorDO blocks the second presentation atomically.",
  },
  {
    id: "scope_widening_external_write",
    title: "4. Scope Widening & External Domain Write Escalation",
    expected: "scope_widening_denied (403)",
    desc: "External Partner Researcher attempts an RFC 8693 exchange requesting records.write beyond its granted read/summarize ceiling.",
  },
  {
    id: "delegation_cycle",
    title: "5. Delegation Cycle (Orchestrator → Researcher → Orchestrator)",
    expected: "delegation_cycle_denied (403)",
    desc: "Partner Researcher tries to exchange its hop-1 token back toward Orchestrator, creating a cycle in the RFC 8693 act chain.",
  },
  {
    id: "mid_chain_revocation",
    title: "6. Mid-Chain txn Kill Switch (Introspect + Status List)",
    expected: "token_revoked (401) + Status List bit=1",
    desc: "Mints a valid unexpired hop-2 token for Executor, triggers POST /oauth/revoke on the root txn, and verifies immediate Executor rejection plus Token Status List bit flip.",
  },
  {
    id: "pq_strip_and_downgrade",
    title: "7. Hybrid PQ Strip + Classical EdDSA Downgrade",
    expected: "hybrid_signature_invalid + crypto_downgrade_denied",
    desc: "(A) Flips 1 byte in the ML-DSA-65 half while keeping Ed25519 intact; (B) Attempts an EdDSA-only exchange against hybrid_pq domains.",
  },
];

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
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
        html += "<table><thead><tr>" + cells.map((c) => `<th>${fmtInline(c)}</th>`).join("") + "</tr></thead><tbody>";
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

// Tab switching
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
    if (btn.dataset.tab === "audit") loadAudit();
    if (btn.dataset.tab === "adrs" && !window.__adrsLoaded) loadAdrs();
  });
});

async function loadOverview(refresh = false) {
  const pill = document.getElementById("broker-health-pill");
  const grid = document.getElementById("topology-grid");
  try {
    const res = await fetch(`/api/overview${refresh ? "?refresh=1" : ""}`);
    const data = await res.json();
    const onlineCount = data.agents.filter((a) => a.online).length;
    pill.textContent = `4 Workers Online (${onlineCount}/3 peers + Broker)`;
    pill.className = `pill ${onlineCount === 3 ? "pill-ok" : "pill-warn"}`;

    const brokerCard = `
      <div class="node-card">
        <div class="node-title">
          <strong>a2a-broker (Authority)</strong>
          <span class="pill pill-pq">DO + D1</span>
        </div>
        <div class="kv">Origin: <code>${escapeHtml(data.broker.origin)}</code></div>
        <div class="kv">Default Alg: <code>${escapeHtml(data.broker.default_alg)}</code></div>
        <div class="kv">Primary kid: <code>${escapeHtml((data.broker.primary_kid || "").slice(0, 22))}…</code></div>
        <div class="kv">Tokens: <code>${data.broker.stats.total_tokens}</code> &middot; Revoked: <code>${data.broker.stats.revoked_tokens}</code> &middot; Audit seq: <code>#${data.broker.stats.audit_seq}</code></div>
      </div>
    `;

    const peerCards = data.agents
      .map(
        (ag) => `
      <div class="node-card ${ag.trustDomain.includes("external") ? "external" : ""}">
        <div class="node-title">
          <strong>${escapeHtml(ag.name)}</strong>
          <span class="pill ${ag.online ? "pill-ok" : "pill-deny"}">${ag.online ? "LIVE" : "OFFLINE"}</span>
        </div>
        <div class="kv">Domain: <code>${escapeHtml(ag.trustDomain)}</code></div>
        <div class="kv">Origin: <code>${escapeHtml(ag.origin)}</code></div>
        <div class="kv">Revocation: <code>${escapeHtml(ag.revocationMode)}</code></div>
        <div class="kv">Discovered kid: <code>${escapeHtml((ag.primary_kid || "n/a").slice(0, 22))}…</code></div>
      </div>
    `
      )
      .join("");

    grid.innerHTML = brokerCard + peerCards;
  } catch (err) {
    pill.textContent = "Overview Error";
    pill.className = "pill pill-deny";
    grid.innerHTML = `<div class="card">Failed to load overview: ${escapeHtml(err.message)}</div>`;
  }
}

document.getElementById("btn-refresh-overview").addEventListener("click", () => loadOverview(true));

document.getElementById("btn-run-chain").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  const out = document.getElementById("chain-output");
  btn.disabled = true;
  out.innerHTML = `<div class="empty-state">Executing real 3-hop hybrid PQ chain across 4 Cloudflare Workers…</div>`;

  try {
    const res = await fetch("/api/demo/run-chain", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        sub: document.getElementById("input-sub").value.trim() || "user:alice",
        alg: document.getElementById("select-alg").value,
        dpop_mode: document.getElementById("select-dpop-mode").value,
      }),
    });
    const data = await res.json();

    if (!data.ok) {
      out.innerHTML = `
        <div class="hop-card" style="border-color: rgba(244,63,94,0.6)">
          <div class="hop-header">
            <strong>Chain Blocked (Expected if testing classical downgrade!)</strong>
            <span class="pill pill-deny">HTTP ${data.status}</span>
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
      <div class="hop-card" style="border-color: rgba(34,197,94,0.55)">
        <div class="hop-header">
          <strong>End-to-End 3-Hop Delegation Succeeded</strong>
          <span class="pill pill-ok">txn: ${escapeHtml(data.txn)} &middot; ${data.total_duration_ms} ms total</span>
        </div>
        <div class="kv">Provenance Chain: <code>${escapeHtml((exec.delegation_chain || []).join("  →  "))}</code></div>
        <div class="kv">Result: <code>${escapeHtml(exec.result?.summary || "")}</code></div>
      </div>

      ${renderHopCard("Hop 1: Orchestrator (acme.internal) → Partner Researcher (partner-research.external)", hop1, data.chain_result.downstream.researcher?.verification)}
      ${renderHopCard("Hop 2: Partner Researcher (partner-research.external) → Executor (acme.internal)", hop2, exec.verification)}
    `;
    loadOverview(false);
  } catch (err) {
    out.innerHTML = `<div class="card">Error: ${escapeHtml(err.message)}</div>`;
  } finally {
    btn.disabled = false;
  }
});

function renderHopCard(title, hop, peerVerif) {
  if (!hop) return "";
  return `
    <div class="hop-card">
      <div class="hop-header">
        <strong>${escapeHtml(title)}</strong>
        <span class="pill pill-pq">${escapeHtml(hop.alg)} &middot; ${escapeHtml(hop.dpop_mode)}</span>
      </div>
      <div class="metrics-row">
        <div class="metric"><span>Authorization Header</span><strong>${hop.authorization_header_bytes} B</strong></div>
        <div class="metric"><span>DPoP Header</span><strong>${hop.dpop_header_bytes} B</strong></div>
        <div class="metric"><span>Combined (CF max 32 KB)</span><strong>${hop.combined_header_bytes} B</strong></div>
        <div class="metric"><span>Broker Sign</span><strong>${hop.broker_sign_ms} ms</strong></div>
        <div class="metric"><span>Peer Verify</span><strong>${peerVerif ? `${peerVerif.token_verify_ms}ms / ${peerVerif.dpop_verify_ms}ms` : "n/a"}</strong></div>
        <div class="metric"><span>Revocation Check</span><strong>${peerVerif ? `${peerVerif.revocation_method} (${peerVerif.revocation_check_ms}ms)` : "n/a"}</strong></div>
      </div>
      <details>
        <summary>Inspect Decoded Access Token (RFC 8693 act chain, aud, cnf.jkt, RAR)</summary>
        <pre>${escapeHtml(JSON.stringify(hop.decoded_token, null, 2))}</pre>
      </details>
      <details>
        <summary>Inspect Decoded RFC 9449 DPoP Proof &amp; AuthZEN Policy Trace</summary>
        <pre>${escapeHtml(JSON.stringify({ authzen: hop.authzen, dpop_header: hop.decoded_dpop?.header, dpop_payload: hop.decoded_dpop?.payload }, null, 2))}</pre>
      </details>
    </div>
  `;
}

// Render Attack Lab Cards
function initAttackLab() {
  const grid = document.getElementById("attacks-grid");
  grid.innerHTML = ATTACK_SCENARIOS.map(
    (s) => `
      <div class="attack-card" id="attack-card-${s.id}">
        <div class="node-title">
          <h3>${escapeHtml(s.title)}</h3>
          <span class="pill" id="attack-badge-${s.id}">READY</span>
        </div>
        <p class="attack-desc">${escapeHtml(s.desc)}</p>
        <div class="kv">Expected defense: <code>${escapeHtml(s.expected)}</code></div>
        <button class="btn btn-danger" data-attack="${s.id}">Launch Live Attack</button>
        <div id="attack-result-${s.id}"></div>
      </div>
    `
  ).join("");

  grid.querySelectorAll("button[data-attack]").forEach((btn) => {
    btn.addEventListener("click", () => runAttack(btn.dataset.attack, btn));
  });
}

async function runAttack(id, btn) {
  const badge = document.getElementById(`attack-badge-${id}`);
  const resultEl = document.getElementById(`attack-result-${id}`);
  const card = document.getElementById(`attack-card-${id}`);
  if (btn) btn.disabled = true;
  badge.textContent = "RUNNING…";
  badge.className = "pill pill-warn";

  try {
    const res = await fetch("/api/lab/attack", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scenario: id }),
    });
    const data = await res.json();
    if (data.blocked) {
      badge.textContent = `BLOCKED (${data.duration_ms}ms)`;
      badge.className = "pill pill-ok";
      card.classList.add("blocked");
    } else {
      badge.textContent = "UNEXPECTED";
      badge.className = "pill pill-deny";
    }
    resultEl.innerHTML = `
      <details open>
        <summary>Live Wire Response (${escapeHtml(data.actual_code || data.expected_code)})</summary>
        <pre>${escapeHtml(JSON.stringify(data, null, 2))}</pre>
      </details>
    `;
  } catch (err) {
    badge.textContent = "ERROR";
    badge.className = "pill pill-deny";
    resultEl.innerHTML = `<pre>${escapeHtml(err.message)}</pre>`;
  } finally {
    if (btn) btn.disabled = false;
  }
}

document.getElementById("btn-run-all-attacks").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  btn.disabled = true;
  for (const s of ATTACK_SCENARIOS) {
    await runAttack(s.id, null);
  }
  btn.disabled = false;
  loadOverview(false);
});

// Benchmark Tab
document.getElementById("btn-run-benchmark").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  const out = document.getElementById("benchmark-output");
  btn.disabled = true;
  out.innerHTML = `<div class="empty-state">Running live Edge cryptographic benchmark…</div>`;
  try {
    const res = await fetch("/api/demo/benchmark");
    const data = await res.json();
    out.innerHTML = `
      <div class="card">
        <div class="kv">Transport Layer: <code>${escapeHtml(data.transport_tls)}</code></div>
      </div>
      ${data.profiles
        .map((p) => {
          const pct = Math.min(100, Math.round((p.combined_inline_bytes / p.cf_total_header_limit_bytes) * 100));
          return `
            <div class="hop-card">
              <div class="hop-header">
                <strong>${escapeHtml(p.alg)}</strong>
                <span class="pill ${p.hybrid ? "pill-pq" : p.quantum_safe ? "pill-tls" : "pill-warn"}">
                  ${p.hybrid ? "HYBRID PQ (DEFAULT)" : p.quantum_safe ? "PURE PQ" : "CLASSICAL (QUANTUM-VULNERABLE)"}
                </span>
              </div>
              <div class="metrics-row">
                <div class="metric"><span>Authorization: DPoP</span><strong>${p.authorization_header_bytes} B</strong></div>
                <div class="metric"><span>DPoP (inline_jwk)</span><strong>${p.dpop_inline_bytes} B</strong></div>
                <div class="metric"><span>DPoP (kid_jku)</span><strong>${p.dpop_kid_bytes} B</strong></div>
                <div class="metric"><span>Combined (inline)</span><strong>${p.combined_inline_bytes} B (${pct}% of 32 KB)</strong></div>
                <div class="metric"><span>Token Sign</span><strong>${p.token_sign_ms} ms</strong></div>
                <div class="metric"><span>DPoP Sign</span><strong>${p.dpop_sign_ms} ms</strong></div>
              </div>
              <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
            </div>
          `;
        })
        .join("")}
    `;
  } catch (err) {
    out.innerHTML = `<div class="card">Error: ${escapeHtml(err.message)}</div>`;
  } finally {
    btn.disabled = false;
  }
});

// Audit Tab
async function loadAudit() {
  const wrap = document.getElementById("audit-table-wrap");
  try {
    const res = await fetch("/api/audit?limit=40");
    const data = await res.json();
    if (!data.events.length) {
      wrap.innerHTML = `<div class="empty-state">No audit events yet. Run a chain or attack first!</div>`;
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
            <th>Alg</th>
            <th>Caller &rarr; Target</th>
            <th>Entry Hash</th>
          </tr>
        </thead>
        <tbody>
          ${data.events
            .map(
              (ev) => `
            <tr>
              <td><code>#${ev.seq}</code></td>
              <td><code>${escapeHtml(ev.event_type)}</code></td>
              <td><span class="pill ${ev.decision === "allow" ? "pill-ok" : "pill-deny"}">${escapeHtml(ev.decision)}</span></td>
              <td><code>${escapeHtml(ev.code)}</code></td>
              <td><code>${escapeHtml(ev.alg)}</code></td>
              <td><code>${escapeHtml(ev.caller_agent.split("/").pop())} &rarr; ${escapeHtml(ev.target_agent.split("/").pop())}</code></td>
              <td><code>${escapeHtml(ev.entry_hash.slice(0, 14))}…</code></td>
            </tr>
          `
            )
            .join("")}
        </tbody>
      </table>
    `;
  } catch (err) {
    wrap.innerHTML = `<div class="card">Failed to load audit log: ${escapeHtml(err.message)}</div>`;
  }
}

document.getElementById("btn-refresh-audit").addEventListener("click", loadAudit);
document.getElementById("btn-verify-audit").addEventListener("click", async () => {
  const banner = document.getElementById("audit-verify-banner");
  banner.innerHTML = `<div class="card">Replaying full D1 SHA-256 hash chain and verifying MLDSA65-Ed25519 checkpoint…</div>`;
  const res = await fetch("/api/audit/verify");
  const report = await res.json();
  banner.innerHTML = `
    <div class="card" style="border-color:${report.ok ? "rgba(34,197,94,0.6)" : "rgba(244,63,94,0.6)"}">
      <div class="hop-header">
        <strong>${report.ok ? "Hash Chain & Hybrid PQ Checkpoint Verified" : "Audit Chain Verification FAILED"}</strong>
        <span class="pill ${report.ok ? "pill-ok" : "pill-deny"}">${report.checked_events} events replayed</span>
      </div>
      <div class="kv">Head Hash: <code>${escapeHtml(report.head_hash)}</code></div>
      <div class="kv">Checkpoint Alg: <code>${escapeHtml(report.checkpoint_alg || "n/a")}</code> &middot; Checkpoint Verified: <code>${String(report.checkpoint_verified)}</code></div>
      ${report.error ? `<div class="kv" style="color:#fda4af">Error: ${escapeHtml(report.error)}</div>` : ""}
    </div>
  `;
});

// ADR Explorer Tab
async function loadAdrs() {
  const list = document.getElementById("adr-list");
  const viewer = document.getElementById("adr-viewer");
  const res = await fetch("/api/adrs");
  const data = await res.json();
  window.__adrsLoaded = true;

  const selectAdr = (idx) => {
    list.querySelectorAll(".adr-item").forEach((el, i) => el.classList.toggle("active", i === idx));
    viewer.innerHTML = renderMarkdown(data.adrs[idx].markdown);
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
    btn.addEventListener("click", () => selectAdr(Number(btn.dataset.idx)));
  });

  if (data.adrs.length) selectAdr(0);
}

initAttackLab();
loadOverview(false);
