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

// Tab navigation (Linear pill tab lift)
document.querySelectorAll(".tab-pill").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-pill").forEach((b) => {
      b.classList.remove("active");
      b.setAttribute("aria-selected", "false");
    });
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    btn.setAttribute("aria-selected", "true");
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
    pill.innerHTML = `
      <span class="status-dot ${onlineCount === 3 ? "ok" : "deny"}"></span>
      <span>${onlineCount + 1}/4 Workers Online</span>
    `;

    const brokerCard = `
      <div class="node-card featured">
        <div class="node-head">
          <span class="node-name">a2a-broker</span>
          <span class="status-badge"><span class="status-dot accent"></span>Authority</span>
        </div>
        <div class="kv-row"><span>State</span><code>DO + D1</code></div>
        <div class="kv-row"><span>Default Alg</span><code>${escapeHtml(data.broker.default_alg)}</code></div>
        <div class="kv-row"><span>Primary kid</span><code>${escapeHtml((data.broker.primary_kid || "").slice(0, 16))}…</code></div>
        <div class="kv-row"><span>Tokens / Revoked</span><code>${data.broker.stats.total_tokens} / ${data.broker.stats.revoked_tokens}</code></div>
        <div class="kv-row"><span>Audit Seq</span><code>#${data.broker.stats.audit_seq}</code></div>
      </div>
    `;

    const peerCards = data.agents
      .map(
        (ag) => `
      <div class="node-card">
        <div class="node-head">
          <span class="node-name">${escapeHtml(ag.name)}</span>
          <span class="status-badge">
            <span class="status-dot ${ag.online ? "ok" : "deny"}"></span>
            ${ag.online ? "Live" : "Offline"}
          </span>
        </div>
        <div class="kv-row"><span>Trust Domain</span><code>${escapeHtml(ag.trustDomain)}</code></div>
        <div class="kv-row"><span>Revocation</span><code>${escapeHtml(ag.revocationMode)}</code></div>
        <div class="kv-row"><span>Crypto Tier</span><code>hybrid_pq</code></div>
        <div class="kv-row"><span>Pinned kid</span><code>${escapeHtml((ag.primary_kid || "n/a").slice(0, 16))}…</code></div>
      </div>
    `
      )
      .join("");

    grid.innerHTML = brokerCard + peerCards;
  } catch (err) {
    pill.innerHTML = `<span class="status-dot deny"></span><span>Overview Error</span>`;
    grid.innerHTML = `<div class="feature-card">Failed to load overview: ${escapeHtml(err.message)}</div>`;
  }
}

document.getElementById("btn-refresh-overview").addEventListener("click", () => loadOverview(true));

document.getElementById("btn-run-chain").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  const out = document.getElementById("chain-output");
  btn.disabled = true;
  out.innerHTML = `<div class="empty-state">Executing live 3-hop hybrid post-quantum delegation chain across 4 Cloudflare Workers…</div>`;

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
        <div class="trace-panel">
          <div class="trace-head">
            <span class="trace-title"><span class="status-dot deny"></span>Chain Blocked (Policy / Crypto Tier Enforced)</span>
            <span class="status-badge">HTTP ${data.status}</span>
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
            End-to-End 3-Hop Delegation Verified
          </span>
          <div class="btn-group">
            <span class="status-badge">txn: ${escapeHtml(data.txn)} &middot; ${data.total_duration_ms} ms</span>
            <button class="btn-secondary btn-compact" id="btn-revoke-live-txn" data-txn="${escapeHtml(data.txn)}">
              Revoke txn
            </button>
          </div>
        </div>
        <div class="provenance-line">${escapeHtml((exec.delegation_chain || []).join("  →  "))}</div>
        <div id="live-revoke-status"></div>
      </div>

      ${renderHopCard("Hop 1 · Orchestrator (acme.internal) → Partner Researcher (partner-research.external)", hop1, data.chain_result.downstream.researcher?.verification)}
      ${renderHopCard("Hop 2 · Partner Researcher (partner-research.external) → Executor (acme.internal)", hop2, exec.verification)}
    `;

    const revBtn = document.getElementById("btn-revoke-live-txn");
    if (revBtn) {
      revBtn.addEventListener("click", async () => {
        revBtn.disabled = true;
        const txn = revBtn.dataset.txn;
        const r = await fetch("/oauth/revoke", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ txn, reason: "console_operator_kill_switch" }),
        });
        const rData = await r.json();
        document.getElementById("live-revoke-status").innerHTML = `
          <div class="provenance-line" style="margin-top:8px;">
            Cascade revoked txn <strong>${escapeHtml(txn)}</strong> &mdash; ${rData.revoked_count} tokens invalidated across delegation tree (status_list indices: [${(rData.revoked_indices || []).join(", ")}]).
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
        <span class="status-badge status-secure">${escapeHtml(hop.alg)} &middot; ${escapeHtml(hop.dpop_mode)}</span>
      </div>
      <div class="metrics-grid">
        <div class="metric-cell"><span>Authorization Header</span><strong>${hop.authorization_header_bytes} B</strong></div>
        <div class="metric-cell"><span>DPoP Header</span><strong>${hop.dpop_header_bytes} B</strong></div>
        <div class="metric-cell"><span>Combined (max 32 KB)</span><strong>${hop.combined_header_bytes} B</strong></div>
        <div class="metric-cell"><span>Broker Sign</span><strong>${hop.broker_sign_ms} ms</strong></div>
        <div class="metric-cell"><span>Peer Verify (JWT / DPoP)</span><strong>${peerVerif ? `${peerVerif.token_verify_ms}ms / ${peerVerif.dpop_verify_ms}ms` : "n/a"}</strong></div>
        <div class="metric-cell"><span>Revocation Check</span><strong>${peerVerif ? `${peerVerif.revocation_method} (${peerVerif.revocation_check_ms}ms)` : "n/a"}</strong></div>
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

// Attack Lab
function initAttackLab() {
  const grid = document.getElementById("attacks-grid");
  grid.innerHTML = ATTACK_SCENARIOS.map(
    (s) => `
      <div class="attack-card" id="attack-card-${s.id}">
        <div class="node-head">
          <h3 class="attack-title">${escapeHtml(s.title)}</h3>
          <span class="status-badge" id="attack-badge-${s.id}">
            <span class="status-dot"></span>Ready
          </span>
        </div>
        <p class="attack-desc">${escapeHtml(s.desc)}</p>
        <div class="expected-line">Expected: ${escapeHtml(s.expected)}</div>
        <button class="btn-secondary" data-attack="${s.id}">Launch Live Attack</button>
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
  badge.innerHTML = `<span class="status-dot accent"></span>Running…`;

  try {
    const res = await fetch("/api/lab/attack", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scenario: id }),
    });
    const data = await res.json();
    if (data.blocked) {
      badge.innerHTML = `<span class="status-dot ok"></span>Blocked (${data.duration_ms}ms)`;
      card.classList.add("blocked");
    } else {
      badge.innerHTML = `<span class="status-dot deny"></span>Unexpected`;
    }
    resultEl.innerHTML = `
      <details open>
        <summary>Wire Response (${escapeHtml(data.actual_code || data.expected_code)})</summary>
        <pre>${escapeHtml(JSON.stringify(data, null, 2))}</pre>
      </details>
    `;
  } catch (err) {
    badge.innerHTML = `<span class="status-dot deny"></span>Error`;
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
  out.innerHTML = `<div class="empty-state">Measuring live Edge header budgets and signing timings…</div>`;
  try {
    const res = await fetch("/api/demo/benchmark");
    const data = await res.json();
    out.innerHTML = `
      <div class="console-body">
        <div class="provenance-line">Transport Layer: ${escapeHtml(data.transport_tls)}</div>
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
                  <span class="status-badge ${p.hybrid ? "status-secure" : ""}">
                    <span class="status-dot ${p.quantum_safe ? "ok" : "deny"}"></span>
                    ${p.hybrid ? "Hybrid PQ (Default)" : p.quantum_safe ? "Pure FIPS 204 PQ" : "Classical (Quantum-Vulnerable)"}
                  </span>
                </div>
                <div class="metrics-grid">
                  <div class="metric-cell"><span>Authorization: DPoP</span><strong>${p.authorization_header_bytes} B</strong></div>
                  <div class="metric-cell"><span>DPoP (inline_jwk)</span><strong>${p.dpop_inline_bytes} B</strong></div>
                  <div class="metric-cell"><span>DPoP (kid_jku)</span><strong>${p.dpop_kid_bytes} B</strong></div>
                  <div class="metric-cell"><span>Combined (inline)</span><strong>${p.combined_inline_bytes} B (${pct}% of 32 KB)</strong></div>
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

// Audit Tab
async function loadAudit() {
  const wrap = document.getElementById("audit-table-wrap");
  try {
    const res = await fetch("/api/audit?limit=40");
    const data = await res.json();
    if (!data.events.length) {
      wrap.innerHTML = `<div class="empty-state">No audit events recorded yet. Run a delegation chain or attack first.</div>`;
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
              (ev) => `
            <tr>
              <td><code>#${ev.seq}</code></td>
              <td><code>${escapeHtml(ev.event_type)}</code></td>
              <td>
                <span class="status-badge">
                  <span class="status-dot ${ev.decision === "allow" ? "ok" : "deny"}"></span>
                  ${escapeHtml(ev.decision)}
                </span>
              </td>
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
    wrap.innerHTML = `<div class="feature-card">Failed to load audit log: ${escapeHtml(err.message)}</div>`;
  }
}

document.getElementById("btn-refresh-audit").addEventListener("click", loadAudit);
document.getElementById("btn-verify-audit").addEventListener("click", async () => {
  const banner = document.getElementById("audit-verify-banner");
  banner.innerHTML = `<div class="trace-panel">Replaying full D1 SHA-256 hash chain and verifying MLDSA65-Ed25519 checkpoint…</div>`;
  const res = await fetch("/api/audit/verify");
  const report = await res.json();
  banner.innerHTML = `
    <div class="trace-panel ok-border">
      <div class="trace-head">
        <span class="trace-title">
          <span class="status-dot ${report.ok ? "ok" : "deny"}"></span>
          ${report.ok ? "Hash Chain & Hybrid PQ Checkpoint Verified" : "Audit Verification Failed"}
        </span>
        <span class="status-badge">${report.checked_events} events replayed</span>
      </div>
      <div class="provenance-line">Head Hash: ${escapeHtml(report.head_hash)} &middot; Checkpoint Alg: ${escapeHtml(report.checkpoint_alg || "n/a")} &middot; Verified: ${String(report.checkpoint_verified)}</div>
      ${report.error ? `<div class="provenance-line">Error: ${escapeHtml(report.error)}</div>` : ""}
    </div>
  `;
});

// ADR Explorer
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
