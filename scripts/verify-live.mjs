const BROKER_URL = (process.argv[2] || "https://a2a-broker.thebes-labs.workers.dev").replace(/\/+$/, "");

async function req(path, init) {
  const res = await fetch(`${BROKER_URL}${path}`, init);
  const ct = res.headers.get("content-type") || "";
  const body = ct.includes("application/json") ? await res.json() : await res.text();
  return { status: res.status, ok: res.ok, body };
}

function assert(cond, msg) {
  if (!cond) {
    throw new Error(`ASSERTION FAILED: ${msg}`);
  }
}

console.log(`=== Verifying Live 5-Worker a2a-auth-broker + agent-license at ${BROKER_URL} ===\n`);

// 1. Web Console HTML
const ui = await req("/");
assert(ui.status === 200 && String(ui.body).includes("a2a-auth-broker"), "Web Console index.html failed");
console.log("✓ Web Console HTML: HTTP 200");

// 2. Live Overview & Discovery (Broker + 3 Peer Workers + Tool Checkpoint)
const overview = await req("/api/overview?refresh=1");
assert(overview.ok, `Overview failed: ${JSON.stringify(overview.body)}`);
const onlinePeers = overview.body.agents.filter((a) => a.online);
assert(onlinePeers.length === 3, `Expected 3 live peers, got ${onlinePeers.length}`);
assert(overview.body.checkpoint?.online === true, `Tool Checkpoint offline: ${JSON.stringify(overview.body.checkpoint)}`);
console.log(
  `✓ Discovery: 5/5 Workers live (Broker, ${onlinePeers.map((a) => a.name).join(", ")}, Tool Checkpoint AuthZEN 1.0)`
);

// 3. Live 3-Hop A2A + Terminal agent-license Checkpoint across all 3 Mandates
for (const mandateType of ["user_goal", "direct_request", "agent_initiated"]) {
  const chain = await req("/api/demo/run-chain", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      sub: "user:alice",
      alg: "MLDSA65-Ed25519",
      dpop_mode: "inline_jwk",
      mandate_type: mandateType,
    }),
  });
  assert(chain.ok && chain.body.ok === true, `Chain (${mandateType}) failed: ${JSON.stringify(chain.body)}`);
  const cp = chain.body.chain_result.downstream.executor.agent_license_checkpoint;
  assert(cp?.decision === "allow", `Checkpoint did not allow (${mandateType}): ${JSON.stringify(cp)}`);
  console.log(
    `✓ Live A2A + agent-license (${mandateType}): ${chain.body.total_duration_ms}ms | License+Jus=${cp.combined_license_header_bytes} B | AuthZEN=${cp.checkpoint_response.verification.authzen.context.determining_policies.join(",")}`
  );
}

// 4. Live 3-Hop Chain (kid_jku mode)
const chainKid = await req("/api/demo/run-chain", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ sub: "user:alice", alg: "MLDSA65-Ed25519", dpop_mode: "kid_jku", mandate_type: "user_goal" }),
});
assert(chainKid.ok && chainKid.body.ok === true, `3-hop kid_jku chain failed: ${JSON.stringify(chainKid.body)}`);
console.log(
  `✓ Live 3-Hop Chain (kid_jku): ${chainKid.body.total_duration_ms}ms | Hop1=${chainKid.body.chain_result.hop_1.combined_header_bytes} B`
);

// 5. Post-Quantum Benchmark
const bench = await req("/api/demo/benchmark");
assert(bench.ok && bench.body.profiles.length === 3, "Benchmark failed");
console.log("✓ Live Edge PQ Benchmark verified (3 profiles)");

// 6. All 9 Live Attack Scenarios (7 A2A + 2 agent-license Mandate attacks)
const attacks = [
  "confused_deputy",
  "stolen_token_wrong_dpop",
  "dpop_replay",
  "scope_widening_external_write",
  "delegation_cycle",
  "mid_chain_revocation",
  "pq_strip_and_downgrade",
  "mandate_basis_mismatch",
  "agent_initiated_write_and_budget",
];
console.log("✓ Live 9-Scenario Attack Lab:");
for (const scenario of attacks) {
  const res = await req("/api/lab/attack", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ scenario }),
  });
  assert(res.ok && res.body.blocked === true, `Attack '${scenario}' was NOT blocked: ${JSON.stringify(res.body)}`);
  console.log(`    [BLOCKED] ${scenario} (${res.body.duration_ms}ms) -> ${res.body.actual_code || res.body.expected_code}`);
}

// 7. Full D1 Audit Hash-Chain + Hybrid PQ Checkpoint Verification
const audit = await req("/api/audit/verify");
assert(
  audit.ok && audit.body.ok === true && audit.body.checkpoint_verified === true,
  `Audit verification failed: ${JSON.stringify(audit.body)}`
);
console.log(
  `✓ Audit Chain Verified: ${audit.body.checked_events} events replayed | checkpoint_alg=${audit.body.checkpoint_alg} | head=${audit.body.head_hash.slice(0, 16)}...`
);

// 8. ADRs API (now 9 ADRs!)
const adrs = await req("/api/adrs");
assert(adrs.ok && adrs.body.adrs.length === 9, `Expected 9 ADRs, got ${adrs.body.adrs?.length}`);
console.log(`✓ ADR Explorer API: ${adrs.body.adrs.length} ADRs served live`);

console.log("\n=== ALL 5-WORKER LIVE PRODUCTION CHECKS PASSED ===");
