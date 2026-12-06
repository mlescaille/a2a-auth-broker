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

console.log(`=== Verifying Live a2a-auth-broker at ${BROKER_URL} ===\n`);

// 1. Web Console HTML
const ui = await req("/");
assert(ui.status === 200 && String(ui.body).includes("a2a-auth-broker"), "Web Console index.html failed");
console.log("✓ Web Console HTML: HTTP 200");

// 2. Live Overview & Peer Discovery (all 4 Workers)
const overview = await req("/api/overview?refresh=1");
assert(overview.ok, `Overview failed: ${JSON.stringify(overview.body)}`);
const onlinePeers = overview.body.agents.filter((a) => a.online);
assert(onlinePeers.length === 3, `Expected 3 live peers, got ${onlinePeers.length}: ${JSON.stringify(overview.body.agents)}`);
console.log(`✓ Discovery: 3/3 peer Workers live & JWKS pinned (${onlinePeers.map((a) => a.name).join(", ")})`);

// 3. Live 3-Hop Chain (inline_jwk + MLDSA65-Ed25519)
const chainInline = await req("/api/demo/run-chain", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ sub: "user:alice", alg: "MLDSA65-Ed25519", dpop_mode: "inline_jwk" }),
});
assert(chainInline.ok && chainInline.body.ok === true, `3-hop inline_jwk chain failed: ${JSON.stringify(chainInline.body)}`);
const h1 = chainInline.body.chain_result.hop_1;
const h2 = chainInline.body.chain_result.downstream.hop_2;
console.log(
  `✓ Live 3-Hop Chain (inline_jwk, MLDSA65-Ed25519): ${chainInline.body.total_duration_ms}ms | Hop1=${h1.combined_header_bytes} B | Hop2=${h2.combined_header_bytes} B`
);

// 4. Live 3-Hop Chain (kid_jku + MLDSA65-Ed25519)
const chainKid = await req("/api/demo/run-chain", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ sub: "user:alice", alg: "MLDSA65-Ed25519", dpop_mode: "kid_jku" }),
});
assert(chainKid.ok && chainKid.body.ok === true, `3-hop kid_jku chain failed: ${JSON.stringify(chainKid.body)}`);
console.log(
  `✓ Live 3-Hop Chain (kid_jku, MLDSA65-Ed25519): ${chainKid.body.total_duration_ms}ms | Hop1=${chainKid.body.chain_result.hop_1.combined_header_bytes} B`
);

// 5. Post-Quantum Benchmark
const bench = await req("/api/demo/benchmark");
assert(bench.ok && bench.body.profiles.length === 3, "Benchmark failed");
console.log("✓ Live Edge PQ Benchmark:");
for (const p of bench.body.profiles) {
  console.log(
    `    ${p.alg.padEnd(16)} | auth=${p.authorization_header_bytes} B | dpop_inline=${p.dpop_inline_bytes} B | dpop_kid=${p.dpop_kid_bytes} B | sign=${p.token_sign_ms}ms`
  );
}

// 6. All 7 Live Attack Scenarios
const attacks = [
  "confused_deputy",
  "stolen_token_wrong_dpop",
  "dpop_replay",
  "scope_widening_external_write",
  "delegation_cycle",
  "mid_chain_revocation",
  "pq_strip_and_downgrade",
];
console.log("✓ Live 7-Scenario Attack Lab:");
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
  audit.ok && audit.body.ok === true && audit.body.checkpoint_verified === true && audit.body.checked_events >= 10,
  `Audit verification failed: ${JSON.stringify(audit.body)}`
);
console.log(
  `✓ Audit Chain Verified: ${audit.body.checked_events} events replayed | checkpoint_alg=${audit.body.checkpoint_alg} | head=${audit.body.head_hash.slice(0, 16)}...`
);

// 8. ADRs API
const adrs = await req("/api/adrs");
assert(adrs.ok && adrs.body.adrs.length === 8, "ADRs endpoint failed");
console.log(`✓ ADR Explorer API: ${adrs.body.adrs.length} ADRs served live`);

console.log("\n=== ALL LIVE PRODUCTION CHECKS PASSED ===");
