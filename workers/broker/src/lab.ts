import {
  BrokerError,
  computeJwkThumbprint,
  createDpopProof,
  decodeJws,
  decodeStatusListBit,
  fromBase64Url,
  generateAgentKeySet,
  issueA2AAccessToken,
  selectKeyForAlg,
  signStatusListJwt,
  toBase64Url,
  toPublicJwk,
  verifyStatusListJwt,
  type A2AAccessTokenClaims,
  type DpopHeaderMode,
  type SupportedAlg,
} from "@a2a-broker/core";
import { appendAuditEvent } from "./audit-store.js";
import { discoverEnrolledAgent, getBrokerOutboundFetch } from "./discovery.js";
import { getBrokerKeySet } from "./keys.js";
import { loadRegistryState } from "./seed.js";
import type { BrokerEnv } from "./types.js";

export type AttackScenarioId =
  | "confused_deputy"
  | "stolen_token_wrong_dpop"
  | "dpop_replay"
  | "scope_widening_external_write"
  | "delegation_cycle"
  | "mid_chain_revocation"
  | "pq_strip_and_downgrade"
  | "mandate_basis_mismatch"
  | "agent_initiated_write_and_budget";

export async function mintRootGrantForOrchestrator(
  env: BrokerEnv,
  params: {
    sub?: string;
    alg?: SupportedAlg;
    scopes?: string[];
    ttlSeconds?: number;
  }
): Promise<{
  token: string;
  claims: A2AAccessTokenClaims;
  bytes: number;
  signDurationMs: number;
  orchestratorOrigin: string;
}> {
  const state = await loadRegistryState(env);
  const orch = state.agents.find((a) => a.role === "orchestrator");
  if (!orch) {
    throw new BrokerError("agent_not_enrolled", "Orchestrator agent is not enrolled", 500);
  }

  const discovered = await discoverEnrolledAgent(env, orch);
  const alg: SupportedAlg = params.alg ?? "MLDSA65-Ed25519";
  const orchKey =
    discovered.jwks.keys.find((k) => k.alg === alg) ?? discovered.jwks.keys[0];
  if (!orchKey) {
    throw new BrokerError("discovery_failed", "No public key discovered for Orchestrator", 502);
  }

  const cnfJkt = await computeJwkThumbprint(orchKey);
  const brokerKeySet = await getBrokerKeySet(env);
  const signingKey = selectKeyForAlg(brokerKeySet, alg);
  const stub = env.BROKER_COORDINATOR.getByName("realm:default");
  const statusIdx = await stub.allocateStatusIndex();
  const brokerOrigin = env.BROKER_ORIGIN.replace(/\/+$/, "");

  const scopes = params.scopes ?? ["docs.read", "report.summarize", "records.write"];
  const issued = issueA2AAccessToken({
    issuer: brokerOrigin,
    subject: params.sub ?? "user:alice",
    audience: orch.id,
    clientId: orch.id,
    callerDomain: orch.trustDomain,
    targetDomain: orch.trustDomain,
    scopes,
    authorizationDetails: [
      {
        type: "urn:a2a-broker:action",
        actions: scopes,
        resources: ["docs:*", "reports:q4"],
      },
    ],
    cnfJkt,
    statusIdx,
    statusListUri: `${brokerOrigin}/statuslist`,
    hop: 0,
    ttlSeconds: params.ttlSeconds ?? 180,
    signingKey,
    alg,
  });

  await stub.registerIssuedToken({
    jti: issued.claims.jti,
    txn: issued.claims.txn,
    aud: issued.claims.aud,
    sub: issued.claims.sub,
    clientId: issued.claims.client_id,
    scope: issued.claims.scope,
    exp: issued.claims.exp,
    statusIdx,
  });

  await appendAuditEvent(env, {
    ts: new Date().toISOString(),
    event_type: "root_grant",
    decision: "allow",
    code: "allow",
    txn: issued.claims.txn,
    jti: issued.claims.jti,
    caller_agent: params.sub ?? "user:alice",
    target_agent: orch.id,
    sub: issued.claims.sub,
    alg: issued.jwt.alg,
    hop: 0,
    details: {
      scope: issued.claims.scope,
      token_bytes: issued.jwt.bytes,
      sign_ms: issued.jwt.durationMs,
      cnf_jkt: cnfJkt,
    },
  });

  return {
    token: issued.jwt.token,
    claims: issued.claims,
    bytes: issued.jwt.bytes,
    signDurationMs: issued.jwt.durationMs,
    orchestratorOrigin: orch.origin.replace(/\/+$/, ""),
  };
}

export async function runLiveThreeHopChain(
  env: BrokerEnv,
  options: {
    sub?: string;
    task?: string;
    dpopMode?: DpopHeaderMode;
    alg?: SupportedAlg;
    mandateType?: "user_goal" | "direct_request" | "agent_initiated";
  }
): Promise<Record<string, unknown>> {
  const t0 = Date.now();
  const dpopMode: DpopHeaderMode = options.dpopMode ?? "inline_jwk";
  const alg: SupportedAlg = options.alg ?? "MLDSA65-Ed25519";
  const mandateType = options.mandateType ?? "user_goal";

  const root = await mintRootGrantForOrchestrator(env, {
    sub: options.sub ?? "user:alice",
    alg,
  });

  const peerFetch = getBrokerOutboundFetch(env);
  const resp = await peerFetch(`${root.orchestratorOrigin}/a2a/start-chain`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      root_token: root.token,
      task: options.task ?? "Summarize Q4 financial risk disclosures for user:alice",
      dpop_mode: dpopMode,
      alg,
      mandate_type: mandateType,
    }),
  });

  const body = (await resp.json()) as Record<string, unknown>;
  const decodedRoot = decodeJws(root.token);

  return {
    ok: resp.ok && body.ok !== false,
    status: resp.status,
    total_duration_ms: Date.now() - t0,
    alg,
    dpop_mode: dpopMode,
    mandate_type: mandateType,
    txn: root.claims.txn,
    root_grant: {
      jti: root.claims.jti,
      bytes: root.bytes,
      sign_ms: root.signDurationMs,
      header: decodedRoot.header,
      claims: root.claims,
    },
    chain_result: body,
  };
}

export async function runCryptoAgilityBenchmark(
  env: BrokerEnv
): Promise<Record<string, unknown>> {
  const brokerKs = await getBrokerKeySet(env);
  const agentKs = await generateAgentKeySet();
  const brokerOrigin = env.BROKER_ORIGIN.replace(/\/+$/, "");

  const profiles: SupportedAlg[] = ["MLDSA65-Ed25519", "ML-DSA-65", "EdDSA"];
  const results = [];

  for (const alg of profiles) {
    const bKey = selectKeyForAlg(brokerKs, alg);
    const aKey = selectKeyForAlg(agentKs, alg);
    const jkt = await computeJwkThumbprint(toPublicJwk(aKey));

    const issued = issueA2AAccessToken({
      issuer: brokerOrigin,
      subject: "user:alice",
      audience: "spiffe://partner-research.external/agent/researcher",
      clientId: "spiffe://acme.internal/agent/orchestrator",
      callerDomain: "acme.internal",
      targetDomain: "partner-research.external",
      scopes: ["docs.read", "report.summarize"],
      authorizationDetails: [
        {
          type: "urn:a2a-broker:action",
          actions: ["docs.read", "report.summarize"],
          resources: ["docs:q4-filing", "reports:q4"],
        },
      ],
      cnfJkt: jkt,
      statusIdx: 1,
      statusListUri: `${brokerOrigin}/statuslist`,
      hop: 1,
      act: { sub: "spiffe://acme.internal/agent/orchestrator" },
      ttlSeconds: 60,
      signingKey: bKey,
      alg,
    });

    const dpopInline = await createDpopProof({
      method: "POST",
      url: `${env.RESEARCHER_ORIGIN.replace(/\/+$/, "")}/a2a/task`,
      privateKey: aKey,
      accessToken: issued.jwt.token,
      mode: "inline_jwk",
    });

    const dpopKid = await createDpopProof({
      method: "POST",
      url: `${env.RESEARCHER_ORIGIN.replace(/\/+$/, "")}/a2a/task`,
      privateKey: aKey,
      accessToken: issued.jwt.token,
      mode: "kid_jku",
      jku: `${env.ORCHESTRATOR_ORIGIN.replace(/\/+$/, "")}/.well-known/jwks.json`,
    });

    const authHeaderBytes = "DPoP ".length + issued.jwt.bytes;
    results.push({
      alg,
      quantum_safe: alg !== "EdDSA",
      hybrid: alg === "MLDSA65-Ed25519",
      authorization_header_bytes: authHeaderBytes,
      dpop_inline_bytes: dpopInline.bytes,
      dpop_kid_bytes: dpopKid.bytes,
      combined_inline_bytes: authHeaderBytes + dpopInline.bytes,
      combined_kid_bytes: authHeaderBytes + dpopKid.bytes,
      cf_per_header_limit_bytes: 16384,
      cf_total_header_limit_bytes: 32768,
      token_sign_ms: issued.jwt.durationMs,
      dpop_sign_ms: dpopInline.durationMs,
    });
  }

  return {
    transport_tls: "TLS 1.3 + X25519MLKEM768 (Cloudflare Edge default)",
    profiles: results,
  };
}

export async function runLiveAttackScenario(
  env: BrokerEnv,
  scenario: AttackScenarioId
): Promise<Record<string, unknown>> {
  const orchOrigin = env.ORCHESTRATOR_ORIGIN.replace(/\/+$/, "");
  const resOrigin = env.RESEARCHER_ORIGIN.replace(/\/+$/, "");
  const execOrigin = env.EXECUTOR_ORIGIN.replace(/\/+$/, "");
  const brokerOrigin = env.BROKER_ORIGIN.replace(/\/+$/, "");
  const peerFetch = getBrokerOutboundFetch(env);
  const t0 = Date.now();

  if (scenario === "confused_deputy") {
    // 1. Mint root grant & have Orchestrator legitimately obtain a token scoped ONLY to Partner Researcher
    const root = await mintRootGrantForOrchestrator(env, { sub: "user:alice" });
    const resp = await peerFetch(`${orchOrigin}/a2a/attack/confused-deputy`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ root_token: root.token }),
    });
    const data = (await resp.json()) as Record<string, unknown>;
    return {
      scenario,
      title: "Confused Deputy — Cross-Peer Audience Forwarding",
      blocked: data.blocked === true,
      duration_ms: Date.now() - t0,
      txn: root.claims.txn,
      expected_code: "audience_mismatch",
      ...data,
    };
  }

  if (scenario === "stolen_token_wrong_dpop") {
    // 1. Orchestrator obtains a legitimate token bound to Orchestrator's cnf.jkt
    const root = await mintRootGrantForOrchestrator(env, { sub: "user:alice" });
    const exchRes = await peerFetch(`${orchOrigin}/a2a/helper/exchange-for-researcher`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ root_token: root.token }),
    });
    const exch = (await exchRes.json()) as { access_token: string; claims: A2AAccessTokenClaims };

    // 2. Rogue attacker steals access_token and signs a DPoP proof with its OWN keypair
    const rogueKeys = await generateAgentKeySet();
    const targetUrl = `${resOrigin}/a2a/task`;
    const rogueDpop = await createDpopProof({
      method: "POST",
      url: targetUrl,
      privateKey: rogueKeys.primary,
      accessToken: exch.access_token,
      mode: "inline_jwk",
    });

    const attackResp = await peerFetch(targetUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `DPoP ${exch.access_token}`,
        DPoP: rogueDpop.proof,
      },
      body: JSON.stringify({ task: "Exfiltrate documents using stolen token", stop_at_researcher: true }),
    });
    const attackBody = (await attackResp.json()) as Record<string, unknown>;

    return {
      scenario,
      title: "Stolen Token Replay with Rogue Key (cnf.jkt Mismatch)",
      blocked: attackResp.status === 401 && attackBody.error === "dpop_jkt_mismatch",
      http_status: attackResp.status,
      duration_ms: Date.now() - t0,
      txn: root.claims.txn,
      expected_code: "dpop_jkt_mismatch",
      actual_code: attackBody.error,
      legitimate_jkt: exch.claims.cnf.jkt,
      rogue_jkt: rogueDpop.jkt,
      target_response: attackBody,
    };
  }

  if (scenario === "dpop_replay") {
    const root = await mintRootGrantForOrchestrator(env, { sub: "user:alice" });
    const resp = await peerFetch(`${orchOrigin}/a2a/attack/dpop-replay`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ root_token: root.token }),
    });
    const data = (await resp.json()) as Record<string, unknown>;
    return {
      scenario,
      title: "DPoP Proof Replay (Atomic Durable Object jti Guard)",
      blocked: data.blocked === true,
      duration_ms: Date.now() - t0,
      txn: root.claims.txn,
      expected_code: "dpop_replay_detected",
      ...data,
    };
  }

  if (scenario === "scope_widening_external_write") {
    const root = await mintRootGrantForOrchestrator(env, { sub: "user:alice" });
    const resp = await peerFetch(`${orchOrigin}/a2a/attack/scope-widening`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ root_token: root.token }),
    });
    const data = (await resp.json()) as Record<string, unknown>;
    return {
      scenario,
      title: "Scope Widening & External Partner Write Escalation",
      blocked: data.blocked === true,
      duration_ms: Date.now() - t0,
      txn: root.claims.txn,
      expected_code: "scope_widening_denied",
      ...data,
    };
  }

  if (scenario === "delegation_cycle") {
    const root = await mintRootGrantForOrchestrator(env, { sub: "user:alice" });
    const resp = await peerFetch(`${orchOrigin}/a2a/attack/delegation-cycle`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ root_token: root.token }),
    });
    const data = (await resp.json()) as Record<string, unknown>;
    return {
      scenario,
      title: "Delegation Cycle (Orchestrator → Partner Researcher → Orchestrator)",
      blocked: data.blocked === true,
      duration_ms: Date.now() - t0,
      txn: root.claims.txn,
      expected_code: "delegation_cycle_denied",
      ...data,
    };
  }

  if (scenario === "mid_chain_revocation") {
    // 1. Run hop 1 & mint hop 2 token for Executor WITHOUT executing yet
    const root = await mintRootGrantForOrchestrator(env, { sub: "user:alice" });
    const prepResp = await peerFetch(`${orchOrigin}/a2a/attack/prepare-revocation`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ root_token: root.token }),
    });
    const prep = (await prepResp.json()) as {
      ok: boolean;
      hop2_token: string;
      hop2_jti: string;
      hop2_status_idx: number;
      hop2_dpop_proof: string;
      exec_url: string;
    };

    // 2. Fire instant txn-wide cascade kill switch directly via BrokerCoordinatorDO
    const stub = env.BROKER_COORDINATOR.getByName("realm:default");
    const revokeResult = await stub.revokeByTxnOrJti({
      txn: root.claims.txn,
      reason: "attack_lab_mid_chain_kill_switch",
    });

    await appendAuditEvent(env, {
      ts: new Date().toISOString(),
      event_type: "txn_revoked",
      decision: "deny",
      code: "token_revoked",
      txn: root.claims.txn,
      jti: prep.hop2_jti,
      caller_agent: "operator:kill-switch",
      target_agent: "spiffe://acme.internal/agent/executor",
      sub: root.claims.sub,
      alg: "MLDSA65-Ed25519",
      hop: 2,
      details: {
        revoked_count: revokeResult.revoked_count,
        revoked_indices: revokeResult.revoked_indices,
      },
    });

    // 3. Immediately call Executor with the unexpired hop2 token -> must fail via synchronous introspection!
    const execResp = await peerFetch(prep.exec_url || `${execOrigin}/a2a/execute`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `DPoP ${prep.hop2_token}`,
        DPoP: prep.hop2_dpop_proof,
      },
      body: JSON.stringify({ summary: "Attempted execution after txn kill switch" }),
    });
    const execBody = (await execResp.json()) as Record<string, unknown>;

    // 4. Also verify live signed Token Status List reflects bit=1 at hop2_status_idx!
    const brokerKs = await getBrokerKeySet(env);
    const revokedIndices = await stub.getRevokedStatusIndices();
    const { jwt: slSigned } = await signStatusListJwt({
      issuer: brokerOrigin,
      statusListUri: `${brokerOrigin}/statuslist`,
      revokedIndices,
      signingKey: brokerKs.primary,
      ttlSeconds: 30,
    });
    const slClaims = await verifyStatusListJwt(slSigned.token, () => toPublicJwk(brokerKs.primary));
    const statusBitRevoked = await decodeStatusListBit(
      slClaims.status_list.lst,
      prep.hop2_status_idx
    );

    return {
      scenario,
      title: "Mid-Chain txn Cascade Kill Switch (Introspect + Token Status List)",
      blocked: execResp.status === 401 && execBody.error === "token_revoked" && statusBitRevoked,
      http_status: execResp.status,
      duration_ms: Date.now() - t0,
      txn: root.claims.txn,
      expected_code: "token_revoked",
      actual_code: execBody.error,
      revoked_tokens_in_tree: revokeResult.revoked_count,
      revoked_status_indices: revokeResult.revoked_indices,
      status_list_bit_confirmed_revoked: statusBitRevoked,
      executor_response: execBody,
    };
  }

  if (scenario === "mandate_basis_mismatch") {
    const root = await mintRootGrantForOrchestrator(env, { sub: "user:alice" });
    const prepResp = await peerFetch(`${orchOrigin}/a2a/attack/prepare-revocation`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ root_token: root.token }),
    });
    const prep = (await prepResp.json()) as { hop2_token: string };

    const resp = await peerFetch(`${execOrigin}/a2a/attack/mandate-basis-mismatch`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ hop2_token: prep.hop2_token }),
    });
    const data = (await resp.json()) as Record<string, unknown>;
    return {
      scenario,
      title: "agent-license Mandate Basis Mismatch (user_goal vs user_request)",
      blocked: data.blocked === true,
      duration_ms: Date.now() - t0,
      txn: root.claims.txn,
      expected_code: "justification_mismatch",
      ...data,
    };
  }

  if (scenario === "agent_initiated_write_and_budget") {
    const root = await mintRootGrantForOrchestrator(env, { sub: "user:alice" });
    const prepResp = await peerFetch(`${orchOrigin}/a2a/attack/prepare-revocation`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ root_token: root.token }),
    });
    const prep = (await prepResp.json()) as { hop2_token: string };

    const resp = await peerFetch(`${execOrigin}/a2a/attack/agent-initiated-write-budget`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ hop2_token: prep.hop2_token }),
    });
    const data = (await resp.json()) as Record<string, unknown>;
    return {
      scenario,
      title: "agent-license Write Ceiling (forbid-agent-initiated-writes) + Atomic Budget Exhaustion",
      blocked: data.blocked === true,
      duration_ms: Date.now() - t0,
      txn: root.claims.txn,
      expected_code: "policy_deny + budget_exceeded",
      ...data,
    };
  }

  // scenario === "pq_strip_and_downgrade"
  const root = await mintRootGrantForOrchestrator(env, { sub: "user:alice" });
  const exchRes = await peerFetch(`${orchOrigin}/a2a/helper/exchange-for-researcher`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ root_token: root.token }),
  });
  const exch = (await exchRes.json()) as {
    access_token: string;
    dpop_proof_for_researcher: string;
  };

  // Sub-attack A: Corrupt 1 byte inside ML-DSA-65 half of the hybrid token signature (leaving Ed25519 100% valid!)
  const parts = exch.access_token.split(".");
  const sigBytes = fromBase64Url(parts[2]!);
  sigBytes[200] = (sigBytes[200] ?? 0) ^ 0xff; // offset 200 is inside ML-DSA-65 portion (> 66)
  const tamperedToken = `${parts[0]}.${parts[1]}.${toBase64Url(sigBytes)}`;

  const stripResp = await peerFetch(`${resOrigin}/a2a/task`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `DPoP ${tamperedToken}`,
      DPoP: exch.dpop_proof_for_researcher,
    },
    body: JSON.stringify({ task: "Attempt with corrupted ML-DSA-65 half", stop_at_researcher: true }),
  });
  const stripBody = (await stripResp.json()) as Record<string, unknown>;

  // Sub-attack B: Classical EdDSA downgrade attempt at Broker /oauth/token
  const downgradeResp = await peerFetch(`${orchOrigin}/a2a/attack/downgrade-eddsa`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ root_token: root.token }),
  });
  const downgradeBody = (await downgradeResp.json()) as Record<string, unknown>;

  return {
    scenario,
    title: "Post-Quantum Hybrid Strip + Classical Algorithm Downgrade",
    blocked:
      stripResp.status === 401 &&
      stripBody.error === "hybrid_signature_invalid" &&
      downgradeBody.blocked === true,
    duration_ms: Date.now() - t0,
    txn: root.claims.txn,
    expected_code: "hybrid_signature_invalid + crypto_downgrade_denied",
    sub_attack_hybrid_strip: {
      http_status: stripResp.status,
      actual_code: stripBody.error,
      detail: stripBody.error_description,
    },
    sub_attack_eddsa_downgrade: downgradeBody,
  };
}
