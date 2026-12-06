import { describe, expect, it } from "vitest";
import {
  buildNextActChain,
  computeJwkThumbprint,
  createDpopProof,
  evaluateExchangePolicy,
  exportPublicJwks,
  flattenActChain,
  fromBase64Url,
  generateAgentKeySet,
  issueA2AAccessToken,
  signStatusListJwt,
  toBase64Url,
  toPublicJwk,
  verifyIncomingA2ARequest,
  type EnrolledAgentRecord,
  type GraphPolicyRule,
  type TrustDomainPolicy,
} from "../src/index.js";

/**
 * Full end-to-end protocol & attack simulation exercising the exact same core
 * verification pipeline used by all 4 deployed Cloudflare Workers.
 */
describe("End-to-End 3-Hop Delegation & All 7 Attack Defenses", () => {
  it("completes the 3-hop hybrid PQ chain and blocks all 7 attacks fail-closed", async () => {
    const brokerKs = await generateAgentKeySet();
    const orchKs = await generateAgentKeySet();
    const resKs = await generateAgentKeySet();
    const rogueKs = await generateAgentKeySet();

    const brokerOrigin = "https://a2a-broker.example.workers.dev";
    const orchId = "spiffe://acme.internal/agent/orchestrator";
    const resId = "spiffe://partner-research.external/agent/researcher";
    const execId = "spiffe://acme.internal/agent/executor";

    const internalDomain: TrustDomainPolicy = {
      domain: "acme.internal",
      trustLevel: "internal",
      minCryptoTier: "hybrid_pq",
      maxHopDepth: 3,
      allowWriteScopes: true,
    };
    const externalDomain: TrustDomainPolicy = {
      domain: "partner-research.external",
      trustLevel: "external",
      minCryptoTier: "hybrid_pq",
      maxHopDepth: 3,
      allowWriteScopes: false,
    };

    const orch: EnrolledAgentRecord = {
      id: orchId,
      name: "Orchestrator",
      origin: "https://orchestrator.example.workers.dev",
      trustDomain: "acme.internal",
      role: "orchestrator",
      revocationMode: "status_list",
      active: true,
    };
    const resAgent: EnrolledAgentRecord = {
      id: resId,
      name: "Partner Researcher",
      origin: "https://researcher.example.workers.dev",
      trustDomain: "partner-research.external",
      role: "researcher",
      revocationMode: "status_list",
      active: true,
    };
    const execAgent: EnrolledAgentRecord = {
      id: execId,
      name: "Executor",
      origin: "https://executor.example.workers.dev",
      trustDomain: "acme.internal",
      role: "executor",
      revocationMode: "introspect",
      active: true,
    };

    const rules: GraphPolicyRule[] = [
      {
        id: "permit-orch-res",
        effect: "permit",
        description: "Orch -> Researcher",
        callerPattern: "orchestrator",
        targetPattern: "researcher",
        allowedScopes: ["docs.read", "report.summarize"],
        maxHopDepth: 2,
      },
      {
        id: "permit-res-exec",
        effect: "permit",
        description: "Researcher -> Executor",
        callerPattern: "researcher",
        targetPattern: "executor",
        allowedScopes: ["report.summarize"],
        maxHopDepth: 3,
      },
      {
        id: "forbid-external-writes",
        effect: "forbid",
        description: "No writes for external domain",
        callerPattern: "domain:partner-research.external",
        targetPattern: "*",
        forbidWriteScopes: true,
      },
    ];

    // Simulated Durable Object state (atomic jti replay set + revoked indices/jtis)
    const seenDpopJtis = new Set<string>();
    const revokedJtis = new Set<string>();
    const revokedIndices = new Set<number>();

    const mockBrokerFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === `${brokerOrigin}/.well-known/jwks.json`) {
        return Response.json(exportPublicJwks(brokerKs));
      }
      if (url === `${brokerOrigin}/statuslist`) {
        const { jwt } = await signStatusListJwt({
          issuer: brokerOrigin,
          statusListUri: url,
          revokedIndices: Array.from(revokedIndices),
          signingKey: brokerKs.primary,
        });
        return new Response(jwt.token, { status: 200 });
      }
      if (url === `${brokerOrigin}/api/dpop/check-replay`) {
        const body = JSON.parse(String(init?.body ?? "{}")) as { jti: string };
        if (seenDpopJtis.has(body.jti)) {
          return Response.json({ accepted: false, seenBefore: true });
        }
        seenDpopJtis.add(body.jti);
        return Response.json({ accepted: true, seenBefore: false });
      }
      if (url === `${brokerOrigin}/oauth/introspect`) {
        const body = JSON.parse(String(init?.body ?? "{}")) as { jti: string };
        const isRev = revokedJtis.has(body.jti);
        return Response.json({ active: !isRev, revoked: isRev, reason: isRev ? "txn_kill_switch" : undefined });
      }
      return new Response("Not found", { status: 404 });
    };

    // Root grant for Orchestrator
    const orchJkt = await computeJwkThumbprint(toPublicJwk(orchKs.primary));
    const resJkt = await computeJwkThumbprint(toPublicJwk(resKs.primary));

    const root = issueA2AAccessToken({
      issuer: brokerOrigin,
      subject: "user:alice",
      audience: orchId,
      clientId: orchId,
      callerDomain: "acme.internal",
      targetDomain: "acme.internal",
      scopes: ["docs.read", "report.summarize", "records.write"],
      authorizationDetails: [
        { type: "urn:a2a-broker:action", actions: ["docs.read", "report.summarize", "records.write"], resources: ["docs:*", "reports:q4"] },
      ],
      cnfJkt: orchJkt,
      statusIdx: 0,
      statusListUri: `${brokerOrigin}/statuslist`,
      hop: 0,
      ttlSeconds: 180,
      signingKey: brokerKs.primary,
    });

    // Hop 1: Orchestrator -> Partner Researcher
    const eval1 = evaluateExchangePolicy({
      callerAgent: orch,
      targetAgent: resAgent,
      callerDomain: internalDomain,
      targetDomain: externalDomain,
      parentToken: root.claims,
      requestedScopes: ["docs.read", "report.summarize"],
      requestedDetails: [{ type: "urn:a2a-broker:action", actions: ["docs.read", "report.summarize"], resources: ["docs:q4-filing", "reports:q4"] }],
      requestedTtlSeconds: 60,
      requestedAlg: "MLDSA65-Ed25519",
      dpopAlg: "MLDSA65-Ed25519",
      rules,
    });
    expect(eval1.decision).toBe(true);

    const hop1 = issueA2AAccessToken({
      issuer: brokerOrigin,
      subject: root.claims.sub,
      audience: resId,
      clientId: orchId,
      callerDomain: "acme.internal",
      targetDomain: "partner-research.external",
      scopes: ["docs.read", "report.summarize"],
      authorizationDetails: [{ type: "urn:a2a-broker:action", actions: ["docs.read", "report.summarize"], resources: ["docs:q4-filing", "reports:q4"] }],
      cnfJkt: orchJkt,
      statusIdx: 1,
      statusListUri: `${brokerOrigin}/statuslist`,
      txn: root.claims.txn,
      parentJti: root.claims.jti,
      hop: 1,
      act: buildNextActChain(orchId, root.claims.act),
      ttlSeconds: 60,
      maxExp: root.claims.exp,
      signingKey: brokerKs.primary,
    });

    const resTaskUrl = `${resAgent.origin}/a2a/task`;
    const hop1Dpop = await createDpopProof({
      method: "POST",
      url: resTaskUrl,
      privateKey: orchKs.primary,
      accessToken: hop1.jwt.token,
    });

    const resVerified = await verifyIncomingA2ARequest({
      request: new Request(resTaskUrl, {
        method: "POST",
        headers: { Authorization: `DPoP ${hop1.jwt.token}`, DPoP: hop1Dpop.proof },
      }),
      expectedAudienceIds: [resId, resAgent.origin],
      requiredScopes: ["docs.read"],
      minCryptoTier: "hybrid_pq",
      brokerOrigin,
      revocationMode: "status_list",
      fetcher: mockBrokerFetch,
    });
    expect(resVerified.revocationMethod).toBe("status_list");
    expect(resVerified.tokenAlg).toBe("MLDSA65-Ed25519");

    // Hop 2: Partner Researcher -> Executor
    const eval2 = evaluateExchangePolicy({
      callerAgent: resAgent,
      targetAgent: execAgent,
      callerDomain: externalDomain,
      targetDomain: internalDomain,
      parentToken: hop1.claims,
      requestedScopes: ["report.summarize"],
      requestedDetails: [{ type: "urn:a2a-broker:action", actions: ["report.summarize"], resources: ["reports:q4"] }],
      requestedTtlSeconds: 45,
      requestedAlg: "MLDSA65-Ed25519",
      dpopAlg: "MLDSA65-Ed25519",
      rules,
    });
    expect(eval2.decision).toBe(true);

    const hop2 = issueA2AAccessToken({
      issuer: brokerOrigin,
      subject: hop1.claims.sub,
      audience: execId,
      clientId: resId,
      callerDomain: "partner-research.external",
      targetDomain: "acme.internal",
      scopes: ["report.summarize"],
      authorizationDetails: [{ type: "urn:a2a-broker:action", actions: ["report.summarize"], resources: ["reports:q4"] }],
      cnfJkt: resJkt,
      statusIdx: 2,
      statusListUri: `${brokerOrigin}/statuslist`,
      txn: hop1.claims.txn,
      parentJti: hop1.claims.jti,
      hop: 2,
      act: buildNextActChain(resId, hop1.claims.act),
      ttlSeconds: 45,
      maxExp: hop1.claims.exp,
      signingKey: brokerKs.primary,
    });

    expect(flattenActChain(hop2.claims.act)).toEqual([orchId, resId]);

    const execUrl = `${execAgent.origin}/a2a/execute`;
    const hop2Dpop = await createDpopProof({
      method: "POST",
      url: execUrl,
      privateKey: resKs.primary,
      accessToken: hop2.jwt.token,
    });

    const execVerified = await verifyIncomingA2ARequest({
      request: new Request(execUrl, {
        method: "POST",
        headers: { Authorization: `DPoP ${hop2.jwt.token}`, DPoP: hop2Dpop.proof },
      }),
      expectedAudienceIds: [execId, execAgent.origin],
      requiredScopes: ["report.summarize"],
      minCryptoTier: "hybrid_pq",
      brokerOrigin,
      revocationMode: "introspect",
      fetcher: mockBrokerFetch,
    });
    expect(execVerified.revocationMethod).toBe("introspect");

    // --- ALL 7 ATTACK SCENARIOS ---

    // Attack 1: Confused Deputy (hop1 aud=researcher sent to Executor)
    const confusedDpop = await createDpopProof({
      method: "POST",
      url: execUrl,
      privateKey: orchKs.primary,
      accessToken: hop1.jwt.token,
    });
    await expect(
      verifyIncomingA2ARequest({
        request: new Request(execUrl, {
          method: "POST",
          headers: { Authorization: `DPoP ${hop1.jwt.token}`, DPoP: confusedDpop.proof },
        }),
        expectedAudienceIds: [execId, execAgent.origin],
        requiredScopes: ["report.summarize"],
        minCryptoTier: "hybrid_pq",
        brokerOrigin,
        revocationMode: "introspect",
        fetcher: mockBrokerFetch,
      })
    ).rejects.toMatchObject({ code: "audience_mismatch" });

    // Attack 2: Stolen Token with Rogue Key (cnf.jkt mismatch)
    const rogueDpop = await createDpopProof({
      method: "POST",
      url: resTaskUrl,
      privateKey: rogueKs.primary,
      accessToken: hop1.jwt.token,
    });
    await expect(
      verifyIncomingA2ARequest({
        request: new Request(resTaskUrl, {
          method: "POST",
          headers: { Authorization: `DPoP ${hop1.jwt.token}`, DPoP: rogueDpop.proof },
        }),
        expectedAudienceIds: [resId, resAgent.origin],
        requiredScopes: ["docs.read"],
        minCryptoTier: "hybrid_pq",
        brokerOrigin,
        revocationMode: "status_list",
        fetcher: mockBrokerFetch,
      })
    ).rejects.toMatchObject({ code: "dpop_jkt_mismatch" });

    // Attack 3: DPoP Replay (re-sending hop1Dpop whose jti is already in seenDpopJtis)
    await expect(
      verifyIncomingA2ARequest({
        request: new Request(resTaskUrl, {
          method: "POST",
          headers: { Authorization: `DPoP ${hop1.jwt.token}`, DPoP: hop1Dpop.proof },
        }),
        expectedAudienceIds: [resId, resAgent.origin],
        requiredScopes: ["docs.read"],
        minCryptoTier: "hybrid_pq",
        brokerOrigin,
        revocationMode: "status_list",
        fetcher: mockBrokerFetch,
      })
    ).rejects.toMatchObject({ code: "dpop_replay_detected" });

    // Attack 4: Scope Widening (Researcher asks for records.write)
    const evalWiden = evaluateExchangePolicy({
      callerAgent: resAgent,
      targetAgent: execAgent,
      callerDomain: externalDomain,
      targetDomain: internalDomain,
      parentToken: hop1.claims,
      requestedScopes: ["records.write"],
      requestedDetails: [{ type: "urn:a2a-broker:action", actions: ["records.write"], resources: ["reports:q4"] }],
      requestedTtlSeconds: 30,
      requestedAlg: "MLDSA65-Ed25519",
      dpopAlg: "MLDSA65-Ed25519",
      rules,
    });
    expect(evalWiden.decision).toBe(false);
    expect(evalWiden.context.code).toBe("scope_widening_denied");

    // Attack 5: Delegation Cycle (Researcher -> Orchestrator)
    const evalCycle = evaluateExchangePolicy({
      callerAgent: resAgent,
      targetAgent: orch,
      callerDomain: externalDomain,
      targetDomain: internalDomain,
      parentToken: hop1.claims,
      requestedScopes: ["docs.read"],
      requestedDetails: [{ type: "urn:a2a-broker:action", actions: ["docs.read"], resources: ["docs:q4-filing"] }],
      requestedTtlSeconds: 30,
      requestedAlg: "MLDSA65-Ed25519",
      dpopAlg: "MLDSA65-Ed25519",
      rules,
    });
    expect(evalCycle.decision).toBe(false);
    expect(evalCycle.context.code).toBe("delegation_cycle_denied");

    // Attack 6: Mid-Chain txn Kill Switch (revoke hop2 & verify Executor rejects immediately)
    revokedJtis.add(hop2.claims.jti);
    revokedIndices.add(hop2.claims.status.status_list.idx);
    const hop2DpopFresh = await createDpopProof({
      method: "POST",
      url: execUrl,
      privateKey: resKs.primary,
      accessToken: hop2.jwt.token,
    });
    await expect(
      verifyIncomingA2ARequest({
        request: new Request(execUrl, {
          method: "POST",
          headers: { Authorization: `DPoP ${hop2.jwt.token}`, DPoP: hop2DpopFresh.proof },
        }),
        expectedAudienceIds: [execId, execAgent.origin],
        requiredScopes: ["report.summarize"],
        minCryptoTier: "hybrid_pq",
        brokerOrigin,
        revocationMode: "introspect",
        fetcher: mockBrokerFetch,
      })
    ).rejects.toMatchObject({ code: "token_revoked" });

    // Attack 7a: Hybrid PQ Signature Strip/Tamper (corrupt ML-DSA-65 half only)
    const parts = hop1.jwt.token.split(".");
    const sig = fromBase64Url(parts[2]!);
    sig[250] = (sig[250] ?? 0) ^ 0xff;
    const tamperedHop1 = `${parts[0]}.${parts[1]}.${toBase64Url(sig)}`;
    const freshDpop = await createDpopProof({
      method: "POST",
      url: resTaskUrl,
      privateKey: orchKs.primary,
      accessToken: tamperedHop1,
    });
    await expect(
      verifyIncomingA2ARequest({
        request: new Request(resTaskUrl, {
          method: "POST",
          headers: { Authorization: `DPoP ${tamperedHop1}`, DPoP: freshDpop.proof },
        }),
        expectedAudienceIds: [resId, resAgent.origin],
        requiredScopes: ["docs.read"],
        minCryptoTier: "hybrid_pq",
        brokerOrigin,
        revocationMode: "status_list",
        fetcher: mockBrokerFetch,
      })
    ).rejects.toMatchObject({ code: "hybrid_signature_invalid" });

    // Attack 7b: Classical EdDSA downgrade
    const evalDowngrade = evaluateExchangePolicy({
      callerAgent: orch,
      targetAgent: resAgent,
      callerDomain: internalDomain,
      targetDomain: externalDomain,
      parentToken: root.claims,
      requestedScopes: ["docs.read"],
      requestedDetails: [{ type: "urn:a2a-broker:action", actions: ["docs.read"], resources: ["docs:q4-filing"] }],
      requestedTtlSeconds: 30,
      requestedAlg: "EdDSA",
      dpopAlg: "MLDSA65-Ed25519",
      rules,
    });
    expect(evalDowngrade.decision).toBe(false);
    expect(evalDowngrade.context.code).toBe("crypto_downgrade_denied");
  });
});
