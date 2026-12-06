import { describe, expect, it } from "vitest";
import {
  evaluateExchangePolicy,
  type A2AAccessTokenClaims,
  type EnrolledAgentRecord,
  type GraphPolicyRule,
  type TrustDomainPolicy,
} from "../src/index.js";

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

const orchestrator: EnrolledAgentRecord = {
  id: "spiffe://acme.internal/agent/orchestrator",
  name: "Orchestrator",
  origin: "https://orchestrator.example",
  trustDomain: "acme.internal",
  role: "orchestrator",
  revocationMode: "status_list",
  active: true,
};

const researcher: EnrolledAgentRecord = {
  id: "spiffe://partner-research.external/agent/researcher",
  name: "Partner Researcher",
  origin: "https://researcher.example",
  trustDomain: "partner-research.external",
  role: "researcher",
  revocationMode: "status_list",
  active: true,
};

const executor: EnrolledAgentRecord = {
  id: "spiffe://acme.internal/agent/executor",
  name: "Executor",
  origin: "https://executor.example",
  trustDomain: "acme.internal",
  role: "executor",
  revocationMode: "introspect",
  active: true,
};

const rules: GraphPolicyRule[] = [
  {
    id: "permit-orchestrator-to-researcher",
    effect: "permit",
    description: "Allow Orchestrator to delegate read/summarize to Partner Researcher",
    callerPattern: "orchestrator",
    targetPattern: "researcher",
    allowedScopes: ["docs.read", "report.summarize"],
    maxHopDepth: 2,
  },
  {
    id: "permit-researcher-to-executor",
    effect: "permit",
    description: "Allow Partner Researcher to invoke Executor summarize action",
    callerPattern: "researcher",
    targetPattern: "executor",
    allowedScopes: ["report.summarize"],
    maxHopDepth: 3,
  },
  {
    id: "forbid-external-domain-writes",
    effect: "forbid",
    description: "External partner agents can never request write scopes",
    callerPattern: "domain:partner-research.external",
    targetPattern: "*",
    forbidWriteScopes: true,
  },
];

function makeParentToken(overrides: Partial<A2AAccessTokenClaims> = {}): A2AAccessTokenClaims {
  const now = Math.floor(Date.now() / 1000);
  return {
    iss: "https://broker.example",
    sub: "user:alice",
    aud: orchestrator.id,
    iat: now,
    nbf: now,
    exp: now + 120,
    jti: "at_parent_1",
    txn: "txn_1",
    hop: 0,
    scope: "docs.read report.summarize records.write",
    authorization_details: [
      {
        type: "urn:a2a-broker:action",
        actions: ["docs.read", "report.summarize", "records.write"],
        resources: ["docs:*", "reports:q4"],
      },
    ],
    cnf: { jkt: "thumb_orch" },
    status: { status_list: { idx: 1, uri: "https://broker.example/statuslist" } },
    client_id: orchestrator.id,
    caller_domain: "acme.internal",
    target_domain: "acme.internal",
    ...overrides,
  };
}

describe("Two-Stage Policy Engine & Hard Graph Invariants", () => {
  it("permits valid narrowed hybrid PQ delegation from Orchestrator to Researcher", () => {
    const res = evaluateExchangePolicy({
      callerAgent: orchestrator,
      targetAgent: researcher,
      callerDomain: internalDomain,
      targetDomain: externalDomain,
      parentToken: makeParentToken(),
      requestedScopes: ["docs.read", "report.summarize"],
      requestedDetails: [
        {
          type: "urn:a2a-broker:action",
          actions: ["docs.read", "report.summarize"],
          resources: ["docs:q4-filing", "reports:q4"],
        },
      ],
      requestedTtlSeconds: 60,
      requestedAlg: "MLDSA65-Ed25519",
      dpopAlg: "MLDSA65-Ed25519",
      rules,
    });
    expect(res.decision).toBe(true);
    expect(res.context.code).toBe("allow");
    expect(res.context.matched_permits).toContain("permit-orchestrator-to-researcher");
  });

  it("blocks scope widening beyond parent grant", () => {
    const res = evaluateExchangePolicy({
      callerAgent: orchestrator,
      targetAgent: researcher,
      callerDomain: internalDomain,
      targetDomain: externalDomain,
      parentToken: makeParentToken({ scope: "docs.read", authorization_details: [{ type: "urn:a2a-broker:action", actions: ["docs.read"], resources: ["docs:q4"] }] }),
      requestedScopes: ["docs.read", "report.summarize"],
      requestedDetails: [{ type: "urn:a2a-broker:action", actions: ["docs.read", "report.summarize"], resources: ["docs:q4"] }],
      requestedTtlSeconds: 60,
      requestedAlg: "MLDSA65-Ed25519",
      dpopAlg: "MLDSA65-Ed25519",
      rules,
    });
    expect(res.decision).toBe(false);
    expect(res.context.code).toBe("scope_widening_denied");
  });

  it("blocks delegation cycle A -> B -> A", () => {
    const res = evaluateExchangePolicy({
      callerAgent: researcher,
      targetAgent: orchestrator,
      callerDomain: externalDomain,
      targetDomain: internalDomain,
      parentToken: makeParentToken({
        aud: researcher.id,
        hop: 1,
        act: { sub: orchestrator.id },
        scope: "docs.read",
        authorization_details: [{ type: "urn:a2a-broker:action", actions: ["docs.read"], resources: ["docs:q4"] }],
      }),
      requestedScopes: ["docs.read"],
      requestedDetails: [{ type: "urn:a2a-broker:action", actions: ["docs.read"], resources: ["docs:q4"] }],
      requestedTtlSeconds: 30,
      requestedAlg: "MLDSA65-Ed25519",
      dpopAlg: "MLDSA65-Ed25519",
      rules,
    });
    expect(res.decision).toBe(false);
    expect(res.context.code).toBe("delegation_cycle_denied");
  });

  it("blocks classical EdDSA downgrade when domain requires hybrid_pq", () => {
    const res = evaluateExchangePolicy({
      callerAgent: orchestrator,
      targetAgent: researcher,
      callerDomain: internalDomain,
      targetDomain: externalDomain,
      parentToken: makeParentToken(),
      requestedScopes: ["docs.read"],
      requestedDetails: [{ type: "urn:a2a-broker:action", actions: ["docs.read"], resources: ["docs:q4"] }],
      requestedTtlSeconds: 30,
      requestedAlg: "EdDSA",
      dpopAlg: "MLDSA65-Ed25519",
      rules,
    });
    expect(res.decision).toBe(false);
    expect(res.context.code).toBe("crypto_downgrade_denied");
  });

  it("blocks external partner domain from receiving or forwarding write scopes", () => {
    const res = evaluateExchangePolicy({
      callerAgent: researcher,
      targetAgent: executor,
      callerDomain: externalDomain,
      targetDomain: internalDomain,
      parentToken: makeParentToken({
        aud: researcher.id,
        hop: 1,
        act: { sub: orchestrator.id },
      }),
      requestedScopes: ["records.write"],
      requestedDetails: [{ type: "urn:a2a-broker:action", actions: ["records.write"], resources: ["reports:q4"] }],
      requestedTtlSeconds: 30,
      requestedAlg: "MLDSA65-Ed25519",
      dpopAlg: "MLDSA65-Ed25519",
      rules,
    });
    expect(res.decision).toBe(false);
    expect(res.context.code).toBe("policy_deny");
    expect(res.context.matched_forbids).toContain("forbid-external-domain-writes");
  });
});
