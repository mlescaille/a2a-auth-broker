import { describe, expect, it } from "vitest";
import {
  assessCheckpointInvocation,
  computeUserRequestHash,
  createAgentJustification,
  generateAgentKeySet,
  issueAgentLicense,
  issueUserRequestToken,
  toPublicJwk,
} from "../src/index.js";

describe("agent-license Integration (spec/LICENSE-FORMAT.md + Hybrid PQ)", () => {
  it("allows a valid user_goal license + justification through Checkpoint & AuthZEN", async () => {
    const brokerKs = await generateAgentKeySet();
    const execKs = await generateAgentKeySet();
    const userKs = await generateAgentKeySet();

    const issuer = "https://a2a-broker.example.workers.dev";
    const checkpointAud = "https://a2a-tool-checkpoint.example.workers.dev";
    const execId = "spiffe://acme.internal/agent/executor";

    const userReq = issueUserRequestToken({
      userSub: "user:alice",
      issuerAud: issuer,
      agentId: execId,
      mandate: { type: "user_goal", goal: "Summarize Q4 risk disclosures" },
      authorizationDetails: [
        {
          type: "urn:agent-license:tool",
          actions: ["report.summarize"],
          locations: ["reports:q4"],
          budget: { max_calls: 2 },
        },
      ],
      signingKey: userKs.primary,
    });
    const reqHash = await computeUserRequestHash(userReq.jwt.token);

    const lic = issueAgentLicense({
      issuer,
      checkpointAud,
      sub: "user:alice",
      agentId: execId,
      act: {
        sub: execId,
        act: {
          sub: "spiffe://partner-research.external/agent/researcher",
          act: { sub: "spiffe://acme.internal/agent/orchestrator" },
        },
      },
      mandate: { type: "user_goal", goal: "Summarize Q4 risk disclosures" },
      authorizationDetails: [
        {
          type: "urn:agent-license:tool",
          actions: ["report.summarize"],
          locations: ["reports:q4"],
          budget: { max_calls: 2 },
        },
      ],
      txn: userReq.claims.jti,
      reqHash,
      signingKey: brokerKs.primary,
    });

    const jus = createAgentJustification({
      agentId: execId,
      sub: "user:alice",
      checkpointAud,
      licenseJti: lic.claims.jti,
      txn: lic.claims.txn,
      reqHash,
      mandateType: "user_goal",
      basis: "user_goal",
      goal: "Summarize Q4 risk disclosures",
      action: "report.summarize",
      location: "reports:q4",
      why: "Producing the Q4 risk summary directly fulfills the user goal.",
      signingKey: execKs.primary,
    });

    const seenJtis = new Set<string>();
    const counts = new Map<string, number>();

    const res = await assessCheckpointInvocation({
      licenseJwt: lic.jwt.token,
      justificationJwt: jus.jwt.token,
      action: "report.summarize",
      location: "reports:q4",
      expectedIssuer: issuer,
      expectedCheckpointAud: checkpointAud,
      userRequestJwt: userReq.jwt.token,
      resolveIssuerKey: () => toPublicJwk(brokerKs.primary),
      resolveAgentKey: () => toPublicJwk(execKs.primary),
      checkJustificationReplay: async (jti) => {
        if (seenJtis.has(jti)) return false;
        seenJtis.add(jti);
        return true;
      },
      consumeLicenseBudget: async (licJti, max) => {
        const next = (counts.get(licJti) ?? 0) + 1;
        if (max !== undefined && next > max) return { allowed: false, used: counts.get(licJti) ?? 0 };
        counts.set(licJti, next);
        return { allowed: true, used: next };
      },
    });

    expect(res.decision).toBe("allow");
    expect(res.authzen?.context.determining_policies).toContain("permit-bound-call");
    expect(res.budget_used).toBe(1);

    // Replaying the exact same justification jti fails closed
    const replayRes = await assessCheckpointInvocation({
      licenseJwt: lic.jwt.token,
      justificationJwt: jus.jwt.token,
      action: "report.summarize",
      location: "reports:q4",
      expectedIssuer: issuer,
      expectedCheckpointAud: checkpointAud,
      resolveIssuerKey: () => toPublicJwk(brokerKs.primary),
      resolveAgentKey: () => toPublicJwk(execKs.primary),
      checkJustificationReplay: async (jti) => !seenJtis.has(jti),
      consumeLicenseBudget: async () => ({ allowed: true, used: 2 }),
    });
    expect(replayRes.decision).toBe("deny");
    expect(replayRes.code).toBe("justification_replay");
  });

  it("blocks mandate basis mismatch, agent_initiated writes, and budget exhaustion", async () => {
    const brokerKs = await generateAgentKeySet();
    const execKs = await generateAgentKeySet();
    const issuer = "https://a2a-broker.example.workers.dev";
    const checkpointAud = "https://a2a-tool-checkpoint.example.workers.dev";
    const execId = "spiffe://acme.internal/agent/executor";
    const reqHash = await computeUserRequestHash("fake.user.req");

    // 1. Mandate basis mismatch: user_goal license paired with basis=user_request
    const goalLic = issueAgentLicense({
      issuer,
      checkpointAud,
      sub: "user:alice",
      agentId: execId,
      act: { sub: execId },
      mandate: { type: "user_goal", goal: "Summarize Q4" },
      authorizationDetails: [
        { type: "urn:agent-license:tool", actions: ["report.summarize"], locations: ["reports:q4"], budget: { max_calls: 1 } },
      ],
      txn: "txn_goal_1",
      reqHash,
      signingKey: brokerKs.primary,
    });
    const lyingJus = createAgentJustification({
      agentId: execId,
      sub: "user:alice",
      checkpointAud,
      licenseJti: goalLic.claims.jti,
      txn: "txn_goal_1",
      reqHash,
      mandateType: "user_goal",
      basis: "user_request",
      action: "report.summarize",
      location: "reports:q4",
      why: "Claiming direct user request when only a user_goal was granted.",
      signingKey: execKs.primary,
    });

    const basisDenied = await assessCheckpointInvocation({
      licenseJwt: goalLic.jwt.token,
      justificationJwt: lyingJus.jwt.token,
      action: "report.summarize",
      location: "reports:q4",
      expectedIssuer: issuer,
      expectedCheckpointAud: checkpointAud,
      resolveIssuerKey: () => toPublicJwk(brokerKs.primary),
      resolveAgentKey: () => toPublicJwk(execKs.primary),
      checkJustificationReplay: async () => true,
      consumeLicenseBudget: async () => ({ allowed: true, used: 1 }),
    });
    expect(basisDenied.decision).toBe("deny");
    expect(basisDenied.code).toBe("justification_mismatch");

    // 2. agent_initiated write blocked by AuthZEN forbid-agent-initiated-writes
    const aiLic = issueAgentLicense({
      issuer,
      checkpointAud,
      sub: "user:alice",
      agentId: execId,
      act: { sub: execId },
      mandate: { type: "agent_initiated" },
      authorizationDetails: [
        { type: "urn:agent-license:tool", actions: ["reports.write"], locations: ["reports:q4"], budget: { max_calls: 1 } },
      ],
      txn: "txn_ai_1",
      reqHash,
      signingKey: brokerKs.primary,
      skipCeilingCheckForTest: true,
    });
    const aiJus = createAgentJustification({
      agentId: execId,
      sub: "user:alice",
      checkpointAud,
      licenseJti: aiLic.claims.jti,
      txn: "txn_ai_1",
      reqHash,
      mandateType: "agent_initiated",
      basis: "agent",
      action: "reports.write",
      location: "reports:q4",
      why: "Autonomous agent attempting an unapproved write operation.",
      signingKey: execKs.primary,
    });

    const writeDenied = await assessCheckpointInvocation({
      licenseJwt: aiLic.jwt.token,
      justificationJwt: aiJus.jwt.token,
      action: "reports.write",
      location: "reports:q4",
      expectedIssuer: issuer,
      expectedCheckpointAud: checkpointAud,
      resolveIssuerKey: () => toPublicJwk(brokerKs.primary),
      resolveAgentKey: () => toPublicJwk(execKs.primary),
      checkJustificationReplay: async () => true,
      consumeLicenseBudget: async () => ({ allowed: true, used: 1 }),
    });
    expect(writeDenied.decision).toBe("deny");
    expect(writeDenied.code).toBe("policy_deny");
    expect(writeDenied.authzen?.context.determining_policies).toContain(
      "forbid-agent-initiated-writes"
    );

    // 3. Budget exhaustion
    const goodJus = createAgentJustification({
      agentId: execId,
      sub: "user:alice",
      checkpointAud,
      licenseJti: goalLic.claims.jti,
      txn: "txn_goal_1",
      reqHash,
      mandateType: "user_goal",
      basis: "user_goal",
      goal: "Summarize Q4",
      action: "report.summarize",
      location: "reports:q4",
      why: "Second call exceeding max_calls=1 license budget.",
      signingKey: execKs.primary,
    });
    const budgetDenied = await assessCheckpointInvocation({
      licenseJwt: goalLic.jwt.token,
      justificationJwt: goodJus.jwt.token,
      action: "report.summarize",
      location: "reports:q4",
      expectedIssuer: issuer,
      expectedCheckpointAud: checkpointAud,
      resolveIssuerKey: () => toPublicJwk(brokerKs.primary),
      resolveAgentKey: () => toPublicJwk(execKs.primary),
      checkJustificationReplay: async () => true,
      consumeLicenseBudget: async () => ({ allowed: false, used: 1 }),
    });
    expect(budgetDenied.decision).toBe("deny");
    expect(budgetDenied.code).toBe("budget_exceeded");
  });
});
