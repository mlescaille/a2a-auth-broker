import { describe, expect, it } from "vitest";
import {
  AGENT_LICENSE_TOOL_TYPE,
  computeUserRequestHash,
  createAgentJustification,
  exportPublicJwks,
  fromBase64Url,
  generateAgentKeySet,
  issueAgentLicense,
  issueUserRequestToken,
  toBase64Url,
} from "@a2a-broker/core";
import checkpointWorker, { type CheckpointEnv } from "../src/index.js";

async function createTestHarness() {
  const brokerKs = await generateAgentKeySet();
  const execKs = await generateAgentKeySet();
  const userKs = await generateAgentKeySet();

  const brokerOrigin = "https://a2a-broker.test.workers.dev";
  const execOrigin = "https://a2a-agent-executor.test.workers.dev";
  const checkpointOrigin = "https://a2a-tool-checkpoint.test.workers.dev";
  const execId = "spiffe://acme.internal/agent/executor";

  const seenJtis = new Set<string>();
  const budgets = new Map<string, number>();
  const revokedTxns = new Set<string>();
  const auditEvents: Array<Record<string, unknown>> = [];

  const brokerSvc = {
    async fetch(input: Request | string | URL, init?: RequestInit): Promise<Response> {
      const req = input instanceof Request ? input : new Request(String(input), init);
      const url = new URL(req.url);

      if (url.pathname === "/.well-known/jwks.json") {
        return Response.json(exportPublicJwks(brokerKs));
      }
      if (url.pathname === "/api/dpop/check-replay") {
        const body = (await req.json()) as { jti: string };
        if (seenJtis.has(body.jti)) {
          return Response.json({ accepted: false, seenBefore: true });
        }
        seenJtis.add(body.jti);
        return Response.json({ accepted: true, seenBefore: false });
      }
      if (url.pathname === "/api/checkpoint/budget") {
        const body = (await req.json()) as { license_jti: string; max_calls?: number };
        const used = budgets.get(body.license_jti) ?? 0;
        if (body.max_calls !== undefined && used >= body.max_calls) {
          return Response.json({ allowed: false, used });
        }
        const next = used + 1;
        budgets.set(body.license_jti, next);
        return Response.json({ allowed: true, used: next });
      }
      if (url.pathname === "/api/checkpoint/check-revoked") {
        const body = (await req.json()) as { txn?: string };
        const isRev = Boolean(body.txn && revokedTxns.has(body.txn));
        return Response.json({ revoked: isRev });
      }
      if (url.pathname === "/api/audit/peer-event") {
        const body = (await req.json()) as Record<string, unknown>;
        auditEvents.push(body);
        return Response.json({ ok: true, seq: auditEvents.length });
      }
      return new Response("not found", { status: 404 });
    },
  };

  const execSvc = {
    async fetch(input: Request | string | URL): Promise<Response> {
      const url = new URL(input instanceof Request ? input.url : String(input));
      if (url.pathname === "/.well-known/jwks.json") {
        return Response.json(exportPublicJwks(execKs));
      }
      return new Response("not found", { status: 404 });
    },
  };

  const env: CheckpointEnv = {
    BROKER_SVC: brokerSvc as unknown as Fetcher,
    EXECUTOR_SVC: execSvc as unknown as Fetcher,
    CHECKPOINT_ORIGIN: checkpointOrigin,
    BROKER_ORIGIN: brokerOrigin,
    EXECUTOR_ID: execId,
    EXECUTOR_ORIGIN: execOrigin,
  };

  return {
    env,
    brokerKs,
    execKs,
    userKs,
    brokerOrigin,
    execOrigin,
    checkpointOrigin,
    execId,
    revokedTxns,
    auditEvents,
  };
}

describe("a2a-tool-checkpoint Worker HTTP Integration", () => {
  it("serves /health, /.well-known/authzen-configuration, and POST /access/v1/evaluation", async () => {
    const { env, checkpointOrigin } = await createTestHarness();

    const health = await checkpointWorker.fetch(new Request(`${checkpointOrigin}/health`), env);
    expect(health.status).toBe(200);
    expect(await health.json()).toMatchObject({
      ok: true,
      service: "a2a-tool-checkpoint",
      spec: "agent-license/v1+pq",
    });

    const discovery = await checkpointWorker.fetch(
      new Request(`${checkpointOrigin}/.well-known/authzen-configuration`),
      env
    );
    expect(discovery.status).toBe(200);
    expect(await discovery.json()).toMatchObject({
      spec_version: "1.0",
      access_evaluation_endpoint: `${checkpointOrigin}/access/v1/evaluation`,
      policies: [
        "permit-bound-call",
        "forbid-agent-initiated-writes",
        "forbid-direct-request-inexact",
      ],
    });

    const denyWrite = await checkpointWorker.fetch(
      new Request(`${checkpointOrigin}/access/v1/evaluation`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: { name: "reports.write" },
          context: {
            mandate: "agent_initiated",
            justification_ok: true,
            in_scope: true,
            request_match: true,
            within_budget: true,
            chain_ok: true,
            mandate_ok: true,
            basis_ok: true,
            exact_match: true,
          },
        }),
      }),
      env
    );
    expect(denyWrite.status).toBe(200);
    expect(await denyWrite.json()).toMatchObject({
      decision: false,
      context: {
        cedar_decision: "deny",
        determining_policies: ["forbid-agent-initiated-writes"],
      },
    });
  });

  it("allows valid user_goal invocation, records audit, and enforces replay & budget caps", async () => {
    const h = await createTestHarness();
    const userReq = issueUserRequestToken({
      userSub: "user:alice",
      issuerAud: h.brokerOrigin,
      agentId: h.execId,
      mandate: { type: "user_goal", goal: "Summarize Q4 risk disclosures" },
      authorizationDetails: [
        {
          type: AGENT_LICENSE_TOOL_TYPE,
          actions: ["report.summarize"],
          locations: ["reports:q4"],
          budget: { max_calls: 1 },
        },
      ],
      signingKey: h.userKs.primary,
    });
    const reqHash = await computeUserRequestHash(userReq.jwt.token);

    const lic = issueAgentLicense({
      issuer: h.brokerOrigin,
      checkpointAud: h.checkpointOrigin,
      sub: "user:alice",
      agentId: h.execId,
      act: {
        sub: h.execId,
        act: { sub: "spiffe://partner-research.external/agent/researcher" },
      },
      mandate: { type: "user_goal", goal: "Summarize Q4 risk disclosures" },
      authorizationDetails: [
        {
          type: AGENT_LICENSE_TOOL_TYPE,
          actions: ["report.summarize"],
          locations: ["reports:q4"],
          budget: { max_calls: 1 },
        },
      ],
      txn: userReq.claims.jti,
      reqHash,
      signingKey: h.brokerKs.primary,
    });

    const jus1 = createAgentJustification({
      agentId: h.execId,
      sub: "user:alice",
      checkpointAud: h.checkpointOrigin,
      licenseJti: lic.claims.jti,
      txn: lic.claims.txn,
      reqHash,
      mandateType: "user_goal",
      basis: "user_goal",
      goal: "Summarize Q4 risk disclosures",
      action: "report.summarize",
      location: "reports:q4",
      why: "Summarizing Q4 risk disclosures directly fulfills the user goal.",
      signingKey: h.execKs.primary,
    });

    // 1. Legitimate first call succeeds & records checkpoint_allow audit event
    const okResp = await checkpointWorker.fetch(
      new Request(`${h.checkpointOrigin}/v1/invoke`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Agent-License": lic.jwt.token,
          "Agent-Justification": jus1.jwt.token,
        },
        body: JSON.stringify({
          action: "report.summarize",
          resource: { type: "reports", id: "q4" },
          user_request: userReq.jwt.token,
        }),
      }),
      h.env
    );
    expect(okResp.status).toBe(200);
    const okBody = (await okResp.json()) as Record<string, unknown>;
    expect(okBody.decision).toBe("allow");
    expect(h.auditEvents.at(-1)?.event_type).toBe("checkpoint_allow");

    // 2. Replaying jus1 fails atomically with justification_replay
    const replayResp = await checkpointWorker.fetch(
      new Request(`${h.checkpointOrigin}/v1/invoke`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Agent-License": lic.jwt.token,
          "Agent-Justification": jus1.jwt.token,
        },
        body: JSON.stringify({
          action: "report.summarize",
          resource: { type: "reports", id: "q4" },
        }),
      }),
      h.env
    );
    expect(replayResp.status).toBe(403);
    expect(await replayResp.json()).toMatchObject({
      decision: "deny",
      code: "justification_replay",
    });

    // 3. Fresh jus2 fails atomically with budget_exceeded (max_calls=1 already consumed)
    const jus2 = createAgentJustification({
      agentId: h.execId,
      sub: "user:alice",
      checkpointAud: h.checkpointOrigin,
      licenseJti: lic.claims.jti,
      txn: lic.claims.txn,
      reqHash,
      mandateType: "user_goal",
      basis: "user_goal",
      goal: "Summarize Q4 risk disclosures",
      action: "report.summarize",
      location: "reports:q4",
      why: "Attempting a second call beyond max_calls=1 budget ceiling.",
      signingKey: h.execKs.primary,
    });
    const budgetResp = await checkpointWorker.fetch(
      new Request(`${h.checkpointOrigin}/v1/invoke`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Agent-License": lic.jwt.token,
          "Agent-Justification": jus2.jwt.token,
        },
        body: JSON.stringify({
          action: "report.summarize",
          resource: { type: "reports", id: "q4" },
        }),
      }),
      h.env
    );
    expect(budgetResp.status).toBe(403);
    expect(await budgetResp.json()).toMatchObject({
      decision: "deny",
      code: "budget_exceeded",
    });
  });

  it("blocks req_hash tampering, txn cascade revocation, classical downgrade, and hybrid PQ strip", async () => {
    const h = await createTestHarness();
    const reqHash = await computeUserRequestHash("authentic.user.request");

    const lic = issueAgentLicense({
      issuer: h.brokerOrigin,
      checkpointAud: h.checkpointOrigin,
      sub: "user:alice",
      agentId: h.execId,
      act: { sub: h.execId },
      mandate: {
        type: "direct_request",
        action: "report.summarize",
        location: "reports:q4",
      },
      authorizationDetails: [
        {
          type: AGENT_LICENSE_TOOL_TYPE,
          actions: ["report.summarize"],
          locations: ["reports:q4"],
          budget: { max_calls: 5 },
        },
      ],
      txn: "txn_direct_99",
      reqHash,
      signingKey: h.brokerKs.primary,
    });

    const makeJus = () =>
      createAgentJustification({
        agentId: h.execId,
        sub: "user:alice",
        checkpointAud: h.checkpointOrigin,
        licenseJti: lic.claims.jti,
        txn: lic.claims.txn,
        reqHash,
        mandateType: "direct_request",
        basis: "user_request",
        action: "report.summarize",
        location: "reports:q4",
        why: "Executing direct user request on reports:q4 via report.summarize.",
        signingKey: h.execKs.primary,
      });

    // 1. Tampered user_request fails req_hash check
    const badReqResp = await checkpointWorker.fetch(
      new Request(`${h.checkpointOrigin}/v1/invoke`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Agent-License": lic.jwt.token,
          "Agent-Justification": makeJus().jwt.token,
        },
        body: JSON.stringify({
          action: "report.summarize",
          resource: { type: "reports", id: "q4" },
          user_request: "tampered.user.request",
        }),
      }),
      h.env
    );
    expect(badReqResp.status).toBe(403);
    expect(await badReqResp.json()).toMatchObject({ code: "request_hash_mismatch" });

    // 2. Corrupted ML-DSA-65 half of Agent-License fails closed (hybrid_signature_invalid)
    const parts = lic.jwt.token.split(".");
    const sig = fromBase64Url(parts[2]!);
    sig[220] = (sig[220] ?? 0) ^ 0xff;
    const tamperedLic = `${parts[0]}.${parts[1]}.${toBase64Url(sig)}`;
    const stripResp = await checkpointWorker.fetch(
      new Request(`${h.checkpointOrigin}/v1/invoke`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Agent-License": tamperedLic,
          "Agent-Justification": makeJus().jwt.token,
        },
        body: JSON.stringify({
          action: "report.summarize",
          resource: { type: "reports", id: "q4" },
        }),
      }),
      h.env
    );
    expect(stripResp.status).toBe(403);
    expect(await stripResp.json()).toMatchObject({ code: "hybrid_signature_invalid" });

    // 3. Classical EdDSA license rejected by hybrid_pq tier (crypto_downgrade_denied)
    const classicalLic = issueAgentLicense({
      issuer: h.brokerOrigin,
      checkpointAud: h.checkpointOrigin,
      sub: "user:alice",
      agentId: h.execId,
      act: { sub: h.execId },
      mandate: { type: "direct_request", action: "report.summarize", location: "reports:q4" },
      authorizationDetails: [
        { type: AGENT_LICENSE_TOOL_TYPE, actions: ["report.summarize"], locations: ["reports:q4"] },
      ],
      txn: "txn_eddsa_1",
      reqHash,
      signingKey: h.brokerKs.ed25519,
    });
    const downgradeResp = await checkpointWorker.fetch(
      new Request(`${h.checkpointOrigin}/v1/invoke`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Agent-License": classicalLic.jwt.token,
          "Agent-Justification": makeJus().jwt.token,
        },
        body: JSON.stringify({
          action: "report.summarize",
          resource: { type: "reports", id: "q4" },
        }),
      }),
      h.env
    );
    expect(downgradeResp.status).toBe(403);
    expect(await downgradeResp.json()).toMatchObject({ code: "crypto_downgrade_denied" });

    // 4. Revoked txn rejected immediately at Checkpoint
    h.revokedTxns.add("txn_direct_99");
    const revResp = await checkpointWorker.fetch(
      new Request(`${h.checkpointOrigin}/v1/invoke`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Agent-License": lic.jwt.token,
          "Agent-Justification": makeJus().jwt.token,
        },
        body: JSON.stringify({
          action: "report.summarize",
          resource: { type: "reports", id: "q4" },
        }),
      }),
      h.env
    );
    expect(revResp.status).toBe(403);
    expect(await revResp.json()).toMatchObject({ code: "token_revoked" });
  });

  it("returns 400 invalid_request on malformed JSON and includes security headers", async () => {
    const h = await createTestHarness();

    const healthResp = await checkpointWorker.fetch(
      new Request(`${h.checkpointOrigin}/health`),
      h.env
    );
    expect(healthResp.status).toBe(200);
    expect(healthResp.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(healthResp.headers.get("X-Frame-Options")).toBe("DENY");

    const badEval = await checkpointWorker.fetch(
      new Request(`${h.checkpointOrigin}/access/v1/evaluation`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{bad-json",
      }),
      h.env
    );
    expect(badEval.status).toBe(400);
    expect(await badEval.json()).toMatchObject({ error: "invalid_request" });

    const arrayInvoke = await checkpointWorker.fetch(
      new Request(`${h.checkpointOrigin}/v1/invoke`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "[\"not-an-object\"]",
      }),
      h.env
    );
    expect(arrayInvoke.status).toBe(400);
    expect(await arrayInvoke.json()).toMatchObject({ error: "invalid_request" });
  });
});
