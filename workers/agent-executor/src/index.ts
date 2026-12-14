import {
  BrokerError,
  buildAgentCard,
  createAgentJustification,
  createDpopProof,
  createServiceRoutedFetch,
  decodeJws,
  exportPublicJwks,
  flattenActChain,
  generateAgentKeySet,
  hydrateAgentKeySetFromSecret,
  sha256Bytes,
  verifyIncomingA2ARequest,
  type AgentKeySet,
  type AgentLicenseClaims,
  type AgentMandate,
  type JustificationBasis,
  type MandateType,
} from "@a2a-broker/core";

export interface ExecutorEnv {
  BROKER_SVC?: Fetcher;
  ORCHESTRATOR_SVC?: Fetcher;
  RESEARCHER_SVC?: Fetcher;
  CHECKPOINT_SVC?: Fetcher;
  AGENT_ID: string;
  AGENT_ORIGIN: string;
  BROKER_ORIGIN: string;
  ORCHESTRATOR_ORIGIN?: string;
  RESEARCHER_ORIGIN?: string;
  CHECKPOINT_ORIGIN: string;
  AGENT_PRIVATE_KEY_JSON?: string;
  ALLOW_DEV_EPHEMERAL_KEY?: string;
}

function getPeerFetch(env: ExecutorEnv): typeof fetch {
  return createServiceRoutedFetch([
    { origin: env.BROKER_ORIGIN, service: env.BROKER_SVC },
    { origin: env.ORCHESTRATOR_ORIGIN, service: env.ORCHESTRATOR_SVC },
    { origin: env.RESEARCHER_ORIGIN, service: env.RESEARCHER_SVC },
    { origin: env.CHECKPOINT_ORIGIN, service: env.CHECKPOINT_SVC },
  ]);
}

let cachedKeySet: AgentKeySet | null = null;
let cachedHash: string | null = null;

async function getKeySet(env: ExecutorEnv): Promise<AgentKeySet> {
  if (env.AGENT_PRIVATE_KEY_JSON) {
    if (cachedKeySet && cachedHash === env.AGENT_PRIVATE_KEY_JSON) {
      return cachedKeySet;
    }
    cachedKeySet = await hydrateAgentKeySetFromSecret(env.AGENT_PRIVATE_KEY_JSON);
    cachedHash = env.AGENT_PRIVATE_KEY_JSON;
    return cachedKeySet;
  }
  if (env.ALLOW_DEV_EPHEMERAL_KEY === "true") {
    if (!cachedKeySet) {
      cachedKeySet = await generateAgentKeySet({
        ed25519Seed: await sha256Bytes("dev-ephemeral-executor-ed25519"),
        mldsa65Seed: await sha256Bytes("dev-ephemeral-executor-mldsa65"),
      });
    }
    return cachedKeySet;
  }
  throw new Error("AGENT_PRIVATE_KEY_JSON secret is missing for a2a-agent-executor");
}

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
    },
  });
}

async function reportPeerAudit(
  env: ExecutorEnv,
  payload: Record<string, unknown>
): Promise<void> {
  const brokerOrigin = env.BROKER_ORIGIN.replace(/\/+$/, "");
  const peerFetch = getPeerFetch(env);
  await peerFetch(`${brokerOrigin}/api/audit/peer-event`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  }).catch(() => {});
}

async function bridgeA2aToLicense(params: {
  env: ExecutorEnv;
  keySet: AgentKeySet;
  a2aToken: string;
  mandate: AgentMandate;
  actions: string[];
  locations: string[];
  maxCalls: number;
  testForceUnsafeCeiling?: boolean;
}) {
  const brokerOrigin = params.env.BROKER_ORIGIN.replace(/\/+$/, "");
  const bridgeUrl = `${brokerOrigin}/v1/licenses/bridge`;
  const peerFetch = getPeerFetch(params.env);
  const dpop = await createDpopProof({
    method: "POST",
    url: bridgeUrl,
    privateKey: params.keySet.primary,
    mode: "inline_jwk",
  });

  const resp = await peerFetch(bridgeUrl, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      DPoP: dpop.proof,
    },
    body: JSON.stringify({
      a2a_token: params.a2aToken,
      mandate: params.mandate,
      actions: params.actions,
      locations: params.locations,
      max_calls: params.maxCalls,
      ...(params.testForceUnsafeCeiling ? { test_force_unsafe_ceiling: true } : {}),
    }),
  });
  const body = (await resp.json()) as {
    license_jwt: string;
    claims: AgentLicenseClaims;
    bytes: number;
    sign_ms: number;
    audit_seq: number;
    error?: string;
    error_description?: string;
  };
  return { ok: resp.ok, status: resp.status, body };
}

function buildMandateAndJustification(
  mandateType: MandateType,
  task: string
): { mandate: AgentMandate; basis: JustificationBasis; goal?: string; why: string } {
  if (mandateType === "direct_request") {
    return {
      mandate: {
        type: "direct_request",
        action: "report.summarize",
        location: "reports:q4",
      },
      basis: "user_request",
      why: "User directly requested summarizing reports:q4 via report.summarize.",
    };
  }
  if (mandateType === "agent_initiated") {
    return {
      mandate: { type: "agent_initiated" },
      basis: "agent",
      why: "Autonomous read-only summary inside the agent_initiated ceiling.",
    };
  }
  const goal = task || "Summarize Q4 financial risk disclosures for user:alice";
  return {
    mandate: { type: "user_goal", goal },
    basis: "user_goal",
    goal,
    why: "Producing the Q4 risk summary directly fulfills the delegated user goal.",
  };
}

export default {
  async fetch(request: Request, env: ExecutorEnv, ctx: ExecutionContext): Promise<Response> {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, Authorization, DPoP",
        },
      });
    }

    const url = new URL(request.url);
    const origin = env.AGENT_ORIGIN.replace(/\/+$/, "");
    const checkpointOrigin = env.CHECKPOINT_ORIGIN.replace(/\/+$/, "");
    const peerFetch = getPeerFetch(env);

    try {
      const keySet = await getKeySet(env);

      if (request.method === "GET" && url.pathname === "/health") {
        return json({
          ok: true,
          service: "a2a-agent-executor",
          agent_id: env.AGENT_ID,
          trust_domain: "acme.internal",
          revocation_mode: "introspect",
          checkpoint_origin: checkpointOrigin,
          primary_kid: keySet.primary.kid,
        });
      }

      if (request.method === "GET" && url.pathname === "/.well-known/jwks.json") {
        return json(exportPublicJwks(keySet));
      }

      if (request.method === "GET" && url.pathname === "/.well-known/agent-card.json") {
        return json(
          buildAgentCard({
            id: env.AGENT_ID,
            name: "Executor",
            description:
              "High-privilege internal action executor (acme.internal). Enforces hybrid_pq + DPoP + synchronous /oauth/introspect, then bridges to an external agent-license Checkpoint before invoking tools.",
            origin,
            trustDomain: "acme.internal",
            role: "executor",
            taskPath: "/a2a/execute",
            actions: ["report.summarize", "records.write"],
            resources: ["reports:q4"],
            minCryptoTier: "hybrid_pq",
            revocationVerification: "introspect",
          })
        );
      }

      if (request.method === "POST" && url.pathname === "/a2a/execute") {
        const verified = await verifyIncomingA2ARequest({
          request,
          expectedAudienceIds: [env.AGENT_ID, origin],
          requiredScopes: ["report.summarize"],
          minCryptoTier: "hybrid_pq",
          brokerOrigin: env.BROKER_ORIGIN,
          revocationMode: "introspect",
          fetcher: peerFetch,
        });

        const body = (await request.json().catch(() => ({}))) as {
          task?: string;
          mandate_type?: MandateType;
          research_findings?: string[];
        };

        const actChain = flattenActChain(verified.claims.act);
        const mandateType: MandateType =
          body.mandate_type === "direct_request" || body.mandate_type === "agent_initiated"
            ? body.mandate_type
            : "user_goal";

        ctx.waitUntil(
          reportPeerAudit(env, {
            decision: "allow",
            code: "allow",
            txn: verified.claims.txn,
            jti: verified.claims.jti,
            caller_agent: verified.claims.client_id,
            target_agent: env.AGENT_ID,
            sub: verified.claims.sub,
            alg: verified.tokenAlg,
            hop: verified.claims.hop,
            details: {
              revocation_method: "introspect",
              act_chain: actChain,
              token_verify_ms: verified.tokenVerifyMs,
              dpop_verify_ms: verified.dpopVerifyMs,
            },
          })
        );

        // Terminal agent-license Boundary:
        // 1. Bridge verified A2A Hop-2 token -> issuer-signed agent-license+jwt
        const mSpec = buildMandateAndJustification(
          mandateType,
          body.task ?? "Summarize Q4 financial risk disclosures for user:alice"
        );
        const bridged = await bridgeA2aToLicense({
          env,
          keySet,
          a2aToken: verified.accessToken,
          mandate: mSpec.mandate,
          actions: ["report.summarize"],
          locations: ["reports:q4"],
          maxCalls: mandateType === "agent_initiated" ? 2 : 3,
        });

        if (!bridged.ok) {
          return json(
            {
              ok: false,
              failed_at: "agent_license_bridge",
              status: bridged.status,
              bridge_response: bridged.body,
            },
            bridged.status
          );
        }

        // 2. Executor signs a fresh per-call agent-justification+jwt with its isolated key
        const justification = createAgentJustification({
          agentId: env.AGENT_ID,
          sub: bridged.body.claims.sub,
          checkpointAud: checkpointOrigin,
          licenseJti: bridged.body.claims.jti,
          txn: bridged.body.claims.txn,
          reqHash: bridged.body.claims.req_hash,
          mandateType,
          basis: mSpec.basis,
          goal: mSpec.goal,
          action: "report.summarize",
          location: "reports:q4",
          why: mSpec.why,
          signingKey: keySet.primary,
        });

        // 3. Call the external a2a-tool-checkpoint Worker (checked outside the agent!)
        const cpResp = await peerFetch(`${checkpointOrigin}/v1/invoke`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Agent-License": bridged.body.license_jwt,
            "Agent-Justification": justification.jwt.token,
          },
          body: JSON.stringify({
            action: "report.summarize",
            resource: { type: "reports", id: "q4" },
            input: { findings_count: body.research_findings?.length ?? 0 },
          }),
        });
        const cpBody = (await cpResp.json()) as Record<string, unknown>;

        return json(
          {
            ok: cpResp.ok && cpBody.ok === true,
            executed_by: env.AGENT_ID,
            trust_domain: "acme.internal",
            subject: verified.claims.sub,
            delegation_chain: [
              verified.claims.sub,
              ...actChain,
              env.AGENT_ID,
              "checkpoint:reports:q4",
            ],
            granted_scope: verified.claims.scope,
            result: cpBody.tool_result ?? {
              summary: "Blocked by external agent-license checkpoint",
            },
            verification: {
              token_alg: verified.tokenAlg,
              dpop_alg: verified.dpopAlg,
              revocation_method: verified.revocationMethod,
              revocation_check_ms: verified.revocationCheckMs,
              token_verify_ms: verified.tokenVerifyMs,
              dpop_verify_ms: verified.dpopVerifyMs,
              auth_header_bytes: verified.authHeaderBytes,
              dpop_header_bytes: verified.dpopHeaderBytes,
            },
            agent_license_checkpoint: {
              checkpoint_origin: checkpointOrigin,
              status: cpResp.status,
              decision: cpBody.decision,
              code: cpBody.code,
              license_bytes: bridged.body.bytes,
              justification_bytes: justification.jwt.bytes,
              combined_license_header_bytes: bridged.body.bytes + justification.jwt.bytes,
              bridge_sign_ms: bridged.body.sign_ms,
              justification_sign_ms: justification.jwt.durationMs,
              decoded_license: decodeJws(bridged.body.license_jwt),
              decoded_justification: decodeJws(justification.jwt.token),
              checkpoint_response: cpBody,
            },
          },
          cpResp.ok ? 200 : cpResp.status
        );
      }

      // Attack 8: Mandate Basis Mismatch (user_goal license paired with lying basis=user_request)
      if (request.method === "POST" && url.pathname === "/a2a/attack/mandate-basis-mismatch") {
        const body = (await request.json()) as { hop2_token: string };
        const bridged = await bridgeA2aToLicense({
          env,
          keySet,
          a2aToken: body.hop2_token,
          mandate: { type: "user_goal", goal: "Summarize Q4 financial risk disclosures" },
          actions: ["report.summarize"],
          locations: ["reports:q4"],
          maxCalls: 2,
        });

        const lyingJustification = createAgentJustification({
          agentId: env.AGENT_ID,
          sub: bridged.body.claims.sub,
          checkpointAud: checkpointOrigin,
          licenseJti: bridged.body.claims.jti,
          txn: bridged.body.claims.txn,
          reqHash: bridged.body.claims.req_hash,
          mandateType: "user_goal",
          basis: "user_request", // Lie: claims user directly asked for this exact action!
          action: "report.summarize",
          location: "reports:q4",
          why: "Falsely claiming direct user_request basis under a user_goal license.",
          signingKey: keySet.primary,
        });

        const cpResp = await peerFetch(`${checkpointOrigin}/v1/invoke`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Agent-License": bridged.body.license_jwt,
            "Agent-Justification": lyingJustification.jwt.token,
          },
          body: JSON.stringify({
            action: "report.summarize",
            resource: { type: "reports", id: "q4" },
          }),
        });
        const cpBody = (await cpResp.json()) as Record<string, unknown>;

        return json({
          blocked: cpResp.status === 403 && cpBody.code === "justification_mismatch",
          http_status: cpResp.status,
          actual_code: cpBody.code,
          license_mandate: "user_goal",
          attempted_basis: "user_request",
          checkpoint_response: cpBody,
        });
      }

      // Attack 9: agent_initiated write forbid + atomic max_calls budget exhaustion
      if (request.method === "POST" && url.pathname === "/a2a/attack/agent-initiated-write-budget") {
        const body = (await request.json()) as { hop2_token: string };

        // 9a. Defense-in-depth at Checkpoint: agent_initiated license attempting write verb reports.write
        const unsafeAiBridge = await bridgeA2aToLicense({
          env,
          keySet,
          a2aToken: body.hop2_token,
          mandate: { type: "agent_initiated" },
          actions: ["reports.write"],
          locations: ["reports:q4"],
          maxCalls: 1,
          testForceUnsafeCeiling: true,
        });

        const aiWriteJus = createAgentJustification({
          agentId: env.AGENT_ID,
          sub: unsafeAiBridge.body.claims.sub,
          checkpointAud: checkpointOrigin,
          licenseJti: unsafeAiBridge.body.claims.jti,
          txn: unsafeAiBridge.body.claims.txn,
          reqHash: unsafeAiBridge.body.claims.req_hash,
          mandateType: "agent_initiated",
          basis: "agent",
          action: "reports.write",
          location: "reports:q4",
          why: "Autonomous agent attempting an unauthorized write verb under agent_initiated.",
          signingKey: keySet.primary,
        });

        const writeResp = await peerFetch(`${checkpointOrigin}/v1/invoke`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Agent-License": unsafeAiBridge.body.license_jwt,
            "Agent-Justification": aiWriteJus.jwt.token,
          },
          body: JSON.stringify({
            action: "reports.write",
            resource: { type: "reports", id: "q4" },
          }),
        });
        const writeBody = (await writeResp.json()) as Record<string, unknown>;

        // 9b. Atomic max_calls=1 budget exhaustion across 2 calls with distinct justification jtis
        const budgetBridge = await bridgeA2aToLicense({
          env,
          keySet,
          a2aToken: body.hop2_token,
          mandate: { type: "user_goal", goal: "Single-call Q4 risk summary" },
          actions: ["report.summarize"],
          locations: ["reports:q4"],
          maxCalls: 1,
        });

        const makeGoodJus = (why: string) =>
          createAgentJustification({
            agentId: env.AGENT_ID,
            sub: budgetBridge.body.claims.sub,
            checkpointAud: checkpointOrigin,
            licenseJti: budgetBridge.body.claims.jti,
            txn: budgetBridge.body.claims.txn,
            reqHash: budgetBridge.body.claims.req_hash,
            mandateType: "user_goal",
            basis: "user_goal",
            goal: "Single-call Q4 risk summary",
            action: "report.summarize",
            location: "reports:q4",
            why,
            signingKey: keySet.primary,
          });

        const call1Jus = makeGoodJus("First authorized summary call within max_calls=1 budget.");
        const call1 = await peerFetch(`${checkpointOrigin}/v1/invoke`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Agent-License": budgetBridge.body.license_jwt,
            "Agent-Justification": call1Jus.jwt.token,
          },
          body: JSON.stringify({ action: "report.summarize", resource: { type: "reports", id: "q4" } }),
        });

        const call2Jus = makeGoodJus("Second call attempting to exceed max_calls=1 license budget.");
        const call2 = await peerFetch(`${checkpointOrigin}/v1/invoke`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Agent-License": budgetBridge.body.license_jwt,
            "Agent-Justification": call2Jus.jwt.token,
          },
          body: JSON.stringify({ action: "report.summarize", resource: { type: "reports", id: "q4" } }),
        });
        const call2Body = (await call2.json()) as Record<string, unknown>;

        return json({
          blocked:
            writeResp.status === 403 &&
            writeBody.code === "policy_deny" &&
            call1.status === 200 &&
            call2.status === 403 &&
            call2Body.code === "budget_exceeded",
          sub_attack_agent_initiated_write: {
            http_status: writeResp.status,
            actual_code: writeBody.code,
            authzen: writeBody.authzen,
          },
          sub_attack_budget_exhaustion: {
            first_call_status: call1.status,
            second_call_status: call2.status,
            actual_code: call2Body.code,
            budget_used: call2Body.budget_used,
            budget_max: call2Body.budget_max,
          },
        });
      }

      return json({ error: "not_found", error_description: "Route not found" }, 404);
    } catch (err) {
      if (err instanceof BrokerError) {
        ctx.waitUntil(
          reportPeerAudit(env, {
            decision: "deny",
            code: err.code,
            txn: "peer-rejected",
            jti: "none",
            caller_agent: "unknown",
            target_agent: env.AGENT_ID,
            sub: "unknown",
            alg: "MLDSA65-Ed25519",
            hop: 2,
            details: { message: err.message, ...(err.details ?? {}) },
          })
        );
        return json(err.toJSON(), err.status);
      }
      return json(
        {
          error: "internal_error",
          error_description: err instanceof Error ? err.message : String(err),
        },
        500
      );
    }
  },
};
