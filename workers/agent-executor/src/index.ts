import {
  BrokerError,
  buildAgentCard,
  createServiceRoutedFetch,
  exportPublicJwks,
  flattenActChain,
  generateAgentKeySet,
  hydrateAgentKeySetFromSecret,
  sha256Bytes,
  verifyIncomingA2ARequest,
  type AgentKeySet,
} from "@a2a-broker/core";

export interface ExecutorEnv {
  BROKER_SVC?: Fetcher;
  ORCHESTRATOR_SVC?: Fetcher;
  RESEARCHER_SVC?: Fetcher;
  AGENT_ID: string;
  AGENT_ORIGIN: string;
  BROKER_ORIGIN: string;
  ORCHESTRATOR_ORIGIN?: string;
  RESEARCHER_ORIGIN?: string;
  AGENT_PRIVATE_KEY_JSON?: string;
  ALLOW_DEV_EPHEMERAL_KEY?: string;
}

function getPeerFetch(env: ExecutorEnv): typeof fetch {
  return createServiceRoutedFetch([
    { origin: env.BROKER_ORIGIN, service: env.BROKER_SVC },
    { origin: env.ORCHESTRATOR_ORIGIN, service: env.ORCHESTRATOR_SVC },
    { origin: env.RESEARCHER_ORIGIN, service: env.RESEARCHER_SVC },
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

    try {
      const keySet = await getKeySet(env);

      if (request.method === "GET" && url.pathname === "/health") {
        return json({
          ok: true,
          service: "a2a-agent-executor",
          agent_id: env.AGENT_ID,
          trust_domain: "acme.internal",
          revocation_mode: "introspect",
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
              "High-privilege internal action executor (acme.internal). Enforces hybrid_pq + DPoP + synchronous /oauth/introspect zero-window revocation.",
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
          fetcher: getPeerFetch(env),
        });

        const body = (await request.json().catch(() => ({}))) as {
          task?: string;
          research_findings?: string[];
        };

        const actChain = flattenActChain(verified.claims.act);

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

        return json({
          ok: true,
          executed_by: env.AGENT_ID,
          trust_domain: "acme.internal",
          subject: verified.claims.sub,
          delegation_chain: [verified.claims.sub, ...actChain, env.AGENT_ID],
          granted_scope: verified.claims.scope,
          result: {
            summary: `Executed narrowed 'report.summarize' on reports:q4 for ${verified.claims.sub} via verified 2-hop hybrid PQ chain.`,
            findings_used: body.research_findings?.length ?? 0,
            completed_at: new Date().toISOString(),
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
