import {
  assessCheckpointInvocation,
  createServiceRoutedFetch,
  evaluateMandateAuthZen,
  flattenActChain,
  validatePublicJwkShape,
  type MandateType,
  type PublicJwk,
} from "@a2a-broker/core";

export interface CheckpointEnv {
  BROKER_SVC?: Fetcher;
  EXECUTOR_SVC?: Fetcher;
  CHECKPOINT_ORIGIN: string;
  BROKER_ORIGIN: string;
  EXECUTOR_ID: string;
  EXECUTOR_ORIGIN: string;
}

function getPeerFetch(env: CheckpointEnv): typeof fetch {
  return createServiceRoutedFetch([
    { origin: env.BROKER_ORIGIN, service: env.BROKER_SVC },
    { origin: env.EXECUTOR_ORIGIN, service: env.EXECUTOR_SVC },
  ]);
}

const SECURITY_HEADERS: Record<string, string> = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "X-Frame-Options": "DENY",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
};

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      ...SECURITY_HEADERS,
    },
  });
}

async function parseJsonObject(
  request: Request
): Promise<{ ok: true; data: Record<string, unknown> } | { ok: false; response: Response }> {
  const text = await request.text();
  if (!text.trim()) return { ok: true, data: {} };
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {
        ok: false,
        response: json(
          { error: "invalid_request", error_description: "Request body must be a JSON object" },
          400
        ),
      };
    }
    return { ok: true, data: parsed as Record<string, unknown> };
  } catch {
    return {
      ok: false,
      response: json(
        { error: "invalid_request", error_description: "Malformed JSON request body" },
        400
      ),
    };
  }
}

async function fetchJwks(
  fetcher: typeof fetch,
  origin: string
): Promise<PublicJwk[]> {
  const res = await fetcher(`${origin.replace(/\/+$/, "")}/.well-known/jwks.json`);
  if (!res.ok) return [];
  const doc = (await res.json()) as { keys?: unknown[] };
  return (doc.keys ?? []).map(validatePublicJwkShape);
}

export default {
  async fetch(request: Request, env: CheckpointEnv): Promise<Response> {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, Agent-License, Agent-Justification",
        },
      });
    }

    const url = new URL(request.url);
    const origin = env.CHECKPOINT_ORIGIN.replace(/\/+$/, "");
    const brokerOrigin = env.BROKER_ORIGIN.replace(/\/+$/, "");
    const peerFetch = getPeerFetch(env);

    // Health
    if (request.method === "GET" && url.pathname === "/health") {
      return json({
        ok: true,
        service: "a2a-tool-checkpoint",
        spec: "agent-license/v1+pq",
        min_crypto_tier: "hybrid_pq",
        authzen_configuration: `${origin}/.well-known/authzen-configuration`,
      });
    }

    // Real OpenID AuthZEN 1.0 Discovery Document (matching agent-town)
    if (request.method === "GET" && url.pathname === "/.well-known/authzen-configuration") {
      return json({
        policy_decision_point: origin,
        access_evaluation_endpoint: `${origin}/access/v1/evaluation`,
        spec_version: "1.0",
        policies: [
          "permit-bound-call",
          "forbid-agent-initiated-writes",
          "forbid-direct-request-inexact",
        ],
      });
    }

    // OpenID AuthZEN 1.0 Direct Evaluation Route
    if (request.method === "POST" && url.pathname === "/access/v1/evaluation") {
      const parsed = await parseJsonObject(request);
      if (!parsed.ok) return parsed.response;
      const body = parsed.data as {
        action?: { name?: string };
        context?: {
          mandate?: MandateType;
          justification_ok?: boolean;
          in_scope?: boolean;
          request_match?: boolean;
          within_budget?: boolean;
          chain_ok?: boolean;
          mandate_ok?: boolean;
          basis_ok?: boolean;
          exact_match?: boolean;
        };
      };
      const c = body.context ?? {};
      const decision = evaluateMandateAuthZen({
        action: body.action?.name ?? "",
        mandate: c.mandate ?? "user_goal",
        justification_ok: Boolean(c.justification_ok),
        in_scope: Boolean(c.in_scope),
        request_match: Boolean(c.request_match),
        within_budget: Boolean(c.within_budget),
        chain_ok: Boolean(c.chain_ok),
        mandate_ok: Boolean(c.mandate_ok),
        basis_ok: Boolean(c.basis_ok),
        exact_match: Boolean(c.exact_match),
      });
      return json(decision);
    }

    // Core agent-license External Checkpoint PEP: POST /v1/invoke
    if (request.method === "POST" && url.pathname === "/v1/invoke") {
      const licenseJwt = request.headers.get("Agent-License") ?? "";
      const justificationJwt = request.headers.get("Agent-Justification") ?? "";
      const parsed = await parseJsonObject(request);
      if (!parsed.ok) return parsed.response;
      const body = parsed.data as {
        action?: string;
        resource?: { type: string; id: string };
        location?: string;
        input?: Record<string, unknown>;
        user_request?: string;
      };

      const action = body.action ?? "";
      const location =
        body.location ??
        (body.resource ? `${body.resource.type}:${body.resource.id}` : "");

      const assessment = await assessCheckpointInvocation({
        licenseJwt,
        justificationJwt,
        action,
        location,
        expectedIssuer: brokerOrigin,
        expectedCheckpointAud: origin,
        userRequestJwt: body.user_request,
        minCryptoTier: "hybrid_pq",
        resolveIssuerKey: async (kid, alg) => {
          const keys = await fetchJwks(peerFetch, brokerOrigin);
          return keys.find((k) => k.kid === kid) ?? keys.find((k) => k.alg === alg) ?? null;
        },
        resolveAgentKey: async (agentId, kid, alg) => {
          if (agentId !== env.EXECUTOR_ID) return null;
          const keys = await fetchJwks(peerFetch, env.EXECUTOR_ORIGIN);
          return keys.find((k) => k.kid === kid) ?? keys.find((k) => k.alg === alg) ?? null;
        },
        checkJustificationReplay: async (jti) => {
          const r = await peerFetch(`${brokerOrigin}/api/dpop/check-replay`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              jti,
              txn: "agent-license-checkpoint",
              caller: env.EXECUTOR_ID,
              target: origin,
              sub: "checkpoint",
              alg: "MLDSA65-Ed25519",
              hop: 3,
            }),
          });
          const data = (await r.json()) as { accepted?: boolean };
          return r.ok && data.accepted === true;
        },
        consumeLicenseBudget: async (licenseJti, maxCalls) => {
          const r = await peerFetch(`${brokerOrigin}/api/checkpoint/budget`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ license_jti: licenseJti, max_calls: maxCalls }),
          });
          return (await r.json()) as { allowed: boolean; used: number };
        },
        isLicenseRevoked: async (txn, a2aParentJti) => {
          const r = await peerFetch(`${brokerOrigin}/api/checkpoint/check-revoked`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ txn, a2a_parent_jti: a2aParentJti }),
          });
          const data = (await r.json()) as { revoked?: boolean };
          return data.revoked === true;
        },
      });

      // Always append checkpoint allow/deny decision to Broker's tamper-evident D1 audit chain!
      const auditResp = await peerFetch(`${brokerOrigin}/api/audit/peer-event`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          event_type: assessment.decision === "allow" ? "checkpoint_allow" : "checkpoint_deny",
          decision: assessment.decision,
          code: assessment.code,
          txn: assessment.license_claims?.txn ?? "unknown",
          jti: assessment.justification_claims?.jti ?? assessment.license_claims?.jti ?? "none",
          caller_agent: assessment.license_claims?.agent ?? "unknown",
          target_agent: `${origin}/v1/invoke`,
          sub: assessment.license_claims?.sub ?? "unknown",
          alg: "MLDSA65-Ed25519",
          hop: 3,
          details: {
            action,
            location,
            mandate: assessment.license_claims?.mandate?.type ?? "unknown",
            why: assessment.justification_claims?.why ?? "",
            authzen: assessment.authzen ?? null,
            budget_used: assessment.budget_used,
            budget_max: assessment.budget_max,
          },
        }),
      }).catch(() => null);

      const auditBody = auditResp && auditResp.ok ? ((await auditResp.json()) as { seq?: number }) : null;

      if (assessment.decision !== "allow") {
        return json(
          {
            ok: false,
            decision: "deny",
            code: assessment.code,
            reason: assessment.reason,
            authzen: assessment.authzen ?? null,
            budget_used: assessment.budget_used,
            budget_max: assessment.budget_max,
            audit_seq: auditBody?.seq ?? null,
          },
          assessment.http_status
        );
      }

      const lic = assessment.license_claims!;
      const jus = assessment.justification_claims!;
      const actChain = flattenActChain(lic.act);

      return json({
        ok: true,
        decision: "allow",
        code: "allow",
        checkpoint: origin,
        audit_seq: auditBody?.seq ?? null,
        tool_result: {
          tool: `${action}@${location}`,
          status: "executed",
          summary: `Terminal tool '${action}' executed on '${location}' under verified '${lic.mandate.type}' mandate for ${lic.sub}.`,
          why_accepted: jus.why,
          provenance_chain: [lic.sub, ...actChain, `checkpoint:${location}`],
          executed_at: new Date().toISOString(),
        },
        verification: {
          license_jti: lic.jti,
          justification_jti: jus.jti,
          mandate: lic.mandate,
          basis: jus.basis,
          req_hash: lic.req_hash,
          budget_used: assessment.budget_used,
          budget_max: assessment.budget_max,
          license_bytes: assessment.license_bytes,
          justification_bytes: assessment.justification_bytes,
          license_verify_ms: assessment.license_verify_ms,
          justification_verify_ms: assessment.justification_verify_ms,
          authzen: assessment.authzen,
        },
      });
    }

    return json({ error: "not_found", error_description: "Route not found" }, 404);
  },
};
