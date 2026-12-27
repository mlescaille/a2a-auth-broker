import {
  A2A_ACCESS_TOKEN_TYP,
  AGENT_LICENSE_TOOL_TYPE,
  BrokerError,
  SUPPORTED_ALGS,
  TOKEN_EXCHANGE_GRANT_TYPE,
  buildNextActChain,
  computeJwkThumbprint,
  computeUserRequestHash,
  evaluateExchangePolicy,
  exportPublicJwks,
  isSupportedAlg,
  issueA2AAccessToken,
  issueAgentLicense,
  normalizeAuthorizationDetails,
  parseScopeList,
  selectKeyForAlg,
  signStatusListJwt,
  verifyDpopProof,
  verifyJws,
  type A2AAccessTokenClaims,
  type AgentMandate,
  type AuthorizationDetail,
  type DpopHeaderMode,
  type SupportedAlg,
} from "@a2a-broker/core";
import { ADRS } from "./adrs-bundle.js";
import {
  appendAuditEvent,
  listAuditEvents,
  verifyStoredAuditLog,
} from "./audit-store.js";
import { BrokerCoordinatorDO } from "./coordinator.js";
import {
  discoverEnrolledAgent,
  findAgentMatchingJkt,
  getBrokerOutboundFetch,
} from "./discovery.js";
import { getBrokerKeySet } from "./keys.js";
import {
  mintRootGrantForOrchestrator,
  runCryptoAgilityBenchmark,
  runLiveAttackScenario,
  runLiveThreeHopChain,
  type AttackScenarioId,
} from "./lab.js";
import { ensureSeeded, loadRegistryState } from "./seed.js";
import type { BrokerEnv } from "./types.js";

export { BrokerCoordinatorDO };

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, DPoP",
};

const SECURITY_HEADERS: Record<string, string> = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "X-Frame-Options": "DENY",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
};

function withSecurityHeaders(response: Response): Response {
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
    if (!headers.has(k)) headers.set(k, v);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function getClientIp(request: Request): string {
  const cfIp = request.headers.get("CF-Connecting-IP");
  if (cfIp) return cfIp.trim();
  const xff = request.headers.get("X-Forwarded-For");
  if (xff) return xff.split(",")[0]?.trim() || "unknown";
  return "local";
}

async function checkPublicRateLimit(
  request: Request,
  env: BrokerEnv,
  scope: string,
  limit: number,
  windowSeconds = 60
): Promise<Response | null> {
  const stub = env.BROKER_COORDINATOR.getByName("realm:default") as unknown as {
    checkRateLimit?: (
      bucketKey: string,
      limit: number,
      windowSeconds?: number
    ) => Promise<{
      allowed: boolean;
      remaining: number;
      reset_at: number;
      retry_after: number;
    }>;
  };
  if (typeof stub.checkRateLimit !== "function") return null;
  const ip = getClientIp(request);
  const res = await stub.checkRateLimit(`${scope}:${ip}`, limit, windowSeconds);
  if (!res.allowed) {
    return jsonResponse(
      {
        error: "rate_limited",
        error_description: `Rate limit exceeded for ${scope}. Retry in ${res.retry_after}s.`,
        retry_after: res.retry_after,
      },
      429,
      {
        "Retry-After": String(res.retry_after),
        "X-RateLimit-Limit": String(limit),
        "X-RateLimit-Remaining": "0",
      }
    );
  }
  return null;
}

function jsonResponse(data: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...SECURITY_HEADERS,
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

async function parseJsonOrFormBody(request: Request): Promise<Record<string, unknown>> {
  const ct = request.headers.get("content-type") ?? "";
  if (ct.includes("application/x-www-form-urlencoded")) {
    const text = await request.text();
    const params = new URLSearchParams(text);
    const out: Record<string, unknown> = {};
    for (const [k, v] of params.entries()) {
      out[k] = v;
    }
    return out;
  }
  const text = await request.text();
  if (!text.trim()) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new BrokerError("invalid_request", "Malformed JSON request body", 400);
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new BrokerError("invalid_request", "Request body must be a JSON object", 400);
  }
  return parsed as Record<string, unknown>;
}

async function handleTokenExchange(request: Request, env: BrokerEnv): Promise<Response> {
  await ensureSeeded(env);
  const body = await parseJsonOrFormBody(request);
  const grantType = body.grant_type;
  if (grantType !== TOKEN_EXCHANGE_GRANT_TYPE) {
    throw new BrokerError(
      "invalid_request",
      `Unsupported grant_type. Expected ${TOKEN_EXCHANGE_GRANT_TYPE}`,
      400
    );
  }

  const subjectToken = body.subject_token;
  const audience = body.audience;
  if (typeof subjectToken !== "string" || typeof audience !== "string") {
    throw new BrokerError(
      "invalid_request",
      "RFC 8693 token exchange requires subject_token and audience",
      400
    );
  }

  const dpopHeader = request.headers.get("DPoP");
  if (!dpopHeader) {
    throw new BrokerError(
      "invalid_dpop_proof",
      "DPoP header is required to authenticate the calling agent at /oauth/token",
      401
    );
  }

  const state = await loadRegistryState(env);
  const brokerKeys = await getBrokerKeySet(env);
  const brokerJwks = exportPublicJwks(brokerKeys);
  const brokerOrigin = env.BROKER_ORIGIN.replace(/\/+$/, "");

  // 1. Verify subject_token signature under Broker's JWKS
  const verifiedSubject = await verifyJws<A2AAccessTokenClaims>(
    subjectToken,
    (header) =>
      brokerJwks.keys.find((k) => k.kid === header.kid) ??
      brokerJwks.keys.find((k) => k.alg === header.alg) ??
      null,
    { expectedTyp: A2A_ACCESS_TOKEN_TYP, requireExp: true }
  );
  const parentClaims = verifiedSubject.payload;

  // 2. Check revocation of parent token & txn atomically in BrokerCoordinatorDO
  const stub = env.BROKER_COORDINATOR.getByName("realm:default");
  const parentStatus = await stub.introspectToken(parentClaims.jti);
  if (!parentStatus.active) {
    const code = parentStatus.revoked ? "token_revoked" : "token_expired";
    await appendAuditEvent(env, {
      ts: new Date().toISOString(),
      event_type: "token_exchange_denied",
      decision: "deny",
      code,
      txn: parentClaims.txn,
      jti: parentClaims.jti,
      caller_agent: parentClaims.aud,
      target_agent: audience,
      sub: parentClaims.sub,
      alg: verifiedSubject.header.alg,
      hop: parentClaims.hop + 1,
      details: { reason: parentStatus.reason ?? "Parent token inactive" },
    });
    throw new BrokerError(code, `Parent token is not active (${parentStatus.reason ?? code})`, 401);
  }

  // 3. Verify calling agent's DPoP proof (supports inline jwk OR kid_jku via discovered JWKS)
  const verifiedDpop = await verifyDpopProof({
    proof: dpopHeader,
    method: request.method,
    url: request.url,
    resolveByKid: async (kid) => {
      for (const ag of state.agents) {
        if (!ag.active) continue;
        try {
          const info = await discoverEnrolledAgent(env, ag);
          const found = info.jwks.keys.find((k) => k.kid === kid);
          if (found) return found;
        } catch {
          // continue searching
        }
      }
      return null;
    },
  });

  // 4. Atomic single-use DPoP jti replay protection in BrokerCoordinatorDO
  const replay = await stub.checkAndRecordDpopJti(verifiedDpop.payload.jti, 120);
  if (!replay.accepted) {
    await appendAuditEvent(env, {
      ts: new Date().toISOString(),
      event_type: "dpop_replay_caught",
      decision: "deny",
      code: "dpop_replay_detected",
      txn: parentClaims.txn,
      jti: verifiedDpop.payload.jti,
      caller_agent: parentClaims.aud,
      target_agent: audience,
      sub: parentClaims.sub,
      alg: verifiedDpop.alg,
      hop: parentClaims.hop + 1,
      details: { replayed_dpop_jti: verifiedDpop.payload.jti, endpoint: "/oauth/token" },
    });
    throw new BrokerError(
      "dpop_replay_detected",
      `DPoP jti '${verifiedDpop.payload.jti}' was already consumed`,
      401
    );
  }

  // 5. Identify & verify enrolled calling agent by its live discovered JWKS thumbprint
  const callerMatch = await findAgentMatchingJkt(env, state.agents, verifiedDpop.jkt);
  if (!callerMatch) {
    await appendAuditEvent(env, {
      ts: new Date().toISOString(),
      event_type: "token_exchange_denied",
      decision: "deny",
      code: "agent_not_enrolled",
      txn: parentClaims.txn,
      jti: parentClaims.jti,
      caller_agent: `unknown:${verifiedDpop.jkt.slice(0, 12)}`,
      target_agent: audience,
      sub: parentClaims.sub,
      alg: verifiedDpop.alg,
      hop: parentClaims.hop + 1,
      details: { dpop_jkt: verifiedDpop.jkt },
    });
    throw new BrokerError(
      "agent_not_enrolled",
      "Calling agent's DPoP public key does not belong to any enrolled agent",
      403
    );
  }

  // 6. Resolve target peer agent in registry
  const targetAgent = state.agents.find(
    (a) => a.active && (a.id === audience || a.origin === audience || a.role === audience)
  );
  if (!targetAgent) {
    throw new BrokerError(
      "agent_not_enrolled",
      `Target audience '${audience}' is not an enrolled A2A peer agent`,
      403
    );
  }

  const callerDomain = state.domains.find((d) => d.domain === callerMatch.agent.trustDomain);
  const targetDomain = state.domains.find((d) => d.domain === targetAgent.trustDomain);
  if (!callerDomain || !targetDomain) {
    throw new BrokerError("trust_domain_untrusted", "Trust domain policy missing", 403);
  }

  // 7. Parse requested scopes, RAR authorization_details, TTL, and algorithm
  const requestedScopeStr =
    typeof body.scope === "string" && body.scope.trim() ? body.scope : parentClaims.scope;
  const requestedScopes = parseScopeList(requestedScopeStr);

  let requestedDetails: AuthorizationDetail[];
  if (Array.isArray(body.authorization_details) && body.authorization_details.length > 0) {
    requestedDetails = normalizeAuthorizationDetails(
      body.authorization_details as AuthorizationDetail[]
    );
  } else if (typeof body.authorization_details === "string") {
    requestedDetails = normalizeAuthorizationDetails(
      JSON.parse(body.authorization_details) as AuthorizationDetail[]
    );
  } else {
    const parentResources = parentClaims.authorization_details.flatMap((d) => d.resources);
    requestedDetails = [
      {
        type: "urn:a2a-broker:action",
        actions: requestedScopes,
        resources: Array.from(new Set(parentResources)),
      },
    ];
  }

  const requestedTtl =
    typeof body.ttl_seconds === "number"
      ? body.ttl_seconds
      : typeof body.ttl_seconds === "string"
        ? Number.parseInt(body.ttl_seconds, 10)
        : 60;

  const requestedAlgRaw =
    typeof body.requested_alg === "string" ? body.requested_alg : "MLDSA65-Ed25519";
  if (!isSupportedAlg(requestedAlgRaw)) {
    throw new BrokerError(
      "unsupported_algorithm",
      `Unsupported requested_alg: ${requestedAlgRaw}`,
      400
    );
  }
  const requestedAlg: SupportedAlg = requestedAlgRaw;

  // 8. Run Two-Stage Policy Engine (Stage 1 Hard Invariants + Stage 2 Declarative Graph Rules)
  const evaluation = evaluateExchangePolicy({
    callerAgent: callerMatch.agent,
    targetAgent,
    callerDomain,
    targetDomain,
    parentToken: parentClaims,
    requestedScopes,
    requestedDetails,
    requestedTtlSeconds: requestedTtl,
    requestedAlg,
    dpopAlg: verifiedDpop.alg,
    rules: state.policies,
  });

  if (!evaluation.decision) {
    await appendAuditEvent(env, {
      ts: new Date().toISOString(),
      event_type: "token_exchange_denied",
      decision: "deny",
      code: evaluation.context.code,
      txn: parentClaims.txn,
      jti: parentClaims.jti,
      caller_agent: callerMatch.agent.id,
      target_agent: targetAgent.id,
      sub: parentClaims.sub,
      alg: requestedAlg,
      hop: evaluation.context.next_hop,
      details: {
        authzen: evaluation,
        requested_scopes: requestedScopes,
      },
    });
    return jsonResponse(
      {
        error: evaluation.context.code,
        error_description: evaluation.context.reason,
        authzen: evaluation,
      },
      403
    );
  }

  // 9. Mint per-hop audience-scoped, DPoP-bound, attenuated hybrid PQ token
  const signingKey = selectKeyForAlg(brokerKeys, requestedAlg);
  const statusIdx = await stub.allocateStatusIndex();
  const nextAct = buildNextActChain(callerMatch.agent.id, parentClaims.act);

  const issued = issueA2AAccessToken({
    issuer: brokerOrigin,
    subject: parentClaims.sub,
    audience: targetAgent.id,
    clientId: callerMatch.agent.id,
    callerDomain: callerMatch.agent.trustDomain,
    targetDomain: targetAgent.trustDomain,
    scopes: requestedScopes,
    authorizationDetails: requestedDetails,
    cnfJkt: verifiedDpop.jkt,
    statusIdx,
    statusListUri: `${brokerOrigin}/statuslist`,
    txn: parentClaims.txn,
    parentJti: parentClaims.jti,
    hop: evaluation.context.next_hop,
    act: nextAct,
    ttlSeconds: requestedTtl,
    maxExp: parentClaims.exp,
    signingKey,
    alg: requestedAlg,
  });

  await stub.registerIssuedToken({
    jti: issued.claims.jti,
    txn: issued.claims.txn,
    parentJti: parentClaims.jti,
    aud: issued.claims.aud,
    sub: issued.claims.sub,
    clientId: issued.claims.client_id,
    scope: issued.claims.scope,
    exp: issued.claims.exp,
    statusIdx,
  });

  const auditRecord = await appendAuditEvent(env, {
    ts: new Date().toISOString(),
    event_type: "token_exchange",
    decision: "allow",
    code: "allow",
    txn: issued.claims.txn,
    jti: issued.claims.jti,
    caller_agent: callerMatch.agent.id,
    target_agent: targetAgent.id,
    sub: issued.claims.sub,
    alg: issued.jwt.alg,
    hop: issued.claims.hop,
    details: {
      parent_jti: parentClaims.jti,
      scope: issued.claims.scope,
      token_bytes: issued.jwt.bytes,
      sign_ms: issued.jwt.durationMs,
      dpop_verify_ms: verifiedDpop.durationMs,
      status_idx: statusIdx,
      authzen: evaluation,
    },
  });

  return jsonResponse({
    access_token: issued.jwt.token,
    issued_token_type: "urn:ietf:params:oauth:token-type:access_token",
    token_type: "DPoP",
    expires_in: issued.claims.exp - issued.claims.iat,
    scope: issued.claims.scope,
    alg: issued.jwt.alg,
    token_bytes: issued.jwt.bytes,
    sign_ms: issued.jwt.durationMs,
    dpop_verify_ms: verifiedDpop.durationMs,
    audit_seq: auditRecord.seq,
    claims: issued.claims,
    authzen: evaluation,
  });
}

export default {
  async fetch(request: Request, env: BrokerEnv): Promise<Response> {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const pathname = url.pathname;

    try {
      // Health
      if (request.method === "GET" && pathname === "/health") {
        await ensureSeeded(env);
        const brokerKeys = await getBrokerKeySet(env);
        const stub = env.BROKER_COORDINATOR.getByName("realm:default");
        const stats = await stub.getStats();
        return jsonResponse({
          ok: true,
          service: "a2a-broker",
          default_alg: "MLDSA65-Ed25519",
          broker_kid: brokerKeys.primary.kid,
          stats,
        });
      }

      // OAuth / OIDC Discovery Metadata
      if (request.method === "GET" && pathname === "/.well-known/openid-configuration") {
        const origin = env.BROKER_ORIGIN.replace(/\/+$/, "");
        return jsonResponse({
          issuer: origin,
          token_endpoint: `${origin}/oauth/token`,
          introspection_endpoint: `${origin}/oauth/introspect`,
          revocation_endpoint: `${origin}/oauth/revoke`,
          jwks_uri: `${origin}/.well-known/jwks.json`,
          status_list_endpoint: `${origin}/statuslist`,
          grant_types_supported: [TOKEN_EXCHANGE_GRANT_TYPE],
          token_endpoint_auth_methods_supported: ["dpop"],
          dpop_signing_alg_values_supported: SUPPORTED_ALGS,
          id_token_signing_alg_values_supported: SUPPORTED_ALGS,
          default_signing_alg: "MLDSA65-Ed25519",
          post_quantum_transport: "X25519MLKEM768",
        });
      }

      // Broker Public JWKS (MLDSA65-Ed25519 + ML-DSA-65 + EdDSA)
      if (request.method === "GET" && pathname === "/.well-known/jwks.json") {
        const brokerKeys = await getBrokerKeySet(env);
        return jsonResponse(exportPublicJwks(brokerKeys), 200, {
          "Cache-Control": "public, max-age=60",
        });
      }

      // Signed OAuth Token Status List (draft-ietf-oauth-status-list)
      if (request.method === "GET" && pathname === "/statuslist") {
        const brokerKeys = await getBrokerKeySet(env);
        const stub = env.BROKER_COORDINATOR.getByName("realm:default");
        const revokedIndices = await stub.getRevokedStatusIndices();
        const origin = env.BROKER_ORIGIN.replace(/\/+$/, "");
        const { jwt } = await signStatusListJwt({
          issuer: origin,
          statusListUri: `${origin}/statuslist`,
          revokedIndices,
          signingKey: brokerKeys.primary,
          ttlSeconds: 30,
        });
        return new Response(jwt.token, {
          status: 200,
          headers: {
            "Content-Type": "application/statuslist+jwt",
            "Cache-Control": "public, max-age=5",
            ...SECURITY_HEADERS,
            ...CORS_HEADERS,
          },
        });
      }

      // RFC 8693 Token Exchange
      if (request.method === "POST" && pathname === "/oauth/token") {
        return await handleTokenExchange(request, env);
      }

      // A2A -> agent-license Bridge (POST /v1/licenses/bridge)
      // Exchanges a verified A2A Hop-2 token + Executor DPoP for a spec-compliant
      // agent-license+jwt targeting a2a-tool-checkpoint (ADR-009).
      if (request.method === "POST" && pathname === "/v1/licenses/bridge") {
        await ensureSeeded(env);
        const body = await parseJsonOrFormBody(request);
        const a2aToken = body.a2a_token;
        if (typeof a2aToken !== "string") {
          throw new BrokerError("invalid_request", "a2a_token is required", 400);
        }
        const dpopHeader = request.headers.get("DPoP");
        if (!dpopHeader) {
          throw new BrokerError("invalid_dpop_proof", "DPoP proof is required to bridge a license", 401);
        }

        const state = await loadRegistryState(env);
        const brokerKeys = await getBrokerKeySet(env);
        const brokerJwks = exportPublicJwks(brokerKeys);
        const brokerOrigin = env.BROKER_ORIGIN.replace(/\/+$/, "");
        const checkpointAud = env.CHECKPOINT_ORIGIN.replace(/\/+$/, "");

        // 1. Verify A2A token signature + active status in BrokerCoordinatorDO
        const verifiedA2a = await verifyJws<A2AAccessTokenClaims>(
          a2aToken,
          (h) => brokerJwks.keys.find((k) => k.kid === h.kid) ?? brokerJwks.keys.find((k) => k.alg === h.alg) ?? null,
          { expectedTyp: A2A_ACCESS_TOKEN_TYP, requireExp: true }
        );
        const a2a = verifiedA2a.payload;
        const stub = env.BROKER_COORDINATOR.getByName("realm:default");
        const intro = await stub.introspectToken(a2a.jti);
        if (!intro.active) {
          throw new BrokerError(intro.revoked ? "token_revoked" : "token_expired", "Cannot bridge inactive A2A token", 401);
        }

        // 2. Verify calling agent DPoP + atomic replay check + match a2a.aud
        const verifiedDpop = await verifyDpopProof({
          proof: dpopHeader,
          method: request.method,
          url: request.url,
        });
        const replay = await stub.checkAndRecordDpopJti(verifiedDpop.payload.jti, 120);
        if (!replay.accepted) {
          throw new BrokerError("dpop_replay_detected", "DPoP jti already consumed", 401);
        }
        const callerMatch = await findAgentMatchingJkt(env, state.agents, verifiedDpop.jkt);
        if (!callerMatch || (a2a.aud !== callerMatch.agent.id && a2a.aud !== callerMatch.agent.origin)) {
          throw new BrokerError(
            "audience_mismatch",
            "Only the A2A token's intended audience agent may bridge it into an agent-license",
            403
          );
        }

        // 3. Enforce strict scope subset against A2A grant (unless testing ceiling bypass explicitly)
        const grantedA2aScopes = new Set(parseScopeList(a2a.scope));
        const requestedActions = Array.isArray(body.actions)
          ? (body.actions as string[])
          : Array.from(grantedA2aScopes);
        const skipCeiling = body.test_force_unsafe_ceiling === true;
        if (!skipCeiling) {
          for (const actName of requestedActions) {
            if (!grantedA2aScopes.has(actName)) {
              throw new BrokerError(
                "scope_widening_denied",
                `Requested tool action '${actName}' exceeds A2A grant [${a2a.scope}]`,
                403
              );
            }
          }
        }

        const requestedLocations = Array.isArray(body.locations)
          ? (body.locations as string[])
          : Array.from(new Set(a2a.authorization_details.flatMap((d) => d.resources)));

        const mandate = (body.mandate ?? {
          type: "user_goal",
          goal: "Summarize Q4 financial risk disclosures for user:alice",
        }) as AgentMandate;

        const maxCalls =
          typeof body.max_calls === "number"
            ? body.max_calls
            : mandate.type === "agent_initiated"
              ? 2
              : 3;

        const reqHash =
          typeof body.user_request === "string"
            ? await computeUserRequestHash(body.user_request)
            : await computeUserRequestHash(`a2a-txn:${a2a.txn}`);

        const license = issueAgentLicense({
          issuer: brokerOrigin,
          checkpointAud,
          sub: a2a.sub,
          agentId: callerMatch.agent.id,
          act: buildNextActChain(callerMatch.agent.id, a2a.act),
          mandate,
          authorizationDetails: [
            {
              type: AGENT_LICENSE_TOOL_TYPE,
              actions: requestedActions,
              locations: requestedLocations,
              budget: { max_calls: maxCalls },
            },
          ],
          txn: a2a.txn,
          reqHash,
          a2aParentJti: a2a.jti,
          ttlSeconds: 60,
          maxExp: a2a.exp,
          signingKey: brokerKeys.primary,
          skipCeilingCheckForTest: skipCeiling,
        });

        const auditRec = await appendAuditEvent(env, {
          ts: new Date().toISOString(),
          event_type: "license_bridged",
          decision: "allow",
          code: "allow",
          txn: a2a.txn,
          jti: license.claims.jti,
          caller_agent: callerMatch.agent.id,
          target_agent: checkpointAud,
          sub: a2a.sub,
          alg: license.jwt.alg,
          hop: a2a.hop + 1,
          details: {
            a2a_parent_jti: a2a.jti,
            mandate_type: mandate.type,
            actions: requestedActions,
            locations: requestedLocations,
            max_calls: maxCalls,
            license_bytes: license.jwt.bytes,
            sign_ms: license.jwt.durationMs,
          },
        });

        return jsonResponse({
          license_jwt: license.jwt.token,
          claims: license.claims,
          alg: license.jwt.alg,
          bytes: license.jwt.bytes,
          sign_ms: license.jwt.durationMs,
          audit_seq: auditRec.seq,
        });
      }

      // Checkpoint helper: atomic license call budget in BrokerCoordinatorDO
      if (request.method === "POST" && pathname === "/api/checkpoint/budget") {
        const body = await parseJsonOrFormBody(request);
        if (typeof body.license_jti !== "string") {
          throw new BrokerError("invalid_request", "license_jti is required", 400);
        }
        const maxCalls = typeof body.max_calls === "number" ? body.max_calls : undefined;
        const stub = env.BROKER_COORDINATOR.getByName("realm:default");
        return jsonResponse(await stub.consumeLicenseBudget(body.license_jti, maxCalls));
      }

      // Checkpoint helper: check txn / parent A2A revocation
      if (request.method === "POST" && pathname === "/api/checkpoint/check-revoked") {
        const body = await parseJsonOrFormBody(request);
        const stub = env.BROKER_COORDINATOR.getByName("realm:default");
        const txnRev =
          typeof body.txn === "string"
            ? await stub.isTxnRevoked(body.txn)
            : { revoked: false };
        let parentRevoked = false;
        if (!txnRev.revoked && typeof body.a2a_parent_jti === "string") {
          const intro = await stub.introspectToken(body.a2a_parent_jti);
          parentRevoked = intro.revoked;
        }
        return jsonResponse({ revoked: txnRev.revoked || parentRevoked, reason: txnRev.reason });
      }

      // Root Grant Issuance (for Orchestrator initiation)
      if (request.method === "POST" && pathname === "/oauth/root-grant") {
        const body = await parseJsonOrFormBody(request);
        const alg = isSupportedAlg(body.alg) ? body.alg : "MLDSA65-Ed25519";
        const root = await mintRootGrantForOrchestrator(env, {
          sub: typeof body.sub === "string" ? body.sub : "user:alice",
          alg,
          scopes: Array.isArray(body.scopes) ? (body.scopes as string[]) : undefined,
        });
        return jsonResponse({
          access_token: root.token,
          token_type: "DPoP",
          alg,
          token_bytes: root.bytes,
          sign_ms: root.signDurationMs,
          claims: root.claims,
        });
      }

      // Synchronous Introspection (used by high-privilege Executor)
      if (request.method === "POST" && pathname === "/oauth/introspect") {
        const body = await parseJsonOrFormBody(request);
        let jti = typeof body.jti === "string" ? body.jti : "";
        if (!jti && typeof body.token === "string") {
          const brokerKeys = await getBrokerKeySet(env);
          const jwks = exportPublicJwks(brokerKeys);
          const verified = await verifyJws<A2AAccessTokenClaims>(
            body.token,
            (h) => jwks.keys.find((k) => k.kid === h.kid) ?? null,
            { expectedTyp: A2A_ACCESS_TOKEN_TYP, requireExp: false }
          );
          jti = verified.payload.jti;
        }
        if (!jti) {
          throw new BrokerError("invalid_request", "token or jti is required", 400);
        }
        const stub = env.BROKER_COORDINATOR.getByName("realm:default");
        const result = await stub.introspectToken(jti);
        return jsonResponse(result);
      }

      // Cascade Revocation (by txn or jti)
      if (request.method === "POST" && pathname === "/oauth/revoke") {
        const limited = await checkPublicRateLimit(request, env, "oauth_revoke", 30, 60);
        if (limited) return limited;
        const body = await parseJsonOrFormBody(request);
        const txn = typeof body.txn === "string" ? body.txn : undefined;
        const jti = typeof body.jti === "string" ? body.jti : undefined;
        const reason = typeof body.reason === "string" ? body.reason : "operator_revoked";
        if (!txn && !jti) {
          throw new BrokerError("invalid_request", "txn or jti is required for revocation", 400);
        }
        const stub = env.BROKER_COORDINATOR.getByName("realm:default");
        const res = await stub.revokeByTxnOrJti({ txn, jti, reason });
        await appendAuditEvent(env, {
          ts: new Date().toISOString(),
          event_type: txn ? "txn_revoked" : "jti_revoked",
          decision: "deny",
          code: "token_revoked",
          txn: txn ?? "by-jti",
          jti: jti ?? res.revoked_jtis[0] ?? "none",
          caller_agent: "operator",
          target_agent: "all-descendants",
          sub: "operator",
          alg: "MLDSA65-Ed25519",
          hop: 0,
          details: { reason, ...res },
        });
        return jsonResponse({ ok: true, ...res });
      }

      // Peer-assisted atomic DPoP jti replay check (called by Researcher & Executor)
      if (request.method === "POST" && pathname === "/api/dpop/check-replay") {
        const body = await parseJsonOrFormBody(request);
        if (typeof body.jti !== "string" || body.jti.length < 4) {
          throw new BrokerError("invalid_request", "jti is required", 400);
        }
        const stub = env.BROKER_COORDINATOR.getByName("realm:default");
        const res = await stub.checkAndRecordDpopJti(body.jti, 120);
        if (!res.accepted) {
          await appendAuditEvent(env, {
            ts: new Date().toISOString(),
            event_type: "dpop_replay_caught",
            decision: "deny",
            code: "dpop_replay_detected",
            txn: typeof body.txn === "string" ? body.txn : "unknown",
            jti: body.jti,
            caller_agent: typeof body.caller === "string" ? body.caller : "unknown",
            target_agent: typeof body.target === "string" ? body.target : "unknown",
            sub: typeof body.sub === "string" ? body.sub : "unknown",
            alg: typeof body.alg === "string" ? body.alg : "MLDSA65-Ed25519",
            hop: typeof body.hop === "number" ? body.hop : 0,
            details: { replayed_dpop_jti: body.jti, verified_by_do: true },
          });
        }
        return jsonResponse(res);
      }

      // Peer & Checkpoint audit event reporting
      if (request.method === "POST" && pathname === "/api/audit/peer-event") {
        const body = await parseJsonOrFormBody(request);
        const explicitType =
          body.event_type === "checkpoint_allow" || body.event_type === "checkpoint_deny"
            ? body.event_type
            : body.decision === "allow"
              ? "peer_call_allowed"
              : "peer_call_denied";
        const record = await appendAuditEvent(env, {
          ts: new Date().toISOString(),
          event_type: explicitType,
          decision: body.decision === "allow" ? "allow" : "deny",
          code: typeof body.code === "string" ? body.code : "unknown",
          txn: typeof body.txn === "string" ? body.txn : "unknown",
          jti: typeof body.jti === "string" ? body.jti : "unknown",
          caller_agent: typeof body.caller_agent === "string" ? body.caller_agent : "unknown",
          target_agent: typeof body.target_agent === "string" ? body.target_agent : "unknown",
          sub: typeof body.sub === "string" ? body.sub : "unknown",
          alg: typeof body.alg === "string" ? body.alg : "MLDSA65-Ed25519",
          hop: typeof body.hop === "number" ? body.hop : 0,
          details:
            body.details && typeof body.details === "object"
              ? (body.details as Record<string, unknown>)
              : {},
        });
        return jsonResponse({ ok: true, seq: record.seq, entry_hash: record.entry_hash });
      }

      // Overview API for Web Console
      if (request.method === "GET" && pathname === "/api/overview") {
        const state = await loadRegistryState(env);
        const brokerKeys = await getBrokerKeySet(env);
        const stub = env.BROKER_COORDINATOR.getByName("realm:default");
        const stats = await stub.getStats();
        const forceRefresh = url.searchParams.get("refresh") === "1";

        const discoveredAgents = await Promise.all(
          state.agents.map(async (ag) => {
            try {
              const info = await discoverEnrolledAgent(env, ag, forceRefresh);
              const primaryKey = info.jwks.keys.find((k) => k.alg === "MLDSA65-Ed25519");
              return {
                ...ag,
                online: true,
                from_cache: info.fromCache,
                discovered_at: info.discoveredAt,
                primary_kid: primaryKey?.kid ?? null,
                primary_jkt: primaryKey ? await computeJwkThumbprint(primaryKey) : null,
                supported_algs: info.jwks.keys.map((k) => k.alg),
                card: info.card,
              };
            } catch (err) {
              return {
                ...ag,
                online: false,
                error: err instanceof Error ? err.message : "unreachable",
                card: null,
              };
            }
          })
        );

        const peerFetch = getBrokerOutboundFetch(env);
        const cpOrigin = env.CHECKPOINT_ORIGIN.replace(/\/+$/, "");
        let checkpointInfo: Record<string, unknown> = {
          name: "Tool Checkpoint (agent-license)",
          origin: cpOrigin,
          online: false,
        };
        try {
          const [cpHealth, cpAuthZen] = await Promise.all([
            peerFetch(`${cpOrigin}/health`),
            peerFetch(`${cpOrigin}/.well-known/authzen-configuration`),
          ]);
          if (cpHealth.ok) {
            checkpointInfo = {
              name: "Tool Checkpoint (agent-license)",
              origin: cpOrigin,
              online: true,
              health: await cpHealth.json(),
              authzen_configuration: cpAuthZen.ok ? await cpAuthZen.json() : null,
            };
          }
        } catch {
          // leave online: false
        }

        return jsonResponse({
          broker: {
            origin: env.BROKER_ORIGIN.replace(/\/+$/, ""),
            default_alg: "MLDSA65-Ed25519",
            transport_pq: "TLS 1.3 X25519MLKEM768",
            primary_kid: brokerKeys.primary.kid,
            supported_algs: SUPPORTED_ALGS,
            stats,
          },
          checkpoint: checkpointInfo,
          trust_domains: state.domains,
          agents: discoveredAgents,
          policies: state.policies,
        });
      }

      // ADR Docs API
      if (request.method === "GET" && pathname === "/api/adrs") {
        return jsonResponse({ adrs: ADRS });
      }

      // Audit Log List & Cryptographic Chain Verifier
      if (request.method === "GET" && pathname === "/api/audit") {
        const rawLimit = Number.parseInt(url.searchParams.get("limit") ?? "50", 10);
        const limit = Number.isFinite(rawLimit) ? Math.min(200, Math.max(1, rawLimit)) : 50;
        return jsonResponse(await listAuditEvents(env, limit));
      }

      if (request.method === "GET" && pathname === "/api/audit/verify") {
        return jsonResponse(await verifyStoredAuditLog(env));
      }

      // Live 3-Hop Delegation Chain + Terminal agent-license Checkpoint Trigger
      if (request.method === "POST" && pathname === "/api/demo/run-chain") {
        const limited = await checkPublicRateLimit(request, env, "demo_chain", 30, 60);
        if (limited) return limited;
        const body = await parseJsonOrFormBody(request);
        const dpopMode: DpopHeaderMode =
          body.dpop_mode === "kid_jku" ? "kid_jku" : "inline_jwk";
        const alg: SupportedAlg = isSupportedAlg(body.alg) ? body.alg : "MLDSA65-Ed25519";
        const mandateType =
          body.mandate_type === "direct_request" || body.mandate_type === "agent_initiated"
            ? body.mandate_type
            : "user_goal";
        const result = await runLiveThreeHopChain(env, {
          sub: typeof body.sub === "string" ? body.sub : "user:alice",
          task: typeof body.task === "string" ? body.task : undefined,
          dpopMode,
          alg,
          mandateType,
        });
        return jsonResponse(result, result.ok ? 200 : 403);
      }

      // Live Crypto-Agility Benchmark (MLDSA65-Ed25519 vs ML-DSA-65 vs EdDSA)
      if (request.method === "GET" && pathname === "/api/demo/benchmark") {
        return jsonResponse(await runCryptoAgilityBenchmark(env));
      }

      // Live 9-Scenario Attack Lab (7 A2A + 2 agent-license Mandate attacks)
      if (request.method === "POST" && pathname === "/api/lab/attack") {
        const limited = await checkPublicRateLimit(request, env, "lab_attack", 45, 60);
        if (limited) return limited;
        const body = await parseJsonOrFormBody(request);
        const scenario = body.scenario as AttackScenarioId;
        const valid: AttackScenarioId[] = [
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
        if (!valid.includes(scenario)) {
          throw new BrokerError(
            "invalid_request",
            `Unknown attack scenario. Valid scenarios: ${valid.join(", ")}`,
            400
          );
        }
        return jsonResponse(await runLiveAttackScenario(env, scenario));
      }

      // Static Assets fallback (Web Console & ADR Viewer)
      if (env.ASSETS) {
        return withSecurityHeaders(await env.ASSETS.fetch(request));
      }

      return jsonResponse({ error: "not_found", error_description: "Route not found" }, 404);
    } catch (err) {
      if (err instanceof BrokerError) {
        return jsonResponse(err.toJSON(), err.status);
      }
      console.error(
        JSON.stringify({
          level: "error",
          service: "a2a-broker",
          path: pathname,
          message: err instanceof Error ? err.message : String(err),
        })
      );
      return jsonResponse(
        {
          error: "internal_error",
          error_description: err instanceof Error ? err.message : "Unexpected broker error",
        },
        500
      );
    }
  },
};
