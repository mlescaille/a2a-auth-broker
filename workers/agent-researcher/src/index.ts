import {
  BrokerError,
  TOKEN_EXCHANGE_GRANT_TYPE,
  buildAgentCard,
  createDpopProof,
  createServiceRoutedFetch,
  decodeJws,
  exportPublicJwks,
  generateAgentKeySet,
  hydrateAgentKeySetFromSecret,
  isSupportedAlg,
  selectKeyForAlg,
  sha256Bytes,
  verifyIncomingA2ARequest,
  type A2AAccessTokenClaims,
  type AgentKeySet,
  type DpopHeaderMode,
  type SupportedAlg,
} from "@a2a-broker/core";

export interface ResearcherEnv {
  BROKER_SVC?: Fetcher;
  EXECUTOR_SVC?: Fetcher;
  ORCHESTRATOR_SVC?: Fetcher;
  AGENT_ID: string;
  AGENT_ORIGIN: string;
  BROKER_ORIGIN: string;
  ORCHESTRATOR_ID: string;
  ORCHESTRATOR_ORIGIN?: string;
  EXECUTOR_ID: string;
  EXECUTOR_ORIGIN: string;
  AGENT_PRIVATE_KEY_JSON?: string;
  ALLOW_DEV_EPHEMERAL_KEY?: string;
}

function getPeerFetch(env: ResearcherEnv): typeof fetch {
  return createServiceRoutedFetch([
    { origin: env.BROKER_ORIGIN, service: env.BROKER_SVC },
    { origin: env.EXECUTOR_ORIGIN, service: env.EXECUTOR_SVC },
    { origin: env.ORCHESTRATOR_ORIGIN, service: env.ORCHESTRATOR_SVC },
  ]);
}

let cachedKeySet: AgentKeySet | null = null;
let cachedHash: string | null = null;

async function getKeySet(env: ResearcherEnv): Promise<AgentKeySet> {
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
        ed25519Seed: await sha256Bytes("dev-ephemeral-researcher-ed25519"),
        mldsa65Seed: await sha256Bytes("dev-ephemeral-researcher-mldsa65"),
      });
    }
    return cachedKeySet;
  }
  throw new Error("AGENT_PRIVATE_KEY_JSON secret is missing for a2a-agent-researcher");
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
  env: ResearcherEnv,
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

async function exchangeAtBroker(params: {
  env: ResearcherEnv;
  keySet: AgentKeySet;
  subjectToken: string;
  audience: string;
  scope: string;
  resources: string[];
  dpopMode: DpopHeaderMode;
  alg: SupportedAlg;
  ttlSeconds?: number;
}) {
  const brokerOrigin = params.env.BROKER_ORIGIN.replace(/\/+$/, "");
  const tokenUrl = `${brokerOrigin}/oauth/token`;
  const signingKey = selectKeyForAlg(params.keySet, params.alg);
  const dpop = await createDpopProof({
    method: "POST",
    url: tokenUrl,
    privateKey: signingKey,
    mode: params.dpopMode,
    jku: `${params.env.AGENT_ORIGIN.replace(/\/+$/, "")}/.well-known/jwks.json`,
  });

  const peerFetch = getPeerFetch(params.env);
  const resp = await peerFetch(tokenUrl, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      DPoP: dpop.proof,
    },
    body: JSON.stringify({
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: params.subjectToken,
      audience: params.audience,
      scope: params.scope,
      authorization_details: [
        {
          type: "urn:a2a-broker:action",
          actions: params.scope.split(/\s+/).filter(Boolean),
          resources: params.resources,
        },
      ],
      ttl_seconds: params.ttlSeconds ?? 45,
      requested_alg: params.alg,
    }),
  });

  const body = (await resp.json()) as Record<string, unknown>;
  return { status: resp.status, ok: resp.ok, dpop, body };
}

export default {
  async fetch(request: Request, env: ResearcherEnv, ctx: ExecutionContext): Promise<Response> {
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
    const execOrigin = env.EXECUTOR_ORIGIN.replace(/\/+$/, "");
    const peerFetch = getPeerFetch(env);

    try {
      const keySet = await getKeySet(env);

      if (request.method === "GET" && url.pathname === "/health") {
        return json({
          ok: true,
          service: "a2a-agent-researcher",
          agent_id: env.AGENT_ID,
          trust_domain: "partner-research.external",
          revocation_mode: "status_list",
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
            name: "Partner Researcher",
            description:
              "External partner research agent (partner-research.external). Verifies incoming calls via local signed Token Status List; read/summarize ceiling only.",
            origin,
            trustDomain: "partner-research.external",
            role: "researcher",
            taskPath: "/a2a/task",
            actions: ["docs.read", "report.summarize"],
            resources: ["docs:*", "reports:q4"],
            minCryptoTier: "hybrid_pq",
            revocationVerification: "status_list",
          })
        );
      }

      // Main A2A Task Endpoint (Hop 1 receiver -> Hop 2 exchange -> Executor caller)
      if (request.method === "POST" && url.pathname === "/a2a/task") {
        const verified = await verifyIncomingA2ARequest({
          request,
          expectedAudienceIds: [env.AGENT_ID, origin],
          requiredScopes: ["docs.read"],
          minCryptoTier: "hybrid_pq",
          brokerOrigin: env.BROKER_ORIGIN,
          revocationMode: "status_list",
          fetcher: peerFetch,
        });

        const body = (await request.json()) as {
          task?: string;
          dpop_mode?: DpopHeaderMode;
          alg?: SupportedAlg;
          mandate_type?: string;
          stop_at_researcher?: boolean;
        };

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
              revocation_method: "status_list",
              token_verify_ms: verified.tokenVerifyMs,
              dpop_verify_ms: verified.dpopVerifyMs,
            },
          })
        );

        const findings = {
          agent: "Partner Researcher (partner-research.external)",
          extracted_facts: [
            "Q4 liquidity coverage ratio remained at 142% (above 110% threshold).",
            "Post-quantum migration completed for inter-agent token exchange (MLDSA65-Ed25519 + X25519MLKEM768).",
          ],
          verification: {
            revocation_method: verified.revocationMethod,
            revocation_check_ms: verified.revocationCheckMs,
            token_verify_ms: verified.tokenVerifyMs,
            dpop_verify_ms: verified.dpopVerifyMs,
            auth_header_bytes: verified.authHeaderBytes,
            dpop_header_bytes: verified.dpopHeaderBytes,
          },
        };

        if (body.stop_at_researcher) {
          return json({ ok: true, researcher: findings });
        }

        const dpopMode: DpopHeaderMode = body.dpop_mode === "kid_jku" ? "kid_jku" : "inline_jwk";
        const alg: SupportedAlg = isSupportedAlg(body.alg) ? body.alg : "MLDSA65-Ed25519";

        // Hop 2 Exchange: Researcher -> Broker (strictly attenuated to report.summarize on reports:q4)
        const exch = await exchangeAtBroker({
          env,
          keySet,
          subjectToken: verified.accessToken,
          audience: env.EXECUTOR_ID,
          scope: "report.summarize",
          resources: ["reports:q4"],
          dpopMode,
          alg,
          ttlSeconds: 45,
        });

        if (!exch.ok) {
          return json(
            {
              ok: false,
              researcher: findings,
              failed_at: "hop_2_broker_exchange",
              status: exch.status,
              broker_response: exch.body,
            },
            exch.status
          );
        }

        const hop2Token = exch.body.access_token as string;
        const execUrl = `${execOrigin}/a2a/execute`;
        const callDpop = await createDpopProof({
          method: "POST",
          url: execUrl,
          privateKey: selectKeyForAlg(keySet, alg),
          accessToken: hop2Token,
          mode: dpopMode,
          jku: `${origin}/.well-known/jwks.json`,
        });

        const execRes = await peerFetch(execUrl, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `DPoP ${hop2Token}`,
            DPoP: callDpop.proof,
          },
          body: JSON.stringify({
            task: body.task ?? "Summarize Q4 risk disclosures",
            mandate_type: body.mandate_type ?? "user_goal",
            research_findings: findings.extracted_facts,
          }),
        });

        const execBody = (await execRes.json()) as Record<string, unknown>;
        const decodedHop2 = decodeJws<A2AAccessTokenClaims>(hop2Token);

        return json(
          {
            ok: execRes.ok && execBody.ok !== false,
            researcher: findings,
            hop_2: {
              from: env.AGENT_ID,
              to: env.EXECUTOR_ID,
              from_domain: "partner-research.external",
              to_domain: "acme.internal",
              exchange_status: exch.status,
              peer_status: execRes.status,
              alg,
              dpop_mode: dpopMode,
              token_bytes: exch.body.token_bytes,
              authorization_header_bytes: "DPoP ".length + (exch.body.token_bytes as number),
              dpop_header_bytes: callDpop.bytes,
              combined_header_bytes:
                "DPoP ".length + (exch.body.token_bytes as number) + callDpop.bytes,
              broker_sign_ms: exch.body.sign_ms,
              dpop_sign_ms: callDpop.durationMs,
              decoded_token: { header: decodedHop2.header, payload: decodedHop2.payload },
              decoded_dpop: decodeJws(callDpop.proof),
              authzen: exch.body.authzen,
            },
            executor: execBody,
          },
          execRes.ok ? 200 : execRes.status
        );
      }

      // Attack 4: Researcher attempts to widen scope to records.write at Broker!
      if (request.method === "POST" && url.pathname === "/a2a/attack/scope-widening") {
        const verified = await verifyIncomingA2ARequest({
          request,
          expectedAudienceIds: [env.AGENT_ID, origin],
          requiredScopes: ["docs.read"],
          minCryptoTier: "hybrid_pq",
          brokerOrigin: env.BROKER_ORIGIN,
          revocationMode: "status_list",
          fetcher: peerFetch,
        });

        const exch = await exchangeAtBroker({
          env,
          keySet,
          subjectToken: verified.accessToken,
          audience: env.EXECUTOR_ID,
          scope: "records.write",
          resources: ["reports:q4"],
          dpopMode: "inline_jwk",
          alg: "MLDSA65-Ed25519",
          ttlSeconds: 30,
        });

        return json({
          blocked:
            exch.status === 403 &&
            (exch.body.error === "scope_widening_denied" || exch.body.error === "policy_deny"),
          http_status: exch.status,
          actual_code: exch.body.error,
          parent_scopes: verified.claims.scope,
          attempted_scope: "records.write",
          broker_response: exch.body,
        });
      }

      // Attack 5: Researcher attempts delegation cycle back to Orchestrator (A -> B -> A)!
      if (request.method === "POST" && url.pathname === "/a2a/attack/delegation-cycle") {
        const verified = await verifyIncomingA2ARequest({
          request,
          expectedAudienceIds: [env.AGENT_ID, origin],
          requiredScopes: ["docs.read"],
          minCryptoTier: "hybrid_pq",
          brokerOrigin: env.BROKER_ORIGIN,
          revocationMode: "status_list",
          fetcher: peerFetch,
        });

        const exch = await exchangeAtBroker({
          env,
          keySet,
          subjectToken: verified.accessToken,
          audience: env.ORCHESTRATOR_ID,
          scope: "docs.read",
          resources: ["docs:q4-filing"],
          dpopMode: "inline_jwk",
          alg: "MLDSA65-Ed25519",
          ttlSeconds: 30,
        });

        return json({
          blocked: exch.status === 403 && exch.body.error === "delegation_cycle_denied",
          http_status: exch.status,
          actual_code: exch.body.error,
          attempted_cycle: `${env.ORCHESTRATOR_ID} -> ${env.AGENT_ID} -> ${env.ORCHESTRATOR_ID}`,
          broker_response: exch.body,
        });
      }

      // Attack 6 prep: Obtain Hop-2 token + DPoP proof for Executor so Broker can revoke txn before Executor is hit
      if (request.method === "POST" && url.pathname === "/a2a/attack/prepare-revocation") {
        const verified = await verifyIncomingA2ARequest({
          request,
          expectedAudienceIds: [env.AGENT_ID, origin],
          requiredScopes: ["docs.read"],
          minCryptoTier: "hybrid_pq",
          brokerOrigin: env.BROKER_ORIGIN,
          revocationMode: "status_list",
          fetcher: peerFetch,
        });

        const exch = await exchangeAtBroker({
          env,
          keySet,
          subjectToken: verified.accessToken,
          audience: env.EXECUTOR_ID,
          scope: "report.summarize",
          resources: ["reports:q4"],
          dpopMode: "inline_jwk",
          alg: "MLDSA65-Ed25519",
          ttlSeconds: 45,
        });

        const hop2Token = exch.body.access_token as string;
        const claims = exch.body.claims as A2AAccessTokenClaims;
        const execUrl = `${execOrigin}/a2a/execute`;
        const dpop = await createDpopProof({
          method: "POST",
          url: execUrl,
          privateKey: keySet.primary,
          accessToken: hop2Token,
          mode: "inline_jwk",
        });

        return json({
          ok: true,
          hop2_token: hop2Token,
          hop2_jti: claims.jti,
          hop2_status_idx: claims.status.status_list.idx,
          hop2_dpop_proof: dpop.proof,
          exec_url: execUrl,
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
            hop: 1,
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
