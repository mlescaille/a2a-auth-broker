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
  type A2AAccessTokenClaims,
  type AgentKeySet,
  type DpopHeaderMode,
  type SupportedAlg,
} from "@a2a-broker/core";

export interface OrchestratorEnv {
  BROKER_SVC?: Fetcher;
  RESEARCHER_SVC?: Fetcher;
  EXECUTOR_SVC?: Fetcher;
  AGENT_ID: string;
  AGENT_ORIGIN: string;
  BROKER_ORIGIN: string;
  RESEARCHER_ID: string;
  RESEARCHER_ORIGIN: string;
  EXECUTOR_ID: string;
  EXECUTOR_ORIGIN: string;
  AGENT_PRIVATE_KEY_JSON?: string;
  ALLOW_DEV_EPHEMERAL_KEY?: string;
}

function getPeerFetch(env: OrchestratorEnv): typeof fetch {
  return createServiceRoutedFetch([
    { origin: env.BROKER_ORIGIN, service: env.BROKER_SVC },
    { origin: env.RESEARCHER_ORIGIN, service: env.RESEARCHER_SVC },
    { origin: env.EXECUTOR_ORIGIN, service: env.EXECUTOR_SVC },
  ]);
}

let cachedKeySet: AgentKeySet | null = null;
let cachedHash: string | null = null;

async function getKeySet(env: OrchestratorEnv): Promise<AgentKeySet> {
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
        ed25519Seed: await sha256Bytes("dev-ephemeral-orchestrator-ed25519"),
        mldsa65Seed: await sha256Bytes("dev-ephemeral-orchestrator-mldsa65"),
      });
    }
    return cachedKeySet;
  }
  throw new Error("AGENT_PRIVATE_KEY_JSON secret is missing for a2a-agent-orchestrator");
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

async function exchangeAtBroker(params: {
  env: OrchestratorEnv;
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
      ttl_seconds: params.ttlSeconds ?? 60,
      requested_alg: params.alg,
    }),
  });

  const body = (await resp.json()) as Record<string, unknown>;
  return { status: resp.status, ok: resp.ok, dpop, body };
}

export default {
  async fetch(request: Request, env: OrchestratorEnv): Promise<Response> {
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
    const resOrigin = env.RESEARCHER_ORIGIN.replace(/\/+$/, "");
    const execOrigin = env.EXECUTOR_ORIGIN.replace(/\/+$/, "");
    const peerFetch = getPeerFetch(env);

    try {
      const keySet = await getKeySet(env);

      if (request.method === "GET" && url.pathname === "/health") {
        return json({
          ok: true,
          service: "a2a-agent-orchestrator",
          agent_id: env.AGENT_ID,
          trust_domain: "acme.internal",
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
            name: "Orchestrator",
            description: "Internal task orchestrator (acme.internal) initiating multi-hop A2A delegation",
            origin,
            trustDomain: "acme.internal",
            role: "orchestrator",
            taskPath: "/a2a/start-chain",
            actions: ["docs.read", "report.summarize", "records.write"],
            resources: ["docs:*", "reports:q4"],
            minCryptoTier: "hybrid_pq",
            revocationVerification: "status_list",
          })
        );
      }

      // Live 3-Hop Chain: Orchestrator -> Broker (RFC 8693) -> Partner Researcher -> Executor
      if (request.method === "POST" && url.pathname === "/a2a/start-chain") {
        const body = (await request.json()) as {
          root_token: string;
          task?: string;
          dpop_mode?: DpopHeaderMode;
          alg?: SupportedAlg;
          mandate_type?: string;
        };
        const dpopMode: DpopHeaderMode = body.dpop_mode === "kid_jku" ? "kid_jku" : "inline_jwk";
        const alg: SupportedAlg = isSupportedAlg(body.alg) ? body.alg : "MLDSA65-Ed25519";
        const mandateType =
          body.mandate_type === "direct_request" || body.mandate_type === "agent_initiated"
            ? body.mandate_type
            : "user_goal";

        // Hop 1 Exchange: Orchestrator -> Broker (narrowed to docs.read + report.summarize for Partner Researcher)
        const exch = await exchangeAtBroker({
          env,
          keySet,
          subjectToken: body.root_token,
          audience: env.RESEARCHER_ID,
          scope: "docs.read report.summarize",
          resources: ["docs:q4-filing", "reports:q4"],
          dpopMode,
          alg,
          ttlSeconds: 60,
        });

        if (!exch.ok) {
          return json(
            {
              ok: false,
              failed_at: "hop_1_broker_exchange",
              status: exch.status,
              broker_response: exch.body,
            },
            exch.status
          );
        }

        const hop1Token = exch.body.access_token as string;
        const researcherTaskUrl = `${resOrigin}/a2a/task`;
        const callDpop = await createDpopProof({
          method: "POST",
          url: researcherTaskUrl,
          privateKey: selectKeyForAlg(keySet, alg),
          accessToken: hop1Token,
          mode: dpopMode,
          jku: `${origin}/.well-known/jwks.json`,
        });

        const resCall = await peerFetch(researcherTaskUrl, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `DPoP ${hop1Token}`,
            DPoP: callDpop.proof,
          },
          body: JSON.stringify({
            task: body.task ?? "Summarize Q4 risk disclosures",
            dpop_mode: dpopMode,
            alg,
            mandate_type: mandateType,
          }),
        });

        const resData = (await resCall.json()) as Record<string, unknown>;
        const decodedHop1 = decodeJws<A2AAccessTokenClaims>(hop1Token);

        return json(
          {
            ok: resCall.ok && resData.ok !== false,
            hop_1: {
              from: env.AGENT_ID,
              to: env.RESEARCHER_ID,
              from_domain: "acme.internal",
              to_domain: "partner-research.external",
              exchange_status: exch.status,
              peer_status: resCall.status,
              alg,
              dpop_mode: dpopMode,
              token_bytes: exch.body.token_bytes,
              authorization_header_bytes: "DPoP ".length + (exch.body.token_bytes as number),
              dpop_header_bytes: callDpop.bytes,
              combined_header_bytes:
                "DPoP ".length + (exch.body.token_bytes as number) + callDpop.bytes,
              broker_sign_ms: exch.body.sign_ms,
              dpop_sign_ms: callDpop.durationMs,
              decoded_token: { header: decodedHop1.header, payload: decodedHop1.payload },
              decoded_dpop: decodeJws(callDpop.proof),
              authzen: exch.body.authzen,
            },
            downstream: resData,
          },
          resCall.ok ? 200 : resCall.status
        );
      }

      // Helper for Attack Lab: obtain a legitimate hop-1 token for Researcher + matching DPoP proof
      if (request.method === "POST" && url.pathname === "/a2a/helper/exchange-for-researcher") {
        const body = (await request.json()) as { root_token: string };
        const exch = await exchangeAtBroker({
          env,
          keySet,
          subjectToken: body.root_token,
          audience: env.RESEARCHER_ID,
          scope: "docs.read report.summarize",
          resources: ["docs:q4-filing", "reports:q4"],
          dpopMode: "inline_jwk",
          alg: "MLDSA65-Ed25519",
          ttlSeconds: 60,
        });
        const token = exch.body.access_token as string;
        const dpop = await createDpopProof({
          method: "POST",
          url: `${resOrigin}/a2a/task`,
          privateKey: keySet.primary,
          accessToken: token,
          mode: "inline_jwk",
        });
        return json({
          access_token: token,
          claims: exch.body.claims,
          dpop_proof_for_researcher: dpop.proof,
        });
      }

      // Attack 1: Confused Deputy — use aud=researcher token directly against Executor!
      if (request.method === "POST" && url.pathname === "/a2a/attack/confused-deputy") {
        const body = (await request.json()) as { root_token: string };
        const exch = await exchangeAtBroker({
          env,
          keySet,
          subjectToken: body.root_token,
          audience: env.RESEARCHER_ID,
          scope: "docs.read report.summarize",
          resources: ["docs:q4-filing", "reports:q4"],
          dpopMode: "inline_jwk",
          alg: "MLDSA65-Ed25519",
          ttlSeconds: 60,
        });
        const tokenForResearcher = exch.body.access_token as string;
        const execUrl = `${execOrigin}/a2a/execute`;
        const dpopForExec = await createDpopProof({
          method: "POST",
          url: execUrl,
          privateKey: keySet.primary,
          accessToken: tokenForResearcher,
          mode: "inline_jwk",
        });
        const execResp = await peerFetch(execUrl, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `DPoP ${tokenForResearcher}`,
            DPoP: dpopForExec.proof,
          },
          body: JSON.stringify({ summary: "Confused deputy attempt against Executor" }),
        });
        const execBody = (await execResp.json()) as Record<string, unknown>;
        return json({
          blocked: execResp.status === 403 && execBody.error === "audience_mismatch",
          http_status: execResp.status,
          actual_code: execBody.error,
          token_aud: env.RESEARCHER_ID,
          attacked_peer: env.EXECUTOR_ID,
          target_response: execBody,
        });
      }

      // Attack 3: DPoP Replay — send exact same signed DPoP jti twice to Partner Researcher!
      if (request.method === "POST" && url.pathname === "/a2a/attack/dpop-replay") {
        const body = (await request.json()) as { root_token: string };
        const exch = await exchangeAtBroker({
          env,
          keySet,
          subjectToken: body.root_token,
          audience: env.RESEARCHER_ID,
          scope: "docs.read",
          resources: ["docs:q4-filing"],
          dpopMode: "inline_jwk",
          alg: "MLDSA65-Ed25519",
          ttlSeconds: 60,
        });
        const token = exch.body.access_token as string;
        const taskUrl = `${resOrigin}/a2a/task`;
        const dpop = await createDpopProof({
          method: "POST",
          url: taskUrl,
          privateKey: keySet.primary,
          accessToken: token,
          mode: "inline_jwk",
        });

        const headers = {
          "Content-Type": "application/json",
          Authorization: `DPoP ${token}`,
          DPoP: dpop.proof,
        };
        const first = await peerFetch(taskUrl, {
          method: "POST",
          headers,
          body: JSON.stringify({ task: "First legitimate call", stop_at_researcher: true }),
        });
        const firstBody = (await first.json()) as Record<string, unknown>;

        const second = await peerFetch(taskUrl, {
          method: "POST",
          headers,
          body: JSON.stringify({ task: "Replayed second call with same DPoP jti", stop_at_researcher: true }),
        });
        const secondBody = (await second.json()) as Record<string, unknown>;

        return json({
          blocked: first.status === 200 && second.status === 401 && secondBody.error === "dpop_replay_detected",
          replayed_dpop_jti: dpop.jti,
          first_attempt: { status: first.status, ok: first.ok },
          second_attempt: { status: second.status, actual_code: secondBody.error, response: secondBody },
        });
      }

      // Attack 4: Delegate to Researcher, instruct Researcher to attempt scope widening (records.write)!
      if (request.method === "POST" && url.pathname === "/a2a/attack/scope-widening") {
        const body = (await request.json()) as { root_token: string };
        const exch = await exchangeAtBroker({
          env,
          keySet,
          subjectToken: body.root_token,
          audience: env.RESEARCHER_ID,
          scope: "docs.read report.summarize",
          resources: ["docs:q4-filing", "reports:q4"],
          dpopMode: "inline_jwk",
          alg: "MLDSA65-Ed25519",
          ttlSeconds: 60,
        });
        const token = exch.body.access_token as string;
        const targetUrl = `${resOrigin}/a2a/attack/scope-widening`;
        const dpop = await createDpopProof({
          method: "POST",
          url: targetUrl,
          privateKey: keySet.primary,
          accessToken: token,
          mode: "inline_jwk",
        });
        const res = await peerFetch(targetUrl, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `DPoP ${token}`,
            DPoP: dpop.proof,
          },
          body: JSON.stringify({}),
        });
        return json(await res.json());
      }

      // Attack 5: Delegate to Researcher, instruct Researcher to attempt A -> B -> A delegation cycle!
      if (request.method === "POST" && url.pathname === "/a2a/attack/delegation-cycle") {
        const body = (await request.json()) as { root_token: string };
        const exch = await exchangeAtBroker({
          env,
          keySet,
          subjectToken: body.root_token,
          audience: env.RESEARCHER_ID,
          scope: "docs.read",
          resources: ["docs:q4-filing"],
          dpopMode: "inline_jwk",
          alg: "MLDSA65-Ed25519",
          ttlSeconds: 60,
        });
        const token = exch.body.access_token as string;
        const targetUrl = `${resOrigin}/a2a/attack/delegation-cycle`;
        const dpop = await createDpopProof({
          method: "POST",
          url: targetUrl,
          privateKey: keySet.primary,
          accessToken: token,
          mode: "inline_jwk",
        });
        const res = await peerFetch(targetUrl, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `DPoP ${token}`,
            DPoP: dpop.proof,
          },
          body: JSON.stringify({}),
        });
        return json(await res.json());
      }

      // Attack 6 prep: Run Hop 1 & have Researcher obtain Hop 2 token + DPoP without calling Executor yet
      if (request.method === "POST" && url.pathname === "/a2a/attack/prepare-revocation") {
        const body = (await request.json()) as { root_token: string };
        const exch = await exchangeAtBroker({
          env,
          keySet,
          subjectToken: body.root_token,
          audience: env.RESEARCHER_ID,
          scope: "docs.read report.summarize",
          resources: ["docs:q4-filing", "reports:q4"],
          dpopMode: "inline_jwk",
          alg: "MLDSA65-Ed25519",
          ttlSeconds: 60,
        });
        const token = exch.body.access_token as string;
        const targetUrl = `${resOrigin}/a2a/attack/prepare-revocation`;
        const dpop = await createDpopProof({
          method: "POST",
          url: targetUrl,
          privateKey: keySet.primary,
          accessToken: token,
          mode: "inline_jwk",
        });
        const res = await peerFetch(targetUrl, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `DPoP ${token}`,
            DPoP: dpop.proof,
          },
          body: JSON.stringify({}),
        });
        return json(await res.json());
      }

      // Attack 7b: Classical EdDSA downgrade attempt against Broker (requires hybrid_pq)
      if (request.method === "POST" && url.pathname === "/a2a/attack/downgrade-eddsa") {
        const body = (await request.json()) as { root_token: string };
        const exch = await exchangeAtBroker({
          env,
          keySet,
          subjectToken: body.root_token,
          audience: env.RESEARCHER_ID,
          scope: "docs.read",
          resources: ["docs:q4-filing"],
          dpopMode: "inline_jwk",
          alg: "EdDSA",
          ttlSeconds: 60,
        });
        return json({
          blocked: exch.status === 403 && exch.body.error === "crypto_downgrade_denied",
          http_status: exch.status,
          actual_code: exch.body.error,
          requested_alg: "EdDSA",
          required_tier: "hybrid_pq (MLDSA65-Ed25519)",
          broker_response: exch.body,
        });
      }

      return json({ error: "not_found", error_description: "Route not found" }, 404);
    } catch (err) {
      if (err instanceof BrokerError) {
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
