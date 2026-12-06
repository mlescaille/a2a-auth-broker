import {
  satisfiesCryptoTier,
  validatePublicJwkShape,
  type CryptoTier,
  type PublicJwk,
} from "./crypto.js";
import { verifyDpopProof } from "./dpop.js";
import { BrokerError } from "./errors.js";
import { verifyJws } from "./jws.js";
import { decodeStatusListBit, verifyStatusListJwt } from "./statuslist.js";
import {
  A2A_ACCESS_TOKEN_TYP,
  parseScopeList,
  type A2AAccessTokenClaims,
} from "./tokens.js";

export interface PeerVerifyOptions {
  request: Request;
  expectedAudienceIds: string[];
  requiredScopes: string[];
  minCryptoTier: CryptoTier;
  brokerOrigin: string;
  revocationMode: "status_list" | "introspect";
  fetcher?: typeof fetch;
}

export interface PeerVerifyResult {
  accessToken: string;
  claims: A2AAccessTokenClaims;
  tokenAlg: string;
  dpopAlg: string;
  dpopJti: string;
  dpopJkt: string;
  tokenVerifyMs: number;
  dpopVerifyMs: number;
  revocationMethod: "status_list" | "introspect";
  revocationCheckMs: number;
  authHeaderBytes: number;
  dpopHeaderBytes: number;
}

const textEncoder = new TextEncoder();

export type FetchInput = string | URL | Request;

export interface ServiceFetcher {
  fetch(input: Request | string | URL, init?: RequestInit): Promise<Response>;
}

/**
 * Routes outbound fetch calls to Cloudflare Service Bindings when the target URL
 * matches a bound Worker origin (bypassing Cloudflare's same-account *.workers.dev
 * Error 1042 restriction while preserving the exact canonical HTTPS URL for RFC 9449
 * DPoP `htu` verification), and falls back to global `fetch()` for external domains.
 */
export function createServiceRoutedFetch(
  routes: Array<{ origin?: string; service?: ServiceFetcher }>
): typeof fetch {
  const normalized = routes
    .filter((r): r is { origin: string; service: ServiceFetcher } => Boolean(r.origin && r.service))
    .map((r) => ({ origin: r.origin.replace(/\/+$/, "").toLowerCase(), service: r.service }));

  return ((input: FetchInput, init?: RequestInit): Promise<Response> => {
    const rawUrl =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;
    const lower = rawUrl.toLowerCase();
    for (const r of normalized) {
      if (lower === r.origin || lower.startsWith(`${r.origin}/`)) {
        const req = input instanceof Request ? input : new Request(rawUrl, init);
        return r.service.fetch(req);
      }
    }
    return fetch(input, init);
  }) as typeof fetch;
}

export async function verifyIncomingA2ARequest(
  options: PeerVerifyOptions
): Promise<PeerVerifyResult> {
  const doFetch = options.fetcher ?? fetch;
  const brokerOrigin = options.brokerOrigin.replace(/\/+$/, "");

  const authHeader = options.request.headers.get("Authorization");
  const dpopHeader = options.request.headers.get("DPoP");

  if (!authHeader || !authHeader.startsWith("DPoP ")) {
    throw new BrokerError(
      "invalid_token",
      "Missing or invalid Authorization: DPoP <token> header",
      401
    );
  }
  if (!dpopHeader) {
    throw new BrokerError("invalid_dpop_proof", "Missing DPoP proof header", 401);
  }

  const accessToken = authHeader.slice("DPoP ".length).trim();

  // 1. Fetch Broker's live JWKS
  const jwksRes = await doFetch(`${brokerOrigin}/.well-known/jwks.json`);
  if (!jwksRes.ok) {
    throw new BrokerError("discovery_failed", "Unable to fetch broker JWKS", 502);
  }
  const brokerJwks = (await jwksRes.json()) as { keys: unknown[] };
  const brokerKeys: PublicJwk[] = brokerJwks.keys.map(validatePublicJwkShape);

  // 2. Verify access token signature (fail-closed on hybrid PQ!)
  const verifiedToken = await verifyJws<A2AAccessTokenClaims>(
    accessToken,
    (header) =>
      brokerKeys.find((k) => k.kid === header.kid) ??
      brokerKeys.find((k) => k.alg === header.alg) ??
      null,
    { expectedTyp: A2A_ACCESS_TOKEN_TYP, requireExp: true }
  );
  const claims = verifiedToken.payload;

  // 3. Enforce minimum PQ crypto tier
  if (!satisfiesCryptoTier(verifiedToken.header.alg, options.minCryptoTier)) {
    throw new BrokerError(
      "crypto_downgrade_denied",
      `Access token alg '${verifiedToken.header.alg}' violates peer min_crypto_tier '${options.minCryptoTier}'`,
      403
    );
  }

  // 4. Enforce strict audience match (defeats Confused Deputy forwarding!)
  if (!options.expectedAudienceIds.includes(claims.aud)) {
    throw new BrokerError(
      "audience_mismatch",
      `Token aud '${claims.aud}' does not match this peer (${options.expectedAudienceIds[0]})`,
      403,
      { token_aud: claims.aud, expected_aud: options.expectedAudienceIds[0] }
    );
  }

  // 5. Enforce required scopes
  const grantedScopes = new Set(parseScopeList(claims.scope));
  for (const reqScope of options.requiredScopes) {
    if (!grantedScopes.has(reqScope)) {
      throw new BrokerError(
        "scope_widening_denied",
        `Token lacks required scope '${reqScope}' (granted: ${claims.scope})`,
        403
      );
    }
  }

  // 6. Verify RFC 9449 DPoP proof (cnf.jkt, htm, htu, ath, freshness, kid/jku fallback)
  const verifiedDpop = await verifyDpopProof({
    proof: dpopHeader,
    method: options.request.method,
    url: options.request.url,
    accessToken,
    expectedJkt: claims.cnf.jkt,
    resolveByKid: async (kid, jku) => {
      if (!jku) return null;
      const r = await doFetch(jku);
      if (!r.ok) return null;
      const doc = (await r.json()) as { keys: unknown[] };
      const keys = doc.keys.map(validatePublicJwkShape);
      return keys.find((k) => k.kid === kid) ?? null;
    },
  });

  if (!satisfiesCryptoTier(verifiedDpop.alg, options.minCryptoTier)) {
    throw new BrokerError(
      "crypto_downgrade_denied",
      `DPoP proof alg '${verifiedDpop.alg}' violates peer min_crypto_tier '${options.minCryptoTier}'`,
      403
    );
  }

  // 7. Atomic single-use DPoP jti replay check via Broker Durable Object
  const replayRes = await doFetch(`${brokerOrigin}/api/dpop/check-replay`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jti: verifiedDpop.payload.jti,
      txn: claims.txn,
      caller: claims.client_id,
      target: claims.aud,
      sub: claims.sub,
      alg: verifiedDpop.alg,
      hop: claims.hop,
    }),
  });
  const replayBody = (await replayRes.json()) as { accepted?: boolean };
  if (!replayRes.ok || replayBody.accepted !== true) {
    throw new BrokerError(
      "dpop_replay_detected",
      `DPoP proof jti '${verifiedDpop.payload.jti}' was already consumed (atomic DO replay guard)`,
      401
    );
  }

  // 8. Revocation verification (ADR-007: Status List vs Synchronous Introspection)
  const revT0 = typeof performance !== "undefined" ? performance.now() : Date.now();
  if (options.revocationMode === "introspect") {
    const introRes = await doFetch(`${brokerOrigin}/oauth/introspect`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jti: claims.jti }),
    });
    const intro = (await introRes.json()) as { active?: boolean; revoked?: boolean; reason?: string };
    if (!introRes.ok || intro.active !== true) {
      throw new BrokerError(
        intro.revoked ? "token_revoked" : "token_expired",
        `Synchronous introspection rejected token (${intro.reason ?? "inactive"})`,
        401
      );
    }
  } else {
    // Local verification against Broker's signed OAuth Token Status List (MLDSA65-Ed25519)
    const slRes = await doFetch(`${brokerOrigin}/statuslist`);
    if (!slRes.ok) {
      throw new BrokerError("discovery_failed", "Failed to fetch signed Token Status List", 502);
    }
    const slJwt = await slRes.text();
    const slClaims = await verifyStatusListJwt(
      slJwt,
      (kid) => brokerKeys.find((k) => k.kid === kid) ?? brokerKeys[0] ?? null
    );
    const isRevoked = await decodeStatusListBit(
      slClaims.status_list.lst,
      claims.status.status_list.idx
    );
    if (isRevoked) {
      throw new BrokerError(
        "token_revoked",
        `Token status index ${claims.status.status_list.idx} is marked REVOKED in signed Token Status List`,
        401
      );
    }
  }
  const revMs = Math.max(
    0,
    Number(((typeof performance !== "undefined" ? performance.now() : Date.now()) - revT0).toFixed(3))
  );

  return {
    accessToken,
    claims,
    tokenAlg: verifiedToken.header.alg,
    dpopAlg: verifiedDpop.alg,
    dpopJti: verifiedDpop.payload.jti,
    dpopJkt: verifiedDpop.jkt,
    tokenVerifyMs: verifiedToken.durationMs,
    dpopVerifyMs: verifiedDpop.durationMs,
    revocationMethod: options.revocationMode,
    revocationCheckMs: revMs,
    authHeaderBytes: textEncoder.encode(authHeader).byteLength,
    dpopHeaderBytes: textEncoder.encode(dpopHeader).byteLength,
  };
}
