import type { PrivateJwk, SupportedAlg } from "./crypto.js";
import { randomId } from "./encoding.js";
import { BrokerError } from "./errors.js";
import { signJws, type SignedJwsResult } from "./jws.js";

export const TOKEN_EXCHANGE_GRANT_TYPE =
  "urn:ietf:params:oauth:grant-type:token-exchange";
export const ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";
export const A2A_ACCESS_TOKEN_TYP = "at+jwt";

export interface ActClaim {
  sub: string;
  act?: ActClaim;
}

export interface AuthorizationDetail {
  type: "urn:a2a-broker:action";
  actions: string[];
  resources: string[];
}

export interface TokenStatusClaim {
  status_list: {
    idx: number;
    uri: string;
  };
}

export interface A2AAccessTokenClaims extends Record<string, unknown> {
  iss: string;
  sub: string;
  aud: string;
  iat: number;
  nbf: number;
  exp: number;
  jti: string;
  txn: string;
  parent_jti?: string;
  hop: number;
  scope: string;
  authorization_details: AuthorizationDetail[];
  act?: ActClaim;
  cnf: {
    jkt: string;
  };
  status: TokenStatusClaim;
  client_id: string;
  caller_domain: string;
  target_domain: string;
}

/**
 * Returns the actor chain ordered from earliest/deepest actor to outermost/current actor.
 */
export function flattenActChain(act?: ActClaim): string[] {
  const chain: string[] = [];
  let cursor: ActClaim | undefined = act;
  let guard = 0;
  while (cursor) {
    if (++guard > 32) {
      throw new BrokerError("max_depth_exceeded", "Act claim exceeds structural safety depth", 403);
    }
    chain.push(cursor.sub);
    cursor = cursor.act;
  }
  return chain.reverse();
}

export function buildNextActChain(callerId: string, parentAct?: ActClaim): ActClaim {
  return parentAct ? { sub: callerId, act: parentAct } : { sub: callerId };
}

export function parseScopeList(scope: string): string[] {
  return Array.from(
    new Set(
      scope
        .split(/\s+/)
        .map((s) => s.trim())
        .filter(Boolean)
    )
  ).sort();
}

export function normalizeAuthorizationDetails(
  details: AuthorizationDetail[]
): AuthorizationDetail[] {
  return details.map((d) => ({
    type: "urn:a2a-broker:action",
    actions: Array.from(new Set(d.actions)).sort(),
    resources: Array.from(new Set(d.resources)).sort(),
  }));
}

export function resourceMatchesPattern(requested: string, granted: string): boolean {
  if (granted === requested) return true;
  if (granted.endsWith(":*")) {
    const prefix = granted.slice(0, -1); // keep trailing ":"
    return requested.startsWith(prefix) && requested.length > prefix.length;
  }
  return false;
}

/**
 * Enforces strict monotonic attenuation: every requested action/resource must be
 * covered by the parent's granted authorization_details (and scope list).
 */
export function verifyMonotonicAttenuation(params: {
  parentScopes: string[];
  requestedScopes: string[];
  parentDetails: AuthorizationDetail[];
  requestedDetails: AuthorizationDetail[];
}): { ok: boolean; reason?: string } {
  const parentScopeSet = new Set(params.parentScopes);
  if (params.requestedScopes.length === 0) {
    return { ok: false, reason: "Requested scopes cannot be empty" };
  }
  for (const s of params.requestedScopes) {
    if (!parentScopeSet.has(s)) {
      return {
        ok: false,
        reason: `Requested scope '${s}' is not present in parent token grant [${params.parentScopes.join(", ")}]`,
      };
    }
  }

  const parentActions = new Set<string>();
  const parentResources: string[] = [];
  for (const d of params.parentDetails) {
    for (const a of d.actions) parentActions.add(a);
    for (const r of d.resources) parentResources.push(r);
  }

  for (const req of params.requestedDetails) {
    if (req.actions.length === 0 || req.resources.length === 0) {
      return { ok: false, reason: "authorization_details actions and resources must be non-empty" };
    }
    for (const a of req.actions) {
      if (!parentActions.has(a)) {
        return {
          ok: false,
          reason: `Requested action '${a}' widens beyond parent actions`,
        };
      }
    }
    for (const r of req.resources) {
      if (r.endsWith(":*") && !parentResources.includes(r)) {
        return {
          ok: false,
          reason: `Requested wildcard resource '${r}' widens beyond parent resources`,
        };
      }
      const covered = parentResources.some((pr) => resourceMatchesPattern(r, pr));
      if (!covered) {
        return {
          ok: false,
          reason: `Requested resource '${r}' is outside parent resources [${parentResources.join(", ")}]`,
        };
      }
    }
  }

  return { ok: true };
}

export interface IssueAccessTokenParams {
  issuer: string;
  subject: string;
  audience: string;
  clientId: string;
  callerDomain: string;
  targetDomain: string;
  scopes: string[];
  authorizationDetails: AuthorizationDetail[];
  cnfJkt: string;
  statusIdx: number;
  statusListUri: string;
  txn?: string;
  parentJti?: string;
  hop: number;
  act?: ActClaim;
  ttlSeconds: number;
  maxExp?: number;
  nowSeconds?: number;
  signingKey: PrivateJwk;
  alg?: SupportedAlg;
}

export interface IssuedAccessToken {
  jwt: SignedJwsResult;
  claims: A2AAccessTokenClaims;
}

export function issueA2AAccessToken(params: IssueAccessTokenParams): IssuedAccessToken {
  const now = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  const rawExp = now + params.ttlSeconds;
  const exp = params.maxExp !== undefined ? Math.min(rawExp, params.maxExp) : rawExp;
  if (exp <= now) {
    throw new BrokerError("token_expired", "Parent token has insufficient remaining lifetime", 401);
  }

  const jti = randomId("at");
  const txn = params.txn ?? randomId("txn");
  const sortedScopes = Array.from(new Set(params.scopes)).sort();
  const normalizedDetails = normalizeAuthorizationDetails(params.authorizationDetails);

  const claims: A2AAccessTokenClaims = {
    iss: params.issuer,
    sub: params.subject,
    aud: params.audience,
    iat: now,
    nbf: now,
    exp,
    jti,
    txn,
    ...(params.parentJti ? { parent_jti: params.parentJti } : {}),
    hop: params.hop,
    scope: sortedScopes.join(" "),
    authorization_details: normalizedDetails,
    ...(params.act ? { act: params.act } : {}),
    cnf: { jkt: params.cnfJkt },
    status: {
      status_list: {
        idx: params.statusIdx,
        uri: params.statusListUri,
      },
    },
    client_id: params.clientId,
    caller_domain: params.callerDomain,
    target_domain: params.targetDomain,
  };

  const jwt = signJws(
    {
      typ: A2A_ACCESS_TOKEN_TYP,
      alg: params.alg ?? params.signingKey.alg,
      kid: params.signingKey.kid,
    },
    claims,
    params.signingKey
  );

  return { jwt, claims };
}
