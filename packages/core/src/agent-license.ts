import {
  satisfiesCryptoTier,
  type CryptoTier,
  type PrivateJwk,
  type PublicJwk,
  type SupportedAlg,
} from "./crypto.js";
import { randomId, sha256Base64Url } from "./encoding.js";
import { BrokerError } from "./errors.js";
import { signJws, verifyJws, type SignedJwsResult } from "./jws.js";
import { flattenActChain, type ActClaim } from "./tokens.js";

export const AGENT_REQUEST_TYP = "agent-request+jwt";
export const AGENT_LICENSE_TYP = "agent-license+jwt";
export const AGENT_JUSTIFICATION_TYP = "agent-justification+jwt";
export const AGENT_LICENSE_TOOL_TYPE = "urn:agent-license:tool";

export type MandateType = "direct_request" | "user_goal" | "agent_initiated";
export type JustificationBasis = "user_request" | "user_goal" | "agent";

export type AgentMandate =
  | { type: "direct_request"; action: string; location: string }
  | { type: "user_goal"; goal: string }
  | { type: "agent_initiated" };

export interface ToolAuthorizationDetail {
  type: "urn:agent-license:tool";
  actions: string[];
  locations: string[];
  budget?: {
    max_calls: number;
  };
}

export interface AgentUserRequestClaims extends Record<string, unknown> {
  iss: string;
  sub: string;
  aud: string;
  iat: number;
  exp: number;
  jti: string;
  agent: string;
  mandate: AgentMandate;
  authorization_details: ToolAuthorizationDetail[];
}

export interface AgentLicenseClaims extends Record<string, unknown> {
  iss: string;
  sub: string;
  aud: string;
  iat: number;
  nbf: number;
  exp: number;
  jti: string;
  agent: string;
  act: ActClaim;
  mandate: AgentMandate;
  authorization_details: ToolAuthorizationDetail[];
  txn: string;
  req_hash: string;
  a2a_parent_jti?: string;
}

export interface AgentJustificationClaims extends Record<string, unknown> {
  iss: string;
  sub: string;
  aud: string;
  iat: number;
  exp: number;
  jti: string;
  license_jti: string;
  txn: string;
  req_hash: string;
  mandate_type: MandateType;
  basis: JustificationBasis;
  action: string;
  location: string;
  why: string;
  goal?: string;
}

// Fixed read-only ceiling from agent-town spec/LICENSE-FORMAT.md Section 6.3
export const AGENT_INITIATED_ALLOWED_ACTIONS = new Set([
  "catalog.list",
  "clock.read",
  "memory.read",
  "reports.read",
  "report.summarize",
]);
export const AGENT_INITIATED_ALLOWED_LOCATIONS = new Set([
  "catalog:public",
  "clock:local",
  "memory:self",
  "reports:q4",
]);
export const AGENT_INITIATED_MAX_CALLS = 5;

const READ_VERBS = new Set(["read", "list", "get", "summarize"]);

export function deriveActionEffect(action: string): "read" | "write" {
  const parts = action.split(".");
  const verb = (parts[parts.length - 1] ?? "").toLowerCase();
  return READ_VERBS.has(verb) ? "read" : "write";
}

export async function computeUserRequestHash(compactJws: string): Promise<string> {
  return `sha-256:${await sha256Base64Url(compactJws)}`;
}

export function validateMandateAndScope(
  mandate: AgentMandate,
  details: ToolAuthorizationDetail[]
): { ok: boolean; code?: string; reason?: string } {
  if (!Array.isArray(details) || details.length !== 1) {
    return {
      ok: false,
      code: "mandate_invalid",
      reason: "authorization_details must contain exactly one urn:agent-license:tool element",
    };
  }
  const detail = details[0]!;
  if (
    detail.type !== AGENT_LICENSE_TOOL_TYPE ||
    detail.actions.length === 0 ||
    detail.locations.length === 0
  ) {
    return {
      ok: false,
      code: "mandate_invalid",
      reason: "Tool authorization detail must have non-empty actions and locations",
    };
  }

  if (mandate.type === "direct_request") {
    if (
      detail.actions.length !== 1 ||
      detail.locations.length !== 1 ||
      detail.actions[0] !== mandate.action ||
      detail.locations[0] !== mandate.location
    ) {
      return {
        ok: false,
        code: "mandate_invalid",
        reason: "direct_request scope must contain exactly the single mandated action and location",
      };
    }
    return { ok: true };
  }

  if (mandate.type === "user_goal") {
    if (typeof mandate.goal !== "string" || mandate.goal.length < 1 || mandate.goal.length > 300) {
      return {
        ok: false,
        code: "mandate_invalid",
        reason: "user_goal mandate requires a goal string between 1 and 300 characters",
      };
    }
    return { ok: true };
  }

  if (mandate.type === "agent_initiated") {
    const maxCalls = detail.budget?.max_calls;
    if (typeof maxCalls !== "number" || maxCalls < 1 || maxCalls > AGENT_INITIATED_MAX_CALLS) {
      return {
        ok: false,
        code: "mandate_invalid",
        reason: `agent_initiated requires budget.max_calls between 1 and ${AGENT_INITIATED_MAX_CALLS}`,
      };
    }
    for (const a of detail.actions) {
      if (!AGENT_INITIATED_ALLOWED_ACTIONS.has(a) || deriveActionEffect(a) !== "read") {
        return {
          ok: false,
          code: "mandate_invalid",
          reason: `Action '${a}' exceeds the read-only agent_initiated ceiling`,
        };
      }
    }
    for (const l of detail.locations) {
      if (!AGENT_INITIATED_ALLOWED_LOCATIONS.has(l)) {
        return {
          ok: false,
          code: "mandate_invalid",
          reason: `Location '${l}' exceeds the agent_initiated location ceiling`,
        };
      }
    }
    return { ok: true };
  }

  return { ok: false, code: "mandate_invalid", reason: "Unknown mandate type" };
}

export function issueUserRequestToken(params: {
  userSub: string;
  issuerAud: string;
  agentId: string;
  mandate: AgentMandate;
  authorizationDetails: ToolAuthorizationDetail[];
  ttlSeconds?: number;
  nowSeconds?: number;
  signingKey: PrivateJwk;
  txn?: string;
}): { jwt: SignedJwsResult; claims: AgentUserRequestClaims } {
  const now = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  const claims: AgentUserRequestClaims = {
    iss: params.userSub,
    sub: params.userSub,
    aud: params.issuerAud,
    iat: now,
    exp: now + (params.ttlSeconds ?? 300),
    jti: params.txn ?? randomId("req"),
    agent: params.agentId,
    mandate: params.mandate,
    authorization_details: params.authorizationDetails,
  };
  const jwt = signJws(
    { typ: AGENT_REQUEST_TYP, alg: params.signingKey.alg, kid: params.signingKey.kid },
    claims,
    params.signingKey
  );
  return { jwt, claims };
}

export function issueAgentLicense(params: {
  issuer: string;
  checkpointAud: string;
  sub: string;
  agentId: string;
  act: ActClaim;
  mandate: AgentMandate;
  authorizationDetails: ToolAuthorizationDetail[];
  txn: string;
  reqHash: string;
  a2aParentJti?: string;
  ttlSeconds?: number;
  maxExp?: number;
  nowSeconds?: number;
  signingKey: PrivateJwk;
  skipCeilingCheckForTest?: boolean;
}): { jwt: SignedJwsResult; claims: AgentLicenseClaims } {
  if (!params.skipCeilingCheckForTest) {
    const check = validateMandateAndScope(params.mandate, params.authorizationDetails);
    if (!check.ok) {
      throw new BrokerError("policy_deny", check.reason ?? "Invalid mandate", 403, {
        license_code: check.code,
      });
    }
  }
  const now = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  const rawExp = now + (params.ttlSeconds ?? 60);
  const exp = params.maxExp !== undefined ? Math.min(rawExp, params.maxExp) : rawExp;

  const claims: AgentLicenseClaims = {
    iss: params.issuer,
    sub: params.sub,
    aud: params.checkpointAud,
    iat: now,
    nbf: now,
    exp,
    jti: randomId("lic"),
    agent: params.agentId,
    act: params.act,
    mandate: params.mandate,
    authorization_details: params.authorizationDetails.map((d) => ({
      type: AGENT_LICENSE_TOOL_TYPE,
      actions: Array.from(new Set(d.actions)).sort(),
      locations: Array.from(new Set(d.locations)).sort(),
      ...(d.budget ? { budget: { max_calls: d.budget.max_calls } } : {}),
    })),
    txn: params.txn,
    req_hash: params.reqHash,
    ...(params.a2aParentJti ? { a2a_parent_jti: params.a2aParentJti } : {}),
  };

  const jwt = signJws(
    { typ: AGENT_LICENSE_TYP, alg: params.signingKey.alg, kid: params.signingKey.kid },
    claims,
    params.signingKey
  );
  return { jwt, claims };
}

export function createAgentJustification(params: {
  agentId: string;
  sub: string;
  checkpointAud: string;
  licenseJti: string;
  txn: string;
  reqHash: string;
  mandateType: MandateType;
  basis: JustificationBasis;
  action: string;
  location: string;
  why: string;
  goal?: string;
  ttlSeconds?: number;
  nowSeconds?: number;
  signingKey: PrivateJwk;
}): { jwt: SignedJwsResult; claims: AgentJustificationClaims } {
  const now = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  const claims: AgentJustificationClaims = {
    iss: params.agentId,
    sub: params.sub,
    aud: params.checkpointAud,
    iat: now,
    exp: now + Math.min(300, params.ttlSeconds ?? 60),
    jti: randomId("jus"),
    license_jti: params.licenseJti,
    txn: params.txn,
    req_hash: params.reqHash,
    mandate_type: params.mandateType,
    basis: params.basis,
    action: params.action,
    location: params.location,
    why: params.why,
    ...(params.goal !== undefined ? { goal: params.goal } : {}),
  };
  const jwt = signJws(
    { typ: AGENT_JUSTIFICATION_TYP, alg: params.signingKey.alg, kid: params.signingKey.kid },
    claims,
    params.signingKey
  );
  return { jwt, claims };
}

export interface CheckpointPolicyDecision {
  decision: boolean;
  context: {
    reason: string;
    cedar_decision: "allow" | "deny";
    determining_policies: string[];
    effect: "read" | "write";
  };
}

/**
 * OpenID AuthZEN 1.0 mandate policy evaluation mirroring agent-town's
 * policies/mandates.cedar:
 *   - permit-bound-call
 *   - forbid-agent-initiated-writes
 *   - forbid-direct-request-inexact
 */
export function evaluateMandateAuthZen(input: {
  action: string;
  mandate: MandateType;
  justification_ok: boolean;
  in_scope: boolean;
  request_match: boolean;
  within_budget: boolean;
  chain_ok: boolean;
  mandate_ok: boolean;
  basis_ok: boolean;
  exact_match: boolean;
}): CheckpointPolicyDecision {
  const effect = deriveActionEffect(input.action);
  const forbids: string[] = [];

  if (input.mandate === "agent_initiated" && effect === "write") {
    forbids.push("forbid-agent-initiated-writes");
  }
  if (input.mandate === "direct_request" && !input.exact_match) {
    forbids.push("forbid-direct-request-inexact");
  }

  if (forbids.length > 0) {
    return {
      decision: false,
      context: {
        reason: `Forbidden by ${forbids.join(", ")}`,
        cedar_decision: "deny",
        determining_policies: forbids,
        effect,
      },
    };
  }

  const allChecksPass =
    input.justification_ok &&
    input.in_scope &&
    input.request_match &&
    input.within_budget &&
    input.chain_ok &&
    input.mandate_ok &&
    input.basis_ok;

  if (allChecksPass) {
    return {
      decision: true,
      context: {
        reason: "All structural checks and mandate policy permit-bound-call satisfied",
        cedar_decision: "allow",
        determining_policies: ["permit-bound-call"],
        effect,
      },
    };
  }

  return {
    decision: false,
    context: {
      reason: "Default deny: permit-bound-call conditions not satisfied",
      cedar_decision: "deny",
      determining_policies: [],
      effect,
    },
  };
}

export interface CheckpointVerifyInput {
  licenseJwt: string;
  justificationJwt: string;
  action: string;
  location: string;
  expectedIssuer: string;
  expectedCheckpointAud: string;
  userRequestJwt?: string;
  minCryptoTier?: CryptoTier;
  resolveIssuerKey: (kid?: string, alg?: SupportedAlg) => Promise<PublicJwk | null> | PublicJwk | null;
  resolveAgentKey: (agentId: string, kid?: string, alg?: SupportedAlg) => Promise<PublicJwk | null> | PublicJwk | null;
  checkJustificationReplay: (jti: string) => Promise<boolean>;
  consumeLicenseBudget: (licenseJti: string, maxCalls?: number) => Promise<{ allowed: boolean; used: number }>;
  isLicenseRevoked?: (txn: string, a2aParentJti?: string) => Promise<boolean>;
}

export interface CheckpointAssessmentResult {
  decision: "allow" | "deny";
  http_status: number;
  code: string;
  reason: string;
  license_claims?: AgentLicenseClaims;
  justification_claims?: AgentJustificationClaims;
  authzen?: CheckpointPolicyDecision;
  budget_used?: number;
  budget_max?: number;
  license_verify_ms?: number;
  justification_verify_ms?: number;
  license_bytes?: number;
  justification_bytes?: number;
}

/**
 * Executes the exact 7-step structural verification + OpenID AuthZEN 1.0 mandate evaluation
 * defined in agent-town spec/LICENSE-FORMAT.md Sections 9 & 10.
 */
export async function assessCheckpointInvocation(
  input: CheckpointVerifyInput
): Promise<CheckpointAssessmentResult> {
  const minTier: CryptoTier = input.minCryptoTier ?? "hybrid_pq";

  if (!input.licenseJwt) {
    return { decision: "deny", http_status: 403, code: "missing_license", reason: "Agent-License header is required" };
  }
  if (!input.justificationJwt) {
    return { decision: "deny", http_status: 403, code: "missing_justification", reason: "Agent-Justification header is required" };
  }

  // Step 1: Verify License JWS, issuer, aud, lifetime, act chain, and crypto tier
  let verifiedLic;
  try {
    verifiedLic = await verifyJws<AgentLicenseClaims>(
      input.licenseJwt,
      (h) => input.resolveIssuerKey(h.kid, h.alg),
      { expectedTyp: AGENT_LICENSE_TYP, requireExp: true }
    );
  } catch (err) {
    const code = err instanceof BrokerError ? err.code : "bad_signature";
    return {
      decision: "deny",
      http_status: 403,
      code,
      reason: err instanceof Error ? err.message : "Invalid license signature",
    };
  }

  if (!satisfiesCryptoTier(verifiedLic.header.alg, minTier)) {
    return {
      decision: "deny",
      http_status: 403,
      code: "crypto_downgrade_denied",
      reason: `License alg '${verifiedLic.header.alg}' violates checkpoint min_crypto_tier '${minTier}'`,
    };
  }

  const lic = verifiedLic.payload;
  if (lic.iss !== input.expectedIssuer) {
    return { decision: "deny", http_status: 403, code: "bad_signature", reason: `Unexpected license issuer: ${lic.iss}` };
  }
  if (lic.aud !== input.expectedCheckpointAud) {
    return { decision: "deny", http_status: 403, code: "audience_mismatch", reason: `License aud '${lic.aud}' does not match checkpoint '${input.expectedCheckpointAud}'` };
  }

  // Check revocation against Broker txn / A2A lineage if wired
  if (input.isLicenseRevoked) {
    const revoked = await input.isLicenseRevoked(lic.txn, lic.a2a_parent_jti);
    if (revoked) {
      return {
        decision: "deny",
        http_status: 403,
        code: "token_revoked",
        reason: `Originating txn '${lic.txn}' has been revoked by the A2A broker`,
        license_claims: lic,
      };
    }
  }

  // Validate act chain structure (outermost actor == agent, max 8 actors, no cycles)
  let chainOk = true;
  try {
    const actors = flattenActChain(lic.act);
    const unique = new Set(actors);
    if (
      actors.length === 0 ||
      actors.length > 8 ||
      unique.size !== actors.length ||
      lic.act.sub !== lic.agent
    ) {
      chainOk = false;
    }
  } catch {
    chainOk = false;
  }
  if (!chainOk) {
    return {
      decision: "deny",
      http_status: 403,
      code: "act_chain",
      reason: "Invalid or cyclic RFC 8693 act delegation chain on license",
      license_claims: lic,
    };
  }

  // Step 2: Verify Justification JWS under lic.agent's enrolled key + binding fields
  let verifiedJus;
  try {
    verifiedJus = await verifyJws<AgentJustificationClaims>(
      input.justificationJwt,
      (h) => input.resolveAgentKey(lic.agent, h.kid, h.alg),
      { expectedTyp: AGENT_JUSTIFICATION_TYP, requireExp: true }
    );
  } catch (err) {
    const code = err instanceof BrokerError ? err.code : "bad_signature";
    return {
      decision: "deny",
      http_status: 403,
      code,
      reason: err instanceof Error ? err.message : "Invalid justification signature",
      license_claims: lic,
    };
  }

  const jus = verifiedJus.payload;
  const jusLifetime = jus.exp - jus.iat;
  const bindingOk =
    jus.iss === lic.agent &&
    jus.sub === lic.sub &&
    jus.aud === input.expectedCheckpointAud &&
    jus.license_jti === lic.jti &&
    jus.txn === lic.txn &&
    jus.req_hash === lic.req_hash &&
    jus.mandate_type === lic.mandate.type &&
    jus.action === input.action &&
    jus.location === input.location &&
    jusLifetime > 0 &&
    jusLifetime <= 300 &&
    typeof jus.why === "string" &&
    jus.why.length >= 12 &&
    jus.why.length <= 500;

  // Step 3: Atomic justification jti replay check
  const replayAccepted = await input.checkJustificationReplay(jus.jti);
  if (!replayAccepted) {
    return {
      decision: "deny",
      http_status: 403,
      code: "justification_replay",
      reason: `Justification jti '${jus.jti}' was already consumed`,
      license_claims: lic,
      justification_claims: jus,
    };
  }

  // Step 4: Mandate basis & goal rules + agent_initiated ceiling
  const mandateCheck = validateMandateAndScope(lic.mandate, lic.authorization_details);
  let basisOk = false;
  if (lic.mandate.type === "direct_request") {
    basisOk = jus.basis === "user_request" && jus.goal === undefined;
  } else if (lic.mandate.type === "user_goal") {
    basisOk = jus.basis === "user_goal" && jus.goal === lic.mandate.goal;
  } else if (lic.mandate.type === "agent_initiated") {
    basisOk = jus.basis === "agent" && jus.goal === undefined;
  }

  // Step 5: Scope & exact-match check
  const detail = lic.authorization_details[0];
  const inScope = Boolean(
    detail && detail.actions.includes(input.action) && detail.locations.includes(input.location)
  );
  const exactMatch =
    lic.mandate.type === "direct_request"
      ? lic.mandate.action === input.action && lic.mandate.location === input.location
      : true;

  // Step 6: Optional user-request JWS hash recomputation
  let requestMatch = true;
  if (input.userRequestJwt) {
    const recomputedHash = await computeUserRequestHash(input.userRequestJwt);
    if (recomputedHash !== lic.req_hash) {
      requestMatch = false;
    }
  }

  // Step 7: Atomic budget accounting (only check/consume if earlier checks are ready)
  const maxCalls = detail?.budget?.max_calls;
  const authzenPreBudget = evaluateMandateAuthZen({
    action: input.action,
    mandate: lic.mandate.type,
    justification_ok: bindingOk,
    in_scope: inScope,
    request_match: requestMatch,
    within_budget: true,
    chain_ok: chainOk,
    mandate_ok: mandateCheck.ok,
    basis_ok: basisOk,
    exact_match: exactMatch,
  });

  // Report explicit structural / policy failures before consuming budget
  if (!bindingOk) {
    return {
      decision: "deny",
      http_status: 403,
      code: "justification_mismatch",
      reason: "Justification binding fields (license_jti, txn, req_hash, action, location, why) failed validation",
      license_claims: lic,
      justification_claims: jus,
      authzen: authzenPreBudget,
    };
  }
  if (!basisOk) {
    return {
      decision: "deny",
      http_status: 403,
      code: "justification_mismatch",
      reason: `Justification basis '${jus.basis}' (goal=${String(jus.goal ?? "none")}) does not match mandate '${lic.mandate.type}'`,
      license_claims: lic,
      justification_claims: jus,
      authzen: authzenPreBudget,
    };
  }
  if (!requestMatch) {
    return {
      decision: "deny",
      http_status: 403,
      code: "request_hash_mismatch",
      reason: "Presented user_request JWS hash does not match license req_hash",
      license_claims: lic,
      justification_claims: jus,
      authzen: authzenPreBudget,
    };
  }
  if (!authzenPreBudget.decision && authzenPreBudget.context.determining_policies.length > 0) {
    return {
      decision: "deny",
      http_status: 403,
      code: "policy_deny",
      reason: authzenPreBudget.context.reason,
      license_claims: lic,
      justification_claims: jus,
      authzen: authzenPreBudget,
    };
  }
  if (!mandateCheck.ok) {
    return {
      decision: "deny",
      http_status: 403,
      code: mandateCheck.code ?? "mandate_invalid",
      reason: mandateCheck.reason ?? "Mandate ceiling violated",
      license_claims: lic,
      justification_claims: jus,
      authzen: authzenPreBudget,
    };
  }
  if (!inScope) {
    return {
      decision: "deny",
      http_status: 403,
      code: "over_scope",
      reason: `Action '${input.action}' on '${input.location}' is outside license scope`,
      license_claims: lic,
      justification_claims: jus,
      authzen: authzenPreBudget,
    };
  }

  const budgetRes = await input.consumeLicenseBudget(lic.jti, maxCalls);
  if (!budgetRes.allowed) {
    const deniedAuthZen = evaluateMandateAuthZen({
      action: input.action,
      mandate: lic.mandate.type,
      justification_ok: bindingOk,
      in_scope: inScope,
      request_match: requestMatch,
      within_budget: false,
      chain_ok: chainOk,
      mandate_ok: mandateCheck.ok,
      basis_ok: basisOk,
      exact_match: exactMatch,
    });
    return {
      decision: "deny",
      http_status: 403,
      code: "budget_exceeded",
      reason: `License call budget exhausted (${budgetRes.used}/${maxCalls})`,
      license_claims: lic,
      justification_claims: jus,
      authzen: deniedAuthZen,
      budget_used: budgetRes.used,
      budget_max: maxCalls,
    };
  }

  return {
    decision: "allow",
    http_status: 200,
    code: "allow",
    reason: "License signature, justification, mandate, scope, budget, and AuthZEN permit-bound-call all satisfied",
    license_claims: lic,
    justification_claims: jus,
    authzen: authzenPreBudget,
    budget_used: budgetRes.used,
    budget_max: maxCalls,
    license_verify_ms: verifiedLic.durationMs,
    justification_verify_ms: verifiedJus.durationMs,
    license_bytes: verifiedLic.rawBytes,
    justification_bytes: verifiedJus.rawBytes,
  };
}
