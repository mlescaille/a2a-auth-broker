import {
  satisfiesCryptoTier,
  type CryptoTier,
  type SupportedAlg,
} from "./crypto.js";
import type { BrokerErrorCode } from "./errors.js";
import {
  flattenActChain,
  parseScopeList,
  verifyMonotonicAttenuation,
  type A2AAccessTokenClaims,
  type AuthorizationDetail,
} from "./tokens.js";

export interface TrustDomainPolicy {
  domain: string;
  trustLevel: "internal" | "external";
  minCryptoTier: CryptoTier;
  maxHopDepth: number;
  allowWriteScopes: boolean;
}

export interface EnrolledAgentRecord {
  id: string;
  name: string;
  origin: string;
  trustDomain: string;
  role: "orchestrator" | "researcher" | "executor" | "custom";
  revocationMode: "status_list" | "introspect";
  active: boolean;
}

export interface GraphPolicyRule {
  id: string;
  effect: "permit" | "forbid";
  description: string;
  callerPattern: string; // exact agent id, "domain:<name>", or "*"
  targetPattern: string; // exact agent id, "domain:<name>", or "*"
  allowedScopes?: string[]; // for permit: scopes permitted; for forbid: any matching scope triggers forbid
  forbidWriteScopes?: boolean;
  maxHopDepth?: number;
}

export interface ExchangePolicyInput {
  callerAgent: EnrolledAgentRecord;
  targetAgent: EnrolledAgentRecord;
  callerDomain: TrustDomainPolicy;
  targetDomain: TrustDomainPolicy;
  parentToken: A2AAccessTokenClaims;
  requestedScopes: string[];
  requestedDetails: AuthorizationDetail[];
  requestedTtlSeconds: number;
  requestedAlg: SupportedAlg;
  dpopAlg: SupportedAlg;
  nowSeconds?: number;
  rules: GraphPolicyRule[];
}

export interface AuthZenEvaluationResult {
  decision: boolean;
  context: {
    code: BrokerErrorCode | "allow";
    reason: string;
    invariants_checked: string[];
    failed_invariant?: string;
    matched_permits: string[];
    matched_forbids: string[];
    next_hop: number;
    effective_exp: number;
  };
}

export function isWriteScope(scope: string): boolean {
  const parts = scope.split(/[.:]/);
  const verb = (parts[parts.length - 1] ?? "").toLowerCase();
  return !["read", "list", "get", "search", "summarize", "inspect"].includes(verb);
}

function matchesEntityPattern(
  pattern: string,
  agent: EnrolledAgentRecord
): boolean {
  if (pattern === "*") return true;
  if (pattern.startsWith("domain:")) {
    return agent.trustDomain === pattern.slice("domain:".length);
  }
  return agent.id === pattern || agent.origin === pattern || agent.role === pattern;
}

/**
 * Two-stage evaluation (ADR-006):
 *   Stage 1: Non-bypassable cryptographic & delegation-graph invariants.
 *   Stage 2: Declarative graph policy rules (default-deny, explicit-forbid wins).
 * Returns an OpenID AuthZEN 1.0–compatible decision object.
 */
export function evaluateExchangePolicy(
  input: ExchangePolicyInput
): AuthZenEvaluationResult {
  const now = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  const invariantsChecked: string[] = [];

  const fail = (
    code: BrokerErrorCode,
    failedInvariant: string,
    reason: string
  ): AuthZenEvaluationResult => ({
    decision: false,
    context: {
      code,
      reason,
      invariants_checked: invariantsChecked,
      failed_invariant: failedInvariant,
      matched_permits: [],
      matched_forbids: [],
      next_hop: input.parentToken.hop + 1,
      effective_exp: Math.min(now + input.requestedTtlSeconds, input.parentToken.exp),
    },
  });

  // 1. Caller must be the intended audience of the parent token
  if (
    input.parentToken.aud !== input.callerAgent.id &&
    input.parentToken.aud !== input.callerAgent.origin
  ) {
    return fail(
      "audience_mismatch",
      "parent_aud_matches_caller",
      `Parent token aud (${input.parentToken.aud}) does not match authenticated caller (${input.callerAgent.id})`
    );
  }
  invariantsChecked.push("parent_aud_matches_caller");

  // 2. Cryptographic tier enforcement (both caller DPoP and requested token alg)
  if (!satisfiesCryptoTier(input.dpopAlg, input.callerDomain.minCryptoTier)) {
    return fail(
      "crypto_downgrade_denied",
      "caller_crypto_tier",
      `Caller DPoP alg '${input.dpopAlg}' violates ${input.callerDomain.domain} min_crypto_tier '${input.callerDomain.minCryptoTier}'`
    );
  }
  if (
    !satisfiesCryptoTier(input.requestedAlg, input.targetDomain.minCryptoTier) ||
    !satisfiesCryptoTier(input.requestedAlg, input.callerDomain.minCryptoTier)
  ) {
    return fail(
      "crypto_downgrade_denied",
      "target_crypto_tier",
      `Requested token alg '${input.requestedAlg}' violates required PQ crypto tier (caller=${input.callerDomain.minCryptoTier}, target=${input.targetDomain.minCryptoTier})`
    );
  }
  invariantsChecked.push("crypto_tier_ok");

  // 3. Delegation cycle detection (target must not already be in act chain or be caller)
  const existingActors = flattenActChain(input.parentToken.act);
  if (
    input.targetAgent.id === input.callerAgent.id ||
    existingActors.includes(input.targetAgent.id) ||
    existingActors.includes(input.targetAgent.origin)
  ) {
    return fail(
      "delegation_cycle_denied",
      "acyclic_delegation_graph",
      `Delegation cycle detected: target '${input.targetAgent.id}' already appears in chain [${[...existingActors, input.callerAgent.id].join(" -> ")}]`
    );
  }
  invariantsChecked.push("acyclic_delegation_graph");

  // 4. Hop depth cap
  const nextHop = input.parentToken.hop + 1;
  const maxAllowedDepth = Math.min(
    input.callerDomain.maxHopDepth,
    input.targetDomain.maxHopDepth
  );
  if (nextHop > maxAllowedDepth) {
    return fail(
      "max_depth_exceeded",
      "hop_depth_within_limit",
      `Next hop (${nextHop}) exceeds max allowed delegation depth (${maxAllowedDepth})`
    );
  }
  invariantsChecked.push("hop_depth_within_limit");

  // 5. Expiry ceiling (cannot outlive parent token)
  const requestedExp = now + input.requestedTtlSeconds;
  if (requestedExp > input.parentToken.exp) {
    return fail(
      "expiry_widening_denied",
      "expiry_not_widened",
      `Requested expiry (${requestedExp}) exceeds parent token exp (${input.parentToken.exp})`
    );
  }
  invariantsChecked.push("expiry_not_widened");

  // 6. Strict monotonic scope & RAR attenuation
  const parentScopes = parseScopeList(input.parentToken.scope);
  const attenuation = verifyMonotonicAttenuation({
    parentScopes,
    requestedScopes: input.requestedScopes,
    parentDetails: input.parentToken.authorization_details,
    requestedDetails: input.requestedDetails,
  });
  if (!attenuation.ok) {
    return fail(
      "scope_widening_denied",
      "monotonic_attenuation",
      attenuation.reason ?? "Requested scopes widen beyond parent grant"
    );
  }
  invariantsChecked.push("monotonic_attenuation");

  // 7. Trust domain write-scope ceiling
  const hasWrite = input.requestedScopes.some(isWriteScope);
  if (hasWrite && !input.targetDomain.allowWriteScopes) {
    return fail(
      "policy_deny",
      "target_domain_write_ceiling",
      `Trust domain '${input.targetDomain.domain}' forbids write scopes (${input.requestedScopes.filter(isWriteScope).join(", ")})`
    );
  }
  invariantsChecked.push("domain_write_ceiling");

  // Stage 2: Declarative Graph Policy Rules (default-deny, explicit-forbid wins)
  const matchedPermits: string[] = [];
  const matchedForbids: string[] = [];

  for (const rule of input.rules) {
    if (
      !matchesEntityPattern(rule.callerPattern, input.callerAgent) ||
      !matchesEntityPattern(rule.targetPattern, input.targetAgent)
    ) {
      continue;
    }

    if (rule.effect === "forbid") {
      if (rule.forbidWriteScopes && hasWrite) {
        matchedForbids.push(rule.id);
        continue;
      }
      if (rule.maxHopDepth !== undefined && nextHop > rule.maxHopDepth) {
        matchedForbids.push(rule.id);
        continue;
      }
      if (rule.allowedScopes && rule.allowedScopes.length > 0) {
        const forbiddenSet = new Set(rule.allowedScopes);
        if (input.requestedScopes.some((s) => forbiddenSet.has(s))) {
          matchedForbids.push(rule.id);
          continue;
        }
      } else if (!rule.forbidWriteScopes && rule.maxHopDepth === undefined) {
        matchedForbids.push(rule.id);
      }
    } else {
      // permit rule
      if (rule.maxHopDepth !== undefined && nextHop > rule.maxHopDepth) {
        continue;
      }
      if (rule.allowedScopes && rule.allowedScopes.length > 0) {
        const permitted = new Set(rule.allowedScopes);
        const allCovered = input.requestedScopes.every((s) => permitted.has(s));
        if (!allCovered) continue;
      }
      matchedPermits.push(rule.id);
    }
  }

  if (matchedForbids.length > 0) {
    return {
      decision: false,
      context: {
        code: "policy_deny",
        reason: `Explicitly forbidden by policy rule(s): ${matchedForbids.join(", ")}`,
        invariants_checked: invariantsChecked,
        matched_permits: matchedPermits,
        matched_forbids: matchedForbids,
        next_hop: nextHop,
        effective_exp: requestedExp,
      },
    };
  }

  if (matchedPermits.length === 0) {
    return {
      decision: false,
      context: {
        code: "policy_deny",
        reason: `Default-deny: no permit rule authorizes ${input.callerAgent.name} -> ${input.targetAgent.name} for scopes [${input.requestedScopes.join(", ")}]`,
        invariants_checked: invariantsChecked,
        matched_permits: [],
        matched_forbids: [],
        next_hop: nextHop,
        effective_exp: requestedExp,
      },
    };
  }

  return {
    decision: true,
    context: {
      code: "allow",
      reason: `Authorized by ${matchedPermits.join(", ")} after passing all ${invariantsChecked.length} hard invariants`,
      invariants_checked: invariantsChecked,
      matched_permits: matchedPermits,
      matched_forbids: [],
      next_hop: nextHop,
      effective_exp: requestedExp,
    },
  };
}
