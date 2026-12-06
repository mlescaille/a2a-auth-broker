export type BrokerErrorCode =
  | "invalid_request"
  | "invalid_token"
  | "invalid_dpop_proof"
  | "dpop_jkt_mismatch"
  | "dpop_htm_mismatch"
  | "dpop_htu_mismatch"
  | "dpop_ath_mismatch"
  | "dpop_expired"
  | "dpop_replay_detected"
  | "audience_mismatch"
  | "token_expired"
  | "token_not_yet_valid"
  | "token_revoked"
  | "bad_signature"
  | "hybrid_signature_invalid"
  | "crypto_downgrade_denied"
  | "unsupported_algorithm"
  | "agent_not_enrolled"
  | "trust_domain_untrusted"
  | "discovery_failed"
  | "scope_widening_denied"
  | "expiry_widening_denied"
  | "delegation_cycle_denied"
  | "max_depth_exceeded"
  | "policy_deny"
  | "audit_tamper_detected";

export class BrokerError extends Error {
  readonly code: BrokerErrorCode;
  readonly status: number;
  readonly details?: Record<string, unknown>;

  constructor(
    code: BrokerErrorCode,
    message: string,
    status = 403,
    details?: Record<string, unknown>
  ) {
    super(message);
    this.name = "BrokerError";
    this.code = code;
    this.status = status;
    this.details = details;
  }

  toJSON(): Record<string, unknown> {
    return {
      error: this.code,
      error_description: this.message,
      ...(this.details ? { details: this.details } : {}),
    };
  }
}
