import type { PrivateJwk, PublicJwk } from "./crypto.js";
import { canonicalJson, sha256Hex } from "./encoding.js";
import { signJws, verifyJws, type SignedJwsResult } from "./jws.js";

export const AUDIT_CHECKPOINT_TYP = "a2a-audit-checkpoint+jwt";
export const GENESIS_HASH = "0".repeat(64);

export type AuditEventType =
  | "root_grant"
  | "token_exchange"
  | "token_exchange_denied"
  | "peer_call_allowed"
  | "peer_call_denied"
  | "dpop_replay_caught"
  | "txn_revoked"
  | "jti_revoked"
  | "attack_blocked"
  | "discovery_refresh"
  | "license_bridged"
  | "checkpoint_allow"
  | "checkpoint_deny";

export interface AuditEventPayload {
  seq: number;
  ts: string;
  event_type: AuditEventType;
  decision: "allow" | "deny" | "info";
  code: string;
  txn: string;
  jti: string;
  caller_agent: string;
  target_agent: string;
  sub: string;
  alg: string;
  hop: number;
  details: Record<string, unknown>;
}

export interface AuditEventRecord extends AuditEventPayload {
  prev_hash: string;
  entry_hash: string;
}

export interface AuditCheckpointClaims extends Record<string, unknown> {
  iss: string;
  seq: number;
  head_hash: string;
  event_count: number;
  iat: number;
}

export async function computeAuditEntryHash(
  prevHash: string,
  event: AuditEventPayload
): Promise<string> {
  const body = canonicalJson({
    alg: event.alg,
    caller_agent: event.caller_agent,
    code: event.code,
    decision: event.decision,
    details: event.details,
    event_type: event.event_type,
    hop: event.hop,
    jti: event.jti,
    prev_hash: prevHash,
    seq: event.seq,
    sub: event.sub,
    target_agent: event.target_agent,
    ts: event.ts,
    txn: event.txn,
  });
  return sha256Hex(`${prevHash}|${body}`);
}

export function signAuditCheckpoint(params: {
  issuer: string;
  seq: number;
  headHash: string;
  eventCount: number;
  signingKey: PrivateJwk;
  nowSeconds?: number;
}): { jwt: SignedJwsResult; claims: AuditCheckpointClaims } {
  const claims: AuditCheckpointClaims = {
    iss: params.issuer,
    seq: params.seq,
    head_hash: params.headHash,
    event_count: params.eventCount,
    iat: params.nowSeconds ?? Math.floor(Date.now() / 1000),
  };

  const jwt = signJws(
    {
      typ: AUDIT_CHECKPOINT_TYP,
      alg: params.signingKey.alg,
      kid: params.signingKey.kid,
    },
    claims,
    params.signingKey
  );

  return { jwt, claims };
}

export interface AuditVerificationReport {
  ok: boolean;
  checked_events: number;
  head_hash: string;
  checkpoint_verified: boolean;
  checkpoint_alg?: string;
  checkpoint_seq?: number;
  broken_at_seq?: number;
  error?: string;
}

export async function verifyAuditChain(params: {
  events: AuditEventRecord[];
  latestCheckpointJwt?: string | null;
  resolveBrokerKey: (kid?: string) => Promise<PublicJwk | null> | PublicJwk | null;
}): Promise<AuditVerificationReport> {
  const sorted = [...params.events].sort((a, b) => a.seq - b.seq);
  let expectedPrev = GENESIS_HASH;
  let lastSeq = 0;

  for (const ev of sorted) {
    if (ev.seq !== lastSeq + 1) {
      return {
        ok: false,
        checked_events: lastSeq,
        head_hash: expectedPrev,
        checkpoint_verified: false,
        broken_at_seq: ev.seq,
        error: `Sequence gap detected: expected seq=${lastSeq + 1}, got seq=${ev.seq}`,
      };
    }
    if (ev.prev_hash !== expectedPrev) {
      return {
        ok: false,
        checked_events: lastSeq,
        head_hash: expectedPrev,
        checkpoint_verified: false,
        broken_at_seq: ev.seq,
        error: `prev_hash mismatch at seq=${ev.seq}`,
      };
    }

    const recomputed = await computeAuditEntryHash(expectedPrev, {
      seq: ev.seq,
      ts: ev.ts,
      event_type: ev.event_type,
      decision: ev.decision,
      code: ev.code,
      txn: ev.txn,
      jti: ev.jti,
      caller_agent: ev.caller_agent,
      target_agent: ev.target_agent,
      sub: ev.sub,
      alg: ev.alg,
      hop: ev.hop,
      details: ev.details,
    });

    if (recomputed !== ev.entry_hash) {
      return {
        ok: false,
        checked_events: lastSeq,
        head_hash: expectedPrev,
        checkpoint_verified: false,
        broken_at_seq: ev.seq,
        error: `Tampered audit entry detected at seq=${ev.seq}: entry_hash mismatch`,
      };
    }

    expectedPrev = ev.entry_hash;
    lastSeq = ev.seq;
  }

  if (!params.latestCheckpointJwt) {
    return {
      ok: true,
      checked_events: sorted.length,
      head_hash: expectedPrev,
      checkpoint_verified: sorted.length === 0,
    };
  }

  try {
    const verified = await verifyJws<AuditCheckpointClaims>(
      params.latestCheckpointJwt,
      (header) => params.resolveBrokerKey(header.kid),
      { expectedTyp: AUDIT_CHECKPOINT_TYP, requireExp: false }
    );
    const cp = verified.payload;
    if (cp.seq !== lastSeq || cp.head_hash !== expectedPrev) {
      return {
        ok: false,
        checked_events: sorted.length,
        head_hash: expectedPrev,
        checkpoint_verified: false,
        checkpoint_alg: verified.header.alg,
        checkpoint_seq: cp.seq,
        error: `Signed checkpoint head (${cp.seq}:${cp.head_hash.slice(0, 12)}) does not match replayed chain (${lastSeq}:${expectedPrev.slice(0, 12)})`,
      };
    }
    return {
      ok: true,
      checked_events: sorted.length,
      head_hash: expectedPrev,
      checkpoint_verified: true,
      checkpoint_alg: verified.header.alg,
      checkpoint_seq: cp.seq,
    };
  } catch (err) {
    return {
      ok: false,
      checked_events: sorted.length,
      head_hash: expectedPrev,
      checkpoint_verified: false,
      error: err instanceof Error ? err.message : "Checkpoint signature verification failed",
    };
  }
}
