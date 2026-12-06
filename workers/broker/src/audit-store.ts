import {
  GENESIS_HASH,
  signAuditCheckpoint,
  toPublicJwk,
  verifyAuditChain,
  type AuditEventPayload,
  type AuditEventRecord,
  type AuditVerificationReport,
} from "@a2a-broker/core";
import { getBrokerKeySet } from "./keys.js";
import { ensureSeeded } from "./seed.js";
import type { BrokerEnv } from "./types.js";

export async function appendAuditEvent(
  env: BrokerEnv,
  eventWithoutSeq: Omit<AuditEventPayload, "seq">
): Promise<AuditEventRecord> {
  await ensureSeeded(env);

  const latestRow = await env.DB.prepare(
    "SELECT seq, entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
  ).first<{ seq: number; entry_hash: string }>();

  const stub = env.BROKER_COORDINATOR.getByName("realm:default");
  const slot = await stub.reserveAuditSlot(
    eventWithoutSeq,
    latestRow?.seq ?? 0,
    latestRow?.entry_hash ?? GENESIS_HASH
  );

  const record: AuditEventRecord = {
    ...eventWithoutSeq,
    seq: slot.seq,
    prev_hash: slot.prev_hash,
    entry_hash: slot.entry_hash,
  };

  const brokerKeySet = await getBrokerKeySet(env);
  const cp = signAuditCheckpoint({
    issuer: env.BROKER_ORIGIN.replace(/\/+$/, ""),
    seq: record.seq,
    headHash: record.entry_hash,
    eventCount: record.seq,
    signingKey: brokerKeySet.primary,
  });

  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO audit_events
        (seq, ts, event_type, decision, code, txn, jti, caller_agent, target_agent, sub, alg, hop, details_json, prev_hash, entry_hash)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(
      record.seq,
      record.ts,
      record.event_type,
      record.decision,
      record.code,
      record.txn,
      record.jti,
      record.caller_agent,
      record.target_agent,
      record.sub,
      record.alg,
      record.hop,
      JSON.stringify(record.details),
      record.prev_hash,
      record.entry_hash
    ),
    env.DB.prepare(
      `INSERT INTO audit_checkpoints (seq, head_hash, event_count, iat, checkpoint_jwt)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(seq) DO UPDATE SET checkpoint_jwt = excluded.checkpoint_jwt`
    ).bind(
      cp.claims.seq,
      cp.claims.head_hash,
      cp.claims.event_count,
      cp.claims.iat,
      cp.jwt.token
    ),
  ]);

  return record;
}

export async function listAuditEvents(
  env: BrokerEnv,
  limit = 60
): Promise<{
  events: AuditEventRecord[];
  latest_checkpoint: {
    seq: number;
    head_hash: string;
    event_count: number;
    iat: number;
    checkpoint_jwt: string;
  } | null;
}> {
  await ensureSeeded(env);
  const safeLimit = Math.max(1, Math.min(200, limit));

  const [eventRows, cpRow] = await Promise.all([
    env.DB.prepare(
      "SELECT * FROM audit_events ORDER BY seq DESC LIMIT ?"
    )
      .bind(safeLimit)
      .all<{
        seq: number;
        ts: string;
        event_type: AuditEventPayload["event_type"];
        decision: "allow" | "deny" | "info";
        code: string;
        txn: string;
        jti: string;
        caller_agent: string;
        target_agent: string;
        sub: string;
        alg: string;
        hop: number;
        details_json: string;
        prev_hash: string;
        entry_hash: string;
      }>(),
    env.DB.prepare(
      "SELECT seq, head_hash, event_count, iat, checkpoint_jwt FROM audit_checkpoints ORDER BY seq DESC LIMIT 1"
    ).first<{
      seq: number;
      head_hash: string;
      event_count: number;
      iat: number;
      checkpoint_jwt: string;
    }>(),
  ]);

  const events: AuditEventRecord[] = eventRows.results.map((r) => ({
    seq: r.seq,
    ts: r.ts,
    event_type: r.event_type,
    decision: r.decision,
    code: r.code,
    txn: r.txn,
    jti: r.jti,
    caller_agent: r.caller_agent,
    target_agent: r.target_agent,
    sub: r.sub,
    alg: r.alg,
    hop: r.hop,
    details: JSON.parse(r.details_json) as Record<string, unknown>,
    prev_hash: r.prev_hash,
    entry_hash: r.entry_hash,
  }));

  return {
    events,
    latest_checkpoint: cpRow ?? null,
  };
}

export async function verifyStoredAuditLog(
  env: BrokerEnv
): Promise<AuditVerificationReport> {
  await ensureSeeded(env);
  const [eventRows, cpRow, brokerKeys] = await Promise.all([
    env.DB.prepare("SELECT * FROM audit_events ORDER BY seq ASC").all<{
      seq: number;
      ts: string;
      event_type: AuditEventPayload["event_type"];
      decision: "allow" | "deny" | "info";
      code: string;
      txn: string;
      jti: string;
      caller_agent: string;
      target_agent: string;
      sub: string;
      alg: string;
      hop: number;
      details_json: string;
      prev_hash: string;
      entry_hash: string;
    }>(),
    env.DB.prepare(
      "SELECT checkpoint_jwt FROM audit_checkpoints ORDER BY seq DESC LIMIT 1"
    ).first<{ checkpoint_jwt: string }>(),
    getBrokerKeySet(env),
  ]);

  const events: AuditEventRecord[] = eventRows.results.map((r) => ({
    seq: r.seq,
    ts: r.ts,
    event_type: r.event_type,
    decision: r.decision,
    code: r.code,
    txn: r.txn,
    jti: r.jti,
    caller_agent: r.caller_agent,
    target_agent: r.target_agent,
    sub: r.sub,
    alg: r.alg,
    hop: r.hop,
    details: JSON.parse(r.details_json) as Record<string, unknown>,
    prev_hash: r.prev_hash,
    entry_hash: r.entry_hash,
  }));

  const brokerPub = toPublicJwk(brokerKeys.primary);
  return verifyAuditChain({
    events,
    latestCheckpointJwt: cpRow?.checkpoint_jwt ?? null,
    resolveBrokerKey: () => brokerPub,
  });
}
