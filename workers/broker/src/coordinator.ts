import { DurableObject } from "cloudflare:workers";
import {
  GENESIS_HASH,
  computeAuditEntryHash,
  type AuditEventPayload,
} from "@a2a-broker/core";
import type { BrokerEnv } from "./types.js";

export interface IssuedTokenRegistration {
  jti: string;
  txn: string;
  parentJti?: string;
  aud: string;
  sub: string;
  clientId: string;
  scope: string;
  exp: number;
}

export interface IntrospectResult {
  active: boolean;
  revoked: boolean;
  reason?: string;
  jti?: string;
  txn?: string;
  sub?: string;
  aud?: string;
  client_id?: string;
  scope?: string;
  exp?: number;
  status_idx?: number;
}

export interface RevokeResult {
  revoked_count: number;
  revoked_jtis: string[];
  revoked_indices: number[];
}

export interface ReservedAuditSlot {
  seq: number;
  prev_hash: string;
  entry_hash: string;
}

export class BrokerCoordinatorDO extends DurableObject<BrokerEnv> {
  constructor(ctx: DurableObjectState, env: BrokerEnv) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS dpop_jtis (
          jti TEXT PRIMARY KEY,
          expires_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS issued_tokens (
          jti TEXT PRIMARY KEY,
          txn TEXT NOT NULL,
          parent_jti TEXT,
          status_idx INTEGER UNIQUE NOT NULL,
          aud TEXT NOT NULL,
          sub TEXT NOT NULL,
          client_id TEXT NOT NULL,
          scope TEXT NOT NULL,
          exp INTEGER NOT NULL,
          revoked INTEGER NOT NULL DEFAULT 0,
          revoked_reason TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_issued_tokens_txn ON issued_tokens(txn);
        CREATE INDEX IF NOT EXISTS idx_issued_tokens_parent ON issued_tokens(parent_jti);

        CREATE TABLE IF NOT EXISTS revoked_txns (
          txn TEXT PRIMARY KEY,
          revoked_at INTEGER NOT NULL,
          reason TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS license_budgets (
          license_jti TEXT PRIMARY KEY,
          used_calls INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS rate_limits (
          bucket_key TEXT PRIMARY KEY,
          count INTEGER NOT NULL,
          reset_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS meta (
          key TEXT PRIMARY KEY,
          value TEXT NOT NULL
        );
      `);
    });
  }

  private getMeta(key: string, fallback: string): string {
    const rows = this.ctx.storage.sql
      .exec<{ value: string }>("SELECT value FROM meta WHERE key = ?", key)
      .toArray();
    return rows[0]?.value ?? fallback;
  }

  private setMeta(key: string, value: string): void {
    this.ctx.storage.sql.exec(
      "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
      key,
      value
    );
  }

  /**
   * Atomically checks and records a single-use DPoP proof jti.
   * Prevents cross-PoP TOCTOU replay races.
   */
  async checkAndRecordDpopJti(
    jti: string,
    ttlSeconds = 120
  ): Promise<{ accepted: boolean; seenBefore: boolean }> {
    const now = Math.floor(Date.now() / 1000);
    const existing = this.ctx.storage.sql
      .exec<{ expires_at: number }>(
        "SELECT expires_at FROM dpop_jtis WHERE jti = ?",
        jti
      )
      .toArray();

    if (existing[0] && existing[0].expires_at > now) {
      return { accepted: false, seenBefore: true };
    }

    const expiresAt = now + Math.max(30, ttlSeconds);
    this.ctx.storage.sql.exec(
      "INSERT INTO dpop_jtis (jti, expires_at) VALUES (?, ?) ON CONFLICT(jti) DO UPDATE SET expires_at = excluded.expires_at",
      jti,
      expiresAt
    );

    const existingAlarm = await this.ctx.storage.getAlarm();
    if (!existingAlarm) {
      await this.ctx.storage.setAlarm(Date.now() + 5 * 60_000);
    }

    return { accepted: true, seenBefore: false };
  }

  /**
   * Atomically enforces agent-license budget.max_calls across edge PoPs.
   */
  async consumeLicenseBudget(
    licenseJti: string,
    maxCalls?: number
  ): Promise<{ allowed: boolean; used: number }> {
    const rows = this.ctx.storage.sql
      .exec<{ used_calls: number }>(
        "SELECT used_calls FROM license_budgets WHERE license_jti = ?",
        licenseJti
      )
      .toArray();
    const current = rows[0]?.used_calls ?? 0;

    if (maxCalls !== undefined && current >= maxCalls) {
      return { allowed: false, used: current };
    }

    const next = current + 1;
    this.ctx.storage.sql.exec(
      "INSERT INTO license_budgets (license_jti, used_calls) VALUES (?, ?) ON CONFLICT(license_jti) DO UPDATE SET used_calls = excluded.used_calls",
      licenseJti,
      next
    );
    return { allowed: true, used: next };
  }

  async allocateStatusIndex(): Promise<number> {
    const current = Number.parseInt(this.getMeta("next_status_idx", "0"), 10);
    this.setMeta("next_status_idx", String(current + 1));
    return current;
  }

  async registerIssuedToken(
    rec: IssuedTokenRegistration & { statusIdx: number }
  ): Promise<{ statusIdx: number; txnAlreadyRevoked: boolean }> {
    const revokedTxn = this.ctx.storage.sql
      .exec<{ reason: string }>("SELECT reason FROM revoked_txns WHERE txn = ?", rec.txn)
      .toArray();

    const isRevoked = revokedTxn.length > 0 ? 1 : 0;
    const reason = revokedTxn[0]?.reason ?? null;

    this.ctx.storage.sql.exec(
      `INSERT INTO issued_tokens
        (jti, txn, parent_jti, status_idx, aud, sub, client_id, scope, exp, revoked, revoked_reason)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      rec.jti,
      rec.txn,
      rec.parentJti ?? null,
      rec.statusIdx,
      rec.aud,
      rec.sub,
      rec.clientId,
      rec.scope,
      rec.exp,
      isRevoked,
      reason
    );

    return { statusIdx: rec.statusIdx, txnAlreadyRevoked: isRevoked === 1 };
  }

  async isTxnRevoked(txn: string): Promise<{ revoked: boolean; reason?: string }> {
    const rows = this.ctx.storage.sql
      .exec<{ reason: string }>("SELECT reason FROM revoked_txns WHERE txn = ?", txn)
      .toArray();
    if (rows[0]) return { revoked: true, reason: rows[0].reason };
    return { revoked: false };
  }

  async introspectToken(jti: string): Promise<IntrospectResult> {
    const now = Math.floor(Date.now() / 1000);
    const rows = this.ctx.storage.sql
      .exec<{
        jti: string;
        txn: string;
        status_idx: number;
        aud: string;
        sub: string;
        client_id: string;
        scope: string;
        exp: number;
        revoked: number;
        revoked_reason: string | null;
      }>(
        "SELECT jti, txn, status_idx, aud, sub, client_id, scope, exp, revoked, revoked_reason FROM issued_tokens WHERE jti = ?",
        jti
      )
      .toArray();

    const row = rows[0];
    if (!row) {
      return { active: false, revoked: false, reason: "unknown_token" };
    }

    const txnRev = await this.isTxnRevoked(row.txn);
    if (row.revoked === 1 || txnRev.revoked) {
      return {
        active: false,
        revoked: true,
        reason: row.revoked_reason ?? txnRev.reason ?? "revoked",
        jti: row.jti,
        txn: row.txn,
        sub: row.sub,
        aud: row.aud,
        client_id: row.client_id,
        scope: row.scope,
        exp: row.exp,
        status_idx: row.status_idx,
      };
    }

    if (row.exp <= now) {
      return {
        active: false,
        revoked: false,
        reason: "expired",
        jti: row.jti,
        txn: row.txn,
        sub: row.sub,
        aud: row.aud,
        client_id: row.client_id,
        scope: row.scope,
        exp: row.exp,
        status_idx: row.status_idx,
      };
    }

    return {
      active: true,
      revoked: false,
      jti: row.jti,
      txn: row.txn,
      sub: row.sub,
      aud: row.aud,
      client_id: row.client_id,
      scope: row.scope,
      exp: row.exp,
      status_idx: row.status_idx,
    };
  }

  /**
   * Cascade revocation:
   * - By txn: marks the entire transaction revoked and flips every token in that txn.
   * - By jti: walks parent_jti descendants and revokes the entire delegation subtree.
   */
  async revokeByTxnOrJti(params: {
    txn?: string;
    jti?: string;
    reason?: string;
  }): Promise<RevokeResult> {
    const now = Math.floor(Date.now() / 1000);
    const reason = params.reason ?? "operator_revoked";
    const revokedJtis: string[] = [];
    const revokedIndices: number[] = [];

    if (params.txn) {
      this.ctx.storage.sql.exec(
        "INSERT INTO revoked_txns (txn, revoked_at, reason) VALUES (?, ?, ?) ON CONFLICT(txn) DO UPDATE SET revoked_at = excluded.revoked_at, reason = excluded.reason",
        params.txn,
        now,
        reason
      );

      const tokens = this.ctx.storage.sql
        .exec<{ jti: string; status_idx: number }>(
          "SELECT jti, status_idx FROM issued_tokens WHERE txn = ?",
          params.txn
        )
        .toArray();

      this.ctx.storage.sql.exec(
        "UPDATE issued_tokens SET revoked = 1, revoked_reason = ? WHERE txn = ?",
        reason,
        params.txn
      );

      for (const t of tokens) {
        revokedJtis.push(t.jti);
        revokedIndices.push(t.status_idx);
      }
      return {
        revoked_count: revokedJtis.length,
        revoked_jtis: revokedJtis,
        revoked_indices: revokedIndices,
      };
    }

    if (params.jti) {
      const queue = [params.jti];
      const visited = new Set<string>();
      while (queue.length > 0) {
        const current = queue.shift()!;
        if (visited.has(current)) continue;
        visited.add(current);

        const row = this.ctx.storage.sql
          .exec<{ jti: string; status_idx: number }>(
            "SELECT jti, status_idx FROM issued_tokens WHERE jti = ?",
            current
          )
          .toArray()[0];

        if (row) {
          this.ctx.storage.sql.exec(
            "UPDATE issued_tokens SET revoked = 1, revoked_reason = ? WHERE jti = ?",
            reason,
            row.jti
          );
          revokedJtis.push(row.jti);
          revokedIndices.push(row.status_idx);
        }

        const children = this.ctx.storage.sql
          .exec<{ jti: string }>(
            "SELECT jti FROM issued_tokens WHERE parent_jti = ?",
            current
          )
          .toArray();
        for (const c of children) {
          queue.push(c.jti);
        }
      }
    }

    return {
      revoked_count: revokedJtis.length,
      revoked_jtis: revokedJtis,
      revoked_indices: revokedIndices,
    };
  }

  async getRevokedStatusIndices(): Promise<number[]> {
    const rows = this.ctx.storage.sql
      .exec<{ status_idx: number }>(
        "SELECT status_idx FROM issued_tokens WHERE revoked = 1 ORDER BY status_idx ASC"
      )
      .toArray();
    return rows.map((r) => r.status_idx);
  }

  async getStats(): Promise<{
    total_tokens: number;
    revoked_tokens: number;
    revoked_txns: number;
    tracked_dpop_jtis: number;
    audit_seq: number;
    audit_head_hash: string;
  }> {
    const total =
      this.ctx.storage.sql
        .exec<{ c: number }>("SELECT COUNT(*) as c FROM issued_tokens")
        .toArray()[0]?.c ?? 0;
    const rev =
      this.ctx.storage.sql
        .exec<{ c: number }>("SELECT COUNT(*) as c FROM issued_tokens WHERE revoked = 1")
        .toArray()[0]?.c ?? 0;
    const revTxns =
      this.ctx.storage.sql
        .exec<{ c: number }>("SELECT COUNT(*) as c FROM revoked_txns")
        .toArray()[0]?.c ?? 0;
    const jtis =
      this.ctx.storage.sql
        .exec<{ c: number }>("SELECT COUNT(*) as c FROM dpop_jtis")
        .toArray()[0]?.c ?? 0;

    return {
      total_tokens: total,
      revoked_tokens: rev,
      revoked_txns: revTxns,
      tracked_dpop_jtis: jtis,
      audit_seq: Number.parseInt(this.getMeta("audit_seq", "0"), 10),
      audit_head_hash: this.getMeta("audit_head_hash", GENESIS_HASH),
    };
  }

  /**
   * Linearizes audit sequence numbers and hash-chain links atomically.
   * Callers persist the returned record to D1 immediately afterward.
   */
  async reserveAuditSlot(
    eventWithoutSeq: Omit<AuditEventPayload, "seq">,
    knownD1Seq = 0,
    knownD1Head = GENESIS_HASH
  ): Promise<ReservedAuditSlot> {
    let currentSeq = Number.parseInt(this.getMeta("audit_seq", "0"), 10);
    let currentHead = this.getMeta("audit_head_hash", GENESIS_HASH);

    // Sync forward if DO was freshly created against an existing D1 log
    if (knownD1Seq > currentSeq) {
      currentSeq = knownD1Seq;
      currentHead = knownD1Head;
    }

    const nextSeq = currentSeq + 1;
    const entryHash = await computeAuditEntryHash(currentHead, {
      ...eventWithoutSeq,
      seq: nextSeq,
    });

    this.setMeta("audit_seq", String(nextSeq));
    this.setMeta("audit_head_hash", entryHash);

    return {
      seq: nextSeq,
      prev_hash: currentHead,
      entry_hash: entryHash,
    };
  }

  /**
   * Fixed-window per-IP rate limiter for public demo mutation routes.
   */
  async checkRateLimit(
    bucketKey: string,
    limit: number,
    windowSeconds = 60
  ): Promise<{
    allowed: boolean;
    remaining: number;
    reset_at: number;
    retry_after: number;
  }> {
    const now = Math.floor(Date.now() / 1000);
    const existing = this.ctx.storage.sql
      .exec<{ count: number; reset_at: number }>(
        "SELECT count, reset_at FROM rate_limits WHERE bucket_key = ?",
        bucketKey
      )
      .toArray()[0];

    if (!existing || existing.reset_at <= now) {
      const resetAt = now + windowSeconds;
      this.ctx.storage.sql.exec(
        "INSERT INTO rate_limits (bucket_key, count, reset_at) VALUES (?, 1, ?) ON CONFLICT(bucket_key) DO UPDATE SET count = 1, reset_at = excluded.reset_at",
        bucketKey,
        resetAt
      );
      const currentAlarm = await this.ctx.storage.getAlarm();
      if (!currentAlarm) {
        await this.ctx.storage.setAlarm(Date.now() + windowSeconds * 1000);
      }
      return {
        allowed: true,
        remaining: Math.max(0, limit - 1),
        reset_at: resetAt,
        retry_after: 0,
      };
    }

    if (existing.count >= limit) {
      return {
        allowed: false,
        remaining: 0,
        reset_at: existing.reset_at,
        retry_after: Math.max(1, existing.reset_at - now),
      };
    }

    const nextCount = existing.count + 1;
    this.ctx.storage.sql.exec(
      "UPDATE rate_limits SET count = ? WHERE bucket_key = ?",
      nextCount,
      bucketKey
    );
    return {
      allowed: true,
      remaining: Math.max(0, limit - nextCount),
      reset_at: existing.reset_at,
      retry_after: 0,
    };
  }

  async alarm(): Promise<void> {
    const now = Math.floor(Date.now() / 1000);
    this.ctx.storage.sql.exec("DELETE FROM dpop_jtis WHERE expires_at <= ?", now);
    this.ctx.storage.sql.exec("DELETE FROM rate_limits WHERE reset_at <= ?", now);
  }
}
