import { describe, expect, it } from "vitest";
import {
  GENESIS_HASH,
  computeAuditEntryHash,
  generateAgentKeySet,
  signAuditCheckpoint,
  toPublicJwk,
  verifyAuditChain,
  type AuditEventPayload,
  type AuditEventRecord,
} from "../src/index.js";

describe("Hash-Chained Audit Log & Hybrid PQ Checkpoints", () => {
  it("verifies an intact hash chain and catches any tampered entry", async () => {
    const brokerKs = await generateAgentKeySet();
    const events: AuditEventRecord[] = [];
    let prev = GENESIS_HASH;

    for (let i = 1; i <= 3; i++) {
      const payload: AuditEventPayload = {
        seq: i,
        ts: new Date(1700000000000 + i * 1000).toISOString(),
        event_type: i === 1 ? "root_grant" : "token_exchange",
        decision: "allow",
        code: "allow",
        txn: "txn_abc",
        jti: `at_${i}`,
        caller_agent: "spiffe://acme.internal/agent/orchestrator",
        target_agent: "spiffe://partner-research.external/agent/researcher",
        sub: "user:alice",
        alg: "MLDSA65-Ed25519",
        hop: i - 1,
        details: { hop: i },
      };
      const entry_hash = await computeAuditEntryHash(prev, payload);
      events.push({ ...payload, prev_hash: prev, entry_hash });
      prev = entry_hash;
    }

    const cp = signAuditCheckpoint({
      issuer: "https://broker.example",
      seq: 3,
      headHash: prev,
      eventCount: 3,
      signingKey: brokerKs.primary,
    });

    const okReport = await verifyAuditChain({
      events,
      latestCheckpointJwt: cp.jwt.token,
      resolveBrokerKey: () => toPublicJwk(brokerKs.primary),
    });
    expect(okReport.ok).toBe(true);
    expect(okReport.checked_events).toBe(3);
    expect(okReport.checkpoint_verified).toBe(true);
    expect(okReport.checkpoint_alg).toBe("MLDSA65-Ed25519");

    // Tamper with middle event (seq 2)
    const tampered = events.map((e) =>
      e.seq === 2 ? { ...e, decision: "deny" as const } : e
    );
    const badReport = await verifyAuditChain({
      events: tampered,
      latestCheckpointJwt: cp.jwt.token,
      resolveBrokerKey: () => toPublicJwk(brokerKs.primary),
    });
    expect(badReport.ok).toBe(false);
    expect(badReport.broken_at_seq).toBe(2);
  });
});
