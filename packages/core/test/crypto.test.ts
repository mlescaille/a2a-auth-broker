import { describe, expect, it } from "vitest";
import {
  computeJwkThumbprint,
  createDpopProof,
  decodeJws,
  fromBase64Url,
  generateAgentKeySet,
  hydrateAgentKeySet,
  issueA2AAccessToken,
  satisfiesCryptoTier,
  signBytes,
  signJws,
  toBase64Url,
  toPublicJwk,
  utf8ToBytes,
  verifyBytes,
  verifyJws,
} from "../src/index.js";

describe("Hybrid Post-Quantum Cryptography (MLDSA65-Ed25519)", () => {
  it("generates hybrid key sets and verifies all three agility profiles", async () => {
    const ks = await generateAgentKeySet();
    const hydrated = await hydrateAgentKeySet(ks.primary);
    expect(hydrated.primary.kid).toBe(ks.primary.kid);
    expect(hydrated.mldsa65.kid).toBe(ks.mldsa65.kid);
    expect(hydrated.ed25519.kid).toBe(ks.ed25519.kid);

    const msg = utf8ToBytes("a2a-broker-pq-test-payload");

    for (const priv of [ks.primary, ks.mldsa65, ks.ed25519]) {
      const { signature } = signBytes(msg, priv);
      const res = verifyBytes(msg, signature, toPublicJwk(priv));
      expect(res.valid).toBe(true);
    }
  });

  it("enforces fail-closed verification when EITHER Ed25519 or ML-DSA-65 half is corrupted", async () => {
    const ks = await generateAgentKeySet();
    const msg = utf8ToBytes("hybrid-integrity-check");
    const pub = toPublicJwk(ks.primary);
    const { signature } = signBytes(msg, ks.primary);

    // Total framed size = 2 (len prefix) + 64 (Ed25519) + 3309 (ML-DSA-65) = 3375 bytes
    expect(signature.length).toBe(3375);

    // 1. Corrupt 1 byte in the Ed25519 portion (index 10)
    const badEd = new Uint8Array(signature);
    badEd[10] = (badEd[10] ?? 0) ^ 0xff;
    const resEd = verifyBytes(msg, badEd, pub);
    expect(resEd.valid).toBe(false);
    expect(resEd.code).toBe("hybrid_signature_invalid");
    expect(resEd.reason).toContain("Ed25519");

    // 2. Corrupt 1 byte in the ML-DSA-65 portion (index 200)
    const badPq = new Uint8Array(signature);
    badPq[200] = (badPq[200] ?? 0) ^ 0xff;
    const resPq = verifyBytes(msg, badPq, pub);
    expect(resPq.valid).toBe(false);
    expect(resPq.code).toBe("hybrid_signature_invalid");
    expect(resPq.reason).toContain("ML-DSA-65");

    // 3. Strip ML-DSA-65 half (truncation attack)
    const stripped = signature.subarray(0, 66);
    const resStrip = verifyBytes(msg, stripped, pub);
    expect(resStrip.valid).toBe(false);
    expect(resStrip.code).toBe("hybrid_signature_invalid");
  });

  it("rejects JWS algorithm downgrade when key alg mismatches header alg", async () => {
    const ks = await generateAgentKeySet();
    const signed = signJws({ typ: "at+jwt" }, { sub: "user:alice", exp: Math.floor(Date.now() / 1000) + 60 }, ks.ed25519);

    await expect(
      verifyJws(signed.token, () => toPublicJwk(ks.primary), { expectedTyp: "at+jwt" })
    ).rejects.toMatchObject({ code: "crypto_downgrade_denied" });
  });

  it("stays comfortably within Cloudflare Workers HTTP header limits (16KB/hdr, 32KB total) for MLDSA65-Ed25519", async () => {
    const brokerKs = await generateAgentKeySet();
    const agentKs = await generateAgentKeySet();
    const jkt = await computeJwkThumbprint(toPublicJwk(agentKs.primary));

    const issued = issueA2AAccessToken({
      issuer: "https://a2a-broker.example.workers.dev",
      subject: "user:alice",
      audience: "https://a2a-agent-researcher.example.workers.dev",
      clientId: "spiffe://acme.internal/agent/orchestrator",
      callerDomain: "acme.internal",
      targetDomain: "partner-research.external",
      scopes: ["docs.read", "report.summarize"],
      authorizationDetails: [
        { type: "urn:a2a-broker:action", actions: ["docs.read", "report.summarize"], resources: ["docs:q4-report"] },
      ],
      cnfJkt: jkt,
      statusIdx: 42,
      statusListUri: "https://a2a-broker.example.workers.dev/statuslist",
      hop: 1,
      act: { sub: "spiffe://acme.internal/agent/orchestrator" },
      ttlSeconds: 60,
      signingKey: brokerKs.primary,
    });

    const dpopInline = await createDpopProof({
      method: "POST",
      url: "https://a2a-agent-researcher.example.workers.dev/a2a/task",
      privateKey: agentKs.primary,
      accessToken: issued.jwt.token,
      mode: "inline_jwk",
    });

    const dpopKid = await createDpopProof({
      method: "POST",
      url: "https://a2a-agent-researcher.example.workers.dev/a2a/task",
      privateKey: agentKs.primary,
      accessToken: issued.jwt.token,
      mode: "kid_jku",
      jku: "https://a2a-agent-orchestrator.example.workers.dev/.well-known/jwks.json",
    });

    const authHeaderBytes = "DPoP ".length + issued.jwt.bytes;
    expect(authHeaderBytes).toBeLessThan(16 * 1024);
    expect(dpopInline.bytes).toBeLessThan(16 * 1024);
    expect(authHeaderBytes + dpopInline.bytes).toBeLessThan(32 * 1024);
    expect(dpopKid.bytes).toBeLessThan(dpopInline.bytes);

    // Verify decoded JWS carries MLDSA65-Ed25519
    const decoded = decodeJws(issued.jwt.token);
    expect(decoded.header.alg).toBe("MLDSA65-Ed25519");
    expect(fromBase64Url(toBase64Url(decoded.signatureBytes)).length).toBe(3375);
  });

  it("evaluates crypto tier requirements accurately", () => {
    expect(satisfiesCryptoTier("MLDSA65-Ed25519", "hybrid_pq")).toBe(true);
    expect(satisfiesCryptoTier("ML-DSA-65", "hybrid_pq")).toBe(false);
    expect(satisfiesCryptoTier("EdDSA", "hybrid_pq")).toBe(false);
    expect(satisfiesCryptoTier("ML-DSA-65", "pq_only")).toBe(true);
    expect(satisfiesCryptoTier("EdDSA", "pq_only")).toBe(false);
    expect(satisfiesCryptoTier("EdDSA", "classical_allowed")).toBe(true);
  });
});
