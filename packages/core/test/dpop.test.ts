import { describe, expect, it } from "vitest";
import {
  computeJwkThumbprint,
  createDpopProof,
  generateAgentKeySet,
  toPublicJwk,
  verifyDpopProof,
} from "../src/index.js";

describe("RFC 9449 DPoP with Hybrid PQ Signatures", () => {
  it("creates and verifies inline_jwk and kid_jku DPoP proofs", async () => {
    const ks = await generateAgentKeySet();
    const pub = toPublicJwk(ks.primary);
    const jkt = await computeJwkThumbprint(pub);
    const url = "https://a2a-agent-executor.example.workers.dev/a2a/execute?trace=1";

    const inline = await createDpopProof({
      method: "POST",
      url,
      privateKey: ks.primary,
      accessToken: "fake.access.token",
      mode: "inline_jwk",
    });

    const verifiedInline = await verifyDpopProof({
      proof: inline.proof,
      method: "POST",
      url: "https://a2a-agent-executor.example.workers.dev/a2a/execute",
      accessToken: "fake.access.token",
      expectedJkt: jkt,
    });
    expect(verifiedInline.jkt).toBe(jkt);
    expect(verifiedInline.alg).toBe("MLDSA65-Ed25519");

    const kidMode = await createDpopProof({
      method: "POST",
      url,
      privateKey: ks.primary,
      accessToken: "fake.access.token",
      mode: "kid_jku",
      jku: "https://orchestrator.example/.well-known/jwks.json",
    });

    const verifiedKid = await verifyDpopProof({
      proof: kidMode.proof,
      method: "POST",
      url,
      accessToken: "fake.access.token",
      expectedJkt: jkt,
      resolveByKid: (kid) => (kid === pub.kid ? pub : null),
    });
    expect(verifiedKid.jkt).toBe(jkt);
  });

  it("rejects mismatched cnf.jkt, htm, htu, ath, and expired DPoP proofs", async () => {
    const owner = await generateAgentKeySet();
    const rogue = await generateAgentKeySet();
    const ownerJkt = await computeJwkThumbprint(toPublicJwk(owner.primary));
    const url = "https://a2a-agent-researcher.example.workers.dev/a2a/task";

    // Wrong signing key (stolen token attack)
    const rogueProof = await createDpopProof({
      method: "POST",
      url,
      privateKey: rogue.primary,
      accessToken: "token-123",
    });
    await expect(
      verifyDpopProof({
        proof: rogueProof.proof,
        method: "POST",
        url,
        accessToken: "token-123",
        expectedJkt: ownerJkt,
      })
    ).rejects.toMatchObject({ code: "dpop_jkt_mismatch" });

    // Valid key, wrong target URL (htu)
    const ownerProof = await createDpopProof({
      method: "POST",
      url,
      privateKey: owner.primary,
      accessToken: "token-123",
    });
    await expect(
      verifyDpopProof({
        proof: ownerProof.proof,
        method: "POST",
        url: "https://a2a-agent-executor.example.workers.dev/a2a/execute",
        accessToken: "token-123",
        expectedJkt: ownerJkt,
      })
    ).rejects.toMatchObject({ code: "dpop_htu_mismatch" });

    // Wrong ath (different access token)
    await expect(
      verifyDpopProof({
        proof: ownerProof.proof,
        method: "POST",
        url,
        accessToken: "different-token",
        expectedJkt: ownerJkt,
      })
    ).rejects.toMatchObject({ code: "dpop_ath_mismatch" });

    // Wrong HTTP method
    await expect(
      verifyDpopProof({
        proof: ownerProof.proof,
        method: "GET",
        url,
        accessToken: "token-123",
        expectedJkt: ownerJkt,
      })
    ).rejects.toMatchObject({ code: "dpop_htm_mismatch" });

    // Expired proof
    const oldProof = await createDpopProof({
      method: "POST",
      url,
      privateKey: owner.primary,
      iat: Math.floor(Date.now() / 1000) - 180,
    });
    await expect(
      verifyDpopProof({
        proof: oldProof.proof,
        method: "POST",
        url,
        expectedJkt: ownerJkt,
      })
    ).rejects.toMatchObject({ code: "dpop_expired" });
  });
});
