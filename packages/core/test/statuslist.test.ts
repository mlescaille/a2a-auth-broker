import { describe, expect, it } from "vitest";
import {
  decodeStatusListBit,
  encodeStatusListBits,
  generateAgentKeySet,
  signStatusListJwt,
  toPublicJwk,
  verifyStatusListJwt,
} from "../src/index.js";

describe("OAuth Token Status List (draft-ietf-oauth-status-list)", () => {
  it("encodes, compresses, signs with MLDSA65-Ed25519, and checks individual token indices", async () => {
    const ks = await generateAgentKeySet();
    const revoked = [0, 7, 42, 513];

    const { lst } = await encodeStatusListBits(revoked);
    expect(await decodeStatusListBit(lst, 0)).toBe(true);
    expect(await decodeStatusListBit(lst, 7)).toBe(true);
    expect(await decodeStatusListBit(lst, 42)).toBe(true);
    expect(await decodeStatusListBit(lst, 513)).toBe(true);
    expect(await decodeStatusListBit(lst, 1)).toBe(false);
    expect(await decodeStatusListBit(lst, 43)).toBe(false);

    const { jwt } = await signStatusListJwt({
      issuer: "https://broker.example",
      statusListUri: "https://broker.example/statuslist",
      revokedIndices: revoked,
      signingKey: ks.primary,
    });

    const verified = await verifyStatusListJwt(jwt.token, () => toPublicJwk(ks.primary));
    expect(verified.revoked_count).toBe(4);
    expect(await decodeStatusListBit(verified.status_list.lst, 42)).toBe(true);
    expect(await decodeStatusListBit(verified.status_list.lst, 99)).toBe(false);
  });
});
