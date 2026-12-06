import type { PrivateJwk, PublicJwk } from "./crypto.js";
import { concatBytes, fromBase64Url, toBase64Url } from "./encoding.js";
import { signJws, verifyJws, type SignedJwsResult } from "./jws.js";

export const STATUS_LIST_TYP = "statuslist+jwt";

export interface StatusListClaims extends Record<string, unknown> {
  iss: string;
  sub: string;
  iat: number;
  exp: number;
  status_list: {
    bits: 1;
    lst: string;
  };
  revoked_count: number;
  capacity: number;
}

async function deflateBytes(input: Uint8Array): Promise<Uint8Array> {
  const cs = new CompressionStream("deflate");
  const writer = cs.writable.getWriter();
  const copy = new Uint8Array(input.byteLength);
  copy.set(input);
  await writer.write(copy);
  await writer.close();

  const reader = cs.readable.getReader();
  const chunks: Uint8Array[] = [];
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) chunks.push(value);
  }
  return concatBytes(...chunks);
}

async function inflateBytes(input: Uint8Array): Promise<Uint8Array> {
  const ds = new DecompressionStream("deflate");
  const writer = ds.writable.getWriter();
  const copy = new Uint8Array(input.byteLength);
  copy.set(input);
  await writer.write(copy);
  await writer.close();

  const reader = ds.readable.getReader();
  const chunks: Uint8Array[] = [];
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) chunks.push(value);
  }
  return concatBytes(...chunks);
}

/**
 * Encodes revoked status indices into a compressed 1-bit-per-token bitstring
 * matching draft-ietf-oauth-status-list.
 */
export async function encodeStatusListBits(
  revokedIndices: number[],
  minCapacity = 1024
): Promise<{ lst: string; capacity: number }> {
  const maxIdx = revokedIndices.reduce((m, v) => Math.max(m, v), 0);
  const capacity = Math.max(minCapacity, Math.ceil((maxIdx + 1) / 8) * 8);
  const bytes = new Uint8Array(Math.ceil(capacity / 8));

  for (const idx of revokedIndices) {
    if (idx < 0 || !Number.isInteger(idx)) continue;
    const bytePos = Math.floor(idx / 8);
    const bitPos = idx % 8;
    if (bytePos < bytes.length) {
      bytes[bytePos] = (bytes[bytePos] ?? 0) | (1 << bitPos);
    }
  }

  const compressed = await deflateBytes(bytes);
  return {
    lst: toBase64Url(compressed),
    capacity,
  };
}

export async function decodeStatusListBit(
  lst: string,
  index: number
): Promise<boolean> {
  if (index < 0 || !Number.isInteger(index)) return true;
  const raw = await inflateBytes(fromBase64Url(lst));
  const bytePos = Math.floor(index / 8);
  const bitPos = index % 8;
  if (bytePos >= raw.length) return false;
  return (((raw[bytePos] ?? 0) >> bitPos) & 1) === 1;
}

export async function signStatusListJwt(params: {
  issuer: string;
  statusListUri: string;
  revokedIndices: number[];
  signingKey: PrivateJwk;
  ttlSeconds?: number;
  nowSeconds?: number;
}): Promise<{ jwt: SignedJwsResult; claims: StatusListClaims }> {
  const now = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  const ttl = params.ttlSeconds ?? 30;
  const { lst, capacity } = await encodeStatusListBits(params.revokedIndices);

  const claims: StatusListClaims = {
    iss: params.issuer,
    sub: params.statusListUri,
    iat: now,
    exp: now + ttl,
    status_list: {
      bits: 1,
      lst,
    },
    revoked_count: params.revokedIndices.length,
    capacity,
  };

  const jwt = signJws(
    {
      typ: STATUS_LIST_TYP,
      alg: params.signingKey.alg,
      kid: params.signingKey.kid,
    },
    claims,
    params.signingKey
  );

  return { jwt, claims };
}

export async function verifyStatusListJwt(
  token: string,
  resolveKey: (kid?: string) => Promise<PublicJwk | null> | PublicJwk | null,
  nowSeconds?: number
): Promise<StatusListClaims> {
  const verified = await verifyJws<StatusListClaims>(
    token,
    (header) => resolveKey(header.kid),
    {
      expectedTyp: STATUS_LIST_TYP,
      nowSeconds,
      requireExp: true,
    }
  );
  return verified.payload;
}
