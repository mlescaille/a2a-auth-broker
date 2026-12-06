import {
  computeJwkThumbprint,
  toPublicJwk,
  validatePublicJwkShape,
  type PrivateJwk,
  type PublicJwk,
  type SupportedAlg,
} from "./crypto.js";
import { randomId, sha256Base64Url } from "./encoding.js";
import { BrokerError } from "./errors.js";
import { signJws, verifyJws, type JwsHeader, type SignJwsHeaderInput } from "./jws.js";

export type DpopHeaderMode = "inline_jwk" | "kid_jku";

export interface DpopPayload extends Record<string, unknown> {
  jti: string;
  htm: string;
  htu: string;
  iat: number;
  ath?: string;
}

export function normalizeHtu(rawUrl: string): string {
  const u = new URL(rawUrl);
  const protocol = u.protocol.toLowerCase();
  const host = u.host.toLowerCase();
  return `${protocol}//${host}${u.pathname}`;
}

export interface CreateDpopOptions {
  method: string;
  url: string;
  privateKey: PrivateJwk;
  accessToken?: string;
  mode?: DpopHeaderMode;
  jku?: string;
  jti?: string;
  iat?: number;
}

export interface CreatedDpopResult {
  proof: string;
  jti: string;
  jkt: string;
  alg: SupportedAlg;
  mode: DpopHeaderMode;
  bytes: number;
  durationMs: number;
}

export async function createDpopProof(
  options: CreateDpopOptions
): Promise<CreatedDpopResult> {
  const mode: DpopHeaderMode = options.mode ?? "inline_jwk";
  const pub = toPublicJwk(options.privateKey);
  const jkt = await computeJwkThumbprint(pub);
  const jti = options.jti ?? randomId("dpop");
  const iat = options.iat ?? Math.floor(Date.now() / 1000);
  const htm = options.method.toUpperCase();
  const htu = normalizeHtu(options.url);

  const payload: DpopPayload = {
    jti,
    htm,
    htu,
    iat,
    ...(options.accessToken ? { ath: await sha256Base64Url(options.accessToken) } : {}),
  };

  const header: SignJwsHeaderInput =
    mode === "kid_jku"
      ? {
          typ: "dpop+jwt",
          kid: pub.kid,
          ...(options.jku ? { jku: options.jku } : {}),
        }
      : {
          typ: "dpop+jwt",
          jwk: pub,
        };

  const signed = signJws(header, payload, options.privateKey);
  return {
    proof: signed.token,
    jti,
    jkt,
    alg: signed.alg,
    mode,
    bytes: signed.bytes,
    durationMs: signed.durationMs,
  };
}

export interface VerifyDpopOptions {
  proof: string;
  method: string;
  url: string;
  accessToken?: string;
  expectedJkt?: string;
  resolveByKid?: (kid: string, jku?: string) => Promise<PublicJwk | null> | PublicJwk | null;
  nowSeconds?: number;
  clockSkewSeconds?: number;
  maxAgeSeconds?: number;
}

export interface VerifiedDpopResult {
  header: JwsHeader;
  payload: DpopPayload;
  jwk: PublicJwk;
  jkt: string;
  alg: SupportedAlg;
  durationMs: number;
  rawBytes: number;
}

export async function verifyDpopProof(
  options: VerifyDpopOptions
): Promise<VerifiedDpopResult> {
  const verified = await verifyJws<DpopPayload>(
    options.proof,
    async (header) => {
      if (header.jwk) {
        const jwk = validatePublicJwkShape(header.jwk);
        return jwk;
      }
      if (header.kid && options.resolveByKid) {
        return options.resolveByKid(header.kid, header.jku);
      }
      return null;
    },
    {
      expectedTyp: "dpop+jwt",
      nowSeconds: options.nowSeconds,
      clockSkewSeconds: options.clockSkewSeconds,
      requireExp: false,
    }
  );

  const { payload, jwk } = verified;
  if (
    typeof payload.jti !== "string" ||
    payload.jti.length < 8 ||
    typeof payload.htm !== "string" ||
    typeof payload.htu !== "string" ||
    typeof payload.iat !== "number"
  ) {
    throw new BrokerError("invalid_dpop_proof", "DPoP proof missing required claims", 401);
  }

  const now = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skew = options.clockSkewSeconds ?? 5;
  const maxAge = options.maxAgeSeconds ?? 60;

  if (payload.iat > now + skew) {
    throw new BrokerError("dpop_expired", "DPoP proof iat is in the future", 401);
  }
  if (now - payload.iat > maxAge + skew) {
    throw new BrokerError("dpop_expired", "DPoP proof is older than allowed max age", 401);
  }

  if (payload.htm.toUpperCase() !== options.method.toUpperCase()) {
    throw new BrokerError(
      "dpop_htm_mismatch",
      `DPoP htm (${payload.htm}) does not match request method (${options.method})`,
      401
    );
  }

  const expectedHtu = normalizeHtu(options.url);
  if (normalizeHtu(payload.htu) !== expectedHtu) {
    throw new BrokerError(
      "dpop_htu_mismatch",
      `DPoP htu (${payload.htu}) does not match target URL (${expectedHtu})`,
      401
    );
  }

  if (options.accessToken !== undefined) {
    const expectedAth = await sha256Base64Url(options.accessToken);
    if (payload.ath !== expectedAth) {
      throw new BrokerError(
        "dpop_ath_mismatch",
        "DPoP ath claim does not match SHA-256 hash of presented access token",
        401
      );
    }
  }

  const jkt = await computeJwkThumbprint(jwk);
  if (options.expectedJkt && jkt !== options.expectedJkt) {
    throw new BrokerError(
      "dpop_jkt_mismatch",
      "DPoP proof public key thumbprint does not match token cnf.jkt binding",
      401,
      { expected_jkt: options.expectedJkt, presented_jkt: jkt }
    );
  }

  return {
    header: verified.header,
    payload,
    jwk,
    jkt,
    alg: verified.header.alg,
    durationMs: verified.durationMs,
    rawBytes: verified.rawBytes,
  };
}
