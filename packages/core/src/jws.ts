import {
  isSupportedAlg,
  signBytes,
  verifyBytes,
  type PrivateJwk,
  type PublicJwk,
  type SupportedAlg,
} from "./crypto.js";
import {
  bytesToUtf8,
  canonicalJson,
  fromBase64Url,
  toBase64Url,
  utf8ToBytes,
} from "./encoding.js";
import { BrokerError } from "./errors.js";

export interface JwsHeader {
  alg: SupportedAlg;
  typ: string;
  kid?: string;
  jwk?: PublicJwk;
  jku?: string;
  crit?: string[];
  [key: string]: unknown;
}

export interface DecodedJws<TPayload = Record<string, unknown>> {
  header: JwsHeader;
  payload: TPayload;
  signingInput: string;
  signatureBytes: Uint8Array;
  rawBytes: number;
}

export interface SignedJwsResult {
  token: string;
  bytes: number;
  durationMs: number;
  alg: SupportedAlg;
  kid: string;
}

export interface SignJwsHeaderInput {
  typ: string;
  alg?: SupportedAlg;
  kid?: string;
  jwk?: PublicJwk;
  jku?: string;
  [key: string]: unknown;
}

export function signJws(
  headerInput: SignJwsHeaderInput,
  payload: Record<string, unknown>,
  privateKey: PrivateJwk
): SignedJwsResult {
  const alg = headerInput.alg ?? privateKey.alg;
  if (alg !== privateKey.alg) {
    throw new BrokerError(
      "unsupported_algorithm",
      `Header alg ${alg} does not match key alg ${privateKey.alg}`,
      400
    );
  }
  const header: JwsHeader = {
    ...headerInput,
    typ: headerInput.typ,
    alg,
    ...(headerInput.kid || headerInput.jwk ? {} : { kid: privateKey.kid }),
  };

  const encodedHeader = toBase64Url(utf8ToBytes(canonicalJson(header)));
  const encodedPayload = toBase64Url(utf8ToBytes(canonicalJson(payload)));
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const { signature, durationMs } = signBytes(utf8ToBytes(signingInput), privateKey);
  const encodedSig = toBase64Url(signature);
  const token = `${signingInput}.${encodedSig}`;

  return {
    token,
    bytes: utf8ToBytes(token).byteLength,
    durationMs,
    alg,
    kid: privateKey.kid,
  };
}

export function decodeJws<TPayload = Record<string, unknown>>(
  token: string
): DecodedJws<TPayload> {
  if (typeof token !== "string") {
    throw new BrokerError("invalid_token", "Token must be a string", 401);
  }
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    throw new BrokerError("invalid_token", "Malformed compact JWS (expected 3 segments)", 401);
  }
  try {
    const header = JSON.parse(bytesToUtf8(fromBase64Url(parts[0]))) as JwsHeader;
    const payload = JSON.parse(bytesToUtf8(fromBase64Url(parts[1]))) as TPayload;
    const signatureBytes = fromBase64Url(parts[2]);

    if (!header || typeof header !== "object" || Array.isArray(header)) {
      throw new BrokerError("invalid_token", "JWS header must be an object", 401);
    }
    if (header.crit !== undefined) {
      throw new BrokerError("invalid_token", "Unsupported JWS crit header", 401);
    }
    if (!isSupportedAlg(header.alg)) {
      throw new BrokerError(
        "unsupported_algorithm",
        `Unsupported JWS algorithm: ${String(header.alg)}`,
        401
      );
    }
    return {
      header,
      payload,
      signingInput: `${parts[0]}.${parts[1]}`,
      signatureBytes,
      rawBytes: utf8ToBytes(token).byteLength,
    };
  } catch (err) {
    if (err instanceof BrokerError) throw err;
    throw new BrokerError("invalid_token", "Failed to decode JWS segments", 401);
  }
}

export interface VerifyJwsOptions {
  expectedTyp?: string;
  nowSeconds?: number;
  clockSkewSeconds?: number;
  requireExp?: boolean;
}

export interface VerifiedJws<TPayload = Record<string, unknown>> {
  header: JwsHeader;
  payload: TPayload;
  jwk: PublicJwk;
  durationMs: number;
  rawBytes: number;
}

export async function verifyJws<TPayload extends Record<string, unknown>>(
  token: string,
  resolveKey: (header: JwsHeader, payload: TPayload) => Promise<PublicJwk | null> | PublicJwk | null,
  options: VerifyJwsOptions = {}
): Promise<VerifiedJws<TPayload>> {
  const decoded = decodeJws<TPayload>(token);
  const { header, payload, signingInput, signatureBytes, rawBytes } = decoded;

  if (options.expectedTyp && header.typ !== options.expectedTyp) {
    throw new BrokerError(
      "invalid_token",
      `Expected typ=${options.expectedTyp}, got ${String(header.typ)}`,
      401
    );
  }

  const jwk = await resolveKey(header, payload);
  if (!jwk) {
    throw new BrokerError(
      "bad_signature",
      `Unable to resolve verification key for kid=${String(header.kid ?? "none")}`,
      401
    );
  }
  if (jwk.alg !== header.alg) {
    throw new BrokerError(
      "crypto_downgrade_denied",
      `Token alg (${header.alg}) does not match resolved key alg (${jwk.alg})`,
      401
    );
  }

  const verification = verifyBytes(utf8ToBytes(signingInput), signatureBytes, jwk);
  if (!verification.valid) {
    throw new BrokerError(
      verification.code ?? "bad_signature",
      verification.reason ?? "Signature verification failed",
      401
    );
  }

  const now = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skew = options.clockSkewSeconds ?? 5;

  if (typeof payload.nbf === "number" && now + skew < payload.nbf) {
    throw new BrokerError("token_not_yet_valid", "Token nbf is in the future", 401);
  }
  if (typeof payload.exp === "number") {
    if (now - skew >= payload.exp) {
      throw new BrokerError("token_expired", "Token has expired", 401);
    }
  } else if (options.requireExp) {
    throw new BrokerError("invalid_token", "Missing required exp claim", 401);
  }

  return {
    header,
    payload,
    jwk,
    durationMs: verification.durationMs,
    rawBytes,
  };
}
