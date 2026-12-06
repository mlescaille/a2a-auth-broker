import { ed25519 } from "@noble/curves/ed25519";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";
import {
  canonicalJson,
  concatBytes,
  fromBase64Url,
  sha256Base64Url,
  toBase64Url,
  utf8ToBytes,
} from "./encoding.js";
import { BrokerError } from "./errors.js";

export type SupportedAlg = "MLDSA65-Ed25519" | "ML-DSA-65" | "EdDSA";
export type CryptoTier = "hybrid_pq" | "pq_only" | "classical_allowed";

export const DEFAULT_ALG: SupportedAlg = "MLDSA65-Ed25519";
export const SUPPORTED_ALGS: readonly SupportedAlg[] = [
  "MLDSA65-Ed25519",
  "ML-DSA-65",
  "EdDSA",
] as const;

const HYBRID_DOMAIN_PREFIX = utf8ToBytes("MLDSA65-Ed25519\0");
const ED25519_SIG_LEN = 64;
const MLDSA65_SIG_LEN = 3309;
const HYBRID_FRAMED_SIG_LEN = 2 + ED25519_SIG_LEN + MLDSA65_SIG_LEN; // 3375 bytes

export interface HybridPublicJwk {
  kty: "PQH";
  alg: "MLDSA65-Ed25519";
  use: "sig";
  kid: string;
  ed25519_x: string;
  mldsa65_pub: string;
}

export interface MlDsaPublicJwk {
  kty: "AKP";
  alg: "ML-DSA-65";
  use: "sig";
  kid: string;
  pub: string;
}

export interface Ed25519PublicJwk {
  kty: "OKP";
  crv: "Ed25519";
  alg: "EdDSA";
  use: "sig";
  kid: string;
  x: string;
}

export type PublicJwk = HybridPublicJwk | MlDsaPublicJwk | Ed25519PublicJwk;

export interface HybridPrivateJwk extends HybridPublicJwk {
  ed25519_d: string;
  mldsa65_sec: string;
}

/**
 * Compact FIPS 204 seed-form secret (~160 bytes JSON) for secret managers with
 * tight size limits (e.g., Cloudflare Worker Secrets 5.1 KB limit vs 8.3 KB expanded ML-DSA-65).
 */
export interface HybridSeedSecret {
  kty: "PQH-SEED";
  alg: "MLDSA65-Ed25519";
  ed25519_seed: string;
  mldsa65_seed: string;
}

export interface MlDsaPrivateJwk extends MlDsaPublicJwk {
  priv: string;
}

export interface Ed25519PrivateJwk extends Ed25519PublicJwk {
  d: string;
}

export type PrivateJwk = HybridPrivateJwk | MlDsaPrivateJwk | Ed25519PrivateJwk;

/**
 * A single agent key bundle containing a primary hybrid MLDSA65-Ed25519 keypair
 * plus derived standalone ML-DSA-65 and EdDSA views for crypto-agility.
 */
export interface AgentKeySet {
  primary: HybridPrivateJwk;
  mldsa65: MlDsaPrivateJwk;
  ed25519: Ed25519PrivateJwk;
}

export function isSupportedAlg(value: unknown): value is SupportedAlg {
  return value === "MLDSA65-Ed25519" || value === "ML-DSA-65" || value === "EdDSA";
}

export function satisfiesCryptoTier(alg: SupportedAlg, minTier: CryptoTier): boolean {
  if (minTier === "hybrid_pq") return alg === "MLDSA65-Ed25519";
  if (minTier === "pq_only") return alg === "MLDSA65-Ed25519" || alg === "ML-DSA-65";
  return true;
}

export async function computeJwkThumbprint(jwk: PublicJwk): Promise<string> {
  if (jwk.kty === "PQH") {
    return sha256Base64Url(
      canonicalJson({
        alg: jwk.alg,
        ed25519_x: jwk.ed25519_x,
        kty: jwk.kty,
        mldsa65_pub: jwk.mldsa65_pub,
      })
    );
  }
  if (jwk.kty === "AKP") {
    return sha256Base64Url(
      canonicalJson({
        alg: jwk.alg,
        kty: jwk.kty,
        pub: jwk.pub,
      })
    );
  }
  return sha256Base64Url(
    canonicalJson({
      crv: jwk.crv,
      kty: jwk.kty,
      x: jwk.x,
    })
  );
}

export function toPublicJwk(priv: PrivateJwk): PublicJwk {
  if (priv.kty === "PQH") {
    return {
      kty: "PQH",
      alg: "MLDSA65-Ed25519",
      use: "sig",
      kid: priv.kid,
      ed25519_x: priv.ed25519_x,
      mldsa65_pub: priv.mldsa65_pub,
    };
  }
  if (priv.kty === "AKP") {
    return {
      kty: "AKP",
      alg: "ML-DSA-65",
      use: "sig",
      kid: priv.kid,
      pub: priv.pub,
    };
  }
  return {
    kty: "OKP",
    crv: "Ed25519",
    alg: "EdDSA",
    use: "sig",
    kid: priv.kid,
    x: priv.x,
  };
}

export async function generateAgentKeySet(seed?: {
  ed25519Seed: Uint8Array;
  mldsa65Seed: Uint8Array;
}): Promise<AgentKeySet> {
  const edSeed = seed?.ed25519Seed ?? crypto.getRandomValues(new Uint8Array(32));
  const pqSeed = seed?.mldsa65Seed ?? crypto.getRandomValues(new Uint8Array(32));

  const edPub = ed25519.getPublicKey(edSeed);
  const pqPair = ml_dsa65.keygen(pqSeed);

  const ed25519_x = toBase64Url(edPub);
  const ed25519_d = toBase64Url(edSeed);
  const mldsa65_pub = toBase64Url(pqPair.publicKey);
  const mldsa65_sec = toBase64Url(pqPair.secretKey);

  const hybridPubBase: HybridPublicJwk = {
    kty: "PQH",
    alg: "MLDSA65-Ed25519",
    use: "sig",
    kid: "",
    ed25519_x,
    mldsa65_pub,
  };
  const hybridKid = await computeJwkThumbprint(hybridPubBase);

  const mldsaPubBase: MlDsaPublicJwk = {
    kty: "AKP",
    alg: "ML-DSA-65",
    use: "sig",
    kid: "",
    pub: mldsa65_pub,
  };
  const mldsaKid = await computeJwkThumbprint(mldsaPubBase);

  const edPubBase: Ed25519PublicJwk = {
    kty: "OKP",
    crv: "Ed25519",
    alg: "EdDSA",
    use: "sig",
    kid: "",
    x: ed25519_x,
  };
  const edKid = await computeJwkThumbprint(edPubBase);

  return {
    primary: {
      ...hybridPubBase,
      kid: hybridKid,
      ed25519_d,
      mldsa65_sec,
    },
    mldsa65: {
      ...mldsaPubBase,
      kid: mldsaKid,
      priv: mldsa65_sec,
    },
    ed25519: {
      ...edPubBase,
      kid: edKid,
      d: ed25519_d,
    },
  };
}

/**
 * Reconstructs the full 3-algorithm AgentKeySet from a single stored HybridPrivateJwk JSON string.
 */
export async function hydrateAgentKeySet(primary: HybridPrivateJwk): Promise<AgentKeySet> {
  const hybridKid = await computeJwkThumbprint(toPublicJwk(primary));
  const mldsaBase: MlDsaPublicJwk = {
    kty: "AKP",
    alg: "ML-DSA-65",
    use: "sig",
    kid: "",
    pub: primary.mldsa65_pub,
  };
  const mldsaKid = await computeJwkThumbprint(mldsaBase);

  const edBase: Ed25519PublicJwk = {
    kty: "OKP",
    crv: "Ed25519",
    alg: "EdDSA",
    use: "sig",
    kid: "",
    x: primary.ed25519_x,
  };
  const edKid = await computeJwkThumbprint(edBase);

  return {
    primary: { ...primary, kid: hybridKid },
    mldsa65: { ...mldsaBase, kid: mldsaKid, priv: primary.mldsa65_sec },
    ed25519: { ...edBase, kid: edKid, d: primary.ed25519_d },
  };
}

/**
 * Hydrates an AgentKeySet from either a compact FIPS 204 PQH-SEED (~160 B)
 * or an expanded HybridPrivateJwk (~8.3 KB).
 */
export async function hydrateAgentKeySetFromSecret(
  secretJson: string
): Promise<AgentKeySet> {
  const parsed = JSON.parse(secretJson) as HybridSeedSecret | HybridPrivateJwk;
  if (parsed.kty === "PQH-SEED") {
    return generateAgentKeySet({
      ed25519Seed: fromBase64Url(parsed.ed25519_seed),
      mldsa65Seed: fromBase64Url(parsed.mldsa65_seed),
    });
  }
  return hydrateAgentKeySet(parsed);
}

export function selectKeyForAlg(keySet: AgentKeySet, alg: SupportedAlg): PrivateJwk {
  if (alg === "MLDSA65-Ed25519") return keySet.primary;
  if (alg === "ML-DSA-65") return keySet.mldsa65;
  return keySet.ed25519;
}

export function exportPublicJwks(keySet: AgentKeySet): { keys: PublicJwk[] } {
  return {
    keys: [
      toPublicJwk(keySet.primary),
      toPublicJwk(keySet.mldsa65),
      toPublicJwk(keySet.ed25519),
    ],
  };
}

export interface SignResult {
  signature: Uint8Array;
  durationMs: number;
}

export interface VerifyResult {
  valid: boolean;
  durationMs: number;
  code?: "bad_signature" | "hybrid_signature_invalid";
  reason?: string;
}

function nowMs(): number {
  return typeof performance !== "undefined" ? performance.now() : Date.now();
}

export function signBytes(message: Uint8Array, priv: PrivateJwk): SignResult {
  const t0 = nowMs();
  if (priv.kty === "PQH") {
    const domainMsg = concatBytes(HYBRID_DOMAIN_PREFIX, message);
    const edSig = ed25519.sign(domainMsg, fromBase64Url(priv.ed25519_d));
    const pqSig = ml_dsa65.sign(fromBase64Url(priv.mldsa65_sec), domainMsg);
    const lenPrefix = new Uint8Array([
      (edSig.length >> 8) & 0xff,
      edSig.length & 0xff,
    ]);
    const framed = concatBytes(lenPrefix, edSig, pqSig);
    return {
      signature: framed,
      durationMs: Math.max(0, Number((nowMs() - t0).toFixed(3))),
    };
  }
  if (priv.kty === "AKP") {
    const pqSig = ml_dsa65.sign(fromBase64Url(priv.priv), message);
    return {
      signature: pqSig,
      durationMs: Math.max(0, Number((nowMs() - t0).toFixed(3))),
    };
  }
  const edSig = ed25519.sign(message, fromBase64Url(priv.d));
  return {
    signature: edSig,
    durationMs: Math.max(0, Number((nowMs() - t0).toFixed(3))),
  };
}

export function verifyBytes(
  message: Uint8Array,
  signature: Uint8Array,
  pub: PublicJwk
): VerifyResult {
  const t0 = nowMs();
  try {
    if (pub.kty === "PQH") {
      if (signature.length !== HYBRID_FRAMED_SIG_LEN) {
        return {
          valid: false,
          durationMs: Math.max(0, Number((nowMs() - t0).toFixed(3))),
          code: "hybrid_signature_invalid",
          reason: `Expected ${HYBRID_FRAMED_SIG_LEN}-byte composite signature, got ${signature.length} bytes`,
        };
      }
      const edLen = ((signature[0] ?? 0) << 8) | (signature[1] ?? 0);
      if (edLen !== ED25519_SIG_LEN) {
        return {
          valid: false,
          durationMs: Math.max(0, Number((nowMs() - t0).toFixed(3))),
          code: "hybrid_signature_invalid",
          reason: `Invalid Ed25519 frame length prefix: ${edLen}`,
        };
      }
      const edSig = signature.subarray(2, 2 + ED25519_SIG_LEN);
      const pqSig = signature.subarray(2 + ED25519_SIG_LEN);
      const domainMsg = concatBytes(HYBRID_DOMAIN_PREFIX, message);

      const edOk = ed25519.verify(edSig, domainMsg, fromBase64Url(pub.ed25519_x));
      const pqOk = ml_dsa65.verify(fromBase64Url(pub.mldsa65_pub), domainMsg, pqSig);

      const durationMs = Math.max(0, Number((nowMs() - t0).toFixed(3)));
      if (!edOk || !pqOk) {
        const failedPart = !edOk && !pqOk ? "both Ed25519 and ML-DSA-65" : !edOk ? "Ed25519" : "ML-DSA-65";
        return {
          valid: false,
          durationMs,
          code: "hybrid_signature_invalid",
          reason: `Fail-closed hybrid verification failed (${failedPart} component invalid)`,
        };
      }
      return { valid: true, durationMs };
    }

    if (pub.kty === "AKP") {
      if (signature.length !== MLDSA65_SIG_LEN) {
        return {
          valid: false,
          durationMs: Math.max(0, Number((nowMs() - t0).toFixed(3))),
          code: "bad_signature",
          reason: `Expected ${MLDSA65_SIG_LEN}-byte ML-DSA-65 signature, got ${signature.length} bytes`,
        };
      }
      const ok = ml_dsa65.verify(fromBase64Url(pub.pub), message, signature);
      return {
        valid: ok,
        durationMs: Math.max(0, Number((nowMs() - t0).toFixed(3))),
        ...(ok ? {} : { code: "bad_signature", reason: "ML-DSA-65 verification failed" }),
      };
    }

    if (signature.length !== ED25519_SIG_LEN) {
      return {
        valid: false,
        durationMs: Math.max(0, Number((nowMs() - t0).toFixed(3))),
        code: "bad_signature",
        reason: `Expected ${ED25519_SIG_LEN}-byte Ed25519 signature, got ${signature.length} bytes`,
      };
    }
    const ok = ed25519.verify(signature, message, fromBase64Url(pub.x));
    return {
      valid: ok,
      durationMs: Math.max(0, Number((nowMs() - t0).toFixed(3))),
      ...(ok ? {} : { code: "bad_signature", reason: "Ed25519 verification failed" }),
    };
  } catch (err) {
    return {
      valid: false,
      durationMs: Math.max(0, Number((nowMs() - t0).toFixed(3))),
      code: pub.kty === "PQH" ? "hybrid_signature_invalid" : "bad_signature",
      reason: err instanceof Error ? err.message : "Signature verification error",
    };
  }
}

export function validatePublicJwkShape(input: unknown): PublicJwk {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new BrokerError("invalid_token", "JWK must be an object", 401);
  }
  const obj = input as Record<string, unknown>;
  if (obj.kty === "PQH") {
    if (
      obj.alg !== "MLDSA65-Ed25519" ||
      typeof obj.ed25519_x !== "string" ||
      typeof obj.mldsa65_pub !== "string"
    ) {
      throw new BrokerError("invalid_token", "Malformed hybrid PQH JWK", 401);
    }
    return {
      kty: "PQH",
      alg: "MLDSA65-Ed25519",
      use: "sig",
      kid: typeof obj.kid === "string" ? obj.kid : "",
      ed25519_x: obj.ed25519_x,
      mldsa65_pub: obj.mldsa65_pub,
    };
  }
  if (obj.kty === "AKP") {
    if (obj.alg !== "ML-DSA-65" || typeof obj.pub !== "string") {
      throw new BrokerError("invalid_token", "Malformed ML-DSA-65 AKP JWK", 401);
    }
    return {
      kty: "AKP",
      alg: "ML-DSA-65",
      use: "sig",
      kid: typeof obj.kid === "string" ? obj.kid : "",
      pub: obj.pub,
    };
  }
  if (obj.kty === "OKP") {
    if (obj.crv !== "Ed25519" || typeof obj.x !== "string") {
      throw new BrokerError("invalid_token", "Malformed Ed25519 OKP JWK", 401);
    }
    return {
      kty: "OKP",
      crv: "Ed25519",
      alg: "EdDSA",
      use: "sig",
      kid: typeof obj.kid === "string" ? obj.kid : "",
      x: obj.x,
    };
  }
  throw new BrokerError("unsupported_algorithm", `Unsupported JWK kty: ${String(obj.kty)}`, 400);
}
