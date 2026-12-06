import { SUPPORTED_ALGS, type CryptoTier, type PublicJwk, type SupportedAlg } from "./crypto.js";

export interface AgentCard {
  schema_version: "a2a-card/1.0";
  id: string;
  name: string;
  description: string;
  origin: string;
  trust_domain: string;
  role: "orchestrator" | "researcher" | "executor";
  endpoints: {
    task: string;
    jwks: string;
    health: string;
  };
  capabilities: {
    actions: string[];
    resources: string[];
  };
  auth: {
    scheme: "DPoP";
    token_exchange: "urn:ietf:params:oauth:grant-type:token-exchange";
    default_alg: SupportedAlg;
    supported_algs: readonly SupportedAlg[];
    min_crypto_tier: CryptoTier;
    revocation_verification: "status_list" | "introspect";
  };
}

export interface JwksDocument {
  keys: PublicJwk[];
}

export function buildAgentCard(params: {
  id: string;
  name: string;
  description: string;
  origin: string;
  trustDomain: string;
  role: "orchestrator" | "researcher" | "executor";
  taskPath: string;
  actions: string[];
  resources: string[];
  minCryptoTier: CryptoTier;
  revocationVerification: "status_list" | "introspect";
}): AgentCard {
  const cleanOrigin = params.origin.replace(/\/+$/, "");
  return {
    schema_version: "a2a-card/1.0",
    id: params.id,
    name: params.name,
    description: params.description,
    origin: cleanOrigin,
    trust_domain: params.trustDomain,
    role: params.role,
    endpoints: {
      task: `${cleanOrigin}${params.taskPath}`,
      jwks: `${cleanOrigin}/.well-known/jwks.json`,
      health: `${cleanOrigin}/health`,
    },
    capabilities: {
      actions: params.actions,
      resources: params.resources,
    },
    auth: {
      scheme: "DPoP",
      token_exchange: "urn:ietf:params:oauth:grant-type:token-exchange",
      default_alg: "MLDSA65-Ed25519",
      supported_algs: SUPPORTED_ALGS,
      min_crypto_tier: params.minCryptoTier,
      revocation_verification: params.revocationVerification,
    },
  };
}
