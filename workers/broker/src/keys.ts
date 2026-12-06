import {
  generateAgentKeySet,
  hydrateAgentKeySetFromSecret,
  sha256Bytes,
  type AgentKeySet,
} from "@a2a-broker/core";
import type { BrokerEnv } from "./types.js";

let cachedBrokerKeySet: AgentKeySet | null = null;
let cachedSecretHash: string | null = null;

export async function getBrokerKeySet(env: BrokerEnv): Promise<AgentKeySet> {
  if (env.BROKER_PRIVATE_KEY_JSON) {
    if (cachedBrokerKeySet && cachedSecretHash === env.BROKER_PRIVATE_KEY_JSON) {
      return cachedBrokerKeySet;
    }
    cachedBrokerKeySet = await hydrateAgentKeySetFromSecret(env.BROKER_PRIVATE_KEY_JSON);
    cachedSecretHash = env.BROKER_PRIVATE_KEY_JSON;
    return cachedBrokerKeySet;
  }

  if (env.ALLOW_DEV_EPHEMERAL_KEY === "true") {
    if (!cachedBrokerKeySet) {
      const edSeed = await sha256Bytes("dev-ephemeral-broker-ed25519-seed");
      const pqSeed = await sha256Bytes("dev-ephemeral-broker-mldsa65-seed");
      cachedBrokerKeySet = await generateAgentKeySet({
        ed25519Seed: edSeed,
        mldsa65Seed: pqSeed,
      });
    }
    return cachedBrokerKeySet;
  }

  throw new Error(
    "BROKER_PRIVATE_KEY_JSON secret is not configured. Run `npm run keys:bootstrap` or set Wrangler secret."
  );
}
