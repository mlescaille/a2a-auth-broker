import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");

function toBase64Url(bytes) {
  return Buffer.from(bytes)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

/**
 * Generates compact FIPS 204 seed-form secrets (~160 bytes JSON):
 *   32-byte Ed25519 seed + 32-byte ML-DSA-65 seed (ξ).
 * Fits cleanly inside Cloudflare Workers' 5.1 KB secret binding limit
 * (vs ~8.3 KB for an expanded ML-DSA-65 private key) and expands
 * deterministically on Worker cold start in <1ms.
 */
function makeHybridSeedSecret() {
  const edSeed = crypto.getRandomValues(new Uint8Array(32));
  const pqSeed = crypto.getRandomValues(new Uint8Array(32));
  return {
    kty: "PQH-SEED",
    alg: "MLDSA65-Ed25519",
    ed25519_seed: toBase64Url(edSeed),
    mldsa65_seed: toBase64Url(pqSeed),
  };
}

const targets = [
  { dir: "workers/broker", secretName: "BROKER_PRIVATE_KEY_JSON" },
  { dir: "workers/agent-orchestrator", secretName: "AGENT_PRIVATE_KEY_JSON" },
  { dir: "workers/agent-researcher", secretName: "AGENT_PRIVATE_KEY_JSON" },
  { dir: "workers/agent-executor", secretName: "AGENT_PRIVATE_KEY_JSON" },
];

const keyDir = path.join(root, ".keys");
fs.mkdirSync(keyDir, { recursive: true });

for (const t of targets) {
  const name = path.basename(t.dir);
  const keyFile = path.join(keyDir, `${name}.json`);
  let secret;
  const forceRotate = process.argv.includes("--rotate");
  if (fs.existsSync(keyFile) && !forceRotate) {
    const existing = JSON.parse(fs.readFileSync(keyFile, "utf8"));
    if (existing.kty === "PQH-SEED") {
      secret = existing;
      console.log(`Reusing compact FIPS 204 PQH-SEED for ${name} (${JSON.stringify(secret).length} B)`);
    }
  }
  if (!secret) {
    secret = makeHybridSeedSecret();
    fs.writeFileSync(keyFile, JSON.stringify(secret), { mode: 0o600 });
    console.log(`Generated compact FIPS 204 PQH-SEED for ${name} (${JSON.stringify(secret).length} B)`);
  }

  const devVarsPath = path.join(root, t.dir, ".dev.vars");
  fs.writeFileSync(devVarsPath, `${t.secretName}=${JSON.stringify(secret)}\n`, { mode: 0o600 });
}

console.log("All 4 isolated compact FIPS 204 Worker seeds written to .keys/ and workers/*/.dev.vars (gitignored).");
