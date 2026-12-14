import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");

function runWrangler(args, cwd = root, input = undefined) {
  try {
    return execFileSync("npx", ["wrangler", ...args], {
      cwd,
      encoding: "utf8",
      input,
      stdio: ["pipe", "pipe", "pipe"],
    });
  } catch (err) {
    const stdout = err.stdout ? err.stdout.toString() : "";
    const stderr = err.stderr ? err.stderr.toString() : "";
    throw new Error(`wrangler ${args.join(" ")} failed:\n${stdout}\n${stderr}`);
  }
}

const workers = [
  { key: "broker", dir: "workers/broker", secretName: "BROKER_PRIVATE_KEY_JSON" },
  { key: "orchestrator", dir: "workers/agent-orchestrator", secretName: "AGENT_PRIVATE_KEY_JSON" },
  { key: "researcher", dir: "workers/agent-researcher", secretName: "AGENT_PRIVATE_KEY_JSON" },
  { key: "executor", dir: "workers/agent-executor", secretName: "AGENT_PRIVATE_KEY_JSON" },
  { key: "checkpoint", dir: "workers/tool-checkpoint", secretName: null },
];

if (process.argv.includes("--deploy-only")) {
  execFileSync("node", [path.join(root, "scripts", "generate-adrs-bundle.mjs")], { stdio: "inherit" });
  for (const w of workers) {
    console.log(`Deploying ${w.key}...`);
    const out = runWrangler(["deploy"], path.join(root, w.dir));
    const match = out.match(/https:\/\/[a-z0-9.-]+\.workers\.dev/i);
    console.log(`  -> ${w.key}: ${match ? match[0] : "deployed"}`);
  }
  process.exit(0);
}

// 1. Ensure ADRs bundle and isolated keys exist
execFileSync("node", [path.join(root, "scripts", "generate-adrs-bundle.mjs")], { stdio: "inherit" });
execFileSync("node", [path.join(root, "scripts", "bootstrap-keys.mjs")], { stdio: "inherit" });

// 2. Ensure D1 database exists and capture database_id
console.log("Checking D1 database a2a-auth-broker-db...");
let dbListJson = runWrangler(["d1", "list", "--json"]);
let dbs = JSON.parse(dbListJson);
let db = dbs.find((d) => d.name === "a2a-auth-broker-db");
if (!db) {
  console.log("Creating D1 database a2a-auth-broker-db...");
  runWrangler(["d1", "create", "a2a-auth-broker-db"]);
  dbListJson = runWrangler(["d1", "list", "--json"]);
  dbs = JSON.parse(dbListJson);
  db = dbs.find((d) => d.name === "a2a-auth-broker-db");
}
if (!db) throw new Error("Failed to locate or create D1 database a2a-auth-broker-db");
console.log(`Using D1 database_id=${db.uuid}`);

// Update broker wrangler.jsonc with real database_id
const brokerWranglerPath = path.join(root, "workers", "broker", "wrangler.jsonc");
let brokerWrangler = fs.readFileSync(brokerWranglerPath, "utf8");
brokerWrangler = brokerWrangler.replace(
  /"database_id":\s*"[^"]+"/,
  `"database_id": "${db.uuid}"`
);
fs.writeFileSync(brokerWranglerPath, brokerWrangler, "utf8");

// 3. Apply D1 migrations remotely
console.log("Applying remote D1 migrations...");
runWrangler(
  ["d1", "execute", "a2a-auth-broker-db", "--remote", "--yes", "--file=migrations/0001_init.sql"],
  path.join(root, "workers", "broker")
);

// 4. First deploy pass to obtain real *.workers.dev URLs for all 4 Workers
const deployedUrls = {};

for (const w of workers) {
  console.log(`Deploying ${w.key} (pass 1)...`);
  const out = runWrangler(["deploy"], path.join(root, w.dir));
  const match = out.match(/https:\/\/[a-z0-9.-]+\.workers\.dev/i);
  if (!match) {
    throw new Error(`Could not extract workers.dev URL for ${w.key}:\n${out}`);
  }
  deployedUrls[w.key] = match[0];
  console.log(`  -> ${w.key}: ${deployedUrls[w.key]}`);
}

// 5. Wire real cross-origin URLs into each Worker's wrangler.jsonc
function replaceVars(filePath, replacements) {
  let content = fs.readFileSync(filePath, "utf8");
  for (const [k, v] of Object.entries(replacements)) {
    content = content.replace(new RegExp(`"${k}":\\s*"[^"]+"`), `"${k}": "${v}"`);
  }
  fs.writeFileSync(filePath, content, "utf8");
}

replaceVars(path.join(root, "workers", "broker", "wrangler.jsonc"), {
  BROKER_ORIGIN: deployedUrls.broker,
  ORCHESTRATOR_ORIGIN: deployedUrls.orchestrator,
  RESEARCHER_ORIGIN: deployedUrls.researcher,
  EXECUTOR_ORIGIN: deployedUrls.executor,
  CHECKPOINT_ORIGIN: deployedUrls.checkpoint,
});

replaceVars(path.join(root, "workers", "agent-orchestrator", "wrangler.jsonc"), {
  AGENT_ORIGIN: deployedUrls.orchestrator,
  BROKER_ORIGIN: deployedUrls.broker,
  RESEARCHER_ORIGIN: deployedUrls.researcher,
  EXECUTOR_ORIGIN: deployedUrls.executor,
});

replaceVars(path.join(root, "workers", "agent-researcher", "wrangler.jsonc"), {
  AGENT_ORIGIN: deployedUrls.researcher,
  BROKER_ORIGIN: deployedUrls.broker,
  ORCHESTRATOR_ORIGIN: deployedUrls.orchestrator,
  EXECUTOR_ORIGIN: deployedUrls.executor,
});

replaceVars(path.join(root, "workers", "agent-executor", "wrangler.jsonc"), {
  AGENT_ORIGIN: deployedUrls.executor,
  BROKER_ORIGIN: deployedUrls.broker,
  ORCHESTRATOR_ORIGIN: deployedUrls.orchestrator,
  RESEARCHER_ORIGIN: deployedUrls.researcher,
  CHECKPOINT_ORIGIN: deployedUrls.checkpoint,
});

replaceVars(path.join(root, "workers", "tool-checkpoint", "wrangler.jsonc"), {
  CHECKPOINT_ORIGIN: deployedUrls.checkpoint,
  BROKER_ORIGIN: deployedUrls.broker,
  EXECUTOR_ORIGIN: deployedUrls.executor,
});

// 6. Push isolated MLDSA65-Ed25519 private keys as Wrangler Secrets & redeploy with live URLs
for (const w of workers) {
  if (w.secretName) {
    const keyFile = path.join(root, ".keys", `${path.basename(w.dir)}.json`);
    const keyJson = fs.readFileSync(keyFile, "utf8").trim();
    console.log(`Uploading isolated secret ${w.secretName} to ${w.key}...`);
    runWrangler(["secret", "put", w.secretName], path.join(root, w.dir), keyJson);
  }
  console.log(`Deploying ${w.key} (final pass with live origins)...`);
  runWrangler(["deploy"], path.join(root, w.dir));
}

console.log("\n=== Deployment Complete ===");
console.log(JSON.stringify(deployedUrls, null, 2));
