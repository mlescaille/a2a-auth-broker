import type {
  EnrolledAgentRecord,
  GraphPolicyRule,
  TrustDomainPolicy,
} from "@a2a-broker/core";
import type { BrokerEnv } from "./types.js";

let seededInIsolate = false;

export async function ensureSeeded(env: BrokerEnv): Promise<void> {
  if (seededInIsolate) return;

  const nowIso = new Date().toISOString();
  const orchOrigin = env.ORCHESTRATOR_ORIGIN.replace(/\/+$/, "");
  const resOrigin = env.RESEARCHER_ORIGIN.replace(/\/+$/, "");
  const execOrigin = env.EXECUTOR_ORIGIN.replace(/\/+$/, "");

  await env.DB.batch([
    // Ensure tables exist even in fresh local dev DBs
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS trust_domains (
      domain TEXT PRIMARY KEY,
      trust_level TEXT NOT NULL,
      min_crypto_tier TEXT NOT NULL,
      max_hop_depth INTEGER NOT NULL,
      allow_write_scopes INTEGER NOT NULL,
      updated_at TEXT NOT NULL
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS agents (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      origin TEXT UNIQUE NOT NULL,
      trust_domain TEXT NOT NULL,
      role TEXT NOT NULL,
      revocation_mode TEXT NOT NULL,
      active INTEGER NOT NULL DEFAULT 1,
      cached_jwks_json TEXT,
      cached_card_json TEXT,
      discovered_at TEXT
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS policies (
      id TEXT PRIMARY KEY,
      effect TEXT NOT NULL,
      description TEXT NOT NULL,
      caller_pattern TEXT NOT NULL,
      target_pattern TEXT NOT NULL,
      allowed_scopes_json TEXT,
      forbid_write_scopes INTEGER NOT NULL DEFAULT 0,
      max_hop_depth INTEGER,
      enabled INTEGER NOT NULL DEFAULT 1
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS audit_events (
      seq INTEGER PRIMARY KEY,
      ts TEXT NOT NULL,
      event_type TEXT NOT NULL,
      decision TEXT NOT NULL,
      code TEXT NOT NULL,
      txn TEXT NOT NULL,
      jti TEXT NOT NULL,
      caller_agent TEXT NOT NULL,
      target_agent TEXT NOT NULL,
      sub TEXT NOT NULL,
      alg TEXT NOT NULL,
      hop INTEGER NOT NULL,
      details_json TEXT NOT NULL,
      prev_hash TEXT NOT NULL,
      entry_hash TEXT NOT NULL
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS audit_checkpoints (
      seq INTEGER PRIMARY KEY,
      head_hash TEXT NOT NULL,
      event_count INTEGER NOT NULL,
      iat INTEGER NOT NULL,
      checkpoint_jwt TEXT NOT NULL
    )`),

    // Seed Trust Domains (ADR-005)
    env.DB.prepare(
      `INSERT INTO trust_domains (domain, trust_level, min_crypto_tier, max_hop_depth, allow_write_scopes, updated_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(domain) DO UPDATE SET
         trust_level = excluded.trust_level,
         min_crypto_tier = excluded.min_crypto_tier,
         max_hop_depth = excluded.max_hop_depth,
         allow_write_scopes = excluded.allow_write_scopes,
         updated_at = excluded.updated_at`
    ).bind("acme.internal", "internal", "hybrid_pq", 3, 1, nowIso),

    env.DB.prepare(
      `INSERT INTO trust_domains (domain, trust_level, min_crypto_tier, max_hop_depth, allow_write_scopes, updated_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(domain) DO UPDATE SET
         trust_level = excluded.trust_level,
         min_crypto_tier = excluded.min_crypto_tier,
         max_hop_depth = excluded.max_hop_depth,
         allow_write_scopes = excluded.allow_write_scopes,
         updated_at = excluded.updated_at`
    ).bind("partner-research.external", "external", "hybrid_pq", 3, 0, nowIso),

    // Seed Enrolled Agents (keeps origins synced with env vars)
    env.DB.prepare(
      `INSERT INTO agents (id, name, origin, trust_domain, role, revocation_mode, active)
       VALUES (?, ?, ?, ?, ?, ?, 1)
       ON CONFLICT(id) DO UPDATE SET origin = excluded.origin, trust_domain = excluded.trust_domain, revocation_mode = excluded.revocation_mode`
    ).bind(
      "spiffe://acme.internal/agent/orchestrator",
      "Orchestrator",
      orchOrigin,
      "acme.internal",
      "orchestrator",
      "status_list"
    ),

    env.DB.prepare(
      `INSERT INTO agents (id, name, origin, trust_domain, role, revocation_mode, active)
       VALUES (?, ?, ?, ?, ?, ?, 1)
       ON CONFLICT(id) DO UPDATE SET origin = excluded.origin, trust_domain = excluded.trust_domain, revocation_mode = excluded.revocation_mode`
    ).bind(
      "spiffe://partner-research.external/agent/researcher",
      "Partner Researcher",
      resOrigin,
      "partner-research.external",
      "researcher",
      "status_list"
    ),

    env.DB.prepare(
      `INSERT INTO agents (id, name, origin, trust_domain, role, revocation_mode, active)
       VALUES (?, ?, ?, ?, ?, ?, 1)
       ON CONFLICT(id) DO UPDATE SET origin = excluded.origin, trust_domain = excluded.trust_domain, revocation_mode = excluded.revocation_mode`
    ).bind(
      "spiffe://acme.internal/agent/executor",
      "Executor",
      execOrigin,
      "acme.internal",
      "executor",
      "introspect"
    ),

    // Seed Declarative Graph Policies (ADR-006)
    env.DB.prepare(
      `INSERT INTO policies (id, effect, description, caller_pattern, target_pattern, allowed_scopes_json, forbid_write_scopes, max_hop_depth, enabled)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
       ON CONFLICT(id) DO NOTHING`
    ).bind(
      "permit-orchestrator-to-researcher",
      "permit",
      "Allow internal Orchestrator to delegate document reading & summarization to Partner Researcher",
      "orchestrator",
      "researcher",
      JSON.stringify(["docs.read", "report.summarize"]),
      0,
      2
    ),

    env.DB.prepare(
      `INSERT INTO policies (id, effect, description, caller_pattern, target_pattern, allowed_scopes_json, forbid_write_scopes, max_hop_depth, enabled)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
       ON CONFLICT(id) DO NOTHING`
    ).bind(
      "permit-researcher-to-executor",
      "permit",
      "Allow Partner Researcher to invoke Executor exclusively for narrowed report.summarize actions",
      "researcher",
      "executor",
      JSON.stringify(["report.summarize"]),
      0,
      3
    ),

    env.DB.prepare(
      `INSERT INTO policies (id, effect, description, caller_pattern, target_pattern, allowed_scopes_json, forbid_write_scopes, max_hop_depth, enabled)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
       ON CONFLICT(id) DO NOTHING`
    ).bind(
      "permit-orchestrator-to-executor-direct",
      "permit",
      "Allow internal Orchestrator direct access to Executor for read, summarize, or write actions",
      "orchestrator",
      "executor",
      JSON.stringify(["docs.read", "report.summarize", "records.write"]),
      0,
      2
    ),

    env.DB.prepare(
      `INSERT INTO policies (id, effect, description, caller_pattern, target_pattern, allowed_scopes_json, forbid_write_scopes, max_hop_depth, enabled)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
       ON CONFLICT(id) DO NOTHING`
    ).bind(
      "forbid-external-domain-writes",
      "forbid",
      "Hard forbid: external partner domain agents can never hold or delegate write/delete scopes",
      "domain:partner-research.external",
      "*",
      null,
      1,
      null
    ),
  ]);

  seededInIsolate = true;
}

export async function loadRegistryState(env: BrokerEnv): Promise<{
  domains: TrustDomainPolicy[];
  agents: (EnrolledAgentRecord & {
    cachedJwksJson?: string | null;
    cachedCardJson?: string | null;
    discoveredAt?: string | null;
  })[];
  policies: GraphPolicyRule[];
}> {
  await ensureSeeded(env);

  const [domainRows, agentRows, policyRows] = await Promise.all([
    env.DB.prepare("SELECT * FROM trust_domains ORDER BY domain ASC").all<{
      domain: string;
      trust_level: "internal" | "external";
      min_crypto_tier: "hybrid_pq" | "pq_only" | "classical_allowed";
      max_hop_depth: number;
      allow_write_scopes: number;
    }>(),
    env.DB.prepare("SELECT * FROM agents ORDER BY id ASC").all<{
      id: string;
      name: string;
      origin: string;
      trust_domain: string;
      role: "orchestrator" | "researcher" | "executor" | "custom";
      revocation_mode: "status_list" | "introspect";
      active: number;
      cached_jwks_json: string | null;
      cached_card_json: string | null;
      discovered_at: string | null;
    }>(),
    env.DB.prepare("SELECT * FROM policies WHERE enabled = 1 ORDER BY id ASC").all<{
      id: string;
      effect: "permit" | "forbid";
      description: string;
      caller_pattern: string;
      target_pattern: string;
      allowed_scopes_json: string | null;
      forbid_write_scopes: number;
      max_hop_depth: number | null;
    }>(),
  ]);

  return {
    domains: domainRows.results.map((r) => ({
      domain: r.domain,
      trustLevel: r.trust_level,
      minCryptoTier: r.min_crypto_tier,
      maxHopDepth: r.max_hop_depth,
      allowWriteScopes: r.allow_write_scopes === 1,
    })),
    agents: agentRows.results.map((r) => ({
      id: r.id,
      name: r.name,
      origin: r.origin,
      trustDomain: r.trust_domain,
      role: r.role,
      revocationMode: r.revocation_mode,
      active: r.active === 1,
      cachedJwksJson: r.cached_jwks_json,
      cachedCardJson: r.cached_card_json,
      discoveredAt: r.discovered_at,
    })),
    policies: policyRows.results.map((r) => ({
      id: r.id,
      effect: r.effect,
      description: r.description,
      callerPattern: r.caller_pattern,
      targetPattern: r.target_pattern,
      allowedScopes: r.allowed_scopes_json
        ? (JSON.parse(r.allowed_scopes_json) as string[])
        : undefined,
      forbidWriteScopes: r.forbid_write_scopes === 1,
      maxHopDepth: r.max_hop_depth ?? undefined,
    })),
  };
}
