import {
  BrokerError,
  computeJwkThumbprint,
  createServiceRoutedFetch,
  validatePublicJwkShape,
  type AgentCard,
  type EnrolledAgentRecord,
  type JwksDocument,
  type PublicJwk,
} from "@a2a-broker/core";
import type { BrokerEnv } from "./types.js";

const CACHE_TTL_MS = 60_000;
const DISCOVERY_TIMEOUT_MS = 5_000;

async function fetchWithTimeout(
  fetcher: typeof fetch,
  url: string,
  init: RequestInit = {},
  timeoutMs = DISCOVERY_TIMEOUT_MS
): Promise<Response | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetcher(url, { ...init, signal: controller.signal });
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export function getBrokerOutboundFetch(env: BrokerEnv): typeof fetch {
  return createServiceRoutedFetch([
    { origin: env.ORCHESTRATOR_ORIGIN, service: env.ORCHESTRATOR_SVC },
    { origin: env.RESEARCHER_ORIGIN, service: env.RESEARCHER_SVC },
    { origin: env.EXECUTOR_ORIGIN, service: env.EXECUTOR_SVC },
    { origin: env.CHECKPOINT_ORIGIN, service: env.CHECKPOINT_SVC },
  ]);
}

export interface DiscoveredAgentInfo {
  agent: EnrolledAgentRecord;
  card: AgentCard | null;
  jwks: JwksDocument;
  fromCache: boolean;
  discoveredAt: string;
}

/**
 * SSRF-safe live discovery (ADR-005):
 * Only fetches /.well-known/agent-card.json and /.well-known/jwks.json from
 * origins explicitly registered in the D1 agents table.
 */
export async function discoverEnrolledAgent(
  env: BrokerEnv,
  agent: EnrolledAgentRecord & {
    cachedJwksJson?: string | null;
    cachedCardJson?: string | null;
    discoveredAt?: string | null;
  },
  forceRefresh = false
): Promise<DiscoveredAgentInfo> {
  if (
    !forceRefresh &&
    agent.cachedJwksJson &&
    agent.discoveredAt &&
    Date.now() - Date.parse(agent.discoveredAt) < CACHE_TTL_MS
  ) {
    return {
      agent,
      card: agent.cachedCardJson ? (JSON.parse(agent.cachedCardJson) as AgentCard) : null,
      jwks: JSON.parse(agent.cachedJwksJson) as JwksDocument,
      fromCache: true,
      discoveredAt: agent.discoveredAt,
    };
  }

  const origin = agent.origin.replace(/\/+$/, "");
  const peerFetch = getBrokerOutboundFetch(env);
  const [cardRes, jwksRes] = await Promise.all([
    fetchWithTimeout(peerFetch, `${origin}/.well-known/agent-card.json`, {
      headers: { Accept: "application/json" },
    }),
    fetchWithTimeout(peerFetch, `${origin}/.well-known/jwks.json`, {
      headers: { Accept: "application/json" },
    }),
  ]);

  if (!jwksRes || !jwksRes.ok) {
    // Graceful fallback to last pinned keys if live peer temporarily unreachable
    if (agent.cachedJwksJson) {
      return {
        agent,
        card: agent.cachedCardJson ? (JSON.parse(agent.cachedCardJson) as AgentCard) : null,
        jwks: JSON.parse(agent.cachedJwksJson) as JwksDocument,
        fromCache: true,
        discoveredAt: agent.discoveredAt ?? new Date().toISOString(),
      };
    }
    throw new BrokerError(
      "discovery_failed",
      `Failed to fetch live JWKS from enrolled agent ${agent.name} (${origin}/.well-known/jwks.json)`,
      502
    );
  }

  let rawJwks: { keys?: unknown[] };
  try {
    rawJwks = (await jwksRes.json()) as { keys?: unknown[] };
  } catch {
    if (agent.cachedJwksJson) {
      return {
        agent,
        card: agent.cachedCardJson ? (JSON.parse(agent.cachedCardJson) as AgentCard) : null,
        jwks: JSON.parse(agent.cachedJwksJson) as JwksDocument,
        fromCache: true,
        discoveredAt: agent.discoveredAt ?? new Date().toISOString(),
      };
    }
    throw new BrokerError(
      "discovery_failed",
      `Agent ${agent.name} returned malformed JWKS JSON`,
      502
    );
  }
  const keys: PublicJwk[] = [];
  for (const k of rawJwks.keys ?? []) {
    const validated = validatePublicJwkShape(k);
    const thumb = await computeJwkThumbprint(validated);
    keys.push({ ...validated, kid: validated.kid || thumb });
  }
  if (keys.length === 0) {
    throw new BrokerError(
      "discovery_failed",
      `Agent ${agent.name} published empty JWKS`,
      502
    );
  }

  let card: AgentCard | null = null;
  if (cardRes && cardRes.ok) {
    card = (await cardRes.json()) as AgentCard;
  }

  const jwks: JwksDocument = { keys };
  const nowIso = new Date().toISOString();

  await env.DB.prepare(
    "UPDATE agents SET cached_jwks_json = ?, cached_card_json = ?, discovered_at = ? WHERE id = ?"
  )
    .bind(JSON.stringify(jwks), card ? JSON.stringify(card) : null, nowIso, agent.id)
    .run();

  return {
    agent,
    card,
    jwks,
    fromCache: false,
    discoveredAt: nowIso,
  };
}

export async function findAgentMatchingJkt(
  env: BrokerEnv,
  agents: (EnrolledAgentRecord & {
    cachedJwksJson?: string | null;
    cachedCardJson?: string | null;
    discoveredAt?: string | null;
  })[],
  jkt: string
): Promise<{ agent: EnrolledAgentRecord; jwk: PublicJwk } | null> {
  // First pass: check cached/live keys across enrolled agents
  for (const force of [false, true]) {
    for (const agent of agents) {
      if (!agent.active) continue;
      try {
        const info = await discoverEnrolledAgent(env, agent, force);
        for (const key of info.jwks.keys) {
          const thumb = await computeJwkThumbprint(key);
          if (thumb === jkt) {
            return { agent, jwk: key };
          }
        }
      } catch {
        // Ignore unreachable peer while searching other enrolled agents
      }
    }
  }
  return null;
}
