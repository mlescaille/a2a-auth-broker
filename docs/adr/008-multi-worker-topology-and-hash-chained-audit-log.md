# ADR-008: 4-Worker Deployment Topology & Hash-Chained D1 Audit Log

- **Status:** Accepted
- **Date:** 2026-12-04
- **Extended by:** [ADR-009](009-agent-license-terminal-checkpoint-composition.md) (adds the 5th Worker, `a2a-tool-checkpoint`, for external terminal mandate enforcement)

## Context

Many multi-agent auth demos simulate all agents inside a single process sharing memory and keys — making cross-origin discovery, key isolation, and real network attacks purely theatrical. Conversely, keeping 4–5 Docker containers always-on carries recurring cost and ops overhead.

We also want every mint, exchange, policy deny, replay catch, downgrade attempt, and revocation to be **cryptographically tamper-evident** and verifiable by any visitor in the browser.

## Decision

1. **Deploy 4 Separate Cloudflare Workers** on `*.workers.dev` (all peer URLs injected via Wrangler vars so custom domains attach with zero code changes):
   - `a2a-broker` — Broker API + `BrokerCoordinatorDO` + D1 (`audit_events`, `audit_checkpoints`, `agents`, `trust_domains`, `policies`) + bundled Web Console & ADR Viewer via Workers Static Assets.
   - `a2a-agent-orchestrator` (`acme.internal`) — Isolated `MLDSA65-Ed25519` private key in Worker Secrets; initiates flows and calls Partner Researcher or Executor.
   - `a2a-agent-researcher` (`partner-research.external`) — Isolated key; verifies incoming DPoP + Status List; exchanges tokens to call Executor.
   - `a2a-agent-executor` (`acme.internal`) — Isolated key; enforces strict `hybrid_pq` + DPoP + synchronous introspection before executing privileged actions.
2. **Hash-Chained D1 Audit Log + Signed Checkpoints:**
   - Every security event is canonicalized and chained via `BrokerCoordinatorDO` (strict monotonic sequence `seq`):
     `entry_hash = SHA-256(prev_hash || canonical_json(event_without_hash))`
   - After every event, the broker signs an audit checkpoint (`seq`, `head_hash`, `timestamp`) with its `MLDSA65-Ed25519` key.
   - `GET /api/audit/verify` and the Web Console's Audit Verifier replay the hash chain and verify the hybrid PQ checkpoint signature live.

### Same-Account `*.workers.dev` Transport Constraint (Cloudflare Error 1042)

During live deployment to `*.thebes-labs.workers.dev`, public `fetch()` subrequests between two Workers sharing the same Cloudflare `workers.dev` account hit Cloudflare's same-zone subrequest restriction (**Error 1042**), even though every Worker's `/.well-known/jwks.json` and `/.well-known/agent-card.json` is publicly reachable over HTTPS (`X25519MLKEM768`).

To resolve this cleanly without collapsing Worker isolation, each Worker declares **Cloudflare Service Bindings** (`BROKER_SVC`, `ORCHESTRATOR_SVC`, `RESEARCHER_SVC`, `EXECUTOR_SVC`) routed through `createServiceRoutedFetch()`. This keeps all 4 Workers in strictly separate isolates with isolated `PQH-SEED` secrets, preserves the exact canonical `https://<peer>.workers.dev/...` URL on every `Request` so **RFC 9449 DPoP `htu`** verification still matches byte-for-byte, and automatically falls back to standard public HTTPS `fetch()` whenever external/custom-domain peers are added.

### Explicit Threat-Model Honesty

Because the broker holds the checkpoint signing key, a compromised broker with D1 write access could rewrite history from genesis *unless* an external witness pins an older signed checkpoint. External transparency-log witnessing is the clear next production hardening step.

## Alternatives Considered

- **Single Worker with path-based routing (`/broker`, `/agent-a`, `/agent-b`):** Rejected. All private keys share one isolate and one secret store, undermining real key isolation and cross-origin HTTPS/TLS discovery.
- **Full RFC 9162 Merkle Tree in D1:** Considered (used in `agent-town`); a linear SHA-256 hash chain + hybrid-PQ signed checkpoints provides equivalent tamper-evidence for full-log replay with much simpler SQL storage in D1.

## Consequences

- **Positive:** Real key isolation across 4 Workers, real cross-origin `X25519MLKEM768` HTTPS hops, zero-ops always-on hosting, and verifiable cryptographic auditability.
- **Negative:** Requires deploying 4 Wrangler configs (automated via `npm run deploy:all` and `npm run keys:bootstrap`).
