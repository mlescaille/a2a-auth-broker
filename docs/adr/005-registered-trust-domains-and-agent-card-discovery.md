# ADR-005: Registered Trust Domains & Live Agent Card / JWKS Discovery

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

An inter-agent broker must answer two identity questions before minting or validating a delegation hop:
1. *Who is this agent, and what are its current public keys?*
2. *Which trust domain does it belong to, and are we willing to federate with that domain?*

Hardcoding static keys in environment variables hides key rotation and federation; conversely, open self-registration lets any attacker spin up a domain and enroll as a trusted peer.

## Decision

Combine a **D1 Trust Domain & Agent Registry** with **live A2A Agent Card (`/.well-known/agent-card.json`) and JWKS (`/.well-known/jwks.json`) discovery**:

- **Two Explicit Trust Domains:**
  - `acme.internal` — Internal high-trust org domain (`a2a-agent-orchestrator`, `a2a-agent-executor`, `min_crypto_tier: hybrid_pq`).
  - `partner-research.external` — External partner domain (`a2a-agent-researcher`, `min_crypto_tier: hybrid_pq`, read-only ceiling).
- **Enrollment & Key Pinning:**
  - Only agents whose origin matches a registered trust domain and active D1 enrollment record can obtain or receive tokens. Unenrolled ("rogue") agents are rejected with `agent_not_enrolled`.
  - The broker fetches each enrolled agent's live `/.well-known/agent-card.json` and `/.well-known/jwks.json` over HTTPS, caches keys in D1/memory with short TTL + `kid` rollover support, and strictly validates HTTPS origin pinning (SSRF-safe allowlist: broker only fetches origins registered in D1).
- **A2A Agent Card Schema:** Each agent Worker serves a real `/.well-known/agent-card.json` advertising its `id`, `trust_domain`, `capabilities` (supported actions), `auth` (`dpop`, supported PQ `algs`), and `jwks_uri`.

## Alternatives Considered

- **Static pre-shared keys in D1 only:** Rejected. Eliminates live discovery, key rotation semantics, and realistic A2A Agent Card inspection.
- **Open Dynamic Client Registration (DCR):** Rejected. Without a trust anchor or approval workflow, open DCR turns the broker into an open relay for rogue agents.

## Consequences

- **Positive:** Real cross-origin JWKS/Agent Card discovery between deployed Workers; explicit internal vs. external trust-domain boundary; clean key rotation via `kid`.
- **Negative:** Requires strict SSRF allowlisting on outbound JWKS fetches and graceful cache fallback if a peer's `/.well-known/jwks.json` temporarily glitches.
