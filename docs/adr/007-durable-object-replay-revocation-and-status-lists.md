# ADR-007: Durable Object Replay Cache, Cascade Revocation & Token Status Lists

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

On a globally distributed edge platform like Cloudflare Workers, **eventual consistency breaks security primitives**:
- Using Cloudflare KV or read-replicated SQL for a DPoP `jti` replay cache allows an attacker to replay the same DPoP proof simultaneously at two edge PoPs before replication converges (TOCTOU race).
- When a user or SOC operator detects a prompt-injected agent mid-chain, waiting 60 seconds for token expiry is too slow — revoking a single token is also insufficient if the compromised agent already exchanged it for child tokens.

## Decision

Use a strongly consistent, SQLite-backed **Cloudflare Durable Object (`BrokerCoordinatorDO`)** as the linearizable security state authority, paired with **two complementary revocation verification paths**:

1. **Atomic Single-Use DPoP `jti` Replay Cache:** Every DPoP proof `jti` is recorded atomically in `BrokerCoordinatorDO` (keyed by `jti` with alarm-driven TTL pruning). A second presentation from any global PoP is guaranteed to fail with `dpop_replay_detected`.
2. **Transaction-Wide (`txn`) Cascade Revocation:** `POST /oauth/revoke` accepts either a `jti` (revokes that token + all descendants sharing its lineage) or a `txn` (immediately revokes **every token in the entire delegation tree**).
3. **Dual Verification Modes for Peer Agents (explicit latency vs. freshness trade-off):**
   - **Signed OAuth Token Status List (`GET /statuslist`, `draft-ietf-oauth-status-list`):** Compact deflate-compressed bitstring JWT signed with `MLDSA65-Ed25519` (cached briefly by peer agents; used by `Partner Researcher` for low-latency local verification).
   - **Synchronous Introspection (`POST /oauth/introspect`):** Real-time check directly against `BrokerCoordinatorDO` (used by high-privilege `Executor` for zero-window instant kill-switch enforcement).

## Alternatives Considered

- **Short TTLs only (e.g., 30 s, no revocation):** Rejected. Cannot support mid-chain kill switch and leaves an unacceptable blast radius for high-privilege actions.
- **Introspection-only (no Status List):** Forces every low-privilege read peer to call the broker synchronously on every request. Supporting *both* contrasts the exact latency/freshness trade-off live.
- **Cloudflare KV for replay & revocation:** Rejected due to eventual consistency across edge PoPs.

## Consequences

- **Positive:** Eliminates cross-PoP DPoP replay races; instant `txn` cascade revocation across multi-hop chains; demonstrates real-world Status List vs. Introspection tiering.
- **Negative:** A single Durable Object per realm serializes writes (scales to thousands of req/s; for hyperscale production, `jti` shards by `hash(jti) % N` and `txn` shards by `txn` ID).
