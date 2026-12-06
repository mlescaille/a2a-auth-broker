# ADR-002: RFC 8693 Token Exchange & Per-Hop Audience Scoping

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

In a multi-hop agent graph (`User → Orchestrator → Partner Researcher → Executor`), naive systems forward the user's (or Orchestrator's) bearer token down the chain. That creates a severe **confused deputy** vulnerability: a compromised or prompt-injected Partner Researcher holding a broadly scoped token can replay it directly against any other agent or API accepting that audience.

We need a delegation mechanism that:
1. Guarantees **every token is valid for exactly one target peer (`aud`)**.
2. Preserves full **provenance** of both the originating user (`sub`) and every intermediate agent (`act` chain).
3. Enforces **strict one-way attenuation** (narrower scopes, shorter expiry, bounded hop depth) at every hop.

## Decision

Implement **OAuth 2.0 Token Exchange (RFC 8693)** at `POST /oauth/token` (`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`), paired with **RFC 9396 Rich Authorization Requests (`authorization_details`)** for structured scopes.

Every exchanged token carries:
- `sub`: Originating human/workload subject (e.g., `user:alice`).
- `aud`: Single target agent URI (e.g., `https://a2a-agent-researcher.<subd>.workers.dev`).
- `act`: Nested RFC 8693 actor claim recording the full call path (`{ "sub": "<caller>", "act": <parent.act> }`).
- `txn`: Immutable transaction correlation ID copied from the root grant across the entire delegation tree.
- `parent_jti`: `jti` of the `subject_token` that was exchanged (forms a verifiable DAG).
- `hop`: Monotonically incrementing integer (`1, 2, ...`, hard-capped by policy).
- `authorization_details`: Narrowed subset of actions & resource patterns (RFC 9396 shape).
- `cnf`: Key thumbprint (`jkt`) binding the token to the **calling** agent's public key (ADR-004).
- `status`: Index into the broker's signed OAuth Token Status List (ADR-007).

## Alternatives Considered

- **Shared Bearer Token Forwarding:** Rejected. Trivially enables confused-deputy lateral movement; target agents cannot distinguish which peer called them or limit intermediate privileges.
- **Offline Capability Attenuation (Macaroons / Biscuits):** Rejected as primary mechanism. Offline attenuation avoids a broker round-trip per hop, *but* sacrifices: (1) centralized cross-domain graph policy enforcement before a call is attempted, (2) immediate broker-visible audit telemetry of attempted escalations, and (3) per-hop audience re-binding with sender-constrained PoP keys.

## Consequences

- **Positive:** Eliminates cross-peer token forwarding; gives the broker full graph observability and policy control on every hop; directly aligned with RFC 8693 / RFC 9396.
- **Negative:** Adds one Broker round-trip per inter-agent hop (~15–40 ms on Cloudflare's global edge network, measured and shown live in the console).
