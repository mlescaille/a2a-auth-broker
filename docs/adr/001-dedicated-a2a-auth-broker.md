# ADR-001: Dedicated A2A Auth Broker vs. Agent-to-Tool Mandate Checkpoints

- **Status:** Accepted
- **Date:** 2026-12-04
- **Related Repo:** `mlescaille/agent-town` (`agent-license`)

## Context

An existing prototype (`mlescaille/agent-town` / `agent-license`) solves **agent-to-tool authorization**: a user signs a mandate (`direct_request`, `user_goal`, or `agent_initiated`), a local issuer mints a license (`agent-license+jwt`), and an out-of-process HTTP Checkpoint validates the license + per-call justification against a Cedar/AuthZEN PDP before forwarding to a tool API.

Once autonomous agents call **other agents across trust boundaries** (Agent A → Agent B → Agent C), the threat model changes materially:

1. `agent-license` hardcodes a single logical audience (`https://checkpoint.agent-license.example`) and a single trust domain (`agent-license.example`).
2. Its attenuation endpoint (`POST /v1/licenses/attenuate`) validates the parent JWS but does not authenticate the calling agent or bind the child token to the caller's proof-of-possession key.
3. Its local prototype assumes shared filesystem keys on `127.0.0.1`, in-memory budgets, and unauthenticated internal hops.

Retrofitting inter-agent token brokering, cross-domain federation, and sender-constrained PoP into `agent-town` would break its v1 spec (`spec/LICENSE-FORMAT.md`) and conflate two distinct architectural layers.

## Decision

Create **`a2a-auth-broker`** as a standalone, clean-slate repository dedicated strictly to **Inter-Agent (A2A) Authentication, Token Exchange, and Delegation Brokering**, leaving `agent-town` focused on **Agent-to-Tool / MCP Mandate Enforcement**.

The two architectures **compose cleanly**:
- **`a2a-auth-broker`** governs *agent-to-agent* hops: mutual identity verification, per-hop audience scoping, sender-constraining, cross-domain delegation policy, and cascade revocation.
- **`agent-license`** governs the *terminal tool/MCP boundary*: verifying a user mandate and per-call justification before executing a tool.

## Alternatives Considered

- **Evolve `agent-town` into a v2 monolith:** Rejected. Forces breaking changes to `spec/LICENSE-FORMAT.md`, couples a localhost prototype's assumptions to a production multi-Worker edge deployment, and weakens the clarity of both repositories.
- **Import `@agentlicense/core` as a workspace dependency:** Rejected. `@agentlicense/core` is unpublished, uses classical Ed25519-only JWS helpers, and hardcodes `urn:agent-license:tool` types and single-audience validation rules.

## Consequences

- **Positive:** Sharp separation of concerns; zero legacy constraints when designing post-quantum cryptography, RFC 8693, and edge Workers deployment from scratch.
- **Negative:** Minor duplication of generic canonical-JSON and JWT utility code, which is small (<250 LOC) and tailored to hybrid PQC anyway.
