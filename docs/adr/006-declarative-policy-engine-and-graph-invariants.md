# ADR-006: Declarative TypeScript Policy Engine + Hard Graph Invariants

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

Inter-agent authorization has two fundamentally different classes of rules:
1. **Mathematical / Security Invariants** that must *never* be violated regardless of policy edits (e.g., a child token can never have wider scopes or a later `exp` than its parent, `act` chains must never cycle, `subject_token.aud` must equal the authenticated caller, and `min_crypto_tier` must never be downgraded).
2. **Organizational Graph Policies** that change over time (e.g., `Orchestrator` may delegate `docs.read` to `Partner Researcher`, `Partner Researcher` may delegate `report.summarize` to `Executor`, external domains may never receive `*.write` or `*.delete` scopes, max hop depth = 3).

## Decision

Implement a **two-stage authorization engine inside the Broker Worker**:

1. **Stage 1 — Non-Bypassable Programmatic Invariants (TypeScript):** Runs first on every exchange. Fails closed on signature/DPoP mismatch, `aud != caller`, scope widening (`scope_widening_denied`), expiry extension (`expiry_widening_denied`), cycle in `act` (`delegation_cycle_denied`), hop depth overflow (`max_depth_exceeded`), or crypto downgrade (`crypto_downgrade_denied`).
2. **Stage 2 — Declarative Graph Policy Rules (D1 JSON rules, default-deny, explicit-forbid wins):** Evaluates `(caller, target, caller_domain, target_domain, user_sub, requested_scopes, hop_depth, crypto_alg)` and returns an **OpenID AuthZEN 1.0–compatible evaluation response** with full explainability (`invariants_checked`, `matched_permits`, `matched_forbids`, `reason`).

## Alternatives Considered

- **Embedded `@cedar-policy/cedar-wasm` in the Broker Worker:** Strong IAM brand recognition (used in `agent-town`), *but* adds ~2–3 MB uncompressed WASM payload + Workers bundler fragility and extra complexity for a live portfolio showcase where visitors should be able to inspect every rule cleanly.
- **Separate AuthZEN PDP Worker (via Service Bindings):** Clean PEP/PDP split, but adds a 5th Worker to deploy and an internal trust hop without improving the A2A security story.

## Consequences

- **Positive:** Sub-millisecond policy evaluation (<1 ms), tiny Worker bundle, zero WASM cold-start issues, guaranteed separation between unbreakable invariants and configurable graph policies, and crystal-clear AuthZEN decision traces in the UI.
- **Negative:** Uses a custom declarative JSON rule schema rather than standard Cedar syntax (AuthZEN output contract makes swapping in a Cedar PDP later straightforward).
