# ADR-009: Composing A2A Token Exchange with Terminal `agent-license` Mandate Checkpoints

- **Status:** Accepted
- **Date:** 2026-12-12
- **Related Repo:** `mlescaille/agent-town` (`agent-license`, `spec/LICENSE-FORMAT.md`)

## Context

In [ADR-001](001-dedicated-a2a-auth-broker.md), we separated **agent-to-agent (A2A) authentication** (`a2a-auth-broker`) from **agent-to-tool mandate enforcement** (`agent-license`). Once `a2a-auth-broker` proves that `Orchestrator → Partner Researcher → Executor` completed a valid, audience-scoped, sender-constrained delegation chain for `user:alice`, one critical boundary remains: **when `Executor` actually invokes a terminal tool**, how do we verify *why* the agent is making that specific tool call, enforce user mandate semantics (`direct_request`, `user_goal`, `agent_initiated`), enforce per-license call budgets, and prevent the agent from grading its own homework?

## Decision

Compose `a2a-auth-broker` with `agent-license` via a **cryptographic bridge** (`POST /v1/licenses/bridge`) and a **5th isolated Cloudflare Worker (`a2a-tool-checkpoint`)** running strictly outside `Executor`:

1. **A2A → `agent-license` Bridge (`POST /v1/licenses/bridge`):**
   - After `Executor` verifies the incoming Hop-2 A2A token (hybrid PQ signature, DPoP `cnf.jkt`, synchronous `/oauth/introspect`), `Executor` presents the Hop-2 `a2a_token` + a fresh DPoP proof to `a2a-broker`.
   - `a2a-broker` verifies `a2a.aud == executor`, checks revocation in `BrokerCoordinatorDO`, enforces that requested `urn:agent-license:tool` actions are a strict subset of the A2A token's granted scopes, and mints a spec-compliant **`agent-license+jwt`** signed with **`MLDSA65-Ed25519`**.
   - The bridged license preserves the exact `txn`, `sub`, `exp` ceiling, and nested RFC 8693 `act` chain (`[orchestrator → researcher → executor]`), binding `a2a_parent_jti` and `req_hash`.

2. **5th Isolated Worker — External Checkpoint PEP (`a2a-tool-checkpoint`):**
   - Runs in its own Cloudflare Worker isolate (`https://a2a-tool-checkpoint.thebes-labs.workers.dev`), serving `POST /v1/invoke`, `GET /.well-known/authzen-configuration`, and `POST /access/v1/evaluation` (OpenID AuthZEN 1.0).
   - `Executor` signs a fresh short-lived **`agent-justification+jwt`** (`why`, `basis`, `goal`, `license_jti`, `txn`, `req_hash`, `action`, `location`) with its own isolated `PQH-SEED` key and calls `POST /v1/invoke` with `Agent-License` and `Agent-Justification` headers.
   - `a2a-tool-checkpoint` executes all 7 structural checks from `agent-town/spec/LICENSE-FORMAT.md` Section 9:
     1. `Agent-License` hybrid PQ signature, `typ`, issuer, checkpoint audience, `act` chain, and `txn` revocation check via `BrokerCoordinatorDO`.
     2. `Agent-Justification` hybrid PQ signature under `Executor`'s discovered JWKS and exact binding to `license_jti`, `txn`, `req_hash`, `action`, `location`, and `why` length (12–500 chars).
     3. Atomic single-use `justification.jti` replay protection in `BrokerCoordinatorDO`.
     4. Mandate basis & goal rules (`direct_request` → `user_request`, `user_goal` → `user_goal` + exact goal, `agent_initiated` → `agent` + read-only ceiling + `max_calls <= 5`).
     5. Scope & exact-match verification.
     6. Optional `user_request` JWS `req_hash` recomputation.
     7. Atomic `budget.max_calls` accounting in `BrokerCoordinatorDO` (solving `agent-town`'s in-memory budget limitation from its `ROADMAP.md`!).
   - Evaluates the exact OpenID AuthZEN 1.0 mandate rules from `agent-town/policies/mandates.cedar` (`permit-bound-call`, `forbid-agent-initiated-writes`, `forbid-direct-request-inexact`) and appends `checkpoint_allow` / `checkpoint_deny` directly into the Broker's hash-chained D1 audit log before invoking the terminal tool.

## Alternatives Considered

- **Embed mandate checks inside `Executor`:** Rejected. Violates `agent-license`'s foundational principle (*"checked outside the agent"*) — a compromised `Executor` could bypass its own mandate or budget checks.
- **Keep `agent-license` classical Ed25519-only:** Rejected. Would create a quantum-vulnerable seam at the terminal tool boundary; upgrading `agent-license+jwt` and `agent-justification+jwt` to `MLDSA65-Ed25519` keeps the entire 5-Worker pipeline end-to-end post-quantum.

## Consequences

- **Positive:** Resolves three items from `agent-town/ROADMAP.md` in production (persistent distributed call budgets via SQLite DO, instant `txn` cascade revocation before `exp`, and post-quantum hybrid signatures), while proving real-world composition between A2A brokering and terminal tool checkpoints.
- **Negative:** Adds one bridge round-trip and one external checkpoint hop (~30–60 ms on Cloudflare Service Bindings) at the terminal tool boundary.
