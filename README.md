# `a2a-auth-broker`

[![CI](https://github.com/mlescaille/a2a-auth-broker/actions/workflows/ci.yml/badge.svg)](https://github.com/mlescaille/a2a-auth-broker/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**A post-quantum inter-agent (A2A) authorization broker across 5 isolated Cloudflare Workers that enforces per-hop RFC 8693 delegation, sender-constrained DPoP, cascade revocation, and an external `agent-license` tool checkpoint.**

- **Live Web Console (no setup):** https://a2a-broker.thebes-labs.workers.dev/
- **Write-up:** https://www.mlescaille.com/writing/a2a-auth-broker/
- **Architecture Decision Records (9 ADRs):** [docs/adr/README.md](docs/adr/README.md)
- **Companion Tool-Checkpoint Prototype:** [mlescaille/agent-town](https://github.com/mlescaille/agent-town)

![a2a-auth-broker console verifying a live 3-hop hybrid post-quantum delegation chain](docs/screenshot.png)

---

## Try It in Two Minutes

1. Open the live console at https://a2a-broker.thebes-labs.workers.dev/.
2. Confirm the **5/5 Workers Online** topology across `a2a-broker`, `Orchestrator`, `Partner Researcher`, `Executor`, and `Tool Checkpoint`.
3. Click **Run Live End-to-End Chain** to execute a real 3-hop `MLDSA65-Ed25519` delegation flow across internal and external trust domains, inspect decoded RFC 8693 `act` chains and header byte budgets (~14.2 KB combined), and test the live **Revoke txn** cascade kill switch.
4. Switch to the **[Attack Lab](https://a2a-broker.thebes-labs.workers.dev/#attacks)** tab and run all **9 live attacks** (confused deputy, stolen token + rogue key, atomic DPoP replay, scope widening, delegation cycle, mid-chain revocation, PQ strip/downgrade, authority-basis lie, and `agent_initiated` write/budget abuse).
5. Open **[Audit Log](https://a2a-broker.thebes-labs.workers.dev/#audit)** and click **Verify Chain** to replay the SHA-256 hash chain and verify the hybrid post-quantum checkpoint signature.

### Verify Live from Your Terminal (`curl`)

```bash
# 1. Inspect OAuth / post-quantum discovery metadata
curl -s https://a2a-broker.thebes-labs.workers.dev/.well-known/openid-configuration | jq

# 2. Replay the live SHA-256 audit hash chain and verify its MLDSA65-Ed25519 checkpoint
curl -s https://a2a-broker.thebes-labs.workers.dev/api/audit/verify | jq

# 3. Fire a live confused-deputy attack across deployed Workers (expected: blocked=true, 403 audience_mismatch)
curl -s -X POST https://a2a-broker.thebes-labs.workers.dev/api/lab/attack \
  -H "Content-Type: application/json" \
  -d '{"scenario":"confused_deputy"}' | jq '{scenario, blocked, http_status, observed_code}'
```

---

## Architecture (5 Isolated Cloudflare Workers)

```mermaid
flowchart LR
    U["User / Web Console"] -->|"1. Root Grant"| B["a2a-broker\n(Worker + SQLite DO + D1 + UI)"]
    U -->|"2. Start Task"| O["a2a-agent-orchestrator\n(acme.internal)"]
    O -->|"3. RFC 8693 Exchange + PQ DPoP"| B
    B -->|"4. Token aud=researcher, cnf=O"| O
    O -->|"5. A2A Call + PQ DPoP"| R["a2a-agent-researcher\n(partner-research.external)"]
    R -->|"6. RFC 8693 Exchange + PQ DPoP"| B
    B -->|"7. Attenuated Token aud=executor, cnf=R"| R
    R -->|"8. A2A Call + PQ DPoP"| E["a2a-agent-executor\n(acme.internal)"]
    E -->|"9. License Bridge"| B
    E -->|"10. agent-license + AuthZEN"| C["a2a-tool-checkpoint\n(5th Worker)"]
    R -.->|"Local Signed Token Status List"| B
    E -.->|"Synchronous /oauth/introspect"| B
```

### Enforced Security Properties
- **Hybrid Post-Quantum by Default (`MLDSA65-Ed25519`):** Access tokens, DPoP proofs, Token Status Lists, `agent-license` credentials, and audit checkpoints are signed with both NIST FIPS 204 ML-DSA-65 and Ed25519 (`ADR-003`). Verification fails closed if either half is invalid, paired with Cloudflare Edge TLS 1.3 `X25519MLKEM768` in transit.
- **Per-Hop Audience Scoping & Monotonic Attenuation:** Every hop exchanges its token at `POST /oauth/token` (RFC 8693), binding `aud` to one peer, chaining `act`, preserving `txn`, and enforcing strict subset scopes, expiry ceiling, max depth, and zero cycles (`ADR-002`, `ADR-006`).
- **Sender-Constraining (RFC 9449 DPoP):** Tokens bind `cnf.jkt` to the caller's public key thumbprint; each call carries a single-use `DPoP` proof (`htm`, `htu`, `ath`, `jti`) checked atomically in `BrokerCoordinatorDO` (`ADR-004`, `ADR-007`).
- **Tiered Revocation + Cascade `txn` Kill Switch:** `Partner Researcher` checks revocation locally via the signed OAuth Token Status List (`GET /statuslist`), while privileged `Executor` calls `POST /oauth/introspect` synchronously (`ADR-007`).
- **External Terminal Checkpoint (`a2a-tool-checkpoint`):** The 5th Worker verifies `agent-license+jwt`, `agent-justification+jwt`, atomic DO call budgets, and OpenID AuthZEN 1.0 license policy strictly outside the calling agent (`ADR-009`).
- **Tamper-Evident Hash-Chained Audit Log:** Sequenced atomically in `BrokerCoordinatorDO`, persisted to D1 with `MLDSA65-Ed25519`-signed checkpoints, and verifiable live via `GET /api/audit/verify` (`ADR-008`).

---

## Design Tradeoffs & What I Would Change at Scale

- **Dedicated 5-Worker broker + external checkpoint over prompt-level agent guardrails:** Policy, delegation attenuation, and terminal tool authorization are enforced strictly outside the model runtime across separate Workers with isolated signing keys. A compromised or misbehaving agent cannot mint tokens, forge `act` chains, or widen its own scope.
- **Hybrid `MLDSA65-Ed25519` by default over classical EdDSA:** Hybrid signatures add ~12.3 KB of HTTP header overhead per hop (~14.2 KB combined inline, or ~10.7 KB with `kid_jku`) compared to ~1.9 KB for EdDSA, staying inside Cloudflare's 16 KB per-header / 32 KB total header limit while protecting against both classical bugs and harvest-now-decrypt-later threats.
- **Tiered revocation (Status List vs. synchronous introspection) over a single uniform mode:** Low-privilege hops avoid broker round-trips by checking the signed compressed Status List locally, while high-privilege execution accepts one synchronous Durable Object lookup for a zero-millisecond revocation window.
- **Fail-closed discovery with bounded timeouts and cached key fallback:** Outbound `/.well-known/jwks.json` discovery runs only against enrolled origins with a 5-second timeout and falls back to pinned cached keys on transient peer errors, while malformed JSON inputs return `HTTP 400 invalid_request`.
- **What I would change at scale:** Shard `BrokerCoordinatorDO` by tenant or `txn` hash prefix so atomic replay, budget, and revocation checks scale horizontally past a single DO's throughput ceiling; switch default cross-worker DPoP headers to `kid_jku` to save ~3.5 KB per hop; move private seeds into Cloud HSM / KMS with automated JWKS rotation; and stream D1 audit rows into append-only WORM storage with periodic externally witnessed Merkle roots.

---

## Measured Live Edge Wire Budgets (Cloudflare Workers: 16 KB/header, 32 KB total)

| Profile | `Authorization: DPoP` | `DPoP` (`inline_jwk`) | `DPoP` (`kid_jku`) | Combined (`inline_jwk`) |
| :--- | ---: | ---: | ---: | ---: |
| **`MLDSA65-Ed25519` (Default)** | **5,682 B** | **8,525 B** | **4,993 B** | **14,207 B** |
| `ML-DSA-65` (Pure FIPS 204) | 5,586 B | 8,333 B | 4,897 B | 13,919 B |
| `EdDSA` (Classical) | 1,255 B | 602 B | 566 B | 1,857 B |

---

## Architectural Decision Records

Every design decision is documented under [`docs/adr/`](docs/adr/README.md) and readable inside the live Web Console:

- [ADR-001: Dedicated A2A Auth Broker vs. Agent-to-Tool Checkpoints](docs/adr/001-dedicated-a2a-auth-broker.md)
- [ADR-002: RFC 8693 Token Exchange & Per-Hop Audience Scoping](docs/adr/002-rfc8693-token-exchange-and-audience-scoping.md)
- [ADR-003: Hybrid Post-Quantum Signatures by Default (`MLDSA65-Ed25519`)](docs/adr/003-hybrid-post-quantum-mldsa65-ed25519.md)
- [ADR-004: Sender-Constraining via RFC 9449 DPoP](docs/adr/004-sender-constraining-rfc9449-dpop.md)
- [ADR-005: Registered Trust Domains & Live Agent Card / JWKS Discovery](docs/adr/005-registered-trust-domains-and-agent-card-discovery.md)
- [ADR-006: Declarative TypeScript Policy Engine + Hard Graph Invariants](docs/adr/006-declarative-policy-engine-and-graph-invariants.md)
- [ADR-007: Durable Object Replay Cache, Cascade Revocation & Token Status Lists](docs/adr/007-durable-object-replay-revocation-and-status-lists.md)
- [ADR-008: Multi-Worker Deployment Topology & Hash-Chained D1 Audit Log](docs/adr/008-multi-worker-topology-and-hash-chained-audit-log.md)
- [ADR-009: Composing A2A Token Exchange with Terminal `agent-license` Checkpoints](docs/adr/009-agent-license-terminal-checkpoint-composition.md)

---

## Local Quickstart & Deployment

```bash
npm install
npm run build:adrs
npm test
npm run typecheck
```

Generate isolated per-Worker PQ seeds and deploy all 5 Workers:

```bash
npm run keys:bootstrap
npm run deploy:all
```

### Live Endpoints (`*.thebes-labs.workers.dev`)

- **Web Console, Live Chain, 9-Scenario Attack Lab, PQ Benchmark & ADR Explorer:** https://a2a-broker.thebes-labs.workers.dev/
- **Orchestrator (`acme.internal`):** https://a2a-agent-orchestrator.thebes-labs.workers.dev/.well-known/agent-card.json
- **Partner Researcher (`partner-research.external`):** https://a2a-agent-researcher.thebes-labs.workers.dev/.well-known/agent-card.json
- **Executor (`acme.internal`):** https://a2a-agent-executor.thebes-labs.workers.dev/.well-known/agent-card.json
- **Tool Checkpoint (`agent-license/v1+pq` + OpenID AuthZEN 1.0):** https://a2a-tool-checkpoint.thebes-labs.workers.dev/.well-known/authzen-configuration
- **Core Broker APIs:** `/.well-known/openid-configuration`, `/.well-known/jwks.json`, `/statuslist`, `POST /oauth/token`, `POST /oauth/introspect`, `POST /oauth/revoke`, `GET /api/audit/verify`
