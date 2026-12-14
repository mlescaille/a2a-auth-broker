# `a2a-auth-broker`

**Post-Quantum Inter-Agent (A2A) Auth Broker** deployed across 4 isolated Cloudflare Workers with **RFC 8693 Token Exchange**, **RFC 9449 DPoP**, **Hybrid FIPS 204 ML-DSA-65 + Ed25519 signatures by default**, **Durable Object atomic replay & cascade revocation**, **OAuth Token Status Lists**, and a **hash-chained tamper-evident D1 audit log**.

> Built as a standalone reference architecture and live interactive showcase. For the companion agent-to-tool / MCP mandate checkpoint prototype, see [mlescaille/agent-town](https://github.com/mlescaille/agent-town) (contrasted in [ADR-001](docs/adr/001-dedicated-a2a-auth-broker.md)).

---

## Architecture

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
    R -.->|"Local Signed Token Status List"| B
    E -.->|"Synchronous /oauth/introspect"| B
```

### Security Properties
- **Hybrid Post-Quantum by Default (`MLDSA65-Ed25519`):** Every access token, DPoP proof, OAuth Token Status List, and audit checkpoint is signed with **both NIST FIPS 204 ML-DSA-65 and Ed25519** over a domain-separated input (`ADR-003`). Fail-closed verification rejects any token if *either* half is invalid, paired with Cloudflare Edge **TLS 1.3 `X25519MLKEM768`** in transit.
- **Per-Hop Audience Scoping & Monotonic Attenuation:** Every hop exchanges its token at `POST /oauth/token` (RFC 8693), binding `aud` to a single target peer, chaining `act`, preserving `txn`, and enforcing strict subset scopes, expiry ceiling, max depth, and zero cycles (`ADR-002`, `ADR-006`).
- **Sender-Constraining (RFC 9449 DPoP):** Tokens bind `cnf.jkt` to the caller's public key thumbprint; every request carries a single-use `DPoP` proof (`htm`, `htu`, `ath`, `jti`) checked atomically in `BrokerCoordinatorDO` (`ADR-004`, `ADR-007`).
- **Registered Trust Domains + Live Agent Card Discovery:** Internal (`acme.internal`) vs. external (`partner-research.external`) trust domains with SSRF-safe live `/.well-known/agent-card.json` & `/.well-known/jwks.json` discovery (`ADR-005`).
- **Tiered Revocation + Cascade `txn` Kill Switch:** `Partner Researcher` verifies revocation locally via the signed **OAuth Token Status List** (`GET /statuslist`), while high-privilege `Executor` calls **`POST /oauth/introspect`** synchronously (`ADR-007`).
- **Tamper-Evident Hash-Chained Audit Log:** Linearized sequence in `BrokerCoordinatorDO`, persisted to D1 with `MLDSA65-Ed25519`-signed checkpoints and live verification via `GET /api/audit/verify` (`ADR-008`).

---

## Architectural Decision Records

Every engineering decision and trade-off is documented under [`docs/adr/`](docs/adr/README.md) and rendered live in the deployed Web Console:

- [ADR-001: Dedicated A2A Auth Broker vs. Agent-to-Tool Mandate Checkpoints](docs/adr/001-dedicated-a2a-auth-broker.md)
- [ADR-002: RFC 8693 Token Exchange & Per-Hop Audience Scoping](docs/adr/002-rfc8693-token-exchange-and-audience-scoping.md)
- [ADR-003: Hybrid Post-Quantum Signatures by Default (`MLDSA65-Ed25519`)](docs/adr/003-hybrid-post-quantum-mldsa65-ed25519.md)
- [ADR-004: Sender-Constraining via RFC 9449 DPoP](docs/adr/004-sender-constraining-rfc9449-dpop.md)
- [ADR-005: Registered Trust Domains & Live Agent Card / JWKS Discovery](docs/adr/005-registered-trust-domains-and-agent-card-discovery.md)
- [ADR-006: Declarative TypeScript Policy Engine + Hard Graph Invariants](docs/adr/006-declarative-policy-engine-and-graph-invariants.md)
- [ADR-007: Durable Object Replay Cache, Cascade Revocation & Token Status Lists](docs/adr/007-durable-object-replay-revocation-and-status-lists.md)
- [ADR-008: 4-Worker Deployment Topology & Hash-Chained D1 Audit Log](docs/adr/008-multi-worker-topology-and-hash-chained-audit-log.md)
- [ADR-009: Composing A2A Token Exchange with Terminal `agent-license` Mandate Checkpoints](docs/adr/009-agent-license-terminal-checkpoint-composition.md)

---

## Quickstart

```bash
npm install
npm run build:adrs
npm test
npm run typecheck
```

### Generate Isolated Worker Keys & Deploy All 4 Workers

```bash
npm run keys:bootstrap
npm run deploy:all
```

### Live Deployment (`*.thebes-labs.workers.dev`)

- **Web Console, Live 3-Hop Chain, 7-Scenario Attack Lab, PQ Benchmark & ADR Explorer:** https://a2a-broker.thebes-labs.workers.dev/
- **Orchestrator (`acme.internal`):** https://a2a-agent-orchestrator.thebes-labs.workers.dev/.well-known/agent-card.json
- **Partner Researcher (`partner-research.external`):** https://a2a-agent-researcher.thebes-labs.workers.dev/.well-known/agent-card.json
- **Executor (`acme.internal`):** https://a2a-agent-executor.thebes-labs.workers.dev/.well-known/agent-card.json
- **Tool Checkpoint (`agent-license/v1+pq` + OpenID AuthZEN 1.0):** https://a2a-tool-checkpoint.thebes-labs.workers.dev/.well-known/authzen-configuration

#### Core Broker Endpoints
- OAuth Discovery: `GET https://a2a-broker.thebes-labs.workers.dev/.well-known/openid-configuration`
- Broker Hybrid PQ JWKS: `GET https://a2a-broker.thebes-labs.workers.dev/.well-known/jwks.json`
- Signed OAuth Token Status List: `GET https://a2a-broker.thebes-labs.workers.dev/statuslist`
- RFC 8693 Token Exchange: `POST https://a2a-broker.thebes-labs.workers.dev/oauth/token`
- Introspection & Cascade Revocation: `POST /oauth/introspect`, `POST /oauth/revoke`
- Audit Chain Verification: `GET https://a2a-broker.thebes-labs.workers.dev/api/audit/verify`

#### Measured Live Edge Wire Budgets (Cloudflare Workers: 16 KB/header, 32 KB total)

| Profile | `Authorization: DPoP` | `DPoP` (`inline_jwk`) | `DPoP` (`kid_jku`) | Combined (`inline_jwk`) |
| :--- | ---: | ---: | ---: | ---: |
| **`MLDSA65-Ed25519` (Default)** | **5,682 B** | **8,525 B** | **4,993 B** | **14,207 B** |
| `ML-DSA-65` (Pure FIPS 204) | 5,586 B | 8,333 B | 4,897 B | 13,919 B |
| `EdDSA` (Classical) | 1,255 B | 602 B | 566 B | 1,857 B |
