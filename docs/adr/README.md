# Architectural Decision Records (`a2a-auth-broker`)

Every major cryptographic, protocol, policy, and deployment decision in `a2a-auth-broker` is documented below. These Markdown files are the single source of truth and are compiled into the deployed Web Console via `npm run build:adrs`.

| ADR | Title | Status |
| :--- | :--- | :--- |
| [ADR-001](001-dedicated-a2a-auth-broker.md) | Dedicated A2A Auth Broker vs. Agent-to-Tool Mandate Checkpoints (`agent-license`) | Accepted |
| [ADR-002](002-rfc8693-token-exchange-and-audience-scoping.md) | RFC 8693 Token Exchange & Per-Hop Audience Scoping vs. Shared Bearer / Offline Macaroons | Accepted |
| [ADR-003](003-hybrid-post-quantum-mldsa65-ed25519.md) | Hybrid Post-Quantum Signatures by Default (`MLDSA65-Ed25519`) vs. Pure ML-DSA / Classical Ed25519 | Accepted |
| [ADR-004](004-sender-constraining-rfc9449-dpop.md) | Sender-Constraining via RFC 9449 DPoP vs. mTLS / RFC 9421 on Cloudflare Workers | Accepted |
| [ADR-005](005-registered-trust-domains-and-agent-card-discovery.md) | Registered Trust Domains & Live Agent Card / JWKS Discovery vs. Static Keys or Open DCR | Accepted |
| [ADR-006](006-declarative-policy-engine-and-graph-invariants.md) | Declarative TypeScript Policy Engine + Hard Graph Invariants vs. Embedded Cedar WASM | Accepted |
| [ADR-007](007-durable-object-replay-revocation-and-status-lists.md) | Durable Object Atomic Replay Cache, Cascade `txn` Revocation & OAuth Token Status Lists | Accepted |
| [ADR-008](008-multi-worker-topology-and-hash-chained-audit-log.md) | 4-Worker Deployment Topology & Hash-Chained D1 Tamper-Evident Audit Log | Accepted |
| [ADR-009](009-agent-license-terminal-checkpoint-composition.md) | Composing A2A Token Exchange with Terminal `agent-license` Mandate Checkpoints | Accepted |
