# ADR-004: Sender-Constraining via RFC 9449 DPoP

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

Even with per-hop audience scoping (`aud`), if an attacker intercepts an access token in logs, proxy buffers, or memory dumps, a bearer token can be replayed against the intended audience until `exp`. We need **proof-of-possession (sender-constraining)** so a stolen token is useless without the calling agent's private key.

## Decision

Enforce **OAuth 2.0 Demonstrating Proof-of-Possession (RFC 9449 DPoP)** on both:
1. **Token Exchange calls to the Broker** (`POST /oauth/token`), authenticating the calling agent and binding the newly minted token's `cnf.jkt` to the caller's public key thumbprint.
2. **Peer-to-peer A2A calls** (`Authorization: DPoP <token>` + `DPoP: <proof>`), where the receiving agent verifies:
   - `DPoP` proof signature under the key whose thumbprint equals `access_token.cnf.jkt`.
   - `htm` matches the exact HTTP method (e.g., `POST`).
   - `htu` matches the exact normalized target URL (scheme + host + path, no query/fragment).
   - `ath` equals `base64url(SHA-256(access_token))`.
   - `iat` is within `±5s` skew and lifetime `≤ 60s`.
   - `jti` has not been seen before (checked atomically via Durable Object — ADR-007).

## Alternatives Considered

- **mTLS / SPIFFE X.509 SVIDs (RFC 8705):** Strong standard in Kubernetes/service-mesh environments, but standard Cloudflare Workers outbound `fetch()` does not support presenting arbitrary per-Worker client certificates to arbitrary `*.workers.dev` origins without custom Enterprise mTLS plumbing.
- **RFC 9421 HTTP Message Signatures:** Covers request bodies via `Content-Digest`, which is a meaningful integrity advantage, *but* lacks native RFC 8693/OAuth `cnf.jkt` semantics and produces harder-to-inspect wire headers in an educational console. Noted as a recommended production hardening extension for body-sensitive writes.
- **Short-TTL Bearer Tokens without PoP:** Rejected. Leaves a 30–60 s replay window on any leaked token and fails to demonstrate sender-constraining.

## Consequences

- **Positive:** Stolen tokens cannot be replayed by another agent or host; proofs cannot be replayed across endpoints (`htu`) or reused (`jti`); works natively over HTTPS across all 4 Cloudflare Workers.
- **Negative:** DPoP does not sign the HTTP request body (mitigated in transit by TLS 1.3 `X25519MLKEM768`, and documented honestly as a trade-off vs. RFC 9421).
