# ADR-003: Hybrid Post-Quantum Signatures by Default (`MLDSA65-Ed25519`)

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

Agent-to-agent authorization tokens, signed audit checkpoints, and long-lived agent identity keys face two distinct cryptographic risks:
1. **Future quantum adversaries (CRQCs):** Classical Ed25519/ECDSA keys and long-term audit checkpoints are vulnerable to Shor's algorithm. Even though access tokens are short-lived (60 s), **agent root keys, broker signing keys, and tamper-evident audit checkpoints** are long-lived trust anchors.
2. **New-algorithm risk in pure PQC:** Lattice-based cryptography (ML-DSA / FIPS 204) is standardized (Aug 2024) but younger than elliptic-curve cryptography; security agencies (NIST, BSI, ANSSI) recommend **hybrid (classical + post-quantum) constructions** during transition periods.

Simultaneously, PQC signatures are **~52x larger** than Ed25519, directly impacting HTTP header budgets when pairing an access token with a DPoP proof on every request.

## Decision

Use a **Hybrid Composite Post-Quantum signature profile (`MLDSA65-Ed25519`) by default** across all broker tokens, DPoP proofs, Token Status Lists, and audit checkpoints, backed by **crypto-agility** supporting pure `ML-DSA-65` and legacy `EdDSA` (subject to per-domain minimum security tier policy).

### Cryptographic Specification

- **Algorithms:** NIST **FIPS 204 ML-DSA-65** (NIST Security Level 3) + **RFC 8032 Ed25519**, implemented in pure audited TypeScript via `@noble/post-quantum` and `@noble/curves` (zero WASM/FFI friction on Cloudflare Workers).
- **Domain Separation:** Both component algorithms sign `"MLDSA65-Ed25519\x00" || ASCII(protected_b64 || "." || payload_b64)` so neither signature is valid outside the composite context.
- **Wire Framing:** Deterministic binary concatenation `uint16_be(64) || ed25519_sig (64 B) || mldsa65_sig (3,309 B)` = **3,373 bytes**, base64url-encoded as the JWS signature segment.
- **Fail-Closed Verification:** Verification succeeds **if and only if both** the Ed25519 and ML-DSA-65 signatures verify. Corrupting or stripping either half fails immediately.
- **Composite JWK Representation:** `kty: "PQH"` carrying `alg: "MLDSA65-Ed25519"`, `ed25519_x`, and `mldsa65_pub` (plus `AKP` for pure `ML-DSA-65` and `OKP` for `EdDSA`), with a canonical SHA-256 RFC 7638-style thumbprint used as `kid` and `cnf.jkt`.
- **Transport Layer PQC:** Cloudflare Workers automatically terminate TLS 1.3 with **X25519MLKEM768** (FIPS 203 hybrid KEM), delivering end-to-end PQ protection (transport + application layer).

### Quantified HTTP Header Budget Analysis (Cloudflare Workers)

Cloudflare Workers enforce a **16 KB limit per individual header** and **32 KB total request headers**:

| Profile | Public Key (raw / b64u) | Signature (raw / b64u) | `Authorization: DPoP <jwt>` | `DPoP: <proof>` (inline `jwk`) | Combined Headers | Fits CF 16 KB/hdr & 32 KB total? |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `EdDSA` (Ed25519) | 32 B / 43 B | 64 B / 86 B | ~0.85 KB | ~0.55 KB | **~1.4 KB** | Yes (trivial) |
| `ML-DSA-65` (Pure PQ) | 1,952 B / 2,603 B | 3,309 B / 4,412 B | ~5.2 KB | ~7.3 KB | **~12.5 KB** | Yes (~54% per-hdr headroom) |
| **`MLDSA65-Ed25519` (Default)** | **1,984 B / 2,646 B** | **3,373 B / 4,498 B** | **~5.3 KB** | **~7.5 KB** | **~12.8 KB** | **Yes (~53% per-hdr, ~60% total headroom)** |

For environments behind stricter 8 KB reverse proxies, `a2a-auth-broker` also supports **JWKS-referenced DPoP (`kid` + `jku`)**, shrinking the `DPoP` header from ~7.5 KB to **~4.8 KB** (~10.1 KB total) because peers already pin the caller's JWKS from discovery (ADR-005).

### Secret Store Engineering Constraint (FIPS 204 Seed Form)

During production deployment to Cloudflare Workers, uploading an expanded `MLDSA65-Ed25519` private key JWK failed with Cloudflare API error `10054`: **8.3 KB exceeds Cloudflare Workers' 5.1 KB per-secret binding limit** (an expanded ML-DSA-65 private key alone is 4,032 bytes raw / ~5.4 KB base64url, plus the 1,952-byte public key).

Following **NIST FIPS 204 Section 5.1** and the IETF LAMPS seed-only private key recommendation, each Worker stores a compact **`PQH-SEED`** secret containing only the two 32-byte root seeds (`ed25519_seed` + ML-DSA-65 `ξ` seed) — **~160 bytes total JSON (3% of the 5.1 KB secret limit, 50x smaller)**. On Worker cold start, `hydrateAgentKeySetFromSecret()` deterministically expands the full `ML-DSA-65` + `Ed25519` keypair in <1 ms and caches it in isolate memory.

### Crypto-Agility & Downgrade Defense

Each trust domain configures `min_crypto_tier`: `hybrid_pq` (default for `acme.internal`), `pq_only`, or `classical_allowed`. Any attempt to downgrade a `hybrid_pq` peer to `EdDSA` or strip half of a composite signature is rejected fail-closed (`crypto_downgrade_denied` / `hybrid_signature_invalid`).

## Alternatives Considered

- **Pure `ML-DSA-65` only:** Slightly smaller (~64 B less signature) and aligns directly with `draft-ietf-cose-dilithium`, but lacks a classical hedge against unforeseen lattice cryptanalysis. Supported as a selectable agility mode, not the sole profile.
- **Pure `ML-DSA-44`:** Smaller (~9.5 KB combined headers), but NIST Level 2 vs. Level 3; since `MLDSA65-Ed25519` already fits comfortably inside Cloudflare's 16 KB/header limit, Level 3 hybrid is the stronger default.
- **Classical `Ed25519` default:** Leaves long-lived identity keys and audit checkpoints exposed to future quantum forgery.

## Consequences

- **Positive:** Genuine end-to-end PQ posture (FIPS 203 transport + FIPS 204/Ed25519 hybrid tokens); verifiable live byte-size & sign/verify latency comparisons in the Web Console.
- **Negative:** ~9x larger auth headers and ~2–5 ms extra pure-JS ML-DSA sign/verify CPU time per hop (measured and surfaced transparently per hop).
