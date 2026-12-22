# DNS-SSE Repository Role Contract

**Architecture:** KALKI / INFINITY CORE / UTOPIA3000 — Deterministic Neuro-Symbolic State-Space Engine (DNS-SSE)

**Repository role:** Peer identity and signed evidence transport

## Responsibilities

Own peer identity integration, signed execution receipts, key pinning/rotation, remote audit replication, and independent receipt verification. A valid Ed25519 signature proves key possession and integrity, not honest execution or correctness. Discovery is untrusted until the challenge-response handshake and policy checks complete. Do not label signed manifests as ZK proofs or claim BFT consensus until a named protocol, membership assumptions, durable replay, quorum tests, and partition behavior are implemented.

## Shared invariants

- Provider-neutral local control plane; external model APIs are optional adapters, never a boot dependency.
- Signed, versioned, canonical task and policy envelopes; verify identity, expiry, nonce, digest, and capability before dispatch.
- SMT proof obligations are explicit and bounded. Permit only when the negated counterexample query is UNSAT; SAT, UNKNOWN, timeout, missing verifier, or mismatch means deny.
- Solver output is policy evidence, not executable kernel code. eBPF/XDP fast path consumes only fixed verifier-accepted programs and bounded versioned maps.
- Signatures are not ZK proofs; ZK proofs prove only the circuit statement; first-valid response is not BFT consensus.
- Local failure and mesh partition never widen authority. Privileged operations require pre-authorized policy and auditable approval.
- Report implemented, tested, deployed, and hardware-verified separately.

## Integration dependencies

Canonical technical contract: [KALKI APEX DNS-SSE architecture](https://github.com/kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE/blob/pchs/proof-carrying-hot-swap-v0/digital-megaknowledge/docs/DNS_SSE_MULTINODE_ARCHITECTURE.md).

APEX currently provides bounded reference primitives for signed peer hello/replay fencing and Q15 diagonal state-space recurrence. It does not yet provide encrypted P2P transport, durable replay persistence, ZK prover/verifier, BFT consensus, production eBPF enforcement, or a full quantized neural inference engine.

## Acceptance gates

1. Contract/schema compatibility tests against the shared envelope version.
2. Negative tests for forged signatures, replay, stale policy, malformed lengths, expiry, and unknown verifier results.
3. Integration tests for offline operation, mesh partition, revocation, and rollback.
4. Resource benchmarks on named target hardware before claiming real-time or low-RAM performance.
5. CI green plus security review before production enablement.

This file defines repository ownership and integration requirements; it does not claim the responsibilities above are already implemented.


## PCEK / hyperbolic mesh integration update (2026-12-22)

The APEX hyperbolic router is a greedy next-hop selector over a supplied Poincare-disk embedding, not peer discovery or transport security. Authenticate peers and establish encrypted sessions before trusting route candidates. Do not claim Ricci-flow optimization or O(log N) guarantees without a graph model and measured route success/stretch/hops.

Shared APEX reference status: [PCEK and Hyperbolic Mesh Engineering](https://github.com/kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE/blob/pchs/proof-carrying-hot-swap-v0/digital-megaknowledge/docs/PCEK_HYPERBOLIC_MESH_ENGINEERING.md). Exact-head CI for APEX PR #30 is pending/in progress at this sync; these contracts do not assert that the adapters are connected or production-ready.
