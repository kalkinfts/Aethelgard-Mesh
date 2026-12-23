# DNS-SSE Repository Role Contract

**Architecture:** KALKI / INFINITY CORE / UTOPIA3000 — Deterministic Neuro-Symbolic State-Space Engine (DNS-SSE)

**Repository role:** Peer lifecycle, topology, and operational mesh supervision

## Responsibilities

Aethelgard Mesh owns peer discovery, topology and route supervision, connection lifecycle, legacy CLIOM telemetry transport, signed execution receipts, remote audit replication, and operational health. The KALKI APEX runtime owns the cryptographic application-frame and proof-ingestion state machine. Aethelgard integrates and supervises that runtime; it must not fork its signature, replay, WAL, or Datalog verification rules.

A valid Ed25519 signature proves key possession and integrity, not honest execution or correctness. Discovery is untrusted until the challenge-response handshake and policy checks complete. Do not label signed manifests as ZK proofs or claim BFT consensus until a named protocol, membership assumptions, durable replay, quorum tests, and partition behavior are implemented.

## Shared invariants

- Provider-neutral local control plane; external model APIs are optional adapters, never a boot dependency.
- Signed, versioned, canonical task and policy envelopes; verify identity, expiry, nonce, digest, and capability before dispatch.
- SMT proof obligations are explicit and bounded. Permit only when the negated counterexample query is UNSAT; SAT, UNKNOWN, timeout, missing verifier, or mismatch means deny.
- Solver output is policy evidence, not executable kernel code. eBPF/XDP fast path consumes only fixed verifier-accepted programs and bounded versioned maps.
- Signatures are not ZK proofs; ZK proofs prove only the circuit statement; first-valid response is not BFT consensus.
- Local failure and mesh partition never widen authority. Privileged operations require pre-authorized policy and auditable approval.
- Report implemented, tested, deployed, and hardware-verified separately.

## Integration ownership

- Aethelgard Mesh: peer discovery, topology, connection supervision, operational routing, CLIOM telemetry, signed execution receipts, remote audit replication.
- KALKI APEX: Ed25519 application peer identity, signed QUIC frame codec, certificate-to-key binding, monotonic replay/HLC checks, CRC32C ingress WAL, snapshot/compaction, Datalog provenance verification, per-peer durable proof streams.
- UQOS Security Plugin: policy authority, capability admission, signed governance events and operator-controlled trust configuration.
- Infinity Core OS: local orchestration and model/tool routing; no privileged action bypasses APEX admission.
- Infinity Memory: provenance-labelled project records and verified evidence pointers; never store secrets or treat reported claims as verified.

Canonical technical contract: [KALKI APEX DNS-SSE architecture](https://github.com/kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE/blob/pchs/proof-carrying-hot-swap-v0/digital-megaknowledge/docs/DNS_SSE_MULTINODE_ARCHITECTURE.md).

## APEX authenticated knowledge runtime integration status (2026-12-23)

APEX PR #66, branch feat/01101983-wire-anti-entropy-apex, is implementing the reusable application protocol and proof-ingestion library. The current implementation includes:
- Quinn/rustls mutual TLS 1.3 with explicitly configured CA roots and a signed Ed25519 CertificateBinding for each TLS leaf certificate.
- Length-prefixed bounded signed frames, per-session replication budgets, peer epochs, monotonic nonce and predecessor-digest replay checks.
- CRC32C-framed file ingress WAL, crash-tail truncation, durable old-key-authorized epoch rotation, signed snapshots and compaction recovery.
- Typed Datalog facts, signed EDB roots, bounded semi-naive evaluation, independent positive-proof DAG verification, and local-only stratified-negation witnesses.
- A per-peer redb actor ledger with BLAKE3 predecessor chains, plus deterministic partition/replay/duplicate/loss tests.

This is an implementation-in-progress reference, not a production deployment. Exact-head CI for APEX PR #66 must be green before this contract marks the integration as validated. Aethelgard has not yet switched its existing CLIOM telemetry protocol to APEX frames; the two protocols remain separate until a tested bridge is added. Certificate provisioning, peer supervisor integration, revocation operations, multi-host deployment and production runbooks remain open.

## Aethelgard local durability and TLS hardening (2026-12-23)

The active PR branch adds file and parent-directory fsync around atomic replay-watermark replacement on Unix. The QUIC server and CLI client use an explicit TLS 1.3 AWS-LC provider rather than deprecated rustls builders. These changes are pending exact-head CI; they do not claim that local JSON replay state is tamper-proof or that the APEX bridge is connected.

## Acceptance gates

1. Contract/schema compatibility tests against the shared envelope version.
2. Negative tests for forged signatures, replay, stale policy, malformed lengths, expiry, and unknown verifier results.
3. Integration tests for offline operation, mesh partition, revocation, rollback, and APEX proof-batch recovery.
4. Resource benchmarks on named target hardware before claiming real-time or low-RAM performance.
5. CI green plus security review before production enablement.

This file defines repository ownership and integration requirements; it does not claim the responsibilities above are already fully integrated or production-ready.

## PCEK / hyperbolic mesh integration update (2026-12-22)

The APEX hyperbolic router is a greedy next-hop selector over a supplied Poincare-disk embedding, not peer discovery or transport security. Authenticate peers and establish encrypted sessions before trusting route candidates. Do not claim Ricci-flow optimization or O(log N) guarantees without a graph model and measured route success/stretch/hops.

Shared APEX reference status: [PCEK and Hyperbolic Mesh Engineering](https://github.com/kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE/blob/pchs/proof-carrying-hot-swap-v0/digital-megaknowledge/docs/PCEK_HYPERBOLIC_MESH_ENGINEERING.md). Exact-head CI for the current APEX cryptographic runtime is pending at this sync; these contracts do not assert that the adapters are connected or production-ready.
