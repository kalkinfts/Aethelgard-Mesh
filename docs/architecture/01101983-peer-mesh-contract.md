# 01101983 Peer Mesh Contract

Aethelgard owns peer routing and bounded replication. It does not own truth, Datalog derivation or key authority.

## Peer admission

Peer discovery is untrusted input. Admission requires a configured trust root, a valid TLS 1.3 session, a signed application identity binding, an allowlisted Ed25519 key and an accepted protocol epoch. The identity binding must be checked against the authenticated TLS leaf certificate.

## Replication

- Replicate bounded actor ranges identified by actor ID, epoch, sequence range and predecessor digest.
- Enforce hop limits, byte/frame budgets, token buckets, per-peer concurrency and backpressure.
- Reject duplicates, stale epochs, gaps outside the negotiated recovery window and predecessor mismatches.
- Verify remote proof DAGs locally; do not trust a peer's claim that its own inference is valid.
- Use deterministic anti-entropy and idempotent apply semantics.
- Preserve partition identity; never merge actor streams by arrival time alone.

## Causality and conflicts

HLC is ordering metadata, not a consensus algorithm. CRDT semantics are defined per datatype and must be deterministic. A BLAKE3 chain provides tamper evidence within a stream; authenticated Merkle summaries or inclusion proofs are required for efficient range proofs. No BFT guarantee exists without a separately specified consensus protocol and validator membership.

## Roadmap exclusions

HotStuff/Raft, threshold quorum certificates, ML-KEM hybrid sessions, Reed-Solomon segment coding and external transparency witnesses must be treated as unimplemented until code, interoperability tests and operational evidence are present.
