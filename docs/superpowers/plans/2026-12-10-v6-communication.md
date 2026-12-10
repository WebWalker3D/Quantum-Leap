# Quantum Leap V6 Communication Implementation Plan

> **For agentic workers:** Use the Superpowers implementation/review workflow. The user has authorized execution. Separate implementations have disjoint file ownership; root integrates and reviews their interfaces.

**Goal:** Build reusable Direct, Stream and Shard communication over a lasting post-quantum authenticated Quantum Leap connection.

**Architecture:** QLS6 is a new reserved service over QLP5's authenticated exchange. A consuming exporter creates independent reliable/feedback protection lanes, and a connection scheduler multiplexes bounded channels. QSH6 is a context-bound pure codec for verified content-defined reuse.

**Tech stack:** Rust 1.100.1, Python 3.11+, existing RustCrypto and PyCA/OpenSSL providers, Linux IPv4/IPv6 UDP and raw IP.

**Spec:** `docs/superpowers/specs/2026-12-10-v6-communication-design.md`, `docs/SESSION_V6.md`, `docs/SHARD_V6.md`.

## Global constraints

- Keep CPAL-1.0 attribution. No unsafe application Rust.
- Preserve existing QLP5 services, vectors and durable checkpoint behavior. Software version is 0.6.0; new session service is explicit, with no silent fallback.
- V6 secrets are derived with domain separation and never serialized. All retries and state transitions preserve nonce ownership.
- Bound every queue, channel table, replay/ACK range, packet span, codec expansion and retry schedule before allocating or dispatching expensive work.
- Peer identity is not blanket application authorization. Match application context before delivering any data or resolving a basis.
- No remote filesystem writes, live deployment, or main-branch/release mutation during implementation.
- Distinguish current measurements from prior V5 evidence, theoretical bounds, skipped tests and external audit.

## Review focus

1. Simultaneous full-duplex loss cannot deadlock on feedback or make reliable ciphertext undecryptable.
2. A stalled low-priority stream cannot block a direct message or exceed receiver credit.
3. Wrong application context, wrong/unavailable basis and malformed recipes cannot invoke acceptance.
4. Close/reset, lost acknowledgment and record exhaustion must retain honest delivery uncertainty.
5. Rust/Python parsing, integer limits, deterministic encodings and fragmentation must agree on actual sockets.

### Task 1: Session contract and Rust engine

**Files:** `docs/SESSION_V6.md`, `src/session.rs`, minimal changes to `src/crypto.rs`, `src/admission.rs`, `src/transport.rs`, `src/lib.rs`.

**Interfaces:** Consumes Carrier, Identity, Pin, admission and Records; produces Session connect/accept, direct queueing, stream open/write/finish/reset, poll events and metrics.

- [ ] Define exact OPEN/READY, exporter, frame, ACK and limit encodings.
- [ ] Add consuming profile-aware lane derivation and tests for key separation/ownership/exhaustion.
- [ ] Implement independent channel ordering, credit and aggregate reliability/congestion scheduling.
- [ ] Test loss, reordering, duplicates, bidirectional progress and shutdown boundaries.
- [ ] Review task diff and commit with root integration.

### Task 2: Independent Python engine

**Files:** `quantum_leap/session.py`, minimal changes to Python crypto/transport exports, `tests/test_session.py`.

**Interfaces:** Same wire/API contract as Task 1; preserve owned-carrier, thread/process and reentrancy checks.

- [ ] Implement from the written contract, then compare vectors with Rust.
- [ ] Verify byte credit, queued events, invalid ACK rejection, retry bounds and deadlines.
- [ ] Test actual socket bidirectional and multi-channel traffic plus optimized Python execution.
- [ ] Review task diff and commit with root integration.

### Task 3: Content-defined Shard communication

**Files:** `src/shard.rs`, `quantum_leap/shards.py`, `docs/SHARD_V6.md`, `tests/test_shards.py`.

**Interfaces:** Rust encode/decode of immutable byte slices; Python encode/decode of bytes; context32 and operationID16; explicit optional basis; literal/compress flags.

- [ ] Define QSH6 geometry, deterministic chunk boundaries and limits.
- [ ] Implement RAW/ZERO/BASIS/REPEAT and bounded optional compression.
- [ ] Test shifted insertion/deletion savings and complete content/basis commitments.
- [ ] Reject malformed counts, expansion, forward repeats, wrong context and stale basis.
- [ ] Review task diff and commit with root integration.

### Task 4: CLI, integration, packaging and evidence

**Files:** CLI entry points, new session/shard interoperability tools, CI workflow, manifests, README, CHANGELOG, SECURITY and V6 validation/performance records.

- [ ] Expose both implementations and reusable application API with runnable examples.
- [ ] Run cross-language direct/stream/shard scenarios, including simultaneous traffic and interruption.
- [ ] Run existing Rust/Python suites and fixed vectors; run formatting, lint and installed-distribution checks.
- [ ] Measure current implementation without importing Shard Rush/V5 speed claims.
- [ ] Independent whole-change review; fix material findings and recheck affected paths.
- [ ] Commit, push isolated branch, create a concrete reviewable PR with evidence and residual limits.
