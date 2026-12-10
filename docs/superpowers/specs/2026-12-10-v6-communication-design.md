# Quantum Leap V6 communication design

## Intent and authorization

Blaine requested implementation of the proposed Direct, Stream and Shard communication architecture in V6, with an extensive implementation and verification effort. This is an approved implementation task; routine design choices below are engineering decisions, not additional user requirements. No production Kairo service is involved.

## Architecture

Software 0.6.0 adds an explicitly selected `quantum-leap/session/v6` service using the existing QLP5 mutually authenticated exchange and datagram carriers. The V6 session protocol is QLS6. Existing QLP5 message/object/durable-file services remain explicitly available. There is no automatic version, carrier or cryptographic downgrade.

The V6 connection owns the carrier and crypto state for its lifetime. Authenticated OPEN and READY bind the reserved session service and fixed profile. The QLE6 application wrapper separately validates its configured application context inside authenticated frames before acceptance. A one-time consuming exporter derives independent reliable and acknowledgment lanes from the established directional roots. Derivation labels, session IDs and profile are domain separated. Every application/control frame requiring delivery uses the reliable lane; only ACK snapshots use the feedback lane. This removes feedback-induced replay-window aging. Existing cryptographic primitives and lifetime failure/record ceilings are retained; V6 replay and epoch parameters are explicitly specified and tested.

Direct messages bypass content processing. Independent Stream channels carry ordered incremental bytes with bounded receive credit, completion, cancellation and priority scheduling. Shard encodes arbitrary immutable in-memory data using deterministic content-defined chunks, explicitly supplied basis bytes, earlier repeats, zeros and optional bounded compression. The codec is usable independently and over the session. It never selects a remote filesystem path or implicitly inventories local data.

The detailed byte contracts are `docs/SESSION_V6.md` and `docs/SHARD_V6.md`. These are authoritative for independently implemented Rust and Python peers.

## Chosen approaches and tradeoffs

Embedding Shard Rush's TCP/TLS transport would break Quantum Leap's native-IP objective. Reusing one V5 message exchange per stream chunk would keep the repeated handshakes and prevent real persistent multiplexing. Instead, adapt Shard Rush's verified reuse and bounded concurrent-work ideas in a new persistent authenticated service, sharing the existing carriers and cryptographic primitives. This requires a separately reviewed V6 reliability state machine but preserves established V5 file behavior.

Use two derived protection lanes rather than allowing ACK/control traffic to age a missing reliable frame out of a shared replay window. Reliable CREDIT updates must remain prioritized and cannot depend on application byte credit. The connection uses aggregate congestion and pacing limits across channels. Memory, channel count, queued bytes, receive bytes and packet span have separate explicit bounds.

Literal mode uses fixed RAW chunks and disables content-dependent recipes and compression. Optional compression is an explicitly documented bounded codec; do not call it Zstandard unless Zstandard is actually implemented. Raw nonrepeated data has no promised reduction. State snapshots are immutable, explicitly scoped to an application, and fully hashed. A failed/missing basis cannot cause application acceptance.

## Required deliverables

- Rust and Python session implementations with matching public APIs and fixed wire encodings.
- Direct, Stream and Shard commands/demos and reusable library APIs, including bidirectional communication and multiplexing.
- Content-defined shifted-basis reuse, complete basis/content validation, literal escape, bounded optional compression.
- Flow control, fairness within a connection, aggregate congestion/pacing, loss/reorder/replay handling, close/reset and fail-closed record exhaustion.
- Existing large-file checkpoint and transfer regression preservation.
- Independent vectors, cross-language live-socket trials, adversarial state-machine tests, documented measurements and build/package verification.
- Updated README, protocol/security/performance documents and change log; an isolated committed branch and reviewable pull request.

## Limits

This work does not assert external cryptographic review, unhackable endpoints, universal WAN reachability, exactly-once application effects, universal performance gains, or safe reuse of arbitrary Kairo KV state. Resuming a byte stream is distinct from resuming application side effects. New sessions must never restore old traffic keys/nonces. Remaining limits and unexecuted tests are recorded explicitly.
