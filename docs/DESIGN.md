# Quantum Leap V5 architecture

The binding wire, session and disk-state contract is [PROTOCOL_V5.md](PROTOCOL_V5.md).
This document maps its layers to the implementation.

| Layer | Rust | Python | Responsibility |
|---|---|---|---|
| Carrier | `src/carrier.rs` | `quantum_leap/carriers.py` | Explicit UDP4/6 or raw IP253/254, bounded datagrams and addresses |
| Envelope | `src/wire.rs` | `quantum_leap/wire.py` | Canonical framing and fixed handshake fragments |
| Identity/session | `src/crypto.rs` | `quantum_leap/crypto.py` | Pinned mutual authentication, fresh KEM secrets, record ownership/replay/epochs |
| Admission | `src/admission.rs` | `quantum_leap/transport.py` | Return-path cookies, candidate slots and persistent work budgets |
| Delivery | `src/transport.rs`, `src/message.rs` | `quantum_leap/transport.py` | Receiver credit, congestion/pacing, exact retransmission and bound receipts |
| Shard objects | `src/object.rs` | `quantum_leap/objects.py` | Bounded QLO5 RAW/ZERO/BASIS/REPEAT reconstruction |
| Large files | `src/file_transfer.rs` | `quantum_leap/file_transfer.py` | QLF5/QLR5 manifests, segments, prefix verification and portable QLC5 journal |
| Filesystem | `src/files.rs` | `quantum_leap/files.py` | Trusted parent preflight, no-follow descriptors and no-replace publication |
| CLI | `src/main.rs` | `quantum_leap/cli.py` | Local configuration, readiness, clear success/uncertain outcomes |

A file request traverses authenticated delivery and validates a single bounded
segment. Its handler prepares a response without durable effects. Transport
seals that response, then a one-shot apply action syncs the verified bytes and
checkpoint. Only then can the receipt be transmitted. COMMIT additionally verifies
the full staged file and publishes it without replacing a destination.

A large file uses fresh sessions for STATUS, BEGIN, each DATA segment and COMMIT.
One persistent receiver preserves admission budgets and one retired receipt cache;
it does not rebuild those budgets or wait a full close horizon between segments.
The sender's file state and receiver's durable journal identify progress independently
of IP addresses and live traffic keys. Path migration itself remains unsupported.

8 MiB segments bound object/transport allocations; hashes read in 1 MiB chunks.
Normal transfer advances rolling prefix hashes. Restart and final publication
perform explicit streaming verification. No whole-file bytes or hash inventory
are retained. The complete model still has to be read locally and written at
the receiver, even when Shard Rush recipes save transmitted bytes.

See [SECURITY.md](../SECURITY.md), [the integration report](SHARD_RUSH_INTEGRATION.md)
and [the validation record](VALIDATION.md) for conditions and measured evidence.
The old design is retained in [archive/DESIGN_V3.md](archive/DESIGN_V3.md).
