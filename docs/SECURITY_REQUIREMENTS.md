# V4 security requirements and acceptance gates

The binding wire contract is [PROTOCOL_V4.md](PROTOCOL_V4.md); completed evidence
is in [VALIDATION.md](VALIDATION.md). Requirements are not proofs for every execution.

| Requirement | Implementation and verification obligation |
|---|---|
| Memory-safe primary application | Rust forbids unsafe application code; providers and OS internals need separate assessment |
| Mandatory encryption and mutual pins | ML-KEM-768, ML-DSA-65, AES-256-GCM; role, identity, carrier and service binding; no plaintext application mode |
| Server first | Pinned server signature and Finished verify before client proof disclosure |
| Fresh single-use KEM state | Fresh SID/nonce/keypair each attempt; no supported reuse after activation, copy or fork |
| No silent fallback | Reject older versions, unknown suites and carrier/family mismatch; never change trust or transport automatically |
| Bounded admission | Existing proof/work/context/lifetime caps persist across pre-DATA retries |
| No nonce reuse | Consume before cipher calls; exact immutable ciphertext repairs; provider failure never rolls state back |
| Key and forgery limits | 4096-record epochs, 2048-position replay, 2^20 direction cap, lifetime 1024 failed tags |
| Authenticate before commitment | Tag and bundled DATA semantics pass before replay/epoch change; failed candidates cannot age valid old records out |
| Credit and ACK validity | 2048-position aperture; independent 1..2048 receiver credit; canonical bounded bitmap; no unsent or complete ACK |
| Congestion and repair | One aggregate byte budget/pacer; bundle overhead and repairs charged; independent physical-send loss evidence; bounded attempts |
| Deadlines and uncertainty | Noise does not refresh progress; no new session after DATA dispatch; explicit not-sent/unconfirmed outcomes and exit 3 |
| Verified objects | Separate reserved service; exact basis, shard and final hashes; 64 MiB decoded cap and bounded descriptors before publication |
| Honest object semantics | Operation ID is not durable dedup; no partial resume, automatic retry or remote basis path selection |
| Accurate acceptance | Receipt prepared before callback, transmitted only after successful synchronous verification/publication; known success survives later failure |
| Durable local publication | Trusted regular-file reads and parents; private stage, file fsync, no-replace link, directory fsync; visible uncertain file preserved |
| IPv4/IPv6 carriers | Explicit IDs, canonical addresses, rejected unsupported scopes/mapping; actual Linux fragmentation policy queries |
| Packaging and interoperation | Independent vectors, two-way transfers across epochs, complete sdist-built wheel outside checkout, Cargo package |
| Measurement | Physical datagrams preserved, finite shared queues, all failures kept, actual scenario exposure and source/binary provenance recorded |
| Native coverage | Actual capable-host raw4/raw6 protocol 253/254 tests; local privilege skips are not success evidence |
| External assurance | Independent construction/code audit, sustained fuzzing, third implementation, side-channel/erasure assessment remain open |

Tests must distinguish injected failures, live loopback observations, provider
checks and general guarantees. A lost receipt cannot be resolved by automatic
network retry, and callback failure does not imply application rollback.

## Production gates still open

Independent audit and formal modeling; sustained parser/authenticated-state
fuzzing; independent interoperation; administrative key lifecycle; provider and
hardware assessment; routed NAT/firewall/MTU trials; competing TCP/QUIC fairness;
resource-exhaustion and operational recovery evidence. A future private-service
gateway additionally needs per-operation authorization and backend isolation.
The present receiver does not configure host firewalls, tunnel IP or protect other
listeners. See [SECURITY.md](../SECURITY.md) for trust boundaries.
