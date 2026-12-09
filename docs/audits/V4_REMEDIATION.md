# V4 disposition of V3 gaps and Shard Rush integration

Date: 9 December 2026. Baseline: released V3
[`5b3e5930be3ceabf5c9f203313154a2a316e920c`](https://github.com/WebWalker3D/Quantum-Leap/commit/5b3e5930be3ceabf5c9f203313154a2a316e920c).
The [V4 protocol](../PROTOCOL_V4.md) defines the implemented scope. This disposition
records concrete fixes and retained gaps; it does not claim to enumerate every
possible vulnerability. Test results belong in [VALIDATION.md](../VALIDATION.md).

## Prior gap disposition

| V3 limitation or requested improvement | V4 disposition | Boundary that remains |
|---|---|---|
| 16-position window limits useful data in flight | 2048 positions, compact variable ACK mask, separately configurable receiver credit | Bounded message profile, not unlimited streaming |
| Congestion and receiver capacity conflated | Independent byte congestion/pacing and positional/credit constraints | New controller needs routed and competing TCP/QUIC evaluation |
| Fixed per-write sleeps cap throughput | Actual polling after at most two physical sends, no fixed established-path sleeps | OS scheduling and provider cost remain |
| Burst loss repairs serialize | All independently proven holes queued within one budget; post-timeout rescue growth uses only newly charged bytes | Six-attempt/deadline limits may still terminate difficult paths |
| Larger window would exceed old replay/key retention | 2048-position replay and 4096-record epochs with bounded previous material | Additional sequence-consuming channels/probes need new analysis |
| 1200-byte path assumption | 400-byte pieces, 472-byte full DATA, optional 972-byte bundles, smaller exact repair after oversize/RTO | No validated PMTU search; paths below base size still fail |
| IPv4-only deployment | UDP6 and raw6 253/254, distinct authenticated carrier IDs, canonical cookies/admission | No family migration; unsupported scopes rejected; actual Linux native loopback passed, while routed reachability remains path-dependent |
| Bulk object efficiency absent | Verified 64 KiB RAW/ZERO/BASIS/REPEAT shards, fixed-grid explicit basis, reserved service | No general compression, shifted delta or remote inventory |
| Only 8 MiB messages | 65 MiB encoded message and separately bounded 64 MiB logical object | Total process memory can exceed either payload bound |
| Object identification and reconstruction | 16-byte operation ID, exact pack receipt, basis/shard/final validation before acceptance | ID is not persistent deduplication or exactly-once effects |
| File entry durability not confirmed | Directory fsync after no-replace publication and before acceptance | Filesystem/device must honor sync; visible post-link error remains uncertain |
| Partial-transfer resume | Explicitly deferred | Needs crash-safe journal, identity/content binding, quotas and reconciliation |
| Multiple channels, priorities, cancellation | Explicitly deferred | Needs scheduling, isolation and sequence/key analysis |
| Ethernet, NAT traversal, relaying | Explicitly deferred | Current Internet still requires IP and an allowed path |
| Migration, multipath, FEC, 0-RTT | Explicitly deferred | Requires authenticated path/nonce/replay/congestion contracts |
| Identity bootstrap, rotation, revocation, recovery | Existing explicit mutually pinned provisioning retained | Operational lifecycle is not supplied by a signed packet |
| Private-service gateway | Explicitly deferred | Requires per-operation policy and isolated backend listeners |
| External review, formal proof, sustained fuzzing | Internal review/tests expanded; independent gates remain open | These cannot be manufactured by another implementation revision |
| Complete key erasure and side-channel assurance | Existing limitations retained and documented | Python bytes, provider/compiler/hardware copies and GHASH/POLYVAL erasure remain |
| Universal reachability, unhackability, router replacement | Rejected as unsupported claims | No endpoint protocol can enforce these on unchanged third-party networks |

## What was taken from Shard Rush

Source was inspected at
[`ebb03c16f5f191372a97f8a19fe47e68e9613cb1`](https://github.com/WebWalker3D/Shard-Rush/tree/ebb03c16f5f191372a97f8a19fe47e68e9613cb1).
V4 independently implements bounded pipelining and verified object-recipe ideas.
Shard Rush's multiple TLS/TCP lanes, automatic fallback, credentials, C++ source,
dependencies and reported speed figures were not imported. Quantum Leap keeps
one congestion budget per connection and its own post-quantum handshake. Both
projects retain the owner's CPAL attribution. See
[SHARD_RUSH_INTEGRATION.md](../SHARD_RUSH_INTEGRATION.md) for source provenance,
mechanism mapping and the distinction between wire savings and measured speed.

## Problems discovered while building V4

The first finite-queue calibration delivered correct data but was slower than
V3. It exposed two controller defects: proven losses were repaired one at a time,
and timeout recovery did not rebuild useful flight while old holes remained.
Both language implementations now repair independently qualified holes together
and rebuild only from acknowledged, currently charged post-timeout transmissions.
Deterministic tests also reject delayed pre-timeout ACK window inflation.
Preliminary numbers are diagnostic and are not release speed evidence.

Review found that authenticated but semantically invalid bundled DATA could
advance replay/epoch state before rejection. Both implementations now validate
identity, extent, sequence and current grant before committing that state. Tests
preserve an eligible older cell when a candidate future cell is rejected.

Object review found a Python absolute-deadline handoff that could grant extra
time and a random-operation-ID error that lost its not-sent classification. Both
were corrected without adding a second encoding or automatic retry. Publication
failure tests retain a visible file after directory-sync error and issue no receipt.

Benchmark review found successful-looking goodput for failed deliveries, hidden
relay receive overflow, incomplete failure checkpoints, missing cipher-byte
accounting and weak scenario exposure checks. The harness now records verified
useful bytes separately, distinguishes missing measurements, validates actual wire
version and correlates dropped bundle cells with standalone repair. Its Linux
relay counters do not measure endpoint socket loss or an actual WAN.

## Review status and remaining evidence

Scoped reviews cover Rust core, Python core, objects, carriers/CLI and the
measurement harness. The whole-branch review and final verification record
identify the frozen tested source, corrections and successful hosted native execution. Refer to the
current [validation](../VALIDATION.md) and [performance](../PERFORMANCE_V4.md)
records for completed evidence; design requirements are not test results.
