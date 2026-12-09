# Quantum Leap V4 implementation plan

Date: 9 December 2026. Baseline: `5b3e5930be3ceabf5c9f203313154a2a316e920c`.
Shard Rush reference: `ebb03c16f5f191372a97f8a19fe47e68e9613cb1`.

## Objective

Address the practical gaps retained in V3 and incorporate appropriate Shard Rush
mechanisms to improve useful transport throughput. Inspect both implementations
and source evidence before freezing the V4 design. The binding specification is `docs/PROTOCOL_V4.md`. Discovery reports are in the
private plan workspace; completed findings will be published in the release audit.

## Global constraints

- Rust is the primary implementation; preserve independent Python interoperability.
- Preserve CPAL-1.0 and source attribution. No Co-authored-by commit trailers.
- Retain explicit native raw-IP and UDP modes; no TCP dependency or silent fallback.
- No unencrypted application data or weaker authentication to obtain speed.
- All data and repairs consume one aggregate congestion budget per connection.
- Preserve nonce uniqueness, replay rejection, bounded admission and verified receipt
  semantics; larger windows must be reviewed together with record key lifetimes.
- Internet routing still uses IP. Do not claim router replacement, universal path
  reachability, external audit, formal proof, production readiness or absolute security.
- Measure speed on reproducible conditions and distinguish emulation from real WAN
  evidence. Shard Rush's published measurements are not Quantum Leap measurements.
- Root owns Git staging/commits; workers have disjoint file ownership.

## Discovery

1. Audit Shard Rush's algorithms, source, licensing and benchmark evidence.
2. Audit V3's retained security, identity and application gaps.
3. Design and review V4 transport, path and performance improvements.
4. Freeze an implementable specification and tasks, then implement, test, review
   and publish the reviewed result under the user's existing authorization.


## Task 1: Rust QLP4 transport and record state

Read `docs/PROTOCOL_V4.md` sections 1–5 and the transport discovery report first.
Implement the exact wire, 400-byte pieces, 65 MiB encoded limit, compact ACK with
2048-position credit, 2048 replay / 4096 epoch, two-record bundle, byte controller,
pacer, repair and smaller-datagram recovery. Preserve V3 acceptance/admission and
all fixed security budgets. Adapt all touched Rust unit tests; add meaningful
clocked controller/resource/credit/bundle/replay/epoch regressions. Update fuzz
harnesses/seeds for QLP4 and full replay distance (not eight-bit-only lookback).

Ownership: `src/crypto.rs`, `src/wire.rs`, `src/message.rs`, `src/transport.rs`,
`src/admission.rs`, `fuzz/fuzz_targets/*`, `fuzz/seeds/*`. Do not modify carrier,
CLI, files, manifests, Python, docs or tooling. Controller models must distinguish
logical records and physical sends and count repairs in the aggregate budget.
Avoid per-packet O(window) scans where practical. No unsafe code.

IPv6 is a later integration task; keep IPv4 types for now. Remove carrier fixed
sleeps via a request to root, not by modifying another owner's file. The object
module needs crate-internal `send_object_payload` and `receive_object_payload`
wrappers with the same message arguments minus service, always selecting reserved
`quantum-leap/object/v4`; ordinary public message service functions reject it.
Add configurable receive credit using a public `receive_with_credit`-style API
and preserve existing default wrappers. Python owner must agree on exact semantics.
Root will generate `docs/vectors/qlp4.txt` and update independent vector tooling;
keep Rust fixture tests aligned to 4094/4095/4096/6142/6143/8192 samples.

Use CARGO_HOME=/workspace/scratch/5c60cda70b33/quantum-v3-toolchain/cargo,
RUSTUP_HOME=/workspace/scratch/5c60cda70b33/quantum-v3-toolchain/rustup, prepend its
cargo/bin to existing PATH, CARGO_TARGET_DIR=/workspace/scratch/5c60cda70b33/quantum-v4-target.
Run targeted Rust tests and all owned-source checks when dependencies are ready.
No Git staging/commits, no subagents. Report changed files, tests, invariants,
remaining concerns and exact interfaces in the task report.

## Task 2: Independent Python QLP4 implementation

Read binding `docs/PROTOCOL_V4.md` sections 1–5. Independently implement the same
400-byte pieces, 65 MiB encoded limit, compact ACK/credit, 2048 replay /4096 epoch,
bundles, byte pacing/congestion, physical-transmission SACK repair and smaller
packet recovery. Preserve strict provider/error/ownership/PID/thread rules and
callback/outcome semantics. Ordinary message service cannot select reserved object
service; private `_send_object_payload` / `_receive_object_payload` wrappers select
it for the object module. Add receive keyword `credit=2048`, validate 1..2048 before
any carrier method. Preserve existing call patterns.

Ownership: `quantum_leap/crypto.py`, `quantum_leap/wire.py`,
`quantum_leap/transport.py`, `tests/test_crypto.py`, `tests/test_wire.py`,
`tests/test_transport.py`, `tests/test_v2_state.py`, `tests/test_fuzz.py`.
Do not modify other tests, carrier, CLI, files, object modules, docs or tooling.
Root generates qlp4 vectors; tests should target 4094/4095/4096/6142/6143/8192.
Coordinate public values only with Rust worker; root resolves ambiguity.
Avoid O(window) ciphertext membership and in-order ACK loops. Use explicit test
assertions preserved under Python -O. All bounds tested before allocation/provider.

Use PYTHONDONTWRITEBYTECODE=1 and
PYTHONPATH=/workspace/scratch/5c60cda70b33/quantum-v3-toolchain/python. No Git commits
or subagents. Report precise tests and any interim vector/dependency blockers.

## Task 3: Verified object recipes and durable publication

Read binding `docs/PROTOCOL_V4.md` sections 1,7,8. Implement independent Rust and
Python object codecs with the exact 112-byte QLO4 header, 64 MiB decoded cap,
64 KiB shards, RAW/ZERO/BASIS/REPEAT rules, canonical encoder and strict decoder.
Include identical non-secret golden pack fixture(s) and independent malformed,
empty, short-final, full-size, wrong basis, earlier-reference and expansion tests.
Snapshot byte arrays are inputs. Do not add compression or claim partial resume.

Ownership: new `src/object.rs`, `quantum_leap/objects.py`, `tests/test_objects.py`,
`src/files.rs`, `quantum_leap/files.py`, `tests/test_files.py`, and new
`docs/vectors/object4*` fixtures. Root adds module export and CLI integration.
Do not modify transport/crypto/carrier/CLI, existing qlp4 fixture tooling or manifests.

Expose encode(data,basis,operation_id,literal_only) returning pack bytes, and
verify/decode returning operation ID, logical bytes and digest. Rust use checked
io::Result and a typed decoded object. Python reject wrong primitive types as well
as lengths. Transport wrappers may be added in this object module using the
crate/private fixed-service core interfaces being implemented in Tasks1/2; ask
root for interface reconciliation rather than editing those files.

Strengthen existing `write_new` to sync the destination directory after no-replace
link and before success; post-link fsync failure preserves visible output and
reports `publication visible; durability unconfirmed`, without receipt. Existing
cleanup-after-success guarantee remains. Add injected pre-link/post-link/cleanup
regressions in both languages. Keep CPAL notice on new source files. No Git commits
or subagents. Report all tests, exact public APIs and limitations.

## Task 4: IPv6 and command-line integration

Run after Tasks1/2 interface freeze. Own carrier/address migrations and both CLIs,
plus targeted carrier/CLI/interop tests. Implement section6: UDP6/raw6 IDs4/5/6,
v6-only sockets, rejected unsupported scopes/mapped addresses, cookie and admission
canonical addressing. Preserve explicit native IPv4 modes and existing users.
Disable fragmentation using supported Linux APIs and remove fixed send sleep.
Public Rust address arguments can accept Into<SocketAddr> to preserve typed v4
callers. Same-session family mismatch must fail before handshake.

Add send-object/receive-object verbs, --basis local snapshots and --literal option;
fixed reserved service, --operation-id optional 32 hex digits (fresh random default)
and --credit receiver option. Read bounded snapshots before sending and verify
before durable file publication. Output logical digest, operation ID and encoded
size; preserve established exit0/1/2/3 and stream failure rules. Do not add durable
operation dedup or automatic retry. Add actual UDP6 cross-language coverage and
privileged raw6 CI commands. Root controls common build/manifests/workflow.

## Task 5: Integration, benchmarks and release evidence

Root owns version/manifests, module exports, independent qlp4 checker/vector,
README/security/spec/audit/roadmap/validation, CHANGELOG, attribution and workflow.
Add a user-space shared finite FIFO relay with bandwidth, queue occupancy until
serialization, propagation, seeded jitter/loss and explicit mid-transfer large
packet drop. All bytes and repairs count. Benchmark baseline V3 and V4 on identical
inputs/settings, both language directions, repetitions, raw retained results.
Include object logical versus encoded byte savings and wrong-basis nonpublication.
Run two QL flows sharing one finite queue; report honestly that it is not evidence
of TCP/QUIC fairness. Record host CPU/RSS/timer limitations and failures.

Run full Rust/Python tests, optimized Python, independent vectors, actual two-way
cross-language transfer, installed sdist/wheel and Cargo packaging, fuzz campaigns,
CLI output/failure, object and IPv6 tests. Privileged native checks must run on CI.
Review per-task frozen diffs before completing implementation tasks. Fix substantive
findings with scoped re-review. Keep V3 historical evidence unchanged.

## Task 6: Broad review and authorized publication

Freeze source, run a separate whole-branch review, remedy material findings, collect
all results and publish the exact reviewed tree with no coauthor trailers. Preserve
concurrent owner changes and use a non-forced expected-SHA branch update. Verify
hosted CI by actual logs including native execution. Publish documentation-only
result follow-up separately if required. Sync clean main and provide source/CI/
performance links and clear remaining limits. No external audit or production
readiness claim. No changes to routers, firewalls, paid infrastructure or Shard Rush.
