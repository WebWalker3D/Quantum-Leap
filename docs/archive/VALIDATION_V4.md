# QLP4 validation record

Assessment date: **9 December 2026**. Wire version **4**, software **0.4.0**.
The corrected source passed its local build, packaging, functional and measured
transport gates and all five jobs in the [final hosted run](https://github.com/WebWalker3D/Quantum-Leap/actions/runs/48335698025).
Actual native Rust/Python IPv4 and IPv6 transfers over protocols 253 and 254 passed.
The original hosted latency-fixture failure and its correction are retained below.
This record distinguishes completed checks from remaining external-assurance work. These tests do not constitute an external audit, formal proof
or exhaustive vulnerability search. Historical V3 evidence is preserved in
[archive/VALIDATION_V3.md](VALIDATION_V3.md).

## Source and environment

V4 began at released V3
[`5b3e5930be3ceabf5c9f203313154a2a316e920c`](https://github.com/WebWalker3D/Quantum-Leap/commit/5b3e5930be3ceabf5c9f203313154a2a316e920c).
Shard Rush was inspected read-only at
[`ebb03c16f5f191372a97f8a19fe47e68e9613cb1`](https://github.com/WebWalker3D/Shard-Rush/tree/ebb03c16f5f191372a97f8a19fe47e68e9613cb1).
The initial integrated source freeze was local `85ff69974ee9c2e70aba1242e5bbea39fe9d3f4f`.
Its executable sources and package/toolchain inputs match clean measurement
checkpoint `41e140cf4863235bd28c5a7dee6080ca1524f295` byte for byte; only a test
changed between them. The whole-branch review then found a handshake pacing
regression, documented below. The correction was frozen at `8f3468fb5d3fc14b9134ebb82a3137e09327a122`;
a one-line Rust test-only lint fix produced final local source checkpoint
`42f11836b4cf68800fe84d0ea1b93f7f3af180ea`. The clean build and all final V4
performance trials identify that checkpoint and binary SHA-256
`8e797bebf829fa5381837a3dc327fc6dc94fdc7d665d869d74b23cd9d316cdf8`.

| Component | Local environment |
|---|---|
| Stable Rust | 1.100.1 |
| Fuzz compiler and driver | nightly-2026-12-08; cargo-fuzz 0.13.2 |
| Python | CPython 3.12.16 |
| Cryptography provider | cryptography 51.0.1; OpenSSL 4.1.1 |
| Python support | CFFI 2.1.1; pycparser 3.12 |
| Builders | setuptools 84.2.1; wheel 0.48.0 |
| Local host | Linux; no CAP_NET_RAW or CAP_NET_ADMIN |

[The dependency delta](../audits/V4_DEPENDENCIES.md) records unchanged registry
packages and the newly enabled rustix network feature. The same-day V3 advisory
snapshot is historical evidence, not a new complete V4 dependency audit.

## Final local checks

| Check | Actual result |
|---|---|
| Rust library/integration suite | 78 passed; one privileged test explicitly ignored |
| All-target/all-feature Clippy, warnings denied | Pass |
| Application and fuzz formatting | Pass after two test-only line wraps |
| Independent QLP4 signatures, KEM, transcript, AUTH, roots and epochs | Pass normally and under Python -O |
| Complete sdist-built wheel outside checkout | 199 tests run, no failures, three recorded raw-capability skips; 64.598 seconds |
| Installed module/console version and demo | Both 0.4.0; console verified 4097 bytes |
| Extracted Cargo package | All-target test suite: 78 passed, one privileged ignored; required vectors compile |
| Shipped normative documents | Actual sdist verifier requires both V3 and V4 protocol documents |
| Complete optimized source suite after final test-only fix | 199 tests run, no failures, three recorded raw-capability skips; 85.022 seconds |
| Real UDP6 across a key epoch | 1,740,800 bytes verified in each language direction |
| Mixed and literal object interoperation | 262,161 logical bytes, both directions over UDP6; metadata and bytes match |
| Wrong-basis object interoperation | Both directions reject, no output or receipt, receiver exit 1 and sender exit 3 with operation ID |
| Full message limit | 68,157,440 bytes verified in both directions over UDP4 |
| Full literal object limit | 67,108,864 logical bytes, 67,142,768 encoded bytes; both directions over UDP4 |
| Controlled cross-language fault matrix | All 16 phase-checked cases pass |
| Final-core bounded ASan fuzz campaigns | Four targets complete; details below |
| Actual native raw4/raw6 here | Unavailable; local skips are not native success evidence |

The initial optimized run found a timing-dependent test, not a demonstrated
transport delivery failure: four full cells could legally be sent individually,
so the test did not always exercise its bundled-child corruption. The corrected
801-byte fixture forces a 573-byte pair within the remaining 728-byte initial
pacing credit and asserts sequences 1 and 2. It passed 24 normal and 24 optimized
repetitions, 96 complete UDP transfers, then the full optimized suite above.

The receiver readiness review also corrected Rust commands that printed their
listening address before rejecting a local self pin. The real CLI regression now
requires exit 1, no readiness text and no file for both receiver verbs.

## Full-size and object correctness

The completed maximum-message payload was the byte pattern 0..255 repeated to
65 MiB, SHA-256 `3694f65a24b6abbec4446f0023ea230d26322362ba8a180d581126d862e1da7d`.
The maximum literal object used the public interop mixed-fixture rule expanded to
64 MiB, SHA-256 `14dc539ce88081bb46a7f1a48a621513a6c1b60d93c4f16edf20512c543af888`.
Both senders verified authenticated receipts and both receivers published exact
bytes. These loopback correctness runs overlapped other validation; their elapsed
times are not comparative speed evidence. The corrected public helper completed the same four full-size cases through its
CLI with the corrected release binary:

```sh
python tools/interop.py --binary target/release/quantum-leap --size 68157440 --timeout 120
python tools/interop.py --binary target/release/quantum-leap --object --literal --size 67108864 --timeout 120
```

The smaller mixed fixture includes RAW, ZERO, REPEAT and same-offset BASIS. It
encodes 262,161 bytes as 65,834 bytes, versus 262,438 literal bytes, and both CLI
implementations report matching operation IDs, logical/encoded sizes and hashes.
The independent [golden object fixture](../vectors/object4.bin) and malformed/bounded
codec tests cover exact-tail, earlier-reference, expansion and wrong-basis errors.
The [encoding data](../audits/data/v4-object-encoding.json) separately records four
8 MiB examples and hashes. Recipe savings are not general network-speed claims.

## Fault matrix and acceptance

[The raw 16-case record](../audits/data/v4-fault-matrix.json) was produced with the
optimized controlled relay in both language directions. Its mutation cases
deliberately split bundles for logical-record fault injection. The corrected
latency-only fixture preserves physical bundles, as does the separate performance
benchmark.
The combined case transfers 1,639,217 bytes, drops selected DATA/ACK/receipt,
injects an invalid tag and duplicate, and delivers sequence 4096 before 4095.
Both directions recovered exact data and receipt. The other cases verify
lossless latency, service mismatch, both pin-mismatch roles, publication conflict,
all receipts lost and all first DATA lost. Negative tests must reach the intended
phase; an arbitrary nonzero exit does not pass them. Publication conflict leaves
the existing object unchanged; receipt loss leaves accepted bytes but sender exit 3.

## Bounded fuzz evidence

The final-core runs used nightly-2026-12-08/cargo-fuzz 0.13.2, checked-in seeds,
`-max_total_time=30 -max_len=16384 -timeout=5 -seed=20261209 -print_final_stats=1`.
Leak detection was disabled with `ASAN_OPTIONS=detect_leaks=0` because the host's
ptrace restriction prevents LeakSanitizer completion. AddressSanitizer remained
active. This is not leak or sustained-fuzz assurance.

| Target | Executed inputs | Reported duration | Peak fuzzer RSS | Raw log |
|---|---:|---:|---:|---|
| wire | 250,376 | 31 s | 475 MiB | [wire](../audits/data/v4-fuzz-wire.txt) |
| ipv4 | 1,610,654 | 31 s | 494 MiB | [ipv4](../audits/data/v4-fuzz-ipv4.txt) |
| message | 43,857 | 31 s | 409 MiB | [message](../audits/data/v4-fuzz-message.txt) |
| records | 1,819 | 31 s | 460 MiB | [records](../audits/data/v4-fuzz-records.txt) |

All exited zero without a crash or assertion finding. Campaign RSS is the
instrumented fuzzer's high-water memory, not production endpoint memory. IPv6
carrier coverage comes from socket/decoder/integration tests; the IPv4 parser
target is not mislabeled as an IPv6 fuzzer.

## Measurement integrity and final review

The physical-datagram harness was independently reviewed and fixed before release
measurements. It keeps failed-trial diagnostics, bounds orphan/process-pipe cleanup,
checkpoints atomically, validates actual wire versions and scenario exposure, and
records relay kernel receive loss. A failed transfer reports no successful goodput.
The [performance record](../PERFORMANCE_V4.md) keeps useful, wire and cipher bytes
separate and states local scheduling and endpoint-loss visibility limits.

Whole-branch review found that unpaced 12-fragment SERVER bursts could repeatedly
lose the same suffix in a small FIFO. A live 400-byte transfer at 10 Mb/s, 100 ms,
3,000-byte queues failed in both directions before DATA, with 15 reverse queue
drops per run. Handshake-only spacing was restored under the existing write
deadlines. Both
corrected cases completed with matching receipts and zero queue drops. The final
source also fixes public helper bounds, historical links and generated object-ID
error diagnostics. The separate whole-branch correction review found all four
findings addressed and no new issue in the fix.

All 30 final V4 performance trials passed, with 36 completed flows: six 8 MiB
clean trials and 24 one-MiB loss/jitter/size-threshold/contention trials. The
[performance record](../PERFORMANCE_V4.md) keeps all observations, baseline ordering,
measurement floors and the weaker jitter results explicit. It is not a claim of
universal transport superiority. The original latency relay also delivered
8 MiB at configured 100 ms RTT in both directions, with all 20,972 DATA cells
observed once at relay ingress, and 8,800 bytes at 300 ms in both directions with
all 22 observed once. These earlier successful samples do not establish that the
unshaped fixture is free of local receive-queue loss on every host.
See [8 MiB data](../audits/data/v4-latency-8388608-100.json) and
[300 ms data](../audits/data/v4-latency-8800-300.json).

## Hosted evidence and remaining gates

The first hosted run at published commit
[`acc7382bef3318ee585a7b6372618767c01481a0`](https://github.com/WebWalker3D/Quantum-Leap/commit/acc7382bef3318ee585a7b6372618767c01481a0)
passed all three Python reference jobs and all four fuzz campaigns. The Python
3.12 job actually ran its 27-test carrier suite with raw-socket privileges and
verified 4097-byte raw IPv4/IPv6 demos over each of protocols 253 and 254.
The [initial hosted evidence](../audits/data/v4-ci-initial.json) retains the job
identities, successful native observations and the failed Rust-job assertion.

The Rust job's 8 MiB latency case delivered exact bytes and a verified receipt,
then failed the relay's strict no-repair assertion. An unchanged local debug-build
reproduction recorded 1,034 repeated DATA cells, 1,034 UDP receive drops at the
Rust receiver, 249 at the Python sender and zero at the two relay sockets.
Preserving physical bundles while keeping default credit still produced 168
repeated cells and 111 receiver datagram drops. Those counters identify endpoint
overflow in the local reproduction. The hosted run did not collect them, so its
cause cannot be asserted from the log alone. This fixture is separate from the
physical-datagram performance harness and does not change the published timing
measurements or transport runtime.

The controlled latency witness now preserves bundles and records an explicit
96-cell receiver credit, keeping the full payload, authenticated receipt,
pipelining and once-observed/forwarded checks. That credit is a test-fixture
choice, not a universal operating-system buffer guarantee. Default-credit large
interoperation, controller tests and the 2048-position physical performance trials
remain separate evidence. The corrected hosted run below supplies actual native
Rust and cross-language execution; the earlier skipped steps are not counted as successes.

The corrected debug fixture passed both directions at 8 MiB/100 ms and
8800 bytes/300 ms, with every expected DATA cell observed and forwarded once.
Both owned relay sockets reported zero drops and unread bytes in all four runs.
The optimized 16-case matrix and all eight scoped harness tests also passed.
The [local diagnosis](../audits/data/v4-ci-latency-diagnosis.json) names the original
runtime tree; its variant labels identify each modified relay condition.
Corrected [8 MiB](../audits/data/v4-ci-latency-8m-local.json),
[300 ms](../audits/data/v4-ci-latency-300ms-local.json) and
[fault matrix](../audits/data/v4-ci-fault-matrix-local.json) data are retained.

## Successful hosted verification

Published executable source and verification tree:
[`9f5ac02b89b1532581171f36cf8a7b0fc3689a0c`](https://github.com/WebWalker3D/Quantum-Leap/commit/9f5ac02b89b1532581171f36cf8a7b0fc3689a0c).
The exact SHA appears in all five checkout logs. The runtime, build inputs and
physical performance harness match the measured clean local checkpoint, as
recorded in [build provenance](../audits/data/v4-build-provenance.json).
[Run 48335698025](https://github.com/WebWalker3D/Quantum-Leap/actions/runs/48335698025)
completed successfully. [Machine-readable evidence](../audits/data/v4-ci-final.json)
contains job/step status and actual decoded log observations.

| Hosted check | Actual result |
|---|---|
| Python 3.11, 3.12 and 3.13 installed-sdist suites | Each ran 201 tests with no failures and six explicit skips for unavailable Rust CLI/native privilege in those package invocations |
| Optimized Python transport checks | 30 tests per Python job, no failures |
| Rust source build, lint and ordinary suite | Pass; 78 tests passed, one raw-socket test ignored at this unprivileged stage |
| Python privileged native suite | 27 tests, OK; actual raw IPv4 and IPv6 exercised |
| Python and Rust native demos | Each implementation verified 4097 bytes over IPv4/253, IPv4/254, IPv6/253 and IPv6/254 |
| Native cross-language messages | All eight direction/family/protocol combinations verified 1,740,800 bytes each |
| Native IPv6/253 objects | Both directions verified 262,161 logical bytes |
| Rust privileged fragmentation-policy test | Actually executed: one passed, zero ignored; queried all four bound raw socket profiles |
| Corrected 8 MiB / 100 ms latency fixture | Both directions observed and forwarded all 20,972 cells once with credit 96, exact bytes and receipt; zero reported relay drops/unread bytes |
| Corrected 8800-byte / 300 ms latency fixture | Both directions observed and forwarded all 22 cells once; same acceptance and relay checks |
| Cross-language fault matrix | All 16 controlled cases passed |
| Hosted bounded fuzzing | Four campaigns completed without a finding: wire 317,646; IPv4 2,570,619; message 67,411; records 2,123 inputs, 31 reported seconds each |

The privileged results close the native-loopback gate for the experimental
release. They establish actual Linux kernel execution and socket-option policy,
not on-wire fragmentation behavior or reachability across arbitrary routed paths.
The hosted record does not replace an external construction/code audit, formal
modeling, a third implementation, sustained fuzzing, routed WAN measurement or
competing TCP/QUIC fairness evaluation. Evidence-only follow-up commits preserve
the tested executable sources.
