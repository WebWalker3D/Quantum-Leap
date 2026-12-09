> Historical V3 evidence. Original release: [5b3e593](https://github.com/WebWalker3D/Quantum-Leap/tree/5b3e5930be3ceabf5c9f203313154a2a316e920c).
> These are V3 results, not V4 results.

# QLP3 validation record

Assessment date: **9 December 2026**. Wire version **3**, software **0.3.0**.
These are completed checks of the specified builds and cases, not a formal
security proof, independent external audit, exhaustive vulnerability search or
claim about arbitrary Internet paths. Historical V2 evidence remains in
[archive/VALIDATION_V2.md](../archive/VALIDATION_V2.md).

## Source and environment

The review began at public baseline
[`cd2572d6282356630ecc0780d4a4f3b6dfe39d41`](https://github.com/WebWalker3D/Quantum-Leap/commit/cd2572d6282356630ecc0780d4a4f3b6dfe39d41).
V3 runtime code and verification tools were frozen at local checkpoint
`e170e7d4bfeb2e0058c5ea15665665eba621e148` after all scoped fixes were re-reviewed.
The later local checkpoint `22e2deae7e15c508ec112813250ee72a15064983` merged the
concurrent public CPAL-1.0 commit
[`a3fb22658ed854ce4732e2d0a75b7e152d662dee`](https://github.com/WebWalker3D/Quantum-Leap/commit/a3fb22658ed854ce4732e2d0a75b7e152d662dee).
Every Rust/Python executable body was compared byte for byte before/after that
merge, removing only its new leading license notice. Package/license metadata
changed; no protocol behavior did. Build and installed-distribution checks were
repeated after the merge. The final whole-branch review then led to CLI/output, interop-tool and stable
specification-index fixes at local checkpoint `d23d86a24eac1e07e50aecf1e05dca0ffbe5fd89`. Those six files
received targeted tests plus repeated complete installed and optimized suites.
The cryptographic engine, transport, carriers and Rust code did not change.
Subsequent evidence-document edits are separate from tested source/tool bodies.

| Component | Local validation environment |
|---|---|
| Stable Rust | 1.100.1 (`20ddd0171`, 25 November 2026) |
| Fuzz compiler | nightly-2026-12-08; rustc 1.102.0-nightly (`0d885462f`, 7 December 2026) |
| cargo-fuzz | 0.13.2 |
| Python | CPython 3.12.16 |
| cryptography | 51.0.1 |
| Actual PyCA provider | OpenSSL 4.1.1, 1 December 2026 |
| Supporting Python packages | CFFI 2.1.1, pycparser 3.12 |
| Distribution builders | setuptools 84.2.1, wheel 0.48.0 |
| OS / local native privilege | Linux; this workspace lacks `CAP_NET_RAW` |

The dated [dependency report](../audits/V3_DEPENDENCIES.md) records both lockfile
hashes, the RustSec/PyPI/OpenSSL comparison and its limits. The host standard
library's separate OpenSSL version is not the provider used for QLP cryptography.

## Local build and test results

| Check | Completed result |
|---|---|
| Rust application and fuzz formatting | Pass |
| `cargo clippy --locked --all-targets -- -D warnings` | Pass |
| `cargo test --locked --all-targets` | 57 tests passed, zero failures |
| `cargo build --locked` | Pass |
| Installed sdist-built Python wheel, full suite | 137 collected; 136 passed, one native-capability skip |
| Complete source Python suite under `-O` | 137 collected; 136 passed, one native-capability skip |
| Fixed independent QLP3 checker | Pass normally and under `-O`, including from the sdist outside checkout |
| Installed module and console entry points | Both report 0.3.0; console UDP demo verifies 4097 bytes |
| Extracted Cargo package regression | Library tests compile without the nested fuzz seed; replay-boundary witness test passes |
| Ordinary UDP Rust/Python interoperation | Both directions verify the full 8 MiB maximum |
| Strict controlled fault matrix | All 16 cases pass, including optimized execution of the tool |
| Lossless 100 ms injected RTT | Both directions verify 8 MiB with zero DATA retransmissions |
| Lossless 300 ms injected RTT | Both directions verify eight chunks with zero DATA retransmissions |
| Local instrumented fuzz campaigns | All four complete without a crash/assertion; details below |
| Real local raw 253/254 execution | Not available here; the capability skip is not passing native evidence |

The merged-license rebuild repeated formatting and all-target Clippy/build.
After the final review fixes, the complete installed and optimized suites each
passed 137 collected / 136 passed / one capability skip, with the actual Rust CLI
supplied for cross-language CLI tests. The full Rust suite, instrumented fuzz
and fault/latency measurements predate only the license notices and these
CLI/helper corrections; their cryptographic/transport bodies remain unchanged.
Hosted CI independently checks the final published tree as described below.

The [implementation review record](../audits/V3_FINAL_REVIEW.md) explains the
frozen-diff reviews and scoped fix verification. Tests cover specific assertions,
including transcript/service/pin binding, retired owners, provider failures,
nonce reservation, epoch/replay boundaries, ACK geometry, delivery uncertainty,
callback timing, context deadlines, file publication and real CLI exit statuses.
The presence of these tests is not a proof that every execution satisfies them.

## Interoperation and controlled network faults

[tools/interop.py](../../tools/interop.py) exchanges identity formats between the
two implementations, transfers the actual bytes and verifies sender/receiver
digests and output equality. The full-limit local UDP run used:

```
python tools/interop.py --size 8388608 --timeout 120
```

Both directions verified 8,388,608 bytes with SHA-256
`7d212b9c884f5c77896de960ae17cc341cda43b14d6a971f34ca29ebd4badf7f`.

The [controlled relay](../../tools/fault_matrix.py) uses loopback sockets owned by
the test. Its eight scenarios run in each language direction. Negative cases
must reach the stated flight or acceptance phase under a single SID; merely
returning a nonzero exit status is insufficient.

| Scenario, in each direction | Required observation and result |
|---|---|
| Combined faults, 1,128,617 bytes | Drop selected DATA and ACK, duplicate exact DATA, inject an invalid tag, force sequence 1024 before 1023, drop the first receipt; exact file and verified receipt recovered |
| Latency, 70,400 bytes / 100 ms RTT | All 64 DATA chunks sent/forwarded exactly once; matching output and receipt |
| Wrong service | Complete INIT reaches receiver; no SERVER, AUTH or application DATA |
| Wrong expected client pin | SERVER and client AUTH reach their gates; no application DATA/output |
| Wrong expected server pin | Complete SERVER reaches initiator; no client AUTH or application DATA |
| Publication conflict after readiness | All DATA reaches receiver; callback reports destination conflict, existing sentinel remains, no receipt; receiver exits 1 and sender 3 |
| All receipts lost | Actual acceptance receipts observed then suppressed, none forwarded; exact output exists, receiver exits 0 and sender 3 |
| Every first DATA lost | Actual first DATA drops, no DATA forwarded/accepted; receiver exits 1 and sender 3 |

All 16 cases passed. Raw JSON with the actual elapsed times, wire counts, exit
statuses and byte hashes is in
[v3-fault-matrix.json](../audits/data/v3-fault-matrix.json).
The relay counts wire DATA separately from CLOSE. Its flight estimate is only
an observation: it cannot see which forwarded ACKs the sender has consumed or
the sender's earliest outstanding position. Deterministic sender-state tests,
not that estimate alone, check the 16-position aperture.

## Maximum message and elevated RTT

The lossless relay adds half the configured RTT to each direction. It imposes
no bandwidth cap, finite bottleneck queue, competing flow or randomized jitter.
Elapsed time includes startup, handshake and process completion. The debug Rust
build and Python runtime have different scheduling and CPU costs. These are
single controlled runs, not a rigorous comparative throughput benchmark.

| Direction | Payload | Injected RTT | Elapsed | DATA transmissions / retransmissions |
|---|---:|---:|---:|---:|
| Python to Rust | 8,388,608 bytes | 100 ms | 55.285 s | 7,627 / 0 |
| Rust to Python | 8,388,608 bytes | 100 ms | 89.499 s | 7,627 / 0 |
| Python to Rust | 8,800 bytes | 300 ms | 2.470 s | 8 / 0 |
| Rust to Python | 8,800 bytes | 300 ms | 2.485 s | 8 / 0 |

Every run verified complete bytes, independent digest and authenticated receipt.
The strict latency gate requires each expected DATA index exactly once, correct
forwarded count and a forwarded receipt. See
[v3-latency-8m.json](../audits/data/v3-latency-8m.json) and
[v3-latency-300ms.json](../audits/data/v3-latency-300ms.json).

```
python tools/fault_matrix.py --case latency --latency-bytes 8388608 --latency-rtt-ms 100 --latency-timeout 180
python tools/fault_matrix.py --case latency --latency-bytes 8800 --latency-rtt-ms 300 --latency-timeout 20
```

For comparison, V2's one-1100-byte-chunk-per-round-trip geometry has an ideal
8 MiB DATA-only floor of 7,627 × 0.1 = 762.7 seconds at 100 ms RTT, already beyond
its 600-second default. That is a calculation, not a completed V2 8 MiB run.
The V2 audit's actual eight-chunk/300 ms experiment sent each DATA twice. V3's
completed cases demonstrate removal of those two specific bottlenecks.
They do not establish superiority to TCP/QUIC or Internet congestion fairness.
V3 still has only about 17.6 KiB of outstanding chunk capacity.

## Installed-distribution verification

[tools/check_distribution.py](../../tools/check_distribution.py) builds an sdist,
unpacks it, builds its wheel, installs that wheel into a target directory with
`pip --no-index --no-deps`, and executes from a third working directory outside
the source checkout. It asserts that `quantum_leap.__file__` resolves inside the
installed target. It compares relative paths and SHA-256 values for all source
test files against the unpacked sdist, including ten test modules, and requires
the relay helper, public vector and independent checker. It then tests both
entry points, the fixture checker in normal/optimized modes, the entire suite
from the sdist, and an actual installed-console UDP demo.

The final review-fix run supplied the rebuilt Rust binary to the CLI tests through
`QLP_TEST_RUST_BINARY`. The only skip was the unavailable raw capability.
Dependencies came from preinstalled site packages and the supplied dependency
directory on `PYTHONPATH`. The check isolates the **project package**; it does
not claim a fresh dependency resolver or fully empty runtime environment.

Built artifacts from the six frozen final-review fixes, subsequently committed
as `d23d86a` (before later evidence-only documentation updates):

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| `quantum_leap_transport-0.3.0.tar.gz` | 135,132 | `945b379f1437701613563dd2d13f769be8b34ee63ecf3b61d44b203d6880821a` |
| `quantum_leap_transport-0.3.0-py3-none-any.whl` | 51,958 | `87c1391929829ea608c216a57c62f6f4579633a0460dac25a55d3cb5882cb9dc` |

The existing table-form license metadata emits a setuptools deprecation warning;
the build and license inclusion checks still pass. That metadata was preserved
from the concurrent license commit.

These hashes identify the tested build artifacts, not reproducible-build claims
or a published package-registry release. Source distributions may change when
included documentation or archive timestamps change. The current deliverable is
the repository; no package registry or production deployment was performed.

## Instrumented fuzzing

Each target was built with `cargo-fuzz 0.13.2` and
`nightly-2026-12-08`, seeded from its committed corpus, and run with:

```
-max_total_time=30 -max_len=16384 -timeout=5 -seed=20261209 -print_final_stats=1
```

The four local instrumented executables ran concurrently, each reporting about
31 seconds including termination. AddressSanitizer was enabled;
`ASAN_OPTIONS=detect_leaks=0` disabled leak detection locally. This qualification
is separate from the hosted job's sanitizer defaults.

| Target | Executions | Observed result |
|---|---:|---|
| Wire/header and canonical fragment collector | 276,423 | Completed, no crash/assertion |
| IPv4 envelope and native protocol decoding | 967,932 | Completed, no crash/assertion |
| Message parsing and bounded assembly | 106,549 | Completed, no crash/assertion |
| Authenticated record/replay state model | 39,500 | Completed, no crash/assertion |
| **Total** | **1,390,404** | Four bounded campaigns |

Executions include repeats and are not counts of unique tests, paths or security
properties. IPv4 and message targets require explicit positive witnesses;
the record model exercises retained epochs and replay distances 63/64; wire
collector models plus positive unit/vector tests provide separate valid-input
evidence. These short campaigns do not establish sustained fuzz coverage, whole
handshake/state-machine coverage, leak freedom, secret erasure or side-channel
resistance. Fuzz instrumentation and protocol primitives also have their own
trusted dependencies. Commands and statistics are retained in
[v3-local-summary.json](../audits/data/v3-local-summary.json).

## Hosted CI and publication provenance

**All five jobs passed** in [GitHub Actions run 4](https://github.com/WebWalker3D/Quantum-Leap/actions/runs/48305656082)
for published source
[`8366a90eb212e52475dc50965959bba8668caca5`](https://github.com/WebWalker3D/Quantum-Leap/commit/8366a90eb212e52475dc50965959bba8668caca5).
The run's overall conclusion was success. Job logs were inspected for actual
test results, providers, native invocations, output hashes and fuzz completion.
The machine-readable record is [v3-hosted-ci.json](../audits/data/v3-hosted-ci.json).

The published source tree is
`eabff654d4571712813d8c67faecae3c53cd8bc6`, exactly matching local reviewed-and-documented
checkpoint `26d662f98710f6d1b486416098a0a6f987118e67`. The GitHub-created tree and
the subsequently fetched Git tree both matched that value, and their file diff
was empty. Publication used a non-forced expected-parent update after preserving
the concurrent CPAL commit. The commit contains no co-author trailer.
This completed CI record was added afterward as a documentation-only follow-up;
the tested source SHA above remains the build/test reference. Source, tests,
fixtures, manifests, locks and workflow are unchanged by that follow-up.

| Hosted job | Completed evidence |
|---|---|
| Python 3.11.18 | Installed sdist-built wheel: 137 collected, 135 passed, two explicit skips; 24 optimized transport tests passed |
| Python 3.12.16 | Same installed/optimized checks; additionally all 19 carrier tests passed with privileges, plus actual raw 253 and 254 demos |
| Python 3.13.18 | Installed sdist-built wheel: 137 collected, 135 passed, two explicit skips; 24 optimized transport tests passed |
| Rust 1.100.1 | Formatting, all-target Clippy, all 57 tests, build, all four Python/Rust CLI tests, fixed vectors, UDP demo, two-way 8 MiB transfer, all 16 fault cases, both RTT scenarios, raw demos and two-way native interoperation passed |
| Fuzz | All four instrumented 30-second campaigns completed under pinned nightly/cargo-fuzz with no crash/assertion |

The unprivileged Python matrix's two skips were the missing raw capability and
the Rust binary built in the separate Rust job. They were not counted as passes.
The privileged Python 3.12 carrier job and separate actual Rust/Python CLI job
exercise those respective cases. All three Python jobs reported cryptography
51.0.1 with the actual OpenSSL 4.1.1 provider; the 3.13 job's allowed dependency
range resolved to that same version.

### Real native execution

The privileged Python job verified 4097-byte demos separately over protocol
253 and protocol 254. The Rust job ran its two explicit raw-carrier demos and
then both commands below successfully:

```
sudo "$(command -v python)" tools/interop.py --ip-protocol 253
sudo "$(command -v python)" tools/interop.py --ip-protocol 254
```

For **each protocol**, Python-to-Rust and Rust-to-Python verified **1,310,976
bytes** with SHA-256
`6e978a8cfd60f5364bed0472421f602193e07bedc7b98fd22c784d2322298b1d`.
These four actual transfers cross the 1024-record epoch boundary. The selected
carrier is the Linux raw socket profile, with no TCP/UDP wrapper or fallback.
This is native Linux loopback evidence, not separate-host/NAT/firewall or public
Internet reachability evidence.

### Hosted latency and fuzz repetitions

The final source repeated the large and elevated-RTT cases successfully:

| Direction | Payload / injected RTT | Elapsed | DATA retransmissions |
|---|---|---:|---:|
| Python to Rust | 8 MiB / 100 ms | 53.634 s | 0 |
| Rust to Python | 8 MiB / 100 ms | 69.697 s | 0 |
| Python to Rust | 8800 bytes / 300 ms | 2.410 s | 0 |
| Rust to Python | 8800 bytes / 300 ms | 2.433 s | 0 |

Every 8 MiB run sent each of its 7627 DATA chunks exactly once and verified the
complete output and receipt. The same controlled-measurement qualifications
above apply; differences from local times are not universal performance claims.

Hosted fuzz executions were **555,922 wire**, **3,888,676 IPv4**, **318,604
message**, and **116,271 records**, totaling **4,879,473**. Each target reported
31 elapsed seconds for its 30-second configured campaign, with seed 20261209,
maximum length 16384 and per-input timeout five seconds. The workflow uses the
cargo-fuzz AddressSanitizer defaults without the local `ASAN_OPTIONS` override.
No crash or assertion failure was reported. These execution counts still
include repeated inputs and do not establish exhaustive coverage or leak freedom.

## Evidence still outstanding

- Independent external review of the complete authenticated key exchange and
  implementation; formal construction/state-machine analysis and externally
  authored vectors or a third implementation.
- Sustained stateful fuzzing, broader provider/concurrency/platform fault testing,
  constant-time and secret-lifecycle assessment. Known GHASH/POLYVAL erasure
  limits remain documented.
- Separate-host routed trials, real NAT/firewall behavior, MTU/fragmentation
  black holes, bandwidth/queue limits, jitter, outages, competing-flow fairness
  and resource-exhaustion measurements. Loopback raw sockets establish none of
  these by themselves.
- Operational trust provisioning, signing-key revocation/recovery, durable
  application deduplication and service authorization/gateway design.

The [protocol](../PROTOCOL_V3.md), [security model](../../SECURITY.md) and
[roadmap](../ROADMAP.md) retain these boundaries. Tests cannot turn a policy-blocked
native path into a reachable one, remove IP from unchanged Internet routers,
recover from compromised endpoints or make lost-receipt transactions exactly
once across new sessions.
