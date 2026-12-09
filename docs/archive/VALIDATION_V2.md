# Quantum Leap v2 validation record

Recorded 8 December 2026 for QLP2 / software 0.2.0. These are checks on specific
source, providers and environments. They do not establish an external audit,
complete vulnerability inventory, formal security proof, production readiness,
universal Internet reachability or a performance advantage over TCP/QUIC.
Historical v1 results are in [archive/VALIDATION_V1.md](VALIDATION_V1.md)
and are not counted as v2 evidence.

## Final local environment

| Component | Tested value |
|---|---|
| Platform | Linux x86-64, glibc 2.41, unprivileged process |
| Rust | 1.100.1 (20ddd0171, 2026-11-25), pinned in rust-toolchain.toml |
| Fuzz compiler | 1.102.0-nightly (0d885462f, 2026-12-07), nightly-2026-12-08 |
| cargo-fuzz | 0.13.2 |
| Python | CPython 3.12.16 |
| Final PyCA wheel | cryptography 51.0.1 |
| PyCA cryptographic backend | OpenSSL 4.1.1, 1 December2026 |
| Rust ML-KEM / ML-DSA | 0.3.6 / 0.1.2, with zeroization features |
| Rust filesystem dependency | rustix 1.1.6 |

The earlier development suites used cryptography 50.0.2/OpenSSL 4.0.3. A final
advisory review found patched upstream wheels excluded by the old `<51` range.
The release now requires `cryptography>=51.0.1,<52.0.0`; the full Python suite,
fixed vectors and maximum-size two-way interoperation were rerun with 51.0.1.
The standard library has a separate OpenSSL dependency; version and reachability
qualifications are in [the advisory review](../audits/V2_DEPENDENCIES.md).

## Completed local gates

| Check | Observed final result |
|---|---|
| Rust unit/integration tests, all targets and features |37 passed;0 failed/ignored |
| Python full suite with final provider |89 collected;88 passed;1 native-capability skip,22.287s |
| Application/fuzz formatting |Passed |
| Application Clippy, all targets/features, warnings denied |Passed |
| Fuzz-bin Clippy with locked dependencies, warnings denied |Passed |
| Locked Rust debug build and four sanitizer fuzz binaries |Passed |
| Independent public fixture checker |KEM, signatures, transcript, Finished, AUTH, roots and epochs0/1/2 matched |
| Checker under Python optimization |Original fixture accepted; deliberately altered epoch material rejected |
| Two-way UDP interoperation, default1,310,976 bytes |Both directions passed across first key rotation |
| Two-way UDP interoperation, maximum8,388,608 bytes, final provider |Both directions passed through epoch7; byte equality and both authenticated receipts checked |
| Independent review empty-message interoperation |Both Rust/Python directions passed |
| Closed-stdout CLI transfer checks |Successful output/receipts retained zero exit status; competing/failed output cases separately covered |
| Git whitespace validation |Passed |

The full Rust gate was run on the final implementation, including the final
first-RECEIPT route-error regression. The default interoperation preceded the
provider refresh; the maximum-size two-way test and fixed vectors were then
rerun on the final provider and final Rust binary.

Default interoperability SHA-256:

```text
6e978a8cfd60f5364bed0472421f602193e07bedc7b98fd22c784d2322298b1d
```

Maximum-size interoperability SHA-256:

```text
7d212b9c884f5c77896de960ae17cc341cda43b14d6a971f34ca29ebd4badf7f
```

Each transfer verifies the actual received file and independently computed
plaintext digest, plus the sender and receiver completion output. The tools
import seeds/pins across implementations. These are real loopback sockets,
not a simulated transport or WAN performance benchmark.

Reproduction:

```bash
cargo fmt --all -- --check
cargo fmt --manifest-path fuzz/Cargo.toml -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-targets --all-features
cargo build --locked
cargo clippy --locked --manifest-path fuzz/Cargo.toml --bins -- -D warnings
python -m pip install . 'cryptography==51.0.1'
python -m unittest discover -s tests -v
python tools/check_vectors.py
python -O tools/check_vectors.py
python tools/interop.py
python tools/interop.py --size 8388608 --timeout 120
```

## Regression coverage and review

The tests cover incorrect pins, role/carrier/version binding, exact fragment
bounds, provider failures, one-use activation and client proof ordering,
copy/fork/thread/reentrancy rejection, forged next epochs, lifetime failed-tag
accounting, authenticated-progress timers, context and work budgets, one confirmed
candidate failing while another succeeds, cached retransmission and delayed
routing errors, receipt preparation before callback, post-acceptance failures,
empty terminal messages, mutable-input rejection, and filesystem races/errors.

Filesystem tests include complete-only publication, independent competing
writers, existing/dangling destinations, symlink/FIFO/device rejection, actual
read bounds, directory anchoring, seed ownership/modes, failed write/fsync/link
and post-publication cleanup errors. UID0 ownership behavior was checked through
the actual predicates and deterministic metadata tests while unprivileged; that
is not an executed privileged hostile-directory experiment.

The v2 reviews found and closed additional implementation issues after the v1
redesign: candidate failure isolation, delayed route errors including first
receipt recovery, idle retention deadlines, supplied-socket carrier validation,
fallible Rust KEM entropy, optimized-checker comparisons, seed trust under root,
and postcommit CLI diagnostics. [Findings and dispositions](../audits/V2_REMEDIATION.md)
link the individual review records. These are development reviews, not an
independent external cryptographic audit.

## Coverage-guided fuzz campaigns

Four final local campaigns each used 30 seconds requested (31 seconds reported),
seed 20261208, maximum input16,384 bytes and a 5-second per-input timeout. The
sanitizer-enabled binaries were built with the pinned nightly/cargo-fuzz and run
against independent copies of the tracked seed corpora. Campaigns ran concurrently;
execution rates are not benchmark results.

| Target | Executed inputs | Result |
|---|---:|---|
| wire |627,556 |Exit0; no panic, assertion failure or ASan report |
| ipv4 |5,584,988 |Exit0; no panic, assertion failure or ASan report |
| message |2,988,272 |Exit0; no panic, assertion failure or ASan report |
| records |113,132 |Exit0; no panic, assertion failure or ASan report |
| Total |9,313,948 |Executions across runs, not unique inputs or a coverage percentage |

`wire` checks canonical collection and malformed envelopes. `ipv4` checks
bounded delivered IPv4 framing. `message` asserts unchanged state on rejected
input, consistent appended bytes and terminal completion. `records` uses public
fixed test roots and bounded command traces crossing an epoch boundary, asserting
authentication-before-state-change, replay/range rejection and exact bad-tag
accounting. It does not fuzz an operational key or the complete authenticated
handshake, concurrent network scheduler, crypto primitive implementation or
filesystem. The test hook exists only with the explicit `fuzzing` feature.

Local LeakSanitizer cannot inspect this host's process state and failed at exit
during the initial smoke attempt. Completed local campaigns used
`ASAN_OPTIONS=detect_leaks=0`; address instrumentation and assertions remained
active. No local leak-detection result is claimed. CI retains normal sanitizer
settings. The earlier 1,000-input smoke is excluded from the table.

```bash
cargo +nightly-2026-12-08 install cargo-fuzz --version 0.13.2 --locked
mkdir -p fuzz/corpus/records
cp fuzz/seeds/records/* fuzz/corpus/records/
cargo +nightly-2026-12-08 fuzz run records fuzz/corpus/records -- \
  -max_total_time=30 -max_len=16384 -timeout=5 \
  -seed=20261208 -print_final_stats=1
```

Run the other targets with their corresponding seed directories. Short campaigns complement longer sustained
stateful fuzzing; they do not make absence of vulnerabilities likely by themselves.

## Native IP and hosted CI

The local workspace lacks CAP_NET_RAW. The capability-dependent Python test
skips and a direct native attempt returns EPERM. Neither is counted as native
success, and neither profile falls back to UDP.

GitHub Actions [run 2](https://github.com/WebWalker3D/Quantum-Leap/actions/runs/48180106376)
completed successfully on the published implementation commit
[`374ab55`](https://github.com/WebWalker3D/Quantum-Leap/commit/374ab55a1ffab3888298aaa7df13f4344a195683).
All five jobs passed: Python 3.11,3.12 and 3.13, Rust, and fuzzing.

| Observed hosted check | Result |
|---|---|
| Python 3.11/3.12/3.13 full suites |Each ran 89 tests: 88 passed and the unprivileged native test skipped |
| Actual Python crypto provider |Each reported cryptography 51.0.1 and OpenSSL 4.1.1 |
| Privileged Python carrier suite |17/17 passed, including actual raw IPv4 loopback |
| Python native demos |4097 bytes verified separately on IP protocols 253 and 254 |
| Rust formatting, Clippy, locked build and tests |Passed; 37 tests passed |
| Rust native demos |4097 bytes verified separately on IP protocols 253 and 254 |
| Two-way UDP interoperation |1,310,976 bytes verified in each direction |
| Two-way native protocol 253 interoperation |1,310,976 bytes verified in each direction, without TCP/UDP |
| Two-way native protocol 254 interoperation |1,310,976 bytes verified in each direction, without TCP/UDP |
| Independent fixed transcript/epoch vectors |Passed with the final provider |

Both native cross-language modes verified the default digest listed above and
crossed the traffic-key rotation boundary. The raw commands ran with local
privileges on the isolated Linux runner; the unprivileged skips did not replace
these checks. The implementation retains explicit carrier selection and no
fallback.

The hosted sanitizer campaigns used the tracked seed corpora, the same 30-second
requested budget, seed 20261208, 16,384-byte input cap and 5-second input timeout.
The workflow applied no local LeakSanitizer override. All four exited 0 without a
sanitizer report or invariant failure:

| Hosted fuzz target | Executed inputs | Reported duration |
|---|---:|---:|
| wire |505,899 |31 seconds |
| ipv4 |5,334,139 |31 seconds |
| message |3,013,675 |31 seconds |
| records |107,182 |31 seconds |
| Total |8,960,895 |Four bounded campaigns |

Together the final local and hosted campaigns executed 18,274,843 inputs across
eight runs. This counts executions, not unique inputs, coverage completeness or
security strength. The documentation-only follow-up recording this run changes
only this validation record; tested source, dependency locks, vectors and workflow
remain identical to the successful implementation commit.

Even a successful hosted raw-loopback run does not demonstrate that a remote ISP,
NAT or firewall passes experimental protocols. Native traffic uses no TCP/UDP
header, but still needs a permitted IP path and raw-socket privilege.

## Dependency assurance and remaining work

The [dependency review](../audits/V2_DEPENDENCIES.md) records exact lockfile hashes,
RustSec snapshot and upstream OpenSSL/PyCA source checks. No checked RustSec record
placed a locked version outside its patched range. The tested replacement PyCA
backend had no affected-version matches in its branch index at the review date.
This excludes neither unknown vulnerabilities nor risks in other platforms,
provider builds, the host interpreter or toolchain. No FIPS validation is claimed.

Remaining evidence: external construction/code audit, sustained stateful fuzzing,
third-party interoperation, realistic congestion/fairness/loss and NAT/MTU trials,
operational key lifecycle and platform/secret-erasure assessment. The roadmap
keeps those separate from the implemented experimental message profile.
