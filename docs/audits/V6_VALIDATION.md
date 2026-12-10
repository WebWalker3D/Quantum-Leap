# V6 implementation review and local validation

Assessment: **10 December 2026 (UTC)**. Software version **0.6.0**. This record
covers the V6 working tree: reusable **QLS6** sessions, the bounded **QSH6**
in-memory Shard representation, and the **QLE6** request/receipt example. The
existing QLP5 outer framing and QLO5/QLF5 object/file protocols remain in use.
It records completed local checks, not a published release or a claim that
hosted CI has passed. Earlier [V5 records](V5_0_5_1.md) are retained unchanged.

## Provenance and completed gates

The clean starting baseline was commit
`d831a8d3c83b3c2cb9994c3d7f60bbddc2739e6d`; that is the baseline identifier,
not a claim about the final V6 commit. The recorded environment used Python
3.12.16, cryptography 51.0.1, OpenSSL 4.1.1 and Rust 1.100.1. The baseline
already passed 100 Rust tests and the 242-test Python suite, subject to raw
socket privileges and initially absent Rust CLI checks. See the
[baseline summary](data/v6-baseline-summary.json).

| Gate | Completed result | Evidence |
|---|---|---|
| Rust all-target tests, locked dependencies | **120 passed, 0 failed, 1 ignored**; the ignored raw fragmentation check requires `CAP_NET_RAW` | [Log](data/v6-rust-gates.log) |
| Rust formatting, application and fuzz manifest | Both pass; checking fuzz formatting does not execute a fuzz campaign | [Commands and exits](data/v6-rust-gates.json) |
| Rust Clippy, all targets, warnings denied; locked build | Both pass | [Commands and exits](data/v6-rust-gates.json) |
| Python complete checkout suite, built Rust CLI present | **303 tests run, OK, 3 reported skips**, 69.518 s | [Log](data/v6-python-full.log) |
| Python optimized session and request/receipt suites | **48 tests run, OK, no skips**, 7.214 s | [Log](data/v6-python-optimized.log) |
| Tests from the extracted Python distribution | **303 tests run, OK, 6 reported skips**, 59.482 s | [Log](data/v6-distribution.log) |
| Optimized Rust binary | Locked release build and mixed-mode demo pass; five requests verified and accepted, one handshake | [Build](data/v6-release-build.log), [demo](data/v6-release-demo.json) |
| Installed legacy demo and installed V6 demo | Legacy demo verified 4,097 bytes; V6 demo accepted and verified five requests across Direct, Stream and Shard using one handshake, with confirmed close | [Log](data/v6-distribution.log) |

The Python numbers above reproduce `unittest` summaries rather than infer a
separate pass count: two raw IPv6 protocol subtests and one raw IPv4 test were
skipped for missing privileges. Distribution testing additionally skipped
three tests requiring the Rust executable, which is absent from an extracted
Python package. Those three checks pass in the complete checkout suite.

The evidence copies and their SHA-256 hashes are listed in the
[evidence manifest](data/v6-evidence-manifest.json). Only completed logs and
small metadata are included; package archives and executables are not copied
into this audit directory.

## General communication interoperability

[`tools/session_interop.py`](../../tools/session_interop.py) exercised separate
Python and Rust processes in both sender/receiver directions. Each successful
case used one admitted session, verified reconstructed content and authenticated
application receipts, and completed the requested batch. Direct, Stream and
Shard are all represented; these are in-memory communication tests.

| Trial | Completed result | Evidence |
|---|---|---|
| UDP/IPv4, both language directions, all three modes | **6/6 cases**, three verified requests per case | [JSONL](data/v6-session-interop.jsonl) |
| UDP/IPv6, both language directions, all three modes | **6/6 cases**, three verified requests per case | [JSONL](data/v6-session-ipv6.jsonl) |
| UDP fault proxy, both directions, all three modes | **6/6 cases**, three verified requests per case despite READY loss and record loss, duplication, delay and corruption; actual per-case fault counts are recorded | [JSONL](data/v6-session-faults.jsonl) |
| Live DATA key-epoch crossing | **2/2 directions**, each transferring **33,554,449 bytes (32 MiB + 17)** as one Stream request | [JSONL](data/v6-session-epoch.jsonl) |
| Wrong complete Shard basis | **2/2 expected rejections**, zero accepted receipts, sender reports `unconfirmed` | [JSONL](data/v6-session-wrong-basis.jsonl) |
| Wrong application context | **2/2 expected rejections**, zero accepted receipts, sender reports `unconfirmed` | [JSONL](data/v6-session-wrong-context.jsonl) |

The IPv4 and fault-proxy matrices were rerun after the final terminal-state
guard correction. The live epoch trials each sent 33,559 DATA-lane records,
crossing the 32,768-record epoch boundary with one handshake. They do not claim
that the FEEDBACK lane also crossed an epoch in those trials; fixed protection
vectors and unit tests cover lane separation and epoch behavior separately.

Each ordinary Shard case represented 3,145,800 logical bytes in 64,680 encoded
bytes for three related snapshots. That demonstrates reuse on the supplied
fixture, not a general compression ratio. `encoded_bytes` describes the
representation; session byte counters describe application bytes and do not
include every link/IP/record overhead. Timings and retransmission counters are
single local observations, not WAN throughput results or repeated performance
comparisons.

The negative cases deliberately have no authenticated acceptance receipt. A
sender timeout alone cannot establish that a remote application did not act;
the wrapper preserves `unconfirmed` rather than converting it to success or
automatically retrying with a different representation.

## Codec and shared vectors

The independently implemented codecs are
[`src/shard.rs`](../../src/shard.rs) and
[`quantum_leap/shards.py`](../../quantum_leap/shards.py). The exact grammar and
resource limits are in [SHARD_V6.md](../SHARD_V6.md). Five shared fixtures in
[`tests/shard_vectors.json`](../../tests/shard_vectors.json) compare exact
encoded bytes across languages, including a shifted-content fixture and the
RAW, ZERO, BASIS, REPEAT and RLE1 descriptor types. The codec imports no Shard
Rush source and adds no cryptographic primitive or dependency.

Coverage includes malformed/truncated descriptors, declared-size and chunk
limits, incorrect context, complete-basis mismatch (including unused basis
bytes), chunk and logical hash mismatch, invalid repeat references, RLE token
truncation and excessive expansion, and canonical fixed-RAW literal lengths.
The shifted vector reconstructs 262,191 bytes from a 35,093-byte representation.
The complete suite includes the codec's bounded malformed-input regressions;
these are not a new sustained fuzz campaign.

Logical input and basis are each limited to 64 MiB, with at most 16,384 chunks
and a 67,780,752-byte maximum pack. Optional compression is explicitly **RLE1**,
not Zstandard. Literal mode disables reuse and compression and gives a
representation length determined only by logical length. A failed decode
returns no reconstructed result to acceptance. These bounds do not promise a
64 MiB process RSS ceiling or a preemptive wall-clock codec deadline.

## Review findings resolved before completion

This was source review by another agent within the implementation team,
supported by focused regressions and fault injection. It was not an external
security audit. The reviewed integration had no remaining identified must-fix
issue after the following corrections and rechecks.

| Area and source | Finding and correction |
|---|---|
| Session credit and lifecycle: [`src/session.rs`](../../src/session.rs), [`quantum_leap/session.py`](../../quantum_leap/session.py) | Both implementations reject stream-consumed credit above connection-consumed credit and fresh duplicate FIN/RESET frames. Exact authenticated retransmissions retain their duplicate-ACK behavior. |
| Graceful and terminal close: same session sources | Python local close now drains accepted outbound work consistently with Rust. A locally acknowledged CLOSE emits one terminal event. Fresh DATA-lane admission stops after remote close or local CLOSE acknowledgement, while exact old ciphertext can still obtain its cached ACK. Already accepted queued events remain consumable without generating new terminal-state credit. |
| Fair scheduling and flight limits: same session sources | Python now limits control bursts to eight when application work is runnable. Both implementations reserve 64 flight positions for control/lifecycle progress; FIN/RESET can use those reserved positions. This is bounded local progress coverage, not a WAN fairness proof. |
| Native reflected ciphertext: same session sources | Exact outstanding DATA ciphertext and the current ACK image are recognized before AEAD processing, in addition to the bounded recent-image cache. Regressions clear that cache, inject many reflected copies, then verify legitimate peer traffic still authenticates. |
| Request/receipt wrapper: [`src/session_cli.rs`](../../src/session_cli.rs), [`quantum_leap/session_cli.py`](../../quantum_leap/session_cli.py) | Operation IDs use immutable bytes; atomic enqueue backpressure is handled without false acceptance. The wrapper rejects duplicate generated IDs, preflights request/stream/aggregate limits before encoding, and checks deadlines around codec work and before acceptance. |
| Outcome reporting: same CLI sources | Request framing binds context and mode; receipts bind the matching operation ID, context, logical length and logical digest. Partial failures retain unconfirmed-operation diagnostics. Cleanup failure no longer erases already verified receipts; `close_confirmed` reports cleanup separately. Invalid framing, context, basis or reconstructed hash cannot publish an accepted request. |

Focused request/receipt regressions are in
[`tests/test_session_cli.py`](../../tests/test_session_cli.py); session
regressions are in [`tests/test_session.py`](../../tests/test_session.py) and
the Rust session test module. All are included in the full gate logs above.

The crypto integration review covered
[`src/crypto.rs`](../../src/crypto.rs),
[`src/admission.rs`](../../src/admission.rs),
[`quantum_leap/crypto.py`](../../quantum_leap/crypto.py), and both session
engines. It checked consuming ownership of the admitted base protection,
domain-separated DATA/FEEDBACK roots and session identifiers, monotonic record
numbers, exact ciphertext retransmission, replay rejection, and provider
failure without re-enabling consumed protection. The 8,192-record flight span
is below the 16,384-record replay window and the 32,768-record key epoch.
Independent fixed vectors and focused provider-failure tests support these
checks; they do not constitute a formal cryptographic proof.

## Retained durable-file interoperability

The legacy file harness transferred **25,165,841 bytes (24 MiB + 17)** in both
initial language directions, deliberately stopped both processes after a
durable **8,388,608-byte (8 MiB)** checkpoint, switched sender and receiver
implementation languages, and resumed to COMMITTED. Both trials report
`passed: true`, no errors, successful resumed endpoints and the exact final
length. The complete SHA-256 is
`b990b5b787537279a3c7ef0dce3b4c4a61b026ec433f11854c977160d04e175d`.
See the [raw resume log](data/v6-legacy-file-resume.log).

The fixture uses a complete basis and mixed RAW/BASIS/REPEAT/ZERO recipes;
it is not a fresh high-entropy file benchmark. The intentional killed phase
is expected evidence of interruption, not a failed completed trial. This
verifies retained QLO5/QLF5 checkpoint compatibility; it does not add durable
resume to QLS6 sessions or restore old traffic keys.

## Package verification and remaining limits

The source archive and wheel were built and checked locally as version 0.6.0.
The source distribution contains the new session and Shard tests and shared
vectors. Its extracted tests and installed legacy/V6 demos passed as recorded
above. [Verification metadata](data/v6-distribution-verification.json) records
the archive sizes and SHA-256 hashes, setuptools 84.2.1 and wheel builder
0.48.0. Installation used the supplied preinstalled dependencies and
`pip --no-deps`; this was not a fresh online dependency-resolution test.
These QA archives preceded this report and the evidence additions. Their
hashes identify those local QA artifacts, not a published release or an
archive rebuilt from a final commit.

Native raw-IP execution was unavailable locally because `CAP_NET_RAW` is
absent. The updated [hosted workflow](../../.github/workflows/tests.yml)
contains privileged V6 demos and interoperability gates using experimental
protocols 253/254 and IPv4/IPv6. Their hosted execution is **pending in this
record**; local UDP success and skipped raw tests are not native-path success.

No external Daybreak scan, independent cryptographic audit, new sustained fuzz
campaign, routed-WAN benchmark, Internet traversal validation, side-channel
audit or broad filesystem/power-loss qualification was performed in this V6
pass. Deterministic tests and local fault injection cover specific failures,
not every network schedule, hostile input or platform. Application persistence,
authorization of a peer's basis and reconciliation after an unconfirmed
operation remain application responsibilities. See
[COMMUNICATION_V6.md](../COMMUNICATION_V6.md), [SECURITY.md](../../SECURITY.md) and
[SHARD_V6.md](../SHARD_V6.md) for the corresponding API and limits.
