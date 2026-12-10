# Quantum Leap 6.2.0 validation

This record covers the local implementation and integration checks performed
on 10 December 2026 for the 6.2.0 task branch, based on merged 6.1.0 main
`cc3536718aa7a51c431cf887f97fb5c11d02c5f9`. Exact-commit hosted workflow results
are attached to the pull request and are required before merging. Local
results do not substitute for those gates.

The upstream mechanism reference is Shard Rush 0.4.0/SRP/3, commit
`53678038fe573396e9e6fbb141bbc9543074fed0`. QL retains its independent pinned
transport and cryptography. This is functional validation and internal review,
not an external security audit or WAN throughput qualification.

## Local gates

The local runtime was Python 3.12.16 with cryptography 51.0.1 and Rust 1.100.1.
The new file implementation and the retained profiles were checked together.

| Gate | Observed result |
|---|---|
| Sdist inventory, wheel built from sdist, installed outside the checkout | Passed; version 6.2.0, all 19 operator entry points verified, independent legacy vectors and both installed demos passed |
| Complete installed Python suite | 422 tests; successful with 12 reported environment/absent-Rust-binary skips |
| Complete optimized Python suite | 421 tests; successful with nine local environment skips; the subsequent sender-diagnostics change also passed the final optimized 23-test QLF6/adversarial suite |
| Final QLF6 plus independent adversarial Python suite | 23/23 passed, including the sender diagnostic callback failure regression |
| QLCP QLF6 adapter tests | 10/10 passed, including actual IPv4/IPv6 push/pull and sparse restart |
| CLI outcome tests with the Rust binary present | 7/7 passed |
| Rust all-target tests | 149 passed, none failed; one raw-IP privilege test intentionally ignored locally |
| Rust all-target Clippy with `-D warnings` | Passed |
| Rust formatting and diff whitespace check | Passed |
| Rust debug and optimized release builds | Passed |

The full optimized run preceded the final diagnostics-only callback wiring;
the final focused optimized run and complete installed suite include that
wiring. The later harness-only session-ID observer was exercised separately
in the real rotation trial below. Hosted CI rebuilds and tests the final source
snapshot, including that observer.

Reproduction commands include:

```bash
python tools/check_distribution.py
python -O -m unittest discover -s tests -v
python -O -m unittest discover -s tests -p 'test_file_v6*.py' -v
cargo +1.100.1 fmt --all -- --check
cargo +1.100.1 clippy --locked --all-targets -- -D warnings
cargo +1.100.1 test --locked --all-targets
cargo +1.100.1 build --release --locked
```

## File and session interoperability

The [compact transfer evidence](data/ql62-transfer-validation.json) records
both language directions, complete receipt values, actual relay fault counts,
legacy interrupted checkpoints and the six persistent-session fault cases.
Each successful QLF6 trial checked sender and receiver receipts, published
bytes, conventional SHA-256, Merkle commitment and the committed checkpoint.

| Trial, in both language directions | Observed result |
|---|---|
| Empty QLF6 file | Zero shards and zero encoded bytes; complete published receipt |
| Already committed 131,089-byte file | 131,089 verified bytes reused, zero new encoded bytes |
| Sparse resume across 8 MiB + 17 bytes | Three saved out-of-order shards retained, 196,608 reused bytes, 129 final verified shards |
| Full literal 8 MiB + 17 bytes | 8,411,974 encoded bytes and 129 verified shards; no representation savings used |
| IPv6 sparse resume with `--drop-every 97 --delay-ms 2` | Twelve intentional packet drops in each final trial; matching complete receipts and publication |
| Actual 256 MiB + 17-byte file with observed session renewal | 4,097 verified shards; exactly two distinct public INIT session IDs in each direction, proving the real 32-window boundary was crossed |
| Retained QLF5, 24 MiB + 17 bytes, explicit basis | Processes deliberately interrupted after one durable 8 MiB segment; languages switched on restart; both directions resumed at 8 MiB and committed |
| QLS6 Direct, Stream and Shard modes | All six cross-language fault cases passed with actual dropped READY/data, delay, duplication and record corruption |

The 256 MiB fixture used the harness's streamed mixed data, so its encoded
volume was 7,041,762 bytes. It tests real file offsets, windows, hashes and key
owner turnover; it is not a 256 MiB high-entropy network throughput benchmark.
The observer counts unique public INIT IDs, deduplicates fragmented/retried
INITs and retains a bounded set. It does not access traffic keys.

```bash
python tools/file_v6_interop.py --size 8388625 --literal
python tools/file_v6_interop.py --size 8388625 --resume --ipv6 \
  --drop-every 97 --delay-ms 2
python tools/file_v6_interop.py --size 268435473 --mode mixed \
  --expect-associations 2 --timeout 180
python tools/file_v6_interop.py --size 131089 --reaffirm
python tools/session_interop.py --faults --timeout 90
python tools/file_interop.py --size 25165841 --basis \
  --resume-after-segments 1 --switch-languages
```

## State-machine and storage coverage

- Bounded transfer-policy and independent SRP/3-compatible Merkle vectors.
- QLS6 fast-loss and tail recovery in Rust and Python.
- QLF6 framing, marker/window checkpoints, granular recovery, session renewal,
  final verification and durable no-replace publication.
- Operator profile negotiation, compatibility, status and copy boundaries.
- Cross-language file transfers and restart, installed distributions and the
  existing legacy/native-carrier regression gates.

The shared policy data includes 27 controller/Merkle vectors and independent
tree checks for empty, odd and non-power-of-two geometries. The 38 QLF6 wire
fields in `docs/vectors/file6.txt` were encoded independently with standard
library hashing/packing. Both implementations verify manifests, control frames,
tail DATA/QSH6 binding, profile marker and active-window journal against them.

Storage tests cover corrupted retained pieces, invalid journal checksums and
bindings, profile separation, marker/pin/quota/destination mismatch, complete
bitmap recovery before prefix advancement, and prefix advancement before
journal reset. Wrong final Merkle roots cannot publish even with a matching
conventional file hash. QLCP checks include read-only policy, invalid readiness,
substituted Merkle roots, rejected unknown profiles, and committed stage
hardlinks exported across the two file profiles.

The review regressions include actual reset plus quiescence before lease reuse,
all-lane recovery into a fresh association, exact late-completion ownership,
lost GRANT attempt gaps, grants crossing local retirement, duplicate control
rejection, exact stream priorities, terminal FIN handling, EOF completion and
bounded final receipt delivery. A published receipt survives later transport,
protocol, logging and diagnostic callback failures.

## Defects found and repaired during integration

- Persistent polling treated a scheduling wake as hard expiry and could discard
  a datagram already read from the socket. Deterministic tests preserve acquired
  valid packets across that wake while retaining legacy hard-expiry behavior.
  One isolated Rust literal 8 MiB + 73-byte regression moved from 63.79/85.07
  seconds and one 90-second-cap failure to 2.99 seconds with no timeout events.
  This is a specific regression observation, not a general speed claim.
- The independent engines initially differed at an already-complete STATUS and
  ordinary NEXT boundaries. The contract now specifies direct EOF commit and
  direct next-window grants; cross-language empty, reaffirmation and multi-window
  trials exercise those transitions.
- Late receiver errors could replace a confirmed receipt; final delivery now
  has one absolute bound and preserves the committed outcome.
- Duplicate cancellation/quiescence and an EOF NEXT loop could refresh a stalled
  phase; those controls now reject. A retired completion requires an actual
  dispatched lease, and crossed/lost grants retain the bounded attempt history.
- Sender-side diagnostics were not emitted. Actual transfer tests now observe
  partial-window progress and exact final receiver counters, including when
  the diagnostic callback raises.
- One test fixture import depended on the repository working directory. The
  installed-distribution gate exposed it; discovery-compatible imports were
  fixed and the full installed suite passed.

## Environment limits

The local executor does not permit Unix-domain socket creation or privileged
raw-IP sockets. The source suite reports nine corresponding skips. The installed
suite additionally omits three tests requiring an adjacent Rust build, which is
separately covered by the Rust/CLI gates. These omissions are not counted as
executed passes.

Hosted Linux gates run Python 3.11/3.12/3.13, require every operator test to run
without a skip, and exercise native IPv4/IPv6 protocols 253/254 and the raw socket
fragmentation policy with privileges. QLF6 has explicit native-carrier gates,
as well as the observed rotation and loss trials. Their exact-commit results
must be successful before merge.

No real-WAN qualification, independent external audit, public multi-client
listener, multi-source file transfer, Merkle-proof exchange or QLHttp runtime
is claimed. The existing multiply linked marker crash edge remains fail-closed
before any BEGIN checkpoint or acknowledged shard can be durable. QLHttp remains
the draft for 6.2.1; 6.1.1 is skipped.
