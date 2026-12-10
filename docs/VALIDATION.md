# QLP5 validation record

This is the **0.5.0 baseline record**. Current patch-release validation is in
[the v0.5.1 report](audits/V5_0_5_1.md); do not count these historical runs as fresh
checks of a later commit.

Assessment date: **9 December 2026**. Wire **5**, software **0.5.0**.
This record separates actual transfers, synthetic boundary cases, local skips and
remaining assurance. V5 is experimental; this is not an external audit or an
exhaustive vulnerability search. [V4 evidence](archive/VALIDATION_V4.md) and
[V4 performance](PERFORMANCE_V4.md) remain historical.

## Source and execution scope

Published V4 `c9ee2e5ff80274a836c53bcf282c7c0a7e99de0c` was the base. The earlier
unpublished V5 workspace was unavailable on resumption; its tests and planned
campaigns were not counted as validation of this restored implementation.
The actual file-trial JSON records source-file hashes, the binary hash and the
then-uncommitted checkout state. [Build provenance](audits/data/v5-build-provenance.json)
records those exact inputs and the later package-description-only update; other
implementation files match the fresh large-file trial byte for byte.

| Component | Local environment |
|---|---|
| Rust | 1.100.1, locked dependencies; debug unit tests and optimized transfer binary |
| Python | CPython 3.12.16 |
| Provider | cryptography 51.0.1; OpenSSL 4.1.1 |
| Package builders | setuptools 84.2.1; wheel 0.48.0 |
| Host | Linux; raw-socket checks skipped for unavailable local capability |
| Scan/fuzz scope | No Daybreak/external scan and no new local fuzz or stress campaign |

The [dependency comparison](audits/V5_DEPENDENCIES.md) confirms unchanged registry
records in both locks. It is not a fresh complete vulnerability scan. Fuzz tools
remain available through an explicit optional workflow dispatch; an unexecuted
fuzz job is not passing fuzz evidence.

## Completed local gates

| Check | Observed result |
|---|---|
| Rust all-target suite | **99 passed, 0 failed, 1 privileged test ignored** |
| Python complete source suite, Rust CLI supplied | **238 run, 0 failures, 3 raw-capability skips** |
| All-target Rust Clippy, warnings denied | Pass |
| Rust formatting | Pass |
| Independent QLP5 transcript/KEM/signature/epoch fixtures | Pass |
| Independent QLF5/QLR5/QLC5 fixtures | **30 vectors verified**, including both parsers/checkpoint formats and offsets above 4 GiB |
| Optimized file-transport regressions | **10 passed** |
| Focused Rust file/recovery regressions after final fixes | **17 passed** |
| Focused Python file/recovery regressions after final fixes | **27 passed** |
| Source-built wheel installed outside checkout | **238 run, 0 failures, 6 skips**; independent checkers and installed demo pass |
| Current-document local links and whitespace | Pass |

[The Rust log](audits/data/v5-rust-tests.txt),
[Python log](audits/data/v5-python-tests.txt) and
[Clippy log](audits/data/v5-clippy.txt) retain observed results. Installed-package
skips include absent Rust CLI and raw privileges in that isolated check; they are
not network-path successes. The local package test preceded final documentation
packaging and the package module-description update; the hosted package check
verifies the published source package again.

An initial full-suite failure in each language was a golden IPv6 cookie still
expecting the V4 domain separator. Its V5 value was independently derived with
stdlib HMAC-SHA256 from the documented address/port/SID/timestamp and updated.
The subsequent full suites above pass. The object fixture's expected whole-file
hash was likewise updated when its magic changed to QLO5.

## Actual large-file transfer

A **134,217,745-byte file (128 MiB + 17 bytes)** of deterministic fresh,
unrepeated bytes was transferred through the real CLI in both directions over
UDP/IPv4. No basis, ZERO or REPEAT saving was used. Both endpoints exited zero,
reported matching operation IDs and whole hashes, and the receiver had a complete
COMMITTED checkpoint. The harness streamed and independently hashed the published
file; it did not load the complete input/output into a Python buffer.

Whole-file SHA-256:
`0de09521393077f981bff42e6d114545b0fba81ac4289b2abfbc8007a85271d6`

| Direction | Sender peak RSS | Receiver peak RSS | Accepted QLO5 payload bytes |
|---|---:|---:|---:|
| Python → Rust | 61,836 KiB | 20,784 KiB | 134,287,266 |
| Rust → Python | 44,800 KiB | 59,456 KiB | 134,287,266 |

These are per-process Linux `wait4` peak-RSS observations, not universal memory
ceilings. They include provider/runtime allocations. Each request is bounded to
one segment; the complete model size does not determine a whole-file buffer.
These local correctness runs overlapped other validation and are **not controlled
speed measurements**. No WAN rate or V4 speed multiplier is claimed.

[Raw fresh-file evidence](audits/data/v5-file-large-fresh.json).

```bash
python tools/file_interop.py --binary target/release/quantum-leap \
  --size 134217745 --mode fresh --timeout 240 --json fresh-file.json
```

## Interruption and implementation-independent resume

A **25,165,841-byte mixed file (24 MiB + 17)** used explicit basis references,
zeros and repeats. The basis was longer than the source to exercise the final
slice boundary. In each initial direction the harness observed a durable
8,388,608-byte checkpoint, killed both endpoint process groups, confirmed that
no final output existed, switched **both** implementations, and restarted on a
new port with the same source, pins, basis and state.

Both resumed from exactly **8,388,608 bytes**, verified the full final file and
committed it. This exercises Rust-written checkpoints reopened by Python and
Python-written checkpoints reopened by Rust; it does not rely on old traffic
keys or old sessions. Intentional interrupted attempts are retained in the JSON.

Whole-file SHA-256:
`b990b5b787537279a3c7ef0dce3b4c4a61b026ec433f11854c977160d04e175d`

[Raw resume evidence](audits/data/v5-file-resume.json).
[The initial 17-byte interoperability smoke test](audits/data/v5-file-smoke.json)
is development evidence and is not substituted for the large-file run.

```bash
python tools/file_interop.py --binary target/release/quantum-leap \
  --size 25165841 --basis --resume-after-segments 1 --switch-languages \
  --timeout 150 --json resume-file.json
```

## Slow verification, failure and crash witnesses

The file-transport tests use a virtual clock to deliver a correctly bound receipt
at **200 seconds** while the sender attempts DATA exactly six times. A second
case loses the first delayed receipt and receives a bounded exact retransmission.
Hard-end and noise tests retain the original deadline. A selected request also
receives its full phase beyond a short admission window. These are deterministic
scheduling witnesses, not a 200-second physical-disk benchmark.

File tests cover no effects before plan commit, invalid response preparation,
quota and logical expansion limits, canonical 64-bit geometry, exclusive locks,
source/basis/stage mutation, corrupted checkpoints, unfinished PREPARING state,
unacknowledged tails, STATUS-first reopening, no-overwrite conflict, link-before-
journal recovery and actual full-content revalidation. Final review reproduced
and corrected inconsistent basis policy, unrelated committed-state acceptance,
postcommit network-error reporting, BEGIN plan/apply race and receiver byte counts.
See [the finite review](audits/V5_FINAL_REVIEW.md) and
[disposition](audits/V5_REMEDIATION.md).

Synthetic fixture totals are **4,294,967,313 bytes** with an offset of
**4,294,967,296**. These validate integer width and exact wire/checkpoint encoding.
**No actual file above 4 GiB or at the 1 TiB quota was transferred in this local
completion run.** The quota and format must not be advertised as tested file sizes.

## Hosted native-IP and publication gate

[Hosted run 48396608531](https://github.com/WebWalker3D/Quantum-Leap/actions/runs/48396608531)
completed successfully on 9 December 2026 for implementation commit
[`d22c1ed619307e049da6004eabd8c066b19fd996`](https://github.com/WebWalker3D/Quantum-Leap/commit/d22c1ed619307e049da6004eabd8c066b19fd996),
tree `ed5bc2dd284cb5757c5d190fa1bb62e1917ff4ab`. All **four required jobs passed**:
Rust and Python 3.11, 3.12 and 3.13. The optional fuzz job was **skipped**, not passed.
The final follow-up changes only documentation and recorded evidence; the tested
implementation is the commit above.

| Hosted check | Observed result |
|---|---|
| Rust formatting, Clippy and all-target tests | Pass; **99 passed, 1 privileged test ignored** in the ordinary suite |
| Rust privileged fragmentation-policy test | **1 passed** in its separate privileged step |
| Source-built wheel installed outside checkout, each Python version | **238 run, 0 failures, 6 skips** |
| Optimized Python checks, each version | **30 transport + 54 file-suite tests passed** |
| Python 3.12 privileged carrier suite | **27 passed, no skips**; raw IPv4/IPv6 demos pass for both protocols |
| Multi-segment UDP/IPv6 with basis | **16 MiB + 17 bytes**, both language directions |
| Interrupted transfer, both implementations switched | **24 MiB + 17 bytes**, both initial directions; resumed at exactly **8 MiB** |
| Native large-file transfer | **8 MiB + 17 bytes**, both directions over raw IPv4 and raw IPv6, each with **253 and 254**: **8 successful trials** |
| Ordinary message and object interoperability | Pass, including key rotation, wrong-basis rejection, fault matrix and injected-latency checks |

The six isolated-package skips are three unavailable Rust CLI checks and three
raw-capability checks. Separate hosted steps test both implementations and native
paths. All **12 hosted file trials** verified complete output hashes, matching
receipts and COMMITTED checkpoints. These use mixed-data recipes; the fresh-data
128 MiB + 17 local trials above are separate evidence.

[Completed hosted evidence](audits/data/v5-ci-final.json) preserves the run and job
identifiers, step outcomes, selected log lines and actual file-trial records.
Native tests ran on privileged Linux loopback. They establish implemented native
carriers, not universal traversal of routed Internet paths or firewall policies.

## Remaining assurance

Independent construction and provider review, formal modeling, sustained stateful
fuzzing, broad power-loss/filesystem qualification, multi-GiB/TiB deployment trials,
routed-WAN performance and TCP/QUIC fairness remain unestablished. There is no
claim of no remaining defects, encrypted-at-rest files, automatic identity
lifecycle, guaranteed secret erasure or universally traversable native traffic.
