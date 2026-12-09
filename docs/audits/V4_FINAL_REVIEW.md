# V4 internal review record

**Current status: approved for experimental release; all reviewed findings and
the native-loopback verification gate are closed.** The runtime freeze is local
`42f11836b4cf68800fe84d0ea1b93f7f3af180ea`; the final tested public verification
commit is `9f5ac02b89b1532581171f36cf8a7b0fc3689a0c`.
The source findings below are historical at their named freeze; the correction
review follows them. Release-evidence review and hosted native results are linked
from [VALIDATION.md](../VALIDATION.md). This is a separately assigned internal
review, not an independent external cryptographic or implementation audit.

## Scoped review coverage

| Area | Findings and disposition |
|---|---|
| Rust/Python core | Multi-hole recovery, charged post-timeout growth, bundled semantic validation fixed; scoped reviews closed |
| Objects/publication | Absolute Python deadline and RNG outcome fixed; max-bound codec and directory-sync outcomes tested |
| Carriers/CLI | Six explicit carriers, canonical addresses, DF policy, object metadata and readiness tested; self-pin readiness fixed |
| Measurement | Failed-flow goodput, relay overflow, checkpoint diagnostics, cipher counts, scenario exposure and orphan cleanup fixed |
| Whole branch | Handshake pacing, public interop bounds, broken references and generated object-ID errors fixed as documented below |
| Packaging/document contract | Both normative V3 and V4 specifications shipped and required by the built-sdist verifier |

## Whole-branch findings at the initial freeze

Reviewed the implementation from 5b3e5930be3ceabf5c9f203313154a2a316e920c through 85ff69974ee9c2e70aba1242e5bbea39fe9d3f4f. The source findings below use that implementation freeze. This is an internal experimental-release review. Final corrections, measured release results and capable-runner evidence remain under review.

## Strengths

- Both implementations bind a distinct object service into their authenticated handshake. The ordinary CLI and message API reject it. Verified reconstruction and synchronous publication precede a successful receipt. An error after linking leaves the visible file intact and leaves the sender able to report uncertainty.
- The DATA positional span, replay width, epoch retention and exact-ciphertext caches agree at 2,048 positions. Bundle framing is validated before either record is exposed. For an authenticated bundled record, the receiver checks message identity, extent and current credit before committing replay state. Independently eligible siblings can still be processed.
- Congestion ownership stays with one controller per connection. The scheduler charges the physical bundle header once, charges repairs and keeps receiver credit separate. The matching protocol identities and ciphertext fixtures exercise the independent implementations without adding a TCP path. Existing CPAL license and notices are preserved, and the fifteen implementation commits have no co-author trailer.
- The release documentation distinguishes the Shard Rush concepts that were independently implemented from partial resume, multiple TCP lanes, WAN performance and identity lifecycle work. The measurement harness records verified endpoint outcomes, wire versions and physical relay accounting, including failures and unavailable observations.

## Critical

None identified in the examined changes.

## Important

**I1. Back-to-back handshake fragments can prevent acceptance on a clean small FIFO.** In quantum_leap/transport.py:167 and :192 and src/transport.rs:93 and :128, each complete handshake flight is emitted without packet spacing. The cached 100 ms retry gate spaces complete flights. Each resend starts the same sequence of fragments again after a successful series of local writes. Section 5 of docs/PROTOCOL_V4.md:142 limits fixed-sleep removal to established paths. The V3 send path paced handshake fragments as well.

I used each revision's production Python CachedFlight.transmit, with its 25 ms response deadline and six opportunities 110 ms apart, to send its canonical SERVER fragments through the V4 benchmark's Link. The recording socket gave Link the monotonic time of each actual sendto. The 10 Mb/s directional FIFO was 1,500 bytes and configured with zero independent loss or jitter. V3 sent five fragments over 4.46–6.87 ms from first to last and delivered all five on the first send. V4 sent twelve in 0.05–0.12 ms and delivered the same indices 0, 1, 2 and 11 across all six opportunities. The collector cannot assemble this flight. Rust has the same unpaced loop. A separate frozen-binary transfer trial confirmed the operational consequence in both language directions. With a 400-byte message, 10 Mb/s, 100 ms round-trip propagation, a 3,000-byte FIFO and a four-second deadline, both senders and both receivers exited 1 and zero DATA cells were observed. Each direction of application transfer had 15 reverse-queue tail drops and zero forward-queue drops. The [before-fix raw evidence](data/v4-handshake-before-fix.json) is retained.

Restore deadline-aware spacing for multi-fragment handshake traffic in both implementations. Preserve cached partial-send cursors, the per-response 25 ms deadline and the overall operation deadline. Retain current established DATA, ACK, receipt and close pacing. Exercise a small finite queue that fits the small INIT flight while requiring pacing to complete SERVER and AUTH. Verify an ordinary complete transfer in both language directions under that condition.

## Minor

**M1. The shipped interoperability driver rejects the new maximum sizes.** tools/interop.py:122 and :127 advertise and enforce the V3 limit of 8 MiB. Targeting 68,157,440 message bytes or 67,108,864 logical object bytes through its CLI exits during argument parsing. The coordinator's separate maximum-size driver exercised the underlying transfer function in both directions. Expose the maximum selected by object or message mode in the public driver, update help and cover both maxima and both first invalid sizes without allocating those payloads for the argument tests. The comparative V3/V4 benchmark may retain its 8 MiB common ceiling.

**M2. Four historical design references resolve outside the checkout.** docs/audits/V4_SECURITY_DESIGN_REVIEW.md:19, :55 and :90 retain relative paths from their former private directory. A filesystem-relative link check could not resolve two references to the V3 protocol, one to V3 remediation and one to the roadmap. Use ../PROTOCOL_V3.md, V3_REMEDIATION.md and ../ROADMAP.md respectively. Keep the historical proposals marked as superseded.

**M3. A Python object caller can lose the generated operation ID when delivery is uncertain.** quantum_leap/objects.py:188–195 generates the ID internally, then propagates the transport SendError from the fixed object service. That exception carries the transport message ID and encoded-pack digest. The automatically generated object ID reaches the caller only on the successful metadata-returning path. The CLI preserves it separately. Attach the generated or supplied operation ID to the original transport exception once it is available. Preserve the existing outcome, message ID, pack digest, cause and exception chaining. Test an unconfirmed send through both wrapper entry points and retain the existing entropy-failure behavior if there is no ID.

## Declined to judge

- Actual native IPv4/IPv6 traffic over protocols 253 and 254 requires Linux CAP_NET_RAW. The local workspace lacks it. Socket policy queries on UDP, packet parsing and successful local UDP6 transfers cover separate behaviors. Native execution needs evidence from a capable runner.
- WAN goodput, routed deployment, competing TCP/QUIC fairness, filesystem survival under real power failure, formal protocol security, independent cryptographic audit and provider side-channel/erasure assurance exceed the evidence available here. The finite FIFO, two-protocol-implementation tests and bounded ASan campaigns cannot settle those questions.
- The pre-fix matched benchmark uses a runtime-equivalent source at 41e140c. Sender elapsed time includes the handshake. Release-speed attribution awaits the corrected V4 binary and Python sources, new measurements, explicit handling of unchanged V3 baselines, raw trial identities and failure accounting.
- License review is limited to the unchanged project license, source attribution, history and lack of imported Shard Rush source/dependencies. No separate legal opinion is offered.

## Ready for experimental release?

**Changes required on the frozen source. Final evidence verdict pending.** The material release concern is handshake admission on narrow, otherwise functioning paths. The coordinator is addressing all four findings in one correction and will supply new measured and validation evidence for review.

## Correction review at 8f3468fb5d3fc14b9134ebb82a3137e09327a122

All four source findings are closed. I inspected the prepared correction, including both normal and cached handshake paths, and independently ran six focused Python regressions under optimization. All six passed in 0.018 seconds. In the two actual post-fix narrow-FIFO trials, each implementation sent and received one verified 400-byte message, with 0/0 endpoint exits, zero reverse tail drops and complete relay accounting. The before/after raw traces agree with the coordinator's description. The corrected sample used the worktree before the fix was committed.

| Finding | Verification |
|---|---|
| I1 | Both implementations allow the first fragment immediately, wait at least one millisecond between additional fragments, and recheck the same absolute deadline before dispatch. A cached reply advances its cursor only on a successful write. The retained six attempts, 100 ms opportunity spacing and 25 ms per-admission-reply budget still apply. Established single-record responses and DATA scheduling incur no new gap. |
| M1 | The public interop parser accepts the selected profile's maximum before allocating fixture data and rejects negative/too-large values. The public maximum-size CLI was exercised by the implementer in both directions. The matched V3/V4 benchmark keeps its shared size cap. |
| M2 | The corrected two protocol, one remediation and one roadmap anchors resolve to checked-in documents from their published locations. |
| M3 | The object wrappers attach a generated or supplied operation ID to the original SendError after pack encoding. Existing message ID, pack digest, outcome, cause and traceback survive. A random-ID failure leaves operation_id unset (None). |

The related documentation correction names sections 2–6 of the V3 specification as the normative starting point, gives V4 precedence and specifies byte-for-byte namespace substitution. The sdist manifest and distribution checker require both referenced specifications. No new finding emerged from the correction. The final assessment awaits release measurement and validation records.


## Final local verification follow-up

The final installed and optimized Python runs each report 199 tests and three
recorded native-capability skips, with no failures. The final Clippy gate passes;
Rust source and extracted-package suites each report 78 passed and one privileged
ignored test. The final one-line `as_chunks` change is inside the Rust test module
and does not change release runtime behavior. All four corrected full-size public
interop command transfers completed. Final measured trials and remaining external
assurance limits are recorded in [PERFORMANCE_V4.md](../PERFORMANCE_V4.md).

## Final evidence verdict for the experimental verification tree

**Approved for publication and capable-runner verification.** All four reviewed code and reproducibility findings are resolved. The one-line follow-up at 42f11836b4cf68800fe84d0ea1b93f7f3af180ea changes iteration inside a test only. I inspected the final validation, performance, dependency, build-provenance and internal review documents and checked local evidence links. There are no outstanding Critical, Important or Minor findings from this review. Actual privileged execution of the native IPv4 and IPv6 paths over protocols 253 and 254 remains a release gate. The documentation states that it is pending.

Every corrected clean and impairment trial has the final commit, tree and executable hash recorded in the clean build provenance. I recalculated the three-repetition median goodputs. The clean Python→Rust comparison is 5.175 versus 1.165 Mb/s (4.442×). Rust→Python is 5.506 versus 0.748 Mb/s (7.364×). The record gives the range including the 32.295-second corrected Rust-sender run, describes sequential measurement of the corrected V4 after V3, and discloses the respective 120- and 180-second timeouts. The longest compared receiver or sender process ran 90.210 seconds. The trials support those specific completed-transfer comparisons.

All 24 impaired trials completed and verified their 30 flows. Jitter trials had zero modeled FIFO or random drops, positive repair counts and 0.767–1.028 Mb/s. The record avoids attributing this result to an unobserved controller transition. Size-threshold and contention checks recorded actual exposure in each trial. Separate object-encoding byte counts, pre-fix failures, lossless latency results and bounded fuzz evidence remain distinguishable from the speed comparisons. Both Rust lockfiles have the same registry records as V3 (81 and 87). The complete optimized and isolated installed Python logs each report 199 tests, three recorded native skips and no failures. The extracted Cargo-package suite reports 78 passes and one privileged ignore.

### RSS measurement control

I ran the following command from the V4 checkout. The same monitor mode and subprocess mechanism used for the benchmark measured the local no-work executable and saved its report to an automatically removed temporary directory.

```sh
python - <<'PY'
import subprocess, tempfile, pathlib,sys
with tempfile.TemporaryDirectory() as tmp:
 p=pathlib.Path(tmp)/'result.json'
 subprocess.run([sys.executable,'tools/network_benchmark.py','--_measure-child',str(p),'/usr/bin/true'],check=True)
 print(p.read_text())
PY
```

The raw report was:

```json
{"user_cpu_seconds": 0.001155, "system_cpu_seconds": 0.0, "peak_rss_kib": 16000, "endpoint_exit": 0, "endpoint_elapsed_seconds": 0.0015086950006661937}
```

The published RSS table preserves the observed 16,000 KiB readout for Rust processes. The control establishes that the measurement cannot resolve Rust-only peak memory below this readout on this host.

The previously listed exclusions still apply to routed WAN behavior, TCP/QUIC fairness, external construction and implementation review, formal security, sustained fuzzing, provider side-channel/erasure properties and actual power-loss durability. The local evidence supports publication of an experimental verification tree. A subsequent native-path result needs the capable runner's actual execution status.


## Hosted latency-fixture correction review


Approved for publishing the CI fixture correction and rerunning hosted verification. The frozen SHA-256 hashes are 6f2b1217e7fc7a6221b365b19254dafd5574efb2ba4f809d5ac949aca1f326ed for tools/fault_matrix.py and aea8b2f284e9de52212f1e6b6042c965ea4a3e2d944dc7e819c4d80cbe1f32d1 for tests/test_fault_matrix.py. No application, transport or performance-benchmark executable source changed.

The implementer's local debug reproduction and control isolated an endpoint queue limitation. With 2,048-cell credit and the historical unbundling relay, 1,034 logical cells were observed twice, the receiver had 1,034 sampled UDP drops, the sender had 249, and both relay sockets had none. Preserving physical bundles at 2,048 credit still produced 168 repeated logical cells and 111 sampled physical receiver drops. These findings explain the observed local runs. The first hosted failure lacks those counters.

The corrected latency fixture preserves an intact physical bundle, validates both children before counting either, and counts both children as forwarded after a successful outer write. Intentional per-record faults still split bundles. The 96-cell default is explicit and configurable only for the controlled latency witness. Both per-sequence observed and forwarded counters must exactly equal the expected sequence multiset. Full authenticated output and receipt, positive pipeline exposure, receiver credit upper bound, and visible owned-relay ingress loss are also checked. A failure reports limited per-cell differences and relay scheduling/ingress information. A system without accessible OS counters can report only the relay's own observations. Other default-credit transport and benchmark tests retain their distinct scope.

I independently ran seven optimized focused test cases and checked the final raw debug reports. At 8 MiB and 100 ms both directions observed and forwarded all 20,972 cells exactly once, reaching 96 cells in the flight estimate. At 8,800 bytes and 300 ms both observed all 22 exactly once and reached 21. All four runs had authenticated success and both owned relay sockets reported zero drops and unread bytes. The optimized follow-up report contains all 16 fault cases. The 96-cell choice does not guarantee clean delivery on every host. There are no unresolved findings in the reviewed correction. A capable hosted rerun must supply actual Rust-native and cross-language native execution before release completion.

## Final hosted verification and release verdict

**Verdict: the outstanding native-loopback release gate is satisfied.** I retrieved the run, job statuses and decoded job logs for corrected GitHub Actions run 48335698025. All five jobs concluded successfully. The Rust checkout log shows the exact published commit 9f5ac02b89b1532581171f36cf8a7b0fc3689a0c. The corresponding local reviewed tree is 07de9f4026f2cc8e0c954b11d41d0ae2a886de6f (local commit 39a06be). This approval applies to experimental release of this tree.

### Actual privileged execution

| Evidence | Observed result |
|---|---|
| Python 3.12, job 148416004783 | The sudo carrier suite ran 27 tests, including raw IPv4 and raw IPv6 loopback, and returned OK. Four sudo Python demos separately verified 4,097 bytes over IPv4/253, IPv4/254, IPv6/253 and IPv6/254. Privilege skips in the earlier ordinary packaging suite are separate from these successful executions. |
| Rust demos, job 148416004812 | The log shows four sudo commands explicitly selecting raw-IP and protocols 253/254 for IPv4 and IPv6. The four corresponding completions each verified 4,097 bytes with a digest. |
| Native interoperability, same Rust job | Four explicit raw family/protocol invocations each completed Python→Rust and Rust→Python. The eight message transfers each verified 1,740,800 bytes, with logical SHA-256 4f561a25b7d02e2d32d51b9f0c34cd3c9646c3c24b414f8846b3301cf2573d04. |
| Native verified object | The separate IPv6/253 object command completed in both directions, verifying 262,161 bytes and SHA-256 2eadf8d14f7ab6e0a19837a3991d372d8f1a1292edff0f9de5f8896f4823fb61. |
| Rust raw fragmentation policy | The ordinary Rust suite initially marked this privileged test ignored. The later sudo exact-test command reported “running 1 test”, raw_fragmentation_policy OK, and 1 passed / 0 ignored. Its implementation queries bound IPv4/IPv6 raw sockets for both 253 and 254 and requires the configured Linux MTU-discovery DO value. |

The corrected latency stage completed before the native steps. At 8 MiB/100 ms the two language directions each observed and forwarded exactly 20,972 logical DATA cells, recorded zero retransmissions and reached an observed peak flight of 96. At 8,800 bytes/300 ms the figures were 22, zero and 21 in both directions. The configured credit was 96 in all four rows.

The three Python jobs (3.11, 3.12 and 3.13), the Rust job and fuzz job all succeeded. Fuzz job 148416004355 actually executed wire, ipv4, message and records for 31 seconds each with 317,646, 2,570,619, 67,411 and 2,123 inputs respectively.

### Evidence boundaries

These tests establish privileged Linux loopback execution of the named native modes and independent endpoint interoperation. The fragmentation-policy test reads socket options; it does not capture on-wire fragmentation across a routed network. This run does not establish WAN reachability or speed, competing TCP/QUIC fairness, power-loss durability, formal security, external cryptographic review, or sustained fuzz assurance.

- Workflow: https://github.com/WebWalker3D/Quantum-Leap/actions/runs/48335698025
- Rust: https://github.com/WebWalker3D/Quantum-Leap/actions/runs/48335698025/job/148416004812
- Python 3.12: https://github.com/WebWalker3D/Quantum-Leap/actions/runs/48335698025/job/148416004783
- Fuzz: https://github.com/WebWalker3D/Quantum-Leap/actions/runs/48335698025/job/148416004355
