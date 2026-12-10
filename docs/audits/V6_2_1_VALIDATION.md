# Quantum Leap 6.2.1 validation

This record covers the SRP/4 integration task based on Quantum Leap main
`bba97f92cb3c62051a5dfcb69ebd5e13cbff566f`, performed on 10 December 2026.
Exact-commit hosted workflow results are required before merging and releasing.
Local development results do not substitute for those gates.

The pinned mechanism reference is Shard Rush SRP/4 commit
`d23a33863cab588e499d55cd8fd9652321daba4f`. QLF7 independently implements its
progressive source/reader, chunk hashing and final Merkle sealing over QL's
existing QLS6 transport. This is functional validation and internal review,
not an external security audit or WAN throughput qualification.

## Local environment and tests

The runtime was Python 3.12.16, cryptography 51.0.1 with OpenSSL 4.1.1, and
Rust 1.100.1. Baseline verification on the original 6.2.0 tree passed before
implementation. The original profiles and new profile are tested together.

| Gate | Observed result |
|---|---|
| Final sdist-built wheel, installed and tested outside the checkout | 485 tests, successful with 12 environment/absent-Rust-binary skips; complete test inventory, all 19 operator entry points, fixed vectors and both installed demos verified |
| Full source Python suite after diagnostics integration | 478 tests, successful with nine environment-restricted skips |
| Optimized Python file suite after metadata-temp recovery | 128 tests passed |
| Optimized Python operator suite | 88 tests, successful with six Unix-IPC environment skips |
| Final focused QLF7 Python/core/adversarial/vector suite, including metadata-temp recovery, terminal outcomes and unchanged-stat mutation rejection | 51 tests passed |
| Final focused QLF7 Rust suite, including four actual process-exit boundaries and partial-close feedback loss | 20 tests passed |
| Final full Rust all-target suite | 169 passed, zero failures; one preexisting raw-IP privilege test ignored locally |
| Final Rust formatting, all-target Clippy with `-D warnings`, and build | Passed |
| Actual QLCP QLF7 adapter suite | 10 passed, including IPv4/IPv6 push/pull, sparse corruption, cross-profile export and live diagnostics |
| Authenticated file-profile negotiation suite | 9 passed |
| Independent QLF7/SRP/4 oracle | All 69 vectors verified |
| Preserved fixed vectors | QLP5 transcript/epoch and all 30 QLF5/QLR5/QLC5 vectors verified |
| Interoperability tests loaded from a newly built installed wheel | 9 passed; installed package provenance checked, checkout root absent from `sys.path` |

The earlier full source run preceded five metadata-temp recovery tests, the
partial-close regression and the unchanged-stat mutation regression. Focused
tests cover the final fixes, and the final installed-distribution run includes
all 485 tests. The nine local source-suite
skips are three raw-socket cases without `CAP_NET_RAW` and six unavailable
Unix-domain IPC cases. The isolated distribution adds three missing-Rust-binary
skips; Rust CLI outcomes were exercised locally with the binary and are required
after the hosted build. These cases are not replaced with mocks or disabled in
hosted CI. Hosted gates rebuild and test the exact committed release snapshot.

## Real cross-language transfers

The [retained transfer evidence](data/ql621-progressive-validation.json) contains
24 successful trials: the initial 18 cover both language directions for each
row below, followed by six post-review rechecks. Every trial
checks the actual output, conventional SHA-256, independently computed SRP/4
seal, source generation/operation, marker inode binding, final checkpoint and
both endpoint receipts. Reports retain exact observed source-file and binary
hashes. They are development snapshots rather than evidence for unrecorded
later revisions; final hosted CI reruns the harness on the committed tree.

| Trial, in both Python → Rust and Rust → Python | Observed result |
|---|---|
| Fresh 262,161-byte five-block file | Exact complete receipts, both hashes and COMMITTED state |
| Empty file | Count zero, exact empty seal and durable empty output |
| Tail-first sparse restart with one corrupted retained block | Intact 65,536-byte block reused; corrupted 17-byte tail refetched |
| IPv6 tail-first cross-language restart | Real IPv6 reader exchange, language switch on restart, 65,553 bytes reused |
| Ordinary bulk sender facing partial-reader closure | Initial bulk send failed as incomplete; later full copy succeeded |
| Reader `complete()` without publication | SEALED state with absent output; subsequent full copy reused 262,161 bytes with zero literal bytes |
| `--literal` with matching sparse cache | Zero reused bytes; exactly 262,161 accepted literal bytes |
| Production 256 MiB + 17-byte association rotation | 4,097 verified blocks; exactly two independently observed public INIT session IDs per direction |
| Sparse corruption with packet drops and delay | Both directions passed; final copies observed 19 and 21 intentional packet drops |

The preliminary range exchange reads 1,858 bytes at offset 260,303. It creates
only block hints 3 and 4, leaves block zero absent, verifies the returned range's
actual bytes and hash, and leaves the reserved whole-file output absent. This
demonstrates a verified tail read before downloading a prefix, rather than
merely opening a reader over an already complete file.

The 268,435,473-byte rotation fixture uses literal block transmission in QLF7.
The relay deduplicates public INIT IDs across fragments/retries and sees two
distinct associations in each direction at the unchanged production boundary.
It never reads traffic keys or infers rotation from application counters.
These loopback correctness trials do not establish a WAN speedup.

After the final-close fixes, sparse-corruption transfers passed again in both
directions, and the exact stronger CI configuration (`--resume --ipv6
--drop-every 17 --delay-ms 10`) passed twice in both directions. All eight
preliminary-reader/final-copy exchanges in those two runs succeeded. Preliminary
readers survived 20–21 intentional drops; final copies survived 51–53. Final
receipts each contained 65,553 reused bytes, 196,608 literal bytes, five verified
blocks and a zero reused prefix, with exact independent full hashes.

Example reproduction commands:

```bash
python tools/check_file7_vectors.py
python tools/file_v7_interop.py --size 0
python tools/file_v7_interop.py --size 262161
python tools/file_v7_interop.py --size 262161 --corrupt
python tools/file_v7_interop.py --size 262161 --resume --ipv6
python tools/file_v7_interop.py --size 262161 --bulk-close
python tools/file_v7_interop.py --size 262161 --complete-reader
python tools/file_v7_interop.py --size 262161 --resume --literal
python tools/file_v7_interop.py --size 268435473 --expect-associations 2 --timeout 240
python tools/file_v7_interop.py --size 262161 --corrupt \
  --drop-every 37 --delay-ms 2 --expect-associations 1 --timeout 90
```

## Review findings and regression coverage

Independent core and integration reviews inspected the actual implementation,
state transitions, filesystem bindings, admission limits and release tooling.
Findings were repaired rather than being excused by passing happy-path tests.

- **Authoritative receipt lost during final close.** A real loss trial found
  Rust returning `Unconfirmed` after it had validated the exact durable receipt,
  because the final transport-close acknowledgement was lost. Source success
  now survives subsequent bounded close cleanup failure. The original failing
  trial is retained alongside the successful rerun, and Rust includes a
  deterministic actual-receipt/final-feedback-failure regression.
- **Partial-reader outcome lost during final close.** The stronger IPv6
  `--drop-every 17 --delay-ms 10` configuration exposed the same boundary after
  an authenticated, drained CLOSE_READER. Both sources now retain that distinct
  partial outcome through bounded transport cleanup. Ordinary bulk senders still
  reject it as unpublished. Both implementations have deterministic actual-UDP
  regressions for the final-feedback failure and explicit bulk rejection.
  Python also verifies that a phase-deadline refresh after terminal acceptance
  cannot erase either an exact full receipt or the distinct partial outcome.
- **Live counters rejected by the tools schema.** QLF7 initially emitted rich
  reader statistics to a narrower diagnostic interface. Both callbacks now
  project the supported bounded fields. A cold/warm socket regression and a
  real push/pull QLCP regression verify intermediate client/server counters.
- **Crash-created metadata temporary files blocked restart.** A process exit
  during checkpoint replacement could leave valid SEALED/published state that
  the old allowlist refused. Recovery recognizes only the exact private
  temporary namespaces of both implementations, validates every candidate
  before deleting any, and syncs cleanup. Canonical metadata stays authoritative.
  Tests include actual abrupt process exit and the initial Rust marker's
  two-link window, plus unsafe names, types, ownership/modes, link counts,
  size and candidate-count limits.
- **Installed tests assumed a source-tree `tools` import.** The independent
  oracle tests now load the exact shipped helper files without allowing the
  checkout to shadow the installed package. The isolated wheel probe reproduces
  the original import failure and verifies the corrected behavior.
- **Current documentation retained the old QLHttp milestone.** Security,
  operator and roadmap documents now consistently identify 6.2.1 as SRP/4
  integration and QLHttp as future work. Historical release records remain intact.
- **Release packaging exposed a timestamp-dependent mutation fixture.** The
  first main [release run](https://github.com/WebWalker3D/Quantum-Leap/actions/runs/48632942416)
  passed all three Python reference jobs and the Rust/native job, but its
  separate installed-package run failed the early source-mutation test and
  stopped before asset assembly or publication. The fixture assumed a rapid
  same-size write must immediately change the visible metadata. Linux documents
  [timestamp granularity that can invalidate that assumption](https://docs.kernel.org/filesystems/multigrain-ts.html).
  The runner did not record the before/after timestamps, so this is a supported
  explanation rather than a directly observed timestamp trace. Both relevant
  fixtures now explicitly advance the source mtime and verify their changed-stat
  premise. A new regression changes real bytes after the read while freezing
  only the source descriptor's visible stat result: the original buffer remains
  correctly hashed, and final sealing rejects the changed descriptor. Independent
  review passed all three affected tests normally and under `-O`. No production
  check or required workflow gate was weakened. The protocol and release notes
  now explicitly require a quiescent source or externally supplied filesystem
  snapshot; stat-only preparation does not create a snapshot.
- **Legacy all-lane recovery depended on injected-fault ordering.** A subsequent
  local installed-package run passed the repaired mutation tests but exposed
  the older QLF6 fixture's success assumption. Its staggered first-use failures
  could reassign a shard to another lane whose injected failure was still
  pending, correctly consuming the four-attempt budget before reconnect.
  The fixture now models a simultaneous outage: the initial grants and actual
  producer failures run normally, and further grants pause only for that first
  receiver owner until all four RESET/QUIESCED retirements complete. Normal
  reassociation and the new owner remain unchanged. Assertions require two
  distinct session IDs, equal receipts, all twelve shards at attempt two after
  reconnect, and the original four-attempt ceiling. The affected three-test
  recovery set passed normally and under `-O`; independent review repeated the
  targeted network test in both modes. Production scheduling and retry limits
  are unchanged.

Other focused tests exercise source mutation before/during demand and seal,
no-prehash preparation, upstream odd-tree vectors, malformed and unsolicited
frames rejected before large allocation, pending-work bounds, retained-byte
rehash, symlinks/hardlinks/lock replacement, failed durability barriers, exact
manifest/peer binding, no-replace collisions, complete-without-publication,
terminal errors, normal session rotation and no false bulk success.

## Hosted and release gates

[The repository workflow](../../.github/workflows/tests.yml) retains the earlier
QLP5, QLS6, QSH6, QLF5 and QLF6 suites and adds QLF7 gates. It runs the Python
matrix, sdist-built installed wheel and optimized assertions; requires all
operator tests to execute with working Unix IPC; runs Rust formatting, Clippy
with warnings denied, all targets and the build; and runs both-language QLF7
range/restart/corruption/closure/literal/rotation/fault cases.

Privileged hosted jobs exercise native raw-IP protocols 253 and 254 over both
IPv4 and IPv6, including QLF7 partial readers and portable sparse recovery.
The ignored local Rust fragmentation-policy test runs explicitly there.
These are required gates, not claimed local results.

Final independent rechecks reproduced both originally failing Python abrupt
exits and confirmed successful recovery, preserved canonical bytes and exact
reconciled receipts. The reviewers reported no unresolved blocking, high or
medium finding in their bounded core and integration review scopes.

The release job runs only on main after reference and Rust gates succeed and
the exact commit subject is `Release Quantum Leap v6.2.1`. It verifies matching
versions, builds and smoke-tests the optimized binary, tests Python packages
outside the checkout, and assembles licenses, exact source provenance and
checksums before publication. A local version string or a successful partial
range is not release evidence.

## Qualification limits

The profile's 64 TiB logical maximum and default 1 TiB quota are configuration
bounds. The largest actual progressive interoperability fixture here is
256 MiB + 17 bytes. No production expXa/GGUF paging, inference from an incomplete
model, KAIRO/1 carrier, HTTP runtime, multi-source proof exchange or wide-area
performance result is claimed. Model identity, expert routing and live Kairo
were outside this repository change.
