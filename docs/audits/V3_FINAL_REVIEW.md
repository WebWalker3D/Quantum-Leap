# V3 implementation review record

Review date: 9 December 2026. These are internal project reviews by separate
implementation and review agents, not an independent external security audit.
No finite review establishes that every vulnerability has been found. The
[V2 disposition report](V3_REMEDIATION.md) separates the original findings from
remaining limitations; [VALIDATION.md](../VALIDATION.md) records actual builds,
tests, fuzz campaigns, packaging and hosted CI.

## Scope and provenance

The source baseline was
[`cd2572d6282356630ecc0780d4a4f3b6dfe39d41`](https://github.com/WebWalker3D/Quantum-Leap/commit/cd2572d6282356630ecc0780d4a4f3b6dfe39d41).
Cryptography/session state, transport/carriers/admission and application/files/
tooling were inspected separately. The byte-exact QLP3 design was reviewed before
implementation. Each implementation area then received a separate frozen-diff
review; fixes received scoped re-review, including direct reproductions where
the finding required them.

Local checkpoints below identify the reviewed development snapshots; the
published source revision and CI run are recorded separately in VALIDATION.md.

| Local checkpoint | Purpose |
|---|---|
| `dd89acaaded223d16f0ef9a4b2f3b44d6e72d90b` | First integrated V3 implementation and verification tools |
| `afda40079c1fd8543c480a08412b998f38cd9c59` | Initial crypto/transport review fixes |
| `c5e5b60aca20307b7e03bfe4ba1323863f023f00` | Packaged Rust test and parent AUTH-expiry corrections |
| `248d972006e613c5b68d67941436b6ee689e1919` | Application, CLI and evidence-gate corrections |
| `e170e7d4bfeb2e0058c5ea15665665eba621e148` | Optional relay timeout validation follow-up |
| `22e2deae7e15c508ec112813250ee72a15064983` | Preserve concurrent upstream CPAL-1.0 changes |
| `7485852af635f7dcd65c7897fce735625b42567e` | Frozen combined source, audits and measured evidence for whole-branch review |
| `d23d86a24eac1e07e50aecf1e05dca0ffbe5fd89` | All three whole-branch findings corrected and re-reviewed |

The license merge retained every Rust and Python executable body byte for byte
against `e170e7d` after removing the newly added leading license notice. The
existing license and attribution were preserved. Package metadata, README and
new source-file notices were reconciled. Formatting, all-target lint/build and
installed-distribution checks were repeated for this integration. No runtime
protocol change was hidden in the merge.

## Design review corrections

The integrated contract made the following relationships explicit before coding:

- A seen sequence with altered bytes is replay-dropped; only a fresh authenticated
  record reaches semantic validation. An authenticated semantic error terminates
  a selected session.
- Each newly saved nonfinal DATA creates exactly one ACK. Its sequence is the
  unique received count. A merge of ACK facts cannot complete the message or
  disable receipt recovery without an actual RECEIPT.
- DATA sequence equals chunk index. RECEIPT/CLOSE use sequence N. A sender
  rejects a receipt until it has attempted every initial DATA send.
- The 16-server-proof budget includes successful proof checks whose subsequent
  confirmation is lost. Fresh handshake attempts never replenish it.
- Expiry of an admission reply's 25 ms write slice drops that opportunity;
  it does not terminate the shared listener.
- A partial reply resumes from the first failed/unsent fragment. Advancing the
  cursor on failure could repeatedly starve a flight's final piece.
- The sender reports uncertainty conservatively before invoking a carrier
  operation that can write DATA, including failures before its actual syscall.

## Scoped implementation findings and re-review

| Area | Finding | Verified disposition |
|---|---|---|
| Python crypto/API | Wrong ML-DSA parameter sets could touch a carrier before failing | Exact public/signature sizes enforced; wrong ML-DSA-44/87 keys in either local/peer role rejected before any carrier method, with lease release and provider causes preserved |
| Rust pending AUTH | A retained checked proof could activate an owner after retirement | Activation checks retirement before signature/record work; both tag-budget and invalid-length retirement regressions pass |
| Record fuzzing | Command encoding could not reach replay distances 63 and 64 | Independent full-byte distances plus an executable rotation witness exercise accepted 63/rejected 64 and failed-tag accounting |
| Rust packaging | The new unit test depended on a seed excluded from the parent Cargo archive | Deterministic witness constructed in the test; its 146 bytes independently matched the corpus; extracted `.crate` compiled and passed the regression without the nested seed |
| Carrier scheduling | A soft pacing wake could discard a successfully dequeued datagram | Soft wake controls blocking; true hard deadline controls delivery after receive; Rust and Python raw-carrier regressions pass |
| AUTH timing | Immediate and deferred verification disagreed after collection completed | Collection deadline gates assembly; both verification paths then use unchanged parent/operation deadlines |
| Rust expiry boundary | A late final fragment could dispatch one AUTH tag check after parent expiry | Collector capped by parent; clocked boundary test removes the context before tag work at 40 seconds |
| Python timeout | Unrepresentable timeout reached socket operations | Public duration validation precedes carrier use; invalid large values preserve pre-I/O behavior |
| Python sender bind | Unusable explicit local IPv4 binds could reach a handshake | Local-address validation rejects nonzero 0/8 and other unusable addresses while retaining wildcard route selection |
| Python CLI | stderr failure could change an unconfirmed exit 3 into interpreter exit 120 | Guarded diagnostic handling preserves 1/3 under closed-pipe and `/dev/full` child-process tests |
| CLI parity | Rust/Python incompatible-option outcomes differed | Both distinguish invalid usage 2, local failure 1 and unconfirmed send 3 before key/carrier work where applicable |
| File paths | Dotted final-parent symlink spelling bypassed Python policy | Normalize only redundant trailing dots for no-follow parent open; preserve kernel `..` traversal; both CLIs tested |
| Negative integration tests | Several cases could pass without reaching their stated failure phase | Require canonical handshake fragments under one SID, actual DATA/receipt forwarding or drops, callback-specific publication evidence and matching final bytes |
| Distribution tests | Missing sdist tests could go unnoticed; dependency isolation was overstated | Compare complete source/sdist test inventory and hashes; assert installed project provenance outside checkout; explicitly retain supplied dependencies |
| Relay CLI | An enormous accepted timeout overflowed child-process polling | Optional tool capped at 3600 seconds before sockets/children; reject nonfinite/above-bound values; exact-bound live transfers pass both directions |

All findings in the scoped implementation reviews are addressed. Retained
limitations such as provider erasure, WAN fairness, MTU recovery, transaction
uncertainty and missing external audit are documented requirements/evidence
boundaries; they are not represented as fixed by these regressions.

## Verification method and limits

Reviewers inspected full-context frozen diffs and the relevant committed blobs,
then checked direct effects rather than treating a passing suite as sufficient.
Examples include extracting a Cargo package to expose the absent-seed failure,
running actual child processes for stderr outcomes, suppressing INIT in a live
negative-test witness, and synthetic-clock tests immediately at AUTH expiry.
Review reports distinguished fixed-input fuzz witness replays from instrumented
timed fuzz campaigns; the latter are recorded separately in VALIDATION.md.

The two protocol implementations are independently coded within this project.
They share the same construction and specification, so agreement can preserve
a shared design error. Public project vectors and internal review do not replace
externally authored vectors, a third implementation, formal protocol analysis,
side-channel assessment or an independent external audit.

## Whole-branch review

The fresh combined review examined local checkpoint `7485852`, with full-context
patch SHA-256
`83b3948d6e94a5d14140c71d7aa11692a30165095a8b0bb19c5713e1fff2ae49`.
It found one important documentation defect and two minor command/tool defects;
no critical defect was identified in the examined protocol paths.

| ID | Whole-branch finding | Final disposition |
|---|---|---|
| I1 | The existing unversioned protocol index still called QLP2/0.2.0 current | **Addressed.** The index links QLP3/0.3.0, identifies older contracts as historical and requires both endpoints to upgrade together. Link targets and manifest versions were checked. |
| M1 | Python argparse and readiness output bypassed the guarded stream handling; failed sinks could replace usage 2 or local-error 1 with interpreter status 120 | **Addressed.** Parser/subparser output, success and error reports share guarded write/flush handling. Failed standard streams are neutralized for shutdown. Readiness failure remains fatal before entering receive. Actual child processes test closed pipes, `/dev/full`, failed null-sink redirection, all four outcome codes, help and version. |
| M2 | The standalone interop helper still accepted subprocess timeouts exceeding the poll representation | **Addressed.** It accepts 1–3600 network seconds and retains five seconds of subprocess grace. Invalid values fail before resources; a real empty transfer passed both directions at the exact accepted ceiling. The helper is included in the sdist for its new regression. |

One coordinated six-file correction was committed at `d23d86a` and received a
scoped re-review. The reviewer checked the complete delta and source/artifact
hashes, independently ran the four optimized CLI tests and interop argument
test, and repeated the exact-ceiling two-way empty transfer. All passed; no new
finding was identified in the delta. Both complete installed and source-optimized
suites recorded 137 collected / 136 passed / one unavailable-raw-capability skip.
The final re-review report SHA-256 was
`1f8ce68c5970887c7fec78456480a936e544015b6e2df65abd9955776a843fd9`.

All actionable findings from the scoped and whole-branch reviews are closed.
The review found the source ready for publication and hosted verification; it
did not provide production security certification. Exact remote-tree verification and real hosted native
253/254 execution subsequently passed, along with all five hosted jobs on source
`8366a90eb212e52475dc50965959bba8668caca5`. The completed evidence and its limits
are recorded in [VALIDATION.md](../VALIDATION.md).

The reviewer explicitly did not establish mathematical security, side-channel
resistance, exhaustive provider/dependency audit, complete erasure, arbitrary
platform/scheduling correctness, WAN fairness/reachability or link-scale DDoS
resistance. Trusted local process/descriptor/ancestor/callback boundaries and
uncertain remote-filesystem or power-loss outcomes remain as documented.
No legal interpretation of CPAL or reproducible-build claim was inferred.
