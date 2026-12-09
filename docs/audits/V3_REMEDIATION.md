# V2 review and QLP3 remediation

Review date: 9 December 2026. QLP3 is wire version 3, implemented by software
0.3.0. It replaces the earlier protocol within this project, with incompatible
wire identifiers, transcripts and derivation labels. There is no version,
cryptographic-suite or carrier fallback.

The review started from repository revision
`cd2572d6282356630ecc0780d4a4f3b6dfe39d41`, containing the V2 source from
`374ab55a1ffab3888298aaa7df13f4344a195683`. It examined the handshake and record
state, transport and admission, application acceptance, carriers, command-line
files, distribution contents, tests and public claims. Separate internal reviewers
examined the proposed design and frozen implementation; fixes received focused
re-review. This is internal project evidence, not an independent external audit,
a cryptographic proof or a claim that every defect has been found.

The principal changes are a bounded selective-ACK transport with adaptive
timers, authenticated service context, bounded client verification work,
reordering across traffic-key updates, explicit delivery uncertainty and stricter
application/file contracts. The audit also found defects in the evidence tools;
those tools now check whether their claimed failure paths actually ran.

## Sources and disposition rules

The original reports retain their baseline observations and proposed acceptance
criteria. Their proposed rules are superseded by the final
[QLP3 contract](../PROTOCOL_V3.md) where design review selected a different rule.
For example, the client proof allowance covers the **whole send operation**,
including previously valid dispatches, rather than resetting for each attempt.

| Document | Purpose |
|---|---|
| [Cryptography and session-state audit](V3_CRYPTO_AUDIT.md) | Baseline C1–C4, construction checks, ownership and erasure limits |
| [Transport and carrier audit](V3_TRANSPORT_AUDIT.md) | Baseline delivery measurements, admission/carrier findings and design proposals |
| [Application and validation audit](V3_APPLICATION_AUDIT.md) | Baseline A1–A8, local files, acceptance and packaging evidence |
| [QLP3 specification](../PROTOCOL_V3.md) | Exact implemented encodings, state transitions, limits and outcomes |
| [Validation record](../VALIDATION.md) | Actual test/build/campaign results and final source/CI provenance |
| [Dependency assessment](V3_DEPENDENCIES.md) | Dated dependency/advisory evidence and its scope |
| [Security model](../../SECURITY.md) | Trust assumptions and guarantees the protocol does not make |

“Addressed” below means that the specified implementation or contract change was
made and has the cited regression coverage. It does not mean that a general class
of attacks has been proved impossible. The full validation record distinguishes
local tests, controlled loopback traffic, installed-package checks and privileged
native runs. A configured CI command is not itself a passing result.

## 1. Cryptography, identities and session state

| ID / impact | V2 problem and precondition | V3 disposition and evidence |
|---|---|---|
| **C1 — availability** | An input matching an active client's endpoint and SID could repeatedly complete a SERVER flight and trigger expensive verification. Six outbound retries and a wall deadline did not numerically bound incoming proof checks. | **Addressed.** One allowance of 16 completed verification dispatches spans all pre-DATA attempts. Rejected complete-flight SHA-384 digests are cached so identical rejected bytes do not invoke verification again. Earlier valid checks also count; valid dispatch 16 can succeed, but a subsequent confirmation timeout cannot open attempt 17. See [Rust transport](../../src/transport.rs), [Python transport](../../quantum_leap/transport.py), Rust `proof_limit_includes_valid_dispatches_and_deduplicates_rejections` / `exhausted_proof_budget_survives_confirmation_timeout`, and the corresponding proof-budget tests in [test_v2_state.py](../../tests/test_v2_state.py). The historical test-module name remains, but these tests run QLP3. |
| **C2 — local provider/error correctness** | Python could classify a provider `ValueError` after spending the offer as invalid network input, hiding the cause behind a spent-owner error or later timeout. | **Addressed.** Invalid peer input is separated from local provider failure. Failures after irreversible activation/encryption transitions are terminal and preserve their cause; no fresh handshake retries them. [Python crypto tests](../../tests/test_crypto.py) cover signing, export/import, verification and record-provider failures. Public transport coverage includes `test_local_provider_failure_never_retried_or_treated_as_peer_noise`. This was a provider/integration failure path, not a demonstrated nonce-reuse exploit. |
| **C3 — Python embedding/ownership** | A method entered before a fork could return from a provider inside the child and create successor state with the child's PID. Entry-only guards did not cover that transition. | **Addressed within the supported API.** Descendants retain the original PID/thread lineage; checks follow provider callbacks and precede release of successor state. Tests exercise entry after fork, a fork during verification, copying, serialization, cross-thread entry and reentrancy. Applications must still quiesce transfers before fork or immediately exec/exit the child. Guards cannot interrupt an executing native provider, prevent VM snapshots or defend against hostile in-process code. See [crypto.py](../../quantum_leap/crypto.py) and [its tests](../../tests/test_crypto.py). |
| **C4 — conditional cross-service confusion** | Different callbacks reusing the same peer keys and carrier had no cryptographic application discriminator. Key authentication alone did not select the intended service. | **Addressed.** Both sides configure an exact ASCII service label. `SHA256(b"QLP3/service\0" || label)` is part of CI and the authenticated transcript; mismatches are rejected before responder KEM/signature work. The default is `quantum-leap/file/v3`; distinct applications sharing keys must choose distinct labels. Both language implementations and [fixed vectors](../vectors/qlp3.txt) cover the context. Service labels are public, dictionary-testable metadata and do not supply an authorization database or authenticate initial pin delivery. |

### Reordering required a new record-state contract

V2's strict receive high-water rule was compatible with stop-and-wait but could
not support V3's out-of-order delivery. Simply accepting older sequence numbers
would remove replay protection. V3 instead uses a 64-position authenticated
bitmap and commits it only after a valid tag. It retains previous-epoch AES
material while that epoch intersects the window, without retaining its update
root. At most one successor can be speculative; a forged future tag cannot move
the committed epoch or discard a needed old key.

The boundary cases are explicit: 1024 may arrive before 1023; unseen 1023 is still
acceptable when the high-water mark is 1086, and is too old at 1087. Replays and
unavailable epochs do not spend the tag budget. Actual failed tag checks across
current, previous and speculative material share the same lifetime cap of 1024.
Rust and Python regression tests check both edges, failures around rotation,
repeated ciphertext and unchanged state after rejected input. See
[Rust crypto](../../src/crypto.rs), [Python crypto](../../quantum_leap/crypto.py)
and [test_crypto.py](../../tests/test_crypto.py).

The review did not identify a break of ML-KEM or ML-DSA, or a normal whole-transfer
path releasing unauthenticated application plaintext. That is a bounded review
observation, not proof of absence. The primitive implementations and full
construction still need external assessment.

## 2. Delivery, admission and carriers

The transport audit used an ordered table rather than IDs. **T1–T7 below refer to
those seven rows in order.** T2 and C1 describe the same proof-budget issue and
should not be counted as independent vulnerabilities.

| ID / impact | V2 problem | V3 disposition and evidence |
|---|---|---|
| **T1 — bulk-transfer performance and liveness** | One 1100-byte DATA per round trip makes an 8 MiB transfer require 7627 application round trips. At 100 ms RTT its ideal DATA-only floor is 762.7 seconds, beyond the 600-second default. The measured lossless 300 ms/eight-chunk case transmitted every DATA twice because each wait restarted at 250 ms. | **Addressed for the bounded-message profile.** V3 permits 16 chunk positions from the earliest hole, authenticated selective ACKs, Karn RTT sampling, smoothed RTT/variation, pacing and timeout congestion response. Initial RTO is one second, computed RTO is bounded to 200 ms–4 seconds, and retries target only the earliest hole. Model tests cover ACK geometry, growth/recovery, stale facts and the clean 300 ms case. [The validation record](../VALIDATION.md) supplies actual two-way 8 MiB/100 ms and smaller 300 ms measurements. This does not establish TCP/QUIC performance superiority or fairness. |
| **T2 — client proof work** | Incoming verification was not bounded by outgoing retry counts. | **Addressed by C1.** The final allowance is per whole operation, with no reset on a fresh attempt. |
| **T3 — locator interoperability** | Both implementations accepted nonzero IPv4 0/8 as peer/source addresses; Python's explicit local raw bind validation also differed from Rust. | **Addressed.** Reject all 0/8 peers/sources and unusable explicit local addresses, including multicast, limited broadcast and class E. Only exactly `0.0.0.0` can mean an unspecified initiating bind. Concrete loopback/private addresses remain supported. Existing Python UDP sockets are checked as well. See [carrier.rs](../../src/carrier.rs), [carriers.py](../../quantum_leap/carriers.py), [carrier tests](../../tests/test_carriers.py) and `test_sender_rejects_unusable_local_bind_before_handshake`. Directed broadcast still requires interface/prefix knowledge. |
| **T4 — timeout/retry interoperability** | Rust and Python disagreed on whether a pre-DATA OS write timeout permitted a fresh attempt. | **Addressed.** Both can retry a pre-DATA timeout under the original operation end and shared proof allowance, at most three fresh attempts. Neither restarts after entering a possibly effectful DATA carrier call. Regression tests inject timeouts before PROBE/INIT and around the first DATA dispatch, preserving uncertainty when the write outcome is ambiguous. |
| **T5 — admission context lifetime** | Rust retained an invalid completed INIT assembly while Python retired it. First-wins pieces prevented replacement inside that context. | **Addressed.** Invalid completed inner cookie/carrier/service context is retired without offer work or disruption to adjacent candidates. Valid complete work awaiting tokens remains bounded and reusable. Tests in [admission.rs](../../src/admission.rs) and [test_v2_state.py](../../tests/test_v2_state.py) cover neighboring contexts, per-IP/global capacity, invalid fragments and service mismatch. |
| **T6 — expiry of cached responses** | A Rust cached response could straddle context expiry by its 25 ms write allowance. Partial multi-fragment writes could repeatedly resend only a prefix. | **Addressed.** Each response flight uses `min(operation end, context expiry, now + 25 ms)`. Slice expiry loses that opportunity, not the listener. A cyclic fragment cursor advances only after a successful write, leaving a failed/unsent fragment first next time. Tests exercise short write slices, one-of-five and four-of-five progress, charged failures and neighboring-context survival. Responses retain six opportunities and do not refresh absolute expiry. |
| **T7 — public timeout validation** | Python accepted huge finite values that later overflowed an OS timeout conversion. | **Addressed.** Public operations reject unsupported intervals before any carrier method; CLI semantic validation also precedes keys and sockets. Regressions include nonfinite, oversized and small representable values. The optional verification relay has its own practical 3600-second maximum, separately tested before child/socket startup. |

### New invariants that prevent window-specific failures

The window, record replay state and receipt logic were reviewed together. The
resulting rules address failures that were not meaningful in stop-and-wait V2:

- **Selective ACKs cannot move the window beyond a missing chunk.** The right
  edge stays within 16 positions of the earliest unacknowledged index even if
  later chunks free congestion credit. Outstanding count alone is insufficient.
- **ACKs cannot complete the transaction.** Reject unsent facts, out-of-range
  bits, a set bit zero, `base >= N`, and a merge whose facts acknowledge all N
  chunks without a receipt. Otherwise a malicious or erroneous authenticated
  snapshot could remove the final timer while acceptance remained unknown.
- **Control generation is bounded and sequenced.** Every newly stored nonfinal
  DATA produces exactly one fresh ACK attempt. Its sequence is the number of
  unique saved chunks. Repeated requests receive cached bytes, not new control
  ciphertext. DATA sequence equals chunk index; RECEIPT and CLOSE use N.
- **Receipt recovery works when the final hole has a lower index.** The receiver
  caches 16 exact authenticated DATA records and can replay its final receipt in
  response to any such outstanding request. Checking only the highest-index or
  last-arriving chunk would miss legitimate repair patterns. A receipt can
  precede older ACKs, but the sender must have attempted all N first DATA sends.
- **Replayed sequence numbers alone never earn responses.** Exact cached request
  bytes can trigger a bounded reply. Different ciphertext claiming an already
  consumed sequence is dropped before AEAD. Fresh authenticated semantic
  inconsistency terminates the selected session.
- **Scheduling wakes are separate from hard deadlines.** A successfully dequeued
  ACK or receipt remains usable if a pacing wake has just passed but the actual
  operation/stage deadline is live. Invalid traffic still yields to timer work.
  Expired hard deadlines reject even authentic packets.

These invariants have deterministic coverage in
[Rust transport/message tests](../../src/transport.rs),
[Python state tests](../../tests/test_v2_state.py) and
[Python transport tests](../../tests/test_transport.py). They also inform the
epoch-crossing controlled relay scenarios. The relay's reported flight estimate
is an observation of forwarded traffic; it is not proof of the sender's internal
positional window or of competing-flow fairness.

## 3. Application acceptance, local files and API contracts

| ID / impact | V2 problem and precondition | V3 disposition and evidence |
|---|---|---|
| **A1 — false application acceptance in Python embeddings** | An async/generator callback could return a deferred object before executing its body, yet the transport sent an acceptance receipt. The shipped CLI's callback was synchronous. | **Addressed; intentional API tightening.** The synchronous Python API requires exact `None`. Known deferred functions are rejected before network I/O; wrappers, callable objects or callbacks returning deferred/non-None results receive no receipt. Rust retains its `io::Result<()>` contract. `test_deferred_functions_rejected_before_io_results_rejected_before_receipt` covers these cases. An invalid callback may already have performed an effect; refusal of a receipt is not rollback. |
| **A2 — public-pin integrity** | CLI pin files were read as ordinary payloads, permitting foreign ownership or group/other write access at the trust-anchor boundary. Exploitation additionally requires control of the matching private key and peer interaction. | **Addressed under the documented local-filesystem assumptions.** Pin reads check regular type, effective-UID/root ownership and no group/other write bits on the same descriptor used for reading. Readable 0644 pins remain valid. Seed policy remains stricter and payload reads remain separate. See [Rust file helpers](../../src/files.rs), [Python file helpers](../../quantum_leap/files.py) and `test_public_pin_integrity_policy_is_separate_from_payload_reads`. Trusted ancestors, same-user/root access and authenticated pin distribution remain outside this mode policy. |
| **A3 — ambiguous send result** | A pre-DATA failure and a receipt lost after application commitment could yield the same generic error. IDs were internal and automatic retries by callers could duplicate effects. | **Addressed for reporting, not exactly-once execution.** Typed send errors expose `not-sent` or `unconfirmed`, available message ID/digest and underlying cause. The uncertainty marker is set before the first carrier operation capable of writing DATA. CLI status is 0 for success, 1 for local/pre-DATA or receive error, 2 for usage, 3 for unconfirmed send. Receipt-loss, ambiguous write, callback-error and post-acceptance cleanup regressions cover the boundaries. No fresh session is started automatically after DATA. |
| **A4 — path spelling changed before validation** | Python's CLI `Path` conversion normalized a final slash or dot, potentially turning a directory-intended destination into a regular file. | **Addressed.** Preserve raw CLI spellings through destination validation and reject final slash, dot and parent components. Final-parent no-follow policy also rejects trailing-dot disguises of a symlink; `..` is left to filesystem resolution rather than lexically collapsed. Actual Rust/Python child CLI tests cover invalid spellings, direct/dotted parent links and ordinary dotted paths, with no unintended publication. |
| **A5 — shared carrier and timeout ownership** | Rust accepted shared carrier references despite a whole-transfer exclusivity requirement; Python left borrowed socket timeout/mode altered and did not enforce same-object exclusivity. | **Addressed within the API boundary.** Rust public transfers require `&mut Carrier`. Python claims an object-identity lease, rejects overlap, validates pins before any carrier method and restores prior mode/timeout. Cleanup failures cannot reverse known success or replace an existing error. Tests cover blocking/nonblocking/finite modes and overlapping operations. Independent readers using descriptor aliases remain the caller's responsibility. |
| **A6 — broken source-distribution verification** | V2's sdist omitted its vector/checker, and checkout-based CI could import source rather than the installed wheel. The unpacked-sdist crypto fixture test failed. | **Addressed.** The sdist contains verification inputs. The checker builds a wheel from that sdist, installs it into a fresh target, runs from a third working directory and asserts the resolved project import path. It also compares the complete test-file inventory and contents with the source. Dependencies are already provisioned; this is project-package isolation, not a claim of a clean resolver/dependency environment. See [MANIFEST.in](../../MANIFEST.in), [distribution checker](../../tools/check_distribution.py) and [validation](../VALIDATION.md). |
| **A7 — optimized Python removed a check** | A bare `assert` verifying identical retransmission bytes disappeared under `python -O`. | **Addressed.** Use an explicit test assertion, preserving the ciphertext-equality failure in optimized mode. Full/focused optimized checks and the fixed vector checker are recorded separately in validation. |
| **A8 — insufficient negative interoperation evidence** | Successful cross-language transfers did not exercise wrong provisioning, callback/publication failure or lost receipts. An always-reject IPv4 decoder could satisfy its conditional fuzz checks. | **Addressed by expanded evidence, with explicit limits.** A controlled loopback relay exercises both language directions under loss, reordering, altered records, wrong service/pins, publication conflict, suppressed receipts and DATA black holes. Gates require the relevant canonical flights and stop points, real suppressed receipts, or complete DATA plus a callback-specific conflict. Deliberately disabling INIT forwarding makes the wrong-service case fail its evidence gate. IPv4 and message fuzz targets now include compulsory positive witnesses; wire collector/model tests and public vectors provide separate positive checks. These are project-authored tests, not exhaustive differential verification. |

### The commit point remains application-defined

V3 prepares the receipt before invoking the callback, so a receipt-encryption
failure cannot happen after the application is first asked to commit. It sends
the receipt only after successful synchronous acceptance. Subsequent send,
linger, CLOSE, logging or cleanup failures preserve the endpoint's known result.
The Python CLI specifically protects exit 1/3 against a real broken stderr pipe
or `/dev/full`, including interpreter shutdown; an exception-only logging mock
would miss the shutdown failure.

A receiver can commit while the receipt is lost. The sender then reports
`unconfirmed`, which is deliberately conservative even when preparation inside a
DATA carrier call failed before the syscall. The cost of that decision is possible
reconciliation for a send that never reached the network. It avoids treating an
ambiguous effect as permission to retry. A message digest identifies contents,
not business intent; durable operation IDs, deduplication and transactional
application commits remain separate work.

## 4. Problems found while reviewing the V3 implementation

The first V3 implementation was not treated as the end of the audit. Separate
scoped reviewers found the following additional defects or verification gaps.
All listed corrections have been implemented and their scoped findings closed.
Final release validation is recorded separately. This table separates these
findings from original V2 findings.

| Review area | Finding | Correction / regression |
|---|---|---|
| Crypto configuration | Python accepted ML-DSA-44/87 objects where QLP3 requires ML-DSA-65, eventually producing an invalid-size AUTH or misleading timeout. | Validate 1952-byte immutable public encodings for both configured keys before any carrier method, and 3309-byte local signatures. Test both wrong suites, both roles and both public operations. |
| Crypto terminal state | A crate-internal Rust caller could retain a previously checked AUTH proof, retire its pending owner, then activate that stale proof. The existing network admission sequence prevented this path. | Make retirement terminal in `activate` itself. Test valid-proof retention followed by fourth invalid tag or invalid AUTH-length retirement. |
| Replay fuzz reachability | The old command encoding could select at most distance 31, so no mutation could reach the 63/64 replay boundary. | Give distance its own byte; retain a deterministic witness accepting unseen 1023 at distance 63 and rejecting unseen 1022 at 64 without a second tag debit. |
| Rust packaged tests | The first replay-seed regression used `include_bytes!` from the nested fuzz package, which Cargo excluded from the parent archive. Checkout tests passed, extracted-package tests did not compile. | Construct the identical 146-byte witness in the unit test. Independently compare it to the committed seed and run the regression from an extracted Cargo package. |
| Carrier scheduling | Rust and Python raw reads could discard an already dequeued valid packet because a soft pacing wake had passed. | Distinguish the wake controlling the next wait from the hard deadline controlling packet acceptance. Controlled-clock tests cover usable responses, expired responses and invalid-packet noise. |
| AUTH transition | Immediate and deferred verification used different collector-expiry rules across languages. | Timely complete collection hands off to the pending-context/operation deadlines for tag, Finished and signature work. Controlled-clock tests cover both paths and all relevant boundaries. |
| Expired AUTH work | A late-started Rust collector could finish at the 40-second parent expiry and dispatch one tag check before the post-check expiry test. | Cap collection by the parent expiry and check before provider dispatch. A clocked test reaches the exact boundary and requires zero tag work or reply. |
| Python public carrier | An already-bound unusable UDP source could bypass the local sender-address policy. | Validate the existing local host before handshake; retain wildcard/unbound and concrete-unicast controls. |
| CLI outcomes | Failed stderr reporting could change Python's selected exit 3 or 1 into CPython's shutdown status 120. | Guard write/flush and detach failed standard-error output before teardown; verify with real child descriptors. |
| CLI parity | Rust and Python classified incompatible carrier options and semantic values differently. | Validate combinations/addresses/ports/timeouts/service before key I/O and consistently return usage 2; missing input remains operational 1. Test both executables. |
| Parent-path policy | Python's `link/./output` could follow a final-parent symlink while Rust rejected it. | Remove only redundant trailing dot components from the parent before no-follow open, preserving kernel `..` semantics; test both languages. |
| Negative test gates | Wrong-pin/service tests could pass if the handshake never reached the relevant proof; receipt-loss could pass without an actual receipt. | Require complete observed/forwarded phase evidence under one SID and case-specific outcomes. Mutation and live disabled-INIT regressions demonstrate that vacuous results fail. |
| Distribution evidence | Discovering whatever tests happen to ship could miss an omitted module. | Compare relative paths and SHA-256 for the complete source/sdist test inventory before running it; qualify dependency isolation honestly. |
| Relay timeout | The optional latency tool accepted an interval that overflowed Linux subprocess polling. | Cap that tool at 3600 seconds, reject excessive/nonfinite values before resources, and exercise a real zero-byte transfer at the accepted ceiling. Operational CLI timeouts have a separate contract. |

The subsequent whole-branch review also found a stale unversioned protocol
index, additional argparse/readiness output paths that could lose CLI exit
classifications, and an excessive timeout accepted by the older standalone
interop helper. All three were corrected together and re-reviewed. The index
now selects QLP3, real failed-stream child tests preserve statuses 0/1/2/3, and
the helper rejects out-of-range timeouts before setup while accepting 3600
seconds plus five seconds of process grace. Its regression and helper ship in
the sdist. The [final review record](V3_FINAL_REVIEW.md) contains the complete
disposition; the final installed and optimized suites are in validation.

## 5. Limits deliberately retained and evidence still needed

### Existing Internet routing imposes a hard boundary

QLP3 can replace TCP/UDP for participating applications on an allowed native IPv4
path. It cannot replace IP across unchanged Internet routers, hide the necessary
outer routing header, or force a firewall/NAT to pass an unfamiliar protocol.
[IANA's 253/254 values](https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml)
are shared experimental numbers, not a Quantum Leap allocation. Explicit UDP
compatibility remains available, with no automatic fallback. Both profiles still
carry packets. A message API does not remove link/network packet framing.

There is no IPv6, raw Ethernet, generic IP tunnel, NAT traversal, relay, migration,
multipath or transparent replacement for arbitrary TCP applications. No existing
SSH/database listener is hidden or protected merely by installing this protocol.
An identity-gated service gateway would require explicit authorization and backend
isolation work.

### Standard primitives do not prove this composition

ML-KEM-768, ML-DSA-65 and AES-256-GCM are used for their defined roles. “Post-quantum”
refers to cryptographic assumptions on ordinary computers, not quantum key
distribution or a quantum communications channel. The fixed suite has no silent
weaker substitute; neither is it a separate classical/PQ hybrid hedge. Future
algorithm changes need a reviewed version/suite and migration policy.

Owned Rust secret buffers are zeroized where supported, but the locked
GHASH/POLYVAL backend has incomplete drop erasure. Enabling a leaf zeroization
feature alone does not prove the selected wrapper drops its internal state.
Python cannot guarantee erasure of immutable bytes or provider copies. Stack,
allocator, swap, crash-dump, hardware and side-channel behavior remain outside
the evidence. Forward secrecy against later signing-key theft depends on
ephemeral-secret erasure. Symmetric key updates do not recover from disclosure of
an update root or a compromised endpoint.

### Availability and performance remain bounded, conditional properties

The cookie reduces spoofed-source amplification; it is not client authentication.
Reachable attackers can spend admission work and fill capped contexts. Multiple
listeners have separate budgets; shared-NAT clients share a per-IP allowance.
Longer 24/40-second lifetimes allow lossy handshakes more time while also allowing
bounded slots to remain occupied longer. No packet protocol can restore a link
whose capacity is saturated by attackers.

The 16-position window caps full-chunk outstanding payload near 17.6 KiB. The
four-second RTO cap, six attempts, 32-second progress timer and overall end limit
outage tolerance. This controller is not a demonstrated fair replacement for
TCP/QUIC under competing load. The transport audit proposed broader virtual-clock,
finite-queue, jitter and two-flow experiments; that proposal must not be mistaken
for a statement that every such experiment was performed. Completed measurements
are listed individually in [validation](../VALIDATION.md). Sustained congestion,
queue competition, WAN/routed NAT/firewall behavior and larger platform coverage
remain future evidence.

The profile assumes the path carries a 1200-byte QLP3 payload. There is no PMTU
discovery or black-hole recovery. Lower effective MTU, IP options, encapsulation,
kernel queues and timer granularity can cause errors or failed transfers. Linux
can reassemble IP fragments before the raw application sees them; parser bounds
cannot eliminate that kernel work. Local native loopback success is not evidence
of arbitrary routed native reachability.

### Application and filesystem trust do not disappear

Initial pins, revocation/recovery, trusted callbacks and live endpoints remain
operational trust boundaries. Authenticated payloads can still exploit an
application. Seeds are not encrypted at rest. Receipts attest to the pinned peer's
protocol acceptance of those bytes; they do not independently verify business
effects or an honest peer.

CLI publication is an atomic no-replace link on a trusted local filesystem after
file-data synchronization. It does not promise directory-entry durability after
power loss, arbitrary remote-filesystem outcome certainty or physical erasure.
Interrupted cleanup may leave a private staging link, including seed material.
Creation modes are ceilings under umask/ACL policy. Trusted ancestors, same-user
or root mutation, uncertain NFS/FUSE behavior, arbitrary blocking callbacks and
host crashes are not fixed by transport deadlines.

### Release verification is not external certification

Two project implementations, deterministic models, fixed vectors, installed
package tests and bounded fuzz campaigns help detect concrete errors. They may
share design assumptions. Fuzz execution counts are not coverage percentages or
security-strength estimates. A dated advisory scan cannot detect unknown issues
or replace provider review. Independent construction/code audit, sustained
stateful fuzzing, third-party interoperation, key-lifecycle assessment and realistic
network/resource measurements remain production acceptance work in the
[roadmap](../ROADMAP.md).
