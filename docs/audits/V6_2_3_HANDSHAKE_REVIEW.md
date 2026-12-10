# Quantum Leap 6.2.3: hybrid-handshake construction review

Date: 10 December 2026.

## Result and scope

The suite-2 transcript and key schedule support the intended authenticated
hybrid construction under the assumptions stated below. The executed symbolic
analysis proves the selected secrecy and agreement properties when both
exchange components are ideal, and when either exchange component alone is
compromised. The same models produce the expected attacks after both exchange
components are compromised, after relevant identity-key compromise before the
handshake, after recovery of both ephemeral secrets, and when either pinned
signature check is removed.

This review was performed separately from the Rust and Python implementation
work within the development team. **It is an internal construction and code
review, not an external cryptographic audit.** The model does not constitute a
computational reduction for QL's HKDF adaptation and is not a formal refinement
proof of either implementation.

The reproducible deliverable is [the formal analysis directory](../../formal/README.md),
including 13 executable ProVerif scenarios, their complete output and a strict
checker. [The result manifest](../../formal/results/summary.json) records the
actual tool/version and source/output hashes; no result is inferred merely
from a model file existing. Each scenario also requires a reachable completed
handshake, so an accidentally dead model cannot satisfy the release check.

Review covers QLP5 suite 2, its QLS6 exporter binding, and propagation of suite
policy into the operator control and file-transfer associations. It does not
re-review every unchanged QLF5/6/7 file-state transition or qualify WAN
performance, platform support or the entire cryptographic dependency graph.
The implementation compatibility gates remain separate evidence.

## 1. Combiner review

The specified input is `Z_mlkem[32] || Z_x25519[32]`, exactly 64 bytes with no
optional component. Both provider outputs are checked for their expected
length before use. The order matches the X25519MLKEM768 share/secret ordering
specified for TLS in [RFC 10024, sections 4.1–4.3](https://www.rfc-editor.org/rfc/rfc10024.html#section-4.3).
QL's transcript, authentication flow and key schedule remain its own
construction; matching this ordering does not import the TLS security proof.

The fixed lengths make concatenation unambiguous. Both Extract and Expand are
used, with `th` or the final transcript as salt and suite-specific, purpose-
specific labels. The review checked the absence of XOR, component omission,
per-component text conversion and use of HKDF-Expand without Extract.
[RFC 9954, sections 3.3 and 6](https://www.rfc-editor.org/rfc/rfc9954.html#section-3.3)
provides the relevant concatenation framework and its security qualifications;
[RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html) specifies Extract/Expand.

The remaining mathematical obligation is precise: the real HKDF-SHA384 use
must provide a suitable extractor/PRF combination for these fixed-length,
possibly adversarially related inputs and transcript salt, and the surviving
exchange component must remain secure in that composition. The model's ideal
KDF assumes that property. It cannot prove it. There is no claim here of a new
robust-combiner theorem or a reduction from arbitrary failures of either
library implementation.

A single-key-exchange compromise in the matrix exposes that component's
secrets without exposing the other component or the signing keys. It does not
model a malicious provider reading the other provider's memory, a broken RNG
correlating both keys, or an endpoint compromise. Those would violate the
independence/secrecy assumptions instead of demonstrating hybrid robustness.

## 2. Transcript and role binding

The public server signature covers the exact INIT/SERVER header context and
both contributions through `t0`, then the pinned server identity under an
explicit server-signature domain. `th` also includes the signature bytes.
The client proof uses a different domain, `th` and both identity pins in
client/server order. AUTH's AAD binds its own message role, suite, SID and
transcript. The final traffic-root derivation also includes server Finished
and the entire AUTH ciphertext.

This provides several independent checks:

- Changing a suite, service, carrier, SID, nonce or share changes the signed
  transcript or Finished key/context.
- A server signature cannot be interpreted as a client signature, and an
  AUTH message cannot be interpreted as a traffic record.
- Swapping client/server roles or applying a client proof to a differently
  pinned client fails the ordered-identity/signature checks.
- The two traffic directions, AUTH protection and Finished values use
  distinct labels. QLS6 DATA/FEEDBACK exports add suite, base SID, context
  and separate lane labels.

The symbolic model includes a permissive legacy-suite signature oracle under
the same identities. That oracle cannot satisfy the suite-2 authentication
queries in the intact construction. Parser/configuration tests are still
needed to establish that actual runtime call paths do not change suites.

The server's first signature deliberately omits the client pin. That is
consistent with withholding the client's identity proof until the server is
authenticated. It also means receiving a valid server hello cannot mean that
the server has authenticated the client or accepted the client's account
configuration. The reviewed implementations correctly wait for client AUTH
validation and then authenticated ESTABLISHED; QLS6 has its separate OPEN/
READY gate before lane export.

## 3. Authentication, Finished and key confirmation

Server Finished proves knowledge of the exchange-derived key for the signed
transcript. It does not replace the pinned server signature: an attacker can
choose its own server contributions and compute their shared secrets with an
honest client's public contributions. The client therefore verifies the
server signature and Finished before signing its identity proof.

Likewise, a valid AUTH AEAD tag and client Finished do not establish the
pinned client identity. Any initiator knows the exchange secrets for a
handshake it creates. The server must also verify the client signature under
its configured client pin before exposing accepted record state.

The two signature-removal mutants make these obligations testable. Removing
the client signature check leaks the server probe and breaks identity
agreement. Removing the server signature check leaks client/lane probes and
breaks the server-authentication guarantee. These are deliberately broken
models, retained to ensure the verification harness actually detects the
controls it claims to exercise.

When both exchange components are compromised, the model still requires an
unforged client signature for server acceptance. However, an attacker can
recover traffic keys from a genuine server hello and forge an ESTABLISHED
record without waiting for server acceptance. The corresponding client key-
confirmation query therefore fails, as expected. Hybrid key establishment is
not a substitute for secure authentication, and secure signatures alone do
not protect traffic confidentiality after both exchange components fail.

## 4. Validation and original-byte binding

RFC 7748 requires X25519 input decoding to handle specified alternate
encodings. [Its sections 5–7](https://www.rfc-editor.org/rfc/rfc7748.html#section-5)
also explain low-order outputs and equivalent public encodings. The reviewed
policy accepts the provider's specified high-bit masking and noncanonical
u-coordinate reduction while hashing the original received share bytes.
Thus two encodings that yield the same DH secret still have different
transcripts unless their actual wire bytes agree.

A null X25519 shared output is rejected before any hybrid key is used. It is
never converted into permission to continue with ML-KEM alone. An authenticated
null server contribution retires that client attempt. A permitted retry uses
fresh ephemeral state and the originally selected suite, within the existing
operation budget. The provider alias/null checks and original-transcript tests
are runtime evidence; these details are intentionally absent from the symbolic
DH abstraction.

ML-KEM encapsulation-key lengths and the canonical coefficient check precede
provider import/expansion and expensive server work. Same-length invalid
ciphertexts retain the provider's implicit-rejection behavior; no new public
ciphertext-validity oracle is introduced. Finished verification is the
agreement check. These algorithm-specific details require the independent
fixed vectors and negative tests, not a symbolic KEM constructor alone.

## 5. Owner lifecycle and nonce obligations

AUTH uses a fixed zero nonce under a freshly derived key. That is acceptable
only with a single encryption per fresh owner. The client reserves/consumes
its AUTH opportunity before signing or encryption; uncertain provider failure
cannot reopen it. Retransmissions send cached AUTH bytes. Server activation
consumes the pending owner once. QLS6 exporter consumption precedes deriving
lane state, and it rejects already-ratcheted or wrongly sequenced base owners.

The formal processes model those single-pass transitions and fresh random
values. They do not prove the code implements them under failure. The source
review and existing/new regressions check provider failures, duplicate
flights, spent owners, suite-bound records, and fresh-attempt policy. Real
record sequence exhaustion, replay windows and fault handling remain runtime
state-machine properties.

The late-signing-key scenarios prove only the modeled forward-secrecy case:
completed phase-0 sessions, no retained ephemeral keys, and signing-key
exposure in phase 1. No new sessions are established after that exposure.
The explicit bounded ephemeral-disclosure witness then loses all four secrecy
probes; that negative witness is not an unbounded-session proof.
This distinguishes later identity compromise from recovery of the exchange
secrets and prevents a claim of post-compromise recovery or complete memory
erasure.

Rust zeroizing owners and Python reference release reduce retained secret
material according to their documented capabilities. Provider-managed and
immutable Python copies prevent a physical-memory-erasure guarantee. The
formal result assumes unavailable ephemeral secrets; it does not verify that
assumption in a deployed process.

## 6. Concrete findings and remediation

The independent review found two integration/lifecycle defects and one
caller-side policy consistency gap in the developing suite-2 implementation.
They were corrected before its release qualification; none required changing
the specified suite-2 wire meaning.

| Finding | Why it mattered | Remediation and retained regression |
|---|---|---|
| Python raw-IP decoding still called the legacy-default wire parser. | Valid suite-2 packets were discarded before the suite-aware transport parser, on both IPv4 and IPv6. UDP tests alone could miss this. | Raw carriers now retain explicit immutable suite policy and pass it through both decoders and CLI construction. A constructed valid IPv4 PROBE reproduced the rejection without raw privileges. `test_native_carrier_parsers_bind_suite_in_both_ip_families` covers both families, protocol numbers 253/254 and cross-suite rejection. |
| Rust kept the client offer alive after a correctly signed null X25519 server contribution. | The same owner could later authenticate another server flight, contrary to the attempt-retirement rule and Python behavior. | The null-contribution path consumes both ephemeral owners and returns a terminal attempt error. `hybrid_rejects_null_shares_malformed_keys_and_modified_contributions` checks that the following valid flight cannot revive the owner. |
| QLPing bypassed the operator's suite check for an already-running old agent. | The caller did not independently establish that the selected control connection matched current policy. The exact 6.2.1 agent already rejects the new record schema during its own trust check, so this review does not claim a reproduced downgrade exploit. | Ping now obtains status and applies the same `require_suite` check as connect/copy before requesting traffic. Status also distinguishes configured and established policy. Old status without suite fields is accepted only for an explicitly legacy alias. |

Other reviewed obligations include the suite field in every control/bulk
association, trust invalidation when suite policy changes, rejection before
admission work for mismatched headers, KEM-before-X25519 combination order,
AUTH plaintext lengths, suite-bound cookies and AAD, mixed-suite bundle
rejection and one-time lane export. The retained vectors and runtime tests
provide executable checks of these boundaries; the table does not label the
entire source tree formally verified.

## 7. Release claim and remaining assurance

The appropriate description is:

> Hybrid X25519 + ML-KEM-768 session-key establishment with explicitly pinned
> ML-DSA-65 authentication, independently implemented in Rust and Python,
> with fixed vectors, interoperability/negative tests and an executed symbolic
> analysis under documented assumptions.

The formal part supports the stated model properties. It leaves the real
combiner's computational argument, complete cryptographic implementation
review, target timing behavior, deployed randomness/erasure, whole-protocol
composition and external audit as distinct assurance work. It makes no claim
of anonymity, automatic trust, arbitrary endpoint-compromise resistance,
network reachability or speed advantage.

6.2.3 adds this review and reproducible formal evidence while preserving the
6.2.2 suite definitions and explicit peer policy.
