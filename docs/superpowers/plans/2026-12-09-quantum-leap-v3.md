# Quantum Leap V3 implementation plan

## Goal and binding contract

Audit and replace QLP2 with QLP3 as specified in `docs/PROTOCOL_V3.md`.
Baseline `cd2572d6282356630ecc0780d4a4f3b6dfe39d41`; preserve historical evidence.
User authorized repository work/publication. Never add co-author trailers.
No production/router/firewall modifications. Experimental protocol, not a proof
or universal Internet reachability claim. Rust primary; independent Python.

## Global constraints

- Keep every unmodified V2 defense unless the V3 contract explicitly replaces it.
- Native IP253/254 and explicit UDP share V3 crypto/delivery; no fallback.
- Fixed ML-KEM768, ML-DSA65, HKDF/HMAC-SHA384, AES256GCM; no custom primitive.
- Root owns Git index/commits. Parallel implementers have disjoint source files.
- All reviews cite a frozen diff/base, findings, fixes and actual verification.
- No complete result before source, interoperability, negative and packaging tests.

## Task 1 — Cryptography, service binding, wire and vectors

Own `src/crypto.rs`, `src/wire.rs`, `quantum_leap/crypto.py`,
`quantum_leap/wire.py`, `tests/test_crypto.py`, `tests/test_wire.py`,
`tools/check_vectors.py`, `docs/vectors/qlp3.txt`, crypto/wire fuzz seeds.
Do not edit transport/admission/CLI or manifests. Implement QLP3 domains/CI1289,
service helper/default and explicit service parameter in handshake constructors;
64-position replay bitmap and previous epoch material; ownership lineage and
terminal local provider errors. Preserve V2 fixture as historical. Produce new
public reproducible vectors including context, epochs and record ordering checks.
Verify known vectors, tampering, wrong context, no callback before proofs,
1024-before1023, eviction, future-invalid tag, nonce reservation, lifetime limits.

Interface: public `DEFAULT_SERVICE` string and `service_id(label)` ->32 bytes
(fallible validation); internal ClientOffer/PendingAuth accept service ID, default
constructors may delegate to the documented default for test compatibility.
Records expose no public mutation; transport can parse sequence from authenticated
raw RECORD header after open. No change to record plaintext maximum.

## Task 2 — Rust delivery, admission and outcomes

Own `src/transport.rs`, `src/admission.rs`, `src/message.rs` and Rust delivery
fuzz harness/seeds. Implement sections6.1–6.4 exactly:16-position window,
ACK(base,mask), DATAseq=index, one-chunk selection, RTT/Karn/RTO/congestion/pacing,
bounded duplicate caches, whole-send16-proof budget,24/40-second admission,
rotating response fragments and typed sender phases. ACKseq=base+popcount(mask), receipt/CLOSEseq=N and guards against
ACK merge completing all chunks or premature receipt are mandatory. Public send/receive require
`&mut Carrier`; retain default-service wrappers and add `send_for_service` /
`receive_for_service` variants taking a label. SendError preserves io cause; public outcome is SendOutcome::{NotSent,Unconfirmed},
with pub message_id:Option<[u8;16]> and digest:Option<MessageDigest>, plus kind().
Conversion to io::Error must preserve SendError as the inner typed source for CLI
exit-code inspection. send_for_service uses service:&str immediately before end;
receive_for_service uses service:&str immediately before end.
Private fake transports may keep shared refs for test injection.
Port all existing regressions; add deterministic loss, reordering, ACK validation,
congestion/RTO, service mismatch, unconfirmed outcome, deadline and final-hole
receipt recovery cases. Do not modify crypto/CLI/carriers or Python files.

## Task 3 — Independent Python delivery, admission and outcomes

Own `quantum_leap/transport.py`, `tests/test_transport.py`,
`tests/test_v2_state.py` (rename to v3 if helpful), and `tests/test_fuzz.py`.
Implement same exact wire/timing/limits as Task2 independently. Add keyword
`service=DEFAULT_SERVICE` to public send/receive. SendError exposes outcome string
`not-sent`/`unconfirmed`, diagnostic message_id/digest and original cause; preserve
existing recognizable error categories as useful. Whole-transfer carrier lease
rejects overlap and restores timeout/mode. Require synchronous callback returning
exact None; detect known deferred functions before I/O. Port V2 regressions, use
explicit unittest checks under -O. Coordinate interfaces only with other agents.

## Task 4 — Root integration, files, carriers, CLI and packaging

Root owns `src/files.rs`, `src/carrier.rs`, `src/main.rs`, `src/lib.rs`,
`quantum_leap/files.py`, `quantum_leap/carriers.py`, `quantum_leap/cli.py`,
`quantum_leap/__init__.py`, file/carrier tests, manifests/locks,
`MANIFEST.in`, `.github/workflows/tests.yml`, `tools/interop.py` and new integration
scripts, plus public docs/audits. Add pin integrity checks, raw path validation,
0/8 filtering (Python concrete_ipv4 belongs to Task3), service CLI option and
exit0 success/1local-or-receive/2usage/3unconfirmed. Bump0.3.0.
Build sdist->wheel, validate installed imports/entrypoints/fixtures outside checkout.
Capture current provider/advisory snapshot. Update all current user-facing docs
without rewriting historical audit/version evidence.

## Task 5 — Independent review and verification

Freeze combined diff. Fresh agents review crypto/state, transport/liveness,
and application/test evidence. Resolve actionable findings in owned files and
repeat focused checks. Full tests once stable, format/clippy, independent vectors
normal/-O, installed distribution, two-way max8MiB UDP, constrained local relay
loss/reorder/jitter/latency, wrong pin/service/publication failures. Run local
fuzz with bounded campaigns; CI must run actual raw253/254 both directions and
record capabilities honestly. Capture counts, hashes, seeds and limits.

## Task 6 — Publish exact reviewed tree

Create local commits under configured user author with concise summary/bullets;
no co-author. Verify remote base, create GitHub tree/commit if CLI credentials
unavailable, compare exact tree hash, update main with expected_sha and no force.
Inspect CI jobs/logs; fix failures. Publish documentation-only evidence followup
if needed, clearly distinguishing tested source SHA. Final report covers findings,
changes, actual verification and residual limitations with repository links.
