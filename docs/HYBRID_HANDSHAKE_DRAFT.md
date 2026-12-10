# QLP5 hybrid suite 2: implementation contract

**Status: implemented in Quantum Leap 6.2.2, 10 December 2026. Experimental.**
The historical draft filename is retained for stable links. Suite 2 implements
X25519 + ML-KEM-768 in both Rust and Python, preserving all suite-1 vectors and
published older releases. New `qltrust add` entries default to suite 2; existing
trust records and low-level API/CLI defaults retain suite 1. Select `--suite 2`
on both low-level endpoints. There is no fallback or network-selected suite.
[6.2.2 validation](audits/V6_2_2_VALIDATION.md) records implementation, provider,
interoperability and review evidence. Formal assurance is the subsequent 6.2.3
milestone. There is no independent external cryptographic audit.

## 1. Goal, security scope and identification

The goal is to hedge session-key establishment against a failure of either
ML-KEM-768 or X25519 while retaining QL's pinned ML-DSA-65 authentication and
bounded datagram handshake. The intended confidentiality argument depends on
at least one key-exchange component remaining secure, an adequate combiner,
correct authentication and transcript binding, sound symmetric primitives,
fresh randomness, and correct implementations. It is **not** a claim that the
entire connection remains secure whenever either classical or PQ assumptions
hold. A forged peer identity signature can authenticate an attacker's own
contributions to both exchanges. A break of ML-KEM does not itself establish
a break of ML-DSA.

Later compromise of an identity signing key is distinct from compromise during
the handshake or recovery of retained ephemeral secrets. Forward secrecy and
the component-compromise cases are review goals in section 11; this draft does
not claim post-compromise security, complete memory erasure, or anonymity.

| Property | Compatibility suite 1 | Hybrid suite 2 |
|---|---|---|
| Envelope magic / version | `QLP5` / `5` | `QLP5` / `5` |
| Suite byte | `0x01` | `0x02` |
| Key establishment | ML-KEM-768 | ML-KEM-768 and ephemeral X25519 |
| Authentication | Pinned ML-DSA-65 | Pinned ML-DSA-65 |
| KDF / Finished | HKDF-SHA384 / HMAC-SHA384 | HKDF-SHA384 / HMAC-SHA384 |
| AEAD | AES-256-GCM, 16-byte tag | AES-256-GCM, 16-byte tag |
| Domain prefix | `b"QLP5/"` | `b"QLP5/suite2/"` |
| Availability | Implemented | Implemented; explicitly pinned per owner |

Suite 2 is a **project-local** identifier, not a TLS NamedGroup or an
IANA allocation. `QLP5` identifies the envelope generation; the suite byte
selects its complete handshake, key schedule and traffic-protection profile.
The unchanged envelope generation does not imply cross-suite interoperability.
Any revision to this published wire meaning must receive a distinct experimental
identifier before independently distributed implementations can use it.

The authoritative shipped contracts remain [QLP5](PROTOCOL_V5.md) and
[QLS6](SESSION_V6.md). This draft inherits their state-machine and resource
rules only where explicitly stated below. It does not reinterpret their
suite-1 bytes or modify QLF7/SRP/4 application formats.

## 2. Explicit selection and compatibility

The implementation binds each configured peer and listener to exactly
one complete suite. Both peers must be provisioned with the same selection.
There is no supported-suite list, server-selected downgrade, retry suggestion,
or automatic switch after a timeout, invalid signature, failed Finished, unknown
suite, missing X25519 provider, or connection error. A failed suite-2 operation
never tries suite 1. Automatic bounded retries may use only the original suite,
peer pin, endpoint, carrier and service policy.

To retain legacy service, an operator can explicitly configure a separate
suite-1 listener/endpoint. Moving a peer to it is a local administrative policy
change, not a response to unauthenticated network input. A deployment requiring
hybrid key establishment must reject configuration that routes its work to
suite 1, including ancillary control connections and bulk workers.

The parser first checks exact magic, version, locally configured suite, type
and datagram bounds. A suite mismatch is discarded before fragment collectors,
cookie replies or expensive cryptography are allocated. Pending contexts are
owned by the full source endpoint, SID, selected carrier, service and suite.
Existing contexts cannot have their suite replaced. Logs/status should report
the selected and established suite as separate facts, and must not call a
configured alias an authenticated connection.

`qltrust add --suite 2` stores this policy with the peer pin; old records without
a suite field mean suite 1. Replacing a suite requires an explicit local trust
edit. Agent status distinguishes `configured_suite` from `established_suite`.
Connect, ping and copy refuse an existing agent that does not satisfy the pinned
suite; every control and bulk association uses it. Low-level network commands
accept `--suite 1|2` and retain suite 1 as their compatibility default.

## 3. Encodings and fragmentation

`||` is byte concatenation. `b"..."` denotes exact ASCII bytes; `\0` is one
zero byte. All QL integer fields use unsigned big-endian encoding. Cryptographic
encodings retain their algorithm-defined byte order: in particular, X25519
shares and outputs are 32-byte little-endian u-coordinate encodings. No text,
hex, JSON, PEM, DER, or length prefix is added to a fixed-size key field.

Define the 6-byte suite tag `S2 = b"QLP5\x05\x02"`, the prefix
`P = b"QLP5/suite2/"`, and the exact 23-byte header:

```text
H2(type, sid) = S2 || type:u8 || sid[16]
```

The type values and outer bodies retain these layouts:

| Type | Value | Body |
|---|---:|---|
| PROBE | 1 | Exactly 40 zero bytes |
| RETRY | 2 | `cookie[40]` |
| INIT | 3 | `outer_cookie[40] || index:u8 || piece` |
| SERVER | 4 | `index:u8 || piece` |
| AUTH | 5 | `index:u8 || piece` |
| RECORD | 6 | `sequence:u64 || ciphertext || tag[16]` |
| BUNDLE | 7 | Suite-2 outer header and suite-2 child records; legacy message DATA only |

The maximum datagram remains 1200 bytes excluding its IP/UDP carrier. Pieces
are exactly the slices `flight[i*400 : min((i+1)*400, flight_length)]`; indices
start at zero. There is no negotiated fragment count or alternate segmentation.
Unknown indices, short interior pieces, extra trailing bytes and conflicting
duplicates are invalid. Preserve the first valid piece, accept identical
duplicates as no-ops, and never extend a context's absolute deadline.

| Reassembled flight | Suite 1 bytes | Suite 2 bytes | Suite 2 pieces | Final piece |
|---|---:|---:|---:|---:|
| CI in INIT | 1289 | 1321 | 4 | 121 |
| SH in SERVER | 4477 | 4509 | 12 | 109 |
| Encrypted AUTH | 3373 | 3373 | 9 | 173 |

Full INIT datagrams are 464 bytes; full SERVER/AUTH datagrams are 424 bytes.
PROBE and RETRY are 63 bytes each. The two added X25519 shares increase the
reassembled handshake by 64 bytes without increasing these fragment counts.
They do not add a flight. These are encoding calculations, not measurements
of handshake latency, CPU cost, network overhead under loss, or path reachability.
ESTABLISHED and QLS6 OPEN/READY remain separate confirmation records.

## 4. Return-path cookie and admission

The suite-2 cookie is deliberately distinct from suite 1:

```text
stamp = uint64_be(Unix seconds)
tag = HMAC-SHA256(cookie_key[32],
      P || b"cookie\0" || H2(PROBE,sid) || carrier_id:u8
      || source_ip[4 or 16] || source_port:u16 || stamp[8])
cookie = stamp || tag
```

Use the server-observed source endpoint. Carrier IDs and address restrictions
are exactly those in QLP5 section 1; the carrier fixes the IP-address length.
Raw-IP source port is zero. Compare tags in constant time and accept only
`0 <= now - stamp <= 30` seconds. An outer cookie is checked on **every** INIT
fragment before retaining it. The inner CI cookie must match it byte-for-byte.
Suite-1 cookies are not accepted in suite 2 or conversely. A cookie is a
return-path check, not peer authentication or a promise of NAT traversal.

Retain QLP5 section 3's context counts, hard lifetimes, retry buckets, per-IP
cache bounds and verification budgets. Charge the existing aggregate/per-IP
KEM-and-signature work token **before any server ephemeral X25519 generation,
provider key import/expansion, ECDH, ML-KEM encapsulation or signing** for a
new CI. That one charged work item now includes both exchanges. Before charging,
permit only bounded public-length, cookie, carrier and service checks plus the
fixed 1152-byte ML-KEM canonical-coefficient scan. Provider imports that expand
keys, hash matrices or allocate crypto state occur after charging, even if an
API calls them validation. The finite token count is unchanged; its actual cost
must be benchmarked before release.

The 16-context total, two contexts per source IP, and listener-lifetime budget
ownership include all suites if an eventual service supervisor hosts multiple
listeners under one resource policy. A developer must not create an unbounded
number of independent admission budgets through automatic suite retries.

## 5. Service and identity binding

Service labels retain the exact grammar, reserved-service API rules and
application meaning in QLP5 section 4. Their identifier is unchanged:

```text
service_id = SHA256(b"QLP5/service\0" || ASCII(label))
```

Keeping an application identifier stable does not permit suite fallback. Both
headers in the authenticated transcript carry suite 2; the CI carries the
carrier and service ID. A service mismatch is rejected before exchange/signature
work. The service remains an application namespace rather than an access grant.

Identities remain ML-DSA-65: 32-byte private seeds in the existing identity-file
format, 1952-byte public pins, and 3309-byte signatures. Use the existing pure
ML-DSA signing API with empty algorithm context; the domain bytes below are
part of the message. Do not silently substitute HashML-DSA or a nonempty
ML-DSA context. Reject equal local/peer public pins before network use.

`pin_c` and `pin_s` below mean `SHA384` of the exact provisioned client and
server public encodings. The public server signature deliberately omits
`pin_c`, retaining the existing policy of withholding the client identity
proof until the server has authenticated. The client signature binds both
pins with explicit client/server ordering. One pin shared by several accounts
still identifies one protocol principal.

## 6. Contributions, validation and transcript

Each fresh client attempt uses a fresh random SID, `nonce_c`, ML-KEM keypair
and X25519 private key. Each server response to a newly admitted CI uses fresh
ML-KEM encapsulation randomness, X25519 private key and `nonce_s`. OS/provider
randomness is required. Cached retransmissions reuse the entire established
flight, not fresh randomness under the same pending owner.

The client computes `X_c = X25519(sk_x_c, basepoint9)` and sends:

```text
CI2 = cookie[40] || carrier_id[1] || service_id[32] || nonce_c[32]
      || ek_mlkem_c[1184] || X_c[32]                       # 1321 bytes
```

Exact zero-based offsets are cookie `[0:40]`, carrier `[40:41]`, service
`[41:73]`, nonce `[73:105]`, ML-KEM key `[105:1289]`, X25519 share `[1289:1321]`.

After admission and validation, the server computes:

```text
(Z_mlkem[32], ct_mlkem[1088]) = MLKEM768.Encapsulate(ek_mlkem_c)
X_s[32] = X25519(sk_x_s, basepoint9)
Z_x[32] = X25519(sk_x_s, X_c)
SC2 = nonce_s[32] || ct_mlkem[1088] || X_s[32]             # 1152 bytes
t0 = SHA384(H2(INIT,sid) || CI2 || H2(SERVER,sid) || SC2)
Ssig = MLDSA65.Sign(server_identity,
       P || b"server signature\0" || t0 || pin_s)
th = SHA384(t0 || Ssig)
```

The client parses SC2 as nonce `[0:32]`, ciphertext `[32:1120]`, and X25519
share `[1120:1152]`. It verifies Ssig against its configured server pin **before
decapsulation, ECDH, or producing any client identity proof**. It then computes
`Z_mlkem = MLKEM768.Decapsulate(dk_mlkem_c, ct_mlkem)` and
`Z_x = X25519(sk_x_c, X_s)`, applies the checks below, and verifies SF as
specified in section 7 before signing anything.

Validation rules are:

- Enforce all fixed field lengths before invoking a cryptographic provider.
  Perform the FIPS 203 encapsulation-key check on the ML-KEM public key; the
  existing QL canonical-coefficient check must cover precisely its 1152-byte
  encoded polynomial portion. The remaining 32-byte public seed is retained.
- ML-KEM ciphertexts must be exactly 1088 bytes. Preserve ML-KEM's implicit
  rejection behavior for same-length invalid ciphertexts; do not invent a
  ciphertext-validity response or replace the returned secret with zeros.
  Incorrect secret agreement is detected by Finished authentication.
- Decode peer X25519 shares according to RFC 7748: mask the high bit and
  accept/reduce noncanonical u-coordinate encodings as specified there. Locally
  generated shares use the standard canonical output. Bind the **original
  received bytes**, not a normalized replacement, into `CI2`, `SC2` and `t0`.
- Reject an all-zero **X25519 shared output** using a constant-time check before
  deriving or using hybrid keys. A provider's documented equivalent null-share
  rejection counts as invalid peer input. It must never be treated as permission
  to omit X25519. No analogous nonstandard all-zero test is added to ML-KEM's
  shared secret.
- Enforce provider output lengths: 32 bytes for each component secret and
  X25519 share, 1088 bytes for the ML-KEM ciphertext, 3309 bytes for signatures.
  Unexpected local provider exceptions or malformed provider outputs terminate
  the owner and preserve their cause; they cannot trigger fallback.

RFC 7748 defines X25519 decoding and output behavior. RFC 10024 supplies the
ML-KEM-first share/secret ordering and requires X25519 null-secret rejection
for its TLS hybrid. These are design inputs; QL's messages are not TLS messages.

## 7. Combiner, Finished and client authentication

The combiner input is exactly 64 bytes in this fixed order:

```text
Z = Z_mlkem[32] || Z_x[32]

D(ikm, salt, label, n) = HKDF-SHA384(
    IKM=ikm, salt=salt, info=P || ASCII(label), length=n)
K(label,n) = D(Z, th, label, n)

SF = HMAC-SHA384(K("server finished",48), P || b"SF\0" || th)
SH2 = SC2 || Ssig[3309] || SF[48]                         # 4509 bytes
```

SH2 slices are SC2 `[0:1152]`, Ssig `[1152:4461]`, and SF `[4461:4509]`.
No component length is negotiated or inferred from a provider object.

Here HKDF means **both Extract and Expand** from RFC 5869, not Expand alone:
`PRK = HMAC-SHA384(key=salt, data=ikm)` followed by HKDF-Expand with the given
info and length. No hex encoding, XOR, integer conversion, secret truncation,
per-component prehash, or optional component is permitted. Every `label` in
this document is the literal text shown, without a trailing NUL unless the
formula explicitly includes `\0`.

RFC 9954 sections 3.3 and 6 motivate fixed-length concatenation before the
extractor and discuss the assumptions needed for a robust hybrid combiner.
This draft places that fixed-length input into QL's explicitly domain-separated,
transcript-salted HKDF-SHA384 schedule. QL does not implement TLS's complete key
schedule or inherit its proof. Review must examine this adaptation, its hash/
extractor assumptions, malicious contributions, and authentication together.

After verifying Ssig and SF, the client consumes its sole AUTH opportunity
**before** signing or calling AEAD, and computes:

```text
Csig = MLDSA65.Sign(client_identity,
       P || b"client signature\0" || th || pin_c || pin_s)
CF = HMAC-SHA384(K("client finished",48),
     P || b"CF\0" || th || Csig)
AUTH2 = AES256GCM(
    key=K("client authentication",32), nonce=zero[12],
    plaintext=Csig[3309] || CF[48], AAD=H2(AUTH,sid) || th) # 3373 bytes

final = SHA384(th || SF || AUTH2)
root_c = D(Z, final, "client traffic secret", 48)
root_s = D(Z, final, "server traffic secret", 48)
```

The AEAD result above includes its 16-byte tag. Compare Finished values in
constant time. The server checks AUTH's tag, CF, and Csig under the configured
client pin before exposing active record state. A valid AEAD tag alone does
not authenticate the client: an unauthenticated initiator knows the secrets
for its own exchange. Preserve the independent signature-verification budget.
The authenticated plaintext is exactly 3357 bytes: Csig `[0:3309]` and CF
`[3309:3357]`; its length is checked before either field is used.

The fixed nonce is safe only under the **one-encryption-per-owner** rule and
fresh derivation. An uncertain failure after reserving that opportunity closes
the owner. AUTH retries replay the exact cached ciphertext, including its tag.
Successfully activating a pending server consumes it once. Client identity
proofs and component secrets must not be logged or serialized into job state.

## 8. Confirmation and traffic protection

The first server base traffic record is sequence zero containing exactly
ESTABLISHED (`0x01`). The client accepts this exact authenticated confirmation
before exposing application send operations. Neither side releases ordinary
application DATA before the existing authentication/confirmation gates.

Suite-2 records retain the QLP5 layout, sequence allocation, replay algorithm,
epoch transitions and lifetime budgets. Their header/AAD and KDF domains are
explicitly suite 2:

```text
material_e = D(root_e, uint64_be(e), "aead key and iv", 36)
root_(e+1) = D(root_e, uint64_be(e+1), "traffic update", 48)
key = material_e[0:32]
nonce = material_e[32:36] || uint64_be(sequence)
AAD = H2(RECORD,sid) || uint64_be(sequence)
```

Base records use 4096 records per epoch, a 2048-position replay horizon,
`2^20` fresh records per direction and 1024 failed receive tags per owner.
Reserve sequence numbers before encryption, never roll them back, retransmit
exact ciphertext, and fail closed on uncertain provider errors or exhausted
security budgets. BUNDLE outer and child headers must all select suite 2;
each child authenticates independently under these rules. Mixed-suite bundles
are rejected in structural validation before processing children. BUNDLE is
restricted to the inherited legacy message-DATA path and its QLP5 semantic
checks. QLS6 accepts standalone RECORD datagrams; this draft does not enable
BUNDLE for session frames or either session lane.

### QLS6 exporter binding

For the `quantum-leap/session/v6` service, retain the current exact `CONTEXT`,
OPEN and READY plaintext encodings from [SESSION_V6.md](SESSION_V6.md).
ESTABLISHED uses server base sequence 0, OPEN client base sequence 0, and READY
server base sequence 1. Consume the base owner exactly once after the existing
authenticated OPEN/READY gates, while **both base directional epochs remain
zero**. The exporter inputs are exactly section 7's `root_c` and `root_s`,
mapped to local send/receive direction; no ratcheted root or newly reset base
owner is accepted. Suite 2 changes the exporter binding as follows:

```text
salt = SHA384(b"QLS6/session lanes\0" || S2 || base_sid[16] || CONTEXT)
label = b"QLS6/data" or b"QLS6/feedback"
lane_root = HKDF-SHA384(IKM=corresponding_root_c_or_root_s,
                       salt=salt, info=label, length=48)
lane_sid = SHA256(b"QLS6/lane sid\0" || S2 || base_sid[16]
                  || CONTEXT || label)[0:16]
```

Each lane uses `H2(RECORD,lane_sid)` as its record header, and its AEAD AAD is
`H2(RECORD,lane_sid) || uint64_be(sequence)`. Sequence numbers start at zero
independently in each lane and direction; the base SID and counters are not
reused. Both lanes use the suite-2 epoch derivation above. QLS6's
32768-record epochs, 16384-position replay horizon, `2^20` fresh records per
lane and direction, 1024 failed tags per receiving lane, and final 64-number
safety margin are unchanged. A lane's security-limit or provider failure
closes the whole connection. Traffic-key updates do not rotate identity pins
or refresh lifetime budgets.

Exact OPEN/READY ciphertexts remain cached for recovery; duplicates must not
export new lanes, reset counters, or return to base traffic. Application
profiles such as QLF7 require no altered file bytes, but all their control and
bulk associations must retain the explicit suite policy. Reuse of an integrity-
verified file cache does not authorize a different peer or cryptographic suite.
Existing cache formats are unchanged and provide no evidence of a negotiated
or authenticated suite. Their verified bytes remain reusable under the existing
integrity/authorization contract; the future association policy separately
enforces the configured suite on every connection that supplies or consumes them.

## 9. Retries, failures and secret ownership

The QLP5 bounded retransmission and owner rules remain requirements:

- A duplicate accepted INIT can retransmit only the cached SH2. It cannot
  regenerate X25519 or KEM state, sign a new response, or extend a deadline.
- A duplicate accepted AUTH can retransmit only the cached ESTABLISHED, and
  later QLS6 recovery can retransmit only the cached READY. Neither duplicate
  activates another record owner or restarts sequence numbers.
- A conflicting fragment preserves the first valid piece and original hard
  deadline. Invalid complete flights cannot create unbounded fresh collectors.
- Retain the client limit of 16 server-signature verification dispatches across
  at most three fresh handshake attempts, including the existing bounded cache
  of rejected complete flights. Retain the server's four-invalid-AUTH-tag
  limit and independent client-signature work budgets. Retries do not reset
  any operation/listener lifetime budget.
- Unknown-suite packets and unauthenticated parse failures have no authority
  to change configuration. Invalid peer proofs are handled within the existing
  bounded attempt rules; a validated all-zero X25519 result fails that attempt
  before key use. Unexpected provider failures terminate the operation.
- A new permitted attempt creates a fresh SID, cookie exchange, client ML-KEM
  and X25519 keys and nonces. It retains the exact configured suite/identity/
  service/carrier policy and the shared operation budget.
- Keep ephemeral secrets in one process/thread owner, with no copy, clone,
  pickle or session-state persistence path. Release/zeroize owned component
  secrets, combined Z and ephemeral keys as soon as their successful transition
  or failure no longer needs them. Cached flights contain only wire bytes.

Provider-managed, immutable Python and compiler/runtime copies limit physical
erasure guarantees. The [provider review](CRYPTO_DEPENDENCY_REVIEW.md) and
[security policy](../SECURITY.md) describe current assurance boundaries.
This draft creates no stronger memory-erasure or constant-time claim.

## 10. Implementation boundaries

The implementation makes the configured suite immutable throughout the following owners:

| Area | Required suite-2 work |
|---|---|
| Rust/Python wire parsers | Suite-selected headers, exact flight sizes, collectors, bundle children and AAD |
| Cookie/admission paths | Suite-bound cookies, immutable context selection, bounded ECDH work |
| Crypto providers | Qualified X25519 implementation and agreed invalid-input/error behavior |
| Handshake state | Two ephemeral components, precise validation order, signatures, Finished and single-use AUTH |
| Record state | Suite-specific traffic domains and headers without changing suite-1 vectors |
| QLS6 export | Suite-bound lane salt/SIDs and cached OPEN/READY ownership |
| Agent/tools/file workers | Explicit suite in peer policy and every authenticated association; accurate status/errors |
| Documentation | Implemented-versus-draft status and the narrower confidentiality claim |

These paths are exercised together by the 6.2.2 checks. Existing trust stores
are not silently migrated. QLP5 suite-1 vectors and compatibility tests continue
to produce their existing bytes.

## 11. Qualification gates and outstanding assurance

The byte layouts and formulas are specified above. The checklist below defines
the assurance work; the validation record identifies completed checks and
remaining limits. It is not a declaration that the implementation has received
an external audit or computational proof:

1. **Construction review.** Review the exact concatenation/extractor adaptation,
   transcript graph, identity binding, failure behavior and authentication
   dependency. Identify the assumptions behind any either-component claim.
   Agreement with a TLS share layout alone is not this review.
2. **Independent fixed vectors.** Specify deterministic test-only ML-KEM,
   X25519, nonce, SID, cookie and ML-DSA randomness. Produce complete CI2/SC2/
   SH2/AUTH2, t0/th/final, component secrets, Finished, directional roots,
   base records and both lane outputs with an independent checker. Operational
   generation must remain random. Existing suite-1 vectors remain unchanged.
3. **Negative vectors.** Cover every field length and fragment boundary,
   wrong suite/service/carrier/SID/role/pin, altered individual shares, changed
   transcript bytes, ML-KEM noncanonical keys, same-length invalid ciphertexts,
   RFC 7748 alternate encodings, low-order/null-output shares, wrong Finished,
   wrong AUTH AAD, cross-suite cookies/records/bundles and mixed-suite lanes.
4. **State and fault tests.** Interrupt each provider dispatch and state
   transition; reorder/drop/duplicate every flight; exhaust budgets; test lost
   ESTABLISHED/READY and repeated AUTH; demonstrate no additional signing,
   encryption, lane export, deadline extension or nonce reuse on retries.
5. **Interoperability and compatibility.** Exercise both Rust/Python directions,
   each supported carrier in an appropriate environment, and QLS6/QLF7 real
   transfers. Both directions of suite mismatch must fail without fallback.
   Suite-1 behavior and vectors must still pass unchanged. Test operator control
   and bulk paths, not just direct crypto objects.
6. **Security model.** Model session secrecy, identity/context agreement, key
   confirmation, replay/reflection/unknown-key-share and downgrade resistance,
   plus explicit compromise/erasure assumptions. Model ML-KEM-only compromise,
   X25519-only compromise, both components compromised, signature forgery and
   identity-key compromise at different times. State which properties a symbolic
   model can establish and which require computational/implementation review.
7. **Provider/target qualification and cost.** Select and record actual X25519
   providers/versions, test their decoding and null-secret handling, review
   target-specific constant-time limits, and measure handshake CPU/memory/
   retransmission costs against the bounded admission policy. New mathematical
   ingredients do not constitute a whole-stack timing guarantee.

The release claim, subject to the construction and implementation assumptions,
describes **hybrid session-key establishment with pinned ML-DSA-65
authentication**. It should name the tested release/providers and keep
confidentiality, authentication, traffic-key updates and identity rotation
separate. Only the recorded executable checks and review findings are evidence;
the existence of this contract is not itself security validation.

## References

- [RFC 10024: PQ/T hybrid key agreement mechanisms for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html), sections 4.1-4.3: ML-KEM/X25519 field and secret order, fixed sizes and validation requirements.
- [RFC 9954: Hybrid key exchange in TLS 1.3](https://www.rfc-editor.org/rfc/rfc9954.html), sections 3.3 and 6: fixed-length concatenation and the combiner's security assumptions. Its TLS construction is not QL's full handshake.
- [RFC 7748: Elliptic curves for security](https://www.rfc-editor.org/rfc/rfc7748.html), sections 5 and 6.1: X25519 operations, encodings and shared-output handling.
- [RFC 5869: HKDF](https://www.rfc-editor.org/rfc/rfc5869.html): the Extract/Expand operation used by QL.
- [NIST FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final): the ML-KEM-768 algorithm and encapsulation-key validation.
- [Shipped QLP5 contract](PROTOCOL_V5.md), [QLS6 contract](SESSION_V6.md), [Python handshake](../quantum_leap/crypto.py), [Rust handshake](../src/crypto.rs), [Python wire layouts](../quantum_leap/wire.py), [Rust wire layouts](../src/wire.rs).
