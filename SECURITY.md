# Quantum Leap V4 security model

Quantum Leap is experimental. Its primitives are standardized, but QLP4's
composition, state machines and implementations are new. Internal review,
regression tests and short fuzz campaigns are not an independent external audit
or proof that every vulnerability has been found. The exact implemented profile
is in [PROTOCOL_V4.md](docs/PROTOCOL_V4.md); actual evidence belongs in
[VALIDATION.md](docs/VALIDATION.md).

## Threat and trust boundary

Assume an attacker can observe, drop, duplicate, reorder, inject and alter network
traffic; spoof unauthenticated addresses; initiate valid return-path exchanges;
and operate many sources. The endpoints must protect their signing seeds and
live session state, obtain unpredictable entropy, use correct crypto providers,
and authenticate their initial peer pins. An authorized application callback is
trusted to define acceptance. A compromised authorized peer can send malicious
application content; the protocol authenticates origin, not content safety.

| Threat | Intended protection and remaining condition |
|---|---|
| Passive application-content interception | AES-256-GCM with distinct directional keys and unique nonces |
| Peer impersonation / network MITM | Mutually pinned ML-DSA signatures and transcript/key confirmation; initial pin authenticity is external |
| Future quantum attack on RSA-style public keys | ML-KEM-768 and ML-DSA-65 are used instead; resistance is based on current assumptions, not a guarantee against every future discovery |
| Record modification/injection | Full 128-bit AEAD tags; fail before application processing |
| Replay/session hijacking | Random SID, authenticated transcript, windowed replay protection and single-use activation |
| Clear client identity proof | Client signs only after pinned server verification, and sends the proof encrypted |
| Admission exhaustion | Cookies, finite candidate table, global/per-IP work limits and hard expirations; reachable distributed sources can exhaust them |
| Endpoint malware or live-process compromise | No inherent protection |
| Stolen signing key or wrong pinned key | No automatic recovery; update trust out of band and investigate compromise |
| Application vulnerabilities or unauthorized service exposure | Outside this message transport; an explicit service authorization/gateway is separate work |
| Link saturation and traffic analysis | No availability/anonymity guarantee |

## Handshake assumptions and order

After a small return-path exchange, an unsigned INIT carries a fresh ephemeral
ML-KEM key and nonce. It contains no stable client pin hash or signature. The
server validates the carrier, service and cookie, then spends bounded work to encapsulate
and sign the transcript. The client verifies its pinned server signature and
Finished before producing its own proof. Client AUTH contains its signature and
Finished encrypted under a distinct single-use handshake key. The server still
checks the expected client signature: possession of an initiator's own handshake
secret or a valid AUTH tag is not client authentication.

Role labels, canonical headers, exact lengths, SID, selected carrier and service, both
nonces and KEM material bind the exchange. The encrypted client signature binds
ordered client/server identities. No negotiation or fallback can silently remove
authentication, change a suite, adopt an unknown pin, or switch carriers. The
first encrypted server record confirms that client authentication succeeded.
Application DATA is forbidden before that confirmation.

The public server proof permits known-server-key testing. Addresses, sizes,
timing, prior knowledge of the service, and a one-client-only policy can identify
participants despite encrypted client AUTH. A compromised ephemeral KEM secret
can retrospectively reveal AUTH. This is a limited client-proof privacy property,
not a formal anonymity, deniability or unlinkability claim.

## State ownership and nonces

The supported API is a whole send/receive operation. Low-level traffic
constructors and counters are internal. A successful pending handshake activates
once. Retransmission reuses the exact original ciphertext. AUTH uses nonce zero
only under a fresh key with one permitted encryption invocation; state claims
that opportunity before entering the cipher. An uncertain backend error consumes
or poisons the owner, never rolls it back.

Rust record/pending state is private and non-Clone. Python prevents ordinary
copy, deepcopy, serialization, use by another thread and inherited use after
fork. Successor state carries original ownership and checks it after provider
callbacks. Quiesce transfers before fork or immediately exec/exit the child; the
guards cannot interrupt a native provider mid-call. Those controls prevent
supported-programming mistakes. They are not a
boundary against malicious code already in the interpreter, arbitrary memory
writes, VM snapshots or complete state cloning.

Every direction has its own update root and global sequence. The sequence never
resets across epochs; an epoch permits 4096 fresh records and the whole direction
permits at most 2^20. Authentication precedes receive epoch/replay-state commit.
A 2048-position replay bitmap permits unseen delayed records. The current or
immediately following epoch may be tried, with previous AES material retained
only while that epoch intersects the bitmap. The previous update root is not
retained. A lifetime cap of
1024 actual failed record-tag checks terminates the state; valid traffic and
updates do not replenish that budget. Syntax/replay rejections that never invoke
AEAD do not spend it. This deliberately permits an on-path attacker to end a
session by exhausting the cap, while bounding forgery attempts.

Separate labels derive the current AES material and next update root. Compromise
confined to the current derived AES key does not directly disclose the update
root. Compromise of that root or the endpoint still exposes future epochs. Fresh
KEM entropy requires a new authenticated session; automatic symmetric rotation
alone cannot heal a compromise.

## Larger windows, bundles and resource bounds

Receiver credit is separate from network congestion state. V4 permits at most
2048 positions from the earliest missing cell, with configurable receive credit
from 1 to 2048. One byte-based congestion controller and pacer charge every new
physical datagram and repair, including bundle framing. More credit does not
permit bypassing congestion control. Two records sharing a datagram count as one
physical transmission for fast-loss evidence.

A bundled record authenticates and passes complete DATA identity, extent,
sequence and credit validation before replay or epoch state commits. An invalid
but authenticated future cell therefore cannot evict a still-eligible old cell
while its sibling continues. The 2048-position replay window and 4096-record key
epoch are coupled to this transport geometry. Additional channels, probes or
sequence-consuming controls need a new analysis of these bounds.

The encoded message cap is 65 MiB. Object decoding has a separate 64 MiB logical
cap and at most 1024 descriptors. These caps prevent unbounded expansion but do
not mean total process RSS is capped at either number: input, output, recipes,
record caches, providers and runtime allocations may coexist. A reachable peer
can still occupy the allowed memory and exhaust finite work budgets.

## Object recipes and local basis trust

The reserved `quantum-leap/object/v4` service installs object validation before
application acceptance. Ordinary message APIs reject this service. Every shard,
the exact basis snapshot when used, and the complete reconstructed object's
SHA-256 are checked before publication. The transport receipt commits to the
whole encoded pack. The sender reports the logical digest only after validating
that receipt. These unkeyed content hashes are authenticated inside the encrypted
protocol; they are not a substitute for peer authentication.

The peer cannot request arbitrary receiver paths or list a basis inventory. The
operator explicitly supplies one local bounded basis snapshot to that receiver.
Allowing that basis gives the authenticated peer a content-equality oracle and
permission to reconstruct matching pieces into the selected output. Treat basis
selection as an application authorization decision, not merely a speed option.

ZERO/BASIS/REPEAT recipes expose representation-dependent size. A network observer
can infer relationships from length and timing even though recipe contents are
encrypted. Literal mode removes those recipe savings, but still exposes ordinary
length and timing. Do not use adaptive representation to combine secret material
and attacker-chosen content. Fixed-grid basis reuse does not promise efficiency
for shifted inserts. An operation ID identifies a submission only: there is no
persistent deduplication table, partial-transfer resume or automatic safe retry.

## Ephemeral secrets and providers

Fresh client KEM state and responder encapsulation support forward secrecy with
respect to later theft of a long-term signing seed, conditional on correctly
erasing ephemeral/shared/traffic secrets. Rust zeroizes owned secret buffers and
uses dependency zeroization features. The locked GHASH/POLYVAL backend has incomplete drop erasure.
Stack/compiler/backend copies, crash dumps,
swap and hardware behavior require separate assessment. Python cannot guarantee
erasure of immutable bytes or native backend copies. Neither implementation
claims post-compromise security or proven constant-time behavior of its full stack.

Cryptographic primitive implementations come from RustCrypto and PyCA/OpenSSL,
not new mathematical algorithms. The current locked Rust versions and Python
provider actually tested are recorded in VALIDATION.md. Rust forbids unsafe
application code; that rule does not audit or eliminate native/unsafe dependency
internals. Upstream RustCrypto PQ crate documentation discloses its own audit
limitations. Algorithm names matching NIST standards are not FIPS module
validation for this application.

## Availability, routing and timing

All pre-DATA states count toward admission limits. Aggregate work limits persist
through candidate turnover; per-IP caches are finite and may evict history under
address churn. A cookie prevents some spoofed-source amplification, but it does
not prove honest behavior. Hard lifetimes, separate work buckets, response pacing
and a per-context invalid-AUTH cap bound particular costs. They do not make
signatures free, guarantee fair access behind shared NAT or stop a distributed
reachable attacker.

The active progress timer advances only on valid new DATA. Malformed, duplicate
or non-progress traffic cannot keep a transfer alive. Responses use finite OS
write deadlines; network deadlines do not preempt an arbitrary blocking callback
or every possible kernel/storage stall. Fresh client retries are permitted only
before any DATA send attempt, under the original overall deadline.

Raw protocol 253/254 and UDP each require an allowed path. No router firmware
change is needed for an already-forwardable IP packet, but the protocol cannot
compel a firewall/NAT to forward it. Native sockets require local capability.
The clear outer routing header cannot be encrypted away while expecting unchanged
routers to route it. V4 supports IPv4 and IPv6 with separate authenticated carrier IDs. Linux sends
disable outgoing fragmentation. Full standalone DATA is 472 QLP bytes; optional
972-byte bundles are abandoned after an oversize error or a bundled-record RTO.
Repairs reuse the exact sealed inner records. This is smaller-datagram recovery,
not validated PMTU discovery or an assurance that every path carries the base
records. Incoming kernel fragment reassembly remains outside application bounds.

## Delivery and local files

The receiver seals the final receipt before calling the application and sends
it only after successful callback acceptance. A callback exception yields no
receipt. Later errors cannot undo known local acceptance. Similarly, once the
sender validates a receipt, CLOSE is best effort and cannot turn success into
failure. A lost receipt leaves an uncertain sender outcome; live-session replay
protection is not durable cross-session exactly-once processing. Applications
must coordinate their own transaction, operation ID and deduplication if needed.

The CLI admits only bounded regular-file inputs, rejects final symlinks and
special files, and restricts seed modes/ownership. Output publication writes
and fsyncs in private same-filesystem staging, then atomically links a new final
name without replacing an existing object. Cleanup never deletes the final name.
A trusted local hard-link-capable filesystem with unambiguous operation results
is required. NFS can report an RPC error even after link creation; such remote
or uncertain filesystem outcomes are outside the guarantee, and are not all
automatically detected. Rust also cannot report a destructor-only close error
after fsync. After publishing the no-replace link, V4 also syncs the destination directory
before reporting callback success. A post-link sync error preserves the visible
file, reports `publication visible; durability unconfirmed`, and issues no
acceptance receipt. Success still depends on local filesystem/device sync
semantics; it is not a hardware guarantee. Two-path key creation preserves an
already published seed on public-file failure; use `export-public` to recover.

Parent descriptors are anchored. The destination parent must be owned by the
effective UID or root and either not writable by others or protected by sticky
semantics. A final parent symlink is rejected. Configured ancestors and the
same UID/root remain trusted. Under sudo, choose an appropriate root-owned output
parent and a root-owned seed. Root has no blanket exception for another user's
seed; effective-UID or root ownership is required. Default ACL inheritance can alter umask behavior; restrictive seed/data creation
modes still cap access. POSIX modes do not establish Windows ACL guarantees. Seed files are unencrypted at rest. Locally
printed plaintext digests can reveal known/guessable content to a log reader.

## Service, callback and uncertainty boundaries

The signed transcript binds a canonical configured service ID. This prevents
accidental cross-service acceptance when applications deliberately choose distinct
labels under reused identity keys. It does not create an authorization database,
hide service names, protect existing SSH/database listeners, or revoke stolen keys.

A Python callback must execute synchronously and return exactly `None`; known
coroutine/generator functions are rejected before I/O and deferred results never
receive a receipt. An arbitrary callback may already have performed a side effect
before raising or returning a wrong value. Receiver errors cannot imply rollback.
Sender `unconfirmed` is deliberately conservative from the first DATA carrier-send
invocation. Reconcile such outcomes before repeating external effects.

Client proof verification is bounded to 16 dispatches across all pre-DATA attempts.
Cached invalid proofs cost no new signature check. An attacker able to supply
traffic to a live path can still force failure or expend the finite budgets.

## Evidence and disclosure

[The V4 disposition](docs/audits/V4_REMEDIATION.md) and
[historical V3 audit](docs/audits/V3_REMEDIATION.md) distinguish remote
availability problems, low-level API misuse hazards, local filesystem races,
privacy limitations and documented transport constraints. No reviewed finding
established a break of ML-KEM/ML-DSA or an unauthenticated plaintext-delivery bypass.
That bounded observation is not a statement that none could exist.

For a suspected defect, record the affected commit, profile, environment,
preconditions and a minimal local reproducer. Do not include live private keys,
production payloads or third-party traffic in public issues. A private reporting
channel has not been designated by the owner. External construction/code review,
sustained stateful fuzzing, realistic WAN/fairness tests, third-party interoperation
and secret-lifecycle assessment remain production acceptance work.

## Primary references

- [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final)
- [RFC 5116: AEAD nonce requirements](https://www.rfc-editor.org/rfc/rfc5116.html)
- [RFC 5869: HKDF](https://www.rfc-editor.org/rfc/rfc5869.html)
- [RFC 8446: key separation and identity privacy analysis](https://www.rfc-editor.org/rfc/rfc8446.html)
- [RFC 9001: AEAD integrity/confidentiality usage limits](https://www.rfc-editor.org/rfc/rfc9001.html#section-6.6)
- [RFC 8085: UDP congestion and deployment considerations](https://www.rfc-editor.org/rfc/rfc8085.html)
