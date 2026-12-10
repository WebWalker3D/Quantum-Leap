# Quantum Leap 6.2.3 security model

Quantum Leap is experimental. Its primitives are standardized, but QLP5's
composition, state machines and implementations are new. Internal review,
regression tests and short fuzz campaigns are not an independent external audit
or proof that every vulnerability has been found. The V6 session contract is in [SESSION_V6.md](docs/SESSION_V6.md) and the
codec contract is in [SHARD_V6.md](docs/SHARD_V6.md). The new file profile is in
[FILE_V7.md](docs/FILE_V7.md); preserved file profiles are in
[FILE_V6.md](docs/FILE_V6.md) and
[PROTOCOL_V5.md](docs/PROTOCOL_V5.md). Current evidence is in
[6.2.3 validation](docs/audits/V6_2_3_VALIDATION.md), the
[executed symbolic analysis](formal/README.md), the
[construction review](docs/audits/V6_2_3_HANDSHAKE_REVIEW.md) and
[6.2.2 implementation validation](docs/audits/V6_2_2_VALIDATION.md); the
[6.2.1 validation](docs/audits/V6_2_1_VALIDATION.md),
[6.2.0 validation](docs/audits/V6_2_VALIDATION.md),
[V6 validation](docs/audits/V6_VALIDATION.md) and [V5 evidence](docs/VALIDATION.md)
remain historical.

## Implemented suites and hybrid boundary

**QLP5/version 5/suite 2** combines ephemeral X25519 and ML-KEM-768. Suite 1
retains the original ML-KEM-768 handshake and byte-for-byte fixtures. Both use
mutually pinned ML-DSA-65 identities, HKDF/HMAC-SHA384 and AES-256-GCM. Each owner
binds exactly one suite. Unknown or mismatched suites are rejected before
admission work; there is no cryptographic downgrade or automatic fallback.

[The hybrid-handshake contract](docs/HYBRID_HANDSHAKE_DRAFT.md) specifies the
implemented suite's compatibility, validation and transcript rules. Its
historical filename is retained for existing links. Its hedge concerns
session-key agreement: confidentiality still
depends on the combiner, authentication, symmetric primitives and implementation.
ML-DSA authentication remains a separate assumption; a forged peer signature
during establishment is not repaired by combining two key exchanges.

Traffic-key epoch updates and fresh transfer associations do not rotate the
long-term signing identity or its pinned public key. Pin provisioning,
replacement and peer-side revocation remain explicit operator responsibilities.

## Executed formal analysis and its scope

6.2.3 supplies 13 executable ProVerif 2.05 scenarios with 104 expected query
outcomes, full compressed outputs, source/output hashes and a strict checker.
The matrix includes secrecy, injective identity/key agreement, server
authentication before client proof, and a required completion witness. The
baseline and either-component-compromise cases satisfy their modeled secrecy
and authentication properties. Negative controls reconstruct expected attacks
after relevant compromise or removal of either signature check.

The positive proofs and identity/signature negative cases use replicated roles
without a session bound. The ephemeral-disclosure negative control uses one
completed client/server execution to demonstrate disclosure of the four probe
payloads. Late identity-key compromise applies only after phase-0 sessions
complete and does not establish recovery or security of later sessions.

The model assumes an ideal domain-separated KDF and ideal primitives except
where a scenario explicitly compromises them. It is not a computational proof
of the actual HKDF-SHA384 combiner or a refinement proof of either runtime.
Byte parsing, provider behavior, physical secret erasure, nonce/owner failure
paths, record budgets, sockets and file publication still require separate
implementation evidence. The review identifies which obligations the runtime
tests cover and which remain assumptions.

CI runs the actual prover for the complete matrix before release. Archived
output validation is a separate integrity check and is never presented as a
new proof run. Unknown results, timeouts, missing queries, unexpected proofs
or unexpected attacks fail the gate. Neither this symbolic analysis nor the
separate internal review substitutes for an independent external audit.

## V6 persistent communication boundary

V6 reuses QLP5 authentication and explicitly selects `quantum-leap/session/v6`.
After authenticated OPEN/READY, a consuming exporter derives separate reliable
DATA and ACK-only FEEDBACK roots and SIDs. Domain separation includes the base
session ID, fixed profile and lane label. No old Records owner remains usable.
Each lane has a 32,768-record epoch, 16,384-position replay horizon and 2^20-record
lifetime; the reliable send span is 8,192. Delayed reliable data cannot be evicted
merely because an independent ACK sequence advanced. V5 retains its own original
4096/2048 profile. Retransmissions reuse exact sealed bytes; keys/counters are
never checkpointed.

The event pump multiplexes explicit stream offsets; a missing packet in one
stream does not impose an application ordering dependency on other streams or
Direct messages. All reliable controls consume the same packet/congestion
budgets as data. Receive credit is separate and replenishes only when the
application consumes an event. Reliable credit cannot be lost permanently with
one dropped ACK. Fixed byte/item/stream limits bound both zero-byte floods and
large payloads. An authorized peer can exhaust the permitted budget; this does
not promise availability against a hostile endpoint.

QSH6 is a pure in-memory codec. Applications must bind the expected context,
select an authorized immutable basis, enforce aggregate buffering/deadlines and
commit side effects only after full validation. Complete-basis and whole-output
hashes are checked. RLE1 has bounded chunk output, no nested dictionaries and no
unbounded expansion. Literal mode uses fixed RAW chunks; adaptive modes expose
content-dependent sizes and acceptance/equality behavior. Avoid mixing secrets
and attacker-controlled input in a shared adaptive context.

The example QLE6 verifier binds application label, mode, operation ID, exact
length and logical digest. It has no command executor or durable application
state. A transport ACK is not application acceptance, an in-memory receipt is
not durable commit, and an operation ID is not a durable exactly-once guarantee.
Timeouts never trigger an automatic literal replay. The application must
reconcile uncertain work when establishing a fresh session.

QLF6 can establish a fresh pinned session and reconcile durable file progress
after an association fails. This does not resume old traffic keys, counters or
arbitrary application state. General session reconnection, address migration,
discovery/NAT traversal, negotiated compression dictionaries and identity rotation
are not implemented.

QLS6 fast repair requires three distinct acknowledgements of later records that
were transmitted only once, plus an RTT-based reordering delay. It retransmits
the exact original sealed bytes and charges the same aggregate congestion and
pacing budgets. An acknowledgement cannot authorize new plaintext under an old
nonce. The timeout path remains available when a tail has insufficient later
traffic to supply that evidence.

## QLF7 progressive file boundary

QLF7 authenticates an operation, ordered peer pins, source generation and exact
geometry before serving a requested block. Preparation reads metadata without
prehashing payload. The generation commits to the pinned source and checked
device/inode/size/timestamp metadata; it is not an independently preapproved
whole-file content digest. Early verified reads trust the authenticated source's
descriptor for that generation. The final whole-file SHA-256 and SRP/4 Merkle
seal arrive only at completion. There are no partial Merkle inclusion proofs or
unauthenticated multi-source blocks.

The source checks its open file before and after reads and hashes the same
buffer that it sends. Once emitted, a block descriptor is immutable for the
generation. The final bounded scan checks all descriptors against current bytes;
the receiver independently checks both final hashes before publication. Source
mutation, mismatched content or geometry, and invalid framing terminate the
operation rather than changing profiles or weakening verification.

One interactive control stream and one bulk data stream share QLS6's existing
protection and congestion budgets. At most four demands and 8 MiB of requested
payload may be outstanding, except one larger canonical block alone. The
manifest bounds block size/count; framing is additionally checked against the
pending request. QLF7 does not import a separate TCP/TLS/KAIRO/1 carrier or add
cryptographic algorithms. Fresh associations rotate before QLS6 record limits;
traffic keys and counters are never persisted.

Private sparse state binds peers, exact manifest, destination parent/name and
staged inode. Each accepted block is written and synced before its checksummed
hint is written and synced, then VERIFIED is sent. Opening a cache neither
trusts nor counts its saved hints. Selected cached bytes are rehashed against a
fresh authenticated descriptor before reuse. A malformed/torn hint is missing
work; invalid marker/peer/inode bindings fail closed. An incomplete corrupt
block can be refetched, but committed output corruption cannot be repaired in
place. Metadata checksums are not signatures against a local trusted-UID actor.

`read_at` returns a bounded slice only after full backing-block verification.
`complete` seals the object without publishing it. Partial closure is distinct
from a successful bulk receipt. Publication requires both full hashes, durable
SEALED metadata, stage fsync, a no-replace link, directory fsync and durable
COMMITTED metadata. A lost final confirmation can leave an output published
with an uncertain remote outcome; rerun the same operation to reconcile it.
An exact authenticated receipt already received by the source remains valid if
later transport cleanup fails. A transport ACK alone is never such a receipt.

Normal cache elision reveals equality and transfer lengths to the authenticated
peer and traffic patterns to observers. `--literal` disables block elision;
QLF7 currently uses no compression or cross-file dictionaries. Its sparse reader
does not make an ordinary mmap safe on incomplete data. Model loaders must use
the verified API explicitly; no live model/runtime changes are part of 6.2.1.

## Preserved QLF6 verified file boundary

QLF6 binds the operation, ordered peer identities, file size, ordinary SHA-256
and a domain-separated SRP/3-style Merkle root in an authenticated manifest. It
uses four logical bulk streams and one control stream on a single QLS6
association. They share a congestion controller and network path. The Merkle
root commits the complete ordered shard sequence and geometry; this version
does not expose Merkle proofs or authorize fragments from unrelated peers.

Each shard is at most 64 KiB and is carried in one bounded QSH6 pack. Decoding
checks the operation, context, exact expected logical length and encoded limits
before accepting its contents. QLF6 has no external basis or negotiated
dictionary. Literal mode selects fixed RAW packing. Adaptive packing retains
the content-dependent length and equality leakage described above.

Only the current 8 MiB window may have out-of-order durable pieces. Each accepted
piece is checked, written and synced before its bitmap and digest journal are
atomically replaced and synced, and only then acknowledged as verified. Reopen
rehashes the saved prefix and every retained piece. Damaged partial pieces lose
their verified bit and must be sent again. Invalid journal structure, identity,
geometry or inode bindings fail closed. A complete recovered window advances
the durable prefix before advertising progress. Checkpoint checksums detect
corruption; the owner-only state and trusted local filesystem remain the
authorization boundary against local modification.

A shard has one lease owner at a time and at most four assignments during one
automatic recovery sequence. A failed lane is retired and its leases are
reclaimed only after its stream reset and an authenticated QUIESCED message
establish that the producer has stopped. An orderly FIN alone is insufficient.
The receiver carries assignment counts across automatic association recovery;
an explicit later invocation revalidates disk state and starts a new bounded
attempt budget. Invalid content never becomes durable progress.

Fresh authenticated associations rotate at committed window boundaries, before
the configured record lifetime is exhausted. Association recovery and normal
rotation retain verified file progress, never cipher state. A separate QLF6
marker and window journal bind the manifest, destination parent/name, staged
inode and peer roles; QLF5 refuses that state. QLCP additionally separates the
two profiles' state namespaces. The final file is published through the existing
no-replace commit path only after both whole-file SHA-256 and the Merkle root
verify. Lost receipts still require reconciliation; a timeout does not prove
that the destination was not committed.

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
ML-KEM key and nonce, plus an ephemeral X25519 share in suite 2. It contains no stable client pin hash or signature. The
server validates the carrier, service and cookie, then spends bounded work to encapsulate
and sign the transcript. The client verifies its pinned server signature and
Finished before producing its own proof. Client AUTH contains its signature and
Finished encrypted under a distinct single-use handshake key. The server still
checks the expected client signature: possession of an initiator's own handshake
secret or a valid AUTH tag is not client authentication.

Role labels, canonical headers, exact lengths, SID, selected carrier and service, both
nonces, both exchange contributions and the selected suite bind the exchange. The encrypted client signature binds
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

V5 supports whole send/receive operations; V6 additionally exposes one-owner
persistent connections and their event pump. Low-level traffic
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

In the retained V5 profile, every direction has its own update root and global
sequence. The sequence never resets across epochs; an epoch permits 4096 fresh records and the whole direction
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

Receiver credit is separate from network congestion state. V5 permits at most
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

The reserved `quantum-leap/object/v5` service installs object validation before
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
for shifted inserts. A standalone object operation ID identifies a submission
only. The separate V5 large-file service adds durable file-specific reconciliation
and resume; it does not add exactly-once external business effects.

## Durable large files and local state

V5's reserved `quantum-leap/large-file/v5` service caps each encoded request at
8,393,096 bytes before message allocation. Logical segments are 8 MiB and local
hashing reads at most 1 MiB at a time. The receiver defaults to a 1 TiB quota.
Size/offset fields are 64-bit, bounded by the supported signed file offset range.
Bounded working memory is not a promise of a particular process RSS: providers,
Python objects, transport caches and a few simultaneous segment buffers coexist.

The whole source and optional basis are prehashed from held regular descriptors;
identity/size/mutation metadata is checked while reading. A basis slice follows
the exact logical segment extent, including a short final segment. Both endpoints
must explicitly configure the matching basis when the manifest declares one.
A receiver's configured basis cannot be silently ignored by an unflagged request.
Source metadata checks do not defend against a hostile same-UID process; use
stable snapshots when another trusted process might update the model in place.
Metadata stamps are an early change detector, not content hashes. Two same-size
writes within a filesystem timestamp tick can have identical stamps. Segment and
whole-file hash verification still reject content that differs from the declared
manifest; this does not make concurrent modification a supported snapshot method.

A private checkpoint binds the full manifest, ordered peer fingerprints, reserved
service, output-parent identity, raw output leaf, staged inode, durable offset and
prefix hash. Its SHA-256 checksum detects corruption; local ownership, permissions
and anchored descriptor operations establish integrity. It is not a cryptographic
MAC. Keep the state directory 0700, its records 0600 and on the output filesystem.
The state directory and output parent must differ. A process lock prevents two
supported receivers from mutating the same state concurrently. Network peers
cannot select local paths, state records or a basis inventory.

Preparing a request is separate from applying it. Transport validates and seals
the response before calling the one-shot durable action, and releases it only
after success. DATA becomes acknowledged progress only after stage-file sync and
checkpoint replacement/directory sync. Recovery rehashes the recorded prefix and
can truncate an unacknowledged tail only in the committed STATUS recovery action.
Reopening requires STATUS before progression. A failed apply taints the Store;
reopen and revalidate instead of continuing with uncertain in-memory state.

COMMIT verifies actual full content, syncs the file, creates the final link without
replacement, syncs the output directory and durably marks the checkpoint committed.
An interrupted publication can be reconciled only against the same staged inode;
a different output inode is a conflict even if the content happens to match.
Every committed affirmation rehashes content. A preexisting committed checkpoint
alone cannot make an unrelated CONFLICT/CLOSE exchange report accepted success.
Only a matching successfully applied affirmation enables final receive success.

A successful on-disk commit cannot be rolled back by a later network error. A
planning, verification or apply failure remains an error, even if an older state
was committed. Receiver diagnostics carry operation ID and checkpoint offset;
the bounded-file helper's exact `publication visible; durability unconfirmed`
wording is not a universal large-file error format. The absence of a receipt does
not imply rollback.
Source, state and output are not encrypted at rest by this protocol.

Each control/segment request gets fresh session keys. Resume never reuses old
nonces, session ciphertext or traffic-key checkpoints. The persistent listener
retains admission budgets and at most one retired receipt/record cache; this is
bounded retained key history, not zero retained history. Python owns the carrier
for the complete multi-request send/receive operation and rejects cross-thread,
process, copy and reentrant use. External descriptor aliases remain the caller's
responsibility.

The file sender can passively await a slow terminal response after exhausting
six DATA attempts; it cannot send more DATA or extend the hard deadline. Proactive
retries reuse the exact sealed response and share a six-opportunity cap. A final
idle admission horizon is separate from the selected request's full phase budget,
so an admitted STATUS can finish hashing a large file. Only a matching committed
affirmation refreshes that recovery horizon, and the overall deadline still caps
it. Bounded hash loops observe phase/overall budgets; filesystem/provider calls
cannot be forcibly preempted.

An uncertain sender reports `unconfirmed`, operation ID and last confirmed offset.
STATUS itself may perform disk recovery, so its uncertainty is not labeled harmless.
The sender permits at most three no-progress reconciliation attempts, verifies
returned prefix hashes against its source and rejects offset/phase regression.
These guarantees apply to this one configured file operation, not arbitrary
callbacks or a distributed transaction system. Root/same-owner manipulation,
filesystem rollback, malicious hardware and ambiguous remote-filesystem outcomes
remain outside the guarantee.

## Ephemeral secrets and providers

Fresh client KEM state and responder encapsulation support forward secrecy with
respect to later theft of a long-term signing seed, conditional on correctly
erasing ephemeral/shared/traffic secrets. Rust zeroizes owned secret buffers and
uses dependency zeroization features. The locked GHASH/POLYVAL backend has incomplete drop erasure.
Stack/compiler/backend copies, crash dumps,
swap and hardware behavior require separate assessment. Python cannot guarantee
erasure of immutable bytes or native backend copies. Neither implementation
claims post-compromise security or proven constant-time behavior of its full stack.

Rust cryptographic primitives come from RustCrypto. Python uses PyCA cryptography
and its native OpenSSL provider for the cryptographic operations; the Python
protocol/state implementation is not a pure-Python implementation of the lattice
primitives. [The dependency review](docs/CRYPTO_DEPENDENCY_REVIEW.md) records the
current development dependency changes, upstream sources, affected targets and
verification. The checked release providers remain recorded in the linked
release validation documents; a later dependency update does not change an
already published release artifact.

Rust forbids unsafe application code; that rule does not audit or eliminate
native/unsafe dependency internals. Upstream RustCrypto PQ crate documentation
discloses its own audit limitations. Provider timing properties depend on the
version, target and compiler; wire/vector compatibility tests do not establish
constant-time behavior on a target. Algorithm names matching NIST standards are
not FIPS module validation for this application.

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
or every possible kernel/storage stall. Within one message request, fresh client handshake retries are permitted only
before any DATA attempt. The large-file layer may reconcile an uncertain request
through fresh STATUS sessions bound to the same manifest and peer roles.

Raw protocol 253/254 and UDP each require an allowed path. No router firmware
change is needed for an already-forwardable IP packet, but the protocol cannot
compel a firewall/NAT to forward it. Native sockets require local capability.
The clear outer routing header cannot be encrypted away while expecting unchanged
routers to route it. V5 supports IPv4 and IPv6 with separate authenticated carrier IDs. Linux sends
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
after fsync. After publishing the no-replace link, the bounded-file helper also syncs the destination directory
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

## Operator tools and 6.2.1 profile selection

The Python QL tools add an explicit trust database and an authorized file service
above the existing transport. A saved alias pins an ML-DSA-65 public key and a
literal endpoint; it is not evidence of a live connection. QLConnect holds actual
QLS6 state in a local agent, and QLStatus queries that state. Traffic keys are not
serialized into the private home. Trust configuration and local agent sockets
require owner-only directories and protected files. Removing trust prevents the
agent from continuing to authorize requests; peer-side revocation is a separate
configuration change.

QLServe exposes an explicitly configured directory to one pinned peer per
listener. Writes require `--allow-write`. Remote file traversal uses directory
descriptors, refuses symlinks at every component, and rejects absolute paths,
parent traversal and internal checkpoint names. Existing unrelated outputs are
never overwritten. Same-UID processes and root remain trusted; the sandbox does
not isolate a compromised local user from that user's files or keys.

Each bulk worker is bound to the exact manifest authorized over QLS6. The data
port and rendezvous token are exchanged inside authenticated control messages;
the token does not replace pinned peer authentication. Bulk transfers retain the
existing file integrity, checkpoint, final fsync and uncertainty semantics.
One active job per listener bounds file workers. Configured quotas, deadlines
and transport budgets remain necessary availability limits.

The authenticated tools hello advertises supported file profiles. QLCP auto mode
selects the highest mutual profile in order QLF7, QLF6, QLF5 before preparing a
job. Explicit `--protocol 7` or `6` requires that advertised profile. The prepared
manifest, selected profile and ready response must agree; a failed operation
does not retry as a weaker profile. Live status counters are bounded local diagnostics and cannot authorize or
commit a remote transfer.

The tools initially use UDP over IPv4/IPv6 and POSIX local IPC. They do not
silently downgrade or reuse a native raw-IP socket for competing admissions.
There is no remote shell, automatic pin acceptance, network-wide discovery or
QLHttp handler. QLHttp in this release is a proposed application specification;
implementation remains a future milestone after the 6.2.1 SRP/4 integration.

## Evidence and disclosure

[The V5 disposition](docs/audits/V5_REMEDIATION.md),
[historical V4 disposition](docs/audits/V4_REMEDIATION.md) and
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
