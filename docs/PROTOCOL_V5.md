# Quantum Leap V5: protocol and durable file contract

Status: experimental implementation contract, originally published with software
0.5.1 on 9 December 2026. **QLP5/version 5/suite 1 remains the implemented
handshake and record envelope in software 6.2.1.** This document also preserves
the QLO5 object and QLF5 file contracts. Current persistent sessions are specified
in [QLS6](SESSION_V6.md); preferred SRP/4 file delivery is specified separately in
[QLF7](FILE_V7.md). See the [protocol-layer index](PROTOCOL.md).

Upgrade compatible endpoints together. QLP5 has no version, carrier or
cryptographic fallback. The [hybrid-suite draft](HYBRID_HANDSHAKE_DRAFT.md) is a
proposal and does not change any suite-1 bytes or behavior specified here.
Original V5 verification is recorded in [VALIDATION.md](VALIDATION.md); current
release evidence is linked from [SECURITY.md](../SECURITY.md). Internal review
and tests do not constitute an external audit or a security proof.

## 1. Scope, identities and carriers

Quantum Leap transports encrypted, mutually authenticated messages, verified
objects and resumable large files. Each peer explicitly pins the other peer's
ML-DSA-65 public key through an authenticated provisioning channel. Equal local
and peer pins are rejected before network use. Several accounts sharing one key
are one protocol identity. The protocol does not replace application authorization.

| Carrier ID | Profile | Endpoint |
|---|---|---|
| 1 | UDP/IPv4 | concrete IPv4 address and nonzero destination port |
| 2 | Raw IPv4, protocol 253 | IPv4 address, port zero |
| 3 | Raw IPv4, protocol 254 | IPv4 address, port zero |
| 4 | UDP/IPv6 | concrete IPv6 address and nonzero destination port |
| 5 | Raw IPv6, protocol 253 | IPv6 address, port zero |
| 6 | Raw IPv6, protocol 254 | IPv6 address, port zero |

Native Linux mode places QLP5 directly in the IP payload. The compatibility
carrier is explicitly selected UDP. Both use existing IP routing. Protocols
253/254 are shared experimental numbers; this project has no exclusive IANA
allocation. Routers, firewalls and NAT policy determine reachability. Unchanged
Internet routers cannot carry a replacement for IP itself. Every carrier still
uses finite network datagrams; the file abstraction does not remove packets.

Listeners require a concrete local address. Initiators may bind a wildcard for
kernel route selection. Reject unspecified peers, all IPv4 0/8, multicast,
limited broadcast and class-E addresses; reject UDP source port zero. IPv6 sockets
are v6-only; reject mapped IPv4 addresses, link-local addresses and nonzero scope
or flow information. Subnet-directed broadcast is outside static classification.
Raw IPv4 reads validate header length, option-span bounds, total length, protocol,
source/destination and delivered fragment flags; option TLVs are not interpreted.
Raw IPv6 receives payload and source sockaddr. Kernel reassembly can precede the
application and is outside its resource bounds. Linux socket fragmentation policy
is set where supported. No router, firewall or interface reconfiguration is required
by the implementation; no claim of universal traversability follows from that.

## 2. Envelope and canonical fragments

All integers are unsigned big endian. Maximum QLP5 datagram: 1200 bytes, excluding
the carrier. The 23-byte canonical header H(type, sid) is:

| Field | Bytes | Value |
|---|---:|---|
| Magic | 4 | ASCII QLP5 |
| Version | 1 | 5 |
| Suite | 1 | 1 |
| Type | 1 | table below |
| Session ID | 16 | fresh OS-random bytes per handshake attempt |

| Type | Number | Body |
|---|---:|---|
| PROBE | 1 | exactly 40 zero bytes |
| RETRY | 2 | cookie, exactly 40 bytes |
| INIT | 3 | outer cookie[40], index[1], piece |
| SERVER | 4 | index[1], piece |
| AUTH | 5 | index[1], piece |
| RECORD | 6 | global sequence[8], AEAD ciphertext and 16-byte tag |
| BUNDLE | 7 | two complete encrypted DATA records, described below |

Reject unknown magic, version, suite, type and oversized envelopes before state
allocation. Header parsing is separate from type-specific exact-length checks.
Fragments are canonical: index is zero based; piece i is bytes i*400 through
min((i+1)*400, total). No negotiated count, overlaps, variable piece sizes or
extra bytes are accepted.

| Flight | Total | Pieces | Final piece |
|---|---:|---:|---:|
| CI in INIT | 1289 | 4 | 89 |
| SH in SERVER | 4477 | 12 | 77 |
| encrypted client AUTH | 3373 | 9 | 173 |

Out-of-order pieces are accepted. An identical duplicate is a no-op. A malformed
or conflicting duplicate is ignored while preserving the first valid piece;
it never resets another context or extends its absolute deadline. A collector
has a fixed count and bounded allocation. Completing an invalid cryptographic
flight may clear that collector within the remaining hard context deadline and
attempt budget; it cannot regenerate fresh state on the same pending owner.

New outer wire kind 7 is BUNDLE:

`header(kind=7, SID) | count:u8=2 | len1:u16 | record1 | len2:u16 | record2`

Lengths are big-endian. Both complete children are kind-6 records for the outer
SID, with distinct ascending sequence numbers. Both child records must be at
most 472 bytes; exact total length, complete members and no trailing bytes are
required before any child is processed. Nested bundles and other wire kinds are
invalid. Outer structure has no cryptographic authority: each child authenticates
independently and must be semantically DATA. A full two-cell bundle is 972 bytes.
Only the selected peer/session accepts bundles, after standalone DATA zero.
Malformed siblings do not undo an already accepted child's data, replay state or
reply. For a bundled child, authenticate and validate the complete DATA identity,
extent, sequence and current receiver credit before committing replay or epoch
state. Invalid authenticated DATA must not age a valid outstanding cell out of
the receive window. Cache inner images with full byte equality.

Handshake, ESTABLISHED, first DATA, ACK, RECEIPT, CLOSE and repairs are standalone.
Subsequent new DATA may be bundled when credit, congestion and pacing allow two.
Do not wait for a second cell if only one can progress. On EMSGSIZE for a bundle
or RTO of a cell last sent in a bundle, disable bundling for the rest of this
session and repair exact original records as single datagrams. A standalone
EMSGSIZE is terminal. This is smaller-datagram recovery, not validated PMTU
discovery, upward probing, fragmentation or connection migration. Linux sends
disable IP fragmentation where the supported socket API permits it.

## 3. Return-path proof and admission

Each ordinary receive invocation or persistent file listener generates a fresh
32-byte cookie key. File request turnover does not replace this key or its budgets. Cookie encoding:

```
stamp = uint64_be(Unix seconds)
tag = HMAC-SHA256(cookie_key,
      b"QLP5/cookie\0" || carrier_id[1] || source_ip[4 or 16] || source_port[2]
      || sid[16] || stamp[8])
cookie = stamp || tag
```

Raw source port is zero. Constant-time tag comparison is required. Accept only
0 <= current_time - stamp <= 30 seconds, including rollback/future-stamp
rejection. RETRY is no larger than PROBE. Check the cookie on EVERY INIT piece
before storing it. All pieces in a context must carry the same outer cookie;
the reassembled CI's inner cookie must match it exactly.

Resource policy for the single-message implementation (engineering limits, not
cryptographic security-strength calculations):

| Resource | Bound |
|---|---|
| Total pending contexts, all pre-DATA stages | 16 |
| Pending contexts per source IP address | 2 |
| Partial INIT absolute lifetime | 24 seconds from first accepted piece |
| Pending AUTH absolute lifetime | 40 seconds from initial SERVER creation |
| AUTH collector lifetime | 24 seconds from its first accepted piece, capped by context expiry |
| Confirmed pre-DATA lifetime | 24 seconds from successful AUTH |
| Actual invalid AUTH AEAD checks per pending context | 4; retire context on fourth |
| RETRY global bucket | burst 32, refill 20 per second |
| KEM encapsulation plus server signature global bucket | burst 8, refill 4 per second |
| Client signature-verification global bucket | burst 8, refill 4 per second |
| Per-IP RETRY bucket | burst 4, refill 2 per second |
| Per-IP KEM/signature and client-verification buckets | separate buckets, each burst 2, refill 1 per second |
| Per-IP work-budget cache | at most 128 entries, least-recent-use eviction, idle expiry 60 seconds |

Token accounting uses a monotonic clock. Buckets start full. Require a token in
both aggregate and per-IP buckets before spending either. The bounded per-IP
cache may lose history under address churn; the aggregate budget never resets
on eviction, session turnover or fresh attempts during the same receive call.
Expired entries and contexts are removed on every receive-loop iteration and
timeout. Full context tables reject new admission; they do not evict a live
context. A new transfer invocation starts new budgets; a multi-request file transfer
retains them for the listener lifetime. These limits help bound
CPU, memory and responses; distributed reachable peers can still exhaust them,
and shared-NAT peers compete for a per-IP allowance.

A cookie proves return reachability, not identity. An AUTH tag also does not
identify its sender: an initiating attacker can know its own handshake secret.
Client signature verification therefore has an independent budget. Invalid
tags neither activate traffic state nor extend deadlines. The partial AUTH deadline
gates completion of fragment collection. Once the complete AUTH is assembled
in time, the PendingAuth context and operation deadlines govern tag, CF and
client-signature verification, including when signature verification is deferred.
An invalid CF or signature retires that context. If a verification bucket is
empty, retain the bounded complete flight for a later duplicate/retry within
its hard expiry.

Do not make the whole receive loop wait for one candidate. Key contexts by the
full source endpoint and SID under the locally selected carrier. Partial INIT,
PendingAuth and confirmed pre-DATA contexts all consume slots. Once the first
authenticated DATA passes validation, select that session. Ordinary receive discards other candidates; the persistent
file listener retains bounded pending contexts for later requests, without
allowing them to disturb the selected request. An authenticated transfer is not evicted to admit an unsigned one.

## 4. Mutual post-quantum handshake

Both endpoints configure a service label matching the entire ASCII expression
`[a-z0-9][a-z0-9._/-]{0,63}`. The explicit default is
`quantum-leap/file/v5`. Reserved services `quantum-leap/object/v5` and
`quantum-leap/large-file/v5` can only be selected through their validating APIs.
Ordinary message APIs and CLI service options reject both. A label is a literal identifier, with no path resolution,
case folding or normalization. Its service ID is
`SHA256(b"QLP5/service\0" || ASCII(label))`. This 32-byte ID is public metadata;
a guessable label can be dictionary-tested. Different applications sharing keys
MUST configure distinct labels. Service membership does not replace application
authorization. Reject mismatched service IDs before KEM/signature work.


Suite 1 uses ML-KEM-768, ML-DSA-65, HKDF-SHA384, HMAC-SHA384 and AES-256-GCM with
128-bit tags. ML-DSA private identity files contain the provider's 32-byte seed;
public pins are the 1952-byte canonical public encoding. ML-KEM encapsulation
keys are 1184 bytes and ciphertexts 1088. ML-DSA signatures are 3309 bytes.
Operational key generation and KEM randomness come from the OS/provider.

After RETRY, create a fresh ephemeral ML-KEM keypair and nonce_c. CI is unsigned:

```
CI = cookie[40] || carrier_id[1] || service_id[32] || nonce_c[32] || ephemeral_KEM_public[1184]
```

The server checks exact length, cookie equality, local carrier ID and service ID. After
admission tokens are granted, validate/import the ephemeral public key,
encapsulate once to obtain shared_secret and ct, and create fresh nonce_s:

```
SC = nonce_s[32] || ct[1088]
t0 = SHA384(H(INIT,sid) || CI || H(SERVER,sid) || SC)
Ssig = MLDSA.Sign(server_identity,
       b"QLP5/server signature\0" || t0 || SHA384(server_public))
th = SHA384(t0 || Ssig)
K(label,n) = HKDF-SHA384(IKM=shared_secret, salt=th,
                       info=b"QLP5/" || ASCII(label), length=n)
SF = HMAC-SHA384(K("server finished",48), b"QLP5/SF\0" || th)
SH = SC || Ssig || SF                           # 4477 bytes
```

The public server signature intentionally omits the expected client's pin hash.
The client MUST verify the pinned server signature before decapsulation, then
verify SF before signing or encrypting any client identity proof:

```
Csig = MLDSA.Sign(client_identity,
       b"QLP5/client signature\0" || th
       || SHA384(client_public) || SHA384(server_public))
CF = HMAC-SHA384(K("client finished",48), b"QLP5/CF\0" || th || Csig)
AUTH = AES256GCM(key=K("client authentication",32), nonce=zero[12],
       plaintext=Csig || CF, AAD=H(AUTH,sid) || th)  # 3373 bytes
final = SHA384(th || SF || AUTH)
root_c = HKDF-SHA384(shared_secret, final, b"QLP5/client traffic secret",48)
root_s = HKDF-SHA384(shared_secret, final, b"QLP5/server traffic secret",48)
```

A send operation permits at most 16 completed SERVER proof-verification dispatches
across all three fresh handshake attempts. Charge immediately before provider
verification. Retain a bounded set of SHA-384 digests of rejected complete SERVER
flights; identical rejected bytes do not dispatch another verification. Accept a
valid sixteenth dispatch; rejection on dispatch 16 terminates the whole operation,
including when earlier dispatches verified before confirmation timed out. If a
valid dispatch 16 is followed by confirmation timeout, no new attempt is permitted.
This bounds expensive proof work, not all packet reception/hashing cost. Local
provider failures are terminal, distinct from invalid peer proofs, and preserve
the original cause. No automatic attempt can reset this budget.

The AUTH encryption opportunity is consumed BEFORE calling the AEAD provider.
Exactly one encryption is allowed under its unique key; retransmit the cached
ciphertext verbatim. Any uncertain encryption failure retires that owner.
Invalid server responses before activation may be ignored without consuming the
pending client, within its attempt deadline; no client signature is produced
before server verification. Successful completion consumes the ephemeral state.

Server PendingAuth verifies the AUTH tag, CF and signature under its explicitly
configured client pin before returning active Records. It activates once only.
The first server traffic record is seq=0 and plaintext ESTABLISHED (byte 1).
The client's provisional record state accepts only this exact confirmation
before exposing send/application operations. No DATA is released before it.
Duplicate exact AUTH fragments may only trigger cached ESTABLISHED, never
reinitialize counters. A duplicate exact INIT piece in PendingAuth can trigger
only cached SH. Changed offers do not replace an existing context.

Client identity proof is encrypted and withheld from an unauthenticated server.
This does not hide endpoint addresses, traffic timing/sizes, server identity or
client identity implied by a known one-client server policy. A holder of the
handshake secret can decrypt AUTH. There is no general anonymity claim.

## 5. Record ownership, key schedule and limits

Use separate 48-byte update roots for each direction. A client sends with root_c
and receives with root_s; the server reverses them. For e=floor(seq/4096):

```
material_e = HKDF-SHA384(root_e, uint64_be(e), b"QLP5/aead key and iv",36)
root_(e+1) = HKDF-SHA384(root_e, uint64_be(e+1), b"QLP5/traffic update",48)
key = material_e[0:32]
nonce = material_e[32:36] || uint64_be(seq)
AAD = H(RECORD,sid) || uint64_be(seq)
```

The global sequence starts at zero and never resets. At most 2^20 fresh records
per direction; reject any seq >= 2^20. Increment/reserve a send sequence before
dispatching encryption and never roll it back. Validate input type, length and
state first; an uncertain provider failure permanently closes sending. Retries
use exact cached bytes and do not spend a new sequence.

Use a 2048-position circular receive bitmap, indexed by seq modulo 2048, and
the highest authenticated sequence. Reject seen positions, distances of 2048 or
more behind the highest, sequences outside the lifetime ceiling and unavailable
epochs before AEAD. Accept current, immediate successor and previous epoch only
while that previous epoch intersects the replay window. Keep current root and
material, one speculative successor root/material and bounded previous material;
do not retain previous update roots. Retire previous material after an
authenticated offset of 2047 in the next epoch. Authenticate and validate DATA
semantics before committing replay, epoch or application state. Failed future
tags cannot evict useful keys or drive arbitrary chains of derivation. Receiving
4096 before 4095 accepts each once while both remain inside the window.

Parsing, replay and unavailable-epoch rejection does not spend the AEAD forgery
budget. Each actual failed record tag check spends one of a lifetime total of
1024 across all retained materials; success and rotation do not reset it.
Failure 1024 permanently closes the receiver and raises a terminal security-limit
error. An unselected confirmed admission candidate is retired individually;
a selected session propagates the error before acceptance. Authenticated invalid
semantics consume their record sequence and terminate a selected session.
Exact authenticated duplicate request bytes may elicit a cached response before
replay rejection; a claimed sequence number alone never earns a reply.

Only exact locally cached outgoing records can be skipped as native raw-socket
echoes before AEAD. Keep bounded recent wire caches; there is no general waiver
for reflected or invalid traffic. Native demos use distinct loopback addresses.

Rust state is private, non-Clone and consumed on activation. Public whole-transfer
calls require an exclusive mutable Carrier borrow. Python state refuses copy,
pickle, cross-thread/process and reentrant use. Successor state inherits the
original ownership lineage; ownership is checked after provider callbacks and
before releasing state. Quiesce transfers before fork, or immediately exec/exit
the child. These guards cannot interrupt a provider executing during fork and
do not protect against VM/process snapshot cloning or hostile in-process code.

A Python whole-transfer lease rejects simultaneous operations on the same carrier
object and restores its original timeout/mode when returning. A restoration
failure cannot reverse committed receive/sender success or replace an existing
error. Descriptor aliases and independent external readers remain the caller's
responsibility. Each operation owns its cookies, budgets, deadlines and I/O.
Use separate carriers for concurrency; the API does not multiplex sessions.

Rust zeroizes owned roots and key buffers where supported; provider state, stack
copies, crash dumps and hardware are not fully covered. In particular the locked
GHASH/POLYVAL backend has incomplete drop erasure. Python cannot guarantee secret
erasure. Later signing-key theft does not by itself recover past ephemeral KEM
secrets; practical forward secrecy also depends on erasure. Updates do not recover
security from an exposed update root. This is bounded key retention, not zero retained traffic-key history. A file
listener can additionally retain one retired record state for receipt recovery.
No FIPS validation or formal AKE proof is
claimed.

## 6. Reliable delivery, recovery and application acceptance

### 6.1 Canonical inner messages

| Kind | Byte | Remaining plaintext |
|---|---|---|
| ESTABLISHED | 1 | empty |
| DATA | 2 | message_id[16], start:u32, total:u32, chunk[0..400] |
| ACK | 3 | message_id[16], base:u32, limit:u32, canonical bitmap[0..256] |
| RECEIPT | 4 | message_id[16], total:u32, SHA256(message)[32] |
| CLOSE | 5 | message_id[16], SHA256(message)[32] |
| FILE_RECEIPT | 6 | message_id[16], request_size:u32, request_SHA256[32], response_size:u16, response[0..256] |
| FILE_CLOSE | 7 | message_id[16], request_SHA256[32], response_SHA256[32] |

FILE controls belong only to the reserved large-file service. Its response is
currently exactly 152 bytes. A RECEIPT or FILE_RECEIPT requires an exact match to
the request identity, length and independently computed digest. FILE_CLOSE also
binds the exact response digest. Each terminal control uses sequence N in its
respective direction. The generic record plaintext ceiling is 1153 bytes;
transport DATA plaintext is at most 425 bytes. These bounds are distinct.

Maximum encoded message is 65 MiB (68,157,440 bytes), leaving envelope headroom
for a 64 MiB object. N=max(1,ceil(encoded_size/400)); N remains below the record
ceiling with terminal controls reserved. DATA layout remains kind2, message ID16,
start:u32, total:u32, bytes. Sequence is cell index. First admission is cell zero
only. The receiver validates total, extent, identity and sequence before allocation.

The sender's positional aperture is 2048 cells from the earliest missing cell.
Receiver credit is independently configurable from 1 through 2048 (default 2048).
Its grant is an exclusive absolute index; initial permission is only cell zero.
Each new nonfinal cell generates exactly one freshly sealed ACK:

`kind3 | message ID16 | base:u32 | limit:u32 | selective bitmap:0..256 bytes`

Base is the first missing index. Bit j represents base+j, LSB first within each
octet. Omit all trailing zero octets. Empty bitmap is canonical for in-order data.
Bit zero is clear. Limit=min(N,base+configured credit), and grants never retract.
ACK sequence=base+popcount(bitmap), the number of uniquely saved cells. Both
implementations reject an oversized/noncanonical mask, out-of-range/unsent facts,
limit<base, limit>min(N,base+2048), bits at or beyond limit, incorrect sequence,
wrong message, base>=N and a union completing N without a receipt. Stale grants
merge monotonically and cannot reopen holes. Valid grants may include unsent cells.

Senders enforce receiver grant, positional span, byte congestion and pacing
independently. They never infer application acceptance from ACKs. RECEIPT/CLOSE
retain sequence N; receipt requires every initial DATA dispatch already attempted.
Recent exact inner request/reply caches hold at most 2048 entries. Duplicate
requests earn only bounded cached replies. One implementation may suppress an
intermediate ACK wire write while processing a bundle, but must still seal and
consume that ACK's sequence and emit the latest snapshot when the bundle drains.


A request's immutable bytes are hashed before sending. Chunk i has start=i*400
and length=min(400,total-start); the empty message has one empty cell. The client
record sequence equals cell index. Valid DATA zero selects an admitted session;
no later cell can allocate a message. Ordinary receive caps encoded bytes at
65 MiB; file service caps them at 8,393,096 before reassembly allocation. A selected
receiver's 32-second DATA-progress timer resets only after new valid DATA.

### 6.2 Congestion and timers

One aggregate byte controller and pacer cover every new DATA, bundle and repair.
Use SMSS=1200, post-first-cell initial congestion window 12000 bytes, initial slow
start threshold and maximum congestion window 1 MiB. Before first-cell proof only
that cell may be sent. Charge physical QLP datagram bytes exactly once, allocating
bundle overhead once among its members; retransmissions also charge pacing and
flight. Acknowledgment or loss declaration releases a transmission's charge once.
Receiver credit and congestion window are separate state.

Grow by newly acknowledged bytes in slow start and by
1200*newly_acked_bytes/cwnd in avoidance. During fast recovery suppress growth
through the highest position sent when recovery began. Fast repair requires evidence of
three distinct later physical transmissions, not merely three cells in a bundle.
Queue all independently qualifying missing cells in increasing index order; do
not wait for an earlier repair ACK when later proven holes fit the same byte
budget. Permit one fast repair per hole per recovery episode; further recovery
uses advancing evidence or the hole's RTO. Halve cwnd
once on entry, with ssthresh at least 2400 bytes. Keep exact cell attempt counts
(six total attempts), one oldest-hole RTO and Karn sampling. Stale ACK/credit/noise
does not extend the oldest hole's own last-send deadline. Timeout backs off RTO,
collapses cwnd to 1200, expires stalled-flight accounting without deleting cells,
and releases one paced rescue. Until that rescue is acknowledged, send no other
DATA. After rescue acknowledgment, newly acknowledged bytes that were actually
charged on post-timeout physical sends rebuild cwnd in slow start up to ssthresh
and then avoidance, even while older lost positions remain. Old delayed ACKs for
released pre-timeout transmissions, duplicate ACKs and stale credit do not grow
this window. All further repairs remain within pacing, flight and attempt bounds.
Never let a reduced cwnd deadlock an outstanding hole. ACKs cannot release bytes
twice or grow cwnd twice.

Retain 1-second initial RTO, computed 200 ms..4 s bounds, six handshake retry
waits, 32-second receive progress timeout, 26-second receipt linger and caller
deadline. Pacing uses monotonic tokens at cwnd/max(SRTT,1 ms), default RTT 100 ms
before sampling, one SMSS initial credit and at most two SMSS saved credit.
Service incoming ACKs/timers after at most two physical writes. Remove all fixed
one-millisecond sleeps from established sender and receiver paths. Cached response
rate limits and handshake/admission write bounds remain active. Space successive
fragments of each INIT, SERVER and AUTH flight one millisecond apart. Each
delay and write shares the flight's absolute deadline, including the 25 ms
admission response budget. A partial cached send resumes at its first unsent
fragment on the next eligible opportunity.


V5 additionally delays fast-loss declaration until the missing transmission's
send time plus max(SRTT,latest_RTT)+max(1 ms,min_RTT/4). Three distinct later
physical-send witnesses remain necessary. An independent earliest-loss timer
allows recovery when the time guard matures without another ACK. An ACK arriving
before maturity cancels that loss without reducing the window. Before processing
a due loss or RTO, process at most two already-readable datagrams; noise cannot
refill that allowance or extend the hard end. This addresses reordering and
scheduler delay without unbounded polling. It is not a fairness proof.

A handshake has six exact-flight waits of 1,2,4,4,4,4 seconds. At most three fresh
pre-DATA attempts share the caller deadline and server-proof budget. A client
SERVER collector lives at most 24 seconds. A cached responder has six send
opportunities, at least 100 ms apart, with a cyclic first-unsent-fragment cursor.
All receive response slices are at most 25 ms and capped by context/caller ends.
Ignore only the documented asynchronous route errors (host/network unreachable,
connection refused/reset) during shared admission and receiver processing; other
pre-acceptance errors propagate. No noise refreshes an absolute deadline.

### 6.3 Acceptance and delivery uncertainty

For ordinary messages, hash/prepare and seal the terminal receipt before the
single synchronous application callback. Rust requires Ok(()); Python requires
exact None. Reject deferred callbacks and return values. Only successful callback
acceptance releases the sealed receipt. External effects cannot be rolled back
by an exception. After acceptance, network/linger/teardown errors cannot turn the
receiver's local success into failure. Keep exact request images for a bounded
26-second receipt horizon, capped by the original end; a matching CLOSE ends it.
The sender accepts a terminal receipt only after all initial DATA sends have
been attempted. Sending CLOSE is best effort after verified success.

The file profile uses a two-stage PreparedReply: the planning callback validates
and hashes without durable mutation; transport validates response size/type and
remaining capacity/deadline and seals FILE_RECEIPT; only then does the one-shot
commit closure apply disk changes. The exact sealed receipt is transmitted only
after that closure completes successfully. A failed apply taints the Store;
close/reopen and revalidate to recover. No code path promises rollback of an
already completed disk operation.

For a file request only, after every initial DATA dispatch was attempted, an
exhausted six-attempt budget enters passive receipt waiting until the unchanged
request deadline. It sends no seventh DATA. Slow receiver hashing therefore does
not fail at the short packet-retry schedule. The receiver can proactively replay
its one exact sealed file receipt within its six total opportunities and original
receipt horizon; duplicate-triggered and timed writes share the same budget.
No new ciphertext is created and the hard overall deadline remains binding.

A sender failure before any potentially effectful DATA call is `not-sent`;
a failure after such a call without a verified receipt is `unconfirmed`. Mark
the boundary before the carrier call, conservatively including ambiguous OS
failures. Ordinary messages never reconnect automatically after this boundary.
File reconciliation uses only fresh authenticated STATUS requests and the durable
manifest/offset protocol below. STATUS is itself potentially effectful recovery.
CLI exit codes: 0 verified sender receipt or accepted receiver result; 1 local,
not-sent or receiver failure; 2 invalid usage; 3 unconfirmed sender result.

## 7. Shard Rush–inspired object profile

This is an independent Rust/Python implementation inspired by Shard Rush SRP/2
at ebb03c16f5f191372a97f8a19fe47e68e9613cb1; it does not embed its TCP/TLS lanes,
fallbacks, C++ code or published performance claims. CPAL attribution is preserved.

Object transfer is opt-in via separate send-object/receive-object commands and
reserved service. Logical file bound is 64 MiB; shard size is 65536, count is
ceil(size/shard size), zero for empty. At most 1024 descriptors. Input and optional
basis are read once into bounded local snapshots, so the transmitted object is
the byte sequence read. A local snapshot/same-owner trust assumption remains.

Canonical pack header (112 bytes): magic `QLO5` (4), format=1 (u8), flags (u8,
bit0 basis used, all others zero), reserved=0 (u16), operation ID (16), logical
size (u64), shard size (u32=65536), shard count (u32), logical SHA256 (32), basis
size (u64), basis SHA256 (32). Integers are big-endian. Without basis references,
flags,basis size and basis digest are zero. With basis references, both endpoints
explicitly supply that snapshot; its complete size/digest must match before COPY.
The peer cannot name a receiver path or obtain a basis inventory.

Each shard descriptor is kind:u8 plus expected SHA256:32, followed by:

| Kind | Meaning | Extra bytes |
|---|---|---|
| 0 RAW | exact canonical shard bytes | implied shard length bytes |
| 1 ZERO | canonical shard length zero bytes | none |
| 2 BASIS | same-offset bytes from explicit basis snapshot | none |
| 3 REPEAT | earlier fully verified equal-length shard | earlier index:u32 |

Verify each reconstructed shard and final logical digest; reject unknown kinds,
bad geometry, out-of-bounds or forward repeat, wrong length, trailing bytes and
all size violations before publication. Bound decoded allocation separately from
encoded input. Canonical encoding prefers ZERO, then matching same-offset BASIS,
then earliest equal-length REPEAT, then RAW. A literal-only option emits RAW and
no basis. This is fixed-grid delta: shifted insertions are not promised savings.
Zeros/references reduce traffic but expose representation-dependent length; do
not use them to combine attacker-controlled material and secrets.

The authenticated transport receipt commits to the entire pack. The object
receiver validates/reconstructs it and completes synchronous publication before
returning success; an ordinary message listener cannot accept this service. The
object API returns the logical digest only after pack receipt verification. The
operation ID identifies a submission, not durable deduplication or exactly-once
business effects. Partial-transfer resume, remote basis negotiation and automatic retry after an
unconfirmed result remain excluded from the standalone object profile. Large
files add a separate durable layer around bounded segment objects in section 9.

## 8. Publication durability

File publication retains trusted local parents, descriptor-anchored private stage,
file-data fsync and no-replace hardlink. It additionally fsyncs the destination
directory before reporting success to the callback. If the link succeeds but
directory sync fails, preserve the visible file and report explicitly that
publication is visible but durability unconfirmed; issue no acceptance receipt.
Never remove or overwrite another publication as recovery. Successful directory
sync does not prove hardware honesty, remote filesystem semantics or exactly-once
external effects. Cleanup after a confirmed durable link cannot reverse success.

## 9. Durable large-file profile

### 9.1 Bounds and identity

`send-file` and `receive-file` select `quantum-leap/large-file/v5`. A file is a
manifest plus a sequential series of independently authenticated requests. Every
request establishes a fresh session and traffic keys. Checkpoint recovery never
restores a traffic key, sequence counter or old encrypted DATA image.

The fixed logical segment is 8,388,608 bytes. Each DATA request carries one QLO5
pack with at most 128 64-KiB shards. Its largest literal pack is 8,392,944 bytes;
with the file header the request ceiling is **8,393,096 bytes**. The receiver
enforces this before allocating a message for DATA zero. Before decoding a pack,
verify the inner operation ID and logical size against the outer segment, so a
small outer request cannot cause a 64-MiB standalone-object expansion.

File totals, offsets and basis lengths use unsigned 64-bit fields; supported
values are at most 2^63−1 for local seek compatibility. The receiver's configurable
default quota is 1 TiB (1,099,511,627,776 bytes). This is a configured bound, not
evidence that a 1-TiB transfer was tested. Memory is bounded by a small number of
segments and transport buffers, independently of total file length. Hashing reads
at most 1 MiB at a time. No complete-file byte string or per-file shard list is
retained. Normal progress advances rolling prefix hashes; restart rehashes the
durable prefix. Final acceptance reads and verifies the whole staged file.

An explicit operation ID is exactly 16 bytes. Otherwise derive the first 16 bytes
of SHA256 of the following concatenation, with network-order integers:

```
b"QLF5/operation\0" || SHA256(sender_public) || SHA256(receiver_public)
|| flags:u16 || total:u64 || segment_size:u32 || whole_SHA256[32]
|| basis_size:u64 || basis_SHA256[32]
```

Always compare the complete manifest and authenticated roles, not just the ID.
The ID associates retries with one file operation; it does not promise exactly-once
effects in an external database or business process. A receiver state directory
belongs to one operation and one configured output path.

### 9.2 Request and response encoding

Every request begins with a fixed 152-byte QLF5 header. Integers are big endian.

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 4 | `QLF5` |
| 4 | 1 | format 1 |
| 5 | 1 | STATUS=0, BEGIN=1, DATA=2, COMMIT=3 |
| 6 | 2 | flags; bit 0 means explicit whole-file basis, all other bits zero |
| 8 | 16 | operation ID |
| 24 | 8 | total logical file length |
| 32 | 4 | segment size, exactly 8,388,608 |
| 36 | 8 | segment offset |
| 44 | 4 | logical segment length |
| 48 | 32 | whole-file SHA-256 |
| 80 | 8 | whole-basis length, or zero |
| 88 | 32 | whole-basis SHA-256, or 32 zero bytes |
| 120 | 32 | SHA-256 of request payload |
| 152 | variable | QLO5 pack for DATA; empty for controls |

STATUS/BEGIN have offset and length zero. COMMIT has offset=total and length zero.
All controls have an empty payload and SHA256(empty). DATA offset is segment
aligned and less than total; logical length is exactly min(segment_size,total−offset).
The payload hash, inner operation ID, logical length and complete QLO5 encoding
must agree. Zero-length files use BEGIN then COMMIT without DATA. Empty-file and
empty-basis digests must be SHA256(empty), not arbitrary 32-byte values.

A QLR5 response has exactly the same 152-byte geometry, magic `QLR5`, format 1,
and a state in byte 5: ABSENT=0, RECEIVING=1, COMMITTED=2, CONFLICT=3, REJECTED=4.
It echoes the full manifest. Offset reports a durable prefix, logical-length
field is zero, and the last 32 bytes are that prefix's SHA-256.

ABSENT/CONFLICT/REJECTED have canonical offset zero and SHA256(empty). RECEIVING
offset is segment aligned unless equal to total; at zero its prefix is empty,
and at total it equals the whole-file digest. COMMITTED requires offset=total and
the whole digest. A sender checks exact manifest equality and independently hashes
its local prefix before accepting a resumed offset. Confirmed phase and offset
cannot move backwards. DATA normally requires the next exact durable offset.
A matching COMMITTED response can complete any request after verification;
this handles a prior COMMIT whose receipt was lost.

### 9.3 Basis and source handling

The sender opens regular source and optional basis descriptors without following
their final symlinks, records identity and mutation metadata, prehashes them,
and checks them again while reading. Treat configured ancestor directories and
the same operating-system owner as trusted. These checks detect observable
metadata changes; same-size writes within one filesystem timestamp tick can have
identical stamps. Content verification, including the final whole-file hash, is
independent of that early detector. These checks do not prevent a hostile
same-owner process from forging metadata or changing memory. Use a filesystem
snapshot or immutable artifact when the source might be written concurrently.

With an explicit basis, both peers prehash its complete length and content. Each
DATA pack uses only the bounded same-offset slice corresponding to that logical
segment. A longer whole basis is valid; a short final source segment does not
require a full segment read from it. An inner pack that actually uses BASIS
descriptors commits to that slice's own size/digest. There is no remote path,
basis inventory, automatic dictionary discovery or cross-peer reuse. RAW/ZERO/
REPEAT/BASIS validation remains the same as standalone QLO5. `--literal` disables
recipe savings. Recipe-dependent lengths remain visible to observers.

### 9.4 Portable checkpoint and crash recovery

Store state is private, owner-controlled and process-locked for the whole receiver
operation. State and output must use the same filesystem to permit no-replace
hard linking; the state directory cannot be the output parent itself. Keep the
state directory mode 0700 and regular checkpoint/lock/stage files mode 0600.
Use anchored descriptors, no-follow opens, exclusive creation and trusted parents.
Directory ancestors, the effective UID and root remain trusted. The checkpoint
checksum detects corruption; it is not a MAC or protection against its owner.

QLC5 is exactly 768 bytes:

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 4 | `QLC5` |
| 4 | 1 | format 1 |
| 5 | 1 | PREPARING=0, RECEIVING=1, COMMITTED=2 |
| 6 | 2 | reserved zero |
| 8 | 152 | canonical QLF5 STATUS header for the manifest |
| 160 | 32 | sender public-pin SHA-256 |
| 192 | 32 | receiver public-pin SHA-256 |
| 224 | 32 | reserved file service ID |
| 256 | 8 | output-parent device |
| 264 | 8 | output-parent inode |
| 272 | 8 | staged-file device |
| 280 | 8 | staged-file inode |
| 288 | 8 | durable prefix offset |
| 296 | 32 | durable prefix SHA-256 |
| 328 | 2 | output leaf byte length, 1..255 |
| 330 | 6 | reserved zero |
| 336 | 256 | raw output leaf bytes, zero padded |
| 592 | 40 | `part-` plus 32 lowercase hex characters and three zero bytes |
| 632 | 104 | reserved zero |
| 736 | 32 | SHA-256 of the first 736 bytes |

PREPARING has zero staged device/inode, zero offset and empty-prefix hash. It is
durable before creating its exclusively named empty staged file. The next durable
checkpoint records that file's real identity. Checkpoints are replaced through a
new private `checkpoint.new-<32hex>` file, synced before atomic replacement; sync
the state directory afterward. Unknown abandoned temporary files are left alone.
An implementation may remove only the temporary file it owns during a failed
current operation. The persistent names are `checkpoint`, `lock` and the recorded
random `part-<32hex>` file.

For DATA: write verified bytes at the current durable offset, sync the staged
file, write/sync/replace the new checkpoint, sync its directory, then release the
authenticated response. A crash can leave a longer staged file than the recorded
prefix. Reopening verifies metadata, inode, size and hash. Only a matching STATUS
recovery transaction may truncate/sync that unacknowledged tail and affirm the
checkpoint. STATUS is required first after reopening; wrong-next DATA or premature
COMMIT returns REJECTED. No request can turn unverified tail bytes into progress.

For COMMIT: rehash the actual complete staged file, sync it, link it into the
configured final output name without replacement, sync the output directory,
then durably write COMMITTED metadata. Keep the staged inode link for recovery.
A crash after linking but before COMMITTED metadata can be reconciled only when
the final name references the same inode. Another inode is a conflict even if
its bytes happen to match. Never overwrite or unlink that conflicting output.
Every COMMITTED affirmation rechecks identity, size and full file content.
Recheck named-stage/output identity and basis/source stability before applying a
prepared plan. Do not append fallible bookkeeping after the final durability
barrier and thereby misreport a completed local commit as failed.

This contract assumes a local filesystem with truthful synchronization and atomic,
unambiguous hard-link/rename semantics. It does not promise equivalent recovery
on NFS, arbitrary network mounts, faulty hardware or filesystem rollback.

### 9.5 Listener lifetime, deadlines and reconciliation

One persistent FileReceiver holds admission cookies, rate limits and pending
contexts across requests. It has one active request and at most one retired
record/receipt cache. Exact previous DATA can receive the exact previous receipt.
An authenticated matching FILE_CLOSE, a newly selected authenticated DATA zero,
or cache expiry retires the old session. A new unsigned SID cannot evict it.
This avoids a 26-second close-loss stall between each pair of segments.

The default `--timeout 600` bounds each network request or local hash phase.
`--transfer-timeout` optionally supplies a single absolute whole-operation budget,
starting before source/basis hashing. Every phase is capped by that end. Bounded
hash loops check the budget; an individual blocking filesystem/provider call is
not preemptible. An expired phase cannot be silently renewed to finish that phase.

The listener's final idle admission horizon is separate from the selected
request's phase budget. A matching request selected before the horizon can finish
its bounded verification even if hashing takes longer than 26 seconds. A matching
COMMITTED response can open a fresh finite recovery horizon; unrelated manifests,
unauthenticated traffic or invalid requests cannot extend it. The whole-operation
end still applies. Receipt retry timing begins after successful apply, so slow
verification does not consume its recovery opportunities before a receipt exists.

The sender permits at most three reconciliation attempts without durable progress.
Reset this allowance only for newly confirmed progress or a distinct accepted
phase, not stale STATUS, repeated negative responses or an unchanged zero offset.
After an uncertain request, query durable state with a fresh authenticated
STATUS; verify manifest and source-prefix hash before continuing. Persisted
RECEIVING cannot regress to ABSENT. `unconfirmed` remains conservative once any
possibly effectful request or accepted response occurred, including STATUS that
may complete recovery. Report operation ID and last confirmed durable offset with
the underlying error. Re-running the same unchanged source/basis and peer roles
derives the same default operation ID and can resume from verified state.

## 10. Deployment and assurance limits

V5 does not include Ethernet transport, Internet routing replacement, automatic
NAT traversal, PMTU search, ECN, path migration, multipath, concurrent stream
multiplexing, generic application gateways, 0-RTT, content-defined delta,
general compression, automated pin revocation or post-compromise recovery.
An endpoint or private signing key compromise remains an endpoint compromise.
Encrypted network traffic does not encrypt source, staging or output files at rest.

Shard Rush supplies design inspiration and fixed-grid reuse ideas; Quantum Leap
does not embed its TCP/TLS lanes, C++ implementation or speed claims. A smaller
encoded representation is a byte saving, not by itself a measured speedup.
Historical V4 measurements are labeled historical. Current regression tests,
synthetic 64-bit vectors and actual transfer sizes are reported separately.
Routed-WAN speed, TCP/QUIC fairness, independent sustained fuzzing, external code
and construction review, formal modeling, full secret-erasure guarantees and
side-channel assurance remain unestablished.

