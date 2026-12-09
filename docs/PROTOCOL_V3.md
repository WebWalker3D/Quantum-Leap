# Quantum Leap wire protocol 3 (QLP3)

Status: experimental implementation contract, 9 December 2026. Software release
0.3.0 implements wire version 3. This is a new, internally reviewed composition,
not an independently audited authenticated key exchange or a production security
claim. Historical contracts remain in `PROTOCOL_V2.md` and `archive/PROTOCOL_V1.md`. QLP3 is deliberately
incompatible with QLP1 and QLP2; there is no version, cipher or carrier fallback.

## 1. Scope and profiles

One mutually authenticated, bounded message per session, with an explicit pinned
ML-DSA-65 identity at each end. Identity provisioning is out of band and must
itself be authenticated. Reject equal local and peer pins. Multiple accounts
sharing one signing key are one identity to this protocol.

| Carrier ID | Profile | Endpoint |
|---|---|---|
| 1 | UDP over IPv4 | concrete IPv4 address and nonzero destination port |
| 2 | Linux raw IPv4, IP protocol 253 | concrete IPv4 address, port zero |
| 3 | Linux raw IPv4, IP protocol 254 | concrete IPv4 address, port zero |

Raw mode sends QLP3 directly as the IP payload, without a TCP or UDP header.
Linux may reassemble IPv4 fragments before delivering a raw socket datagram;
the application cannot prevent that kernel work. Its parser rejects delivered
fragment flags and enforces its own final size bound.
Protocol numbers 253 and 254 are shared experimental numbers, not exclusive
allocations. Existing routers can forward these IP packets, but NAT, firewalls
and provider policy may block them. No universal Internet reachability is
promised. IPv4 remains required across existing Internet routers. Ethernet-only,
IPv6, migration, resumption, 0-RTT, multipath and multiplexed streams are absent.

Listeners MUST bind a concrete local IPv4 address. Wildcard listeners are
rejected because reply-source selection is not implemented. Initiators may bind
an unspecified local address for kernel route selection. Reject unspecified,
all of 0/8, multicast, limited-broadcast and class-E peer addresses; reject unusable source
addresses and UDP source port zero. Loopback and ordinary private IPv4 addresses
are supported. Subnet-directed broadcast requires local routing knowledge and
is outside automatic address classification.

## 2. Envelope and canonical fragments

All integers are unsigned big endian. Maximum QLP3 datagram: 1200 bytes, excluding
the carrier. The 23-byte canonical header H(type, sid) is:

| Field | Bytes | Value |
|---|---:|---|
| Magic | 4 | ASCII QLP3 |
| Version | 1 | 3 |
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

Reject unknown magic, version, suite, type and oversized envelopes before state
allocation. Header parsing is separate from type-specific exact-length checks.
Fragments are canonical: index is zero based; piece i is bytes i*1100 through
min((i+1)*1100, total). No negotiated count, overlaps, variable piece sizes or
extra bytes are accepted.

| Flight | Total | Pieces | Final piece |
|---|---:|---:|---:|
| CI in INIT | 1289 | 2 | 189 |
| SH in SERVER | 4477 | 5 | 77 |
| encrypted client AUTH | 3373 | 4 | 73 |

Out-of-order pieces are accepted. An identical duplicate is a no-op. A malformed
or conflicting duplicate is ignored while preserving the first valid piece;
it never resets another context or extends its absolute deadline. A collector
has a fixed count and bounded allocation. Completing an invalid cryptographic
flight may clear that collector within the remaining hard context deadline and
attempt budget; it cannot regenerate fresh state on the same pending owner.

## 3. Return-path proof and admission

Each receive invocation generates a fresh 32-byte cookie key. Cookie encoding:

```
stamp = uint64_be(Unix seconds)
tag = HMAC-SHA256(cookie_key,
      b"QLP3/cookie\0" || carrier_id[1] || source_ipv4[4] || source_port[2]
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
| Pending contexts per source IPv4 address | 2 |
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
context. A new transfer invocation starts new budgets. These limits help bound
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
authenticated DATA passes validation, select that session and discard other
candidates. An authenticated transfer is not evicted to admit an unsigned one.

## 4. Mutual post-quantum handshake

Both endpoints configure a service label matching the entire ASCII expression
`[a-z0-9][a-z0-9._/-]{0,63}`. The explicit default is
`quantum-leap/file/v3`. A label is a literal identifier, with no path resolution,
case folding or normalization. Its service ID is
`SHA256(b"QLP3/service\0" || ASCII(label))`. This 32-byte ID is public metadata;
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
       b"QLP3/server signature\0" || t0 || SHA384(server_public))
th = SHA384(t0 || Ssig)
K(label,n) = HKDF-SHA384(IKM=shared_secret, salt=th,
                       info=b"QLP3/" || ASCII(label), length=n)
SF = HMAC-SHA384(K("server finished",48), b"QLP3/SF\0" || th)
SH = SC || Ssig || SF                           # 4477 bytes
```

The public server signature intentionally omits the expected client's pin hash.
The client MUST verify the pinned server signature before decapsulation, then
verify SF before signing or encrypting any client identity proof:

```
Csig = MLDSA.Sign(client_identity,
       b"QLP3/client signature\0" || th
       || SHA384(client_public) || SHA384(server_public))
CF = HMAC-SHA384(K("client finished",48), b"QLP3/CF\0" || th || Csig)
AUTH = AES256GCM(key=K("client authentication",32), nonce=zero[12],
       plaintext=Csig || CF, AAD=H(AUTH,sid) || th)  # 3373 bytes
final = SHA384(th || SF || AUTH)
root_c = HKDF-SHA384(shared_secret, final, b"QLP3/client traffic secret",48)
root_s = HKDF-SHA384(shared_secret, final, b"QLP3/server traffic secret",48)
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
and receives with root_s; the server reverses them. For e=floor(seq/1024):

```
material_e = HKDF-SHA384(root_e, uint64_be(e), b"QLP3/aead key and iv",36)
root_(e+1) = HKDF-SHA384(root_e, uint64_be(e+1), b"QLP3/traffic update",48)
key = material_e[0:32]
nonce = material_e[32:36] || uint64_be(seq)
AAD = H(RECORD,sid) || uint64_be(seq)
```

The global sequence starts at zero and never resets. At most 2^20 fresh records
per direction; reject any seq >= 2^20. Increment/reserve a send sequence before
dispatching encryption and never roll it back. Validate input type, length and
state first; an uncertain provider failure permanently closes sending. Retries
use exact cached bytes and do not spend a new sequence.

Use a 64-position authenticated receive bitmap and highest authenticated sequence.
Bit zero represents the highest sequence. Reject an already-set bit, a sequence
more than 63 behind the highest, an out-of-range sequence, or an unavailable
epoch before AEAD. Accept unseen positions in the current epoch, its immediate
successor, or the previous epoch while it intersects the bitmap. Keep only the
current update root, current AES material, previous AES material when needed,
and one speculative successor root/material. Do not retain an old update root.
Authenticate before changing the bitmap, high-water mark, committed epoch or
application buffers. A failed future tag cannot evict a useful old key. Retire
previous material once its entire epoch is below the replay window. For example,
receive 1024 before 1023, accept each once, then reject 1023 after the window moves
past it. Never walk an attacker-selected chain of arbitrary future epochs.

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
security from an exposed update root. No FIPS validation or formal AKE proof is
claimed.

## 6. Reliable bounded message delivery

### 6.1 Handshake and responder scheduling

A handshake flight uses at most six transmissions of identical cached bytes,
with reply waits of 1, 2, 4, 4, 4 and 4 seconds. A client SERVER collector has a
24-second absolute lifetime, capped by the operation deadline. Each new attempt
has a fresh SID, nonce and ephemeral KEM key. At most three attempts share the
original deadline and the SERVER-verification budget. Only a pre-DATA timeout
can permit a fresh attempt. A local cryptographic failure or security-limit
exhaustion is terminal. Rust and Python treat a pre-DATA OS send timeout alike.

All datagram sends are paced by at least 1 ms and have a finite OS deadline.
Admission response writes share one deadline min(operation end, context expiry,
now+25 ms) for the entire flight and cannot block other candidates past that
budget. Expiry of this response slice drops only that response opportunity;
it does not terminate admission. Recheck hard stage/operation deadlines after
blocking/provider operations before activating or replying. A cached responder flight has at most six send
opportunities, separated by at least 100 ms; charge before an attempted write.
Maintain a cyclic fragment cursor and advance it only after a successful
datagram write. Leave the first unsent/failed fragment as the next start after
a partial flight, so repeated short write slices cannot starve the final piece.
An ambiguous error may cause an identical retransmission and is safe. A complete
successful flight cycles through each fragment exactly once.
The shorter responder spacing is below the minimum DATA RTO and handshake retry
interval; there is no synchronized client/responder backoff race. Duplicate
traffic cannot create fresh ciphertext or refresh an absolute expiry.

Ignore only HostUnreachable, NetworkUnreachable, ConnectionRefused and
ConnectionReset asynchronous routing notifications during shared admission and
selected receiver response/read processing. Keep original deadlines and charge
failed sends. Other fatal errors propagate before acceptance. Sender errors after
possibly effectful DATA transmission are reported as delivery unconfirmed.
The default overall CLI timeout is 600 seconds; all network waits are capped by
it. Blocking application callbacks/filesystems are outside network deadlines.
Longer admission lifetimes increase bounded slot occupation; availability against
reachable or distributed attackers remains limited.

### 6.2 Inner encodings and window

| Kind | Byte | Remaining plaintext |
|---|---:|---|
| ESTABLISHED | 1 | empty |
| DATA | 2 | message_id[16], start[4], total[4], chunk[0..1100] |
| ACK | 3 | message_id[16], base[4], mask[2] |
| RECEIPT | 4 | message_id[16], total[4], SHA256(message)[32] |
| CLOSE | 5 | message_id[16], SHA256(message)[32] |

All integers are big endian. One message has total <= 8 MiB and
N = max(1, ceil(total/1100)) canonical chunks. Chunk i has start=i*1100 and
min(1100,total-start) bytes. The empty message uses exactly one empty DATA.
Client DATA record sequence MUST equal chunk index i. Seal each DATA once;
retransmit its exact ciphertext. Client CLOSE uses sequence N. No message ID,
length or contents may change mid-session. Python snapshots require immutable
`bytes` before hashing or network activity.

Send chunk zero alone until its authenticated ACK, or its RECEIPT when N=1.
Only valid chunk zero can select an admitted session. Thereafter at most 16 chunk
positions starting at the sender's earliest unacknowledged chunk may be emitted.
An ACK for a later chunk can free congestion credit but cannot move this right
edge past a hole. Count both position span and outstanding records. Receiver
reordering is bounded to 16 positions from its first missing chunk, with a bounded
message buffer and exact recent authenticated request cache of 16 records.
An exact cached DATA may elicit a cached response. Different bytes claiming an
already consumed sequence are silently replay-dropped before AEAD. A fresh
authenticated record with inconsistent index/offset/ID/total is a protocol error.

ACK is an absolute snapshot. `base` is the first missing chunk; all lower chunks
are acknowledged. Bit k (least significant bit is k=0) acknowledges saved chunk
base+k. Bit zero MUST be zero. Reject base>=N, set bits at/above N, and any fact
about an unsent chunk. An ACK for the wrong message is invalid. Merge valid facts
monotonically; stale snapshots cannot retract progress or acknowledge unsent data.
Only newly acknowledged chunks count for congestion/timer progress. A duplicate
or stale authenticated ACK causes no new ciphertext, window growth or deadline
extension. Every newly saved nonfinal DATA MUST create and attempt exactly one fresh ACK
snapshot. Its server record sequence is base+popcount(mask), equal to the number
of uniquely saved chunks, and lies in 1..N-1. Exact request retransmissions get
the latest cached snapshot subject to pacing/caps.
Never send a complete ACK (`base=N`): application acceptance requires RECEIPT.
Reject an ACK if merging its facts would acknowledge all N chunks without a
RECEIPT; it cannot disarm the last outstanding timer and create an unbounded wait.

Generic record replay checking is separate from the 16-position message window.
Enforce canonical offsets, ID/total, and DATA sequence/index equality after tag
validation and before changing reassembly. Only newly saved valid DATA resets
the selected receiver's 32-second idle-progress deadline. Duplicate requests,
invalid records, or stale controls never reset it.

### 6.3 Adaptive timers and congestion response

Use a conservative bounded controller in chunk units, not a throughput claim.
Initialize cwnd=1 chunk and ssthresh=16. New sends require outstanding < floor(cwnd)
and the 16-position span rule. Cap cwnd at 16. Outside loss recovery, each newly
acknowledged chunk adds 1 while cwnd<ssthresh, otherwise 1/cwnd. A pacing interval
is max(1 ms, SRTT/cwnd), using 1 ms before the first eligible RTT sample.

Use one retransmission timer for the oldest outstanding hole. Initial RTO is
1 second. Measure RTT from an acknowledged chunk sent exactly once (Karn's rule);
one sample per ACK, choosing the highest newly acknowledged eligible chunk.
First sample R sets SRTT=R and RTTVAR=R/2. Subsequent samples use old SRTT:
RTTVAR=(3/4)*RTTVAR+(1/4)*abs(SRTT-R), then
SRTT=(7/8)*SRTT+(1/8)*R. Computed RTO is
clamp(SRTT+max(1 ms,4*RTTVAR),200 ms,4 seconds).
Start the timer on the first outstanding send; restart only on newly acknowledged
facts, a timeout retransmission, or starting a new outstanding flight. Stale
snapshots and unrelated packets cannot postpone it.

On timeout, set cwnd=1, double the active RTO up to 4 seconds, and retransmit only
the earliest missing chunk even if preexisting outstanding traffic exceeds cwnd.
On entry to a recovery episode, set ssthresh=max(2,previous_cwnd/2) and remember
the highest chunk sent. Do not repeatedly halve ssthresh or grow cwnd while
recovering those chunks. End that episode once the earliest unacknowledged index
passes that boundary. Every timeout backs off the timer. Permit at most six
transmission attempts per chunk including its original send; charge before the
write. A received ACK cannot erase its transmission history. No burst repair of
all expired entries and no fast-retransmit heuristic is used in this revision.

This is an experimental small-window controller inspired by established RTT and
congestion principles. It is not a conformant TCP/QUIC implementation or proof of
fairness. The 4-second RTO cap, 32-second progress bound and overall deadline limit
supported delay/outage behavior. Loss, RTT, scheduler delay and rate limits can
still cause a correctly authenticated transfer to fail. No PMTU discovery,
ECN, migration, multipath or arbitrary-rate streaming is implemented.

### 6.4 Acceptance, receipt recovery and outcome reporting

After all chunks are present, validate/hash the complete message and seal its
final receipt BEFORE the application callback. A preparation failure prevents
the callback. Call the application once, synchronously. Rust accepts `Ok(())`;
Python requires an exact `None` return. Reject known coroutine/generator callbacks
before I/O and reject deferred or other return values before sending the receipt.
A callback can have committed an external effect before raising or returning an
invalid value; no protocol error implies rollback of that effect.

Only successful callback acceptance permits transmitting the sealed receipt.
After acceptance, all receipt-send, linger, security-limit and teardown failures
preserve local accepted status. Linger up to 26 seconds within the original end,
responding with the same receipt to ANY exact recently authenticated DATA, not
only the highest-index or last-arriving chunk. Match cached bytes before replay
checking. RECEIPT and CLOSE MUST each use sequence N in their respective directions. A
matching authenticated CLOSE ends linger. The sender may accept a RECEIPT before
older ACKs, but only after it has attempted the first send of every DATA chunk.
An earlier receipt is an authenticated protocol error. After the sender verifies
an exact RECEIPT for ID, length and independently computed digest, CLOSE sealing
and sending are best effort and cannot reverse success.

Public operational send errors distinguish `not-sent` (no potentially effectful
DATA carrier-send invocation) from `unconfirmed` (such an invocation began without
a verified receipt). Set this phase BEFORE invoking the carrier operation that
can write the first DATA. This is a conservative boundary: preparation inside
that carrier call can fail before its syscall, yet the result remains unconfirmed.
It does not assert that bytes reached the OS or peer. Argument validation errors
can retain their native types and occur before any DATA dispatch. Include the generated message ID and content digest when
available and preserve the underlying cause. Never automatically reconnect or
restart a message after this boundary. CLI failures use exit 1 for not-sent/local/receive errors, exit 2 for invalid
command usage, and exit 3 for unconfirmed sends. A verified receipt is exit 0.
Both CLIs check carrier option combinations, address values, ports, timeouts
and service labels before reading keys or opening a carrier. UDP ports range
from 1 through 65535 for sending and 0 through 65535 for listening. CLI timeout
values range from one nanosecond through 9223372036 seconds inclusive. Local
path, file-integrity and provider failures use exit 1 before DATA dispatch.
The IDs are diagnostics within one operation, not a durable idempotency service.

An authenticated receipt proves that this callback accepted these bytes in this
session. Receipt loss can leave the sender unconfirmed after receiver acceptance.
There is no durable cross-session deduplication, rollback or exactly-once external
transaction guarantee. Applications must reconcile unconfirmed effects before
retries. A content hash alone does not identify business intent.

## 7. Filesystem contract for command-line tools

POSIX/Linux is the verified CLI platform. Read a bounded regular file from an
opened descriptor with no-follow on the final component and nonblocking open
before fstat; reject symlinks, directories, FIFOs and devices. Seed files must
have no group/other permission bits and be owned by the effective UID or root.
A root-run command therefore requires root-owned seeds. Public peer pins also
require effective-UID/root ownership and no group/other write bits, checked on
the opened descriptor; readable mode 0644 is permitted. Generic payload reads
do not inherit this trust policy. Preserve raw CLI path spelling until validation;
reject final slash, dot or parent components for output destinations. The final
output parent must open without following a symlink, including when redundant
dots follow its name. Resolve parent-directory (`..`) components according to
the filesystem. Treat parent path configuration as trusted;
an attacker controlling ancestors, the same UID or root is outside this policy.

On a trusted local filesystem with atomic hard-link creation and unambiguous
operation results, publish output from a private mode-0700 staging directory on
the same filesystem
using anchored directory descriptors. Write with final restrictive mode, fsync
the data, and atomically link into the requested final name without replacement.
Only complete data may become visible at that name. Existing files or symlinks
cause failure. Parent directories must be owned by the caller or root and either
not writable by others or be a sticky directory such as /tmp with protected
staging. A sticky directory owned by another user is rejected because that owner
can remove entries.
Never unlink a published destination on rollback. Successful publication is the
commit point: cleanup failure must not misreport it as unaccepted. Directory
entry survival after power loss is not promised by this file-sync contract.
NFS and other remote or unusual filesystems with uncertain operation outcomes
are outside this guarantee: an RPC error can occur after a link was created.
The helpers do not automatically identify every such filesystem. Rust cannot
report a destructor-only close error after fsync; this is a further I/O boundary.

Two-path key generation cannot be one atomic publication. If the seed was
published before public-pin publication failed, preserve it, report the partial
pair and supply `export-public` recovery. Never delete the private path as a
rollback. Requested creation modes are 0600 for received data and seeds, 0644
for public pins and 0700 for the staging directory. The filesystem may further
restrict these modes through umask or inherited ACL policy. An interrupted
cleanup can leave a staging entry and a second link to a published file inside
the private staging directory. Caller-supplied ACL policy is trusted. Log digests are local content identifiers and may reveal
known file contents to a reader of those logs.

## 8. Assurance boundaries and primary references

This protocol cannot repair compromised endpoints, unauthenticated pin
provisioning, stolen signing keys, malicious authorized applications, traffic
analysis, link saturation or policy-blocked IP traffic. Rate limits permit
bounded resource use, not guaranteed fairness or DDoS immunity. A memory-safe
application still relies on cryptographic/OS dependencies. Tests and internal
reviews are evidence about specific builds and cases, not a complete proof.

- [IANA protocol numbers](https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml)
- [NIST FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST SP 800-227, KEM recommendations](https://csrc.nist.gov/pubs/sp/800/227/final)
- [RFC 5116, authenticated encryption](https://www.rfc-editor.org/rfc/rfc5116.html)
- [RFC 5869, HKDF](https://www.rfc-editor.org/rfc/rfc5869.html)
- [RFC 8446, TLS 1.3, security analysis and key separation](https://www.rfc-editor.org/rfc/rfc8446.html)
- [RFC 9001, authenticated-encryption usage limits](https://www.rfc-editor.org/rfc/rfc9001.html#section-6.6)
- [RFC 8085, UDP application guidelines](https://www.rfc-editor.org/rfc/rfc8085.html)
- [RFC 6298, retransmission timers](https://www.rfc-editor.org/rfc/rfc6298.html)
- [RFC 5681, congestion control](https://www.rfc-editor.org/rfc/rfc5681.html)
- [RFC 4303, authenticated anti-replay windows](https://www.rfc-editor.org/rfc/rfc4303.html)
