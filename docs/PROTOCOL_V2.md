# Quantum Leap wire protocol 2 (QLP2)

Status: experimental implementation contract, 8 December 2026. Software release
0.2.0 implements wire version 2. This is a new, internally reviewed composition,
not an independently audited authenticated key exchange or a production security
claim. Version 1 is archived in `archive/PROTOCOL_V1.md`. QLP2 is deliberately
incompatible with QLP1; there is no version, cipher or carrier fallback.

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

Raw mode sends QLP2 directly as the IP payload, without a TCP or UDP header.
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
multicast, limited-broadcast and class-E peer addresses; reject unusable source
addresses and UDP source port zero. Loopback and ordinary private IPv4 addresses
are supported. Subnet-directed broadcast requires local routing knowledge and
is outside automatic address classification.

## 2. Envelope and canonical fragments

All integers are unsigned big endian. Maximum QLP2 datagram: 1200 bytes, excluding
the carrier. The 23-byte canonical header H(type, sid) is:

| Field | Bytes | Value |
|---|---:|---|
| Magic | 4 | ASCII QLP2 |
| Version | 1 | 2 |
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
| CI in INIT | 1257 | 2 | 157 |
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
      b"QLP2/cookie\0" || carrier_id[1] || source_ipv4[4] || source_port[2]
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
| Partial INIT absolute lifetime | 2 seconds from first accepted piece |
| Pending AUTH absolute lifetime | 6 seconds from initial SERVER creation |
| AUTH collector lifetime | 2 seconds from its first accepted piece, capped by context expiry |
| Confirmed pre-DATA lifetime | 6 seconds from successful AUTH |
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
tags neither activate traffic state nor extend deadlines. After successful
AUTH decryption, check CF and the expected client signature; an invalid CF or
signature retires that context. If a verification bucket is empty, retain the
bounded complete flight for a later duplicate/retry within its hard expiry.

Do not make the whole receive loop wait for one candidate. Key contexts by the
full source endpoint and SID under the locally selected carrier. Partial INIT,
PendingAuth and confirmed pre-DATA contexts all consume slots. Once the first
authenticated DATA passes validation, select that session and discard other
candidates. An authenticated transfer is not evicted to admit an unsigned one.

## 4. Mutual post-quantum handshake

Suite 1 uses ML-KEM-768, ML-DSA-65, HKDF-SHA384, HMAC-SHA384 and AES-256-GCM with
128-bit tags. ML-DSA private identity files contain the provider's 32-byte seed;
public pins are the 1952-byte canonical public encoding. ML-KEM encapsulation
keys are 1184 bytes and ciphertexts 1088. ML-DSA signatures are 3309 bytes.
Operational key generation and KEM randomness come from the OS/provider.

After RETRY, create a fresh ephemeral ML-KEM keypair and nonce_c. CI is unsigned:

```
CI = cookie[40] || carrier_id[1] || nonce_c[32] || ephemeral_KEM_public[1184]
```

The server checks exact length, cookie equality and local carrier ID. After
admission tokens are granted, validate/import the ephemeral public key,
encapsulate once to obtain shared_secret and ct, and create fresh nonce_s:

```
SC = nonce_s[32] || ct[1088]
t0 = SHA384(H(INIT,sid) || CI || H(SERVER,sid) || SC)
Ssig = MLDSA.Sign(server_identity,
       b"QLP2/server signature\0" || t0 || SHA384(server_public))
th = SHA384(t0 || Ssig)
K(label,n) = HKDF-SHA384(IKM=shared_secret, salt=th,
                       info=b"QLP2/" || ASCII(label), length=n)
SF = HMAC-SHA384(K("server finished",48), b"QLP2/SF\0" || th)
SH = SC || Ssig || SF                           # 4477 bytes
```

The public server signature intentionally omits the expected client's pin hash.
The client MUST verify the pinned server signature before decapsulation, then
verify SF before signing or encrypting any client identity proof:

```
Csig = MLDSA.Sign(client_identity,
       b"QLP2/client signature\0" || th
       || SHA384(client_public) || SHA384(server_public))
CF = HMAC-SHA384(K("client finished",48), b"QLP2/CF\0" || th || Csig)
AUTH = AES256GCM(key=K("client authentication",32), nonce=zero[12],
       plaintext=Csig || CF, AAD=H(AUTH,sid) || th)  # 3373 bytes
final = SHA384(th || SF || AUTH)
root_c = HKDF-SHA384(shared_secret, final, b"QLP2/client traffic secret",48)
root_s = HKDF-SHA384(shared_secret, final, b"QLP2/server traffic secret",48)
```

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
material_e = HKDF-SHA384(root_e, uint64_be(e), b"QLP2/aead key and iv",36)
root_(e+1) = HKDF-SHA384(root_e, uint64_be(e+1), b"QLP2/traffic update",48)
key = material_e[0:32]
nonce = material_e[32:36] || uint64_be(seq)
AAD = H(RECORD,sid) || uint64_be(seq)
```

The global sequence starts at zero and never resets. At most 2^20 fresh records
per direction; reject any seq >= 2^20. Increment/reserve a send sequence before
dispatching encryption and never roll it back. Validate input type, length and
state first; an uncertain provider failure permanently closes sending. Retries
use exact cached bytes and do not spend a new sequence.

Accept only a sequence greater than the highest authenticated receive sequence,
in the current or immediately next epoch. Keep at most one speculative next
root/material. Authenticate the tag before committing receive root, epoch or
sequence. Wipe retired secrets where the runtime permits. Parsing, replay and
distant-epoch rejections do not spend the AEAD forgery budget. Each actual failed
record tag check spends one of a lifetime total of 1024; successes and key
updates do not reset it. Failure 1024 permanently closes that record state and
raises a terminal security-limit error. For an unselected confirmed admission
candidate, explicitly delete that closed context while preserving other contexts
and the existing budgets. For a selected transfer or initiating client, transport
filters MUST propagate the terminal error before acceptance. After acceptance,
preserve the known result as specified in section 6. Never continue using the
closed state.

Authenticated semantically invalid plaintext consumes its receive sequence and
terminates the selected session; it cannot advance delivery. Normal duplicate
DATA/ACK/receipt loss is handled through cached ciphertext comparisons before
attempting replay rejection. There is no sliding window or previous-epoch
out-of-order delivery. Receiving a new root is not compromise recovery: a
compromised update root exposes later roots. Separating derived AES material
from roots isolates only a narrower record-key exposure. Forward secrecy from
later signing-key theft assumes fresh KEM state and effective ephemeral erasure.
Python does not guarantee memory erasure.

Raw loopback sockets can also observe locally emitted records. Before AEAD
processing, ignore an exact match to the current locally cached outgoing wire
record; it is never a peer proof. Native loopback demonstrations bind the sender
to 127.0.0.2 and receiver to 127.0.0.1. Do not waive the failed-tag cap for other
reflected, corrupted or unknown records.

Supported APIs provide whole-transfer operations. Raw traffic constructors,
counters and key buffers are internal. Rust state is non-Clone and consumed on
activation. Python rejects copy, deepcopy, pickling and live-state use in a
different PID or thread; check ownership before any lock. These safeguards
prevent accidental reuse, not malicious code already controlling the process,
VM snapshots, or cloned complete process images with identical randomness.

The caller grants the whole-transfer operation exclusive access to its carrier
socket/descriptor until it returns. Do not overlap send/receive operations, use
another reader, or change socket configuration through a duplicate descriptor.
Each operation consumes datagrams and owns its deadlines, cookie key and work
budgets. Use separate carriers for concurrent operations; the API does not
multiplex independent transfers on one descriptor.

## 6. Retries, delivery and acceptance

Every flight uses at most six transmissions of identical cached bytes, with
reply waits of 250, 500, 1000, 1000, 1000, 1000 milliseconds. Cached responder
replies have the same minimum spacing and six-send cap. No unauthenticated
duplicate bypasses pacing or work limits. PROBE responses spend their token
budgets and have no persistent per-SID cache. All send operations have a finite
OS deadline and at least 1 ms packet pacing. Response-only admission sends use
a deadline at most 25 ms from now; failure drops the response rather than
terminating admission or blocking other peers beyond that bound.

The client can make at most three fresh handshake attempts under one original
overall deadline. Every fresh attempt uses a new SID, nonce and KEM keypair.
Only pre-DATA timeout/invalid-handshake exhaustion is eligible. Never start a
new session automatically after the FIRST attempted DATA send, even if the send
fails ambiguously. Retire incomplete client fragment state after two seconds.
Confirmed pre-DATA contexts remain in the bounded admission table for six
seconds; another fresh attempt can therefore proceed. Active DATA uses a
six-second authenticated-progress idle deadline capped by the overall deadline.
Only valid advancing DATA resets it, not invalid records, ACKs or duplicates.
Default CLI overall timeout is 600 seconds; operator timeouts may be shorter.
Blocking callbacks and operating-system failures are outside network deadlines.

The shared receiver can receive an unattributed delayed routing error for an
earlier admission reply. During admission and selected-session ACK/receipt
exchange, ignore only HostUnreachable, NetworkUnreachable, ConnectionRefused and
ConnectionReset notifications, continuing to the original deadlines. A failed
cached send still spends its transmission and pacing opportunity. Other fatal
errors propagate before acceptance. These notifications cannot refresh progress
or cause a fresh session. Post-acceptance errors retain the known local outcome.

Encrypted inner records:

| Kind | Byte | Remaining plaintext |
|---|---:|---|
| ESTABLISHED | 1 | empty |
| DATA | 2 | message_id[16], start[4], total[4], chunk[0..1100] |
| ACK | 3 | message_id[16], next_offset[4] |
| RECEIPT | 4 | message_id[16], total[4], SHA256(message)[32] |
| CLOSE | 5 | message_id[16], SHA256(message)[32] |

Message ID is random, total <= 8 MiB. Chunks must begin at the expected offset
and have min(1100, total-start) bytes; ID and total remain fixed. One empty DATA
represents the empty message. Completion is terminal, including empty messages.
The sender waits for the matching authenticated ACK before advancing. Final
DATA expects a matching RECEIPT, including independently computed digest.
Python accepts an immutable bytes snapshot before any hash or network activity;
mutable or unsupported objects are rejected before touching the carrier.

Before calling the application once, assemble and validate the complete message
and prepare/seal the final receipt. A receipt preparation failure prevents the
callback. Send that cached receipt only AFTER successful callback acceptance.
Callback failure propagates without a receipt. After acceptance, all linger,
close, receipt-send, security-limit and network errors preserve accepted return
status. After a verified receipt, all CLOSE construction and send errors are
best effort and preserve sender success. Linger is bounded by 5.75 seconds and
the overall deadline and can finish on matching authenticated CLOSE.

An authenticated receipt means this callback accepted these bytes in this
session. A lost receipt can leave the sender uncertain. There is no durable
cross-session deduplication or exactly-once application transaction guarantee;
applications must reconcile an unconfirmed outcome before retrying side effects.
Stop-and-wait limits throughput to roughly one chunk per RTT; max-size messages
can require minutes. This is not evidence of performance superiority over TCP
or QUIC. Congestion/window changes require a separately reviewed revision.

## 7. Filesystem contract for command-line tools

POSIX/Linux is the verified CLI platform. Read a bounded regular file from an
opened descriptor with no-follow on the final component and nonblocking open
before fstat; reject symlinks, directories, FIFOs and devices. Seed files must
have no group/other permission bits and be owned by the effective UID or root.
A root-run command therefore requires root-owned seeds. Treat parent path configuration as trusted;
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
rollback. Received output is mode 0600, seeds 0600, public pins 0644. OS default ACL inheritance can alter how umask is applied;
seed/data mode caps remain restrictive, and caller-supplied ACL policy is trusted. Log digests are local content identifiers and may reveal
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
