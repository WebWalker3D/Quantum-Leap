# Quantum Leap V4: implementation contract

Status: implemented experimental profile, 9 December 2026. This document is the
binding V4 contract. Validation and disposition records distinguish completed
checks from open assurance and deployment work. QLP4 remains experimental and has not received an external audit.

## 1. Compatibility and security foundation

Sections 2 through 6 of the [V3 wire specification](PROTOCOL_V3.md) are the
normative base for the retained envelope and field encodings, cookie and
admission rules, handshake transcript and proofs, key schedule, record
protection and message delivery rules. This V4 contract takes precedence
wherever it changes that base. In every inherited domain-separation string,
replace the ASCII prefix `QLP3/` with `QLP4/`, retaining the suffix and any
terminating zero byte. Every header used in a transcript or as AEAD associated
data uses the V4 magic, version, suite, type and session ID.

V4 uses magic `QLP4`, version byte 4, suite byte 1 and software version 0.4.0.
There is no V3, suite or carrier fallback. The default message service is
`quantum-leap/file/v4`. The separately reserved object service is
`quantum-leap/object/v4`; ordinary message APIs and CLI commands reject this
label. Object APIs select it internally after installing the object validator.

Retain V3's ML-KEM-768 ephemeral key establishment, ML-DSA-65 mutual pinned
authentication, AES-256-GCM, SHA-384 HKDF/Finished, role/identity/service/carrier
binding, proof and admission budgets, callback contract, exact ciphertext retries,
delivery uncertainty and no automatic new session after a DATA dispatch.
Retain V3's 2^20 fresh records per direction and lifetime 1024 failed-tag budget.
Changing networking does not confer a security proof on this construction.

## 2. Small records and bounded datagrams

The common header remains 23 bytes. Canonical handshake pieces and DATA payload
pieces are 400 bytes. CLIENT/SERVER/AUTH bodies remain 1289/4477/3373 bytes, so
collectors require 4/12/9 slots and use a mask wide enough for all slots. Maximum
ordinary datagram length remains 1200 bytes. A full DATA record is 472 bytes;
largest INIT is 464; full SERVER/AUTH fragment is 424. Responses are standalone.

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

## 3. Message geometry, acknowledgments and receiver credit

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

## 4. Replay and key retention

Replay window is 2048 record positions and epochs contain 4096 fresh records.
Keep current receive root/material, one speculative next root/material, and only
previous material while that epoch intersects the replay window. Remove previous
material after an authenticated highest offset in the new epoch reaches 2047.
Accept an unseen position 2047 behind; reject distance 2048 before AEAD. Failed
tags never advance the high-water mark or commit a speculative epoch. A 2048-bit
circular bitmap has constant bounded storage. No incoming skip beyond the next
epoch may drive unbounded key derivation. Exact retransmissions consume no nonce.

The sender's positional bound ensures a valid outstanding DATA is at most 2047
behind. ACK sequences advance with uniquely saved cells, and unreported receiver
progress cannot exceed the same positional aperture. This profile adds no other
sequence-consuming client controls during DATA. Future multiplexing/probes need
new analysis rather than silently sharing this numbering rule.

## 5. Congestion and recovery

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

## 6. Carriers and addresses

Carrier IDs: 1=UDP4, 2=raw4/253, 3=raw4/254, 4=UDP6, 5=raw6/253, 6=raw6/254.
Choose explicitly; no fallback or family translation. IPv6 sockets are v6-only.
Cookies bind the carrier and canonical IP bytes (4 or 16), port, SID and timestamp.
Per-source admission uses the same canonical address. Reject multicast,
unspecified peers, IPv4-mapped IPv6, link-local IPv6 and nonzero scope/flowinfo.
IPv4 retains V3 address exclusions; only an initiating wildcard bind is allowed.
Raw peers use port zero. Linux raw IPv6 reads payload plus source sockaddr, unlike
raw IPv4's received IP header. Kernel reassembly remains outside application bounds.
Actual raw4/raw6 tests require privilege; skips are not passing path evidence.

## 7. Shard Rush–inspired object profile

This is an independent Rust/Python implementation inspired by Shard Rush SRP/2
at ebb03c16f5f191372a97f8a19fe47e68e9613cb1; it does not embed its TCP/TLS lanes,
fallbacks, C++ code or published performance claims. CPAL attribution is preserved.

Object transfer is opt-in via separate send-object/receive-object commands and
reserved service. Logical file bound is 64 MiB; shard size is 65536, count is
ceil(size/shard size), zero for empty. At most 1024 descriptors. Input and optional
basis are read once into bounded local snapshots, so the transmitted object is
the byte sequence read. A local snapshot/same-owner trust assumption remains.

Canonical pack header (112 bytes): magic `QLO4` (4), format=1 (u8), flags (u8,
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
business effects. Partial-transfer resume, remote basis negotiation and automatic
retry after an unconfirmed result are excluded from this profile.

## 8. Publication durability

File publication retains trusted local parents, descriptor-anchored private stage,
file-data fsync and no-replace hardlink. It additionally fsyncs the destination
directory before reporting success to the callback. If the link succeeds but
directory sync fails, preserve the visible file and report explicitly that
publication is visible but durability unconfirmed; issue no acceptance receipt.
Never remove or overwrite another publication as recovery. Successful directory
sync does not prove hardware honesty, remote filesystem semantics or exactly-once
external effects. Cleanup after a confirmed durable link cannot reverse success.

## 9. Required evidence and retained limits

Required: independent language fixtures; full-width credit/replay/epoch tests;
exact repair/receipt tests; finite-queue bandwidth/jitter/loss relay; mid-transfer
large-datagram black hole; actual UDP6; capable-host raw4/raw6; object reconstruction
and changed-basis failures; publication durability failures; installed packaging;
fuzz campaigns and broad code review. Compare V3 and V4 under identical emulation,
with repeated raw trials, separate encrypted and useful bytes, failures included.
Two QL flows test contention only; TCP/QUIC fairness requires an actual comparator.

Unchanged Internet routers require IP and permitted carriers; this cannot replace
Internet routing or remove physical packets. There is no validated PMTU search,
Ethernet carrier, NAT traversal, migration, multipath, arbitrary-service gateway,
general concurrent message channels, compression, 0-RTT or partial object resume.
Pin rotation/revocation/recovery remain explicit provisioning operations. External
construction audit, formal modeling, sustained independent fuzzing, key-erasure
and side-channel assurance cannot be substituted by implementation claims.
