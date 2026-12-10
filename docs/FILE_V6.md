# QLF6: receiver-granted, resumable file transfer over QLS6

This is the byte and lifecycle contract for the independent Python and Rust
implementations. It leaves QLF5, QLC5, QSH6, and QLS6 encodings unchanged. Integers
are unsigned, big endian unless a bitmap is explicitly described otherwise.
The initial QLF6 profile has one active 8 MiB window, 64 KiB shards, four logical
lanes, and one aggregate QLS6 congestion controller. It never creates a separate
congestion window for a lane.

## Geometry and limits

- `BLOCK_SIZE = 8388608`; `SHARD_SIZE = 65536`; at most 128 shards in the active window.
- Total file size is at most `2**63-1`, additionally bounded by local policy.
- Shard index in leases is window-relative, 0..127. The global index is
  `base/65536 + index`; shard offset is `base + index*65536`.
- The final shard/window has its exact positive remaining length. An empty file
  has zero shards and no data windows.
- Four total assignments per shard: initial assignment plus at most three retries.
- At most four unsuccessful data associations per active window. Normal rotation
  at a committed window boundary does not consume this failure allowance.
- Rotate to a fresh authenticated QLS6 association after 32 committed windows
  (256 MiB), or sooner at a committed boundary when either direction approaches
  524288 reliable records. Traffic keys are never persisted or resumed.
- Four lane streams and one control stream are retained for an association;
  streams are not opened per shard. A retired lane is not reused in that association.
- Control frame body limit is 8192 bytes. Data frame body limit is 66389 bytes.
  Receive framing retains only one bounded incomplete frame per stream.
- QSH6 shard pack limit is `144 + 65536 + 16*41 = 66336` bytes. Before calling its
  decoder, check its declared logical length equals the exact expected shard
  length, context and operation ID match, and no basis is selected.

## Canonical manifest: 144 bytes

| Offset | Bytes | Value |
|---:|---:|---|
|0|4|`QLF6`|
|4|1|1|
|5|1|flags, zero in this profile|
|6|2|reserved zero|
|8|16|operation ID|
|24|8|total logical file size|
|32|4|8388608|
|36|4|65536|
|40|32|conventional SHA-256 of complete file|
|72|32|SRP/3 Merkle manifest root|
|104|8|basis size, zero|
|112|32|basis digest, all zero|

The public Manifest retains QLF5-compatible field names `operation_id`, `size`,
`digest`, `basis_size`, `basis_digest`, `flags`, adding `merkle_root`. JSON uses
lowercase hexadecimal for byte fields. A missing/different Merkle root is an
error, never a reason to fall back to QLF5 after transfer begins.

Source preparation reads the actual retained source descriptor, applies the
quota before hashing, and computes conventional SHA-256 and Merkle in bounded
reads. It verifies the source stamp before and after hashing and each later read.
The default operation ID is the first16 bytes of SHA-256 of
`b"QLF6/operation\0" || sender_pin_sha256 || receiver_pin_sha256 || size:u64 || digest || merkle_root`.
QLCP additionally binds its validated destination path, as with QLF5.

Merkle follows the shared transfer-policy contract exactly: shard hash is plain
SHA-256 of its logical bytes; leaf is SHA-256(`0x00 || index:u64 || shard_hash`);
parent is SHA-256(`0x01 || left || right`), duplicating an odd node at each level;
empty tree is SHA-256(`0x02`). Final root is SHA-256 of
`b"SRP/3 merkle manifest\0" || total:u64 || shard_size:u64 || shard_count:u64 || tree_root`.
Source and receiver use an O(log N) accumulator; no whole-file list of hashes or
payload is retained. Restart rebuilds the accumulator from revalidated disk bytes.

## Carrier, roles and framing

QLF6 runs as an explicitly identified application of an ordinary, pinned QLS6
data association. QLS6's existing authenticated service and lane exporter remain
unchanged; the first application START binds the exact QLF6 manifest. The socket
is separate from the persistent QL tools control association. The file sender
always calls QLS6 `connect`; the file receiver always calls QLS6 `accept`, also
for a QLCP pull. The existing QLCP token rendezvous selects the UDP endpoint first.

The sender opens stream1 with INTERACTIVE priority and streams3,5,7,9 with BULK
priority. Lane numbers0,1,2,3 map to those streams. Streams are bidirectional.
No Direct messages or additional application streams are valid for this profile.
The receiver rejects any other stream priority. FIN on any profile stream is a
terminal violation; it cannot establish quiescence or request reassociation.
Actual control RESET or association loss can enter bounded failure recovery.
Every frame is `body_length:u32 || kind:u8 || payload`; body_length includes kind,
excludes the four-byte length, and is positive. Check the length before allocation.
Stream1 carries controls; lane streams carry only DATA from sender to receiver.

### Control frames

All listed reserved bytes are zero, all lengths exact, unknown kinds invalid.

|Kind|Name|Payload after kind|
|---:|---|---|
|1|START|manifest[144], literal:u8 (0/1), lanes:u8=4, reserved:u16=0|
|2|STATUS|base:u64, prefix_sha256[32], count:u16, bitmap[16], `popcount(bitmap)` shard hashes[32] in increasing index order|
|3|RESUME|base:u64|
|4|GRANT|base:u64, lane:u8, depth:u8 (1..8), count:u16, count entries `(index:u16,attempt:u8,reserved:u8=0)`|
|5|VERIFIED|base:u64, lane:u8, attempt:u8, index:u16, shard_hash[32]|
|6|WINDOW|new_base:u64, prefix_sha256[32], rotate:u8 (0/1), reserved[7]=0|
|7|NEXT|base:u64|
|8|ROTATE|phase:u8; 0=request, 1=acknowledgment|
|9|COMMIT|file_sha256[32], merkle_root[32]|
|10|RECEIPT|manifest[144], verified_shards:u64, reassigned_shards:u64, recovered_lanes:u64, encoded_size:u64|
|11|ERROR|code:u16, UTF-8 text of at most240 bytes|
|12|CANCEL_LANE|lane:u8, reason:u8|
|13|QUIESCED|lane:u8|

STATUS describes only the active window starting at durable prefix `base`.
`base` is a block boundary or exactly total size; count is the exact remaining
window shard count, at most128. Bitmap bit i is LSB-first in byte i/8. Bits at or
above count are zero. Prefix digest is SHA-256 of bytes before base. Sender
independently checks the prefix and every advertised shard hash against its
retained source before RESUME. Verified shards must never be leased again.

The receiver sends STATUS after validating START and recovering its store. Only
after RESUME may it issue GRANTs. Sender validates every lease's geometry, lane,
attempt and exclusive ownership before reading or enqueueing data. A grant's
depth bounds the sender's producer burst, not transport congestion. GRANT count
is at most128 and total live assignments is at most128.

STATUS/RESUME occurs exactly once per new association. If STATUS already names
the complete file size (including an empty file or committed reaffirmation),
the sender queues RESUME followed immediately by COMMIT. On that RESUME the
receiver enters COMMIT-ready state without emitting WINDOW. A normal final
window completed by DATA still emits WINDOW before the sender sends COMMIT.

### DATA frame: kind32

Payload is `base:u64 || index:u16 || lane:u8 || attempt:u8 || logical_length:u32 ||
shard_sha256[32] || pack_length:u32 || QSH6_pack[pack_length]`.
Its body length is exactly `53 + pack_length`. The pack uses context
SHA-256(`b"QLF6/shard\0" || canonical_manifest || global_index:u64`) and the file
operation ID. No basis is allowed. Sender uses existing QSH6 with `compress=True`;
literal mode selects QSH6's fixed RAW profile and disables references/compression.
There is no extra raw encoding variant. Decoder checks the exact expected
logical size, inner operation/context, digest and lease before any journal write.

## Scheduling, lane failure and reassociation

Use the shared AdaptiveLaneWindow and LeaseScheduler policies. The receiver
chooses bounded batch/depth using verified-byte timings and QLS6 RTT if available;
RTT zero is the defined fallback. Its grants remain under aggregate QLS6 queue,
flow-credit, congestion and pacing limits. The source drains granted work fairly
across live lanes with at most one unqueued encoded shard per lane. Queue-full
is backpressure, not a reason to allocate another unbounded queue.

Either endpoint may send CANCEL_LANE. Receiver calls `begin_failure` and issues
no new grants to that lane. Sender stops its lane producer, discards unqueued
work, calls QLS6 `reset_stream` on the sending half, and sends QUIESCED only after
no producer can read/write/enqueue for that lane. A receiver reclaims unfinished
leases only after BOTH the matching StreamReset event and QUIESCED have arrived;
then `worker_unwound` retires the lane and its assignments are eligible on other
live lanes. Valid completions during draining may still be verified. Stale
attempts, duplicate completed leases and data from retired lanes never rewrite
verified bytes. This implementation uses one serialized owner, so clearing its
producer state and completing the reset establishes local quiescence.
The sender retains bounded tombstones of actual dispatched leases and their
hashes while a retired lane's valid VERIFIED can cross cancellation; a late
completion must match that exact lease, including an attempt in 1..4. A shard
that was only granted or never granted cannot be completed by such a message.
Each endpoint accepts at most one inbound CANCEL_LANE per lane; one cancellation
in each direction may cross. QUIESCED is accepted once for an actually draining
lane. Repeated controls do not extend an otherwise stalled phase indefinitely.
A GRANT already issued by the receiver may also cross sender cancellation. The
sender still validates its geometry, exclusive ownership and increasing attempt,
and records the attempt, but never restarts or queues work for the retired lane.
The receiver releases that unfinished assignment only after reset and quiescence.

If control/association fails or all lanes retire, release the entire old QLS6
owner before reacquiring a carrier/accepting new data. Preserve verified window
state and in-memory attempts. Reconstruct the scheduler with `restore_verified`
and `restore_attempts` before any new grant. Old session ciphertext cannot enter
the new owner's store. Four total assignments and four failed associations per
window bound automatic repair; an explicit later invocation may retry from
independently revalidated durable state. Hash/manifest/path/policy violations
are terminal, not automatic retries with weaker settings.
When all four lanes have supplied reset and quiescence, the receiver makes a
bounded graceful close attempt before release, promptly signaling the sender to
reassociate. While lanes are still draining it continues polling for quiescence
under the existing phase/overall deadline.

On window completion, receiver advances its durable prefix and sends WINDOW.
Sender checks the new prefix digest. For more work it sends NEXT, or performs
ROTATE if requested. Within the same association, NEXT immediately enables
GRANTs for the new empty window: neither endpoint exchanges STATUS/RESUME again.
The sender resets its window bitmap and attempt ledger before sending NEXT.
NEXT is invalid when the durable prefix equals total size; only COMMIT is valid
then. ROTATE0 is acknowledged by ROTATE1; then sender gracefully
closes QLS6 and both release it. Receiver retains the closed ACK cache for at most
500ms before accepting the next association. An unexpected close instead enters
the bounded failure/reconciliation path. Partial-window reassociation is allowed
only on failure, and starts with STATUS, not a new blind write.

When prefix equals total, sender sends COMMIT. Receiver verifies both complete
hashes and performs durable no-replace publication before RECEIPT. A sender
accepts only a RECEIPT matching the complete manifest and exact shard count.
Best-effort closing, logging or descriptor cleanup cannot replace that verified
receipt. A receiver already committed may return its receipt after bounded final
delivery/close reconciliation. Its final delivery deadline is fixed once at
commit, at most three seconds, and later controls cannot refresh it. Any delivery
or cleanup error after durable commitment preserves the local receipt. Lost
receipts use fresh STATUS/RESUME/COMMIT affirmation.

RECEIPT counters cover the current receiver invocation, accumulated across its
automatic reassociations and normal rotations. `encoded_size` sums complete
QSH6 pack bytes newly accepted and verified by that invocation, excluding
rejected/incomplete/duplicate data and transport overhead. A fresh invocation
affirming a committed file therefore reports zero encoded bytes. Reassigned
shards count unfinished leases released after quiescence; recovered lanes count
retired failed lanes. Verified shards is always the total final file shard count.
Reject a final receipt with reassigned_shards greater than three times the total
shard count, recovered_lanes greater than `16*(ceil(total/8388608)+1)`, or encoded
size greater than `total + 800*shard_count`. These conservative bounds admit the
specified recovery/encoding policy and prevent unbounded diagnostic claims.

## Durable state and crash order

State is a private, locked directory on the publication filesystem. QLCP uses a
separate QLF6 state namespace. Low-level explicit state directories must also
reject cross-profile use: legacy Store refuses `qlf6.marker`; a QLF6-owned Store
refuses a legacy checkpoint without that marker. All existing anchored-path,
owner, no-symlink, no-replace and cleanup-preserves-receipt rules apply.

Reuse QLC5 checkpoint and stage bindings for the ordered durable prefix. The
embedded legacy manifest has the same operation ID, size and conventional hash,
with no basis. The QLF6 marker provides the additional immutable profile/Merkle
binding. Its filename is `qlf6.marker`, encoding exactly544 bytes:

|Offset|Bytes|Value|
|---:|---:|---|
|0|4|`QFC6`|
|4|1|1|
|5|3|zero|
|8|144|canonical QLF6 manifest|
|152|32|sender public-pin SHA-256|
|184|32|receiver public-pin SHA-256|
|216|8|output parent device|
|224|8|output parent inode|
|232|2|raw output leaf length1..255|
|234|255|raw leaf, then zero padding|
|489|23|zero|
|512|32|SHA-256 of bytes0..511|

Write/fsync this marker, publish without replacement, and fsync its directory
BEFORE the initial legacy BEGIN checkpoint can become durable. Existing markers
must match manifest, ordered pins and anchored output exactly. Marker-only crash
state can create/reconcile the empty BEGIN after validating all bindings. This
means a fully published, single-link marker. A crash between a marker's temporary
hardlink publication and temporary-name cleanup can instead fail closed on its
extra link; no BEGIN or acknowledged shard can precede successful marker cleanup.

The active window journal is `qlf6.window`, exactly4180 bytes:

|Offset|Bytes|Value|
|---:|---:|---|
|0|4|`QLW6`|
|4|1|1|
|5|3|zero|
|8|8|window base offset|
|16|8|stage device|
|24|8|stage inode|
|32|2|exact window shard count0..128|
|34|2|zero|
|36|16|verified bitmap, LSB-first|
|52|4096|128 SHA-256 entries; unset/out-of-range entries all zero|
|4148|32|SHA-256 of bytes0..4147|

For each accepted shard or bounded batch: validate lease/recipe/hash, pwrite its
exact range into the stage, fsync(stage), atomically replace+fsync the window
journal, fsync(state directory), THEN emit VERIFIED. No bitmap bit is promised
before these barriers. An error taints the owner until reopen.

On reopen, legacy `_load` validates the prefix but QLF6 MUST NOT invoke legacy
STATUS tail truncation. Load/validate the QLF6 journal first, rehash every set
shard from its actual stage range, clear any corrupt/missing shard in a new
durable journal, and retain independently verified shards. Rebuild the global
Merkle accumulator by streaming the durable prefix. An absent journal means
no tail shard was acknowledged; only then may unjournaled tail be discarded.
Malformed/binding-invalid journals fail closed without truncating their stage.
If the revalidated active window is already complete, durably advance its prefix
before sending STATUS; advertise the resulting prefix hash and never issue new
grants for that completed window.

After all window bits are verified, hash the already-written contiguous extent
into the prefix, fsync(stage), atomically advance/fsync the existing QLC5 prefix
checkpoint, then reset the window journal. Do not encode/rewrite a full ordinary
QLF5 DATA request. If a crash occurs after prefix advance but before journal reset,
an old journal is accepted only when its exact window end equals the new prefix;
the revalidated prefix checkpoint is authoritative and the journal can be reset.
An ahead-of-prefix journal or larger unbound tail is an error. Final conventional
hash and independently accumulated Merkle must both match before legacy COMMIT
performs its unchanged no-replace publication and directory fsync barriers.

## Adapter APIs

Python `quantum_leap.file_v6`: Manifest fields above; PreparedSource exposes
`fd`, `stamp`, `manifest`, `budget`, `_check_live()`, `close()` and context manager;
`prepare_source(path,identity,peer,timeout=600,*,operation_id=None,literal_only=False,
transfer_timeout=None,cancel=None,maximum=MAX_FILE_SIZE)`; Store accepts the same
output/state/identity/peer/maximum/timeouts/expected_manifest/cancel arguments as
QLF5, including AnchoredPath, and exposes `manifest`, `offset`, `_destination()`.
`send_file_on(sock,addr,identity,peer,source,*,progress=None,metrics=None)` and
`receive_file_on(sock,identity,peer,store,*,progress=None,metrics=None)` return a
receipt with QLF5 fields plus `profile="qlf6"`, `merkle_root`, `verified_shards`,
`reassigned_shards`, `recovered_lanes`, `resumed_bytes`. The local `resumed_from`
field is the first STATUS durable prefix; `resumed_bytes` adds the logical lengths
of its independently revalidated current-window shards. Neither resume field is
an extra RECEIPT wire field. Progress remains durable PREFIX offset.
Optional diagnostic metrics contains verified_shards, reassigned_shards,
recovered_lanes, active_lanes, encoded_size, durable_prefix. Diagnostic exceptions
must not change transfer outcomes.
Source-side updates on STATUS, VERIFIED, WINDOW and retirement include only
verified_shards, durable_prefix and active_lanes. Encoded bytes and reassignment
or recovery counters are receiver facts and appear in source metrics only after
the exact final RECEIPT has been validated.

Rust `file_v6` exposes analogous Manifest/PreparedSource/Store/FileReceipt,
prepare_source/send_file_on/receive_file_on APIs patterned after file_transfer.rs.
The low-level send/receive CLI modes use explicit QLF6 profile selection. Exact
wire and checkpoint vectors must pass in both languages, and real socket tests
must cover both cross-language directions, restart, corruption, lane reset,
immutable retry, bounded rotation and receipt preservation.
