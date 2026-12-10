# QLF7: SRP/4 progressive file delivery

QLF7 is the file/range application introduced in Quantum Leap **6.2.1**. It
adapts SRP/4 progressive source, verified-reader, sparse-cache and sealing
mechanisms over the existing **QLS6** session. It does not change QLP5, QLS6,
QSH6, QLF5 or QLF6. Its Rust and Python implementations share exact vectors,
wire framing and portable checkpoint layouts.

The pinned upstream reference is
[Shard Rush `d23a33863cab588e499d55cd8fd9652321daba4f`](https://github.com/WebWalker3D/Shard-Rush/tree/d23a33863cab588e499d55cd8fd9652321daba4f).
The chunk/Merkle construction is exact SRP/4. Application framing is QL-specific;
native SRP/4 TCP/TLS or KAIRO/1 endpoints are not wire-compatible with QLF7.

## Selection and roles

QLCP negotiates the highest mutually advertised file profile, in order QLF7,
QLF6, QLF5. `QLCP --protocol 7` requires QLF7. The low-level Rust and Python
`send-file`/`receive-file` commands use explicit `--protocol 7`; their default
remains QLF5 for existing scripts. `read-file` directly selects QLF7.

The source initiates the pinned QLS6 association and the receiver accepts it.
The source opens stream 1 at INTERACTIVE priority for bidirectional controls
and stream 3 at BULK priority for block responses. Other streams, wrong
priorities, Direct messages, premature FIN and wrong-direction data are errors.
One active owner drives the carrier. All work shares QLS6's congestion
controller, pacing, reliability and authenticated record limits.

QLCP first authorizes the exact manifest on its separate tools control
connection. The data OFFER must equal it. There is no profile downgrade after
a transfer starts. State namespaces are separate; legacy stores reject QLF7
markers instead of interpreting them as an old checkpoint.

## Geometry and bounded resources

| Limit | QLF7 value |
|---|---:|
| Minimum block | 65,536 bytes |
| Maximum block | 67,108,864 bytes |
| Maximum block count | 1,048,576 |
| Maximum logical file size | 64 TiB |
| Default receiver quota | 1 TiB |
| Maximum `read_at` result | 8 MiB |
| Outstanding demands | At most 4 |
| Requested literal work | At most 8 MiB, except one larger block alone |
| Control frame body | At most 1,024 bytes |
| Largest data frame body | Block size + 65 bytes, further constrained by the pending request |

The canonical block size is the smallest power of two between the minimum and
maximum that keeps `ceil(size / block_size)` within the count limit. Empty files
use the minimum block size and count zero. Hash helper functions accept the
upstream vector's 4096-byte geometry; the transport manifest does not.

Catalogues use packed digests/bitmaps rather than one unbounded heap object per
block. Sparse hint storage is at most 64 MiB. A bounded range may cover two
large backing blocks; each block is verified in full and fetched within the
same admission limits. These logical bounds are not evidence of tested 64 TiB
or 1 TiB transfers. Storage capacity and phase/overall deadlines still apply.

## Initial manifest and source generation

All integers below are unsigned, big endian. All reserved bytes must be zero.
The manifest is exactly 72 bytes:

```text
"QLF7" | version:u8=1 | flags:u8=0 | reserved:u16=0 |
operation_id[16] | size:u64 | block_size:u32 | count:u32 | generation[32]
```

The tools JSON has exactly `operation_id`, `generation`, `size`, `block_size`
and `count`, with exact-length lowercase hex for binary values. It has no
placeholder whole-file digest, basis digest or initial Merkle root.

Source preparation opens and checks the regular file, then reads metadata only.
The generation is SHA-256 of:

```text
"QLF7/generation\0" | source_pin[32] | dev:u64 | ino:u64 | size:u64 |
mtime_seconds:u64 | mtime_nanos:u64 | ctime_seconds:u64 | ctime_nanos:u64 |
block_size:u64
```

Unrepresentable or negative source timestamps are rejected. The default
operation identifier is the first 16 bytes of SHA-256 of:

```text
"QLF7/operation\0" | sender_pin[32] | receiver_pin[32] |
generation[32] | size:u64 | block_size:u64
```

QLCP additionally retains its destination path binding. The open source's
identity and metadata are checked before/after reads, before replies, at final
sealing and at reassociation. An observed identity or metadata change terminates
the operation. The same buffer is hashed and sent, and any later descriptor for
the same block and generation must match the previous descriptor.

The source must remain quiescent for the operation, or be supplied from an
externally created filesystem snapshot. Stat-only preparation does not freeze
the file. Rapid same-size writes can share filesystem timestamps, so metadata
checks alone cannot detect every concurrent mutation. Final sealing still
rereads and checks every previously emitted descriptor; a changed described
block prevents a valid seal even when its metadata appears unchanged.

## Verification and trust

A partial read authenticates content supplied by the pinned source for this
generation. A generation is an origin-authorized metadata snapshot, **not an
independently approved whole-file content hash**. The receiver does not have a
precommitted whole-file Merkle root while reading early ranges. QLF7 does not
provide Merkle inclusion proofs or authorize blocks from unrelated peers.

The source's final sequential scan checks every previously emitted block hash
and computes ordinary SHA-256 plus the SRP/4 seal. The receiver independently
verifies both over staged bytes before complete-file publication. No initial
prehash is required, but final full-file verification remains required.

Saved hints are checksummed local cache metadata, not authentication by
themselves. A requested cached block must be read, hashed, and matched against
the current source's authenticated descriptor. Malformed/torn hints are
unavailable; damaged partial blocks are refetched. An already committed
output whose data changed fails closed rather than being repaired in place.
The owner-only state and trusted local filesystem are the local security
boundary. A privileged or same-UID attacker is not excluded by checksums.

## Exact SRP/4 hashes

The trailing NUL in each domain string is included:

```text
chunk = SHA256("SRP/4 chunk\0" | length:u64 | bytes)
leaf  = SHA256("SRP/4 leaf\0" | index:u64 | offset:u64 | length:u64 | chunk)
node  = SHA256("SRP/4 node\0" | left[32] | right[32])
empty = SHA256("SRP/4 empty\0")
seal  = SHA256("SRP/4 merkle seal\0" | size:u64 | block_size:u64 | count:u64 | root[32])
```

Duplicate an odd final child at each tree level. Ordinary file SHA-256 remains
a separate value. `chunk("abc")` is
`e9174d6e752b30201e6794b99a35f640aae3adf4f90e5375c34b06f5af4cb5c6`.
The independent fixture in [file7.txt](vectors/file7.txt) includes the pinned
upstream 8195-byte, three-leaf case and an additional five-leaf QLF7 case.
`tools/check_file7_vectors.py` checks the fixture without importing the
production file-profile implementation.

## Application messages

A frame is `body_length:u32 | kind:u8 | payload`. The body length includes the
kind byte. Limits and pending request geometry are checked before accepting
payload; unknown kinds, wrong directions, lengths and reserved bits fail closed.

| Kind | Name | Exact payload |
|---:|---|---|
| 1 | OFFER | Manifest, 72 bytes |
| 2 | DEMAND | request:u64, index:u64, have:u8, zero[7], digest[32] |
| 3 | BLOCK | request:u64, index:u64, offset:u64, length:u32, reused:u8, zero[3], digest[32], literal bytes unless reused |
| 4 | VERIFIED | request:u64, index:u64 |
| 5 | SEAL_REQUEST | Empty |
| 6 | SEAL | whole_sha256[32], srp4_seal[32] |
| 7 | RECEIPT | operation[16], whole_sha256[32], seal[32], size:u64, verified_blocks:u64, reused_bytes:u64, encoded_size:u64 |
| 8 | ROTATE | Empty |
| 9 | ROTATE_ACK | Empty |
| 10 | CLOSE_READER | Empty |
| 11 | CLOSE_ACK | Empty |
| 12 | ERROR | code:u16, UTF-8 message of at most 240 bytes |

BLOCK uses the data stream; all other messages use the control stream. Request
IDs start at one and increase within each association. A DEMAND with `have=0`
requires a zero digest. With `have=1`, the receiver retains actual rehashed
local bytes. A source hash match permits a descriptor-only reused BLOCK;
otherwise the source returns the descriptor and the exact literal block in one
response. `--literal` disables this cache elision. QLF7 has no QSH6 compression,
external basis selection, ZERO/REPEAT recipes or compression dictionary.

The sender retains each request until VERIFIED. The receiver checks request,
index, offset, exact length, immutable digest and data hash, then makes the block
durable before sending VERIFIED. Unsolicited, duplicate or mismatched replies
are fatal. Transport credit and packet ACKs are not durable verification.

SEAL_REQUEST is valid only after all blocks have been requested and verified
and no work remains outstanding. RECEIPT must match the manifest, both final
hashes and exact bounded accounting. After accepting a RECEIPT, the source
closes QLS6; there is no extra application receipt ACK. CLOSE_ACK responds only
to CLOSE_READER and cannot be substituted for a full-file receipt.

## Reader, completion and publication

Python `file_v7.VerifiedReader` and Rust `file_v7::VerifiedReader` support:

| Operation | Result |
|---|---|
| `read_at(offset, length)` | Return only bytes covered by fully verified blocks; result bounded to 8 MiB |
| `complete()` | Fetch remaining blocks and verify whole-file SHA-256/SRP/4 seal; do not publish |
| `publish()` | Complete verification and explicitly publish the reserved whole-file target |
| `close()` | Drain a permitted reader close, preserving partial cache; do not fabricate publication |

`read-file --output TARGET --state-dir CACHE --offset N --length N` exposes the
reader in both CLIs. Optional `--range-output` writes a separate no-replace
slice. `--complete` seals the whole cache without publishing TARGET. A normal
bulk `send-file` treats early reader closure as incomplete. `send-file --reader`
permits a distinct partial-serving result, even when a reader completed local
verification but did not publish.

An application must request verified ranges through the reader. Reading holes
directly from the staging pathname or mapping it as a finished model bypasses
the contract. expXa/GGUF paging and production model streaming require separate
loader integration.

## Portable sparse checkpoint

State is private, locked, same-filesystem, symlink-resistant and bound to the
opened destination parent and staged inode. Reserved names are `qlf7.marker`,
`qlf7.stage`, `qlf7.hints`, `qlf7.seal` and the state lock. The stage and state
directory are synced before the first marker is made durable.

After taking the lock, reopen may clean at most 64 abandoned metadata temporary
files named `qlf7.marker.new-<32 lowercase hex>`,
`qlf7.seal.new-<32 lowercase hex>` or `qlf7.new-<32 lowercase hex>`. Marker/generic
temporaries are limited to 512 bytes, seal temporaries to 160 bytes. Every
candidate must be private, owner-controlled, regular, no-follow and single-link;
all candidates are checked before any cleanup. The sole two-link exception is
Rust's initial marker link window: exact same canonical marker inode, no output
or seal, and private empty stage/hints. Cleanup syncs the state directory and
never adopts temporary content as authoritative metadata. Other names, unsafe
inodes and oversized/excess candidates fail closed.

The marker is 512 bytes:

```text
"QFC7" | version:u8=1 | zero[3] | manifest[72] |
sender_pin[32] | receiver_pin[32] |
parent_dev:u64 | parent_ino:u64 | stage_dev:u64 | stage_ino:u64 |
leaf_length:u16 | leaf[255] zero-padded | zero[47] | SHA256(previous 480 bytes)
```

Hint `i` occupies exactly 64 bytes at `i * 64`:

```text
chunk_digest[32] |
SHA256("QLF7/hint\0" | manifest[72] | index:u64 | chunk_digest[32])
```

Opening the store does not scan payload or all hint records. Accepting a block
orders staging write/fsync, hint write/fsync, then VERIFIED. A failed write or
sync taints the active store until it is reopened. Hints can recover from torn
records; malformed authenticated metadata and binding failures cannot.

The seal is 160 bytes:

```text
"QFS7" | version:u8=1 | phase:u8 | zero[2] | operation[16] |
generation[32] | whole_sha256[32] | merkle_seal[32] | size:u64 |
SHA256(previous 128 bytes)
```

Phase 1 is SEALED; phase 2 is COMMITTED. Publication orders full content checks,
atomic durable SEALED metadata, stage fsync, no-replace link, output-directory
fsync, atomic durable COMMITTED metadata, then receipt. An interrupted link
operation is reconciled only through the same bound inode and full content
checks. An unrelated existing destination is never replaced.

Failure after a visible/durable publication must preserve the file and report
uncertainty where remote confirmation is missing. Explicitly repeating the same
operation reconciles state. A timeout is not evidence that publication failed.

## Associations, deadlines and counters

At drained batch boundaries, rotate after 256 MiB of logical block responses
or 524,288 records in either session direction. ROTATE/ROTATE_ACK is followed
by draining and closing the old owner, a fresh pinned handshake and an identical
OFFER on the same carrier. No cipher keys/counters are checkpointed. Tests may
lower the threshold to exercise this state machine; production limits remain
fixed. Unexpected association loss returns an error with retained sparse state;
an explicit later invocation performs fresh verification.

Once the source validates a drained CLOSE_READER, it may preserve the distinct
partial-serving outcome if later bounded transport-close cleanup fails. This
does not establish publication: the ordinary bulk sender still rejects that
outcome. Errors before a valid reader close remain errors.

Phase deadlines cover hashing, verification and network work. An optional
overall deadline caps the operation. Duplicate or unrelated traffic cannot
extend an expired deadline. Integrity, source mutation, framing and filesystem
errors do not cause a weaker profile or unrequested retry.

QLF7 receipts keep `operation_id`, `digest`, `size`, `offset`, `resumed_from`
and `encoded_size`, and add `profile="qlf7"`, `merkle_root`, `verified_shards`
and `resumed_bytes`. Here a verified shard is one canonical QLF7 block.

- `encoded_size` counts newly accepted literal block bytes, excluding framing,
  descriptors, retransmissions and transport overhead.
- `resumed_bytes` counts blocks rehashed and authenticated as reused during this
  invocation. Each block counts once; at completion their sum equals `size`.
- `resumed_from` is the contiguous prefix made entirely of reused blocks. A
  warm tail alone has prefix zero; a fully warm object has prefix `size`.
- `durable_prefix` is the currently verified contiguous prefix. Saved hints
  alone contribute nothing to progress or receipt counters.

Direct local Store publication recovery may classify all bytes as reused only
after a full rehash matches both hashes in its exact durable authenticated seal.
That local recovery result does not claim a fresh network exchange. A network
reader authenticates every block against the current source before its receipt.

See [6.2.1 validation](audits/V6_2_1_VALIDATION.md) for actual exercised sizes,
carriers and recovery cases, and [SECURITY.md](../SECURITY.md) for the broader
experimental-software and endpoint trust boundary.
