# QSH6: bounded in-memory Shard representation

This document defines the QSH6 format implemented independently in Rust and
Python. It represents arbitrary immutable messages or state snapshots; it does
not select files, implement a network transport, or provide durable application
deduplication. Integers are unsigned and big endian. SHA-256 is the existing
project integrity primitive. The rolling value below is only a boundary finder.

## Limits and API

Logical input and a caller-supplied immutable basis are each at most 64 MiB.
Chunks are at most 65,536 bytes, with at most 16,384 descriptors. The complete
encoded pack is at most `144 + 64*1024*1024 + 16384*41 = 67780752` bytes, below
the existing 65 MiB message limit. Receiver limits apply before large allocation
or reconstruction; every descriptor produces positive bounded output.

Rust:

```rust
encode(data: &[u8], context: &[u8; 32], operation_id: &[u8; 16],
       basis: Option<&[u8]>, literal: bool, compress: bool)
       -> std::io::Result<Vec<u8>>
decode(pack: &[u8], context: &[u8; 32], basis: Option<&[u8]>)
       -> std::io::Result<Vec<u8>>
```

Python:

```python
encode(data, context, operation_id, basis=None, *, literal=False, compress=False)
decode(pack, context, basis=None)
```

Python inputs must be immutable `bytes`; context is exactly 32 bytes and the
operation ID is exactly 16 bytes. Both Boolean options require actual Booleans.
These functions do not send data or invoke an application callback. A wrapper
must bind mode and application service in its authenticated context, supply the
expected context to decode, and accept only a fully decoded result. The caller
selects a basis authorized for that peer and application; no remote path or
private basis catalog exists. A matching digest does not confer authorization.

## Header: exactly 144 bytes

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | ASCII `QSH6` |
| 4 | 1 | Format version, exactly 1 |
| 5 | 1 | Flags: bit 0 means at least one BASIS; bit 1 means at least one RLE1; all other bits zero |
| 6 | 1 | Chunk profile: 0 for fixed RAW literal mode, 1 for content-defined encoding |
| 7 | 1 | Reserved, zero |
| 8 | 32 | Expected application/mode context |
| 40 | 16 | Caller-selected operation ID |
| 56 | 8 | Exact reconstructed logical length |
| 64 | 4 | Exact descriptor count |
| 68 | 4 | Exact body length, excluding this header |
| 72 | 32 | SHA-256 of the complete reconstructed bytes |
| 104 | 8 | Complete basis length when flag bit 0 is set; otherwise zero |
| 112 | 32 | SHA-256 of the complete basis when flag bit 0 is set; otherwise all zero |

The complete input length must equal 144 plus body length. Flags must agree
with the descriptors actually encountered. The complete supplied basis is
verified before any basis reference is resolved, including bytes that no
descriptor uses. A missing, differently sized, or differently hashed basis is
an error. An unused caller-supplied basis does not affect decoded bytes, but it
must still satisfy the local input type/size limits.

## Descriptors

The body is an ordered sequence of exactly `count` descriptors and their
immediate payloads. A descriptor begins with kind:u8, logical length:u32 and
logical chunk SHA-256[32], for a fixed 37-byte prefix.

| Kind | Value | Payload after the prefix |
|---|---:|---|
| RAW | 0 | Exactly logical-length bytes |
| ZERO | 1 | None; reconstruct logical-length zero bytes |
| BASIS | 2 | Basis byte offset:u32; copy exactly logical-length bytes |
| REPEAT | 3 | Earlier descriptor index:u32, whose logical length must match |
| RLE1 | 4 | Stored length:u32, then exactly that many RLE1 bytes |

Unknown kinds are invalid. Every chunk has length 1..65,536. In profile 1 every
nonfinal chunk is at least 4,096 bytes. In profile 0 only RAW is permitted, flags
are zero, every nonfinal chunk is exactly 65,536 bytes and count is
ceil(logical-length/65,536). Empty input has count zero and an empty body.
Descriptor lengths must sum exactly to the declared logical size. References
must be fully within the supplied basis or an already verified earlier chunk.
No forward, self, overlapping mutable, or recursive reconstruction is allowed.
Each reconstructed chunk hash and the complete logical hash must match. Reject
truncation, extra descriptors and trailing bytes. Decoders enforce this bounded
grammar; they need not recompute content-defined boundaries to accept a pack.

## Canonical content-defined encoder

Profile 1 uses minimum 4,096 bytes, maximum 65,536 bytes and boundary mask
`0x3fff`. Start each chunk with unsigned 64-bit h=0. For each byte b, update
`h = ((h << 1) + GEAR[b]) mod 2^64`. After including that byte, end the chunk
when its length is 65,536, or when its length is at least 4,096 and
`(h & 0x3fff) == 0`. End the final chunk at end-of-input. The nominal boundary
probability after the minimum is 1/16,384, not an exact mean chunk size.

Generate GEAR[0..255] using this exact SplitMix64 expansion. All intermediate
additions and multiplications wrap modulo 2^64. Initialize state to
`0x514c50365f534852`. For each successive table entry:

```text
state = state + 0x9e3779b97f4a7c15
z = state
z = (z XOR (z >> 30)) * 0xbf58476d1ce4e5b9
z = (z XOR (z >> 27)) * 0x94d049bb133111eb
GEAR[i] = z XOR (z >> 31)
```

Chunk the complete basis with the same rule. Index each (length, SHA-256) by
its earliest basis offset, and index earlier output chunks by their earliest
descriptor index. Verify full candidate byte equality before choosing a
reference; if the nominated candidate does not match, use another applicable
representation without searching an unbounded collision list. Bound index
cardinality before insertion. Choose ZERO, then BASIS, then REPEAT, then RLE1
if enabled and it saves bytes including its four-byte stored-length field,
otherwise RAW. Include every chunk in the earlier-output index. This rule is
deterministic in both implementations.

`literal=True` selects profile 0 and disables all references and compression.
It uses fixed RAW chunks, so the representation length depends only on logical
length. It does not use content-defined boundaries. This remains true when
`compress=True` or a basis is also supplied.

## Optional RLE1 compression

RLE1 is bounded run-length compression, not Zstandard or a general-purpose
text compressor. It has no dictionary or history outside the current chunk.
A control byte c has exactly one of two meanings:

| Control | Meaning |
|---|---|
| 0..127 | Copy the next c+1 literal bytes |
| 128..255 | Read one following byte and repeat it (c & 127)+3 times |

The canonical encoder greedily emits runs of 3..130 equal bytes, choosing the
longest allowed run. Otherwise it emits up to 128 literals, stopping before
the next run of at least three equal bytes. A run remainder of one or two bytes
is handled as literals. RLE1 is used only when stored-length + 4 is strictly
less than the chunk's logical length. Decoders enforce that saving condition,
consume the entire stored payload, check every token before extending output,
and require the exact declared logical length. Thus one chunk can never expand
past 65,536 bytes and complete output can never exceed 64 MiB. No concatenated
streams, nesting, external dictionaries or unchecked expansion are supported.

## Failure, recovery and resource scope

Reconstruction failure returns no decoded bytes. The codec never changes the
basis. The transport/application must not invoke acceptance on a failed decode.
A stale-basis error is suitable for an explicit literal retry preserving the
operation ID and logical digest. A missing network receipt is not evidence that
acceptance failed: automatic literal retry requires a separately authenticated,
context-bound, pre-acceptance rejection, or application reconciliation.

References and compression reveal content-dependent representation sizes.
Opt in only for a basis and data authorized for the configured peer/application.
The literal option supplies a representation whose size depends only on input
length. The codec has bounded scans, entries and output, but does not impose a
wall-clock deadline. An integration must include encoding/decoding in its own
operation budget. Peak memory can include input, basis, encoded pack, indexes,
decompressed chunks and the final output simultaneously; the 64 MiB limit is
not a 64 MiB process-memory guarantee.

The design independently adapts content-defined reuse and verified recipes
described in the repository's pinned Shard Rush review. It imports no Shard Rush
code, TCP/TLS lane design, Zstandard implementation or performance claims.
