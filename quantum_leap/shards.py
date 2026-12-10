# SPDX-License-Identifier: CPAL-1.0
#
# The contents of this file are subject to the Common Public Attribution License Version 1.0
# (the “License”); you may not use this file except in compliance with the License. You may
# obtain a copy of the License at https://opensource.org/license/CPAL-1.0. The License is
# based on the Mozilla Public License Version 1.1 but Sections 14 and 15 have been added to
# cover use of software over a computer network and provide for limited attribution for the
# Original Developer. In addition, Exhibit A has been modified to be consistent with Exhibit
# B.
# Software distributed under the License is distributed on an “AS IS” basis, WITHOUT WARRANTY
# OF ANY KIND, either express or implied. See the License for the specific language governing
# rights and limitations under the License.
# The Original Code is Quantum Leap.
# The Original Developer is the Initial Developer.
# The Initial Developer of the Original Code is Blaine Bouvier. All portions of the code
# written by Blaine Bouvier are Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.
# Contributor: none designated in this notice.

"""QSH6 bounded content-defined recipes for immutable messages and snapshots.

The caller chooses the application context and optional immutable basis. This
module performs no I/O and provides no application acceptance or retry policy.
The exact interoperable format is specified in docs/SHARD_V6.md.
"""

from hashlib import sha256
import struct


MIN_CHUNK = 4096
MAX_CHUNK = 65536
BOUNDARY_MASK = 0x3FFF
MAX_OBJECT = 64 * 1024 * 1024
MAX_BASIS = MAX_OBJECT
MAX_CHUNKS = MAX_OBJECT // MIN_CHUNK
HEADER_SIZE = 144
DESCRIPTOR_SIZE = 37
MAX_PACK = HEADER_SIZE + MAX_OBJECT + MAX_CHUNKS * (DESCRIPTOR_SIZE + 4)

_HEADER = struct.Struct(">4sBBBB32s16sQII32sQ32s")
_DESCRIPTOR = struct.Struct(">BI32s")
_U32 = struct.Struct(">I")
_RAW, _ZERO, _BASIS, _REPEAT, _RLE1 = range(5)
_HAS_BASIS, _HAS_RLE = 1, 2
_MASK64 = (1 << 64) - 1
_ZERO_CHUNK = bytes(MAX_CHUNK)


def _gear_table():
    state = 0x514C50365F534852
    result = []
    for _ in range(256):
        state = (state + 0x9E3779B97F4A7C15) & _MASK64
        value = state
        value = ((value ^ (value >> 30)) * 0xBF58476D1CE4E5B9) & _MASK64
        value = ((value ^ (value >> 27)) * 0x94D049BB133111EB) & _MASK64
        result.append(value ^ (value >> 31))
    return tuple(result)


_GEAR = _gear_table()


def _snapshot(value, name, maximum, exact=None):
    if type(value) is not bytes:
        raise TypeError(f"{name} must be immutable bytes")
    if len(value) > maximum or (exact is not None and len(value) != exact):
        raise ValueError(f"invalid {name} length")


def _check_basis(basis):
    if basis is not None:
        _snapshot(basis, "basis", MAX_BASIS)


def _chunks(data, literal=False):
    """Yield bounded half-open ranges; no table grows with individual bytes."""
    if literal:
        for start in range(0, len(data), MAX_CHUNK):
            yield start, min(start + MAX_CHUNK, len(data))
        return
    start = 0
    rolling = 0
    for position, byte in enumerate(data):
        rolling = ((rolling << 1) + _GEAR[byte]) & _MASK64
        length = position + 1 - start
        if length == MAX_CHUNK or (length >= MIN_CHUNK and not rolling & BOUNDARY_MASK):
            yield start, position + 1
            start = position + 1
            rolling = 0
    if start != len(data):
        yield start, len(data)


def _encode_rle(data):
    """Canonical RLE1; at most one bounded scan and one output per chunk."""
    result = bytearray()
    position = 0
    while position < len(data):
        run = 1
        while (run < 130 and position + run < len(data)
               and data[position + run] == data[position]):
            run += 1
        if run >= 3:
            result.extend((128 + run - 3, data[position]))
            position += run
            continue
        start = position
        position += run
        while position < len(data) and position - start < 128:
            if (position + 2 < len(data)
                    and data[position] == data[position + 1] == data[position + 2]):
                break
            position += 1
        result.append(position - start - 1)
        result.extend(data[start:position])
    return bytes(result)


def _decode_rle(encoded, length):
    result = bytearray()
    cursor = 0
    while cursor < len(encoded):
        control = encoded[cursor]
        cursor += 1
        if control >= 128:
            run = (control & 127) + 3
            if cursor == len(encoded) or run > length - len(result):
                raise ValueError("invalid RLE1 run or expansion")
            result.extend(bytes((encoded[cursor],)) * run)
            cursor += 1
        else:
            run = control + 1
            if run > len(encoded) - cursor or run > length - len(result):
                raise ValueError("invalid RLE1 literal or expansion")
            result.extend(encoded[cursor:cursor + run])
            cursor += run
    if len(result) != length:
        raise ValueError("RLE1 logical length mismatch")
    return bytes(result)


def encode(data, context, operation_id, basis=None, *, literal=False, compress=False):
    """Encode immutable application bytes with deterministic bounded QSH6 recipes."""
    _snapshot(data, "data", MAX_OBJECT)
    _snapshot(context, "context", 32, 32)
    _snapshot(operation_id, "operation ID", 16, 16)
    _check_basis(basis)
    if type(literal) is not bool or type(compress) is not bool:
        raise TypeError("literal and compress must be booleans")

    source = memoryview(data)
    local = None if basis is None else memoryview(basis)
    basis_index = {}
    if not literal and local is not None:
        for start, end in _chunks(basis):
            key = (end - start, sha256(local[start:end]).digest())
            if len(basis_index) >= MAX_CHUNKS and key not in basis_index:
                raise ValueError("basis index exceeds limit")
            basis_index.setdefault(key, start)

    earlier = {}
    parts = [b""]
    count = 0
    flags = 0
    body_length = 0
    for index, (start, end) in enumerate(_chunks(data, literal)):
        if index >= MAX_CHUNKS:
            raise ValueError("descriptor count exceeds limit")
        shard = source[start:end]
        length = end - start
        digest = sha256(shard).digest()
        kind, extra = _RAW, shard
        if not literal:
            key = (length, digest)
            if len(earlier) >= MAX_CHUNKS and key not in earlier:
                raise ValueError("earlier index exceeds limit")
            first, first_start = earlier.setdefault(key, (index, start))
            basis_start = basis_index.get(key)
            if shard == memoryview(_ZERO_CHUNK)[:length]:
                kind, extra = _ZERO, b""
            elif (basis_start is not None
                  and shard == local[basis_start:basis_start + length]):
                kind, extra = _BASIS, _U32.pack(basis_start)
                flags |= _HAS_BASIS
            elif first < index and shard == source[first_start:first_start + length]:
                kind, extra = _REPEAT, _U32.pack(first)
            elif compress:
                compressed = _encode_rle(shard)
                if len(compressed) + 4 < length:
                    kind, extra = _RLE1, _U32.pack(len(compressed)) + compressed
                    flags |= _HAS_RLE
        body_length += DESCRIPTOR_SIZE + len(extra)
        if body_length > MAX_PACK - HEADER_SIZE:
            raise ValueError("encoded pack exceeds limit")
        parts.extend((_DESCRIPTOR.pack(kind, length, digest), extra))
        count += 1
    parts[0] = _HEADER.pack(
        b"QSH6", 1, flags, 0 if literal else 1, 0, context, operation_id,
        len(data), count, body_length, sha256(data).digest(),
        len(basis) if flags & _HAS_BASIS else 0,
        sha256(basis).digest() if flags & _HAS_BASIS else bytes(32),
    )
    return b"".join(parts)


def decode(pack, context, basis=None):
    """Return bytes only after complete framing, basis and logical verification."""
    _snapshot(pack, "pack", MAX_PACK)
    _snapshot(context, "context", 32, 32)
    _check_basis(basis)
    if len(pack) < HEADER_SIZE:
        raise ValueError("truncated Shard header")
    (magic, version, flags, profile, reserved, expected_context, _operation_id,
     size, count, body_length, digest, basis_size, basis_digest) = _HEADER.unpack_from(pack)
    if (magic != b"QSH6" or version != 1 or flags & ~3 or profile not in (0, 1)
            or reserved or expected_context != context or size > MAX_OBJECT
            or count > MAX_CHUNKS or body_length != len(pack) - HEADER_SIZE
            or body_length < count * DESCRIPTOR_SIZE):
        raise ValueError("invalid Shard header, context or limits")
    if profile == 0:
        if flags or count != (size + MAX_CHUNK - 1) // MAX_CHUNK:
            raise ValueError("invalid literal profile")
    elif (count < (size + MAX_CHUNK - 1) // MAX_CHUNK
          or count > (size + MIN_CHUNK - 1) // MIN_CHUNK):
        raise ValueError("invalid descriptor count for logical size")

    if flags & _HAS_BASIS:
        if basis is None or len(basis) != basis_size:
            raise ValueError("Shard requires matching local basis length")
        if sha256(basis).digest() != basis_digest:
            raise ValueError("Shard basis digest mismatch")
    elif basis_size or basis_digest != bytes(32):
        raise ValueError("unused Shard basis metadata")

    encoded = memoryview(pack)
    local = None if basis is None else memoryview(basis)
    cursor = HEADER_SIZE
    logical_size = 0
    logical = sha256()
    verified = []
    used_flags = 0
    for index in range(count):
        if len(pack) - cursor < DESCRIPTOR_SIZE:
            raise ValueError("truncated Shard descriptor")
        kind, length, expected = _DESCRIPTOR.unpack_from(pack, cursor)
        cursor += DESCRIPTOR_SIZE
        if (not 1 <= length <= MAX_CHUNK or length > size - logical_size
                or (index + 1 < count and length < MIN_CHUNK)):
            raise ValueError("invalid logical chunk extent")
        if profile == 0 and (kind != _RAW or (index + 1 < count and length != MAX_CHUNK)):
            raise ValueError("invalid literal chunk")
        if kind == _RAW:
            if length > len(pack) - cursor:
                raise ValueError("truncated raw chunk")
            shard = encoded[cursor:cursor + length]
            cursor += length
        elif kind == _ZERO:
            shard = memoryview(_ZERO_CHUNK)[:length]
        elif kind == _BASIS:
            if not flags & _HAS_BASIS or len(pack) - cursor < 4:
                raise ValueError("invalid basis descriptor")
            offset, = _U32.unpack_from(pack, cursor)
            cursor += 4
            if offset > basis_size or length > basis_size - offset:
                raise ValueError("basis reference outside snapshot")
            shard = local[offset:offset + length]
            used_flags |= _HAS_BASIS
        elif kind == _REPEAT:
            if len(pack) - cursor < 4:
                raise ValueError("truncated repeat descriptor")
            prior, = _U32.unpack_from(pack, cursor)
            cursor += 4
            if prior >= index or len(verified[prior]) != length:
                raise ValueError("invalid earlier chunk reference")
            shard = verified[prior]
        elif kind == _RLE1:
            if not flags & _HAS_RLE or len(pack) - cursor < 4:
                raise ValueError("invalid RLE1 descriptor")
            stored, = _U32.unpack_from(pack, cursor)
            cursor += 4
            if not stored or stored + 4 >= length or stored > len(pack) - cursor:
                raise ValueError("invalid RLE1 stored length")
            shard = _decode_rle(encoded[cursor:cursor + stored], length)
            cursor += stored
            used_flags |= _HAS_RLE
        else:
            raise ValueError("unknown Shard descriptor kind")
        if sha256(shard).digest() != expected:
            raise ValueError("Shard chunk digest mismatch")
        logical.update(shard)
        logical_size += length
        verified.append(shard)
    if cursor != len(pack) or logical_size != size or used_flags != flags:
        raise ValueError("Shard framing, logical coverage or flags mismatch")
    if logical.digest() != digest:
        raise ValueError("Shard logical digest mismatch")
    return b"".join(verified)
