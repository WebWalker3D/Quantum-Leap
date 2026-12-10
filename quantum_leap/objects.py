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


"""QLO5 fixed-grid recipes inspired by Shard Rush by Blaine Bouvier.

The caller supplies bounded, immutable local snapshots. A remote pack cannot
select a basis path. Each operation ID identifies a submission for reconciliation.
"""

from dataclasses import dataclass
from hashlib import sha256
import os
import struct


SHARD_SIZE = 65536
MAX_OBJECT = 64 * 1024 * 1024
_HEADER = struct.Struct(">4sBBH16sQII32sQ32s")
_DESCRIPTOR = struct.Struct(">B32s")
_INDEX = struct.Struct(">I")
_MAX_PACK = _HEADER.size + MAX_OBJECT + (MAX_OBJECT // SHARD_SIZE) * _DESCRIPTOR.size
_RAW, _ZERO, _BASIS, _REPEAT = range(4)
_ZERO_SHARD = bytes(SHARD_SIZE)


@dataclass(frozen=True, slots=True)
class DecodedObject:
    operation_id: bytes
    data: bytes
    digest: bytes
    encoded_size: int


@dataclass(frozen=True, slots=True)
class ObjectReceipt:
    digest: bytes
    operation_id: bytes
    encoded_size: int


def _snapshot(value, name, maximum):
    if type(value) is not bytes:
        raise TypeError(f"{name} must be immutable bytes")
    if len(value) > maximum:
        raise ValueError(f"{name} exceeds size limit")


def _check_basis(basis):
    if basis is not None:
        _snapshot(basis, "basis", MAX_OBJECT)


def encode(data, basis, operation_id, literal_only=False):
    """Encode a canonical QLO5 pack with a caller-supplied 16-byte operation ID."""
    _snapshot(data, "data", MAX_OBJECT)
    _check_basis(basis)
    _snapshot(operation_id, "operation ID", 16)
    if len(operation_id) != 16:
        raise ValueError("operation ID must be 16 bytes")
    if type(literal_only) is not bool:
        raise TypeError("literal_only must be a boolean")

    source = memoryview(data)
    earlier = {}
    parts = [b""]
    uses_basis = False
    for index, start in enumerate(range(0, len(data), SHARD_SIZE)):
        shard = source[start:start + SHARD_SIZE]
        kind = _RAW
        extra = shard
        if not literal_only:
            # The lookup key is the entire immutable shard, including its length.
            first = earlier.setdefault(shard, index)
            if shard == _ZERO_SHARD[:len(shard)]:
                kind, extra = _ZERO, b""
            elif basis is not None and basis.startswith(shard, start):
                kind, extra = _BASIS, b""
                uses_basis = True
            elif first < index:
                kind, extra = _REPEAT, _INDEX.pack(first)
        parts.extend((_DESCRIPTOR.pack(kind, sha256(shard).digest()), extra))
    count = (len(data) + SHARD_SIZE - 1) // SHARD_SIZE
    parts[0] = _HEADER.pack(
        b"QLO5", 1, int(uses_basis), 0, operation_id, len(data), SHARD_SIZE, count,
        sha256(data).digest(), len(basis) if uses_basis else 0,
        sha256(basis).digest() if uses_basis else bytes(32),
    )
    return b"".join(parts)


def decode(pack, basis=None):
    """Validate complete framing, reconstruct verified shards and check logical SHA-256."""
    _snapshot(pack, "pack", _MAX_PACK)
    _check_basis(basis)
    if len(pack) < _HEADER.size:
        raise ValueError("truncated object header")
    magic, version, flags, reserved, op, size, grid, count, digest, basis_size, basis_digest = (
        _HEADER.unpack_from(pack)
    )
    if (magic != b"QLO5" or version != 1 or flags not in (0, 1) or reserved
            or size > MAX_OBJECT or grid != SHARD_SIZE
            or count != (size + SHARD_SIZE - 1) // SHARD_SIZE):
        raise ValueError("invalid object header or geometry")
    if flags:
        if basis is None or len(basis) != basis_size:
            raise ValueError("object requires matching local basis")
    elif basis_size or basis_digest != bytes(32):
        raise ValueError("unused basis metadata")

    # Resolve only validated, bounded slices. References share immutable storage
    # until the final join; no logical-sized memory allocation precedes validation.
    encoded = memoryview(pack)
    local = None if basis is None else memoryview(basis)
    cursor = _HEADER.size
    shards = []
    logical = sha256()
    uses_basis = False
    for index in range(count):
        if len(pack) - cursor < _DESCRIPTOR.size:
            raise ValueError("truncated shard descriptor")
        kind, expected = _DESCRIPTOR.unpack_from(pack, cursor)
        cursor += _DESCRIPTOR.size
        start = index * SHARD_SIZE
        length = min(SHARD_SIZE, size - start)
        if kind == _RAW:
            if len(pack) - cursor < length:
                raise ValueError("truncated raw shard")
            shard = encoded[cursor:cursor + length]
            cursor += length
        elif kind == _ZERO:
            shard = memoryview(_ZERO_SHARD)[:length]
        elif kind == _BASIS:
            if not flags or start + length > basis_size:
                raise ValueError("invalid basis extent")
            if not uses_basis and sha256(local).digest() != basis_digest:
                raise ValueError("basis digest mismatch")
            uses_basis = True
            shard = local[start:start + length]
        elif kind == _REPEAT:
            if len(pack) - cursor < _INDEX.size:
                raise ValueError("truncated repeat index")
            prior, = _INDEX.unpack_from(pack, cursor)
            cursor += _INDEX.size
            if prior >= index or len(shards[prior]) != length:
                raise ValueError("invalid earlier shard reference")
            shard = shards[prior]
        else:
            raise ValueError("unknown shard kind")
        if sha256(shard).digest() != expected:
            raise ValueError("shard digest mismatch")
        logical.update(shard)
        shards.append(shard)
    if cursor != len(pack) or uses_basis != bool(flags):
        raise ValueError("trailing object bytes or inconsistent basis flag")
    if logical.digest() != digest:
        raise ValueError("logical digest mismatch")
    return DecodedObject(op, b"".join(shards), digest, len(pack))


def send_object(sock, addr, identity, peer, data, timeout=600, *,
                basis=None, operation_id=None, literal_only=False, suite=1):
    """Submit once and return the logical SHA-256 after authenticated pack receipt."""
    return send_object_with_receipt(sock, addr, identity, peer, data, timeout,
                                    basis=basis, operation_id=operation_id, literal_only=literal_only, suite=suite).digest


def send_object_with_receipt(sock, addr, identity, peer, data, timeout=600, *,
                             basis=None, operation_id=None, literal_only=False, suite=1):
    """Submit once and report the verified logical digest, operation ID and pack size."""
    from . import transport
    end = transport.deadline(timeout)
    if operation_id is None:
        try:
            operation_id = os.urandom(16)
        except OSError as exc:
            raise transport.SendError("not-sent", None, None, exc) from exc
    pack = encode(data, basis, operation_id, literal_only)
    try:
        transport._send_object_payload(sock, addr, identity, peer, pack, end, suite=suite)
    except transport.SendError as exc:
        exc.operation_id = operation_id
        raise
    return ObjectReceipt(pack[40:72], operation_id, len(pack))


def receive_object(sock, identity, peer, deliver, timeout=600, *, basis=None, credit=2048, suite=1):
    """Give a verified DecodedObject to a synchronous acceptance callback."""
    from . import transport
    _check_basis(basis)
    transport._check_callback(deliver)
    logical_digest = None

    def accept(pack):
        nonlocal logical_digest
        obj = decode(pack, basis)
        logical_digest = obj.digest
        # The transport enforces a synchronous None return before sending its receipt.
        return deliver(obj)

    transport._receive_object_payload(sock, identity, peer, accept, timeout, credit=credit, suite=suite)
    if logical_digest is None:
        raise RuntimeError("object transport completed without delivery")
    return logical_digest
