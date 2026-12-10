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
"""Bounded QLF6 file windows over one authenticated, multiplexed QLS6 owner.

See docs/FILE_V6.md for the shared Rust/Python wire and durable-state contract.
"""
from collections import deque
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
import math
import os
import secrets
import struct
import time

from . import crypto, file_transfer as ft, files, session, shards, transport, wire
from .transfer_policy import AdaptiveLaneWindow, Lease, LeaseScheduler, MerkleAccumulator

BLOCK_SIZE = 8 * 1024 * 1024
SHARD_SIZE = 65536
MAX_SHARDS = 128
LANES = 4
MAX_PACK = 66336
ROTATE_WINDOWS = 32
MAX_FAILURES = 4
MAX_FILE_SIZE = ft.MAX_FILE_SIZE
DEFAULT_MAX_FILE = ft.DEFAULT_MAX_FILE
START, STATUS, RESUME, GRANT, VERIFIED, WINDOW, NEXT, ROTATE, COMMIT, RECEIPT, ERROR, CANCEL_LANE, QUIESCED = range(1, 14)
DATA = 32
_MANIFEST = struct.Struct(">4sBBH16sQII32s32sQ32s")
_DATA = struct.Struct(">QHBBI32sI")
_MARKER = b"qlf6.marker"
_WINDOW = b"qlf6.window"


@dataclass(frozen=True, slots=True)
class Manifest(ft.Manifest):
    merkle_root: bytes = bytes(32)

    def __post_init__(self):
        ft.Manifest.__post_init__(self)
        ft._bytes(self.merkle_root, 32, "Merkle root")
        if self.flags or self.basis_size or self.basis_digest != bytes(32):
            raise ValueError("QLF6 does not select an external basis")

    def encode(self):
        return _MANIFEST.pack(b"QLF6", 1, self.flags, 0, self.operation_id, self.size,
                              BLOCK_SIZE, SHARD_SIZE, self.digest, self.merkle_root,
                              self.basis_size, self.basis_digest)

    @classmethod
    def decode(cls, raw):
        if type(raw) is not bytes or len(raw) != 144:
            raise ValueError("invalid QLF6 manifest length")
        magic, version, flags, zero, op, size, block, shard, digest, merkle, basis_size, basis = _MANIFEST.unpack(raw)
        if (magic, version, zero, block, shard) != (b"QLF6", 1, 0, BLOCK_SIZE, SHARD_SIZE):
            raise ValueError("unsupported QLF6 manifest geometry")
        return cls(op, size, digest, basis_size, basis, flags, merkle)

    def legacy(self):
        return ft.Manifest(self.operation_id, self.size, self.digest)


@dataclass(frozen=True, slots=True)
class FileReceipt(ft.FileReceipt):
    profile: str = "qlf6"
    merkle_root: bytes = bytes(32)
    verified_shards: int = 0
    reassigned_shards: int = 0
    recovered_lanes: int = 0
    resumed_bytes: int = 0


FileTransferError = ft.FileTransferError
FileReceiveError = ft.FileReceiveError


def _count(size):
    return (size + SHARD_SIZE - 1) // SHARD_SIZE


def _window_size(manifest, base):
    if type(base) is not int or not 0 <= base <= manifest.size or (base != manifest.size and base % BLOCK_SIZE):
        raise ValueError("invalid QLF6 window base")
    return min(BLOCK_SIZE, manifest.size - base)


def _length(manifest, base, index):
    size = _window_size(manifest, base)
    if type(index) is not int or not 0 <= index < _count(size):
        raise ValueError("invalid QLF6 shard index")
    return min(SHARD_SIZE, size - index * SHARD_SIZE)


def _context(manifest, global_index):
    return sha256(b"QLF6/shard\0" + manifest.encode() + global_index.to_bytes(8, "big")).digest()


class PreparedSource(crypto._Owned):
    def __init__(self, path, identity, peer, timeout=600, *, basis=None, operation_id=None,
                 literal_only=False, transfer_timeout=None, cancel=None, maximum=MAX_FILE_SIZE):
        super().__init__()
        if basis is not None:
            raise ValueError("QLF6 does not select an external basis")
        if type(literal_only) is not bool:
            raise TypeError("literal_only must be a boolean")
        maximum = ft._integer(maximum, "maximum source size")
        self.budget = ft._Budget(timeout, transfer_timeout, cancel)
        self.sender_pin, self.receiver_pin = ft._fingerprints(identity, peer)
        self.literal_only = literal_only
        self._closed = False
        self.fd = None
        try:
            self.fd, self.stamp = ft._open_read(path)
            if self.stamp[2] > maximum:
                raise ValueError("source exceeds maximum file size")
            digest = sha256()
            merkle = MerkleAccumulator(self.stamp[2], SHARD_SIZE)
            end = self.budget.phase()
            for index, offset in enumerate(range(0, self.stamp[2], SHARD_SIZE)):
                data = ft._read_at(self.fd, offset, min(SHARD_SIZE, self.stamp[2] - offset), self.budget, end)
                digest.update(data)
                merkle.push(index, sha256(data).digest())
            ft._stable(self.fd, self.stamp)
            self.budget.check(end)
            digest, root = digest.digest(), merkle.root()
            if operation_id is None:
                operation_id = sha256(b"QLF6/operation\0" + self.sender_pin + self.receiver_pin
                                      + self.stamp[2].to_bytes(8, "big") + digest + root).digest()[:16]
            self.manifest = Manifest(operation_id, self.stamp[2], digest, merkle_root=root)
            self._prefix, self._prefix_offset = sha256(), 0
        except BaseException:
            self._closed = True
            if self.fd is not None:
                files._discard(os.close, self.fd)
            raise

    def __enter__(self):
        self._check_live()
        return self

    def __exit__(self, *exc):
        files._discard(self.close)

    def close(self):
        self._check_owner()
        if not self._closed:
            self._closed = True
            os.close(self.fd)

    def _check_live(self):
        self._check_owner()
        if self._closed:
            raise ValueError("source is closed")
        ft._stable(self.fd, self.stamp)
        self.budget.check(self.budget.phase())

    def prefix(self, offset):
        self._check_live()
        ft._integer(offset, "prefix offset", self.manifest.size)
        if offset < self._prefix_offset:
            self._prefix, self._prefix_offset = sha256(), 0
        self._prefix = ft._hash_at(self.fd, offset, self.budget, self.budget.phase(),
                                   offset=self._prefix_offset, previous=self._prefix)
        self._prefix_offset = offset
        self._check_live()
        return self._prefix.digest()

    def shard(self, base, index):
        self._check_live()
        length = _length(self.manifest, base, index)
        data = ft._read_at(self.fd, base + index * SHARD_SIZE, length, self.budget, self.budget.phase())
        self._check_live()
        return data


def prepare_source(path, identity, peer, timeout=600, **options):
    return PreparedSource(path, identity, peer, timeout, **options)


def _private_read(parent, name, length):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        info = os.fstat(fd)
        ft._check_regular(info, private=True)
        if info.st_size != length or info.st_nlink != 1:
            raise ValueError("invalid QLF6 metadata file")
        data = bytearray()
        while len(data) <= length:
            part = os.read(fd, length + 1 - len(data))
            if not part:
                break
            data.extend(part)
        if len(data) != length:
            raise ValueError("truncated QLF6 metadata")
        return bytes(data)
    finally:
        files._discard(os.close, fd)


class Store:
    """QLF6 journal plus unchanged QLC5 durable prefix/publication primitives."""
    def __init__(self, output, state_dir, identity, peer, *, basis=None,
                 maximum=DEFAULT_MAX_FILE, timeout=600, transfer_timeout=None,
                 expected_manifest=None, cancel=None):
        if basis is not None:
            raise ValueError("QLF6 does not select an external basis")
        if expected_manifest is not None and not isinstance(expected_manifest, Manifest):
            raise TypeError("expected_manifest must be a QLF6 Manifest")
        self.expected_manifest = expected_manifest
        self._manifest = None
        self._closed = False
        self._tainted = False
        self.bits = 0
        self.hashes = [bytes(32)] * MAX_SHARDS
        self.attempts = bytearray(MAX_SHARDS)
        self.resumed_from = self.resumed_bytes = 0
        self.encoded_size = 0
        self.base = ft.Store(output, state_dir, identity, peer, maximum=maximum, timeout=timeout,
                             transfer_timeout=transfer_timeout, cancel=cancel, _file6=True,
                             expected_manifest=expected_manifest.legacy() if expected_manifest else None)
        self.budget = self.base.budget
        self.sender_pin, self.receiver_pin = self.base.sender_pin, self.base.receiver_pin
        try:
            try:
                raw = _private_read(self.base.state, _MARKER, 544)
            except FileNotFoundError:
                if self.base.manifest is not None:
                    raise ValueError("unmarked checkpoint cannot become QLF6")
            else:
                self._load_marker(raw)
                self._recover()
        except BaseException:
            self._closed = True
            files._discard(self.base.close)
            raise

    def __enter__(self):
        self._check_live()
        return self

    def __exit__(self, *exc):
        files._discard(self.close)

    def close(self):
        if not self._closed:
            self._closed = True
            self.base.close()

    def _check_live(self):
        self.base._check_live()
        if self._closed or self._tainted:
            raise OSError("QLF6 store requires reopen")

    @property
    def manifest(self):
        return self._manifest

    @property
    def offset(self):
        return self.base.offset

    @property
    def committed(self):
        return self.base.committed

    def _destination(self):
        return self.base._destination()

    def _marker(self, manifest):
        raw = bytearray(544)
        raw[:5] = b"QFC6\x01"
        raw[8:152] = manifest.encode()
        raw[152:184], raw[184:216] = self.sender_pin, self.receiver_pin
        struct.pack_into(">QQH", raw, 216, *self.base.parent_identity, len(self.base.leaf))
        raw[234:234 + len(self.base.leaf)] = self.base.leaf
        raw[512:] = sha256(raw[:512]).digest()
        return bytes(raw)

    def _load_marker(self, raw):
        if len(raw) != 544:
            raise ValueError("invalid QLF6 marker")
        manifest = Manifest.decode(raw[8:152])
        if raw != self._marker(manifest):
            raise ValueError("QLF6 marker binding or checksum differs")
        if self.expected_manifest is not None and manifest != self.expected_manifest:
            raise ValueError("QLF6 marker differs from authorized manifest")
        if manifest.size > self.base.maximum:
            raise ValueError("QLF6 manifest exceeds quota")
        if self.base.manifest is not None and self.base.manifest != manifest.legacy():
            raise ValueError("QLF6 marker differs from durable prefix")
        self._manifest = manifest

    def bind(self, manifest):
        self._check_live()
        if not isinstance(manifest, Manifest) or manifest.size > self.base.maximum:
            raise ValueError("invalid QLF6 manifest or quota")
        if self.expected_manifest is not None and manifest != self.expected_manifest:
            raise ValueError("QLF6 START differs from authorized manifest")
        if self._manifest is not None:
            if self._manifest != manifest:
                raise ValueError("conflicting QLF6 operation")
            return
        if self._destination() is not None:
            raise FileExistsError("output already exists")
        files.write_new(files.AnchoredPath(self.base.state, _MARKER), self._marker(manifest))
        self._manifest = manifest
        self._recover()

    def _journal(self, base, bits, hashes):
        raw = bytearray(4180)
        raw[:5] = b"QLW6\x01"
        cp = self.base._cp
        struct.pack_into(">QQQH", raw, 8, base, cp.stage_dev, cp.stage_ino,
                         _count(_window_size(self.manifest, base)))
        raw[36:52] = bits.to_bytes(16, "little")
        for index, digest in enumerate(hashes):
            raw[52 + index * 32:84 + index * 32] = digest
        raw[4148:] = sha256(raw[:4148]).digest()
        return bytes(raw)

    def _write_journal(self, bits=None, hashes=None):
        bits = self.bits if bits is None else bits
        hashes = self.hashes if hashes is None else hashes
        raw = self._journal(self.offset, bits, hashes)
        temporary = b"qlf6.window.new-" + secrets.token_hex(16).encode()
        fd = None
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=self.base.state)
            ft._write_at(fd, raw, 0)
            os.fsync(fd)
            os.close(fd)
            fd = None
            os.replace(temporary, _WINDOW, src_dir_fd=self.base.state, dst_dir_fd=self.base.state)
            os.fsync(self.base.state)
        finally:
            if fd is not None:
                files._discard(os.close, fd)
            files._discard(os.unlink, temporary, dir_fd=self.base.state)

    def _recover(self):
        m, base = self.manifest, self.base
        if base.manifest is None:
            base.prepare(ft.Request(m.legacy(), ft.BEGIN).encode()).commit()
        elif base._cp.phase == ft.PREPARING:
            base._ensure_receiving()
        base._requires_status = False
        cp = base._cp
        self.bits, self.hashes = 0, [bytes(32)] * MAX_SHARDS
        self.merkle = MerkleAccumulator(m.size, SHARD_SIZE)
        end = self.budget.phase()
        for index, offset in enumerate(range(0, base.offset, SHARD_SIZE)):
            data = ft._read_at(base._stage_fd, offset, min(SHARD_SIZE, base.offset - offset), self.budget, end)
            self.merkle.push(index, sha256(data).digest())
        base._validate_stage()
        try:
            raw = _private_read(base.state, _WINDOW, 4180)
        except FileNotFoundError:
            raw = None
        changed = raw is None
        if raw is not None:
            journal_base, dev, ino, count = struct.unpack_from(">QQQH", raw, 8)
            bits = int.from_bytes(raw[36:52], "little")
            hashes = [raw[52 + i * 32:84 + i * 32] for i in range(MAX_SHARDS)]
            expected_count = _count(_window_size(m, journal_base))
            if (raw[:8] != b"QLW6\x01\0\0\0" or raw[34:36] != bytes(2)
                    or count != expected_count or bits >> count
                    or (dev, ino) != (cp.stage_dev, cp.stage_ino)
                    or raw[4148:] != sha256(raw[:4148]).digest()
                    or any(hashes[i] != bytes(32) for i in range(MAX_SHARDS) if not bits >> i & 1)):
                raise ValueError("invalid QLF6 window journal")
            if journal_base == base.offset:
                self.bits, self.hashes = bits, hashes
            elif journal_base < base.offset and journal_base + _window_size(m, journal_base) == base.offset:
                changed = True
            else:
                raise ValueError("QLF6 window journal does not match prefix")
        upper = self.offset + _window_size(m, self.offset)
        if base._stage_stamp[2] > upper:
            raise ValueError("staged tail exceeds the active QLF6 window")
        for index in range(_count(_window_size(m, self.offset))):
            if self.bits >> index & 1:
                length = _length(m, self.offset, index)
                position = self.offset + index * SHARD_SIZE
                if position + length > base._stage_stamp[2]:
                    valid = False
                else:
                    data = ft._read_at(base._stage_fd, position, length, self.budget, end)
                    valid = sha256(data).digest() == self.hashes[index]
                if not valid:
                    self.bits &= ~(1 << index)
                    self.hashes[index] = bytes(32)
                    changed = True
        base._validate_stage()
        if raw is None and base._stage_stamp[2] > base.offset:
            os.ftruncate(base._stage_fd, base.offset)
            os.fsync(base._stage_fd)
            base._stage_stamp = ft._stamp(os.fstat(base._stage_fd))
        if changed:
            self._write_journal()
        count = _count(_window_size(m, self.offset))
        if count and self.bits == (1 << count) - 1:
            self.advance()
        self.resumed_from = self.offset
        self.resumed_bytes = self.offset + sum(_length(m, self.offset, i)
                                              for i in range(MAX_SHARDS) if self.bits >> i & 1)
        if self.committed and self.merkle.root() != m.merkle_root:
            raise ValueError("committed file Merkle root changed")

    def status(self):
        self._check_live()
        count = _count(_window_size(self.manifest, self.offset))
        return (struct.pack(">Q", self.offset) + self.base._prefix.digest() + struct.pack(">H", count)
                + self.bits.to_bytes(16, "little")
                + b"".join(self.hashes[i] for i in range(count) if self.bits >> i & 1))

    def accept_shard(self, index, data, digest, encoded_size):
        self._check_live()
        length = _length(self.manifest, self.offset, index)
        if type(data) is not bytes or len(data) != length or sha256(data).digest() != digest:
            raise ValueError("invalid verified QLF6 shard")
        if self.bits >> index & 1:
            raise ValueError("verified QLF6 shard cannot be rewritten")
        base = self.base
        try:
            base._validate_stage()
            ft._write_at(base._stage_fd, data, self.offset + index * SHARD_SIZE,
                         self.budget, self.budget.phase())
            os.fsync(base._stage_fd)
            base._stage_stamp = ft._stamp(os.fstat(base._stage_fd))
            bits, hashes = self.bits | (1 << index), self.hashes.copy()
            hashes[index] = digest
            self._write_journal(bits, hashes)
            self.bits, self.hashes = bits, hashes
            self.encoded_size += encoded_size
        except BaseException:
            self._tainted = True
            raise

    def advance(self):
        self._check_live()
        length = _window_size(self.manifest, self.offset)
        count = _count(length)
        if self.bits != (1 << count) - 1:
            raise ValueError("QLF6 window is incomplete")
        if not length:
            return
        first = self.offset // SHARD_SIZE
        hashes = self.hashes
        try:
            self.base._commit_verified_extent(length)
            for i in range(count):
                self.merkle.push(first + i, hashes[i])
            self.bits, self.hashes = 0, [bytes(32)] * MAX_SHARDS
            self.attempts = bytearray(MAX_SHARDS)
            self._write_journal()
        except BaseException:
            self._tainted = True
            raise

    def commit(self, reassigned=0, recovered=0):
        self._check_live()
        m = self.manifest
        if self.offset != m.size or self.merkle.root() != m.merkle_root:
            raise ValueError("QLF6 final Merkle root or size mismatch")
        self.base.prepare(ft.Request(m.legacy(), ft.COMMIT, m.size).encode()).commit()
        return FileReceipt(m.operation_id, m.digest, m.size, self.resumed_from, self.encoded_size,
                           merkle_root=m.merkle_root, verified_shards=_count(m.size),
                           reassigned_shards=reassigned, recovered_lanes=recovered,
                           resumed_bytes=self.resumed_bytes)


def _frame(kind, payload=b""):
    body = bytes([kind]) + payload
    maximum = 66389 if kind == DATA else 8192
    if len(body) > maximum:
        raise ValueError("QLF6 frame exceeds limit")
    return struct.pack(">I", len(body)) + body


class _Framer:
    def __init__(self, maximum):
        self.maximum, self.length, self.buffer = maximum, None, bytearray()

    def feed(self, data):
        view = memoryview(data)
        frames = []
        while view:
            needed = (4 if self.length is None else self.length) - len(self.buffer)
            amount = min(len(view), needed)
            self.buffer.extend(view[:amount])
            view = view[amount:]
            if self.length is None and len(self.buffer) == 4:
                self.length = int.from_bytes(self.buffer, "big")
                self.buffer.clear()
                if not 1 <= self.length <= self.maximum:
                    raise ValueError("invalid QLF6 frame length")
            elif self.length is not None and len(self.buffer) == self.length:
                frames.append((self.buffer[0], bytes(self.buffer[1:])))
                self.length, self.buffer = None, bytearray()
        return frames


class _Reconnect(OSError):
    pass


class _LaneFailure(Exception):
    """A producer stopped without modifying the source or store."""


class _Link:
    def __init__(self, connection, *, sending):
        self.connection = connection
        self.framers = {stream: _Framer(8192 if stream == 1 else 66389) for stream in (1, 3, 5, 7, 9)}
        self.controls = deque()
        self.events = deque()
        if sending:
            for stream in (1, 3, 5, 7, 9):
                actual = connection.open_stream(session.Priority.INTERACTIVE if stream == 1 else session.Priority.BULK)
                if actual != stream:
                    raise ValueError("QLF6 stream IDs diverged")

    def control(self, kind, payload=b""):
        if len(self.controls) >= 512:
            raise ValueError("QLF6 control queue bound exceeded")
        self.controls.append(_frame(kind, payload))

    def flush(self):
        while self.controls:
            try:
                self.connection.write_stream(1, self.controls[0])
            except BufferError:
                break
            self.controls.popleft()

    def poll(self, end):
        self.flush()
        if self.events:
            return self.events.popleft()
        event = self.connection.poll(min(end, time.monotonic() + .01))
        if event is None:
            return None
        if event.kind == "StreamOpened":
            if event.stream not in self.framers:
                raise ValueError("unexpected QLF6 stream")
            expected = session.Priority.INTERACTIVE if event.stream == 1 else session.Priority.BULK
            if event.priority != expected:
                raise ValueError("unexpected QLF6 stream priority")
            return None
        if event.kind == "StreamData":
            if event.stream not in self.framers:
                raise ValueError("unexpected QLF6 stream data")
            for kind, payload in self.framers[event.stream].feed(event.data):
                self.events.append((event.stream, kind, payload))
            return self.events.popleft() if self.events else None
        if event.kind == "StreamFinished":
            if event.stream == 1:
                raise ValueError("QLF6 control FIN is not a valid profile transition")
            raise ValueError("QLF6 lane FIN cannot establish reset quiescence")
        if event.kind == "StreamReset":
            if event.stream == 1:
                raise _Reconnect("QLF6 control stream ended")
            if event.stream not in self.framers:
                raise ValueError("unexpected QLF6 reset stream")
            self.framers[event.stream] = _Framer(66389)
            return event.stream, -1, b""
        if event.kind == "Closed":
            return 0, -2, b""
        raise ValueError("unexpected QLF6 application event")


def _diagnostic(callback, value):
    if callback is not None:
        try:
            callback(value)
        except Exception:
            pass


def _encode_shard(source, base, lease):
    data = source.shard(base, lease.index)
    digest = sha256(data).digest()
    pack = shards.encode(data, _context(source.manifest, base // SHARD_SIZE + lease.index),
                         source.manifest.operation_id, literal=source.literal_only, compress=True)
    if len(pack) > MAX_PACK:
        raise ValueError("QLF6 shard pack exceeds limit")
    return digest, _frame(DATA, _DATA.pack(base, lease.index, lease.lane, lease.attempt,
                                         len(data), digest, len(pack)) + pack)


def _decode_shard(manifest, expected_base, stream, payload, *, literal=None):
    if len(payload) < _DATA.size:
        raise ValueError("truncated QLF6 DATA")
    base, index, lane, attempt, length, digest, pack_length = _DATA.unpack_from(payload)
    pack = payload[_DATA.size:]
    if (base != expected_base or lane >= LANES or stream != 3 + 2 * lane
            or not 1 <= attempt <= 4 or length != _length(manifest, base, index)
            or pack_length != len(pack) or not 144 <= len(pack) <= MAX_PACK):
        raise ValueError("invalid QLF6 DATA geometry or lease")
    context = _context(manifest, base // SHARD_SIZE + index)
    if (pack[8:40] != context or pack[40:56] != manifest.operation_id
            or int.from_bytes(pack[56:64], "big") != length or pack[5] & 1
            or (literal is not None and pack[6] != int(not literal))):
        raise ValueError("QLF6 inner shard binding mismatch")
    data = shards.decode(pack, context)
    if len(data) != length or sha256(data).digest() != digest:
        raise ValueError("QLF6 shard digest mismatch")
    return Lease(index, lane, attempt), data, digest, pack_length


def _exact(payload, length):
    if len(payload) != length:
        raise ValueError("noncanonical QLF6 control length")


def _parse_status(source, payload):
    if len(payload) < 58:
        raise ValueError("truncated QLF6 STATUS")
    base = int.from_bytes(payload[:8], "big")
    count = int.from_bytes(payload[40:42], "big")
    bits = int.from_bytes(payload[42:58], "little")
    if (count != _count(_window_size(source.manifest, base)) or bits >> count
            or len(payload) != 58 + bits.bit_count() * 32 or source.prefix(base) != payload[8:40]):
        raise ValueError("QLF6 resume prefix or geometry mismatch")
    position = 58
    resumed = base
    for index in range(count):
        if bits >> index & 1:
            data = source.shard(base, index)
            if sha256(data).digest() != payload[position:position + 32]:
                raise ValueError("QLF6 resume shard differs from source")
            position += 32
            resumed += len(data)
    return base, bits, resumed


def _finish_link(link, end, *, initiate=False, linger=False):
    """Bounded close; callers preserve a receipt before invoking this helper."""
    if initiate and not link.connection.closed:
        link.flush()
        link.connection.close()
    while time.monotonic() < end:
        event = link.connection.poll(min(end, time.monotonic() + .01))
        if event is not None and event.kind == "Closed":
            if linger:
                stop = min(end, time.monotonic() + .5)
                while time.monotonic() < stop:
                    link.connection.poll(min(stop, time.monotonic() + .01))
            return
    raise TimeoutError("QLF6 close deadline expired")


def _report_error(link, error, budget):
    if link is None or link.connection.closed:
        return
    try:
        text = str(error).encode("utf-8", "replace")[:240].decode("utf-8", "ignore").encode()
        link.control(ERROR, b"\0\1" + text)
        end = min(budget.phase(), time.monotonic() + .2)
        while time.monotonic() < end and (link.controls or not link.connection.is_idle()):
            link.poll(end)
    except Exception:
        pass


class _Sender:
    def __init__(self, link, source, state, progress, metrics):
        self.link, self.source, self.state = link, source, state
        self.progress, self.metrics = progress, metrics
        self.base = None
        self.bits = 0
        self.jobs = {}
        self.retired_jobs = {}
        self.queues = [deque() for _ in range(LANES)]
        self.cached = [None] * LANES
        self.depths = [1] * LANES
        self.retired = set()
        self.seen_cancel = set()
        self.phase = "status"
        self.link.control(START, source.manifest.encode() + bytes([int(source.literal_only), LANES, 0, 0]))

    def _metrics(self, receipt=None):
        if self.metrics is None:
            return
        base = self.state["confirmed"] if self.base is None else self.base
        values = {"verified_shards": _count(base) + self.bits.bit_count(),
                  "durable_prefix": self.state["confirmed"],
                  "active_lanes": LANES - len(self.retired)}
        if receipt is not None:
            values.update(verified_shards=receipt.verified_shards, durable_prefix=receipt.size,
                          encoded_size=receipt.encoded_size, reassigned_shards=receipt.reassigned_shards,
                          recovered_lanes=receipt.recovered_lanes)
        _diagnostic(self.metrics, values)

    def retire(self, lane, *, notify):
        if not 0 <= lane < LANES:
            raise ValueError("invalid QLF6 lane")
        if lane in self.retired:
            return
        self.retired.add(lane)
        if notify:
            self.link.control(CANCEL_LANE, bytes([lane, 1]))
        # The single producer owner stops before resetting its stream and
        # reporting quiescence. No background worker retains a lease.
        self.queues[lane].clear()
        self.cached[lane] = None
        for index, item in list(self.jobs.items()):
            if item[0].lane == lane:
                if item[1] is not None:
                    self.retired_jobs[index] = item
                del self.jobs[index]
        self.link.connection.reset_stream(3 + 2 * lane, 0x6201)
        self.link.control(QUIESCED, bytes([lane]))
        self._metrics()

    def produce(self):
        if self.phase != "running":
            return
        for lane in range(LANES):
            if lane in self.retired:
                continue
            for _ in range(self.depths[lane]):
                if not self.queues[lane]:
                    break
                lease = self.queues[lane][0]
                if self.cached[lane] is None:
                    try:
                        digest, frame = _encode_shard(self.source, self.base, lease)
                    except _LaneFailure:
                        self.retire(lane, notify=True)
                        break
                    self.source.budget.check(self.source.budget.phase())
                    self.cached[lane] = digest, frame
                digest, frame = self.cached[lane]
                try:
                    self.link.connection.write_stream(3 + 2 * lane, frame)
                except BufferError:
                    break
                self.jobs[lease.index] = lease, digest
                self.queues[lane].popleft()
                self.cached[lane] = None

    def handle(self, event):
        stream, kind, payload = event
        if kind == -2:
            raise _Reconnect("QLF6 peer closed before receipt")
        if kind == -1:
            self.retire((stream - 3) // 2, notify=True)
            return None
        if stream != 1:
            raise ValueError("receiver sent unexpected lane data")
        if kind == ERROR:
            if not 2 <= len(payload) <= 242:
                raise ValueError("invalid QLF6 ERROR")
            raise ValueError("peer rejected QLF6: " + payload[2:].decode("utf-8"))
        if kind == STATUS:
            if self.phase != "status":
                raise ValueError("unexpected QLF6 STATUS")
            base, bits, resumed = _parse_status(self.source, payload)
            if base < self.state["confirmed"]:
                raise ValueError("QLF6 durable prefix regressed")
            self.base, self.bits = base, bits
            self.retired_jobs.clear()
            self.state["confirmed"] = base
            if self.state["resumed_from"] is None:
                self.state["resumed_from"], self.state["resumed_bytes"] = base, resumed
            if self.state["attempt_base"] != base:
                self.state["attempt_base"], self.state["attempts"] = base, bytearray(MAX_SHARDS)
            self.phase = "running"
            self.link.control(RESUME, struct.pack(">Q", base))
            if base == self.source.manifest.size:
                self.phase = "receipt"
                self.link.control(COMMIT, self.source.manifest.digest + self.source.manifest.merkle_root)
            _diagnostic(self.progress, base)
            self._metrics()
        elif kind == GRANT:
            if self.phase != "running" or len(payload) < 12:
                raise ValueError("unexpected QLF6 GRANT")
            base, lane, depth, count = struct.unpack_from(">QBBH", payload)
            if (base != self.base or lane >= LANES or not 1 <= depth <= 8
                    or not 1 <= count <= MAX_SHARDS or len(payload) != 12 + count * 4):
                raise ValueError("invalid QLF6 grant fields")
            leases = []
            proposed = set()
            for pos in range(12, len(payload), 4):
                index, attempt, zero = struct.unpack_from(">HBB", payload, pos)
                _length(self.source.manifest, base, index)
                previous = self.state["attempts"][index]
                if (zero or not 1 <= attempt <= 4 or attempt <= previous
                        or index in self.jobs or index in proposed or self.bits >> index & 1):
                    raise ValueError("duplicate, stale or invalid QLF6 lease")
                proposed.add(index)
                leases.append(Lease(index, lane, attempt))
            self.depths[lane] = depth
            for lease in leases:
                self.state["attempts"][lease.index] = lease.attempt
                if lane in self.retired:
                    # A grant already issued by the peer may cross our local
                    # cancellation. Account its attempt, but never restart the
                    # quiescent producer. RESET + QUIESCED releases it remotely.
                    continue
                self.jobs[lease.index] = lease, None
                self.queues[lane].append(lease)
        elif kind == VERIFIED:
            _exact(payload, 44)
            base, lane, attempt, index = struct.unpack_from(">QBBH", payload)
            lease = Lease(index, lane, attempt)
            current = self.jobs.get(index)
            if base != self.base:
                raise ValueError("QLF6 VERIFIED references another window")
            if current is None and lane in self.retired:
                # A valid durable completion may cross the cancellation control.
                previous = self.retired_jobs.pop(index, None)
                if not 1 <= attempt <= 4 or previous is None or previous[0] != lease:
                    raise ValueError("stale draining-lane completion")
                expected = previous[1]
            elif current is None or current[0] != lease or current[1] is None:
                raise ValueError("QLF6 VERIFIED has no matching dispatched lease")
            else:
                expected = current[1]
                del self.jobs[index]
            if payload[12:] != expected or self.bits >> index & 1:
                raise ValueError("QLF6 VERIFIED hash mismatch or duplicate")
            self.bits |= 1 << index
            self._metrics()
        elif kind == WINDOW:
            _exact(payload, 48)
            new_base = int.from_bytes(payload[:8], "big")
            rotate = payload[40]
            count = _count(_window_size(self.source.manifest, self.base))
            if (self.phase != "running" or new_base != self.base + _window_size(self.source.manifest, self.base)
                    or self.bits != (1 << count) - 1 or self.jobs or rotate not in (0, 1)
                    or payload[41:] != bytes(7) or self.source.prefix(new_base) != payload[8:40]):
                raise ValueError("invalid QLF6 durable window receipt")
            self.state["confirmed"] = new_base
            _diagnostic(self.progress, new_base)
            if new_base == self.source.manifest.size:
                self.phase = "receipt"
                self.link.control(COMMIT, self.source.manifest.digest + self.source.manifest.merkle_root)
            elif rotate:
                self.phase = "rotation"
                self.link.control(ROTATE, b"\0")
            else:
                self.base, self.bits = new_base, 0
                self.retired_jobs.clear()
                self.state["attempt_base"], self.state["attempts"] = new_base, bytearray(MAX_SHARDS)
                self.link.control(NEXT, struct.pack(">Q", new_base))
            self._metrics()
        elif kind == ROTATE:
            if payload != b"\1" or self.phase != "rotation":
                raise ValueError("unexpected QLF6 rotation acknowledgment")
            return "rotate"
        elif kind == RECEIPT:
            _exact(payload, 176)
            m = Manifest.decode(payload[:144])
            verified, reassigned, recovered, encoded = struct.unpack_from(">QQQQ", payload, 144)
            windows = (m.size + BLOCK_SIZE - 1) // BLOCK_SIZE
            if (self.phase != "receipt" or m != self.source.manifest or verified != _count(m.size)
                    or reassigned > 3 * verified or recovered > LANES * MAX_FAILURES * (windows + 1)
                    or encoded > m.size + 800 * verified):
                raise ValueError("QLF6 final receipt differs from manifest")
            receipt = FileReceipt(m.operation_id, m.digest, m.size, self.state["resumed_from"], encoded,
                                  merkle_root=m.merkle_root, verified_shards=verified,
                                  reassigned_shards=reassigned, recovered_lanes=recovered,
                                  resumed_bytes=self.state["resumed_bytes"])
            self._metrics(receipt)
            return receipt
        elif kind == CANCEL_LANE:
            _exact(payload, 2)
            if payload[0] in self.seen_cancel:
                raise ValueError("duplicate QLF6 lane cancellation")
            self.seen_cancel.add(payload[0])
            self.retire(payload[0], notify=False)
        else:
            raise ValueError("unexpected QLF6 receiver control")
        return None


class _Receiver:
    def __init__(self, link, store, totals, progress, metrics):
        self.link, self.store, self.totals = link, store, totals
        self.progress, self.metrics = progress, metrics
        self.phase = "start"
        self.scheduler = None
        self.policy = AdaptiveLaneWindow(32, 8)
        self.granted, self.started = {}, {}
        self.draining, self.reset_seen, self.quiesced, self.retired = set(), set(), set(), set()
        self.seen_cancel = set()
        self.windows = 0
        self.receipt = None
        self.literal = False

    def _metrics(self):
        _diagnostic(self.metrics, {"verified_shards": _count(self.store.offset) + self.store.bits.bit_count(),
                                  "reassigned_shards": self.totals["reassigned"],
                                  "recovered_lanes": self.totals["recovered"],
                                  "active_lanes": LANES - len(self.retired | self.draining),
                                  "encoded_size": self.store.encoded_size, "durable_prefix": self.store.offset})

    def _setup(self):
        count = _count(_window_size(self.store.manifest, self.store.offset))
        self.scheduler = LeaseScheduler(count, LANES)
        for index in range(count):
            if self.store.bits >> index & 1:
                self.scheduler.restore_verified(index)
            else:
                self.scheduler.restore_attempts(index, self.store.attempts[index])
        # Retired stream IDs stay retired through later windows in this owner.
        for lane in self.retired:
            self.scheduler.begin_failure(lane)
            self.scheduler.worker_unwound(lane)
        for lane in self.draining:
            self.scheduler.begin_failure(lane)
        self.granted.clear()
        self.started.clear()

    def grant(self):
        if self.phase != "running":
            return
        active = [lane for lane in range(LANES) if lane not in self.draining | self.retired]
        if not active:
            if len(self.retired) < LANES:
                return
            # All producers have supplied RESET and QUIESCED. Explicitly end
            # this owner so the source can reconnect without an idle timeout.
            try:
                _finish_link(self.link, min(self.store.budget.phase(), time.monotonic() + 1.), initiate=True)
            except TimeoutError:
                pass
            raise _Reconnect("all QLF6 lanes retired")
        rtt = self.link.connection.stats.get("srtt_seconds")
        if type(rtt) not in (int, float) or not math.isfinite(rtt):
            rtt = 0.
        choice = self.policy.choose(self.scheduler.remaining_count(), len(active), SHARD_SIZE, rtt)
        target = min(MAX_SHARDS, choice.batch * choice.depth)
        for lane in active:
            owned = sum(lease.lane == lane for lease in self.granted.values())
            if owned >= target:
                continue
            leases = self.scheduler.grant(lane, min(MAX_SHARDS, target - owned))
            if not leases:
                continue
            body = struct.pack(">QBBH", self.store.offset, lane, choice.depth, len(leases))
            now = time.monotonic()
            for lease in leases:
                self.store.attempts[lease.index] = lease.attempt
                self.granted[lease.index] = lease
                self.started[lease.index] = now
                body += struct.pack(">HBB", lease.index, lease.attempt, 0)
            self.link.control(GRANT, body)
        self._metrics()

    def cancel_lane(self, lane, *, notify=True):
        if not 0 <= lane < LANES or self.scheduler is None:
            raise ValueError("invalid QLF6 cancellation")
        if lane in self.retired or lane in self.draining:
            return
        self.scheduler.begin_failure(lane)
        self.draining.add(lane)
        if notify:
            self.link.control(CANCEL_LANE, bytes([lane, 1]))

    def _reclaim(self, lane):
        if lane in self.draining and lane in self.reset_seen and lane in self.quiesced:
            released = self.scheduler.worker_unwound(lane)
            for index in released:
                self.granted.pop(index, None)
                self.started.pop(index, None)
            self.totals["reassigned"] += len(released)
            self.totals["recovered"] += 1
            self.draining.remove(lane)
            self.retired.add(lane)
            self._metrics()

    def failed_association(self):
        # This runs only after the connection has been released: no former
        # decoder/producer can perform another application write.
        if self.scheduler is None:
            return
        for lane in range(LANES):
            if lane in self.retired:
                continue
            if lane not in self.draining:
                self.scheduler.begin_failure(lane)
            released = self.scheduler.worker_unwound(lane)
            self.totals["reassigned"] += len(released)
            self.totals["recovered"] += 1

    def _complete_window(self):
        if self.scheduler.remaining_count():
            return
        if _window_size(self.store.manifest, self.store.offset):
            self.store.advance()
            self.windows += 1
        self.phase = "next"
        stats = self.link.connection.stats
        rotate = self.windows >= ROTATE_WINDOWS or max(stats["sent_records"], stats["received_records"]) >= 524288
        self.link.control(WINDOW, struct.pack(">Q", self.store.offset) + self.store.base._prefix.digest()
                          + bytes([int(rotate)]) + bytes(7))
        _diagnostic(self.progress, self.store.offset)
        self._metrics()

    def handle(self, event):
        stream, kind, payload = event
        if kind == -2:
            if self.phase == "rotation":
                return "rotate"
            if self.receipt is not None:
                return self.receipt
            raise _Reconnect("QLF6 sender closed before commitment")
        if kind == -1:
            lane = (stream - 3) // 2
            self.cancel_lane(lane, notify=False)
            self.reset_seen.add(lane)
            self._reclaim(lane)
            return None
        if stream != 1:
            if kind != DATA or self.phase != "running":
                raise ValueError("unexpected QLF6 lane frame")
            lease, data, digest, encoded = _decode_shard(self.store.manifest, self.store.offset, stream, payload,
                                                         literal=self.literal)
            if lease.lane in self.retired or self.granted.get(lease.index) != lease:
                raise ValueError("unowned or stale QLF6 DATA lease")
            self.store.accept_shard(lease.index, data, digest, encoded)
            self.scheduler.verify(lease)
            self.granted.pop(lease.index)
            elapsed = time.monotonic() - self.started.pop(lease.index)
            self.policy.observe(len(data), elapsed)
            self.link.control(VERIFIED, struct.pack(">QBBH", self.store.offset, lease.lane,
                                                   lease.attempt, lease.index) + digest)
            self._complete_window()
            self._metrics()
        elif kind == START:
            _exact(payload, 148)
            if self.phase != "start" or payload[144] not in (0, 1) or payload[145:] != bytes([LANES, 0, 0]):
                raise ValueError("invalid QLF6 START")
            self.store.bind(Manifest.decode(payload[:144]))
            self.literal = bool(payload[144])
            self._setup()
            self.link.control(STATUS, self.store.status())
            self.phase = "resume"
        elif kind == RESUME:
            _exact(payload, 8)
            if self.phase != "resume" or int.from_bytes(payload, "big") != self.store.offset:
                raise ValueError("invalid QLF6 RESUME")
            self.phase = "next" if self.store.offset == self.store.manifest.size else "running"
        elif kind == NEXT:
            _exact(payload, 8)
            if (self.phase != "next" or int.from_bytes(payload, "big") != self.store.offset
                    or self.store.offset == self.store.manifest.size):
                raise ValueError("invalid QLF6 NEXT")
            self._setup()
            self.phase = "running"
        elif kind == COMMIT:
            _exact(payload, 64)
            if (self.phase != "next" or self.store.offset != self.store.manifest.size
                    or payload != self.store.manifest.digest + self.store.manifest.merkle_root):
                raise ValueError("invalid QLF6 COMMIT")
            self.receipt = self.store.commit(self.totals["reassigned"], self.totals["recovered"])
            r = self.receipt
            self.link.control(RECEIPT, self.store.manifest.encode() + struct.pack(">QQQQ", r.verified_shards,
                                                                               r.reassigned_shards, r.recovered_lanes,
                                                                               r.encoded_size))
            self.phase = "receipt"
            self._metrics()
        elif kind == ROTATE:
            if payload != b"\0" or self.phase != "next" or self.store.offset == self.store.manifest.size:
                raise ValueError("invalid QLF6 rotation request")
            self.link.control(ROTATE, b"\1")
            self.phase = "rotation"
        elif kind == CANCEL_LANE:
            _exact(payload, 2)
            if payload[0] in self.seen_cancel:
                raise ValueError("duplicate QLF6 lane cancellation")
            self.seen_cancel.add(payload[0])
            self.cancel_lane(payload[0], notify=False)
        elif kind == QUIESCED:
            _exact(payload, 1)
            lane = payload[0]
            if lane not in self.draining or lane in self.quiesced:
                raise ValueError("unsolicited QLF6 quiescence")
            self.quiesced.add(lane)
            self._reclaim(lane)
        elif kind == ERROR:
            if not 2 <= len(payload) <= 242:
                raise ValueError("invalid QLF6 ERROR")
            raise ValueError("peer rejected QLF6: " + payload[2:].decode("utf-8"))
        else:
            raise ValueError("unexpected QLF6 sender control")
        return None


def send_file_on(sock, addr, identity, peer, source, timeout=600, *, progress=None, metrics=None, suite=1, **options):
    wire.validate_suite(suite)
    if not isinstance(source, PreparedSource):
        with prepare_source(source, identity, peer, timeout, **options) as prepared:
            return send_file_on(sock, addr, identity, peer, prepared, progress=progress, metrics=metrics, suite=suite)
    if options:
        raise ValueError("prepared QLF6 source options cannot be replaced")
    source._check_live()
    if ft._fingerprints(identity, peer) != (source.sender_pin, source.receiver_pin):
        raise ValueError("QLF6 prepared source identities differ")
    if not source._operation_lock.acquire(blocking=False):
        raise RuntimeError("QLF6 source is already in use")
    state = {"confirmed": 0, "resumed_from": None, "resumed_bytes": 0,
             "attempt_base": None, "attempts": bytearray(MAX_SHARDS)}
    failures, failure_base, outcome = 0, 0, "not-sent"
    try:
        while True:
            connection = link = None
            try:
                source._check_live()
                end = source.budget.phase()
                connection = session.connect(sock, addr, identity, peer, transport.remaining(end), suite=suite)
                link = _Link(connection, sending=True)
                sender = _Sender(link, source, state, progress, metrics)
                outcome = "unconfirmed"
                while True:
                    source.budget.check(end)
                    sender.produce()
                    event = link.poll(end)
                    if event is None:
                        continue
                    result = sender.handle(event)
                    end = source.budget.phase()
                    if isinstance(result, FileReceipt):
                        try:
                            _finish_link(link, min(end, time.monotonic() + 2), initiate=True)
                        except Exception:
                            pass
                        return result
                    if result == "rotate":
                        _finish_link(link, min(end, time.monotonic() + 3), initiate=True)
                        failures, failure_base = 0, state["confirmed"]
                        break
            except (TimeoutError, _Reconnect):
                source.budget.check(source.budget.phase())
                if state["confirmed"] != failure_base:
                    failures, failure_base = 0, state["confirmed"]
                failures += 1
                if failures >= MAX_FAILURES:
                    raise
            except Exception as exc:
                _report_error(link, exc, source.budget)
                raise
            finally:
                if connection is not None:
                    files._discard(connection.release)
    except Exception as exc:
        if isinstance(exc, FileTransferError):
            raise
        raise FileTransferError(source.manifest.operation_id, state["confirmed"], outcome, exc) from exc
    finally:
        source._operation_lock.release()


def receive_file_on(sock, identity, peer, store, timeout=600, *, progress=None, metrics=None, suite=1):
    wire.validate_suite(suite)
    if not isinstance(store, Store):
        raise TypeError("QLF6 receive requires its open Store")
    store._check_live()
    receiver, sender = ft._fingerprints(identity, peer)
    if (sender, receiver) != (store.sender_pin, store.receiver_pin):
        raise ValueError("QLF6 receiver identities differ")
    totals = {"reassigned": 0, "recovered": 0}
    failures, failure_base = 0, store.offset
    try:
        while True:
            connection = link = receiver_state = None
            failed = False
            final_deadline = None
            try:
                end = store.budget.phase()
                connection = session.accept(sock, identity, peer, transport.remaining(end), suite=suite)
                link = _Link(connection, sending=False)
                receiver_state = _Receiver(link, store, totals, progress, metrics)
                while True:
                    store.budget.check(end)
                    receiver_state.grant()
                    event = link.poll(end)
                    if event is None:
                        continue
                    result = receiver_state.handle(event)
                    end = store.budget.phase()
                    if isinstance(result, FileReceipt):
                        # Closed already flushed its ACK; preserve a bounded
                        # cache for a lost final ACK before releasing the owner.
                        stop = min(end, time.monotonic() + .5)
                        while time.monotonic() < stop:
                            connection.poll(min(stop, time.monotonic() + .01))
                        return result
                    if result == "rotate":
                        stop = min(end, time.monotonic() + .5)
                        while time.monotonic() < stop:
                            connection.poll(min(stop, time.monotonic() + .01))
                        failures, failure_base = 0, store.offset
                        break
                    if receiver_state.receipt is not None:
                        if final_deadline is None:
                            final_deadline = min(end, time.monotonic() + 3.)
                        end = min(end, final_deadline)
            except (TimeoutError, _Reconnect):
                if receiver_state is not None and receiver_state.receipt is not None:
                    return receiver_state.receipt
                store.budget.check(store.budget.phase())
                if store.offset != failure_base:
                    failures, failure_base = 0, store.offset
                failures += 1
                failed = True
                if failures >= MAX_FAILURES:
                    raise
            except Exception as exc:
                if receiver_state is not None and receiver_state.receipt is not None:
                    return receiver_state.receipt
                _report_error(link, exc, store.budget)
                raise
            finally:
                if connection is not None:
                    files._discard(connection.release)
                if failed and receiver_state is not None:
                    receiver_state.failed_association()
    except Exception as exc:
        if isinstance(exc, FileReceiveError):
            raise
        raise FileReceiveError(store.manifest.operation_id if store.manifest else None, store.offset, exc) from exc
