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


"""Bounded, resumable QLF5 files with durable, portable checkpoints.

The private state directory and configured ancestors are trusted. One process
owns a store at a time. The peer never chooses a local pathname.
"""
from contextlib import ExitStack
from dataclasses import dataclass
import errno
import fcntl
from hashlib import sha256
import hmac
import os
import secrets
import stat
import struct
import time

from . import crypto, files, objects, transport, wire

SEGMENT_SIZE = 8 * 1024 * 1024
MAX_REQUEST = 152 + 112 + SEGMENT_SIZE + (SEGMENT_SIZE // 65536) * 33
DEFAULT_MAX_FILE = 1 << 40
DEFAULT_MAX_FILE_SIZE = DEFAULT_MAX_FILE
MAX_FILE_SIZE = (1 << 63) - 1
_HEADER = struct.Struct(">4sBBH16sQIQI32sQ32s32s")
EMPTY_HASH = sha256(b"").digest()
ZERO_HASH = bytes(32)
STATUS, BEGIN, DATA, COMMIT = range(4)
ABSENT, RECEIVING, COMMITTED, CONFLICT, REJECTED = range(5)
PREPARING = 0
_READ_SIZE = 1 << 20


def _integer(value, name, maximum=MAX_FILE_SIZE):
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError(f"invalid {name}")
    return value


def _bytes(value, length, name):
    if type(value) is not bytes or len(value) != length:
        raise ValueError(f"invalid {name}")
    return value


@dataclass(frozen=True, slots=True)
class Manifest:
    operation_id: bytes
    size: int
    digest: bytes
    basis_size: int = 0
    basis_digest: bytes = ZERO_HASH
    flags: int = 0

    def __post_init__(self):
        _bytes(self.operation_id, 16, "operation ID")
        _integer(self.size, "file size")
        _bytes(self.digest, 32, "file digest")
        _integer(self.basis_size, "basis size")
        _bytes(self.basis_digest, 32, "basis digest")
        _integer(self.flags, "manifest flags", 1)
        if not self.flags and (self.basis_size or self.basis_digest != ZERO_HASH):
            raise ValueError("basis fields require the basis flag")
        if self.size == 0 and self.digest != EMPTY_HASH:
            raise ValueError("empty file has an invalid digest")
        if self.flags and self.basis_size == 0 and self.basis_digest != EMPTY_HASH:
            raise ValueError("empty basis has an invalid digest")

    def _header(self, magic, kind, offset, length, tail):
        return _HEADER.pack(magic, 1, kind, self.flags, self.operation_id,
                            self.size, SEGMENT_SIZE, offset, length, self.digest,
                            self.basis_size, self.basis_digest, tail)


def _parse_header(raw, magic):
    if type(raw) is not bytes or len(raw) < _HEADER.size:
        raise ValueError("truncated file header")
    fields = _HEADER.unpack_from(raw)
    actual, version, kind, flags, op, size, segment, offset, length, digest, bsize, bdigest, tail = fields
    if actual != magic or version != 1 or segment != SEGMENT_SIZE:
        raise ValueError("unsupported file header")
    manifest = Manifest(op, size, digest, bsize, bdigest, flags)
    if offset > size:
        raise ValueError("file offset exceeds total size")
    return manifest, kind, offset, length, tail


@dataclass(frozen=True, slots=True)
class Request:
    manifest: Manifest
    kind: int
    offset: int = 0
    length: int = 0
    payload: bytes = b""

    def encode(self):
        self._validate()
        return self.manifest._header(b"QLF5", self.kind, self.offset, self.length,
                                     sha256(self.payload).digest()) + self.payload

    def _validate(self):
        _integer(self.kind, "file request kind", COMMIT)
        _integer(self.offset, "file request offset")
        _integer(self.length, "file segment length", SEGMENT_SIZE)
        if type(self.payload) is not bytes or len(self.payload) + 152 > MAX_REQUEST:
            raise ValueError("file request exceeds segment bound")
        if self.kind != DATA:
            if self.payload or self.length or self.offset != (self.manifest.size if self.kind == COMMIT else 0):
                raise ValueError("noncanonical file control request")
        else:
            if (self.offset >= self.manifest.size or self.offset % SEGMENT_SIZE
                    or self.length != min(SEGMENT_SIZE, self.manifest.size - self.offset)):
                raise ValueError("invalid file segment extent")
            if len(self.payload) < 112:
                raise ValueError("truncated file object")
            fields = objects._HEADER.unpack_from(self.payload)
            if fields[0] != b"QLO5" or fields[4] != self.manifest.operation_id or fields[5] != self.length:
                raise ValueError("file object identity or size differs from request")

    @classmethod
    def decode(cls, raw):
        if len(raw) > MAX_REQUEST:
            raise ValueError("file request exceeds segment bound")
        m, kind, offset, length, digest = _parse_header(raw, b"QLF5")
        request = cls(m, kind, offset, length, raw[152:])
        request._validate()
        if not hmac.compare_digest(sha256(request.payload).digest(), digest):
            raise ValueError("file payload digest mismatch")
        return request


@dataclass(frozen=True, slots=True)
class Response:
    manifest: Manifest
    state: int
    offset: int = 0
    prefix_digest: bytes = EMPTY_HASH

    def _validate(self):
        _integer(self.state, "file response state", REJECTED)
        _integer(self.offset, "file response offset")
        _bytes(self.prefix_digest, 32, "prefix digest")
        if self.offset > self.manifest.size:
            raise ValueError("file response offset exceeds size")
        if self.state in (ABSENT, CONFLICT, REJECTED):
            if self.offset or self.prefix_digest != EMPTY_HASH:
                raise ValueError("noncanonical negative file response")
        elif self.state == COMMITTED:
            if self.offset != self.manifest.size or self.prefix_digest != self.manifest.digest:
                raise ValueError("noncanonical committed response")
        else:
            if self.offset != self.manifest.size and self.offset % SEGMENT_SIZE:
                raise ValueError("unaligned durable offset")
            if self.offset == 0 and self.prefix_digest != EMPTY_HASH:
                raise ValueError("invalid empty prefix")
            if self.offset == self.manifest.size and self.prefix_digest != self.manifest.digest:
                raise ValueError("invalid complete prefix")

    def encode(self):
        self._validate()
        return self.manifest._header(b"QLR5", self.state, self.offset, 0, self.prefix_digest)

    @classmethod
    def decode(cls, raw):
        if type(raw) is not bytes or len(raw) != 152:
            raise ValueError("invalid file response length")
        m, state, offset, length, digest = _parse_header(raw, b"QLR5")
        if length:
            raise ValueError("file response length must be zero")
        result = cls(m, state, offset, digest)
        result._validate()
        return result


@dataclass(frozen=True, slots=True)
class FileReceipt:
    operation_id: bytes
    digest: bytes
    size: int
    resumed_from: int = 0
    encoded_size: int = 0

    @property
    def offset(self):
        return self.size


class FileTransferError(OSError):
    def __init__(self, operation_id, offset, outcome, cause):
        self.operation_id, self.offset = operation_id, offset
        self.outcome, self.cause = outcome, cause
        super().__init__(f"{outcome}; operation {operation_id.hex()}; confirmed offset {offset}: {cause}")


class FileReceiveError(OSError):
    def __init__(self, operation_id, offset, cause):
        self.operation_id, self.offset, self.cause = operation_id, offset, cause
        label = operation_id.hex() if operation_id is not None else "unbound"
        super().__init__(f"file receive operation {label}; checkpoint offset {offset}: {cause}")


class _Budget:
    def __init__(self, timeout, overall=None, cancel=None):
        # Reuse transport's strict finite timeout validation.
        now = time.monotonic()
        self.phase_seconds = transport.deadline(timeout) - now
        self.end = transport.deadline(overall) if overall is not None else None
        if cancel is not None and not callable(cancel):
            raise TypeError("cancel must be a callable")
        self.cancel = cancel

    def phase(self):
        end = time.monotonic() + self.phase_seconds
        return min(end, self.end) if self.end is not None else end

    def check(self, end):
        if self.cancel is not None and self.cancel():
            raise InterruptedError("file transfer cancelled")
        if self.end is not None:
            end = min(end, self.end)
        transport.remaining(end)


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _check_regular(info, *, private=False):
    if not stat.S_ISREG(info.st_mode) or info.st_size < 0 or info.st_size > MAX_FILE_SIZE:
        raise ValueError("expected a bounded regular file")
    if private and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise PermissionError("state files require owner-only permissions and ownership")


def _open_read(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
    if isinstance(path, files.AnchoredPath):
        fd = os.open(path.leaf, flags, dir_fd=path.parent_fd)
    else:
        fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        _check_regular(info)
        return fd, _stamp(info)
    except BaseException:
        files._discard(os.close, fd)
        raise


def _stable(fd, expected):
    if _stamp(os.fstat(fd)) != expected:
        raise OSError("file changed during transfer")


def _read_at(fd, offset, length, budget, end):
    result = bytearray()
    while len(result) < length:
        budget.check(end)
        chunk = os.pread(fd, min(_READ_SIZE, length - len(result)), offset + len(result))
        if not chunk:
            raise OSError("unexpected end of file")
        result.extend(chunk)
    budget.check(end)
    return bytes(result)


def _hash_at(fd, length, budget, end, *, offset=0, previous=None):
    result = sha256() if previous is None else previous.copy()
    current = offset
    while current < length:
        budget.check(end)
        chunk = os.pread(fd, min(_READ_SIZE, length - current), current)
        if not chunk:
            raise OSError("unexpected end of file while hashing")
        result.update(chunk)
        current += len(chunk)
    budget.check(end)
    return result


def _write_at(fd, data, offset, budget=None, end=None):
    view = memoryview(data)
    while view:
        if budget is not None:
            budget.check(end)
        count = os.pwrite(fd, view[:_READ_SIZE], offset)
        if not count:
            raise OSError(errno.EIO, "file write made no progress")
        offset += count
        view = view[count:]


def _fingerprints(identity, peer):
    crypto.distinct_pins(identity, peer)
    return sha256(identity.public_key().public_bytes_raw()).digest(), sha256(peer.public_bytes_raw()).digest()


class PreparedSource(crypto._Owned):
    def __init__(self, path, identity, peer, timeout=600, *, basis=None,
                 operation_id=None, literal_only=False, transfer_timeout=None, cancel=None,
                 maximum=MAX_FILE_SIZE):
        super().__init__()
        self._closed = False
        self._stack = ExitStack()
        self.budget = _Budget(timeout, transfer_timeout, cancel)
        maximum = _integer(maximum, "maximum source size")
        if type(literal_only) is not bool:
            raise TypeError("literal_only must be a boolean")
        self.literal_only = literal_only
        self.sender_pin, self.receiver_pin = _fingerprints(identity, peer)
        try:
            self.fd, self.stamp = _open_read(path)
            self._stack.callback(os.close, self.fd)
            if self.stamp[2] > maximum:
                raise ValueError("source exceeds maximum file size")
            digest = _hash_at(self.fd, self.stamp[2], self.budget, self.budget.phase()).digest()
            _stable(self.fd, self.stamp)
            self.basis_fd, self.basis_stamp = None, None
            bsize, bdigest, flags = 0, ZERO_HASH, 0
            if basis is not None:
                self.basis_fd, self.basis_stamp = _open_read(basis)
                self._stack.callback(os.close, self.basis_fd)
                bsize = self.basis_stamp[2]
                bdigest = _hash_at(self.basis_fd, bsize, self.budget, self.budget.phase()).digest()
                _stable(self.basis_fd, self.basis_stamp)
                flags = 1
            if operation_id is None:
                operation_id = sha256(b"QLF5/operation\0" + self.sender_pin + self.receiver_pin
                                      + struct.pack(">HQI", flags, self.stamp[2], SEGMENT_SIZE)
                                      + digest + struct.pack(">Q", bsize) + bdigest).digest()[:16]
            self.manifest = Manifest(operation_id, self.stamp[2], digest, bsize, bdigest, flags)
            self._prefix = sha256()
            self._prefix_offset = 0
        except BaseException:
            self._closed = True
            files._discard(self._stack.close)
            raise

    def __enter__(self):
        self._check_live()
        return self

    def __exit__(self, *exc):
        self.close()

    def _check_live(self):
        self._check_owner()
        if self._closed:
            raise ValueError("source is closed")
        _stable(self.fd, self.stamp)
        if self.basis_fd is not None:
            _stable(self.basis_fd, self.basis_stamp)

    def close(self):
        self._check_owner()
        if not self._closed:
            self._closed = True
            self._stack.close()

    def prefix(self, offset):
        self._check_live()
        _integer(offset, "prefix offset", self.manifest.size)
        if offset < self._prefix_offset:
            self._prefix, self._prefix_offset = sha256(), 0
        self._prefix = _hash_at(self.fd, offset, self.budget, self.budget.phase(),
                                offset=self._prefix_offset, previous=self._prefix)
        self._prefix_offset = offset
        self._check_live()
        return self._prefix.digest()

    def segment(self, offset):
        self._check_live()
        length = min(SEGMENT_SIZE, self.manifest.size - offset)
        end = self.budget.phase()
        data = _read_at(self.fd, offset, length, self.budget, end)
        basis = None
        if self.basis_fd is not None:
            blength = max(0, min(length, self.manifest.basis_size - offset))
            basis = _read_at(self.basis_fd, offset, blength, self.budget, end)
        self._check_live()
        pack = objects.encode(data, basis, self.manifest.operation_id, self.literal_only)
        self.budget.check(end)
        return Request(self.manifest, DATA, offset, length, pack)


def prepare_source(path, identity, peer, timeout=600, **options):
    return PreparedSource(path, identity, peer, timeout, **options)


@dataclass(frozen=True, slots=True)
class _Checkpoint:
    manifest: Manifest
    phase: int
    sender_pin: bytes
    receiver_pin: bytes
    service: bytes
    parent_dev: int
    parent_ino: int
    stage_dev: int
    stage_ino: int
    offset: int
    prefix_digest: bytes
    leaf: bytes
    stage_name: bytes

    def encode(self):
        if (self.phase not in (PREPARING, RECEIVING, COMMITTED)
                or not 1 <= len(self.leaf) <= 255 or b"/" in self.leaf or b"\0" in self.leaf
                or self.leaf in (b".", b"..") or len(self.stage_name) != 37
                or not self.stage_name.startswith(b"part-")
                or any(c not in b"0123456789abcdef" for c in self.stage_name[5:])):
            raise ValueError("invalid checkpoint fields")
        Response(self.manifest, COMMITTED if self.phase == COMMITTED else RECEIVING,
                 self.offset, self.prefix_digest)._validate()
        if self.phase == PREPARING and (self.stage_dev or self.stage_ino or self.offset or self.prefix_digest != EMPTY_HASH):
            raise ValueError("invalid preparing checkpoint")
        for value in (self.sender_pin, self.receiver_pin, self.service):
            _bytes(value, 32, "checkpoint identity")
        result = bytearray(768)
        result[:6] = b"QLC5\x01" + bytes([self.phase])
        result[8:160] = Request(self.manifest, STATUS).encode()
        result[160:192], result[192:224], result[224:256] = self.sender_pin, self.receiver_pin, self.service
        struct.pack_into(">QQQQQ", result, 256, self.parent_dev, self.parent_ino,
                         self.stage_dev, self.stage_ino, self.offset)
        result[296:328] = self.prefix_digest
        struct.pack_into(">H", result, 328, len(self.leaf))
        result[336:336 + len(self.leaf)] = self.leaf
        result[592:629] = self.stage_name
        result[736:] = sha256(result[:736]).digest()
        return bytes(result)

    @classmethod
    def decode(cls, raw):
        if (type(raw) is not bytes or len(raw) != 768 or raw[:5] != b"QLC5\x01"
                or raw[6:8] != bytes(2) or raw[330:336] != bytes(6)
                or raw[629:736] != bytes(107) or sha256(raw[:736]).digest() != raw[736:]):
            raise ValueError("invalid checkpoint encoding or checksum")
        req = Request.decode(raw[8:160])
        if req.kind != STATUS:
            raise ValueError("checkpoint manifest must be STATUS")
        leaflen = struct.unpack_from(">H", raw, 328)[0]
        if not 1 <= leaflen <= 255 or raw[336 + leaflen:592] != bytes(256 - leaflen):
            raise ValueError("invalid checkpoint leaf")
        dev, ino, sdev, sino, offset = struct.unpack_from(">QQQQQ", raw, 256)
        cp = cls(req.manifest, raw[5], raw[160:192], raw[192:224], raw[224:256],
                 dev, ino, sdev, sino, offset, raw[296:328], raw[336:336 + leaflen], raw[592:629])
        if cp.encode() != raw:
            raise ValueError("noncanonical checkpoint")
        return cp


class Store(crypto._Owned):
    def __init__(self, output, state_dir, identity, peer, *, basis=None,
                 maximum=DEFAULT_MAX_FILE, timeout=600, transfer_timeout=None,
                 expected_manifest=None, cancel=None, _file6=False):
        super().__init__()
        self._closed = False
        self._tainted = False
        self._stack = ExitStack()
        self.budget = _Budget(timeout, transfer_timeout, cancel)
        if expected_manifest is not None and not isinstance(expected_manifest, Manifest):
            raise TypeError("expected_manifest must be a Manifest")
        self.expected_manifest = expected_manifest
        self.maximum = _integer(maximum, "maximum file size")
        receiver, sender = _fingerprints(identity, peer)
        self.sender_pin, self.receiver_pin = sender, receiver
        self.service = crypto.service_id(crypto.FILE_SERVICE)
        self._cp = None
        self._stage_fd = None
        self._stage_stamp = None
        self._generation = 0
        self._requires_status = False
        self._prefix = sha256()
        self.resumed_from = 0
        self.encoded_size = 0
        try:
            self.parent, self.leaf = self._stack.enter_context(files.output_parent(output))
            if len(self.leaf) > 255:
                raise ValueError("output leaf exceeds portable checkpoint limit")
            parent_info = os.fstat(self.parent)
            self.parent_identity = parent_info.st_dev, parent_info.st_ino
            state_parent, state_leaf = self._stack.enter_context(files.output_parent(state_dir))
            try:
                os.mkdir(state_leaf, 0o700, dir_fd=state_parent)
                os.fsync(state_parent)
            except FileExistsError:
                pass
            self.state = os.open(state_leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=state_parent)
            self._stack.callback(os.close, self.state)
            info = os.fstat(self.state)
            if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise PermissionError("state directory requires owner-only permissions and ownership")
            if (info.st_dev, info.st_ino) == self.parent_identity:
                raise ValueError("state directory must differ from output parent")
            if info.st_dev != parent_info.st_dev:
                raise ValueError("state directory and output must be on the same filesystem")
            lockfd = os.open(b"lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=self.state)
            self._stack.callback(os.close, lockfd)
            _check_regular(os.fstat(lockfd), private=True)
            fcntl.flock(lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if type(_file6) is not bool:
                raise TypeError("invalid internal file profile")
            self._file6 = _file6
            def present(name):
                try:
                    os.stat(name, dir_fd=self.state, follow_symlinks=False)
                    return True
                except FileNotFoundError:
                    return False
            if present(b"qlf7.marker"):
                raise ValueError("QLF7 state cannot be opened by a legacy file profile")
            marked = present(b"qlf6.marker")
            if marked and not _file6:
                raise ValueError("QLF6 state cannot be opened by the legacy file profile")
            if _file6 and present(b"checkpoint") and not marked:
                raise ValueError("legacy checkpoint cannot be adopted as QLF6 state")
            self.basis_fd, self.basis_stamp = None, None
            self.basis_digest = ZERO_HASH
            if basis is not None:
                self.basis_fd, self.basis_stamp = _open_read(basis)
                self._stack.callback(os.close, self.basis_fd)
                self.basis_digest = _hash_at(self.basis_fd, self.basis_stamp[2], self.budget, self.budget.phase()).digest()
                _stable(self.basis_fd, self.basis_stamp)
            self._load()
            if (expected_manifest is not None and self.manifest is not None
                    and self.manifest != expected_manifest):
                raise ValueError("checkpoint differs from authorized file manifest")
        except BaseException:
            self._closed = True
            files._discard(self._stack.close)
            raise

    @property
    def manifest(self):
        return self._cp.manifest if self._cp is not None else None

    @property
    def offset(self):
        return self._cp.offset if self._cp is not None else 0

    @property
    def committed(self):
        return self._cp is not None and self._cp.phase == COMMITTED

    def __enter__(self):
        self._check_live()
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        self._check_owner()
        if not self._closed:
            self._closed = True
            self._stack.close()

    def _check_live(self):
        self._check_owner()
        if self._closed:
            raise ValueError("store is closed")
        if self._tainted:
            raise OSError("store requires reopen after a failed durable operation")
        if self.basis_fd is not None:
            _stable(self.basis_fd, self.basis_stamp)

    def _destination(self):
        try:
            return os.stat(self.leaf, dir_fd=self.parent, follow_symlinks=False)
        except FileNotFoundError:
            return None

    def _new_checkpoint(self, manifest, phase, stage_name, offset=0, prefix=EMPTY_HASH, stage_ids=(0, 0)):
        return _Checkpoint(manifest, phase, self.sender_pin, self.receiver_pin, self.service,
                           *self.parent_identity, *stage_ids, offset, prefix, self.leaf, stage_name)

    def _replace_checkpoint(self, cp):
        raw = cp.encode()
        temp = b"checkpoint.new-" + secrets.token_hex(16).encode()
        fd = None
        try:
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=self.state)
            _write_at(fd, raw, 0)
            os.fsync(fd)
            os.close(fd)
            fd = None
            os.replace(temp, b"checkpoint", src_dir_fd=self.state, dst_dir_fd=self.state)
            os.fsync(self.state)
        finally:
            if fd is not None:
                files._discard(os.close, fd)
            files._discard(os.unlink, temp, dir_fd=self.state)

    def _adopt_stage(self, fd, *, stamp=None):
        self._stage_fd = fd
        self._stack.callback(os.close, fd)
        self._stage_stamp = _stamp(os.fstat(fd)) if stamp is None else stamp

    def _load(self):
        try:
            fd = os.open(b"checkpoint", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self.state)
        except FileNotFoundError:
            return
        try:
            info = os.fstat(fd)
            _check_regular(info, private=True)
            if info.st_size != 768:
                raise ValueError("checkpoint must be exactly 768 bytes")
            raw = _read_at(fd, 0, 768, self.budget, self.budget.phase())
            cp = _Checkpoint.decode(raw)
        finally:
            files._discard(os.close, fd)
        if (cp.sender_pin != self.sender_pin or cp.receiver_pin != self.receiver_pin
                or cp.service != self.service or (cp.parent_dev, cp.parent_ino) != self.parent_identity
                or cp.leaf != self.leaf or cp.manifest.size > self.maximum):
            raise ValueError("checkpoint identities, output, or quota do not match")
        if not self._basis_matches(cp.manifest):
            raise ValueError("checkpoint basis does not match configured basis")
        self._cp = cp
        self._requires_status = True
        self.resumed_from = cp.offset
        try:
            fd = os.open(cp.stage_name, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self.state)
        except FileNotFoundError:
            if cp.phase != PREPARING:
                raise
            if self._destination() is not None:
                raise FileExistsError("output already exists without a prepared stage")
            return
        try:
            info = os.fstat(fd)
            _check_regular(info, private=True)
            if cp.phase == PREPARING:
                if info.st_size != 0:
                    raise ValueError("preparing stage must be empty")
            elif (info.st_dev, info.st_ino) != (cp.stage_dev, cp.stage_ino) or info.st_size < cp.offset:
                raise ValueError("checkpoint stage identity or length mismatch")
            if info.st_size > cp.manifest.size:
                raise ValueError("stage exceeds declared file size")
            prefix = _hash_at(fd, cp.offset, self.budget, self.budget.phase())
            # Retain the stamp from before hashing, including after adoption.
            # A changed inode must not inherit the old verified prefix hash.
            _stable(fd, _stamp(info))
            if prefix.digest() != cp.prefix_digest:
                raise ValueError("durable prefix digest mismatch")
            destination = self._destination()
            if destination is not None and (destination.st_dev, destination.st_ino) != (info.st_dev, info.st_ino):
                raise FileExistsError("output names a different inode")
            if cp.phase == COMMITTED and (destination is None or info.st_size != cp.manifest.size):
                raise ValueError("committed output is missing or changed")
            self._prefix = prefix
            self._adopt_stage(fd, stamp=_stamp(info))
            fd = None
        finally:
            if fd is not None:
                files._discard(os.close, fd)

    def _basis_matches(self, manifest):
        if bool(manifest.flags) != (self.basis_fd is not None):
            return False
        return not manifest.flags or (manifest.basis_size == self.basis_stamp[2]
                                      and manifest.basis_digest == self.basis_digest)

    def _validate_stage(self, *, allow_missing=False):
        self._check_live()
        if self._stage_fd is None:
            if allow_missing:
                return
            raise ValueError("missing stage")
        _stable(self._stage_fd, self._stage_stamp)
        named = os.stat(self._cp.stage_name, dir_fd=self.state, follow_symlinks=False)
        if (named.st_dev, named.st_ino) != self._stage_stamp[:2] or not stat.S_ISREG(named.st_mode):
            raise ValueError("staged file was replaced")
        if named.st_uid != os.geteuid() or named.st_mode & 0o077:
            raise PermissionError("stage permissions changed")

    def _ensure_receiving(self):
        cp = self._cp
        if cp.phase == PREPARING:
            if self._destination() is not None:
                raise FileExistsError("output already exists")
            if self._stage_fd is None:
                fd = os.open(cp.stage_name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=self.state)
                self._adopt_stage(fd)
            self._validate_stage()
            if self._stage_stamp[2]:
                raise ValueError("preparing stage must be empty")
            os.fsync(self._stage_fd)
            os.fsync(self.state)
            info = os.fstat(self._stage_fd)
            cp = self._new_checkpoint(cp.manifest, RECEIVING, cp.stage_name,
                                      stage_ids=(info.st_dev, info.st_ino))
            stamp = _stamp(info)
            self._replace_checkpoint(cp)
            self._cp, self._stage_stamp = cp, stamp
        else:
            self._validate_stage()
            if self._stage_stamp[2] > cp.offset:
                os.ftruncate(self._stage_fd, cp.offset)
            os.fsync(self._stage_fd)
            self._stage_stamp = _stamp(os.fstat(self._stage_fd))

    def _finish_publish(self):
        self._validate_stage()
        cp = self._cp
        if self._stage_stamp[2] != cp.manifest.size:
            raise ValueError("stage is not complete")
        destination = self._destination()
        if destination is None:
            os.link(cp.stage_name, self.leaf, src_dir_fd=self.state, dst_dir_fd=self.parent, follow_symlinks=False)
        elif (destination.st_dev, destination.st_ino) != self._stage_stamp[:2]:
            raise FileExistsError("output names a different inode")
        os.fsync(self._stage_fd)
        os.fsync(self.parent)
        info = os.fstat(self._stage_fd)
        final = self._new_checkpoint(cp.manifest, COMMITTED, cp.stage_name, cp.manifest.size,
                                     cp.manifest.digest, (info.st_dev, info.st_ino))
        stamp = _stamp(info)
        self._replace_checkpoint(final)
        self._cp, self._stage_stamp = final, stamp

    def _planned(self, response, action):
        generation = self._generation
        used = False

        def commit():
            nonlocal used
            self._check_live()
            if used or generation != self._generation:
                raise RuntimeError("prepared file operation is stale or already used")
            used = True
            try:
                action()
            except BaseException:
                self._tainted = True
                raise
            self._generation += 1
        return transport.PreparedReply(response.encode(), commit)

    def _commit_verified_extent(self, length):
        """QLF6-only prefix advance over bytes already written and fsynced.

        The caller has independently verified every shard and its durable
        journal. This helper retains QLC5's unchanged prefix/publication rules;
        no normal QLF5 request invokes it or bypasses its DATA validation.
        """
        self._check_live()
        cp = self._cp
        if not self._file6 or cp is None or cp.phase != RECEIVING:
            raise ValueError("verified extent requires a receiving checkpoint")
        expected = min(SEGMENT_SIZE, cp.manifest.size - cp.offset)
        if type(length) is not int or length <= 0 or length != expected:
            raise ValueError("invalid verified extent geometry")
        end = self.budget.phase()
        try:
            self._validate_stage()
            offset = cp.offset + length
            if self._stage_stamp[2] != offset:
                raise ValueError("verified extent differs from staged length")
            prefix = _hash_at(self._stage_fd, offset, self.budget, end,
                              offset=cp.offset, previous=self._prefix)
            self._validate_stage()
            if offset == cp.manifest.size and prefix.digest() != cp.manifest.digest:
                raise ValueError("complete file digest differs from manifest")
            os.fsync(self._stage_fd)
            nextcp = self._new_checkpoint(cp.manifest, RECEIVING, cp.stage_name, offset,
                                          prefix.digest(), (cp.stage_dev, cp.stage_ino))
            self._replace_checkpoint(nextcp)
            self._cp, self._prefix = nextcp, prefix
            self._stage_stamp = _stamp(os.fstat(self._stage_fd))
            self._requires_status = False
            self._generation += 1
        except BaseException:
            self._tainted = True
            raise

    @crypto._exclusive
    def prepare(self, raw):
        """Validate and plan one request; only the returned commit mutates disk."""
        self._check_live()
        req = Request.decode(raw)
        m = req.manifest
        end = self.budget.phase()
        self.budget.check(end)
        noop = lambda: None
        if self.expected_manifest is not None and m != self.expected_manifest:
            return self._planned(Response(m, REJECTED), noop)
        if m.size > self.maximum or not self._basis_matches(m):
            return self._planned(Response(m, REJECTED), noop)
        if self._cp is not None and m != self._cp.manifest:
            return self._planned(Response(m, CONFLICT), noop)
        if self._cp is None:
            if self._destination() is not None:
                return self._planned(Response(m, CONFLICT), noop)
            if req.kind == STATUS:
                return self._planned(Response(m, ABSENT), noop)
            if req.kind != BEGIN:
                return self._planned(Response(m, REJECTED), noop)
            cp = self._new_checkpoint(m, PREPARING, b"part-" + secrets.token_hex(16).encode())

            def begin():
                self.budget.check(end)
                if self._destination() is not None:
                    raise FileExistsError("output appeared before BEGIN commit")
                self._replace_checkpoint(cp)
                self._cp = cp
                self._ensure_receiving()
            return self._planned(Response(m, RECEIVING), begin)
        if self._requires_status and req.kind != STATUS:
            return self._planned(Response(m, REJECTED), noop)
        cp = self._cp
        self._validate_stage(allow_missing=cp.phase == PREPARING)
        if cp.phase == COMMITTED:
            current = _hash_at(self._stage_fd, m.size, self.budget, end).digest()
            self._validate_stage()
            destination = self._destination()
            if current != m.digest or destination is None or (destination.st_dev, destination.st_ino) != self._stage_stamp[:2]:
                raise ValueError("committed file no longer matches its manifest")

            def affirm():
                self.budget.check(end)
                self._validate_stage()
                named = self._destination()
                if named is None or (named.st_dev, named.st_ino) != self._stage_stamp[:2]:
                    raise ValueError("committed output changed before affirmation")
                self._requires_status = False
            return self._planned(Response(m, COMMITTED, m.size, m.digest), affirm)
        if req.kind == STATUS:
            # Reopening may leave data beyond the last durable checkpoint. It
            # becomes safe to resume only after truncation and fsync succeed.
            if cp.phase != PREPARING:
                actual = _hash_at(self._stage_fd, cp.offset, self.budget, end).digest()
                if actual != cp.prefix_digest:
                    raise ValueError("durable prefix changed before STATUS")
                self._validate_stage()
                destination = self._destination()
                if destination is not None:
                    if (destination.st_dev, destination.st_ino) != self._stage_stamp[:2]:
                        raise FileExistsError("output names a different inode")
                    if cp.offset != m.size or actual != m.digest:
                        raise ValueError("incomplete checkpoint cannot reconcile published file")

                    # Finish a link-before-journal crash in this STATUS
                    # transaction, just as the Rust receiver does.
                    def recover_published():
                        self.budget.check(end)
                        self._finish_publish()
                        self._requires_status = False
                    return self._planned(Response(m, COMMITTED, m.size, m.digest), recover_published)

            def recover():
                self.budget.check(end)
                self._ensure_receiving()
                self._requires_status = False
            return self._planned(Response(m, RECEIVING, cp.offset, cp.prefix_digest), recover)
        if req.kind == BEGIN:
            return self._planned(Response(m, RECEIVING, cp.offset, cp.prefix_digest), noop)
        if cp.phase != RECEIVING:
            return self._planned(Response(m, REJECTED), noop)
        if req.kind == DATA:
            if req.offset != cp.offset:
                return self._planned(Response(m, REJECTED), noop)
            basis = None
            if m.flags:
                blength = max(0, min(req.length, m.basis_size - req.offset))
                basis = _read_at(self.basis_fd, req.offset, blength, self.budget, end)
                _stable(self.basis_fd, self.basis_stamp)
            obj = objects.decode(req.payload, basis)
            if obj.operation_id != m.operation_id or len(obj.data) != req.length:
                raise ValueError("decoded file segment differs from request")
            prefix = self._prefix.copy()
            prefix.update(obj.data)
            offset = cp.offset + req.length
            if offset == m.size and prefix.digest() != m.digest:
                raise ValueError("complete file digest differs from manifest")
            nextcp = self._new_checkpoint(m, RECEIVING, cp.stage_name, offset,
                                          prefix.digest(), (cp.stage_dev, cp.stage_ino))

            def append():
                self.budget.check(end)
                self._validate_stage()
                if self._stage_stamp[2] != cp.offset:
                    raise ValueError("stage must be reconciled before DATA")
                _write_at(self._stage_fd, obj.data, cp.offset, self.budget, end)
                os.fsync(self._stage_fd)
                info = os.fstat(self._stage_fd)
                stamp = _stamp(info)
                self._replace_checkpoint(nextcp)
                self._cp, self._prefix, self._stage_stamp = nextcp, prefix, stamp
                self.encoded_size += len(req.payload)
            return self._planned(Response(m, RECEIVING, offset, prefix.digest()), append)
        if req.kind == COMMIT:
            if cp.offset != m.size:
                return self._planned(Response(m, REJECTED), noop)
            actual = _hash_at(self._stage_fd, m.size, self.budget, end).digest()
            self._validate_stage()
            if actual != m.digest:
                raise ValueError("complete staged file digest mismatch")
            destination = self._destination()
            if destination is not None and (destination.st_dev, destination.st_ino) != self._stage_stamp[:2]:
                return self._planned(Response(m, CONFLICT), noop)

            def publish():
                self.budget.check(end)
                self._finish_publish()
            return self._planned(Response(m, COMMITTED, m.size, m.digest), publish)
        raise ValueError("unknown file operation")

    def receipt(self):
        if not self.committed:
            raise ValueError("file is not committed")
        m = self._cp.manifest
        return FileReceipt(m.operation_id, m.digest, m.size, self.resumed_from, self.encoded_size)


# Public alias used by callers that express planning explicitly.
Store.plan = Store.prepare


def _report_progress(callback, offset):
    # Progress is diagnostic. In particular, a reporting failure must never
    # undo a durable commit or change an authenticated COMMITTED receipt.
    if callback is not None:
        try:
            callback(offset)
        except Exception:
            pass


def send_file_on(sock, addr, identity, peer, source, timeout=600, *, basis=None,
                 operation_id=None, literal_only=False, transfer_timeout=None, progress=None, suite=1):
    """Send or reconcile a whole file using fresh authenticated segment sessions."""
    wire.validate_suite(suite)
    if not isinstance(source, PreparedSource):
        with prepare_source(source, identity, peer, timeout, basis=basis, operation_id=operation_id,
                            literal_only=literal_only, transfer_timeout=transfer_timeout) as prepared:
            return send_file_on(sock, addr, identity, peer, prepared, progress=progress, suite=suite)
    source._check_live()
    if (basis is not None or operation_id is not None or literal_only or transfer_timeout is not None):
        raise ValueError("prepared source options cannot be replaced")
    sender, receiver = _fingerprints(identity, peer)
    if (sender, receiver) != (source.sender_pin, source.receiver_pin):
        raise ValueError("prepared source identities differ from the transfer")
    if not source._operation_lock.acquire(blocking=False):
        raise RuntimeError("prepared source is already in use")
    try:
        return _send_prepared(sock, addr, identity, peer, source, progress, suite=suite)
    finally:
        source._operation_lock.release()


def _send_prepared(sock, addr, identity, peer, source, progress_callback=None, *, suite=1):
    m = source.manifest
    confirmed = 0
    observed_receiving = False
    resumed = None
    encoded_size = 0
    outcome = "not-sent"
    retries = 0
    previous_progress = None
    request = Request(m, STATUS)
    try:
        with transport.FileSender(sock, identity, peer, suite=suite) as sender:
            while True:
                source._check_live()
                end = source.budget.phase()
                try:
                    raw = sender.send_request(addr, request.encode(), end=end)
                    outcome = "unconfirmed"
                    response = Response.decode(raw)
                    if response.manifest != m:
                        raise ValueError("file response manifest mismatch")
                except transport.SendError as exc:
                    if exc.outcome != "not-sent":
                        outcome = "unconfirmed"
                    retries += 1
                    if retries > 3:
                        raise
                    source.budget.check(end)
                    request = Request(m, STATUS)
                    continue
                if response.state == CONFLICT:
                    raise FileExistsError("receiver already has a conflicting file operation")
                if response.state == REJECTED:
                    retries += 1
                    if retries > 3:
                        raise ValueError("receiver repeatedly rejected file operation")
                    request = Request(m, STATUS)
                    continue
                if response.state == ABSENT:
                    if observed_receiving:
                        raise ValueError("receiver durable state regressed to ABSENT")
                    if request.kind != STATUS:
                        raise ValueError("unexpected ABSENT file response")
                    progress = (ABSENT, 0)
                    request = Request(m, BEGIN)
                else:
                    if response.offset < confirmed:
                        raise ValueError("receiver durable offset regressed")
                    if request.kind == DATA and response.state == RECEIVING and response.offset != request.offset + request.length:
                        raise ValueError("DATA receipt has an unexpected durable offset")
                    if source.prefix(response.offset) != response.prefix_digest:
                        raise ValueError("receiver prefix does not match local source")
                    if resumed is None:
                        resumed = response.offset
                    observed_receiving = True
                    confirmed = response.offset
                    _report_progress(progress_callback, confirmed)
                    if response.state == COMMITTED:
                        return FileReceipt(m.operation_id, m.digest, m.size, resumed, encoded_size)
                    progress = (RECEIVING, confirmed)
                    if confirmed < m.size:
                        request = source.segment(confirmed)
                        encoded_size += len(request.payload)
                    else:
                        request = Request(m, COMMIT, m.size)
                if progress != previous_progress:
                    retries = 0
                    previous_progress = progress
                else:
                    retries += 1
                    if retries > 3:
                        raise ValueError("receiver made no durable progress")
    except Exception as exc:
        if isinstance(exc, FileTransferError):
            raise
        raise FileTransferError(m.operation_id, confirmed, outcome, exc) from exc


def receive_file_on(sock, identity, peer, store, timeout=600, *, transfer_timeout=None, credit=2048, progress=None, suite=1):
    """Serve one durable file operation, including bounded final reconciliation."""
    wire.validate_suite(suite)
    if not isinstance(store, Store):
        raise TypeError("receive_file_on requires an open Store")
    store._check_live()
    if transfer_timeout is not None:
        raise ValueError("overall deadline must be established when opening the store")
    receiver, sender = _fingerprints(identity, peer)
    if (sender, receiver) != (store.sender_pin, store.receiver_pin):
        raise ValueError("store identities differ from the receiver")
    final_end = None
    application_failure = False
    try:
        with transport.FileReceiver(sock, identity, peer, credit, suite=suite) as listener:
            while True:
                affirmed = False

                def prepare(raw):
                    nonlocal affirmed, application_failure
                    try:
                        prepared = store.prepare(raw)
                    except Exception:
                        application_failure = True
                        raise
                    response = Response.decode(prepared.response)
                    commit = prepared.commit

                    def apply():
                        nonlocal affirmed, application_failure
                        try:
                            commit()
                        except Exception:
                            application_failure = True
                            raise
                        affirmed = response.state == COMMITTED and response.manifest == store.manifest
                        _report_progress(progress, store.offset)
                    return transport.PreparedReply(prepared.response, apply)

                admission = final_end if final_end is not None else store.budget.phase()
                result = listener.receive_request(prepare, store.budget.phase_seconds,
                                                  admission_end=admission, end=store.budget.end,
                                                  stop_on_close=store.committed and final_end is not None)
                if result is None:
                    if store.committed and final_end is not None:
                        return store.receipt()
                    raise TimeoutError("file listener ended before commitment")
                if affirmed:
                    final_end = time.monotonic() + transport.HORIZON
                    if store.budget.end is not None:
                        final_end = min(final_end, store.budget.end)
    except Exception as exc:
        if (store.committed and final_end is not None and not application_failure
                and isinstance(exc, (TimeoutError, OSError))):
            return store.receipt()
        m = store.manifest
        raise FileReceiveError(m.operation_id if m else None, store.offset, exc) from exc
