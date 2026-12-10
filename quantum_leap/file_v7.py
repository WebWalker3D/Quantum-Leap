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
"""QLF7 progressive, verified ranges and durable sparse files over unchanged QLS6.

An offered generation authorizes a quiescent source, not a precomputed content
hash. Descriptors authenticate individual blocks on demand. Only the final
independently checked SHA-256 and SRP/4 seal authorize whole-file publication.
"""
from collections import deque
from contextlib import ExitStack
from dataclasses import dataclass
import fcntl
from hashlib import sha256
import os
import secrets
import stat
import struct
import time

from . import crypto, file_transfer as ft, files, session, transport, wire

MIN_BLOCK = 65536
MAX_BLOCK = 67108864
MAX_BLOCKS = 1048576
MAX_FILE_SIZE = MAX_BLOCK * MAX_BLOCKS
DEFAULT_MAX_FILE = ft.DEFAULT_MAX_FILE
MAX_READ = 8 * 1024 * 1024
MAX_INFLIGHT = 4
ROTATE_BYTES = 256 * 1024 * 1024
ROTATE_RECORDS = 524288
OFFER, DEMAND, BLOCK, VERIFIED, SEAL_REQUEST, SEAL, RECEIPT, ROTATE, ROTATE_ACK, CLOSE_READER, CLOSE_ACK, ERROR = range(1, 13)
SEALED, COMMITTED = 1, 2
_MANIFEST = struct.Struct(">4sBBH16sQII32s")
_DEMAND = struct.Struct(">QQB7s32s")
_BLOCK = struct.Struct(">QQQIB3s32s")
_RECEIPT = struct.Struct(">16s32s32sQQQQ")
_MARKER, _STAGE, _HINTS, _SEAL = b"qlf7.marker", b"qlf7.stage", b"qlf7.hints", b"qlf7.seal"
_MAX_METADATA_TEMPS = 64
_ZERO = bytes(32)
FileTransferError = ft.FileTransferError
FileReceiveError = ft.FileReceiveError


def _u64(value, name):
    return ft._integer(value, name, (1 << 64) - 1)


def choose_block_size(size):
    ft._integer(size, "QLF7 file size", MAX_FILE_SIZE)
    block = MIN_BLOCK
    while (size + block - 1) // block > MAX_BLOCKS:
        block *= 2
    return block


@dataclass(frozen=True, slots=True)
class Manifest:
    operation_id: bytes
    size: int
    generation: bytes
    block_size: int = MIN_BLOCK

    def __post_init__(self):
        ft._bytes(self.operation_id, 16, "operation ID")
        ft._bytes(self.generation, 32, "generation")
        if type(self.block_size) is not int or self.block_size != choose_block_size(self.size):
            raise ValueError("noncanonical QLF7 block geometry")

    @property
    def count(self):
        return (self.size + self.block_size - 1) // self.block_size

    @property
    def flags(self):
        return 0

    def encode(self):
        return _MANIFEST.pack(b"QLF7", 1, 0, 0, self.operation_id, self.size,
                              self.block_size, self.count, self.generation)

    @classmethod
    def decode(cls, raw):
        if type(raw) is not bytes or len(raw) != 72:
            raise ValueError("invalid QLF7 manifest length")
        magic, version, flags, reserved, op, size, block, count, generation = _MANIFEST.unpack(raw)
        if (magic, version, flags, reserved) != (b"QLF7", 1, 0, 0):
            raise ValueError("unsupported QLF7 manifest")
        result = cls(op, size, generation, block)
        if result.count != count:
            raise ValueError("QLF7 manifest block count differs")
        return result


@dataclass(frozen=True, slots=True)
class FileReceipt(ft.FileReceipt):
    profile: str = "qlf7"
    merkle_root: bytes = _ZERO
    verified_shards: int = 0
    resumed_bytes: int = 0


@dataclass(frozen=True, slots=True)
class PartialOutcome:
    operation_id: bytes
    size: int
    verified_blocks: int
    verified_bytes: int
    resumed_bytes: int = 0
    encoded_size: int = 0
    sealed: bool = False
    profile: str = "qlf7"
    offset: int = 0
    resumed_from: int = 0

    @property
    def completed(self):
        return False


def generation_hash(source_pin, dev, ino, size, mtime_seconds, mtime_nanos,
                    ctime_seconds, ctime_nanos, block_size):
    ft._bytes(source_pin, 32, "source pin")
    values = (dev, ino, size, mtime_seconds, mtime_nanos, ctime_seconds, ctime_nanos, block_size)
    for value in values:
        _u64(value, "source generation field")
    if mtime_nanos >= 10**9 or ctime_nanos >= 10**9:
        raise ValueError("invalid source nanosecond field")
    return sha256(b"QLF7/generation\0" + source_pin + struct.pack(">8Q", *values)).digest()


def operation_id(sender_pin, receiver_pin, generation, size, block_size):
    for value in (sender_pin, receiver_pin, generation):
        ft._bytes(value, 32, "operation identity")
    _u64(size, "operation size")
    _u64(block_size, "operation block size")
    return sha256(b"QLF7/operation\0" + sender_pin + receiver_pin + generation
                  + struct.pack(">QQ", size, block_size)).digest()[:16]


def chunk_hash(data):
    if type(data) is not bytes:
        raise TypeError("SRP/4 chunk requires immutable bytes")
    digest = sha256(b"SRP/4 chunk\0" + struct.pack(">Q", len(data)))
    digest.update(data)
    return digest.digest()


def leaf_hash(index, offset, length, digest):
    for value in (index, offset, length):
        _u64(value, "SRP/4 leaf field")
    ft._bytes(digest, 32, "SRP/4 chunk digest")
    return sha256(b"SRP/4 leaf\0" + struct.pack(">QQQ", index, offset, length) + digest).digest()


def node_hash(left, right):
    ft._bytes(left, 32, "left SRP/4 child")
    ft._bytes(right, 32, "right SRP/4 child")
    return sha256(b"SRP/4 node\0" + left + right).digest()


class _Merkle:
    """Logarithmic frontier; odd children are duplicated at every level."""
    def __init__(self, size, block_size):
        _u64(size, "SRP/4 size")
        _u64(block_size, "SRP/4 block size")
        if not block_size or (size + block_size - 1) // block_size > MAX_BLOCKS:
            raise ValueError("invalid SRP/4 geometry")
        self.size, self.block_size = size, block_size
        self.count = (size + block_size - 1) // block_size
        self.next, self.frontier = 0, []

    def push(self, digest):
        if self.next >= self.count:
            raise ValueError("too many SRP/4 chunks")
        offset = self.next * self.block_size
        value = leaf_hash(self.next, offset, min(self.block_size, self.size - offset), digest)
        self.next += 1
        level = 0
        while level < len(self.frontier) and self.frontier[level] is not None:
            value = node_hash(self.frontier[level], value)
            self.frontier[level] = None
            level += 1
        if level == len(self.frontier):
            self.frontier.append(value)
        else:
            self.frontier[level] = value

    def seal(self):
        if self.next != self.count:
            raise ValueError("incomplete SRP/4 tree")
        root, height = None, 0
        for level, value in enumerate(self.frontier):
            if value is None:
                continue
            if root is None:
                root, height = value, level
            else:
                while height < level:
                    root, height = node_hash(root, root), height + 1
                root, height = node_hash(value, root), level + 1
        if root is None:
            root = sha256(b"SRP/4 empty\0").digest()
        return sha256(b"SRP/4 merkle seal\0" + struct.pack(">QQQ", self.size, self.block_size, self.count)
                      + root).digest()


def merkle_seal(size, block_size, digests):
    tree = _Merkle(size, block_size)
    for digest in digests:
        tree.push(digest)
    return tree.seal()


def _extent(manifest, index):
    if type(index) is not int or not 0 <= index < manifest.count:
        raise ValueError("invalid QLF7 block index")
    offset = index * manifest.block_size
    return offset, min(manifest.block_size, manifest.size - offset)


def _has(bits, index):
    return bool(bits[index >> 3] & (1 << (index & 7)))


def _set(bits, index):
    bits[index >> 3] |= 1 << (index & 7)


def _prefix(manifest, bits):
    for index in range(manifest.count):
        if not _has(bits, index):
            return index * manifest.block_size
    return manifest.size


class PreparedSource(crypto._Owned):
    """Pinned descriptor and stat-only generation; preparation never reads payload."""
    def __init__(self, path, identity, peer, timeout=600, *, basis=None, operation_id=None,
                 literal_only=False, transfer_timeout=None, cancel=None, maximum=MAX_FILE_SIZE):
        super().__init__()
        if basis is not None:
            raise ValueError("QLF7 does not select an external basis")
        if type(literal_only) is not bool:
            raise TypeError("literal_only must be a boolean")
        ft._integer(maximum, "maximum source size", MAX_FILE_SIZE)
        self.budget = ft._Budget(timeout, transfer_timeout, cancel)
        self.sender_pin, self.receiver_pin = ft._fingerprints(identity, peer)
        self.literal_only, self._closed, self.fd = literal_only, False, None
        try:
            end = self.budget.phase()
            self.fd, self.stamp = ft._open_read(path)
            dev, ino, size, mtime, ctime = self.stamp
            if size > maximum:
                raise ValueError("source exceeds maximum file size")
            block = choose_block_size(size)
            generation = generation_hash(self.sender_pin, dev, ino, size, mtime // 10**9,
                                         mtime % 10**9, ctime // 10**9, ctime % 10**9, block)
            op = operation_id
            if op is None:
                op = globals()["operation_id"](self.sender_pin, self.receiver_pin, generation, size, block)
            self.manifest = Manifest(op, size, generation, block)
            self._descriptors = bytearray(self.manifest.count * 32)
            self._seen = bytearray((self.manifest.count + 7) // 8)
            self.budget.check(end)
            self._check_live()
        except BaseException:
            self._closed = True
            if self.fd is not None:
                files._discard(os.close, self.fd)
            raise

    def __enter__(self):
        self._check_live()
        return self

    def __exit__(self, *_):
        self.close()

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

    def block(self, index, *, end=None):
        self._check_live()
        offset, length = _extent(self.manifest, index)
        end = self.budget.phase() if end is None else end
        data = ft._read_at(self.fd, offset, length, self.budget, end)
        digest = chunk_hash(data)
        self._check_live()
        self.budget.check(end)
        start = index * 32
        if _has(self._seen, index) and self._descriptors[start:start + 32] != digest:
            raise ValueError("QLF7 source descriptor changed")
        self._descriptors[start:start + 32] = digest
        _set(self._seen, index)
        return data, digest

    def seal(self, *, end=None):
        self._check_live()
        end = self.budget.phase() if end is None else end
        whole, tree = sha256(), _Merkle(self.manifest.size, self.manifest.block_size)
        for index in range(self.manifest.count):
            data, digest = self.block(index, end=end)
            whole.update(data)
            tree.push(digest)
        self._check_live()
        self.budget.check(end)
        return whole.digest(), tree.seal()


def prepare_source(path, identity, peer, timeout=600, **options):
    return PreparedSource(path, identity, peer, timeout, **options)


@dataclass(frozen=True, slots=True)
class Marker:
    manifest: Manifest
    sender_pin: bytes
    receiver_pin: bytes
    parent_dev: int
    parent_ino: int
    stage_dev: int
    stage_ino: int
    leaf: bytes


def encode_marker(manifest, sender_pin, receiver_pin, parent_dev, parent_ino, stage_dev, stage_ino, leaf):
    if not isinstance(manifest, Manifest):
        raise TypeError("marker requires a QLF7 manifest")
    ft._bytes(sender_pin, 32, "sender pin")
    ft._bytes(receiver_pin, 32, "receiver pin")
    for value in (parent_dev, parent_ino, stage_dev, stage_ino):
        _u64(value, "marker inode binding")
    if (type(leaf) is not bytes or not 1 <= len(leaf) <= 255 or leaf in (b".", b"..")
            or b"/" in leaf or b"\0" in leaf):
        raise ValueError("invalid marker destination leaf")
    raw = bytearray(512)
    raw[:5] = b"QFC7\x01"
    raw[8:80], raw[80:112], raw[112:144] = manifest.encode(), sender_pin, receiver_pin
    struct.pack_into(">QQQQH", raw, 144, parent_dev, parent_ino, stage_dev, stage_ino, len(leaf))
    raw[178:178 + len(leaf)] = leaf
    raw[480:] = sha256(raw[:480]).digest()
    return bytes(raw)


def decode_marker(raw):
    if (type(raw) is not bytes or len(raw) != 512 or raw[:8] != b"QFC7\x01\0\0\0"
            or raw[433:480] != bytes(47) or sha256(raw[:480]).digest() != raw[480:]):
        raise ValueError("invalid QLF7 marker encoding or checksum")
    pdev, pino, sdev, sino, length = struct.unpack_from(">QQQQH", raw, 144)
    if not 1 <= length <= 255 or raw[178 + length:433] != bytes(255 - length):
        raise ValueError("invalid QLF7 marker leaf padding")
    result = Marker(Manifest.decode(raw[8:80]), raw[80:112], raw[112:144],
                    pdev, pino, sdev, sino, raw[178:178 + length])
    if encode_marker(result.manifest, result.sender_pin, result.receiver_pin, result.parent_dev,
                     result.parent_ino, result.stage_dev, result.stage_ino, result.leaf) != raw:
        raise ValueError("noncanonical QLF7 marker")
    return result


def encode_hint(manifest, index, digest):
    _extent(manifest, index)
    ft._bytes(digest, 32, "hint digest")
    return digest + sha256(b"QLF7/hint\0" + manifest.encode() + struct.pack(">Q", index) + digest).digest()


def decode_hint(manifest, index, raw):
    _extent(manifest, index)
    if type(raw) is not bytes or len(raw) != 64:
        return None
    return raw[:32] if encode_hint(manifest, index, raw[:32]) == raw else None


@dataclass(frozen=True, slots=True)
class Seal:
    operation_id: bytes
    generation: bytes
    digest: bytes
    merkle_root: bytes
    size: int
    phase: int


def encode_seal(manifest, digest, merkle, phase=SEALED):
    if phase not in (SEALED, COMMITTED) or type(phase) is not int:
        raise ValueError("invalid QLF7 seal phase")
    ft._bytes(digest, 32, "final file digest")
    ft._bytes(merkle, 32, "final SRP/4 seal")
    raw = (b"QFS7\x01" + bytes([phase]) + bytes(2) + manifest.operation_id + manifest.generation
           + digest + merkle + struct.pack(">Q", manifest.size))
    return raw + sha256(raw).digest()


def decode_seal(raw):
    if (type(raw) is not bytes or len(raw) != 160 or raw[:5] != b"QFS7\x01"
            or raw[5] not in (SEALED, COMMITTED) or raw[6:8] != bytes(2)
            or sha256(raw[:128]).digest() != raw[128:]):
        raise ValueError("invalid QLF7 seal checkpoint")
    return Seal(raw[8:24], raw[24:56], raw[56:88], raw[88:120],
                int.from_bytes(raw[120:128], "big"), raw[5])


def _private_read(parent, name, length, budget):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        info = os.fstat(fd)
        ft._check_regular(info, private=True)
        if info.st_size != length or info.st_nlink != 1:
            raise ValueError("invalid QLF7 metadata file")
        raw = ft._read_at(fd, 0, length, budget, budget.phase())
        ft._stable(fd, ft._stamp(info))
        return raw
    finally:
        files._discard(os.close, fd)


def _metadata_temp_limit(name):
    """Only the exact Python/Rust internal namespaces are disposable metadata."""
    for prefix, maximum in ((b"qlf7.marker.new-", 512), (b"qlf7.seal.new-", 160), (b"qlf7.new-", 512)):
        if (len(name) == len(prefix) + 32 and name.startswith(prefix)
                and all(value in b"0123456789abcdef" for value in name[len(prefix):])):
            return maximum
    return None


class Store(crypto._Owned):
    """An exclusive sparse cache; hints never authorize reads or publication."""
    def __init__(self, output, state_dir, identity, peer, *, basis=None,
                 maximum=DEFAULT_MAX_FILE, timeout=600, transfer_timeout=None,
                 expected_manifest=None, cancel=None):
        super().__init__()
        if basis is not None:
            raise ValueError("QLF7 does not select an external basis")
        if expected_manifest is not None and not isinstance(expected_manifest, Manifest):
            raise TypeError("expected_manifest must be a QLF7 Manifest")
        self.budget = ft._Budget(timeout, transfer_timeout, cancel)
        self.maximum = ft._integer(maximum, "maximum file size", MAX_FILE_SIZE)
        self.expected_manifest = expected_manifest
        receiver, sender = ft._fingerprints(identity, peer)
        self.sender_pin, self.receiver_pin = sender, receiver
        self._stack, self._closed, self._tainted = ExitStack(), False, False
        self._manifest = self._marker = self._seal = None
        self._stage_fd = self._hints_fd = None
        self._stage_stamp = self._hints_identity = None
        self._verified = self._reused = self._descriptors = bytearray()
        self.verified_blocks = self.verified_bytes = self.resumed_bytes = self.encoded_size = 0
        try:
            self.parent, self.leaf = self._stack.enter_context(files.output_parent(output))
            if len(self.leaf) > 255:
                raise ValueError("output leaf exceeds portable checkpoint limit")
            info = os.fstat(self.parent)
            self.parent_identity = info.st_dev, info.st_ino
            state_parent, state_leaf = self._stack.enter_context(files.output_parent(state_dir))
            try:
                os.mkdir(state_leaf, 0o700, dir_fd=state_parent)
                os.fsync(state_parent)
            except FileExistsError:
                pass
            self.state = os.open(state_leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=state_parent)
            self._stack.callback(os.close, self.state)
            state_info = os.fstat(self.state)
            if state_info.st_uid != os.geteuid() or state_info.st_mode & 0o077:
                raise PermissionError("state directory requires owner-only permissions and ownership")
            if state_info.st_dev != info.st_dev or (state_info.st_dev, state_info.st_ino) == self.parent_identity:
                raise ValueError("QLF7 state must be a separate directory on the output filesystem")
            self._state_parent, self._state_leaf = state_parent, state_leaf
            self._state_identity = state_info.st_dev, state_info.st_ino
            lock = os.open(b"lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=self.state)
            self._stack.callback(os.close, lock)
            lock_info = os.fstat(lock)
            ft._check_regular(lock_info, private=True)
            if lock_info.st_nlink != 1 or lock_info.st_size:
                raise ValueError("invalid QLF7 lock file")
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._lock_fd, self._lock_identity = lock, (lock_info.st_dev, lock_info.st_ino)
            names = self._cleanup_metadata_temps()
            if _MARKER not in names:
                if _SEAL in names:
                    raise ValueError("unmarked QLF7 seal cannot be adopted")
                for name in (_STAGE, _HINTS):
                    if name in names:
                        self._open_data(name, empty=True)
                if self._destination() is not None:
                    raise FileExistsError("output already exists without a QLF7 marker")
            else:
                self._marker = decode_marker(_private_read(self.state, _MARKER, 512, self.budget))
                marker = self._marker
                if (marker.sender_pin != sender or marker.receiver_pin != receiver
                        or (marker.parent_dev, marker.parent_ino) != self.parent_identity or marker.leaf != self.leaf):
                    raise ValueError("QLF7 marker identity or destination binding mismatch")
                self._authorize(marker.manifest)
                self._manifest = marker.manifest
                self._open_data(_STAGE)
                self._open_data(_HINTS)
                stage = os.fstat(self._stage_fd)
                if (stage.st_dev, stage.st_ino) != (marker.stage_dev, marker.stage_ino):
                    raise ValueError("QLF7 stage inode binding mismatch")
                if _SEAL in names:
                    self._seal = decode_seal(_private_read(self.state, _SEAL, 160, self.budget))
                    if (self._seal.operation_id, self._seal.generation, self._seal.size) != (
                            self.manifest.operation_id, self.manifest.generation, self.manifest.size):
                        raise ValueError("QLF7 seal manifest binding mismatch")
                destination = self._destination()
                if destination is not None and self._seal is None:
                    raise ValueError("visible QLF7 stage lacks a durable seal")
                if self.committed and destination is None:
                    raise ValueError("committed QLF7 output is missing")
                self._validate_stage()
                self._reset_current()
        except BaseException:
            self._closed = True
            files._discard(self._stack.close)
            raise

    def __enter__(self):
        self._check_live()
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        self._check_owner()
        if not self._closed:
            self._closed = True
            self._stack.close()

    @property
    def manifest(self):
        return self._manifest

    @property
    def offset(self):
        if self.manifest is None:
            return 0
        return min(self.manifest.size, self._prefix_index * self.manifest.block_size)

    @property
    def resumed_from(self):
        if self.manifest is None:
            return 0
        return min(self.manifest.size, self._reuse_prefix_index * self.manifest.block_size)

    @property
    def committed(self):
        return self._seal is not None and self._seal.phase == COMMITTED

    def _reset_current(self):
        count = self.manifest.count if self.manifest is not None else 0
        self._verified, self._reused = bytearray((count + 7) // 8), bytearray((count + 7) // 8)
        self._descriptors = bytearray(count * 32)
        self.verified_blocks = self.verified_bytes = self.resumed_bytes = self.encoded_size = 0
        self._prefix_index = self._reuse_prefix_index = 0

    def _check_live(self):
        self._check_owner()
        if self._closed:
            raise ValueError("store is closed")
        if self._tainted:
            raise OSError("store requires reopen after a failed durable operation")
        if hasattr(self, "_lock_identity"):
            parent = os.fstat(self.parent)
            state_info = os.fstat(self.state)
            named_state = os.stat(self._state_leaf, dir_fd=self._state_parent, follow_symlinks=False)
            if ((parent.st_dev, parent.st_ino) != self.parent_identity
                    or parent.st_uid not in (0, os.geteuid())
                    or (parent.st_mode & 0o022 and not parent.st_mode & stat.S_ISVTX)
                    or (named_state.st_dev, named_state.st_ino) != self._state_identity
                    or state_info.st_uid != os.geteuid() or state_info.st_mode & 0o077):
                raise ValueError("QLF7 trusted directory binding or permissions changed")
            lock = os.fstat(self._lock_fd)
            named_lock = os.stat(b"lock", dir_fd=self.state, follow_symlinks=False)
            ft._check_regular(lock, private=True)
            if ((lock.st_dev, lock.st_ino) != self._lock_identity or lock.st_nlink != 1 or lock.st_size
                    or (named_lock.st_dev, named_lock.st_ino) != self._lock_identity):
                raise ValueError("QLF7 lock inode binding changed")

    def _authorize(self, manifest):
        if not isinstance(manifest, Manifest):
            raise TypeError("Store requires a QLF7 manifest")
        if manifest.size > self.maximum:
            raise ValueError("QLF7 offer exceeds configured quota")
        if self.expected_manifest is not None and manifest != self.expected_manifest:
            raise ValueError("QLF7 offer differs from authorized manifest")

    def _destination(self):
        try:
            return os.stat(self.leaf, dir_fd=self.parent, follow_symlinks=False)
        except FileNotFoundError:
            return None

    def _cleanup_metadata_temps(self):
        """Discard bounded crash debris without adopting it as authoritative.

        The exclusive state lock is held. Validate every directory entry and
        every candidate before unlinking any. Canonical files are loaded only
        after cleanup; in particular a complete-looking temp is never a seal.
        """
        self._check_live()
        end = self.budget.phase()
        allowed, names, candidates = {b"lock", _MARKER, _STAGE, _HINTS, _SEAL}, set(), []
        with os.scandir(self.state) as entries:
            for entry in entries:
                self.budget.check(end)
                name = os.fsencode(entry.name)
                if name in allowed:
                    names.add(name)
                    continue
                maximum = _metadata_temp_limit(name)
                if maximum is None:
                    raise ValueError("unrelated or legacy state cannot be adopted as QLF7")
                if len(candidates) >= _MAX_METADATA_TEMPS:
                    raise ValueError("QLF7 orphan metadata count exceeds recovery bound")
                candidates.append((name, maximum))
        with ExitStack() as stack:
            checked = []
            for name, maximum in candidates:
                self.budget.check(end)
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY, dir_fd=self.state)
                stack.callback(os.close, fd)
                info = os.fstat(fd)
                ft._check_regular(info, private=True)
                if info.st_size > maximum:
                    raise ValueError("QLF7 orphan metadata exceeds its exact file bound")
                if info.st_nlink != 1:
                    if (info.st_nlink != 2 or not name.startswith(b"qlf7.new-") or info.st_size != 512
                            or _MARKER not in names or _SEAL in names or self._destination() is not None):
                        raise ValueError("invalid QLF7 orphan metadata link count")
                    # Rust creates its first marker with link(temp, marker),
                    # then unlinks temp. Only that exact initial window may
                    # leave an additional link to authoritative metadata.
                    marker_fd = os.open(_MARKER, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                        dir_fd=self.state)
                    stack.callback(os.close, marker_fd)
                    marker_info = os.fstat(marker_fd)
                    ft._check_regular(marker_info, private=True)
                    if ((marker_info.st_dev, marker_info.st_ino) != (info.st_dev, info.st_ino)
                            or marker_info.st_size != 512 or marker_info.st_nlink != 2):
                        raise ValueError("QLF7 orphan is not the exact initial marker inode")
                    for initial in (_STAGE, _HINTS):
                        initial_fd = os.open(initial, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                             dir_fd=self.state)
                        stack.callback(os.close, initial_fd)
                        initial_info = os.fstat(initial_fd)
                        ft._check_regular(initial_info, private=True)
                        if initial_info.st_size or initial_info.st_nlink != 1:
                            raise ValueError("QLF7 marker hardlink is outside the initial creation window")
                checked.append((name, fd, info))
            # No invalid/foreign entry may cause an earlier candidate to be
            # removed. Recheck the exact held/named identities before cleanup.
            for name, fd, before in checked:
                self.budget.check(end)
                current = os.fstat(fd)
                named = os.stat(name, dir_fd=self.state, follow_symlinks=False)
                if (ft._stamp(current) != ft._stamp(before) or current.st_mode != before.st_mode
                        or current.st_uid != before.st_uid or current.st_nlink != before.st_nlink
                        or (named.st_dev, named.st_ino) != (before.st_dev, before.st_ino)):
                    raise ValueError("QLF7 orphan metadata inode changed during validation")
            self._check_live()
            removed = False
            try:
                for name, fd, before in checked:
                    self.budget.check(end)
                    named = os.stat(name, dir_fd=self.state, follow_symlinks=False)
                    if (named.st_dev, named.st_ino) != (before.st_dev, before.st_ino):
                        raise ValueError("QLF7 orphan metadata pathname binding changed")
                    os.unlink(name, dir_fd=self.state)
                    removed = True
            finally:
                if removed:
                    os.fsync(self.state)
            self.budget.check(end)
        return names

    def _open_data(self, name, *, empty=False, create=False):
        attribute = "_stage_fd" if name == _STAGE else "_hints_fd"
        if getattr(self, attribute) is not None:
            return
        flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
        if create:
            flags |= os.O_CREAT | os.O_EXCL
        fd = os.open(name, flags, 0o600, dir_fd=self.state)
        self._stack.callback(os.close, fd)
        info = os.fstat(fd)
        ft._check_regular(info, private=True)
        if empty and (info.st_size or info.st_nlink != 1):
            raise ValueError("unmarked QLF7 stage and hints must be private, unlinked, and empty")
        if name == _HINTS:
            if info.st_nlink != 1 or (self.manifest is not None and info.st_size > self.manifest.count * 64):
                raise ValueError("invalid QLF7 hint file")
            self._hints_identity = info.st_dev, info.st_ino
        else:
            if self.manifest is not None and info.st_size > self.manifest.size:
                raise ValueError("QLF7 stage exceeds declared size")
            self._stage_stamp = ft._stamp(info)
        setattr(self, attribute, fd)

    def _validate_stage(self):
        self._check_live()
        if self._stage_fd is None:
            raise ValueError("QLF7 store is unbound")
        info = os.fstat(self._stage_fd)
        ft._check_regular(info, private=True)
        if ft._stamp(info) != self._stage_stamp:
            raise OSError("QLF7 stage changed outside its owner")
        named = os.stat(_STAGE, dir_fd=self.state, follow_symlinks=False)
        if (named.st_dev, named.st_ino) != (info.st_dev, info.st_ino):
            raise ValueError("QLF7 stage pathname binding changed")
        destination = self._destination()
        expected_links = 1
        if destination is not None:
            if (destination.st_dev, destination.st_ino) != (info.st_dev, info.st_ino):
                raise FileExistsError("destination does not match the exact QLF7 stage inode")
            expected_links = 2
        if info.st_nlink != expected_links:
            raise ValueError("invalid QLF7 stage link count")
        if self.manifest is not None and info.st_size > self.manifest.size:
            raise ValueError("QLF7 stage exceeds manifest size")
        hint = os.fstat(self._hints_fd)
        named_hint = os.stat(_HINTS, dir_fd=self.state, follow_symlinks=False)
        ft._check_regular(hint, private=True)
        if ((hint.st_dev, hint.st_ino) != self._hints_identity or hint.st_nlink != 1
                or (named_hint.st_dev, named_hint.st_ino) != self._hints_identity
                or hint.st_size > self.manifest.count * 64):
            raise ValueError("QLF7 hint file binding changed")

    def _replace(self, name, data, *, end=None):
        end = self.budget.phase() if end is None else end
        temp = name + b".new-" + secrets.token_hex(16).encode()
        fd = None
        try:
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=self.state)
            ft._write_at(fd, data, 0, self.budget, end)
            os.fsync(fd)
            os.close(fd)
            fd = None
            os.replace(temp, name, src_dir_fd=self.state, dst_dir_fd=self.state)
            os.fsync(self.state)
            self.budget.check(end)
        finally:
            if fd is not None:
                files._discard(os.close, fd)
            files._discard(os.unlink, temp, dir_fd=self.state)

    def bind(self, manifest):
        self._check_live()
        self._authorize(manifest)
        if self.manifest is not None:
            if self.manifest != manifest:
                raise ValueError("QLF7 offered manifest changed")
            self._validate_stage()
            return
        if self._destination() is not None:
            raise FileExistsError("output already exists")
        try:
            end = self.budget.phase()
            self._manifest = manifest
            self._open_data(_STAGE, empty=True, create=self._stage_fd is None)
            self._open_data(_HINTS, empty=True, create=self._hints_fd is None)
            os.fsync(self._stage_fd)
            os.fsync(self._hints_fd)
            os.fsync(self.state)
            info = os.fstat(self._stage_fd)
            raw = encode_marker(manifest, self.sender_pin, self.receiver_pin, *self.parent_identity,
                                info.st_dev, info.st_ino, self.leaf)
            self._replace(_MARKER, raw, end=end)
            self._marker = decode_marker(raw)
            self._reset_current()
            self._validate_stage()
        except BaseException:
            self._tainted = True
            raise

    def hint(self, index, *, end=None):
        self._validate_stage()
        offset, length = _extent(self.manifest, index)
        end = self.budget.phase() if end is None else end
        self.budget.check(end)
        raw = os.pread(self._hints_fd, 64, index * 64)
        digest = decode_hint(self.manifest, index, raw)
        if digest is None:
            return None
        if offset + length > self._stage_stamp[2]:
            if self._destination() is not None:
                raise ValueError("published QLF7 stage is truncated")
            return None
        data = ft._read_at(self._stage_fd, offset, length, self.budget, end)
        actual = chunk_hash(data)
        self._validate_stage()
        self.budget.check(end)
        if actual != digest:
            if self._destination() is not None:
                raise ValueError("published QLF7 data is corrupt")
            return None
        return digest, data

    def accept_block(self, index, data, digest, encoded_size=None, *, reused=False, end=None):
        self._validate_stage()
        offset, length = _extent(self.manifest, index)
        end = self.budget.phase() if end is None else end
        if type(reused) is not bool or type(data) is not bytes or len(data) != length or chunk_hash(data) != digest:
            raise ValueError("invalid verified QLF7 block")
        if encoded_size is None:
            encoded_size = 0 if reused else length
        ft._integer(encoded_size, "encoded QLF7 payload size", length)
        if encoded_size != (0 if reused else length):
            raise ValueError("QLF7 encoded payload count differs from literal or reused block")
        start = index * 32
        if _has(self._verified, index):
            if self._descriptors[start:start + 32] != digest:
                raise ValueError("QLF7 descriptor changed within its generation")
            raise ValueError("duplicate verified QLF7 block")
        visible = self._destination() is not None
        if reused or visible:
            actual = ft._read_at(self._stage_fd, offset, length, self.budget, end)
            self._validate_stage()
            if actual != data or chunk_hash(actual) != digest:
                raise ValueError("retained or published QLF7 block differs from descriptor")
        self.budget.check(end)
        try:
            if not reused and not visible:
                ft._write_at(self._stage_fd, data, offset, self.budget, end)
            os.fsync(self._stage_fd)
            self._stage_stamp = ft._stamp(os.fstat(self._stage_fd))
            ft._write_at(self._hints_fd, encode_hint(self.manifest, index, digest), index * 64, self.budget, end)
            os.fsync(self._hints_fd)
            self.budget.check(end)
            self._validate_stage()
            self._descriptors[start:start + 32] = digest
            _set(self._verified, index)
            self.verified_blocks += 1
            self.verified_bytes += length
            self.encoded_size += encoded_size
            if reused:
                _set(self._reused, index)
                self.resumed_bytes += length
            while self._prefix_index < self.manifest.count and _has(self._verified, self._prefix_index):
                self._prefix_index += 1
            while self._reuse_prefix_index < self.manifest.count and _has(self._reused, self._reuse_prefix_index):
                self._reuse_prefix_index += 1
        except BaseException:
            self._tainted = True
            raise

    def read_verified(self, offset, length, *, end=None):
        self._validate_stage()
        ft._integer(offset, "verified read offset", self.manifest.size)
        ft._integer(length, "verified read length", MAX_READ)
        if length > self.manifest.size - offset:
            raise ValueError("verified read exceeds source size")
        if not length:
            return b""
        end = self.budget.phase() if end is None else end
        result = bytearray()
        stop = offset + length
        for index in range(offset // self.manifest.block_size, (stop - 1) // self.manifest.block_size + 1):
            if not _has(self._verified, index):
                raise ValueError("range has not been verified in the current operation")
            start, size = _extent(self.manifest, index)
            data = ft._read_at(self._stage_fd, start, size, self.budget, end)
            if chunk_hash(data) != self._descriptors[index * 32:(index + 1) * 32]:
                raise ValueError("verified QLF7 bytes changed")
            result.extend(data[max(0, offset - start):min(size, stop - start)])
        self._validate_stage()
        self.budget.check(end)
        return bytes(result)

    def _verify_full(self, digest, merkle, *, coverage, end):
        self._validate_stage()
        ft._bytes(digest, 32, "final file digest")
        ft._bytes(merkle, 32, "final SRP/4 seal")
        if self._stage_stamp[2] != self.manifest.size or (coverage and self.verified_blocks != self.manifest.count):
            raise ValueError("QLF7 complete coverage is required")
        whole, tree = sha256(), _Merkle(self.manifest.size, self.manifest.block_size)
        recovered = bytearray(self.manifest.count * 32) if not coverage and self.verified_blocks != self.manifest.count else None
        for index in range(self.manifest.count):
            offset, length = _extent(self.manifest, index)
            data = ft._read_at(self._stage_fd, offset, length, self.budget, end)
            current = chunk_hash(data)
            if coverage and current != self._descriptors[index * 32:(index + 1) * 32]:
                raise ValueError("QLF7 final pass changed an authenticated descriptor")
            whole.update(data)
            tree.push(current)
            if recovered is not None:
                recovered[index * 32:(index + 1) * 32] = current
        self._validate_stage()
        self.budget.check(end)
        if whole.digest() != digest or tree.seal() != merkle:
            raise ValueError("QLF7 final SHA-256 or SRP/4 seal mismatch")
        return recovered

    def seal(self, digest, merkle, *, end=None):
        end = self.budget.phase() if end is None else end
        self._verify_full(digest, merkle, coverage=True, end=end)
        if self._seal is not None and (self._seal.digest, self._seal.merkle_root) != (digest, merkle):
            raise ValueError("QLF7 saved seal changed")
        if not self.committed:
            try:
                os.fsync(self._stage_fd)
                self._replace(_SEAL, encode_seal(self.manifest, digest, merkle), end=end)
                self._seal = decode_seal(encode_seal(self.manifest, digest, merkle))
                self.budget.check(end)
            except BaseException:
                self._tainted = True
                raise
        return merkle

    def publish(self):
        self._check_live()
        if self._seal is None:
            raise ValueError("QLF7 publication requires a verified seal")
        end = self.budget.phase()
        recovered = self._verify_full(self._seal.digest, self._seal.merkle_root, coverage=False, end=end)
        if recovered is not None:
            # Direct recovery is local: every byte was rehashed against both
            # authenticated final values. Network readers always establish
            # current descriptors themselves before reaching publication.
            self._descriptors = recovered
            count = self.manifest.count
            self._verified = bytearray([255]) * (count // 8)
            if count % 8:
                self._verified.append((1 << (count % 8)) - 1)
            self._reused = self._verified.copy()
            self.verified_blocks = self._prefix_index = self._reuse_prefix_index = count
            self.verified_bytes = self.resumed_bytes = self.manifest.size
            self.encoded_size = 0
        if self.encoded_size + self.resumed_bytes != self.manifest.size:
            raise ValueError("QLF7 publication counters do not cover the exact file")
        visible = self._destination() is not None
        try:
            os.fsync(self._stage_fd)
            if not visible:
                os.link(_STAGE, self.leaf, src_dir_fd=self.state, dst_dir_fd=self.parent, follow_symlinks=False)
                visible = True
                self._stage_stamp = ft._stamp(os.fstat(self._stage_fd))
            self._validate_stage()
            os.fsync(self.parent)
            raw = encode_seal(self.manifest, self._seal.digest, self._seal.merkle_root, COMMITTED)
            self._replace(_SEAL, raw, end=end)
            self._seal = decode_seal(raw)
            self.budget.check(end)
        except BaseException as exc:
            self._tainted = True
            if visible:
                raise OSError(f"QLF7 publication visible; durability or receipt outcome uncertain: {exc}") from exc
            raise
        return FileReceipt(self.manifest.operation_id, self._seal.digest, self.manifest.size,
                           self.resumed_from, self.encoded_size, merkle_root=self._seal.merkle_root,
                           verified_shards=self.manifest.count, resumed_bytes=self.resumed_bytes)


def _frame(kind, payload=b""):
    if type(kind) is not int or not OFFER <= kind <= ERROR or type(payload) is not bytes:
        raise ValueError("invalid QLF7 frame")
    maximum = MAX_BLOCK + 65 if kind == BLOCK else 1024
    if len(payload) + 1 > maximum:
        raise ValueError("QLF7 frame exceeds profile bound")
    return struct.pack(">I", len(payload) + 1) + bytes([kind]) + payload


class _Framer:
    def __init__(self, maximum, *, minimum=1, header_size=0, validate=None):
        self.maximum, self.length, self.buffer = maximum, None, bytearray()
        self.minimum, self.header_size, self.validate = minimum, header_size, validate
        self._validated = False

    def feed(self, data):
        view, result = memoryview(data), []
        while view:
            needed = (4 if self.length is None else self.length) - len(self.buffer)
            if self.length is not None and self.header_size and not self._validated:
                needed = min(needed, self.header_size - len(self.buffer))
            amount = min(len(view), needed)
            self.buffer.extend(view[:amount])
            view = view[amount:]
            if self.length is None and len(self.buffer) == 4:
                self.length = int.from_bytes(self.buffer, "big")
                self.buffer.clear()
                if not self.minimum <= self.length <= self.maximum:
                    raise ValueError("invalid QLF7 frame length")
            elif self.length is not None:
                if self.header_size and not self._validated and len(self.buffer) == self.header_size:
                    self.validate(bytes(self.buffer), self.length)
                    self._validated = True
                if len(self.buffer) != self.length:
                    continue
                result.append((self.buffer[0], bytes(self.buffer[1:])))
                self.buffer, self.length = bytearray(), None
                self._validated = False
                if len(result) > 8:
                    raise ValueError("QLF7 frame queue bound exceeded")
        return result


class _Reconnect(OSError):
    """Unexpected carrier/session loss; sparse hints remain recoverable."""


class _Link:
    def __init__(self, connection, *, sending):
        self.connection, self.sending = connection, sending
        self.controls, self.events = deque(), deque()
        def no_demand(*_):
            raise ValueError("unsolicited QLF7 BLOCK before an authorized demand")
        self.framers = {1: _Framer(1024), 3: _Framer(MAX_BLOCK + 65, minimum=65, header_size=65, validate=no_demand)}
        self.opened = set()
        if sending:
            for stream, priority in ((1, session.Priority.INTERACTIVE), (3, session.Priority.BULK)):
                if connection.open_stream(priority) != stream:
                    raise ValueError("QLF7 stream IDs diverged")
                self.opened.add(stream)

    def control(self, kind, payload=b""):
        if kind == BLOCK or len(self.controls) >= 8:
            raise ValueError("invalid QLF7 control queue")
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
            expected = session.Priority.INTERACTIVE if event.stream == 1 else session.Priority.BULK
            if (self.sending or event.stream not in self.framers or event.stream in self.opened
                    or event.priority != expected):
                raise ValueError("unexpected QLF7 stream or priority")
            self.opened.add(event.stream)
            return None
        if event.kind == "StreamData":
            if event.stream not in self.opened or (self.sending and event.stream != 1):
                raise ValueError("unexpected QLF7 stream data")
            for kind, payload in self.framers[event.stream].feed(event.data):
                if kind not in range(OFFER, ERROR + 1) or (event.stream == 3) != (kind == BLOCK):
                    raise ValueError("QLF7 frame arrived on the wrong stream")
                self.events.append((event.stream, kind, payload))
            if len(self.events) > 8:
                raise ValueError("QLF7 event queue bound exceeded")
            return self.events.popleft() if self.events else None
        if event.kind == "Closed":
            if any(framer.length is not None or framer.buffer for framer in self.framers.values()):
                raise ValueError("QLF7 closed with a truncated application frame")
            return 0, 0, b""
        if event.kind == "StreamReset":
            raise _Reconnect("QLF7 stream reset before a completed transition")
        raise ValueError("QLF7 forbids Direct, FIN, and unrelated application events")


def _exact(payload, length):
    if type(payload) is not bytes or len(payload) != length:
        raise ValueError("noncanonical QLF7 control length")


def _peer_error(payload):
    if not 2 <= len(payload) <= 242:
        raise ValueError("invalid QLF7 ERROR length")
    message = payload[2:].decode("utf-8")
    raise ValueError(f"QLF7 peer rejected operation ({int.from_bytes(payload[:2], 'big')}): {message}")


def _diagnostic(callback, value):
    if callback is not None:
        try:
            callback(value)
        except Exception:
            pass


def _report_error(link, error, budget):
    if link is None or link.connection.closed:
        return
    try:
        message = str(error).encode("utf-8", "replace")[:240].decode("utf-8", "ignore").encode()
        link.control(ERROR, b"\0\1" + message)
        end = min(budget.phase(), time.monotonic() + .2)
        while time.monotonic() < end and (link.controls or not link.connection.is_idle()):
            link.poll(end)
    except Exception:
        pass


def _finish_link(link, end, *, initiate=False, linger=False):
    link.flush()
    if initiate and not link.connection.closed:
        if link.controls:
            raise ValueError("QLF7 close attempted before queuing final control")
        link.connection.close()
    while time.monotonic() < end:
        event = link.poll(end)
        if event is None:
            continue
        if event != (0, 0, b""):
            if event[1] == ERROR:
                _peer_error(event[2])
            raise ValueError("unexpected QLF7 traffic during drained close")
        if linger:
            stop = min(end, time.monotonic() + .15)
            while time.monotonic() < stop:
                link.connection.poll(min(stop, time.monotonic() + .01))
        return
    raise TimeoutError("QLF7 close deadline expired")


class _SourceState:
    def __init__(self, manifest):
        self.manifest = manifest
        self.verified, self.reused = bytearray((manifest.count + 7) // 8), bytearray((manifest.count + 7) // 8)
        self.count = self.bytes = self.resumed = self.encoded = 0
        self.final = None
        self.prefix_index = self.reuse_prefix_index = 0

    @property
    def offset(self):
        return min(self.manifest.size, self.prefix_index * self.manifest.block_size)

    def partial(self):
        return PartialOutcome(self.manifest.operation_id, self.manifest.size, self.count, self.bytes,
                              self.resumed, self.encoded, self.final is not None, offset=self.offset,
                              resumed_from=min(self.manifest.size, self.reuse_prefix_index * self.manifest.block_size))

    def receipt(self):
        return FileReceipt(self.manifest.operation_id, self.final[0], self.manifest.size,
                           min(self.manifest.size, self.reuse_prefix_index * self.manifest.block_size),
                           self.encoded, merkle_root=self.final[1],
                           verified_shards=self.count, resumed_bytes=self.resumed)


@dataclass(slots=True)
class _Response:
    index: int
    data: bytes
    digest: bytes
    reused: bool
    header: bytes
    position: int = 0

    @property
    def length(self):
        return len(self.header) + (0 if self.reused else len(self.data))


class _Sender:
    def __init__(self, link, source, state, progress=None, metrics=None):
        self.link, self.source, self.state = link, source, state
        self.progress, self.metrics = progress, metrics
        self.last_request = 0
        self.pending, self.queue = {}, deque()
        self.logical = 0
        self.link.control(OFFER, source.manifest.encode())

    def produce(self):
        self.source._check_live()
        # Keep only a small transport queue in addition to the bounded retained
        # demands. In particular, one 64 MiB block never becomes a session queue.
        while self.queue and self.link.connection.stats["queued_bytes"] < 262144:
            response = self.pending[self.queue[0]]
            if response.position < len(response.header):
                part = response.header[response.position:]
            else:
                start = response.position - len(response.header)
                part = response.data[start:start + 65536]
            try:
                self.link.connection.write_stream(3, part)
            except BufferError:
                return
            response.position += len(part)
            if response.position == response.length:
                self.queue.popleft()

    def handle(self, event, end):
        stream, kind, payload = event
        if kind == ERROR and stream == 1:
            _peer_error(payload)
        if stream != 1:
            if stream == 0:
                raise _Reconnect("QLF7 source session closed unexpectedly")
            raise ValueError("QLF7 source received non-control data")
        manifest = self.source.manifest
        if kind == DEMAND:
            _exact(payload, 56)
            request, index, have, reserved, hint = _DEMAND.unpack(payload)
            offset, length = _extent(manifest, index)
            if (request != self.last_request + 1 or have not in (0, 1) or reserved != bytes(7)
                    or (not have and hint != _ZERO) or self.state.final is not None
                    or _has(self.state.verified, index) or any(item.index == index for item in self.pending.values())):
                raise ValueError("invalid or duplicate QLF7 demand")
            outstanding = sum(len(item.data) for item in self.pending.values())
            if (len(self.pending) >= MAX_INFLIGHT or (self.pending and outstanding + length > MAX_READ)
                    or (length > MAX_READ and self.pending)):
                raise ValueError("QLF7 demand window exceeded")
            data, digest = self.source.block(index, end=end)
            reused = bool(have and hint == digest and not self.source.literal_only)
            descriptor = _BLOCK.pack(request, index, offset, length, int(reused), bytes(3), digest)
            body_length = 65 + (0 if reused else length)
            header = struct.pack(">I", body_length) + bytes([BLOCK]) + descriptor
            self.pending[request] = _Response(index, data, digest, reused, header)
            self.queue.append(request)
            self.last_request = request
            return None
        if kind == VERIFIED:
            _exact(payload, 16)
            request, index = struct.unpack(">QQ", payload)
            response = self.pending.get(request)
            if response is None or response.index != index or response.position != response.length:
                raise ValueError("unsolicited or premature QLF7 VERIFIED")
            self.pending.pop(request)
            _set(self.state.verified, index)
            length = len(response.data)
            self.state.count += 1
            self.state.bytes += length
            self.logical += length
            if response.reused:
                _set(self.state.reused, index)
                self.state.resumed += length
            else:
                self.state.encoded += length
            while self.state.prefix_index < manifest.count and _has(self.state.verified, self.state.prefix_index):
                self.state.prefix_index += 1
            while self.state.reuse_prefix_index < manifest.count and _has(self.state.reused, self.state.reuse_prefix_index):
                self.state.reuse_prefix_index += 1
            _diagnostic(self.progress, self.state.offset)
            _diagnostic(self.metrics, dict(verified_shards=self.state.count, durable_prefix=self.state.offset,
                                           encoded_size=self.state.encoded, active_lanes=1))
            return None
        if kind == SEAL_REQUEST:
            _exact(payload, 0)
            if self.pending or self.state.count != manifest.count or self.state.final is not None:
                raise ValueError("QLF7 seal requested without drained complete coverage")
            self.state.final = self.source.seal(end=end)
            self.link.control(SEAL, b"".join(self.state.final))
            return None
        if kind == RECEIPT:
            _exact(payload, 112)
            op, digest, merkle, size, count, resumed, encoded = _RECEIPT.unpack(payload)
            if (self.pending or self.state.final is None or
                    (op, digest, merkle, size, count, resumed, encoded) !=
                    (manifest.operation_id, *self.state.final, manifest.size, manifest.count,
                     self.state.resumed, self.state.encoded)):
                raise ValueError("QLF7 durable receipt does not match verified source facts")
            self.source._check_live()
            return self.state.receipt()
        if kind in (ROTATE, CLOSE_READER):
            _exact(payload, 0)
            if self.pending:
                raise ValueError("QLF7 transition has outstanding work")
            if kind == ROTATE and self.state.final is not None:
                raise ValueError("QLF7 cannot rotate after final seal")
            self.source._check_live()
            self.link.control(ROTATE_ACK if kind == ROTATE else CLOSE_ACK)
            return "rotate" if kind == ROTATE else self.state.partial()
        raise ValueError("unexpected QLF7 source control state")


def serve_source_on(sock, addr, identity, peer, source, timeout=600, *, progress=None, metrics=None, suite=1, **options):
    """Serve verified ranges; partial reader close returns a distinct outcome."""
    wire.validate_suite(suite)
    if not isinstance(source, PreparedSource):
        with prepare_source(source, identity, peer, timeout, **options) as prepared:
            return serve_source_on(sock, addr, identity, peer, prepared, progress=progress, metrics=metrics, suite=suite)
    if options:
        raise ValueError("prepared QLF7 source options cannot be replaced")
    source._check_live()
    if ft._fingerprints(identity, peer) != (source.sender_pin, source.receiver_pin):
        raise ValueError("QLF7 prepared source identities differ")
    if not source._operation_lock.acquire(blocking=False):
        raise RuntimeError("QLF7 source is already in use")
    state, outcome = _SourceState(source.manifest), "not-sent"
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
                    result = sender.handle(event, end)
                    if isinstance(result, (FileReceipt, PartialOutcome)):
                        try:
                            _finish_link(link, min(end, time.monotonic() + 3), initiate=True)
                        except Exception:
                            # The exact receipt or drained CLOSE_READER was
                            # already authenticated. Retiring the transport
                            # cannot erase that distinct application outcome.
                            pass
                        return result
                    end = source.budget.phase()
                    if result == "rotate":
                        _finish_link(link, min(end, time.monotonic() + 3), initiate=True)
                        break
            except Exception as exc:
                _report_error(link, exc, source.budget)
                raise
            finally:
                if connection is not None:
                    files._discard(connection.release)
    except Exception as exc:
        if isinstance(exc, FileTransferError):
            raise
        raise FileTransferError(source.manifest.operation_id, state.offset, outcome, exc) from exc
    finally:
        source._operation_lock.release()


def send_file_on(sock, addr, identity, peer, source, timeout=600, *, progress=None, metrics=None, suite=1, **options):
    result = serve_source_on(sock, addr, identity, peer, source, timeout,
                             progress=progress, metrics=metrics, suite=suite, **options)
    if isinstance(result, PartialOutcome):
        raise FileTransferError(result.operation_id, result.offset, "reader-closed-without-publication",
                                ValueError("QLF7 bulk copy requires a durable complete-file receipt"))
    return result


class VerifiedReader(crypto._Owned):
    """Own a receiver session and exclusive use of an open sparse Store.

    The caller retains the Store lifetime. Closing this reader releases its
    session and retains the cache without publishing the output pathname.
    """
    def __init__(self, sock, identity, peer, store, timeout=600, *, progress=None, metrics=None, suite=1):
        super().__init__()
        self.__suite = wire.validate_suite(suite)
        if not isinstance(store, Store):
            raise TypeError("QLF7 reader requires its open Store")
        store._check_live()
        receiver, sender = ft._fingerprints(identity, peer)
        if (sender, receiver) != (store.sender_pin, store.receiver_pin):
            raise ValueError("QLF7 receiver identities differ")
        transport.deadline(timeout)
        if not store._operation_lock.acquire(blocking=False):
            raise RuntimeError("QLF7 store is already in use")
        self.sock, self.identity, self.peer, self.store = sock, identity, peer, store
        self.progress, self.metrics = progress, metrics
        self.connection = self.link = None
        self._closed, self._failed, self._final, self._receipt = False, False, None, None
        self._request, self._logical = 0, 0
        self._manifest_raw = None
        self._pending = {}
        self.store._reset_current()
        try:
            self._accept()
        except BaseException as exc:
            self._failed = True
            if isinstance(exc, Exception):
                _report_error(self.link, exc, self.store.budget)
            self._release()
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            raise FileReceiveError(store.manifest.operation_id if store.manifest else None, store.offset, exc) from exc

    def __enter__(self):
        self._check_live()
        return self

    def __exit__(self, typ, *_):
        if typ is None:
            self.close()
        else:
            self._failed = True
            self._release()

    @property
    def manifest(self):
        return self.store.manifest

    def stats(self):
        result = dict(verified_blocks=self.store.verified_blocks, verified_shards=self.store.verified_blocks,
                      verified_bytes=self.store.verified_bytes, durable_prefix=self.store.offset,
                      resumed_from=self.store.resumed_from, resumed_bytes=self.store.resumed_bytes,
                      encoded_size=self.store.encoded_size)
        if self._final is not None:
            result["merkle_root"] = self._final[1]
        return result

    def _check_live(self):
        self._check_owner()
        if self._closed or self._failed:
            raise ValueError("QLF7 reader is closed or failed")
        self.store._check_live()

    def _release(self):
        if self.connection is not None:
            files._discard(self.connection.release)
            self.connection = self.link = None
        if not self._closed:
            self._closed = True
            self.store._operation_lock.release()

    def _fail(self, exc):
        self._failed = True
        _report_error(self.link, exc, self.store.budget)
        self._release()
        if isinstance(exc, FileReceiveError):
            raise exc
        raise FileReceiveError(self.manifest.operation_id if self.manifest else None, self.store.offset, exc) from exc

    def _accept(self):
        end = self.store.budget.phase()
        self.connection = session.accept(self.sock, self.identity, self.peer, transport.remaining(end), suite=self.__suite)
        self.link = _Link(self.connection, sending=False)
        while True:
            self.store.budget.check(end)
            event = self.link.poll(end)
            if event is None:
                continue
            if event[0:2] == (1, ERROR):
                _peer_error(event[2])
            if event[0:2] != (1, OFFER):
                raise ValueError("QLF7 first control must be OFFER")
            manifest = Manifest.decode(event[2])
            if self._manifest_raw is not None and event[2] != self._manifest_raw:
                raise ValueError("QLF7 reassociation changed the offered manifest")
            self.store.bind(manifest)
            self._manifest_raw = event[2]
            self.link.framers[3].maximum = manifest.block_size + 65
            self.link.framers[3].validate = self._validate_data_header
            self._request, self._logical = 0, 0
            return

    def _validate_data_header(self, header, body_length):
        if len(header) != 65 or header[0] != BLOCK:
            raise ValueError("invalid QLF7 BLOCK descriptor")
        request, index, offset, length, reused, reserved, digest = _BLOCK.unpack(header[1:])
        pending = self._pending.get(request)
        if (pending is None or pending[0] != index or (offset, length) != _extent(self.manifest, index)
                or reused not in (0, 1) or reserved != bytes(3)
                or body_length != 65 + (0 if reused else length)):
            raise ValueError("invalid or unsolicited QLF7 BLOCK descriptor")
        if reused and (pending[1] is None or pending[1][0] != digest):
            raise ValueError("QLF7 reused BLOCK lacks retained matching local bytes")

    def _control(self, expected, length, end):
        while True:
            self.store.budget.check(end)
            event = self.link.poll(end)
            if event is None:
                continue
            stream, kind, payload = event
            if stream == 0:
                raise _Reconnect("QLF7 reader session closed unexpectedly")
            if stream == 1 and kind == ERROR:
                _peer_error(payload)
            if stream != 1 or kind != expected:
                raise ValueError("unexpected QLF7 reader control state")
            _exact(payload, length)
            return payload

    def _rotate_if_needed(self):
        stats = self.connection.stats
        if (self._logical < ROTATE_BYTES and stats["sent_records"] < ROTATE_RECORDS
                and stats["received_records"] < ROTATE_RECORDS):
            return
        if self._pending or self._final is not None:
            raise ValueError("QLF7 rotation requires a drained active reader")
        end = self.store.budget.phase()
        self.link.control(ROTATE)
        self._control(ROTATE_ACK, 0, end)
        _finish_link(self.link, min(end, time.monotonic() + 3), linger=True)
        self.connection.release()
        self.connection = self.link = None
        self._accept()

    def _fetch(self, indices):
        iterator = iter(indices)
        deferred = None
        while True:
            batch, requested = [], 0
            while len(batch) < MAX_INFLIGHT:
                try:
                    index = next(iterator) if deferred is None else deferred
                    deferred = None
                except StopIteration:
                    break
                if _has(self.store._verified, index):
                    continue
                _, length = _extent(self.manifest, index)
                if batch and requested + length > MAX_READ:
                    deferred = index
                    break
                batch.append(index)
                requested += length
                if requested > MAX_READ:
                    break
            if not batch:
                return
            self._rotate_if_needed()
            end = self.store.budget.phase()
            for index in batch:
                hint = self.store.hint(index, end=end)
                self._request += 1
                self._pending[self._request] = (index, hint)
                self.link.control(DEMAND, _DEMAND.pack(self._request, index, int(hint is not None),
                                                       bytes(7), hint[0] if hint is not None else _ZERO))
            while self._pending:
                self.store.budget.check(end)
                event = self.link.poll(end)
                if event is None:
                    continue
                stream, kind, payload = event
                if stream == 1 and kind == ERROR:
                    _peer_error(payload)
                if stream == 0:
                    raise _Reconnect("QLF7 connection lost while reading demanded ranges")
                if stream != 3 or kind != BLOCK or len(payload) < 64:
                    raise ValueError("QLF7 reader expected a demanded BLOCK")
                request, index, offset, length, reused, reserved, digest = _BLOCK.unpack_from(payload)
                pending = self._pending.get(request)
                if (pending is None or pending[0] != index or (offset, length) != _extent(self.manifest, index)
                        or reused not in (0, 1) or reserved != bytes(3)
                        or len(payload) != 64 + (0 if reused else length)):
                    raise ValueError("invalid or unsolicited QLF7 BLOCK")
                hint = pending[1]
                if reused:
                    if hint is None or hint[0] != digest:
                        raise ValueError("QLF7 reused BLOCK lacks retained matching local bytes")
                    data = hint[1]
                else:
                    data = payload[64:]
                self.store.accept_block(index, data, digest, 0 if reused else length, reused=bool(reused), end=end)
                self._pending.pop(request)
                self._logical += length
                self.link.control(VERIFIED, struct.pack(">QQ", request, index))
                _diagnostic(self.progress, self.store.offset)
                # QLCP diagnostics have a strict shared schema; richer local
                # reader introspection remains available through stats().
                _diagnostic(self.metrics, dict(verified_shards=self.store.verified_blocks,
                                               durable_prefix=self.store.offset,
                                               encoded_size=self.store.encoded_size, active_lanes=1))
                end = self.store.budget.phase()

    def read_at(self, offset, length):
        self._check_live()
        ft._integer(offset, "reader offset", self.manifest.size)
        ft._integer(length, "reader length", MAX_READ)
        if length > self.manifest.size - offset:
            raise ValueError("QLF7 read exceeds source size")
        if not length:
            return b""
        try:
            block = self.manifest.block_size
            self._fetch(range(offset // block, (offset + length - 1) // block + 1))
            return self.store.read_verified(offset, length)
        except Exception as exc:
            self._fail(exc)

    def complete(self):
        self._check_live()
        try:
            if self._final is not None:
                self.store._verify_full(*self._final, coverage=True, end=self.store.budget.phase())
                return self._final[1]
            self._fetch(range(self.manifest.count))
            self._rotate_if_needed()
            end = self.store.budget.phase()
            self.link.control(SEAL_REQUEST)
            payload = self._control(SEAL, 64, end)
            self.store.seal(payload[:32], payload[32:], end=end)
            self._final = payload[:32], payload[32:]
            return self._final[1]
        except Exception as exc:
            self._fail(exc)

    def publish(self):
        self._check_live()
        self.complete()
        try:
            self._receipt = self.store.publish()
        except Exception as exc:
            self._fail(exc)
        receipt = self._receipt
        try:
            self.link.control(RECEIPT, _RECEIPT.pack(receipt.operation_id, receipt.digest, receipt.merkle_root,
                                                    receipt.size, receipt.verified_shards,
                                                    receipt.resumed_bytes, receipt.encoded_size))
            _finish_link(self.link, min(self.store.budget.phase(), time.monotonic() + 3), linger=True)
        except Exception as exc:
            raise FileReceiveError(receipt.operation_id, receipt.size,
                                   OSError(f"QLF7 publication durable; remote confirmation uncertain: {exc}")) from exc
        finally:
            self._release()
        return receipt

    def close(self):
        self._check_owner()
        if self._closed:
            return
        try:
            if not self._failed:
                if self._pending:
                    raise ValueError("QLF7 reader close has outstanding work")
                end = self.store.budget.phase()
                self.link.control(CLOSE_READER)
                self._control(CLOSE_ACK, 0, end)
                _finish_link(self.link, min(end, time.monotonic() + 3), linger=True)
        except Exception as exc:
            self._fail(exc)
        finally:
            self._release()


def receive_file_on(sock, identity, peer, store, timeout=600, *, progress=None, metrics=None, suite=1):
    with VerifiedReader(sock, identity, peer, store, timeout, progress=progress, metrics=metrics, suite=suite) as reader:
        return reader.publish()
