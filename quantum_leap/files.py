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

"""Bounded descriptor reads and atomic no-replace publication for the POSIX CLI.

Configured ancestors are trusted; the final output parent cannot be a symlink.
An attacker with our UID, root, or control of the configured ancestors is outside
the filesystem policy. Publication requires syncing the file, linking it into
the destination and syncing that directory.
"""

from contextlib import contextmanager
from dataclasses import dataclass
import errno
import os
import secrets
import stat


@dataclass(frozen=True, slots=True)
class AnchoredPath:
    """A borrowed directory capability and one raw filename, never a pathname.

    The caller retains ownership of ``parent_fd``. Operations that need to keep
    the parent alive duplicate it, so an independently checked export walk is
    not undone by reopening its original string pathname.
    """

    parent_fd: int
    leaf: bytes

    def __post_init__(self):
        if type(self.parent_fd) is not int or self.parent_fd < 0:
            raise ValueError("invalid parent descriptor")
        if (type(self.leaf) is not bytes or not self.leaf or len(self.leaf) > 255
                or self.leaf in (b".", b"..") or b"/" in self.leaf or b"\0" in self.leaf):
            raise ValueError("anchored path requires one filename")

_SUPPORTED = (
    os.name == "posix"
    and all(hasattr(os, flag) for flag in ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK", "O_NOCTTY"))
    and {os.open, os.link, os.mkdir, os.unlink, os.rmdir} <= os.supports_dir_fd
    and os.link in os.supports_follow_symlinks
)


def _check_platform():
    if not _SUPPORTED:
        raise OSError(errno.ENOTSUP, "CLI files require POSIX descriptor-relative filesystem operations")


def read_regular(path, max, secret=False, *, trusted=False):
    """Read at most max bytes and reject oversized or nonregular input."""
    _check_platform()
    if max < 0:
        raise ValueError("file limit must be nonnegative")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
    fd = (os.open(path.leaf, flags, dir_fd=path.parent_fd) if isinstance(path, AnchoredPath)
          else os.open(path, flags))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(errno.EINVAL, "input must be a regular file", path)
        if secret:
            uid = os.geteuid()
            if info.st_mode & 0o077 or info.st_uid not in (uid, 0):
                raise PermissionError(errno.EACCES, "private seed requires trusted owner and owner-only access", path)
        elif trusted:
            if info.st_mode & 0o022 or info.st_uid not in (os.geteuid(), 0):
                raise PermissionError(errno.EACCES, "peer pin requires trusted owner and no group/other write access", path)
        if info.st_size > max:
            raise ValueError("input exceeds file size limit")
        data = bytearray()
        while True:
            chunk = os.read(fd, min(65536, max - len(data) + 1))
            if not chunk:
                return bytes(data)
            if len(chunk) > max - len(data):
                raise ValueError("input exceeds file size limit")
            data.extend(chunk)
    finally:
        os.close(fd)


def read_pin(path, max=1952):
    """Read a public trust anchor without accepting locally writable pin files."""
    return read_regular(path, max, trusted=True)


def validate_output_path(path):
    """Validate original spelling before Path or application normalization."""
    if isinstance(path, AnchoredPath):
        return
    if os.path.split(os.fsdecode(path))[1] in ("", ".", ".."):
        raise ValueError("output must name a file")


def _stage_directory(parent, destination):
    for _ in range(32):
        prefix = "_qlp-" if destination.startswith(".") else ".qlp-"
        name = prefix + secrets.token_hex(16)
        try:
            os.mkdir(name, 0o700, dir_fd=parent)
        except FileExistsError:
            continue
        return name
    raise FileExistsError(errno.EEXIST, "could not allocate a private staging directory")


def _discard(operation, *args, **kwargs):
    # Cleanup only touches our private staging objects and directory descriptors.
    # Its outcome cannot undo publication or replace a pre-publication error.
    try:
        operation(*args, **kwargs)
    except OSError:
        pass


@contextmanager
def _open_directory(path, parent=None):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        yield fd
    finally:
        _discard(os.close, fd)


@contextmanager
def _private_stage(parent, destination):
    name = _stage_directory(parent, destination)
    try:
        with _open_directory(name, parent) as stage:
            yield stage
    finally:
        _discard(os.rmdir, name, dir_fd=parent)


def _write_synced(fd, data):
    try:
        remaining = memoryview(data)
        while remaining:
            count = os.write(fd, remaining)
            if count == 0:
                raise OSError(errno.EIO, "staged file write made no progress")
            remaining = remaining[count:]
        os.fsync(fd)
    finally:
        # Check close before committing, including delayed I/O errors.
        os.close(fd)


def write_new(path, data, mode=0o600):
    """Publish immutable bytes once, with a private (0600) or public-pin (0644) mode."""
    _check_platform()
    if mode not in (0o600, 0o644):
        raise ValueError("unsupported output mode")
    if type(data) is not bytes:
        raise TypeError("output data must be bytes")
    with output_parent(path) as (parent, leaf):
        name = os.fsdecode(leaf)
        with _private_stage(parent, name) as stage:
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW
            fd = os.open("data", flags, mode, dir_fd=stage)
            try:
                _write_synced(fd, data)
                os.link("data", name, src_dir_fd=stage, dst_dir_fd=parent, follow_symlinks=False)
                try:
                    os.fsync(parent)
                except OSError as exc:
                    raise OSError(
                        exc.errno, f"publication visible; durability unconfirmed: {exc}", path
                    ) from exc
            finally:
                _discard(os.unlink, "data", dir_fd=stage)


@contextmanager
def output_parent(path):
    """Anchor a protected output parent and return its descriptor and raw leaf."""
    _check_platform()
    validate_output_path(path)
    if isinstance(path, AnchoredPath):
        parent = os.dup(path.parent_fd)
        try:
            info = os.fstat(parent)
            if not stat.S_ISDIR(info.st_mode):
                raise NotADirectoryError("anchored parent must be a directory")
            if info.st_uid not in (0, os.geteuid()) or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX):
                raise PermissionError("output parent requires trusted ownership and protected entries")
            yield parent, path.leaf
        finally:
            _discard(os.close, parent)
        return
    directory, name = os.path.split(os.fsdecode(path))
    while os.path.basename(directory) == ".":
        directory = os.path.dirname(directory)
    with _open_directory(directory or ".") as parent:
        info = os.fstat(parent)
        if info.st_uid not in (0, os.geteuid()) or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX):
            raise PermissionError(errno.EACCES, "output parent requires trusted ownership and protected entries", path)
        yield parent, os.fsencode(name)


def preflight_output(path, *, allow_existing=False):
    """Reject unusable output parents before binding a network receiver."""
    with output_parent(path) as (parent, leaf):
        if not allow_existing:
            try:
                os.stat(leaf, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise FileExistsError(errno.EEXIST, "output already exists", path)
