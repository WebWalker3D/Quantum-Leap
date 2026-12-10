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

"""QLCP bulk jobs: sandboxed paths, explicit profiles and durable file receipts.

The QLS6 owner authorizes a job and carries its ready/result messages. A job's
dedicated worker owns its QL socket and all file owners. No traffic keys or
file owners cross the thread boundary. UDP rendezvous opens a return path; it
does not replace either file profile's mutual, pinned authentication.
"""
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, replace
import errno
from hashlib import sha256
import hmac
import math
import os
import queue
import secrets
import socket
import stat
import threading
import time

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

from . import carriers, crypto, file_transfer as ft, files, transport
from .ql_control import copy_metrics

MAX_PATH = 240
_STATE = b".qlcp-state"
_PROBE, _ACK = b"QLR6", b"QLA6"
_MANIFEST_KEYS = {"operation_id", "size", "digest", "basis_size", "basis_digest", "flags"}


def _profile(value):
    if type(value) is not str or value not in ("qlf5", "qlf6", "qlf7"):
        raise ValueError("unsupported copy profile")
    return value


def _module(profile):
    if _profile(profile) == "qlf5":
        return ft
    if profile == "qlf7":
        from . import file_v7
        return file_v7
    from . import file_v6
    return file_v6


def _manifest_profile(manifest):
    from . import file_v6, file_v7
    if isinstance(manifest, file_v7.Manifest):
        return "qlf7"
    if isinstance(manifest, file_v6.Manifest):
        return "qlf6"
    if isinstance(manifest, ft.Manifest):
        return "qlf5"
    raise TypeError("expected a supported file Manifest")


@contextmanager
def _transfer_resource(resource):
    """Close owners without changing a durable receipt or an earlier failure."""
    try:
        yield resource.__enter__()
    finally:
        # All required fsync/publication barriers precede the file receipt.
        # Only the final resource cleanup is suppressed, never its operation.
        files._discard(resource.close)


def _hex(value, length, name):
    if (type(value) is not str or len(value) != length * 2
            or any(c not in "0123456789abcdef" for c in value)):
        raise ValueError(f"invalid {name}")
    return bytes.fromhex(value)


def manifest_to_json(manifest):
    profile = _manifest_profile(manifest)
    if not isinstance(manifest, _module(profile).Manifest):
        raise TypeError("expected a file Manifest")
    if profile == "qlf7":
        return {"operation_id": manifest.operation_id.hex(), "generation": manifest.generation.hex(),
                "size": manifest.size, "block_size": manifest.block_size, "count": manifest.count}
    value = {"operation_id": manifest.operation_id.hex(), "size": manifest.size,
             "digest": manifest.digest.hex(), "basis_size": manifest.basis_size,
             "basis_digest": manifest.basis_digest.hex(), "flags": manifest.flags}
    if profile == "qlf6":
        value["merkle_root"] = manifest.merkle_root.hex()
    return value


def manifest_from_json(value, *, profile="qlf5"):
    profile = _profile(profile)
    if profile == "qlf7":
        expected = {"operation_id", "generation", "size", "block_size", "count"}
        if type(value) is not dict or set(value) != expected:
            raise ValueError("invalid progressive file offer fields")
        manifest = _module(profile).Manifest(
            _hex(value["operation_id"], 16, "operation ID"), value["size"],
            _hex(value["generation"], 32, "source generation"), value["block_size"])
        if type(value["count"]) is not int or value["count"] != manifest.count:
            raise ValueError("progressive file block count mismatch")
        return manifest
    expected = _MANIFEST_KEYS | ({"merkle_root"} if profile == "qlf6" else set())
    if type(value) is not dict or set(value) != expected:
        raise ValueError("invalid file manifest fields")
    fields = dict(operation_id=_hex(value["operation_id"], 16, "operation ID"), size=value["size"],
                  digest=_hex(value["digest"], 32, "file digest"), basis_size=value["basis_size"],
                  basis_digest=_hex(value["basis_digest"], 32, "basis digest"), flags=value["flags"])
    if profile == "qlf6":
        fields["merkle_root"] = _hex(value["merkle_root"], 32, "Merkle root")
    return _module(profile).Manifest(**fields)


def _seconds(value, name):
    if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be positive and finite")
    transport.deadline(value)
    return float(value)


def _relative(path):
    if type(path) is not str:
        raise ValueError("remote path must be text")
    if any(ord(char) < 32 or 0x7f <= ord(char) <= 0x9f for char in path):
        raise ValueError("remote path cannot contain control characters")
    try:
        encoded = path.encode("utf-8")
    except UnicodeError as exc:
        raise ValueError("remote path must be UTF-8") from exc
    if not encoded or len(encoded) > MAX_PATH or b"\0" in encoded:
        raise ValueError("remote path must contain 1..240 UTF-8 bytes")
    parts = encoded.split(b"/")
    if any(p in (b"", b".", b"..") or p.startswith(b".ql") for p in parts):
        raise ValueError("remote path must be relative without dots or internal .ql names")
    return parts


def _directory_policy(fd, *, private=False, sticky=False):
    info = os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode):
        raise NotADirectoryError("expected a directory")
    owners = (os.geteuid(),) if private else (0, os.geteuid())
    forbidden = 0o077 if private else 0o022
    if (info.st_uid not in owners or (info.st_mode & forbidden
            and not (sticky and info.st_mode & stat.S_ISVTX))):
        raise PermissionError("directory requires trusted ownership and protected entries")


def _contains_directory(ancestor, descendant):
    """Compare actual directory identities while walking kernel parent links."""
    info = os.fstat(ancestor)
    expected = info.st_dev, info.st_ino
    current = os.dup(descendant)
    seen = set()
    try:
        for _ in range(4096):
            info = os.fstat(current)
            identity = info.st_dev, info.st_ino
            if identity == expected:
                return True
            if identity in seen:
                return False
            seen.add(identity)
            next_fd = os.open(b"..", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
            previous, current = current, next_fd
            files._discard(os.close, previous)
        raise ValueError("directory ancestry exceeds the verification limit")
    finally:
        files._discard(os.close, current)


class ExportRoot:
    """An export capability; every directory component is opened without links."""

    def __init__(self, root, *, protected_home=None):
        files._check_platform()
        raw = os.fsencode(root)
        if not raw or b"\0" in raw:
            raise ValueError("invalid export root")
        parts = raw.split(b"/")
        if b".." in parts:
            raise ValueError("export root cannot contain parent traversal")
        fd = os.open(b"/" if raw.startswith(b"/") else b".",
                     os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            _directory_policy(fd, sticky=True)
            for part in parts:
                if part in (b"", b"."):
                    continue
                next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                previous, fd = fd, next_fd
                files._discard(os.close, previous)
                _directory_policy(fd, sticky=True)
            _directory_policy(fd)
            if protected_home is not None:
                with _transfer_resource(ExportRoot(protected_home)) as home:
                    if _contains_directory(fd, home.fd) or _contains_directory(home.fd, fd):
                        raise PermissionError("export root overlaps the private QL home; choose a separate export folder")
        except BaseException:
            files._discard(os.close, fd)
            raise
        self.fd = fd

    def __enter__(self):
        if self.fd is None:
            raise ValueError("export root is closed")
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        if self.fd is not None:
            fd, self.fd = self.fd, None
            files._discard(os.close, fd)

    @contextmanager
    def anchor(self, path):
        parts = _relative(path)
        if self.fd is None:
            raise ValueError("export root is closed")
        parent = os.dup(self.fd)
        try:
            for part in parts[:-1]:
                next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                previous, parent = parent, next_fd
                files._discard(os.close, previous)
                _directory_policy(parent)
            yield files.AnchoredPath(parent, parts[-1])
        finally:
            files._discard(os.close, parent)


def _state_leaf(alias, leaf, profile="qlf5"):
    if type(alias) is not str or not alias or len(alias.encode("utf-8")) > 256:
        raise ValueError("invalid peer alias")
    profile = _profile(profile)
    domain = b"QLCP/state\0" if profile == "qlf5" else b"QLCP/state/" + profile.encode("ascii") + b"\0"
    return sha256(domain + alias.encode("utf-8") + b"\0" + leaf).hexdigest().encode()


@contextmanager
def _state_path(output, alias, *, profile="qlf5"):
    """A private, destination-local state directory on the publication device."""
    try:
        os.mkdir(_STATE, 0o700, dir_fd=output.parent_fd)
        os.fsync(output.parent_fd)
    except FileExistsError:
        pass
    fd = os.open(_STATE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=output.parent_fd)
    try:
        _directory_policy(fd, private=True)
        yield files.AnchoredPath(fd, _state_leaf(alias, output.leaf, profile))
    finally:
        files._discard(os.close, fd)


def _committed_progressive_source(state, output, source, info):
    """Prove the private publication alias without prehashing a progressive source."""
    from . import file_v7

    def read(name, length):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=state)
        try:
            ft._check_regular(os.fstat(fd), private=True)
            raw = os.read(fd, length + 1)
            if len(raw) != length:
                raise ValueError("invalid progressive publication metadata length")
            return raw
        finally:
            os.close(fd)

    marker = file_v7.decode_marker(read(b"qlf7.marker", 512))
    seal = file_v7.decode_seal(read(b"qlf7.seal", 160))
    parent = os.fstat(output.parent_fd)
    stage = os.stat(b"qlf7.stage", dir_fd=state, follow_symlinks=False)
    ft._check_regular(stage, private=True)
    return (seal.phase == 2 and marker.leaf == output.leaf
            and (marker.parent_dev, marker.parent_ino) == (parent.st_dev, parent.st_ino)
            and (marker.stage_dev, marker.stage_ino) == (info.st_dev, info.st_ino)
            and (stage.st_dev, stage.st_ino) == (info.st_dev, info.st_ino)
            and stage.st_nlink == 2 and stage.st_size == source.manifest.size
            and marker.sender_pin == source.receiver_pin and marker.receiver_pin == source.sender_pin
            and seal.operation_id == marker.manifest.operation_id
            and seal.generation == marker.manifest.generation
            and seal.size == marker.manifest.size == source.manifest.size
            and (not hasattr(source.manifest, "digest") or seal.digest == source.manifest.digest))


def _check_source_links(source, output, alias):
    """Reject outside hardlink aliases; recognize our own committed stage link.

    File profiles retain a staging hardlink for crash reconciliation.
    Only that exact, private, committed second name is accepted for export.
    """
    info = os.fstat(source.fd)
    if info.st_nlink == 1:
        return
    if info.st_nlink != 2:
        raise PermissionError("multiply linked export source is not permitted")
    with ExitStack() as stack:
        state_parent = os.open(_STATE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=output.parent_fd)
        stack.callback(files._discard, os.close, state_parent)
        _directory_policy(state_parent, private=True)
        proven = False
        for profile in ("qlf7", "qlf6", "qlf5"):
            try:
                with ExitStack() as candidate:
                    state = os.open(_state_leaf(alias, output.leaf, profile),
                                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=state_parent)
                    candidate.callback(files._discard, os.close, state)
                    _directory_policy(state, private=True)
                    if profile == "qlf7":
                        proven = _committed_progressive_source(state, output, source, info)
                        if proven:
                            break
                        continue
                    fd = os.open(b"checkpoint", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=state)
                    candidate.callback(files._discard, os.close, fd)
                    ft._check_regular(os.fstat(fd), private=True)
                    cp = ft._Checkpoint.decode(os.read(fd, 769))
                    parent = os.fstat(output.parent_fd)
                    stage = os.stat(cp.stage_name, dir_fd=state, follow_symlinks=False)
                    proven = (cp.phase == ft.COMMITTED and cp.leaf == output.leaf
                              and (cp.parent_dev, cp.parent_ino) == (parent.st_dev, parent.st_ino)
                              and (cp.stage_dev, cp.stage_ino) == (info.st_dev, info.st_ino)
                              and (stage.st_dev, stage.st_ino) == (info.st_dev, info.st_ino)
                              and stat.S_ISREG(stage.st_mode) and stage.st_nlink == 2
                              and cp.sender_pin == source.receiver_pin and cp.receiver_pin == source.sender_pin
                              and cp.service == crypto.service_id(crypto.FILE_SERVICE)
                              and cp.manifest.size == source.manifest.size
                              and (not hasattr(source.manifest, "digest")
                                   or cp.manifest.digest == source.manifest.digest))
                    if proven:
                        break
            except FileNotFoundError:
                continue
        if not proven:
            raise PermissionError("export hardlink is not a verified QLCP publication")
    source._check_live()


def _bind_operation(source, path):
    relative = b"/".join(_relative(path))
    operation_id = sha256(b"QLCP/operation\0" + source.manifest.operation_id + relative).digest()[:16]
    source.manifest = replace(source.manifest, operation_id=operation_id)


@dataclass
class PreparedPush:
    source: ft.PreparedSource
    request: dict

    def __enter__(self):
        self.source._check_live()
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        files._discard(self.source.close)


def prepare_push(source, identity, peer, path, *, timeout=600, transfer_timeout=None,
                 literal=False, cancel=None, profile="qlf5"):
    _relative(path)
    timeout = _seconds(timeout, "timeout")
    if transfer_timeout is not None:
        transfer_timeout = _seconds(transfer_timeout, "transfer timeout")
    module = _module(profile)
    prepared = module.prepare_source(source, identity, peer, timeout, literal_only=literal,
                                     transfer_timeout=transfer_timeout, cancel=cancel)
    try:
        _bind_operation(prepared, path)
        request = {"direction": "push", "path": path, "manifest": manifest_to_json(prepared.manifest),
                   "literal": literal, "timeout": timeout, "transfer_timeout": transfer_timeout}
        if profile != "qlf5":
            request["profile"] = profile
        return PreparedPush(prepared, request)
    except BaseException:
        files._discard(prepared.close)
        raise


def _cancelled(cancel):
    if cancel is not None and cancel():
        raise InterruptedError("copy cancelled")


class _JobSocket:
    """A cancellation-aware UDP gate with a bounded rendezvous response cache."""

    def __init__(self, sock, peer_ip, *, token=None, peer=None, cancel=None):
        self.sock, self.family, self.type, self.proto = sock, sock.family, sock.type, sock.proto
        self.peer_ip = carriers.ip_address(peer_ip, self.family)
        self.peer, self.token, self.cancel = peer, token, cancel
        self._timeout = sock.gettimeout()
        self._acks, self._ack_at = 0, 0.0

    def __getattr__(self, name):
        return getattr(self.sock, name)

    def gettimeout(self):
        return self._timeout

    def settimeout(self, seconds):
        if seconds is not None and seconds < 0:
            raise ValueError("negative socket timeout")
        self._timeout = seconds

    def sendto(self, data, addr):
        _cancelled(self.cancel)
        address = carriers.endpoint(addr, self.family)
        if self.peer is not None and address != self.peer:
            raise ValueError("bulk socket is pinned to one peer endpoint")
        self.sock.settimeout(self._timeout)
        return self.sock.sendto(data, addr)

    def _read(self, size, *, rendezvous=False):
        end = None if self._timeout is None else time.monotonic() + self._timeout
        discarded = 0
        while True:
            _cancelled(self.cancel)
            if self._timeout == 0:
                if discarded >= 16:
                    raise BlockingIOError(errno.EAGAIN, "no bulk packet available")
                wait = 0.0
            elif end is None:
                wait = .1
            else:
                left = end - time.monotonic()
                if left <= 0:
                    raise TimeoutError("bulk socket deadline expired")
                wait = min(.1, left)
            self.sock.settimeout(wait)
            try:
                data, raw_addr = self.sock.recvfrom(max(37, size))
            except TimeoutError:
                continue
            discarded += 1
            try:
                addr = carriers.endpoint(raw_addr, self.family)
            except ValueError:
                continue
            if addr[0] != self.peer_ip or (self.peer is not None and addr != self.peer):
                continue
            if self.token is not None and hmac.compare_digest(data, _PROBE + self.token):
                if self.peer is None:
                    self.peer = addr
                    # Connecting after the authenticated-control token selects
                    # the concrete local route even for a wildcard bind.
                    self.sock.connect(raw_addr)
                now = time.monotonic()
                if self._acks < 64 and now >= self._ack_at:
                    self.sock.sendto(_ACK + self.token, raw_addr)
                    self._acks += 1
                    self._ack_at = now + .01
                if rendezvous:
                    return b"", addr
                continue
            if rendezvous or self.peer is None:
                continue
            return data[:size], raw_addr

    def recvfrom(self, size):
        return self._read(size)

    def wait_peer(self, timeout):
        self.settimeout(timeout)
        self._read(37, rendezvous=True)
        return self.peer


def _rendezvous(sock, addr, token, timeout, cancel):
    end = time.monotonic() + min(timeout, 10.)
    while True:
        _cancelled(cancel)
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("bulk rendezvous timed out")
        sock.sendto(_PROBE + token, addr)
        retry = min(end, time.monotonic() + .2)
        while time.monotonic() < retry:
            _cancelled(cancel)
            sock.settimeout(max(.001, min(.1, retry - time.monotonic())))
            try:
                data, remote = sock.recvfrom(37)
            except TimeoutError:
                continue
            try:
                remote = carriers.endpoint(remote, sock.family)
            except ValueError:
                continue
            if remote == addr and hmac.compare_digest(data, _ACK + token):
                return


def _ready(ready, expected_profile=None):
    if type(ready) is not dict:
        raise ValueError("invalid bulk ready response")
    port = ready.get("port")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid bulk UDP port")
    token = _hex(ready.get("token"), 32, "rendezvous token")
    profile = _profile(ready.get("profile", "qlf5"))
    if expected_profile is not None and profile != _profile(expected_profile):
        raise ValueError("ready response differs from the selected copy profile")
    manifest = manifest_from_json(ready.get("manifest"), profile=profile)
    if profile != "qlf7" and manifest.flags:
        raise ValueError("QLCP does not accept a peer-selected basis")
    return port, token, manifest, profile


def run_transfer(direction, local_path, ready, identity, peer, host, *, source=None,
                 timeout=600, transfer_timeout=None, state_dir=None, progress=None, cancel=None,
                 expected_profile=None, metrics=None, suite=1):
    """Run only the selected file profile after authenticated control readiness."""
    if direction not in ("push", "pull"):
        raise ValueError("copy direction must be push or pull")
    if type(suite) is not int or suite not in (1, 2):
        raise ValueError("invalid cryptographic suite")
    timeout = _seconds(timeout, "timeout")
    if transfer_timeout is not None:
        transfer_timeout = _seconds(transfer_timeout, "transfer timeout")
    port, token, manifest, profile = _ready(ready, expected_profile)
    module = _module(profile)
    family = carriers.family_for(host)
    host = carriers.ip_address(host, family)
    addr = host, port
    with ExitStack() as stack:
        if direction == "push":
            if not isinstance(source, module.PreparedSource) or source.manifest != manifest:
                raise ValueError("ready manifest differs from prepared push")
            source._check_live()
            source.budget.phase_seconds = min(source.budget.phase_seconds, timeout)
            if transfer_timeout is not None:
                requested_end = time.monotonic() + transfer_timeout
                source.budget.end = (requested_end if source.budget.end is None
                                     else min(source.budget.end, requested_end))
            if cancel is not None:
                old_cancel = source.budget.cancel
                source.budget.cancel = (cancel if old_cancel is None else lambda: old_cancel() or cancel())
            owner = source
        else:
            parent, leaf = stack.enter_context(files.output_parent(local_path))
            output = files.AnchoredPath(parent, leaf)
            if state_dir is None:
                state_dir = stack.enter_context(_state_path(output, sha256(peer.public_bytes_raw()).hexdigest(), profile=profile))
            store = stack.enter_context(_transfer_resource(module.Store(
                output, state_dir, identity, peer, maximum=manifest.size, timeout=timeout,
                transfer_timeout=transfer_timeout, expected_manifest=manifest, cancel=cancel)))
            if store.manifest is None and store._destination() is not None:
                raise FileExistsError("copy output already exists")
            owner = store
        sock = stack.enter_context(_transfer_resource(transport.udp(family)))
        sock.bind(("::" if family == socket.AF_INET6 else "0.0.0.0", 0))
        sock.connect(addr)
        rendezvous_timeout = timeout
        if owner.budget.end is not None:
            rendezvous_timeout = min(timeout, transport.remaining(owner.budget.end))
        _rendezvous(sock, addr, token, rendezvous_timeout, cancel)
        gate = _JobSocket(sock, host, peer=addr, cancel=cancel)
        extra = {"metrics": metrics} if profile in ("qlf6", "qlf7") else {}
        if direction == "push":
            return module.send_file_on(gate, addr, identity, peer, source, progress=progress, suite=suite, **extra)
        return module.receive_file_on(gate, identity, peer, store, progress=progress, suite=suite, **extra)


def receipt_details(receipt):
    """Profile-specific confirmed facts; encoded bytes are not wire traffic."""
    profile = _profile(getattr(receipt, "profile", "qlf5"))
    value = {"profile": profile}
    if profile == "qlf6":
        value.update(merkle_root=receipt.merkle_root.hex(), verified_shards=receipt.verified_shards,
                     reassigned_shards=receipt.reassigned_shards, recovered_lanes=receipt.recovered_lanes,
                     resumed_bytes=receipt.resumed_bytes)
    elif profile == "qlf7":
        value.update(merkle_root=receipt.merkle_root.hex(), verified_shards=receipt.verified_shards,
                     resumed_bytes=receipt.resumed_bytes)
    return value


def _receipt_json(receipt):
    return {"operation_id": receipt.operation_id.hex(), "digest": receipt.digest.hex(),
            "size": receipt.size, "offset": receipt.offset, "resumed_from": receipt.resumed_from,
            "encoded_size": receipt.encoded_size, **receipt_details(receipt)}


class ServerJob:
    """A thread-safe facade; only its worker touches crypto, files or the socket."""

    def __init__(self, *, root, peer_alias, identity_seed, peer_pin, bind_host, peer_ip,
                 request, allow_write, maximum, timeout, data_port=0, transfer_timeout=None,
                 protected_home=None, suite=1):
        if type(suite) is not int or suite not in (1, 2):
            raise ValueError("invalid cryptographic suite")
        if type(request) is not dict or set(request) - {
                "direction", "path", "manifest", "literal", "timeout", "transfer_timeout", "profile"}:
            raise ValueError("invalid copy request fields")
        profile = _profile(request.get("profile", "qlf5"))
        direction, path = request.get("direction"), request.get("path")
        if direction not in ("push", "pull"):
            raise ValueError("copy direction must be push or pull")
        _relative(path)
        _state_leaf(peer_alias, b"validation")
        if type(allow_write) is not bool or (direction == "push" and not allow_write):
            raise PermissionError("export is read-only")
        if type(maximum) is not int or not 0 <= maximum <= ft.MAX_FILE_SIZE:
            raise ValueError("invalid server file size limit")
        if type(data_port) is not int or not 0 <= data_port <= 65535:
            raise ValueError("invalid server UDP data port")
        if type(identity_seed) is not bytes or len(identity_seed) != 32:
            raise ValueError("invalid identity seed")
        if type(peer_pin) is not bytes or len(peer_pin) != 1952:
            raise ValueError("invalid peer pin")
        timeout = _seconds(timeout, "server timeout")
        timeout = min(timeout, _seconds(request.get("timeout", timeout), "request timeout"))
        if transfer_timeout is not None:
            transfer_timeout = _seconds(transfer_timeout, "server transfer timeout")
        requested_total = request.get("transfer_timeout")
        if requested_total is not None:
            requested_total = _seconds(requested_total, "request transfer timeout")
            transfer_timeout = (requested_total if transfer_timeout is None
                                else min(transfer_timeout, requested_total))
        literal = request.get("literal", False)
        if type(literal) is not bool:
            raise ValueError("literal must be a boolean")
        manifest = manifest_from_json(request.get("manifest"), profile=profile) if direction == "push" else None
        if direction == "pull" and "manifest" in request:
            raise ValueError("pull manifest is selected by the exporting server")
        if manifest is not None and (manifest.size > maximum or (profile != "qlf7" and manifest.flags)):
            raise ValueError("requested file exceeds server policy or selects a basis")
        family = carriers.family_for(peer_ip)
        peer_ip = carriers.ip_address(peer_ip, family)
        bind_host = carriers.ip_address(bind_host, family, wildcard=True)
        self._arguments = (root, peer_alias, identity_seed, peer_pin, bind_host, peer_ip,
                           direction, path, literal, manifest, maximum, timeout, data_port, transfer_timeout,
                           protected_home, profile, suite)
        self.token = secrets.token_hex(32)
        self._events = queue.Queue(maxsize=2)
        self._cancel = threading.Event()
        self._done = threading.Event()
        self._lock = threading.Lock()
        self._thread = None
        self._status = {"state": "preparing", "direction": direction, "path": path,
                        "profile": profile, "configured_suite": suite,
                        "token": self.token, "offset": 0,
                        "size": manifest.size if manifest is not None else None}

    def start(self):
        if self._thread is not None:
            raise RuntimeError("copy job already started")
        self._thread = threading.Thread(target=self._run, name="qlcp-bulk", daemon=True)
        self._thread.start()
        return self

    @property
    def done(self):
        return self._done.is_set()

    def poll(self):
        try:
            return self._events.get_nowait()
        except queue.Empty:
            return None

    def status(self):
        with self._lock:
            return dict(self._status)

    def _update(self, **values):
        with self._lock:
            self._status.update(values)

    def cancel(self):
        self._cancel.set()

    def close(self):
        self.cancel()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(.5)

    def _run(self):
        (root, alias, seed, pin, bind_host, peer_ip, direction, path, literal,
         manifest, maximum, timeout, port, overall, protected_home, profile, suite) = self._arguments
        ready_sent = False
        try:
            _cancelled(self._cancel.is_set)
            key = MLDSA65PrivateKey.from_seed_bytes(seed)
            peer = MLDSA65PublicKey.from_public_bytes(pin)
            crypto.distinct_pins(key, peer)
            module = _module(profile)
            with ExitStack() as stack:
                export = stack.enter_context(_transfer_resource(ExportRoot(root, protected_home=protected_home)))
                output = stack.enter_context(export.anchor(path))
                if direction == "push":
                    state = stack.enter_context(_state_path(output, alias, profile=profile))
                    owner = stack.enter_context(_transfer_resource(module.Store(
                        output, state, key, peer, maximum=maximum, timeout=timeout,
                        transfer_timeout=overall, expected_manifest=manifest, cancel=self._cancel.is_set)))
                    if owner.manifest is None and owner._destination() is not None:
                        raise FileExistsError("copy output already exists")
                    self._update(offset=owner.offset)
                else:
                    # The quota applies to the exact descriptor retained for
                    # hashing and transmission, before reading its contents.
                    owner = stack.enter_context(_transfer_resource(module.prepare_source(
                        output, key, peer, timeout, maximum=maximum, literal_only=literal,
                        transfer_timeout=overall, cancel=self._cancel.is_set)))
                    _check_source_links(owner, output, alias)
                    _bind_operation(owner, path)
                    manifest = owner.manifest
                    self._update(size=manifest.size)
                sock = stack.enter_context(_transfer_resource(transport.udp(carriers.family_for(peer_ip))))
                sock.bind((bind_host, port))
                gate = _JobSocket(sock, peer_ip, token=bytes.fromhex(self.token), cancel=self._cancel.is_set)
                ready = {"type": "ready", "port": sock.getsockname()[1], "token": self.token,
                         "manifest": manifest_to_json(manifest), "profile": profile}
                self._events.put_nowait(ready)
                self._update(state="ready")
                ready_sent = True
                wait = timeout
                if owner.budget.end is not None:
                    wait = min(wait, transport.remaining(owner.budget.end))
                address = gate.wait_peer(wait)
                self._update(state="transferring")
                progress = lambda offset: self._update(offset=offset)
                extra = ({"metrics": lambda values: self._update(**copy_metrics(values))}
                         if profile in ("qlf6", "qlf7") else {})
                if direction == "push":
                    receipt = module.receive_file_on(gate, key, peer, owner, progress=progress, suite=suite, **extra)
                else:
                    receipt = module.send_file_on(gate, address, key, peer, owner, progress=progress, suite=suite, **extra)
                result = {"type": "result", "ok": True, "token": self.token,
                          "receipt": _receipt_json(receipt), "outcome": "committed", "offset": receipt.size}
                self._update(state="complete", offset=receipt.size, **receipt_details(receipt))
        except Exception as exc:
            offset = getattr(exc, "offset", self.status()["offset"])
            outcome = getattr(exc, "outcome", "unconfirmed" if ready_sent else "not-sent")
            result = {"type": "result", "ok": False, "token": self.token,
                      "error": str(exc).encode("utf-8", "replace")[:256].decode("utf-8", "ignore"),
                      "outcome": outcome, "offset": offset}
            self._update(state="cancelled" if self._cancel.is_set() else "failed", offset=offset,
                         error=result["error"], outcome=outcome)
        finally:
            # Retire seed material held by the facade after the worker exits.
            self._arguments = None
        self._events.put_nowait(result)
        self._done.set()
