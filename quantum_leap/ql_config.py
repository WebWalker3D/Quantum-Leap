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

"""Private identity and explicit pinned-host configuration for the QL tools.

No traffic keys, network discovery results or inferred trust are persisted here.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import base64
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import stat

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

from . import carriers

MAX_HOSTS = 256
MAX_CONFIG = 1024 * 1024
PIN_SIZE = 1952
ALIAS = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z", re.ASCII)


def validate_alias(alias):
    if not isinstance(alias, str) or ALIAS.fullmatch(alias) is None:
        raise ValueError("host alias must be 1–64 ASCII letters, digits, dots, underscores or hyphens, starting with a letter or digit")
    return alias


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key in QL configuration")
        result[key] = value
    return result


def _check_dir(fd, *, private=False):
    info = os.fstat(fd)
    uid = os.geteuid()
    if not stat.S_ISDIR(info.st_mode):
        raise PermissionError("QL configuration path must be a directory")
    if private:
        if info.st_uid != uid or info.st_mode & 0o077 or info.st_mode & 0o700 != 0o700:
            raise PermissionError("QL home and runtime require current-owner ownership and mode 0700")
    elif info.st_uid not in (0, uid) or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX):
        raise PermissionError("QL configuration ancestors require trusted ownership and protected entries")


def _directory(path, *, create=False):
    """Open every absolute path component without following any symlink."""
    parts = Path(path).parts
    if not parts or parts[0] != os.sep:
        raise ValueError("QL home must have an absolute path")
    fd = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts[1:]:
            if part in ("", ".", ".."):
                raise ValueError("invalid QL home path component")
            _check_dir(fd)
            if create:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                    os.fsync(fd)
                except FileExistsError:
                    pass
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        _check_dir(fd, private=True)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _file_info(fd):
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077 or info.st_nlink != 1):
        raise PermissionError("QL private files require current-owner ownership, mode 0600 and one link")
    return info


def _read(parent, name, maximum):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        info = _file_info(fd)
        if info.st_size > maximum:
            raise ValueError("QL configuration file exceeds its size limit")
        chunks = bytearray()
        while True:
            part = os.read(fd, min(65536, maximum + 1 - len(chunks)))
            if not part:
                return bytes(chunks)
            chunks.extend(part)
            if len(chunks) > maximum:
                raise ValueError("QL configuration file exceeds its size limit")
    finally:
        os.close(fd)


def _publish(parent, name, data, *, replace=False, mode=0o600):
    temp = ".new-" + secrets.token_hex(16)
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=parent)
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written == 0:
                raise OSError("QL configuration write made no progress")
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = None
        if replace:
            os.replace(temp, name, src_dir_fd=parent, dst_dir_fd=parent)
        else:
            os.link(temp, name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
        os.fsync(parent)
    finally:
        if fd is not None:
            os.close(fd)
        try:
            os.unlink(temp, dir_fd=parent)
            os.fsync(parent)
        except FileNotFoundError:
            pass


def _recover_identity_publication(parent, name):
    """Repair only a proven private same-inode staging link, never the seed.

    An interrupted no-replace publication may have durably linked the final
    name before removing its random staging name. Recovery is explicit through
    keygen under the configuration lock; read-only diagnostics never mutate it.
    """
    try:
        target = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return
    if (not stat.S_ISREG(target.st_mode) or target.st_uid != os.geteuid()
            or target.st_mode & 0o077 or target.st_nlink != 2):
        return
    _check_dir(parent, private=True)
    matches = []
    with os.scandir(parent) as entries:
        for index, entry in enumerate(entries):
            if index >= 128:
                raise ValueError("QL identity recovery directory exceeds its bounded inventory")
            if re.fullmatch(r"\.new-[0-9a-f]{32}", entry.name) is None:
                continue
            info = entry.stat(follow_symlinks=False)
            if (info.st_dev, info.st_ino) == (target.st_dev, target.st_ino):
                matches.append(entry.name)
    if len(matches) == 1:
        os.unlink(matches[0], dir_fd=parent)
        os.fsync(parent)


@dataclass(frozen=True)
class Host:
    alias: str
    address: str
    port: int
    pin: bytes
    fingerprint: str
    suite: int = 1

    def public_dict(self):
        return {"alias": self.alias, "address": self.address, "port": self.port,
                "fingerprint": self.fingerprint, "suite": self.suite, "trusted": True}


class Home:
    def __init__(self, path=None, *, create=False):
        if path is None:
            path = os.environ.get("QL_HOME") or str(Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config"))) / "quantum-leap")
        raw = os.path.expanduser(os.fspath(path))
        if "\0" in raw:
            raise ValueError("QL home path contains NUL")
        self.path = Path(os.path.abspath(raw))
        self.runtime = self.path / "runtime"
        if create:
            with self.open(create=True) as parent:
                try:
                    os.mkdir("runtime", 0o700, dir_fd=parent)
                    os.fsync(parent)
                except FileExistsError:
                    pass
                runtime = os.open("runtime", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                try:
                    _check_dir(runtime, private=True)
                finally:
                    os.close(runtime)

    @contextmanager
    def open(self, *, create=False):
        fd = _directory(self.path, create=create)
        try:
            yield fd
        finally:
            os.close(fd)

    def validate(self):
        with self.open() as parent:
            runtime = os.open("runtime", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            try:
                _check_dir(runtime, private=True)
            finally:
                os.close(runtime)
        return True

    @contextmanager
    def _locked(self):
        with self.open() as parent:
            lock = os.open("config.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=parent)
            try:
                _file_info(lock)
                fcntl.flock(lock, fcntl.LOCK_EX)
                yield parent
            finally:
                os.close(lock)

    def _load(self, parent):
        try:
            raw = _read(parent, "hosts.json", MAX_CONFIG)
        except FileNotFoundError:
            return {"version": 1, "revision": 0, "hosts": {}}
        try:
            config = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                                parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite configuration number")))
        except (UnicodeError, RecursionError) as exc:
            raise ValueError("invalid QL host configuration") from exc
        if (type(config) is not dict or set(config) != {"version", "revision", "hosts"}
                or type(config["version"]) is not int or config["version"] != 1
                or type(config["revision"]) is not int or not 0 <= config["revision"] < 2**63
                or type(config["hosts"]) is not dict or len(config["hosts"]) > MAX_HOSTS):
            raise ValueError("unsupported or invalid QL host configuration")
        for alias, record in config["hosts"].items():
            self._host(alias, record)
        return config

    @staticmethod
    def _host(alias, record):
        validate_alias(alias)
        fields = {"address", "port", "pin", "fingerprint"}
        if type(record) is not dict or set(record) not in (fields, fields | {"suite"}):
            raise ValueError("invalid trusted-host record")
        # Records created before 6.2.2 retain their original suite. Network
        # responses never choose or modify this local policy.
        suite = record.get("suite", 1)
        if type(suite) is not int or suite not in (1, 2):
            raise ValueError("trusted-host suite must be 1 (ML-KEM) or 2 (hybrid)")
        address, port = record["address"], record["port"]
        if not isinstance(address, str) or "%" in address:
            raise ValueError("trusted hosts require a literal IPv4 or IPv6 address without a zone")
        address = str(ipaddress.ip_address(address))
        if ipaddress.ip_address(address).is_unspecified or ipaddress.ip_address(address).is_multicast:
            raise ValueError("trusted-host address must be a unicast destination")
        address = carriers.ip_address(address, carriers.family_for(address))
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("trusted-host UDP port must be between 1 and 65535")
        try:
            pin = base64.b64decode(record["pin"], validate=True)
        except (ValueError, TypeError) as exc:
            raise ValueError("invalid trusted-host public pin") from exc
        if len(pin) != PIN_SIZE:
            raise ValueError("trusted-host pin must be an ML-DSA-65 public key")
        MLDSA65PublicKey.from_public_bytes(pin)
        fingerprint = hashlib.sha256(pin).hexdigest()
        if record["fingerprint"] != fingerprint:
            raise ValueError("trusted-host fingerprint does not match its public pin")
        return Host(alias, address, port, pin, fingerprint, suite)

    def hosts(self):
        with self.open() as parent:
            config = self._load(parent)
        return [self._host(alias, record) for alias, record in sorted(config["hosts"].items())]

    def peer(self, alias):
        validate_alias(alias)
        with self.open() as parent:
            config = self._load(parent)
        try:
            return self._host(alias, config["hosts"][alias])
        except KeyError:
            raise ValueError(f"unknown host {alias!r}; import its verified public pin with qltrust add") from None

    def identity(self):
        with self.open() as parent:
            try:
                seed = _read(parent, "identity.key", 32)
            except FileNotFoundError:
                raise FileNotFoundError("local identity is missing; run qlkeygen first") from None
            if len(seed) != 32:
                raise ValueError("invalid local ML-DSA-65 seed")
            key = MLDSA65PrivateKey.from_seed_bytes(seed)
            # Public export is owner-only in the private home, though the contents
            # are safe to copy to a different machine through a trusted channel.
            try:
                public = _read(parent, "identity.pub", PIN_SIZE)
            except FileNotFoundError:
                raise ValueError("local public export is missing; run qlkeygen to repair it") from None
            if public != key.public_key().public_bytes_raw():
                raise ValueError("local public export does not match the identity seed")
            return key

    def identity_seed(self):
        return self.identity().private_bytes_raw()

    def keygen(self):
        with self._locked() as parent:
            _recover_identity_publication(parent, "identity.key")
            _recover_identity_publication(parent, "identity.pub")
            created = False
            try:
                seed = _read(parent, "identity.key", 32)
                if len(seed) != 32:
                    raise ValueError("invalid existing identity seed; refusing replacement")
                key = MLDSA65PrivateKey.from_seed_bytes(seed)
            except FileNotFoundError:
                try:
                    os.stat("identity.pub", dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise FileExistsError("public identity exists without its seed; refusing replacement")
                key = MLDSA65PrivateKey.generate()
                _publish(parent, "identity.key", key.private_bytes_raw())
                created = True
            pin = key.public_key().public_bytes_raw()
            try:
                old = _read(parent, "identity.pub", PIN_SIZE)
            except FileNotFoundError:
                _publish(parent, "identity.pub", pin)
            else:
                if old != pin:
                    raise ValueError("existing public identity differs; refusing replacement")
        return {"created": created, "algorithm": "ML-DSA-65", "fingerprint": hashlib.sha256(pin).hexdigest(),
                "public_key": str(self.path / "identity.pub")}

    def trust(self, alias, address, port, pin, *, fingerprint=None, suite=1):
        if type(pin) is not bytes:
            raise TypeError("public pin must be immutable bytes")
        digest = hashlib.sha256(pin).hexdigest()
        if fingerprint is not None:
            expected = fingerprint.removeprefix("SHA-256 ").lower()
            if not re.fullmatch(r"[0-9a-f]{64}", expected) or expected != digest:
                raise ValueError("supplied fingerprint does not match the imported public pin")
        record = {"address": address, "port": port, "pin": base64.b64encode(pin).decode("ascii"),
                  "fingerprint": digest, "suite": suite}
        host = self._host(alias, record)
        if self.identity().public_key().public_bytes_raw() == pin:
            raise ValueError("a remote host must have an identity distinct from this machine")
        record["address"] = host.address
        with self._locked() as parent:
            config = self._load(parent)
            old = config["hosts"].get(alias)
            if old is not None:
                if {**old, "suite": old.get("suite", 1)} != record:
                    raise FileExistsError("host alias already pins different identity, endpoint or suite; explicitly remove it before changing trust")
                return host
            if len(config["hosts"]) >= MAX_HOSTS:
                raise ValueError(f"trusted-host limit is {MAX_HOSTS}")
            config["hosts"][alias] = record
            self._save(parent, config)
        return host

    def remove(self, alias):
        validate_alias(alias)
        with self._locked() as parent:
            config = self._load(parent)
            if alias not in config["hosts"]:
                raise ValueError(f"unknown host {alias!r}")
            host = self._host(alias, config["hosts"].pop(alias))
            self._save(parent, config)
        return host

    @staticmethod
    def _save(parent, config):
        config["revision"] += 1
        if config["revision"] >= 2**63:
            raise ValueError("configuration revision exhausted")
        raw = (json.dumps(config, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
        if len(raw) > MAX_CONFIG:
            raise ValueError("trusted-host configuration exceeds its size limit")
        _publish(parent, "hosts.json", raw, replace=True)

    def socket_path(self, alias, role="client"):
        validate_alias(alias)
        if role not in ("client", "server"):
            raise ValueError("invalid QL agent role")
        suffix = ".sock" if role == "client" else ".server.sock"
        path = str(self.runtime / (hashlib.sha256(alias.encode("ascii")).hexdigest()[:16] + suffix))
        if len(os.fsencode(path)) > 100:
            raise ValueError("QL home path is too long for a Unix socket; choose a shorter --home path")
        return path
