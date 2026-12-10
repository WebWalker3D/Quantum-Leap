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

"""Bounded QL tool messages and owner-only local agent RPC."""
from __future__ import annotations

import errno
import json
import math
import os
from pathlib import Path
import socket
import stat
import struct
import subprocess
import sys
import time

APP = "quantum-leap/tools/1"
MAX_MESSAGE = 8192
MAX_PENDING = 8
BULK_PROFILES = ("qlf7", "qlf6", "qlf5")
COPY_METRICS = frozenset(("verified_shards", "reassigned_shards", "recovered_lanes",
                          "active_lanes", "encoded_size", "durable_prefix"))


class ToolError(RuntimeError):
    def __init__(self, code, message):
        self.code = str(code)
        super().__init__(str(message))


def bulk_profiles(hello):
    """Read an authenticated hello while retaining the 6.1 legacy contract."""
    if type(hello) is not dict or hello.get("app") != APP or hello.get("bulk") != "QLF5":
        raise ToolError("protocol", "tool application hello mismatch")
    offered = hello.get("bulk_profiles", ["qlf5"])
    if (type(offered) is not list or not 1 <= len(offered) <= 8
            or any(type(item) is not str or not 1 <= len(item) <= 16
                   or not item.isascii() or not item.isalnum() for item in offered)
            or len(set(offered)) != len(offered) or "qlf5" not in offered):
        raise ToolError("protocol", "invalid bulk profile capabilities")
    return tuple(item for item in BULK_PROFILES if item in offered)


def select_bulk_profile(offered, choice="auto"):
    """Select before preparation; never change profile after an uncertain copy."""
    if choice not in ("auto", "5", "6", "7"):
        raise ToolError("invalid", "copy protocol must be auto, 5, 6 or 7")
    if type(offered) not in (tuple, list) or any(type(item) is not str for item in offered):
        raise ToolError("protocol", "missing negotiated bulk profiles")
    selected = (next((item for item in BULK_PROFILES if item in offered), None)
                if choice == "auto" else "qlf" + choice)
    if selected is None or selected not in offered:
        raise ToolError("unsupported_profile", "the connected peer does not support the requested copy protocol")
    return selected


def copy_metrics(value):
    if (type(value) is not dict or not value or set(value) - COPY_METRICS
            or any(type(count) is not int or not 0 <= count < (1 << 64) for count in value.values())
            or value.get("active_lanes", 0) > 4):
        raise ToolError("invalid", "invalid copy diagnostic counters")
    return dict(value)


def duration(value, name="timeout"):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
        raise ToolError("invalid", f"{name} must be a positive finite number")
    return float(value)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ToolError("protocol", "duplicate JSON key")
        result[key] = value
    return result


def _shape(value, depth=0):
    if depth > 12:
        raise ToolError("protocol", "JSON nesting limit exceeded")
    if value is None or type(value) in (bool, str):
        return
    if type(value) is int:
        if not -(1 << 63) <= value < (1 << 64):
            raise ToolError("protocol", "JSON integer out of range")
        return
    if type(value) is float:
        if not math.isfinite(value):
            raise ToolError("protocol", "nonfinite JSON number")
        return
    if type(value) is list:
        for item in value:
            _shape(item, depth + 1)
        return
    if type(value) is dict and all(type(key) is str for key in value):
        for item in value.values():
            _shape(item, depth + 1)
        return
    raise ToolError("protocol", "unsupported JSON value")


def encode(value):
    if type(value) is not dict:
        raise ToolError("protocol", "message must be an object")
    _shape(value)
    try:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                         allow_nan=False).encode("ascii")
    except (ValueError, TypeError, RecursionError) as exc:
        raise ToolError("protocol", "invalid JSON message") from exc
    if not 1 <= len(raw) <= MAX_MESSAGE:
        raise ToolError("protocol", "control message exceeds 8192 bytes")
    return raw


def decode(raw):
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_MESSAGE:
        raise ToolError("protocol", "invalid control message length")
    try:
        value = json.loads(raw.decode("ascii"), object_pairs_hook=_unique,
                           parse_constant=lambda _: (_ for _ in ()).throw(ToolError("protocol", "invalid JSON constant")))
    except (UnicodeError, ValueError, TypeError, RecursionError) as exc:
        raise ToolError("protocol", "invalid JSON message") from exc
    if encode(value) != raw:
        raise ToolError("protocol", "message is not canonical JSON")
    return value


def framed(value):
    raw = encode(value)
    return struct.pack(">I", len(raw)) + raw


class Framer:
    """Incremental single-stream framing; retain at most one bounded message."""
    def __init__(self):
        self.buffer = bytearray()
        self.length = None

    def feed(self, data):
        if type(data) is not bytes:
            raise ToolError("protocol", "control stream requires immutable bytes")
        messages = []
        view = memoryview(data)
        while view:
            needed = (4 if self.length is None else self.length) - len(self.buffer)
            amount = min(needed, len(view))
            self.buffer.extend(view[:amount])
            view = view[amount:]
            if self.length is None and len(self.buffer) == 4:
                self.length = int.from_bytes(self.buffer, "big")
                self.buffer.clear()
                if not 1 <= self.length <= MAX_MESSAGE:
                    raise ToolError("protocol", "invalid control frame length")
            elif self.length is not None and len(self.buffer) == self.length:
                messages.append(decode(bytes(self.buffer)))
                self.buffer.clear()
                self.length = None
        return messages


def request(value):
    if type(value) is not dict or set(value) != {"command", "args"}:
        raise ToolError("protocol", "request requires command and args")
    if type(value["command"]) is not str or type(value["args"]) is not dict:
        raise ToolError("protocol", "invalid request fields")
    return value["command"], value["args"]


def success(result):
    if type(result) is not dict:
        raise ToolError("protocol", "result must be an object")
    return {"ok": True, "result": result}


def failure(error, code="error"):
    return {"ok": False, "code": getattr(error, "code", code), "error": str(error)[:1024]}


def result(value):
    if type(value) is not dict or type(value.get("ok")) is not bool:
        raise ToolError("protocol", "invalid RPC response")
    if value["ok"]:
        if set(value) != {"ok", "result"} or type(value["result"]) is not dict:
            raise ToolError("protocol", "invalid RPC result")
        return value["result"]
    if set(value) != {"ok", "code", "error"} or type(value["code"]) is not str or type(value["error"]) is not str:
        raise ToolError("protocol", "invalid RPC error")
    raise ToolError(value["code"], value["error"])


def _home(value):
    from .ql_config import Home
    return value if isinstance(value, Home) else Home(value)


def validate_socket(home, alias, role="client"):
    home = _home(home)
    home.validate()
    path = home.socket_path(alias, role=role)
    try:
        info = os.lstat(path)
    except FileNotFoundError as exc:
        raise ToolError("not_running", "no live QL agent socket for this host") from exc
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ToolError("unsafe_runtime", "agent socket must be an owner-only Unix socket")
    return path


def _remaining(end):
    remaining = end - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("RPC deadline expired")
    return remaining


def _read_exact(sock, count, end):
    value = bytearray()
    while len(value) < count:
        sock.settimeout(_remaining(end))
        part = sock.recv(count - len(value))
        if not part:
            raise ToolError("unavailable", "agent closed the RPC connection")
        value.extend(part)
    return bytes(value)


def rpc(home, alias, command, args=None, timeout=10, *, role="client"):
    timeout = duration(timeout)
    end = time.monotonic() + timeout
    path = validate_socket(home, alias, role)
    payload = framed({"command": command, "args": {} if args is None else args})
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(_remaining(end))
            sock.connect(path)
            if hasattr(socket, "SO_PEERCRED"):
                _, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                if uid != os.geteuid():
                    raise ToolError("unsafe_runtime", "agent socket belongs to another user")
            sock.settimeout(_remaining(end))
            sock.sendall(payload)
            length = int.from_bytes(_read_exact(sock, 4, end), "big")
            if not 1 <= length <= MAX_MESSAGE:
                raise ToolError("protocol", "invalid RPC response length")
            return result(decode(_read_exact(sock, length, end)))
    except (TimeoutError, socket.timeout) as exc:
        raise ToolError("timeout", "QL agent RPC deadline expired") from exc
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ECONNREFUSED):
            raise ToolError("not_running", "QL agent is not running") from exc
        raise ToolError("unavailable", f"QL agent RPC failed: {exc}") from exc


def _log_file(home, alias):
    path = Path(home.socket_path(alias)).with_suffix(".log")
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1:
        os.close(fd)
        raise ToolError("unsafe_runtime", "agent log must be a private regular file")
    if info.st_size > 65536:
        os.ftruncate(fd, 0)
    return fd, path


def _startup_error(path, offset=0):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.lseek(fd, max(offset, os.fstat(fd).st_size - 4096), os.SEEK_SET)
            tail = os.read(fd, 4096)
        finally:
            os.close(fd)
        for line in reversed(tail.splitlines()):
            try:
                value = json.loads(line)
                if type(value) is dict and value.get("ok") is False:
                    return ToolError(value.get("code", "connect_failed"), value.get("error", "connection failed"))
            except (ValueError, TypeError):
                continue
    except OSError:
        pass
    return ToolError("connect_failed", "QL connection agent exited before authenticated readiness")


def require_suite(state, host):
    """Refuse an old or differently configured agent for a hybrid-only peer.

    A pre-6.2.2 agent reports neither field and can only run suite 1. Its
    status remains usable for explicitly legacy peers, never hybrid peers.
    """
    configured = state.get("configured_suite", 1)
    established = state.get("established_suite", 1)
    if (type(configured) is not int or type(established) is not int
            or configured != host.suite or established != host.suite):
        raise ToolError("suite_mismatch", "agent connection does not satisfy the configured cryptographic suite; reconnect with matching peers")
    return state


def connect_daemon(home, alias, timeout=30):
    home = _home(home)
    home.validate()
    host = home.peer(alias)
    home.identity_seed()
    timeout = duration(timeout)
    end = time.monotonic() + timeout
    child = None
    log_path = None
    log_offset = 0
    try:
        current = rpc(home, alias, "status", timeout=min(1., timeout))
    except ToolError as exc:
        if exc.code not in ("not_running", "unavailable", "timeout"):
            raise
        # A timed-out private listener may already be authenticating. Do not
        # create a second process merely because its startup is still pending.
        current = {} if exc.code == "timeout" else None
    if current and current.get("connected"):
        return require_suite(current, host)
    if current is None:
        fd, log_path = _log_file(home, alias)
        try:
            log_offset = os.fstat(fd).st_size
            child = subprocess.Popen([sys.executable, "-m", "quantum_leap.ql_agent", "connect",
                                      "--home", str(home.path), "--host", alias, "--timeout", str(timeout)],
                                     stdin=subprocess.DEVNULL, stdout=fd, stderr=fd,
                                     close_fds=True, start_new_session=True)
        finally:
            os.close(fd)
    try:
        while time.monotonic() < end:
            if child is not None and child.poll() is not None:
                # A simultaneous qlconnect may have won the owner lock.
                try:
                    value = rpc(home, alias, "status", timeout=min(.3, max(.01, end-time.monotonic())))
                    if value.get("connected"):
                        return require_suite(value, host)
                except ToolError:
                    pass
                error = _startup_error(log_path, log_offset)
                if error.code != "already_running":
                    raise error
                # Another invocation won the lock. Wait for that owner; never
                # signal a PID learned from status or a stale runtime file.
                child = None
            try:
                value = rpc(home, alias, "status", timeout=min(.3, max(.01, end-time.monotonic())))
                if value.get("connected"):
                    return require_suite(value, host)
                if value.get("state") == "failed":
                    raise ToolError("connect_failed", value.get("last_error") or "connection failed")
            except ToolError as exc:
                if exc.code not in ("not_running", "unavailable", "timeout"):
                    raise
            time.sleep(min(.05, max(0., end-time.monotonic())))
        raise ToolError("timeout", "QL connection did not become authenticated and responsive before the deadline")
    except BaseException:
        if child is not None and child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=1.)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=1.)
        raise


def disconnect_daemon(home, alias, timeout=10, *, role="client"):
    try:
        return rpc(home, alias, "disconnect", timeout=timeout, role=role)
    except ToolError as exc:
        if exc.code == "not_running":
            return {"alias": alias, "role": role, "state": "disconnected", "connected": False}
        raise
