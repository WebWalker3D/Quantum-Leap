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

"""Persistent QLS6 tool agents with bounded, private Unix-domain control IPC."""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import errno
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import select
import signal
import socket
import stat
import struct
import threading
import time

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

from . import carriers, crypto, session, transport
from .ql_control import (APP, BULK_PROFILES, MAX_MESSAGE, MAX_PENDING, Framer, ToolError, bulk_profiles, copy_metrics, decode,
                         connect_daemon, disconnect_daemon, duration, failure,
                         framed, request, result, rpc, success)

HEARTBEAT_INTERVAL = 5.
HEARTBEAT_TIMEOUT = 15.
_HEARTBEAT_CONTEXT = sha256(APP.encode("ascii")).digest()
_PING, _PONG = 1, 2


def _job_arguments(args, command):
    permitted = {"token", "operation_id"} if command == "finish" else {"token"}
    if set(args) - permitted or "token" not in args:
        raise ToolError("invalid", f"{command} requires its job token")
    for name, digits in (("token", 64), ("operation_id", 32)):
        if name in args:
            value = args[name]
            if type(value) is not str or len(value) != digits or any(c not in "0123456789abcdef" for c in value):
                raise ToolError("invalid", f"invalid {command} {name}")
    return args["token"]


def _private_file(path):
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1:
        os.close(fd)
        raise ToolError("unsafe_runtime", "agent lock must be a private regular file")
    return fd


@dataclass(eq=False)
class _Local:
    socket: socket.socket
    deadline: float
    buffer: bytearray = field(default_factory=bytearray)
    output: bytes = b""
    requested: bool = False
    alive: bool = True


class _IPC:
    """One owner, eight bounded requests, and no blocking reads in the event pump."""
    def __init__(self, home, alias, role):
        home.validate()
        self.path = home.socket_path(alias, role=role)
        self.lock = _private_file(Path(self.path).with_suffix(".lock"))
        self.listener = None
        self.inode = None
        self.clients = set()
        try:
            try:
                fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise ToolError("already_running", "an agent already owns this host and role") from exc
            try:
                old = os.lstat(self.path)
            except FileNotFoundError:
                old = None
            if old is not None:
                if not stat.S_ISSOCK(old.st_mode) or old.st_uid != os.geteuid() or old.st_mode & 0o077:
                    raise ToolError("unsafe_runtime", "refusing to replace an untrusted agent socket")
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                    probe.settimeout(.1)
                    try:
                        probe.connect(self.path)
                    except OSError as exc:
                        if exc.errno not in (errno.ECONNREFUSED, errno.ENOENT):
                            raise ToolError("already_running", "agent socket is already active") from exc
                    else:
                        raise ToolError("already_running", "agent socket is already active")
                try:
                    current = os.lstat(self.path)
                except FileNotFoundError:
                    current = None
                if current is not None:
                    if (current.st_dev, current.st_ino) != (old.st_dev, old.st_ino):
                        raise ToolError("unsafe_runtime", "agent socket changed during startup")
                    os.unlink(self.path)
            self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.listener.bind(self.path)
            os.chmod(self.path, 0o600)
            info = os.lstat(self.path)
            self.inode = (info.st_dev, info.st_ino)
            self.listener.listen(MAX_PENDING)
            self.listener.setblocking(False)
        except BaseException:
            self.close()
            raise

    def _drop(self, client):
        client.alive = False
        self.clients.discard(client)
        client.socket.close()

    def reply(self, client, value=None, error=None):
        if not client.alive:
            return
        try:
            client.output = framed(failure(error) if error is not None else success(value))
        except Exception:
            client.output = framed(failure(ToolError("protocol", "response exceeds control bounds")))
        client.deadline = time.monotonic() + 2.

    def tick(self, handler, wait=0.):
        now = time.monotonic()
        for client in tuple(self.clients):
            if now >= client.deadline:
                self._drop(client)
        readers = [self.listener] + [c.socket for c in self.clients if not c.output]
        writers = [c.socket for c in self.clients if c.output]
        ready, writable, _ = select.select(readers, writers, [], wait)
        if self.listener in ready:
            for _ in range(MAX_PENDING):
                try:
                    sock, _ = self.listener.accept()
                except BlockingIOError:
                    break
                sock.setblocking(False)
                permitted = True
                if hasattr(socket, "SO_PEERCRED"):
                    _, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                    permitted = uid == os.geteuid()
                if not permitted or len(self.clients) >= MAX_PENDING:
                    try:
                        sock.send(framed(failure(ToolError("busy", "agent request queue is full"))))
                    except OSError:
                        pass
                    sock.close()
                    continue
                self.clients.add(_Local(sock, now + 10.))
        for client in tuple(self.clients):
            if client.socket in writable:
                try:
                    count = client.socket.send(client.output)
                    client.output = client.output[count:]
                    if not client.output:
                        self._drop(client)
                except BlockingIOError:
                    pass
                except OSError:
                    self._drop(client)
                continue
            if client.socket not in ready:
                continue
            try:
                chunk = client.socket.recv(MAX_MESSAGE + 5)
                if not chunk:
                    self._drop(client)
                    continue
                if client.requested:
                    raise ToolError("protocol", "only one request is permitted per IPC connection")
                client.buffer.extend(chunk)
                if len(client.buffer) < 4:
                    continue
                size = int.from_bytes(client.buffer[:4], "big")
                if not 1 <= size <= MAX_MESSAGE or len(client.buffer) > size + 4:
                    raise ToolError("protocol", "invalid IPC frame length")
                if len(client.buffer) != size + 4:
                    continue
                command, args = request(decode(bytes(client.buffer[4:])))
                client.buffer.clear()
                client.requested = True
                value = handler(client, command, args)
                if value is not None:
                    self.reply(client, value)
            except BlockingIOError:
                pass
            except Exception as exc:
                self.reply(client, error=exc if isinstance(exc, ToolError) else ToolError("invalid", str(exc)))

    def drain(self, seconds=.2):
        end = time.monotonic() + seconds
        while time.monotonic() < end and any(c.output for c in self.clients):
            self.tick(lambda *_: {"connected": False, "state": "disconnected"}, .01)

    def close(self):
        for client in tuple(self.clients):
            self._drop(client)
        if self.listener is not None:
            self.listener.close()
            self.listener = None
        if self.inode is not None:
            try:
                info = os.lstat(self.path)
                if stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid() and (info.st_dev, info.st_ino) == self.inode:
                    os.unlink(self.path)
            except FileNotFoundError:
                pass
            self.inode = None
        if self.lock is not None:
            os.close(self.lock)
            self.lock = None


class _Acceptor:
    """Retain admission state while the owner also services local control requests."""
    def __init__(self, sock, identity, peer, peer_ip, *, suite=1, firewall=None):
        self.sock, self.peer_ip = sock, peer_ip
        self.suite = suite
        self.stack, carrier = session._lease(sock, identity, peer, listening=True)
        self.table = session._SessionAdmission(identity, peer, os.urandom(32), carrier,
                                               time.monotonic(), crypto.service_id(session.SERVICE),
                                               suite=suite, firewall=firewall)

    def step(self):
        now = time.monotonic()
        end = now + 30.
        self.table.expire(now, end)
        try:
            packet = transport.read_packet(self.sock, end, poll=True, suite=self.suite)
        except TimeoutError:
            return None
        except OSError as exc:
            if exc.errno in transport.ASYNC_ROUTE_ERRORS:
                return None
            raise
        if packet[0][0] != self.peer_ip:
            return None
        selected = self.table.packet(self.sock, packet, time.monotonic(), end)
        if selected is None:
            return None
        addr, sid, lanes, opening = selected
        stack, self.stack = self.stack, None
        guard = self.table.take_guard()
        try:
            return session.Connection(self.sock, addr, sid, lanes, stack, server=True,
                                      opening=opening, guard=guard)
        except BaseException:
            if guard is not None:
                guard.close()
            stack.close()
            raise

    def close(self):
        self.table.close()
        if self.stack is not None:
            self.stack.close()
            self.stack = None


class _Agent:
    def __init__(self, home, alias, role, ipc, sock, *, root=None, allow_write=False,
                 maximum=1 << 40, timeout=600, transfer_timeout=None, data_port=0,
                 firewall=None):
        self.home, self.alias, self.role, self.ipc, self.sock = home, alias, role, ipc, sock
        self.host = home.peer(alias)
        self.seed = home.identity_seed()
        self.identity = home.identity()
        self.peer = MLDSA65PublicKey.from_public_bytes(self.host.pin)
        self.root, self.allow_write, self.maximum = root, allow_write, maximum
        self.timeout, self.transfer_timeout, self.data_port = timeout, transfer_timeout, data_port
        self.firewall = firewall
        self.connection = self.acceptor = None
        self.state = "listening" if role == "server" else "connecting"
        self.started = time.time()
        self.established = self.connected_at = self.last_activity = None
        self.last_pong = self.last_pong_wall = None
        self.last_error = None
        self.control_stream = None
        self.framer = Framer()
        self.hello = False
        self.peer_bulk_profiles = None
        self.outbox = []
        self.pending = {}
        self.next_id, self.last_request_id = 1, 0
        self.pings = {}
        self.next_heartbeat = 0.
        self.session_started = 0.
        self.next_trust_check = 0.
        self.closing = False
        self.close_deadline = self.linger = None
        self.disconnect_waiters = []
        self.stopping = self.revoked = False
        self.job = None
        self.job_request = None
        self.job_token = None
        self.job_manifest = None
        self.job_session = None
        self.last_job = None
        self.remote_job = None
        self.remote_result = None

    def _trust(self):
        try:
            self.home.validate()
            current = self.home.peer(self.alias)
            valid = ((current.pin, current.address, current.port, current.suite)
                     == (self.host.pin, self.host.address, self.host.port, self.host.suite))
        except (OSError, ValueError):
            valid = False
        if not valid:
            self.revoked = True
            raise ToolError("trust_changed", "host trust, endpoint or suite changed; the old connection is closed")

    def status(self):
        age = None if self.last_pong is None else max(0., time.monotonic() - self.last_pong)
        connected = bool(self.connection is not None and self.hello and age is not None
                         and age <= HEARTBEAT_TIMEOUT and not self.closing and not self.revoked
                         and not self.connection.closed)
        stats = {} if self.connection is None else self.connection.stats
        job = self.job.status() if self.job is not None else self.remote_job
        state = "unresponsive" if self.state == "connected" and not connected else self.state
        return {"alias": self.alias, "role": self.role, "direction": "inbound" if self.role == "server" else "outbound",
                "state": state, "connected": connected, "trusted": not self.revoked,
                "address": self.host.address, "port": self.host.port, "fingerprint": self.host.fingerprint,
                "configured_suite": self.host.suite,
                "established_suite": None if self.connection is None else self.connection.suite,
                "pid": os.getpid(), "started_at": self.started, "established_at": self.established,
                "connected_at": self.connected_at, "last_activity": self.last_activity,
                "last_auth_pong_age": age, "last_auth_pong_at": self.last_pong_wall,
                "session_id": None if self.connection is None else self.connection._base_sid.hex(),
                "carrier": "udp6" if self.sock.family == socket.AF_INET6 else "udp4",
                "bulk_active": job is not None, "bulk": job, "last_error": self.last_error,
                "supported_bulk_profiles": list(BULK_PROFILES),
                "peer_bulk_profiles": (None if self.peer_bulk_profiles is None else list(self.peer_bulk_profiles)),
                "stats": stats}

    def _set_connection(self, connection):
        if connection.suite != self.host.suite:
            connection.release()
            raise ToolError("suite_mismatch", "authenticated connection differs from the configured suite")
        self.connection = connection
        self.acceptor = None
        self.state = "negotiating"
        self.established = time.time()
        self.connected_at = self.last_pong = self.last_pong_wall = None
        self.last_activity = time.time()
        self.session_started = time.monotonic()
        self.next_heartbeat = self.session_started
        self.hello = False
        self.peer_bulk_profiles = None
        self.control_stream = None
        self.framer = Framer()
        self.outbox.clear()
        self.pending.clear()
        self.pings.clear()
        self.next_id, self.last_request_id = 1, 0
        self.closing = False
        self.close_deadline = self.linger = None
        self.last_job = self.remote_job = self.remote_result = None
        if self.role == "client":
            self.control_stream = connection.open_stream(session.Priority.INTERACTIVE)
            self._send_request("hello", {"app": APP}, None)

    def _send(self, value):
        if len(self.outbox) >= 16:
            raise ToolError("busy", "control response queue is full")
        self.outbox.append(framed(value))

    def _send_request(self, command, args, local):
        if len(self.pending) >= MAX_PENDING:
            raise ToolError("busy", "control request queue is full")
        identifier = self.next_id
        self.next_id += 1
        wait = duration(args.get("timeout", 30.)) if command == "prepare" else 30.
        if command == "prepare" and args.get("transfer_timeout") is not None:
            wait = min(wait, duration(args["transfer_timeout"], "transfer timeout"))
        wait = min(wait, 86400.)
        deadline = time.monotonic() + wait
        self._send({"id": identifier, "command": command, "args": args})
        self.pending[identifier] = (command, local, deadline)
        if local is not None:
            local.deadline = deadline + 2.

    def _reply(self, identifier, value=None, error=None):
        answer = failure(error) if error is not None else success(value)
        self._send({"id": identifier, **answer})

    def _ping(self, local=None):
        if len(self.pings) >= MAX_PENDING:
            raise ToolError("busy", "heartbeat request queue is full")
        nonce = secrets.token_bytes(16)
        sent = time.monotonic()
        self.connection.queue_direct(b"QLA1" + bytes([_PING]) + _HEARTBEAT_CONTEXT + nonce,
                                     session.Priority.INTERACTIVE)
        self.pings[nonce] = (sent, local)
        if local is not None:
            local.deadline = sent + HEARTBEAT_TIMEOUT + 1.

    def local(self, client, command, args):
        if command not in {"status", "ping", "disconnect", "prepare", "finish", "cancel", "progress"}:
            raise ToolError("invalid", "unknown agent command")
        if command in {"status", "ping", "disconnect"} and args:
            raise ToolError("invalid", "this command takes no arguments")
        self._trust()
        if command == "status":
            return self.status()
        if command == "disconnect":
            if self.connection is None:
                return {"alias": self.alias, "role": self.role, "state": self.state, "connected": False}
            self.disconnect_waiters.append(client)
            client.deadline = time.monotonic() + 5.
            self._begin_close()
            return None
        if self.connection is None or not self.hello or self.closing:
            raise ToolError("not_connected", "no authenticated tool connection is active")
        if command == "ping":
            self._ping(client)
            return None
        if self.role != "client":
            raise ToolError("invalid", "copy commands use the outbound agent role")
        if command == "progress":
            if set(args) != {"token", "metrics"}:
                raise ToolError("invalid", "progress requires one job token and bounded metrics")
            token = _job_arguments({"token": args["token"]}, "finish")
            counters = copy_metrics(args["metrics"])
            if (self.remote_job is None or self.remote_job.get("token") != token
                    or self.remote_job.get("profile") not in ("qlf6", "qlf7")):
                raise ToolError("not_found", "copy job token is no longer active")
            self.remote_job.update(counters)
            self.remote_job["state"] = "transferring"
            return {"updated": True, "token": token}
        if command == "prepare" and self.remote_job is not None:
            raise ToolError("busy", "one bulk job is already active on this connection")
        if command == "prepare" and args.get("profile", "qlf5") not in (self.peer_bulk_profiles or ()):
            raise ToolError("unsupported_profile", "copy protocol was not offered by the connected peer")
        if command in {"finish", "cancel"}:
            _job_arguments(args, command)
        self._send_request(command, args, client)
        if command == "prepare":
            self.remote_job = {"state": "preparing", "direction": args.get("direction"), "path": args.get("path"),
                               "profile": args.get("profile", "qlf5")}
        return None

    def _server_message(self, value):
        if type(value) is not dict or set(value) != {"id", "command", "args"}:
            raise ToolError("protocol", "invalid tool request")
        identifier = value["id"]
        if type(identifier) is not int or not self.last_request_id < identifier < (1 << 63):
            raise ToolError("protocol", "tool request IDs must increase")
        self.last_request_id = identifier
        command, args = request({"command": value["command"], "args": value["args"]})
        if not self.hello:
            if command != "hello" or args != {"app": APP}:
                raise ToolError("protocol", "tool application hello mismatch")
            self.hello = True
            self._reply(identifier, {"app": APP, "bulk": "QLF5", "write": self.allow_write,
                                     "bulk_profiles": list(BULK_PROFILES),
                                     "max_file_size": self.maximum})
            return
        try:
            self._trust()
            if command == "prepare":
                if self.job is not None:
                    raise ToolError("busy", "one bulk job is already active on this connection")
                from .ql_copy import ServerJob
                self.last_job = None
                self.job_token = None
                self.job_request = identifier
                self.job = ServerJob(root=self.root, peer_alias=self.alias, identity_seed=self.seed,
                                     peer_pin=self.host.pin, bind_host=self.sock.getsockname()[0],
                                     peer_ip=self.connection.addr[0], request=args, allow_write=self.allow_write,
                                     maximum=self.maximum, timeout=self.timeout, data_port=self.data_port, suite=self.host.suite,
                                     transfer_timeout=self.transfer_timeout, protected_home=self.home.path).start()
                self.job_session = self.connection._base_sid
                self.job_manifest = None
            elif command in {"finish", "cancel"}:
                token = _job_arguments(args, command)
                if self.job is not None and token == self.job_token and self.job_session == self.connection._base_sid:
                    if "operation_id" in args and args["operation_id"] != self.job_manifest["operation_id"]:
                        raise ToolError("not_found", "operation ID does not match this bulk job")
                    if command == "cancel":
                        self.job.cancel()
                    self._reply(identifier, {"state": "cancelling" if command == "cancel" else "running",
                                             "token": token, "status": self.job.status()})
                elif self.last_job is not None and token == self.last_job["token"]:
                    if "operation_id" in args and args["operation_id"] != self.last_job["operation_id"]:
                        raise ToolError("not_found", "operation ID does not match this bulk result")
                    self._reply(identifier, {"state": "complete", "token": token, "result": self.last_job["result"]})
                else:
                    raise ToolError("not_found", "bulk job token is not active or recently completed")
            else:
                raise ToolError("invalid", "unknown tool application command")
        except Exception as exc:
            if command == "prepare" and self.job is None:
                self.job_request = None
            self._reply(identifier, error=exc if isinstance(exc, ToolError) else ToolError("copy_failed", str(exc)))

    def _client_message(self, value):
        if type(value) is dict and set(value) == {"event", "token", "result"} and value["event"] == "bulk":
            token = _job_arguments({"token": value["token"]}, "finish")
            if type(value["result"]) is not dict or type(value["result"].get("ok")) is not bool:
                raise ToolError("protocol", "invalid bulk completion event")
            if self.remote_job is not None and self.remote_job.get("token") == token:
                self.remote_job = None
            elif self.remote_result is None or self.remote_result["token"] != token:
                raise ToolError("protocol", "unsolicited bulk completion event")
            self.remote_result = {"token": token, "result": value["result"]}
            return
        if type(value) is not dict or type(value.get("id")) is not int:
            raise ToolError("protocol", "invalid tool response ID")
        identifier = value["id"]
        pending = self.pending.pop(identifier, None)
        if pending is None:
            raise ToolError("protocol", "unsolicited tool response")
        command, local, _ = pending
        try:
            answer = result({key: item for key, item in value.items() if key != "id"})
            if command == "hello":
                self.peer_bulk_profiles = bulk_profiles(answer)
                self.hello = True
            else:
                if command == "prepare":
                    _job_arguments({"token": answer.get("token")}, "finish")
                    expected = (self.remote_job or {}).get("profile", "qlf5")
                    if answer.get("profile", "qlf5") != expected:
                        self._send_request("cancel", {"token": answer["token"]}, None)
                        raise ToolError("protocol", "bulk ready response changed the selected protocol")
                    self.remote_job = {**(self.remote_job or {}), "state": "ready", "token": answer["token"]}
                    if local is None or not local.alive:
                        self._send_request("cancel", {"token": answer["token"]}, None)
                elif command in {"finish", "cancel"}:
                    if answer.get("state") == "complete":
                        self.remote_result = {"token": answer["token"], "result": answer["result"]}
                        if self.remote_job is not None and self.remote_job.get("token") == answer["token"]:
                            self.remote_job = None
                    elif command == "cancel" and self.remote_job is not None and self.remote_job.get("token") == answer.get("token"):
                        self.remote_job["state"] = "cancelling"
                if local is not None:
                    self.ipc.reply(local, answer)
        except ToolError as exc:
            if command == "prepare":
                self.remote_job = None
            if local is None:
                if command == "cancel":
                    return
                raise
            self.ipc.reply(local, error=exc)

    def _direct(self, data):
        if len(data) != 53 or data[:4] != b"QLA1" or data[5:37] != _HEARTBEAT_CONTEXT or data[4] not in (_PING, _PONG):
            raise ToolError("protocol", "invalid tool heartbeat")
        nonce = data[37:]
        if data[4] == _PING:
            if not self.closing:
                self.connection.queue_direct(b"QLA1" + bytes([_PONG]) + _HEARTBEAT_CONTEXT + nonce,
                                             session.Priority.INTERACTIVE)
            return
        pending = self.pings.pop(nonce, None)
        if pending is None:
            return
        sent, local = pending
        now = time.monotonic()
        self.last_pong, self.last_pong_wall = now, time.time()
        if self.hello and not self.closing:
            self.state = "connected"
            if self.connected_at is None:
                self.connected_at = time.time()
        if local is not None:
            self.ipc.reply(local, {"alias": self.alias, "role": self.role, "authenticated": True,
                                   "rtt_ms": (now - sent) * 1000., "nonce": nonce.hex()})

    def _event(self, event):
        self.last_activity = time.time()
        if event.kind == "Closed":
            self.closing = True
            self.state = "closing"
            self.linger = time.monotonic() + .5
            if self.job is not None:
                self.job.cancel()
            return
        if self.closing:
            return
        if event.kind == "Direct":
            self._direct(event.data)
        elif event.kind == "StreamOpened":
            if self.role != "server" or self.control_stream is not None:
                raise ToolError("protocol", "only one client-initiated control stream is allowed")
            self.control_stream = event.stream
        elif event.kind == "StreamData":
            if event.stream != self.control_stream:
                raise ToolError("protocol", "unexpected tool control stream")
            for value in self.framer.feed(event.data):
                if self.role == "server":
                    self._server_message(value)
                else:
                    self._client_message(value)
        else:
            raise ToolError("protocol", "tool control stream ended unexpectedly")

    def _poll_job(self):
        if self.job is None:
            return
        for _ in range(4):
            event = self.job.poll()
            if event is None:
                break
            if event.get("type") == "ready":
                self.job_token = event["token"]
                self.job_manifest = event["manifest"]
                if self.job_request is not None and not self.closing and self.connection is not None and self.job_session == self.connection._base_sid:
                    self._reply(self.job_request, {**event, "state": "ready"})
                else:
                    self.job.cancel()
                self.job_request = None
            elif event.get("type") == "result":
                current = (not self.closing and self.connection is not None and self.job_session == self.connection._base_sid)
                if self.job_request is not None and current:
                    self._reply(self.job_request, error=ToolError("copy_failed", event.get("error", "bulk preparation failed")))
                self.job_request = None
                if current and self.job_token is not None:
                    self.last_job = {"token": self.job_token, "result": event,
                                     "operation_id": self.job_manifest["operation_id"]}
                    self._send({"event": "bulk", "token": self.job_token, "result": event})
                self.job.close()
                self.job = None
                break

    def _begin_close(self):
        if self.closing:
            return
        self.closing = True
        self.state = "closing"
        self.outbox.clear()
        self.close_deadline = time.monotonic() + 2.
        if self.job is not None:
            self.job.cancel()
        if self.connection is not None and not self.connection.closed:
            try:
                self.connection.close(0)
            except Exception:
                pass

    def _drop_connection(self, error=None):
        if error is not None:
            self.last_error = str(error)[:1024]
        for _, local, _ in self.pending.values():
            if local is not None:
                self.ipc.reply(local, error=ToolError("disconnected", "tool connection closed before a response"))
        for _, local in self.pings.values():
            if local is not None:
                self.ipc.reply(local, error=ToolError("disconnected", "tool connection closed before its pong"))
        self.pending.clear()
        self.pings.clear()
        if self.job is not None:
            # close() is a bounded cancellation request. A hashing worker may
            # still be unwinding; retain its slot until its terminal event.
            self.job.cancel()
        self.job_request = None
        if self.connection is not None:
            self.connection.release()
            self.connection = None
        self.outbox.clear()
        self.hello = False
        self.peer_bulk_profiles = None
        self.control_stream = None
        self.closing = False
        self.close_deadline = self.linger = None
        self.state = "listening" if self.role == "server" and not self.revoked else "disconnected"
        for local in self.disconnect_waiters:
            self.ipc.reply(local, {"alias": self.alias, "role": self.role, "state": self.state, "connected": False})
        self.disconnect_waiters.clear()
        if self.role == "client" or self.revoked:
            self.stopping = True
        else:
            self.acceptor = _Acceptor(self.sock, self.identity, self.peer, self.host.address,
                                      suite=self.host.suite, firewall=self.firewall)

    def run(self):
        while not self.stopping:
            now = time.monotonic()
            if now >= self.next_trust_check:
                self._trust()
                self.next_trust_check = now + 1.
            self.ipc.tick(self.local, .01 if self.connection is None else 0.)
            if self.revoked:
                raise ToolError("trust_changed", "configured host was revoked")
            self._poll_job()
            if self.connection is None:
                found = self.acceptor.step()
                if found is not None:
                    self._set_connection(found)
                continue
            try:
                now = time.monotonic()
                if not self.closing:
                    if not self.hello and now - self.session_started > HEARTBEAT_TIMEOUT:
                        raise ToolError("timeout", "tool application negotiation timed out")
                    if self.hello:
                        for nonce, (sent, local) in tuple(self.pings.items()):
                            if now - sent > HEARTBEAT_TIMEOUT:
                                del self.pings[nonce]
                                if local is not None:
                                    self.ipc.reply(local, error=ToolError("timeout", "authenticated ping timed out"))
                        if now - (self.last_pong if self.last_pong is not None else self.session_started) > HEARTBEAT_TIMEOUT:
                            raise ToolError("timeout", "authenticated heartbeat timed out")
                        if now >= self.next_heartbeat:
                            self._trust()
                            if len(self.pings) < MAX_PENDING:
                                self._ping()
                            self.next_heartbeat = now + HEARTBEAT_INTERVAL
                    for identifier, (_, local, deadline) in tuple(self.pending.items()):
                        if now >= deadline:
                            if local is not None:
                                self.ipc.reply(local, error=ToolError("timeout", "remote tool response timed out"))
                            raise ToolError("timeout", "remote tool response timed out")
                    if self.control_stream is not None:
                        while self.outbox:
                            try:
                                self.connection.write_stream(self.control_stream, self.outbox[0])
                            except BufferError:
                                break
                            self.outbox.pop(0)
                event = self.connection.poll(time.monotonic() + .01)
                if event is not None:
                    self._event(event)
                if self.hello and self.last_pong is not None and not self.closing:
                    self.state = "connected"
                    if self.connected_at is None:
                        self.connected_at = time.time()
                now = time.monotonic()
                if self.closing and ((self.linger is not None and now >= self.linger)
                                     or (self.close_deadline is not None and now >= self.close_deadline)):
                    self._drop_connection()
            except Exception as exc:
                self._drop_connection(exc)
        self.ipc.drain()

    def close(self):
        if self.job is not None:
            self.job.close()
            self.job = None
        if self.acceptor is not None:
            self.acceptor.close()
            self.acceptor = None
        if self.connection is not None:
            try:
                if not self.connection.closed:
                    self.connection.close(0)
                end = time.monotonic() + .5
                while time.monotonic() < end and not self.connection.closed:
                    self.connection.poll(min(end, time.monotonic() + .02))
            except Exception:
                pass
            finally:
                self.connection.release()
                self.connection = None
        self.seed = b""


def connect(home, alias, timeout=30):
    from .ql_config import Home
    home = home if isinstance(home, Home) else Home(home)
    timeout = duration(timeout)
    host = home.peer(alias)
    family = carriers.family_for(host.address)
    ipc = _IPC(home, alias, "client")
    sock = transport.udp(family)
    owner = None
    try:
        sock.bind(("::" if family == socket.AF_INET6 else "0.0.0.0", 0))
        owner = _Agent(home, alias, "client", ipc, sock, timeout=timeout)
        connection = session.connect(sock, (host.address, host.port), owner.identity, owner.peer, timeout, suite=host.suite)
        owner._set_connection(connection)
        owner.run()
        if owner.connected_at is None and owner.last_error:
            raise ToolError("connect_failed", owner.last_error)
    finally:
        if owner is not None:
            owner.close()
        sock.close()
        ipc.drain()
        ipc.close()


def serve(home, alias, bind, port, root, allow_write=False, maximum=1 << 40,
          timeout=600, transfer_timeout=None, data_port=0, firewall_policy=None):
    from .ql_config import Home
    home = home if isinstance(home, Home) else Home(home)
    timeout = duration(timeout)
    if transfer_timeout is not None:
        transfer_timeout = duration(transfer_timeout, "transfer timeout")
    family = carriers.family_for(bind)
    bind = carriers.ip_address(bind, family)
    host = home.peer(alias)
    if carriers.family_for(host.address) != family:
        raise ToolError("invalid", "listener bind and configured peer must use the same IP family")
    if type(port) is not int or not 0 <= port <= 65535 or type(data_port) is not int or not 0 <= data_port <= 65535:
        raise ToolError("invalid", "invalid listener port")
    if type(maximum) is not int or not 0 <= maximum <= (1 << 63) - 1 or type(allow_write) is not bool:
        raise ToolError("invalid", "invalid copy export policy")
    firewall = None
    if firewall_policy is not None:
        from .firewall import Firewall, Policy
        firewall = Firewall(Policy.load(firewall_policy))
    from .ql_copy import ExportRoot
    with ExportRoot(root, protected_home=home.path):
        pass
    ipc = _IPC(home, alias, "server")
    sock = transport.udp(family)
    owner = None
    previous_signal = None
    if threading.current_thread() is threading.main_thread():
        previous_signal = signal.getsignal(signal.SIGTERM)
        def stop(_signal, _frame):
            raise KeyboardInterrupt
        signal.signal(signal.SIGTERM, stop)
    try:
        sock.bind((bind, port))
        owner = _Agent(home, alias, "server", ipc, sock, root=root, allow_write=allow_write,
                       maximum=maximum, timeout=timeout, transfer_timeout=transfer_timeout,
                       data_port=data_port, firewall=firewall)
        owner.acceptor = _Acceptor(sock, owner.identity, owner.peer, host.address,
                                   suite=host.suite, firewall=firewall)
        print(json.dumps({"ready": True, "alias": alias, "role": "server", "state": "listening",
                          "address": sock.getsockname()[0], "port": sock.getsockname()[1],
                          "configured_suite": host.suite, "established_suite": None}), flush=True)
        owner.run()
    finally:
        if owner is not None:
            owner.close()
        sock.close()
        ipc.drain()
        ipc.close()
        if previous_signal is not None:
            signal.signal(signal.SIGTERM, previous_signal)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m quantum_leap.ql_agent")
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("connect")
    command.add_argument("--home", required=True)
    command.add_argument("--host", required=True)
    command.add_argument("--timeout", type=float, default=30.)
    args = parser.parse_args(argv)
    def stop(_signal, _frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, stop)
    try:
        connect(args.home, args.host, args.timeout)
        return 0
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        print(json.dumps(failure(exc, "connect_failed")), flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
