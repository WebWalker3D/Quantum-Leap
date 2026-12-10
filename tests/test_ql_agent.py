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

"""Control bounds, true UDP session ownership, cancellation, and private IPC."""
import errno
import os
from pathlib import Path
import queue
import socket
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from quantum_leap import ql_agent as a, ql_control as c, ql_copy, session, transport
from quantum_leap.ql_config import Home


def unix_available(test):
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    except OSError as exc:
        if exc.errno in (errno.EPERM, errno.EAFNOSUPPORT):
            test.skipTest(f"Unix IPC unavailable in this environment: {exc}")
        raise
    sock.close()


class _Request:
    def __init__(self):
        self.alive = True
        self.deadline = time.monotonic() + 15
        self.answers = queue.Queue(maxsize=1)

    def receive(self, timeout=10):
        value, error = self.answers.get(timeout=timeout)
        self.alive = False
        if error is not None:
            raise error
        return value


class _MemoryIPC:
    """Test-only request queue; the production IPC is never replaced at runtime."""
    def __init__(self):
        self.requests = queue.Queue(maxsize=8)
        self.stop = threading.Event()

    def submit(self, command, args=None):
        local = _Request()
        self.requests.put_nowait((local, command, {} if args is None else args))
        return local

    def ask(self, command, args=None, timeout=10):
        return self.submit(command, args).receive(timeout)

    def reply(self, local, value=None, error=None):
        if local.alive:
            local.answers.put_nowait((value, error))

    def tick(self, handler, wait=0):
        if self.stop.is_set():
            raise KeyboardInterrupt
        try:
            local, command, args = self.requests.get(timeout=wait)
        except queue.Empty:
            return
        try:
            value = handler(local, command, args)
            if value is not None:
                self.reply(local, value)
        except Exception as exc:
            self.reply(local, error=exc)

    def drain(self, *_):
        pass


class _UDPAgent:
    def __init__(self, home, alias, role, root=None, address="127.0.0.1"):
        self.ipc = _MemoryIPC()
        self.errors = []
        self.ready = queue.Queue(maxsize=1)
        self.thread = threading.Thread(target=self._run, args=(home, alias, role, root, address), daemon=True)
        self.thread.start()
        self.port = self.ready.get(timeout=10)
        if isinstance(self.port, BaseException):
            raise self.port

    def _run(self, home, alias, role, root, address):
        sock = transport.udp(socket.AF_INET6 if ":" in address else socket.AF_INET)
        owner = None
        announced = False
        try:
            sock.bind((address, 0))
            owner = a._Agent(home, alias, role, self.ipc, sock, root=root, allow_write=True,
                             timeout=10, maximum=16 * 1024 * 1024)
            self.ready.put(sock.getsockname()[1])
            announced = True
            if role == "server":
                owner.acceptor = a._Acceptor(sock, owner.identity, owner.peer, home.peer(alias).address,
                                             suite=home.peer(alias).suite)
            else:
                peer = home.peer(alias)
                owner._set_connection(session.connect(sock, (peer.address, peer.port), owner.identity, owner.peer, 10,
                                                       suite=peer.suite))
            owner.run()
        except KeyboardInterrupt:
            pass
        except BaseException as exc:
            self.errors.append(exc)
            if not announced:
                self.ready.put(exc)
        finally:
            if owner is not None:
                owner.close()
            sock.close()

    def connected(self):
        end = time.monotonic() + 10
        while time.monotonic() < end:
            value = self.ipc.ask("status")
            if value["connected"]:
                return value
            time.sleep(.01)
        raise AssertionError("agent did not become connected")

    def close(self):
        self.ipc.stop.set()
        self.thread.join(3)
        if self.thread.is_alive():
            raise AssertionError("agent owner failed to stop")


class ControlTests(unittest.TestCase):
    def test_canonical_json_and_fragmented_frames(self):
        first = {"command": "ping", "args": {}}
        second = {"ok": True, "result": {"name": "caf\u00e9", "offset": 1 << 40}}
        encoded = c.framed(first) + c.framed(second)
        decoder = c.Framer()
        decoded = []
        for byte in encoded:
            decoded.extend(decoder.feed(bytes([byte])))
            self.assertLessEqual(len(decoder.buffer), c.MAX_MESSAGE)
        self.assertEqual(decoded, [first, second])
        self.assertEqual(decoder.buffer, b"")

    def test_noncanonical_and_unbounded_messages_fail(self):
        for raw in (b'{"a":1,"a":2}', b'{ "a":1}', b'{"a":NaN}', b'[]', b'{"a":1e0}', b'{"a":18446744073709551616}'):
            with self.subTest(raw=raw), self.assertRaises(c.ToolError):
                c.decode(raw)
        with self.assertRaises(c.ToolError):
            c.encode({"x": "x" * c.MAX_MESSAGE})
        with self.assertRaises(c.ToolError):
            c.Framer().feed((c.MAX_MESSAGE + 1).to_bytes(4, "big"))
        nested = {}
        for _ in range(20):
            nested = {"a": nested}
        with self.assertRaises(c.ToolError):
            c.encode(nested)

    def test_read_deadline_is_total_even_with_continuous_progress(self):
        now = [10.]
        class Drip:
            timeouts = []
            def settimeout(self, value):
                self.timeouts.append(value)
            def recv(self, _):
                if self.timeouts[-1] < .04:
                    now[0] += self.timeouts[-1]
                    raise TimeoutError
                now[0] += .04
                return b"x"
        sock = Drip()
        with patch.object(c.time, "monotonic", side_effect=lambda: now[0]):
            with self.assertRaises(TimeoutError):
                c._read_exact(sock, 30, 10.15)
        self.assertLessEqual(now[0], 10.15001)
        self.assertTrue(all(left > right for left, right in zip(sock.timeouts, sock.timeouts[1:])))

    def test_token_bound_commands_validate_exact_shape(self):
        token = "ab" * 32
        self.assertEqual(a._job_arguments({"token": token}, "cancel"), token)
        self.assertEqual(a._job_arguments({"token": token, "operation_id": "cd" * 16}, "finish"), token)
        for args in ({"token": "a" * 63}, {"token": token.upper()}, {"token": token, "path": "other"},
                     {"token": token, "operation_id": "cd" * 16}):
            with self.subTest(args=args), self.assertRaises(c.ToolError):
                a._job_arguments(args, "cancel")

    def test_concurrent_daemon_start_waits_for_winning_owner(self):
        home = SimpleNamespace(validate=lambda: None, peer=lambda _: SimpleNamespace(suite=1), identity_seed=lambda: b"s" * 32,
                               path=Path("/private/home"))
        calls = [c.ToolError("not_running", "absent"), {"state": "connecting", "connected": False},
                 {"state": "connecting", "connected": False}, {"state": "connected", "connected": True}]
        child = SimpleNamespace(poll=lambda: 1)
        with tempfile.TemporaryFile() as log:
            with patch.object(c, "_home", return_value=home), patch.object(c, "rpc", side_effect=calls), \
                    patch.object(c, "_log_file", return_value=(os.dup(log.fileno()), Path("/private/log"))), \
                    patch.object(c, "_startup_error", return_value=c.ToolError("already_running", "lost lock")), \
                    patch.object(c.subprocess, "Popen", return_value=child) as spawned:
                self.assertTrue(c.connect_daemon(home, "peer", timeout=2)["connected"])
                self.assertEqual(spawned.call_count, 1)


class AgentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="qla-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.alice = Home(self.base / "a", create=True)
        self.bob = Home(self.base / "b", create=True)
        self.alice.keygen()
        self.bob.keygen()
        self.root = self.base / "root"
        self.root.mkdir(mode=0o700)
        self.bob.trust("alice", "127.0.0.1", 49400, self.alice.identity().public_key().public_bytes_raw())

    def pair(self, *, suite=1):
        if suite != self.bob.peer("alice").suite:
            self.bob.remove("alice")
            self.bob.trust("alice", "127.0.0.1", 49400, self.alice.identity().public_key().public_bytes_raw(), suite=suite)
        server = _UDPAgent(self.bob, "alice", "server", self.root)
        self.addCleanup(server.close)
        idle = server.ipc.ask("status")
        self.assertEqual(idle["state"], "listening")
        self.assertFalse(idle["connected"])
        self.alice.trust("bob", "127.0.0.1", server.port, self.bob.identity().public_key().public_bytes_raw(), suite=suite)
        client = _UDPAgent(self.alice, "bob", "client")
        self.addCleanup(client.close)
        client.connected()
        server.connected()
        return client, server

    def test_persistent_full_duplex_ping_and_incoming_disconnect(self):
        client, server = self.pair()
        initial = client.ipc.ask("status")
        self.assertEqual(initial["stats"]["handshakes"], 1)
        for owner in (client, server, client):
            pong = owner.ipc.ask("ping")
            self.assertTrue(pong["authenticated"])
            self.assertEqual(len(pong["nonce"]), 32)
        later = client.ipc.ask("status")
        self.assertEqual(initial["session_id"], later["session_id"])
        self.assertEqual(later["stats"]["streams"], 1)
        self.assertLess(later["last_auth_pong_age"], 1)
        self.assertEqual(server.ipc.ask("disconnect")["state"], "listening")
        client.thread.join(3)
        self.assertFalse(client.thread.is_alive())
        self.assertEqual(server.ipc.ask("status")["state"], "listening")
        again = _UDPAgent(self.alice, "bob", "client")
        self.addCleanup(again.close)
        self.assertNotEqual(again.connected()["session_id"], initial["session_id"])
        self.assertTrue(server.connected()["connected"])
        self.assertEqual(client.errors + server.errors, [])

    def test_real_copy_keeps_control_session_and_finishes_by_receipt(self):
        client, server = self.pair()
        payload = b"persistent control, separate bulk\n" * 2000
        (self.root / "source").write_bytes(payload)
        session_id = client.ipc.ask("status")["session_id"]
        ready = client.ipc.ask("prepare", {"direction": "pull", "path": "source", "literal": True,
                                           "timeout": 10, "transfer_timeout": None})
        self.assertTrue(client.ipc.ask("status")["bulk_active"])
        self.assertTrue(server.ipc.ask("status")["bulk_active"])
        self.assertTrue(client.ipc.ask("ping")["authenticated"])
        output = self.base / "download"
        receipt = ql_copy.run_transfer("pull", output, ready, self.alice.identity(),
                                       self.bob.identity().public_key(), "127.0.0.1", timeout=10)
        self.assertEqual(output.read_bytes(), payload)
        end = time.monotonic() + 5
        while time.monotonic() < end:
            finished = client.ipc.ask("finish", {"token": ready["token"], "operation_id": receipt.operation_id.hex()})
            if finished["state"] == "complete":
                break
            time.sleep(.02)
        self.assertEqual(finished["state"], "complete")
        self.assertTrue(finished["result"]["ok"])
        status = client.ipc.ask("status")
        self.assertFalse(status["bulk_active"])
        self.assertEqual(status["session_id"], session_id)
        self.assertEqual(status["stats"]["handshakes"], 1)
        self.assertEqual(client.errors + server.errors, [])

    def test_cancel_requires_current_token_and_abandoned_prepare_is_cancelled(self):
        client, server = self.pair()
        (self.root / "source").write_bytes(b"copy me")
        request = {"direction": "pull", "path": "source", "literal": False, "timeout": 10}
        ready = client.ipc.ask("prepare", request)
        with self.assertRaises(c.ToolError) as rejected:
            client.ipc.ask("cancel", {"token": "00" * 32})
        self.assertEqual(rejected.exception.code, "not_found")
        self.assertTrue(server.ipc.ask("status")["bulk_active"])
        answer = client.ipc.ask("cancel", {"token": ready["token"]})
        self.assertIn(answer["state"], {"cancelling", "complete"})
        end = time.monotonic() + 4
        while client.ipc.ask("status")["bulk_active"] and time.monotonic() < end:
            time.sleep(.01)
        self.assertFalse(client.ipc.ask("status")["bulk_active"])

        pending = client.ipc.submit("prepare", request)
        pending.alive = False
        # Ready is never delivered to this abandoned local requester. The
        # authenticated owner must cancel exactly its returned token itself.
        end = time.monotonic() + 4
        while time.monotonic() < end:
            status = client.ipc.ask("status")
            if not status["bulk_active"]:
                break
            time.sleep(.01)
        self.assertFalse(status["bulk_active"])
        self.assertTrue(client.ipc.ask("ping")["authenticated"])
        self.assertEqual(client.errors + server.errors, [])

    def test_hybrid_control_and_all_bulk_profiles_preserve_suite_policy(self):
        client, server = self.pair(suite=2)
        for owner in (client, server):
            status = owner.ipc.ask("status")
            self.assertEqual((status["configured_suite"], status["established_suite"], status["stats"]["suite"]), (2, 2, 2))
        payload = b"hybrid control and bulk\0" * 3000
        (self.root / "hybrid-source").write_bytes(payload)
        control_sid = client.ipc.ask("status")["session_id"]
        for profile in ("qlf5", "qlf6", "qlf7"):
            with self.subTest(profile=profile):
                ready = client.ipc.ask("prepare", {"direction": "pull", "path": "hybrid-source", "profile": profile,
                                                   "literal": True, "timeout": 10})
                self.assertEqual(server.ipc.ask("status")["bulk"]["configured_suite"], 2)
                output = self.base / (profile + "-hybrid")
                receipt = ql_copy.run_transfer("pull", output, ready, self.alice.identity(), self.bob.identity().public_key(),
                                              "127.0.0.1", timeout=10, expected_profile=profile, suite=2)
                self.assertEqual(output.read_bytes(), payload)
                end = time.monotonic() + 5
                while time.monotonic() < end:
                    finished = client.ipc.ask("finish", {"token": ready["token"], "operation_id": receipt.operation_id.hex()})
                    if finished["state"] == "complete":
                        break
                    time.sleep(.02)
                self.assertEqual(finished["state"], "complete")
                self.assertTrue(finished["result"]["ok"])
                self.assertEqual(client.ipc.ask("status")["session_id"], control_sid)
        self.assertEqual(client.errors + server.errors, [])

    def test_trust_revocation_stops_existing_owner(self):
        client, server = self.pair()
        self.alice.remove("bob")
        client.thread.join(3)
        self.assertFalse(client.thread.is_alive())
        self.assertTrue(client.errors)
        self.assertEqual(client.errors[-1].code, "trust_changed")
        end = time.monotonic() + 3
        while time.monotonic() < end:
            status = server.ipc.ask("status")
            if status["state"] == "listening":
                break
            time.sleep(.01)
        self.assertFalse(status["connected"])

    def test_export_home_overlap_rejected_before_listener_creation(self):
        for root in (self.bob.path, self.base, self.bob.runtime):
            with self.subTest(root=root), patch.object(a, "_IPC") as ipc:
                with self.assertRaises(PermissionError):
                    a.serve(self.bob, "alice", "127.0.0.1", 0, root)
                ipc.assert_not_called()

    def test_context_nonce_and_status_cannot_invent_liveness(self):
        self.alice.trust("bob", "127.0.0.1", 49401, self.bob.identity().public_key().public_bytes_raw())
        with transport.udp() as sock:
            sock.bind(("127.0.0.1", 0))
            owner = a._Agent(self.alice, "bob", "client", _MemoryIPC(), sock)
            owner.connection = SimpleNamespace(closed=False, stats={}, _base_sid=b"a" * 16, suite=1)
            owner.hello = True
            owner.state = "connected"
            owner.last_pong = time.monotonic() - 16
            self.assertFalse(owner.status()["connected"])
            self.assertEqual(owner.status()["state"], "unresponsive")
            prior = owner.last_pong
            owner._direct(b"QLA1" + bytes([a._PONG]) + a._HEARTBEAT_CONTEXT + b"n" * 16)
            self.assertEqual(owner.last_pong, prior)
            with self.assertRaises(c.ToolError):
                owner._direct(b"QLA1" + bytes([a._PONG]) + b"\0" * 48)
            owner.hello = False
            with self.assertRaises(c.ToolError):
                owner._server_message({"id": 1, "command": "hello", "args": {"app": "other"}})


class UnixIPCTests(unittest.TestCase):
    def setUp(self):
        unix_available(self)
        self.temp = tempfile.TemporaryDirectory(prefix="qlipc-")
        self.addCleanup(self.temp.cleanup)
        self.home = Home(Path(self.temp.name) / "h", create=True)

    def test_private_ipc_one_request_and_duplicate_owner_lock(self):
        ipc = a._IPC(self.home, "peer", "client")
        self.addCleanup(ipc.close)
        with self.assertRaises(c.ToolError) as repeated:
            a._IPC(self.home, "peer", "client")
        self.assertEqual(repeated.exception.code, "already_running")
        answer = []
        worker = threading.Thread(target=lambda: answer.append(c.rpc(self.home, "peer", "status", timeout=2)))
        worker.start()
        end = time.monotonic() + 3
        while worker.is_alive() and time.monotonic() < end:
            ipc.tick(lambda _, command, args: {"command": command, "args": args}, .01)
        worker.join(1)
        self.assertEqual(answer, [{"command": "status", "args": {}}])
        self.assertEqual(os.stat(ipc.path).st_mode & 0o777, 0o600)

    def test_symlink_rejected_and_cleanup_never_unlinks_replacement(self):
        path = Path(self.home.socket_path("peer"))
        victim = self.home.path / "victim"
        victim.write_bytes(b"keep")
        path.symlink_to(victim)
        with self.assertRaises(c.ToolError):
            a._IPC(self.home, "peer", "client")
        self.assertEqual(victim.read_bytes(), b"keep")
        path.unlink()
        ipc = a._IPC(self.home, "peer", "client")
        path.unlink()
        path.write_bytes(b"replacement")
        ipc.close()
        self.assertEqual(path.read_bytes(), b"replacement")

    def test_real_slow_drip_respects_absolute_deadline(self):
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        stopped = threading.Event()
        def drip():
            while not stopped.wait(.04):
                try:
                    right.sendall(b"x")
                except OSError:
                    return
        worker = threading.Thread(target=drip, daemon=True)
        worker.start()
        start = time.monotonic()
        try:
            with self.assertRaises(TimeoutError):
                c._read_exact(left, 30, start + .15)
            self.assertLess(time.monotonic() - start, .4)
        finally:
            stopped.set()
            worker.join(1)


if __name__ == "__main__":
    unittest.main()
