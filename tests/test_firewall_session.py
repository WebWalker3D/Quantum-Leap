# SPDX-License-Identifier: CPAL-1.0
# Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.
"""Native QLS6 policy gates, including real hybrid-authenticated UDP sessions."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from hashlib import sha256
from types import SimpleNamespace
import socket
import struct
import threading
import time
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from quantum_leap import crypto, session as s, transport as t, wire as w
from quantum_leap.firewall import Firewall, FirewallDenied, Policy


def fingerprint(key):
    return sha256(key.public_key().public_bytes_raw()).hexdigest()


def policy_for(peer, *, modes=None, maximum=65536):
    return Policy.from_dict({
        "version": 1, "default": "drop", "rules": [],
        "ql": {"default": "drop", "peers": [{
            "name": "test-peer", "fingerprint": fingerprint(peer),
            "directions": ["inbound", "outbound"], "suites": [2],
            "modes": ["direct", "stream"] if modes is None else modes,
            "max_session_bytes": maximum, "max_streams": 8,
        }]},
    })


class Guard:
    def __init__(self, denied=None):
        self.frames, self.closed = [], 0
        self.denied, self.revoked = denied, False

    def check_active(self):
        if self.revoked:
            raise FirewallDenied("revoked")

    def check_frame(self, kind, size=0, *, outbound=False):
        self.check_active()
        if kind == self.denied:
            raise FirewallDenied("denied frame")
        self.frames.append((kind, size, outbound))

    @contextmanager
    def decision_boundary(self):
        self.check_active()
        yield

    def close(self):
        self.closed += 1


def pair(*, left_guard=None, right_guard=None):
    sid = bytes(range(16))
    client = crypto._Records(sid, b"a" * 48, b"b" * 48, suite=2)
    server = crypto._Records(sid, b"b" * 48, b"a" * 48, suite=2)
    client.open(server.seal(t.ESTABLISHED))
    server.open(client.seal(s.OPEN))
    client.open(server.seal(s.READY))
    sockets = [Mock(), Mock()]
    for sock in sockets:
        sock.sendto.side_effect = lambda data, addr: len(data)
    addr = ("127.0.0.1", 9000)
    return (s.Connection(sockets[0], addr, sid, client.export_session(), guard=left_guard),
            s.Connection(sockets[1], addr, sid, server.export_session(), server=True, guard=right_guard))


def feed(connection, raw):
    kind, sid, body = w.parse(raw, 2)
    connection._receive((connection.addr, kind, sid, body, raw), time.monotonic() + 2)


def direct(value=b"message", identifier=1):
    return bytes([s.DIRECT]) + struct.pack("!QBH", identifier, 1, len(value)) + value


def event_until(connection, kind, timeout=3):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        event = connection.poll(min(end, time.monotonic() + .01))
        if event is not None:
            if event.kind == kind:
                return event
            if event.kind == "Closed":
                raise AssertionError("connection closed before expected event")
    raise TimeoutError("test event deadline")


class NativeFrameGates(unittest.TestCase):
    def _revoke_after_poll_check(self, connection, engine):
        reached, replaced = threading.Event(), threading.Event()
        errors = []

        def revoke():
            try:
                if not reached.wait(2):
                    raise AssertionError("poll did not reach the revocation barrier")
                engine.replace_policy(Policy.from_dict({"version": 1, "default": "drop", "rules": []}))
            except BaseException as exc:
                errors.append(exc)
            finally:
                replaced.set()

        def barrier(_deadline):
            reached.set()
            if not replaced.wait(2):
                raise AssertionError("policy replacement blocked at an uncommitted boundary")
            return float("inf")

        worker = threading.Thread(target=revoke)
        worker.start()
        try:
            with patch.object(connection, "_send_ack", side_effect=barrier):
                with patch.object(t, "read_packet", side_effect=TimeoutError):
                    with self.assertRaises(FirewallDenied):
                        connection.poll(time.monotonic() + 1)
        finally:
            reached.set()
            worker.join(3)
        self.assertFalse(worker.is_alive())
        if errors:
            raise errors[0]

    def test_concurrent_replacement_blocks_queued_outbound_dispatch(self):
        peer = MLDSA65PrivateKey.generate()
        engine = Firewall(policy_for(peer))
        guard = engine.open_session(fingerprint(peer), ("127.0.0.1", 9000), "outbound", 2)
        a, b = pair(left_guard=guard)
        try:
            a.queue_direct(b"must not leave after revocation")
            self._revoke_after_poll_check(a, engine)
            self.assertEqual(a.sock.sendto.call_count, 0)
            self.assertTrue(a.closed)
        finally:
            a.release()
            b.release()

    def test_concurrent_replacement_blocks_queued_inbound_delivery(self):
        peer = MLDSA65PrivateKey.generate()
        engine = Firewall(policy_for(peer))
        guard = engine.open_session(fingerprint(peer), ("127.0.0.1", 9000), "inbound", 2)
        a, b = pair(right_guard=guard)
        try:
            feed(b, a._data.seal(direct(b"must not be delivered after revocation")))
            self._revoke_after_poll_check(b, engine)
            self.assertFalse(b._events)
            self.assertTrue(b.closed)
        finally:
            a.release()
            b.release()

    def test_only_unique_authenticated_valid_frames_are_charged(self):
        guard = Guard()
        a, b = pair(right_guard=guard)
        try:
            raw = a._data.seal(direct())
            corrupted = raw[:-1] + bytes([raw[-1] ^ 1])
            feed(b, corrupted)
            self.assertEqual(guard.frames, [])
            feed(b, raw)
            feed(b, raw)
            self.assertEqual(guard.frames, [("direct", 7, False)])
            self.assertEqual([event.data for event in b._events], [b"message"])
        finally:
            a.release()
            b.release()
        self.assertEqual(guard.closed, 1)

    def test_malformed_authenticated_frame_never_reaches_policy(self):
        guard = Guard()
        a, b = pair(right_guard=guard)
        try:
            malformed = bytes([s.DIRECT]) + struct.pack("!QBH", 1, 1, 8) + b"short"
            with self.assertRaises(crypto.ProtocolError):
                feed(b, a._data.seal(malformed))
            self.assertEqual(guard.frames, [])
            self.assertFalse(b._events)
        finally:
            a.release()
            b.release()

    def test_denied_incoming_stream_data_aborts_before_delivery(self):
        guard = Guard(denied="stream_data")
        a, b = pair(right_guard=guard)
        try:
            feed(b, a._data.seal(bytes([s.STREAM_OPEN]) + struct.pack("!QB", 1, 1)))
            self.assertEqual(b._events.popleft().kind, "StreamOpened")
            raw = a._data.seal(bytes([s.STREAM_DATA]) + struct.pack("!QQH", 1, 0, 6) + b"denied")
            with self.assertRaises(FirewallDenied):
                feed(b, raw)
            self.assertFalse(b._events)
            self.assertTrue(b.closed)
            self.assertEqual(guard.closed, 1)
            self.assertIsNone(b._data)
        finally:
            a.release()
            b.release()

    def test_outgoing_validation_precedes_policy_and_denial_aborts(self):
        guard = Guard(denied="direct")
        a, b = pair(left_guard=guard)
        try:
            with self.assertRaises(ValueError):
                a.queue_direct(b"x" * 1001)
            with self.assertRaises(ValueError):
                a.open_stream(99)
            self.assertFalse(guard.frames)
            self.assertFalse(a.closed)
            with self.assertRaises(FirewallDenied):
                a.queue_direct(b"blocked")
            self.assertTrue(a.closed)
            self.assertEqual(a._next_direct, 1)
            self.assertEqual(a._queued_bytes, 0)
            self.assertEqual(guard.closed, 1)
        finally:
            a.release()
            b.release()

    def test_outgoing_stream_bytes_and_opens_are_charged_before_queue(self):
        guard = Guard()
        a, b = pair(left_guard=guard)
        try:
            identifier = a.open_stream()
            with self.assertRaises(TypeError):
                a.write_stream(identifier, bytearray(b"not immutable"))
            with self.assertRaises(ValueError):
                a.write_stream(999, b"unknown stream")
            a.write_stream(identifier, b"x" * 2401)
            self.assertEqual(guard.frames, [("stream_open", 0, True), ("stream_data", 2401, True)])
            self.assertEqual(a._queued_bytes, 2401)
        finally:
            a.release()
            b.release()

    def test_revoked_guard_stops_poll_before_queued_event_delivery(self):
        guard = Guard()
        a, b = pair(right_guard=guard)
        try:
            feed(b, a._data.seal(direct()))
            feed(b, a._data.seal(bytes([s.CLOSE]) + b"\0\0"))
            self.assertEqual(guard.closed, 0)
            guard.revoked = True
            with self.assertRaises(FirewallDenied):
                b.poll(time.monotonic() + .01)
            self.assertFalse(b._events)
            self.assertTrue(b.closed)
            self.assertEqual(guard.closed, 1)
        finally:
            a.release()
            b.release()

    def test_remote_close_releases_guard_while_ack_cache_remains(self):
        guard = Guard()
        a, b = pair(right_guard=guard)
        try:
            raw = a._data.seal(bytes([s.CLOSE]) + b"\0\0")
            feed(b, raw)
            self.assertEqual(b.poll(time.monotonic() + .01).kind, "Closed")
            self.assertEqual(guard.closed, 1)
            self.assertFalse(b._released)
            feed(b, raw)
            self.assertEqual(guard.closed, 1)
            self.assertTrue(b._ack_due)
        finally:
            a.release()
            b.release()
        self.assertEqual(guard.closed, 1)

    def test_policy_generation_revokes_an_existing_connection(self):
        peer = MLDSA65PrivateKey.generate()
        engine = Firewall(policy_for(peer))
        guard = engine.open_session(fingerprint(peer), ("127.0.0.1", 9000), "inbound", 2)
        a, b = pair(right_guard=guard)
        try:
            engine.replace_policy(Policy.from_dict({"version": 1, "default": "drop", "rules": []}))
            with self.assertRaises(FirewallDenied):
                b.poll(time.monotonic() + .01)
            self.assertTrue(b.closed)
            self.assertEqual(engine.snapshot()["ql_sessions"], 0)
        finally:
            a.release()
            b.release()

    def test_denied_outbound_bytes_do_not_consume_firewall_quota(self):
        peer = MLDSA65PrivateKey.generate()
        engine = Firewall(policy_for(peer, maximum=3))
        guard = engine.open_session(fingerprint(peer), ("127.0.0.1", 9000), "outbound", 2)
        a, b = pair(left_guard=guard)
        try:
            a.queue_direct(b"yes")
            with self.assertRaises(FirewallDenied):
                a.queue_direct(b"no")
            self.assertTrue(a.closed)
            self.assertEqual(a._queued_bytes, 0)
            self.assertEqual(engine.snapshot()["ql_bytes"], 3)
            self.assertEqual(engine.snapshot()["ql_sessions"], 0)
        finally:
            a.release()
            b.release()

    def test_failed_ready_transmission_releases_admitted_guard(self):
        client_key, server_key = MLDSA65PrivateKey.generate(), MLDSA65PrivateKey.generate()
        engine = Firewall(policy_for(client_key))
        sid, addr = bytes(range(16)), ("127.0.0.1", 9000)
        client = crypto._Records(sid, b"a" * 48, b"b" * 48, suite=2)
        server = crypto._Records(sid, b"b" * 48, b"a" * 48, suite=2)
        client.open(server.seal(t.ESTABLISHED))
        raw = client.seal(s.OPEN)
        table = s._SessionAdmission(server_key, client_key.public_key(), b"k" * 32,
                                    1, time.monotonic(), crypto.service_id(s.SERVICE),
                                    suite=2, firewall=engine)
        table.contexts[addr, sid] = SimpleNamespace(records=server, established=SimpleNamespace(packets=()))
        kind, _, body = w.parse(raw, 2)
        with patch.object(t, "_write", side_effect=OSError("failed READY")):
            with self.assertRaisesRegex(OSError, "failed READY"):
                table.packet(Mock(), (addr, kind, sid, body, raw), time.monotonic(), time.monotonic() + 2)
        self.assertEqual(engine.snapshot()["ql_sessions"], 0)
        self.assertIsNone(table.take_guard())
        table.close()

    def test_concurrent_replacement_before_ready_cancels_admission(self):
        client_key, server_key = MLDSA65PrivateKey.generate(), MLDSA65PrivateKey.generate()
        engine = Firewall(policy_for(client_key))
        sid, addr = bytes(range(16)), ("127.0.0.1", 9000)
        client = crypto._Records(sid, b"a" * 48, b"b" * 48, suite=2)
        server = crypto._Records(sid, b"b" * 48, b"a" * 48, suite=2)
        client.open(server.seal(t.ESTABLISHED))
        raw = client.seal(s.OPEN)
        table = s._SessionAdmission(server_key, client_key.public_key(), b"k" * 32,
                                    1, time.monotonic(), crypto.service_id(s.SERVICE),
                                    suite=2, firewall=engine)
        table.contexts[addr, sid] = SimpleNamespace(records=server, established=SimpleNamespace(packets=()))
        kind, _, body = w.parse(raw, 2)
        admitted, replaced = threading.Event(), threading.Event()
        original_open = engine.open_session

        def admit(*args):
            guard = original_open(*args)
            admitted.set()
            if not replaced.wait(2):
                raise AssertionError("policy replacement did not finish")
            return guard

        def revoke():
            if not admitted.wait(2):
                return
            engine.replace_policy(Policy.from_dict({"version": 1, "default": "drop", "rules": []}))
            replaced.set()

        worker = threading.Thread(target=revoke)
        worker.start()
        try:
            with patch.object(engine, "open_session", side_effect=admit):
                with patch.object(t, "_write") as write:
                    selected = table.packet(Mock(), (addr, kind, sid, body, raw),
                                            time.monotonic(), time.monotonic() + 3)
                    self.assertIsNone(selected)
                    write.assert_not_called()
            self.assertNotIn((addr, sid), table.contexts)
            self.assertEqual(engine.snapshot()["ql_sessions"], 0)
            self.assertIsNone(table.take_guard())
        finally:
            admitted.set()
            worker.join(3)
            table.close()
        self.assertFalse(worker.is_alive())


class RealFirewallSessions(unittest.TestCase):
    def setUp(self):
        self.client_key = MLDSA65PrivateKey.generate()
        self.server_key = MLDSA65PrivateKey.generate()

    def exchange(self, *, private_acceptor=False, ipv6=False):
        family, host = (socket.AF_INET6, "::1") if ipv6 else (socket.AF_INET, "127.0.0.1")
        server_engine = Firewall(policy_for(self.client_key))
        client_engine = Firewall(policy_for(self.server_key))
        with t.udp(family) as listener:
            try:
                listener.bind((host, 0))
            except OSError as exc:
                if ipv6:
                    self.skipTest(str(exc))
                raise
            endpoint = (host, listener.getsockname()[1])

            def server():
                if private_acceptor:
                    from quantum_leap.ql_agent import _Acceptor
                    acceptor = _Acceptor(listener, self.server_key, self.client_key.public_key(), host,
                                         suite=2, firewall=server_engine)
                    try:
                        end, connection = time.monotonic() + 3, None
                        while connection is None and time.monotonic() < end:
                            connection = acceptor.step()
                        if connection is None:
                            raise TimeoutError("private acceptor deadline")
                    finally:
                        acceptor.close()
                else:
                    connection = s.accept(listener, self.server_key, self.client_key.public_key(), 3,
                                          suite=2, firewall=server_engine)
                with connection:
                    self.assertEqual(connection.suite, 2)
                    incoming = event_until(connection, "Direct")
                    self.assertEqual(incoming.data, b"firewall-native")
                    connection.queue_direct(b"accepted")
                    event_until(connection, "Closed")
                    # Keep the exact authenticated CLOSE ACK available briefly.
                    connection.poll(time.monotonic() + .05)

            with ThreadPoolExecutor(max_workers=1) as executor:
                result = executor.submit(server)
                with t.udp(family) as sock:
                    with s.connect(sock, endpoint, self.client_key, self.server_key.public_key(), 3,
                                   suite=2, firewall=client_engine) as connection:
                        self.assertEqual(connection.suite, 2)
                        connection.queue_direct(b"firewall-native")
                        response = event_until(connection, "Direct")
                        self.assertEqual(response.data, b"accepted")
                        connection.close()
                        event_until(connection, "Closed")
                result.result(timeout=4)
        for engine in (server_engine, client_engine):
            snapshot = engine.snapshot()
            self.assertEqual(snapshot["ql_sessions"], 0)
            self.assertEqual(snapshot["ql_admitted"], 1)
            self.assertEqual(snapshot["ql_bytes"], len(b"firewall-nativeaccepted"))

    def test_real_suite2_traffic_uses_both_native_gates(self):
        self.exchange()

    def test_real_ipv6_suite2_firewall_session(self):
        self.exchange(ipv6=True)

    def test_qlserve_private_acceptor_transfers_its_guard(self):
        self.exchange(private_acceptor=True)

    def test_proven_but_denied_peer_never_receives_ready(self):
        engine = Firewall(Policy.from_dict({"version": 1, "default": "drop", "rules": []}))
        with t.udp() as listener:
            listener.bind(("127.0.0.1", 0))

            def server():
                with self.assertRaises(TimeoutError):
                    s.accept(listener, self.server_key, self.client_key.public_key(), 1,
                             suite=2, firewall=engine)

            with ThreadPoolExecutor(max_workers=1) as executor:
                result = executor.submit(server)
                with t.udp() as sock:
                    with self.assertRaises(TimeoutError):
                        s.connect(sock, listener.getsockname(), self.client_key,
                                  self.server_key.public_key(), 1, suite=2)
                result.result(timeout=2)
        self.assertGreaterEqual(engine.snapshot()["ql_denied"], 1)
        self.assertEqual(engine.snapshot()["ql_admitted"], 0)
        self.assertEqual(engine.snapshot()["ql_sessions"], 0)

    def test_wrong_key_never_reaches_authenticated_firewall_admission(self):
        engine = Firewall(policy_for(self.client_key))
        stranger = MLDSA65PrivateKey.generate()
        with t.udp() as listener:
            listener.bind(("127.0.0.1", 0))

            def server():
                with self.assertRaises(TimeoutError):
                    s.accept(listener, self.server_key, self.client_key.public_key(), 1,
                             suite=2, firewall=engine)

            with ThreadPoolExecutor(max_workers=1) as executor:
                result = executor.submit(server)
                with t.udp() as sock:
                    with self.assertRaises(TimeoutError):
                        s.connect(sock, listener.getsockname(), stranger,
                                  self.server_key.public_key(), 1, suite=2)
                result.result(timeout=2)
        self.assertEqual(engine.snapshot()["ql_admitted"], 0)
        self.assertEqual(engine.snapshot()["ql_denied"], 0)

    def test_outbound_policy_denial_prevents_application_access(self):
        engine = Firewall(Policy.from_dict({"version": 1, "default": "drop", "rules": []}))
        with t.udp() as listener:
            listener.bind(("127.0.0.1", 0))

            def server():
                with s.accept(listener, self.server_key, self.client_key.public_key(), 2, suite=2) as connection:
                    self.assertFalse(connection._events)
                    return connection.suite

            with ThreadPoolExecutor(max_workers=1) as executor:
                result = executor.submit(server)
                with t.udp() as sock:
                    with self.assertRaises(FirewallDenied):
                        s.connect(sock, listener.getsockname(), self.client_key,
                                  self.server_key.public_key(), 2, suite=2, firewall=engine)
                self.assertEqual(result.result(timeout=3), 2)
        self.assertEqual(engine.snapshot()["ql_admitted"], 0)
        self.assertEqual(engine.snapshot()["ql_denied"], 1)
        self.assertEqual(engine.snapshot()["ql_sessions"], 0)


if __name__ == "__main__":
    unittest.main()
