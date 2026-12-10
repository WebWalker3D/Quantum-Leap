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

from concurrent.futures import ThreadPoolExecutor
import errno
import hashlib
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from quantum_leap import cli, crypto, transport as t, wire as w


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.client = MLDSA65PrivateKey.generate()
        self.server = MLDSA65PrivateKey.generate()

    def test_cookie_binding(self):
        key, sid, addr = bytes(32), bytes(16), ('127.0.0.1', 12345)
        c = t.cookie(key, sid, addr, 100, 1)
        self.assertTrue(t.valid_cookie(key, sid, addr, c, 110, 1))
        for wrong_sid, wrong_addr, timestamp in ((sid, addr, 140), (sid, addr, 99),
                      (os.urandom(16), addr, 105), (sid, ('127.0.0.1', 1), 105)):
            self.assertFalse(t.valid_cookie(key, wrong_sid, wrong_addr, c, timestamp, 1))

    def test_unsupported_timeout_precedes_carrier_access(self):
        sock = Mock()
        peer = self.server.public_key()
        for value in (1e100, threading.TIMEOUT_MAX + 1):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "supported range"):
                    t.send(sock, ('127.0.0.1', 1), self.client, peer, b'', value)
                with self.assertRaisesRegex(ValueError, "supported range"):
                    t.receive(sock, self.client, peer, self.fail, value)
        self.assertFalse(sock.mock_calls)
        with patch.object(t.time, "monotonic", return_value=100.):
            self.assertEqual(t.deadline(.125), 100.125)
            self.assertEqual(t.deadline(600.), 700.)

    def test_sender_rejects_unusable_local_bind_before_handshake(self):
        peer = self.server.public_key()
        with t.udp() as raw:
            sock = Mock(wraps=raw)
            sock.type, sock.family = raw.type, raw.family
            for host in ('0.1.2.3', '224.0.0.1', '240.1.2.3', '255.255.255.255'):
                sock.getsockname.return_value = (host, 1234)
                with (self.subTest(host=host), patch.object(t, "_handshake") as start,
                      self.assertRaises(ValueError)):
                    t.send(sock, ('127.0.0.1', 1), self.client, peer, b'')
                start.assert_not_called()
            for addr in [('0.0.0.0', 0), ('0.0.0.0', 1234), ('127.0.0.1', 1234)]:
                sock.getsockname.return_value = addr
                with (self.subTest(local=addr), patch.object(t, "_handshake", side_effect=OSError("probe")) as start,
                      self.assertRaisesRegex(t.SendError, "probe")):
                    t.send(sock, ('127.0.0.1', 1), self.client, peer, b'')
                start.assert_called_once()

    def test_absent_peer(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as absent, t.udp() as client:
            absent.bind(('127.0.0.1', 0))
            start = time.monotonic()
            with self.assertRaises(t.SendError):
                t.send(client, absent.getsockname(), self.client, self.server.public_key(), b'x', .15)
            self.assertLess(time.monotonic() - start, 1)

    def test_loopback(self):
        self.transfer(os.urandom(5000))

    def test_empty(self):
        self.transfer(b'')

    def test_unreachable_probe_reply_leaves_admission_available(self):
        attempts = []
        def wrap(sock, role):
            if role != 'server':
                return sock
            wrapped = Mock(wraps=sock)
            wrapped.type = sock.type
            wrapped.family = sock.family
            wrapped.proto = sock.proto
            pending = []
            def recvfrom(size):
                if pending:
                    raise pending.pop()
                return sock.recvfrom(size)
            def sendto(data, addr):
                if w.parse(data)[0] == w.RETRY:
                    attempts.append(addr)
                    if len(attempts) == 1:
                        pending.append(ConnectionRefusedError(errno.ECONNREFUSED, "simulated late ICMP error"))
                        raise OSError(errno.EHOSTUNREACH, "simulated unavailable endpoint")
                return sock.sendto(data, addr)
            wrapped.recvfrom.side_effect = recvfrom
            wrapped.sendto.side_effect = sendto
            return wrapped
        self.transfer(b"next reachable probe", wrap)
        self.assertEqual(len(attempts), 2)

    def test_delayed_route_notifications_after_first_data_preserve_cached_ack(self):
        acks, notifications = [], []
        def wrap(sock, role):
            if role != 'server':
                return sock
            wrapped = Mock(wraps=sock)
            wrapped.type, wrapped.family, wrapped.proto = sock.type, sock.family, sock.proto
            read_error = []
            def sendto(data, addr):
                kind, _, body = w.parse(data)
                if kind == w.RECORD and int.from_bytes(body[:8], 'big') == 1:
                    acks.append((data, time.monotonic()))
                    if len(acks) == 1:
                        read_error.append(ConnectionRefusedError(errno.ECONNREFUSED, "late notification"))
                        raise OSError(errno.EHOSTUNREACH, "previous destination unreachable")
                return sock.sendto(data, addr)
            def recvfrom(size):
                if read_error:
                    notifications.append(read_error.pop())
                    raise notifications[-1]
                return sock.recvfrom(size)
            wrapped.sendto.side_effect = sendto
            wrapped.recvfrom.side_effect = recvfrom
            return wrapped
        self.transfer(bytes(t.CHUNK + 1), wrap)
        self.assertEqual(len(notifications), 1)
        self.assertEqual(len(acks), 2)
        self.assertEqual(acks[0][0], acks[1][0])
        self.assertGreaterEqual(acks[1][1] - acks[0][1], t.RESPACING - .005)

    def test_fatal_selected_socket_errors_propagate(self):
        for operation in ('send', 'read'):
            sock = Mock()
            error = OSError(errno.ENETDOWN, "carrier failed")
            sock.sendto.return_value = 5
            if operation == 'send':
                sock.sendto.side_effect = error
            else:
                sock.recvfrom.side_effect = error
            with self.subTest(operation=operation), self.assertRaises(OSError) as caught:
                t.incoming_record(sock, ('127.0.0.1', 1), bytes(16), Mock(suite=1), [b'data'], b'reply', [],
                                  t.deadline(1))
            self.assertIs(caught.exception, error)

    def test_loss_and_reordering(self):
        # Server seq 0 establishes and seq 1 acknowledges the first DATA.
        drops = {('server', w.RETRY, None), ('client', w.INIT, 1), ('server', w.SERVER, 3),
                 ('client', w.AUTH, 2), ('server', w.RECORD, 0), ('client', w.RECORD, 0),
                 ('server', w.RECORD, 1), ('server', w.RECORD, 3)}
        trace = {}
        self.transfer(os.urandom(2500), lambda s, role: FaultSocket(s, role, drops, trace), timeout=16)
        self.assertFalse(drops)

    def test_lost_final_receipt_recovered_by_earliest_outstanding_data(self):
        # Lose the second ACK and the first receipt. In arrival order 0,1,2,
        # retransmission of 1 must recover the receipt even though 2 arrived last.
        # Reversing 1 and 2 also exercises completion by a lower-index hole.
        for reorder in (False, True):
            client_writes, receipt_writes, ack_writes, held = [], [], [], []
            def wrap(sock, role):
                wrapped = Mock(wraps=sock)
                wrapped.type, wrapped.family = sock.type, sock.family
                def write(raw, addr):
                    kind, _, body = w.parse(raw)
                    if role == 'client' and kind == w.BUNDLE:
                        pieces = w.bundle_members(w.parse(raw)[1], body)
                        client_writes.extend((t._sequence(p), p) for p in pieces)
                        if reorder:
                            for p in reversed(pieces):
                                sock.sendto(p, addr)
                            return len(raw)
                        return sock.sendto(raw, addr)
                    if kind != w.RECORD:
                        return sock.sendto(raw, addr)
                    index = int.from_bytes(body[:8], 'big')
                    if role == 'server':
                        if index == 2:
                            ack_writes.append(raw)
                            return len(raw)
                        if index == 3:
                            receipt_writes.append(raw)
                            if len(receipt_writes) == 1:
                                return len(raw)
                    else:
                        client_writes.append((index, raw))
                        if reorder and index == 1 and len(client_writes) == 2:
                            held.append(raw)
                            return len(raw)
                        if held and index == 2:
                            count = sock.sendto(raw, addr)
                            sock.sendto(held.pop(), addr)
                            return count
                    return sock.sendto(raw, addr)
                wrapped.sendto.side_effect = write
                return wrapped
            with self.subTest(reorder=reorder):
                self.transfer(bytes(2 * t.CHUNK + 1), wrap)
                self.assertEqual([i for i, _ in client_writes], [0, 1, 2, 1, 3])
                self.assertEqual(client_writes[1], client_writes[3])
                self.assertGreaterEqual(len(ack_writes), 1)
                self.assertEqual(len(receipt_writes), 2)
                self.assertEqual(receipt_writes[0], receipt_writes[1])

    def test_duplicate_responses_back_off(self):
        events = {}
        client, server = t.udp(), t.udp()
        with client, server, ThreadPoolExecutor() as pool:
            server.bind(('127.0.0.1', 0))
            address = server.getsockname()
            rx = Mock(wraps=server)
            rx.type = server.type
            rx.family = server.family
            rx.proto = server.proto
            tx = Mock(wraps=client)
            tx.type = client.type
            tx.family = client.family
            tx.proto = client.proto

            def burst(data, addr):
                kind, _, _ = w.parse(data)
                count = 12 if kind in (w.AUTH, w.RECORD) else 1
                for _ in range(count):
                    client.sendto(data, addr)
                return len(data)

            def lose_first(data, addr):
                kind, _, body = w.parse(data)
                if kind == w.RECORD:
                    number = int.from_bytes(body[:8], 'big')
                    times = events.setdefault(number, [])
                    times.append(time.monotonic())
                    if len(times) == 1:
                        return len(data)
                return server.sendto(data, addr)

            rx.sendto.side_effect = lose_first
            tx.sendto.side_effect = burst
            accepted = []
            payload = os.urandom(t.CHUNK + 1)
            task = pool.submit(t.receive, rx, self.server, self.client.public_key(), accepted.append, 5)
            t.send(tx, address, self.client, self.server.public_key(), payload, 5)
            task.result()
            self.assertEqual(accepted, [payload])
            self.assertEqual(set(events), {0, 1, 2})  # ESTABLISHED, ACK, RECEIPT
            for times in events.values():
                self.assertEqual(len(times), 2)
                self.assertGreaterEqual(times[1] - times[0], t.RESPACING - .005)

    def test_deadline_after_callback(self):
        payload, accepted = b'accepted', []
        real_clock = time.monotonic
        thread_clock = threading.local()
        def now():
            return real_clock() + getattr(thread_clock, 'offset', 0.)
        def deliver(data):
            accepted.append(data)
            # Model a callback that returns after its own receive deadline.
            thread_clock.offset = 30.
        with (t.udp() as server, t.udp() as client, ThreadPoolExecutor() as pool,
              patch.object(t.time, 'monotonic', side_effect=now)):
            server.bind(('127.0.0.1', 0))
            task = pool.submit(t.receive, server, self.server, self.client.public_key(), deliver, 5.)
            with self.assertRaises(t.SendError):
                t.send(client, server.getsockname(), self.client, self.server.public_key(), payload, 1.)
            self.assertEqual(task.result(), hashlib.sha256(payload).digest())
            self.assertEqual(accepted, [payload])

    def test_callback_timeout_is_delivery_failure(self):
        def fail(_):
            raise TimeoutError('application failed')
        with t.udp() as server, t.udp() as client, ThreadPoolExecutor() as pool:
            server.bind(('127.0.0.1', 0))
            task = pool.submit(t.receive, server, self.server, self.client.public_key(), fail, 3.)
            with self.assertRaises(t.SendError):
                t.send(client, server.getsockname(), self.client, self.server.public_key(), b'hello', 1.)
            with self.assertRaisesRegex(TimeoutError, 'application failed'):
                task.result()

    def test_post_delivery_carrier_failures_and_callback_error(self):
        payload = b"durable callback result"
        digest = hashlib.sha256(payload).digest()
        for fault in ("receipt send", "CLOSE read", "callback"):
            with self.subTest(fault=fault), t.udp() as server, t.udp() as client, ThreadPoolExecutor() as pool:
                server.bind(("127.0.0.1", 0))
                calls, receipts = [], []
                peer_verified = threading.Event()
                wrapped = Mock(wraps=server)
                wrapped.type = server.type
                wrapped.family = server.family
                wrapped.proto = server.proto
                def deliver(data):
                    calls.append(data)
                    if fault == "callback":
                        raise OSError("application write failed")
                def sendto(data, addr):
                    if calls:
                        receipts.append(data)
                        if fault == "receipt send":
                            raise OSError(errno.ENETDOWN, "simulated receipt failure")
                    return server.sendto(data, addr)
                def recvfrom(size):
                    if receipts and fault == "CLOSE read":
                        self.assertTrue(peer_verified.wait(timeout=3))
                        raise OSError(errno.ENETDOWN, "simulated CLOSE wait failure")
                    return server.recvfrom(size)
                wrapped.sendto.side_effect = sendto
                wrapped.recvfrom.side_effect = recvfrom
                rx = pool.submit(t.receive, wrapped, self.server, self.client.public_key(), deliver, 1.5)
                if fault == "CLOSE read":
                    self.assertEqual(t.send(client, server.getsockname(), self.client, self.server.public_key(),
                                            payload, 1.5), digest)
                    peer_verified.set()
                else:
                    with self.assertRaises(t.SendError):
                        t.send(client, server.getsockname(), self.client, self.server.public_key(), payload, 1.5)
                if fault == "callback":
                    with self.assertRaisesRegex(OSError, "application write failed"):
                        rx.result()
                    self.assertFalse(receipts)
                else:
                    self.assertEqual(rx.result(), digest)
                    self.assertEqual(len(receipts), 1)
                self.assertEqual(calls, [payload])

    def test_lost_close(self):
        # One-chunk transfer: client record 0 is DATA, record 1 is CLOSE.
        drops, trace = {('client', w.RECORD, 1)}, {}
        self.transfer(b'final', lambda sock, role: FaultSocket(sock, role, drops, trace))
        self.assertFalse(drops)

    def test_invalid_client_finished_and_early_data(self):
        accepted = []
        with t.udp() as server, t.udp() as client, ThreadPoolExecutor() as pool:
            server.bind(('127.0.0.1', 0))
            address, sid = server.getsockname(), os.urandom(16)
            task = pool.submit(t.receive, server, self.server, self.client.public_key(), accepted.append, .5)
            client.settimeout(.3)
            client.sendto(w.packet(w.PROBE, sid, bytes(40)), address)
            _, _, proof = w.parse(client.recvfrom(1200)[0])
            offer = crypto._ClientOffer(self.client, self.server.public_key(), sid, proof, 1)
            hello = offer.hello
            for part in w.fragments(hello):
                client.sendto(w.packet(w.INIT, sid, proof + part), address)
            collector = w.Collector(w.SERVER_SIZE)
            response = None
            while response is None:
                k, cid, p = w.parse(client.recvfrom(1200)[0])
                self.assertEqual((k, cid), (w.SERVER, sid))
                response = collector.add(p)
            auth, waiting = offer.authenticate(response)
            self.assertFalse(hasattr(waiting, "seal"))
            for part in w.fragments(auth[:-1] + bytes([auth[-1] ^ 1])):
                client.sendto(w.packet(w.AUTH, sid, part), address)
            client.sendto(w.packet(w.RECORD, sid, bytes(8 + 16)), address)
            with self.assertRaises(TimeoutError):
                task.result()
            self.assertEqual(accepted, [])

    def test_service_and_receiver_credit_preflight(self):
        sock = Mock()
        for credit in (-1, 0, 2049, True, 1., '2', None):
            with self.subTest(credit=credit), self.assertRaisesRegex(ValueError, "credit"):
                t.receive(sock, self.server, self.client.public_key(), self.fail, credit=credit)
        for operation, args in ((t.receive, (sock, self.server, self.client.public_key(), self.fail)),
                                (t.send, (sock, ('127.0.0.1', 1), self.client, self.server.public_key(), b'x'))):
            with self.assertRaisesRegex(ValueError, "reserved"):
                operation(*args, service=crypto.OBJECT_SERVICE)
        self.assertFalse(sock.mock_calls)

    def test_grant_one_forces_standalone(self):
        writes = []
        def wrap(sock, role):
            if role == 'server':
                return sock
            wrapped = Mock(wraps=sock)
            wrapped.type, wrapped.family = sock.type, sock.family
            def sendto(raw, addr):
                kind, _, _ = w.parse(raw)
                if kind in (w.RECORD, w.BUNDLE):
                    writes.append((kind, t._sequence(raw)))
                return sock.sendto(raw, addr)
            wrapped.sendto.side_effect = sendto
            return wrapped
        self.transfer(bytes(t.CHUNK*8), wrap, credit=1)
        self.assertEqual(writes, [(w.RECORD, i) for i in range(9)])

    def test_large_datagram_recovery_uses_original_standalone_records(self):
        for failure in ("EMSGSIZE", "blackhole"):
            lost = {}
            observed = []
            def wrap(sock, role):
                if role != 'client':
                    return sock
                wrapped = Mock(wraps=sock)
                wrapped.type, wrapped.family = sock.type, sock.family
                def sendto(raw, addr):
                    kind, sid, body = w.parse(raw)
                    if kind == w.BUNDLE:
                        observed.append(kind)
                        for child in w.bundle_members(sid, body):
                            lost[t._sequence(child)] = child
                        if failure == "EMSGSIZE":
                            raise OSError(errno.EMSGSIZE, "large datagram rejected")
                        return len(raw)
                    if kind == w.RECORD:
                        observed.append(kind)
                        index = t._sequence(raw)
                        if index in lost:
                            self.assertEqual(raw, lost.pop(index))
                    return sock.sendto(raw, addr)
                wrapped.sendto.side_effect = sendto
                return wrapped
            with self.subTest(failure=failure):
                self.transfer(bytes(t.CHUNK*32), wrap)
                self.assertIn(w.BUNDLE, observed)
                self.assertFalse(lost)
                if failure == "EMSGSIZE":
                    self.assertEqual(observed.count(w.BUNDLE), 1)

    def test_independently_authenticated_bundle_members(self):
        for corrupt in (0, 1):
            seen, repairs, first = [], [], []
            def wrap(sock, role):
                if role != "client":
                    return sock
                wrapped = Mock(wraps=sock)
                wrapped.type, wrapped.family = sock.type, sock.family
                def sendto(raw, addr):
                    kind, sid, body = w.parse(raw)
                    if kind == w.BUNDLE and not seen:
                        parts = list(w.bundle_members(sid, body))
                        first.extend(parts)
                        seen.append(corrupt)
                        bad = parts[corrupt]
                        parts[corrupt] = bad[:-1] + bytes([bad[-1] ^ 1])
                        sock.sendto(w.bundle(sid, *parts), addr)
                        return len(raw)
                    if kind == w.RECORD and raw in first:
                        repairs.append(first.index(raw))
                    return sock.sendto(raw, addr)
                wrapped.sendto.side_effect = sendto
                return wrapped
            with self.subTest(corrupt=corrupt):
                # DATA zero leaves at least 728 of the initial 1,200 pacing
                # bytes. A full cell and a one-byte tail need only 573 bytes
                # bundled, even if no token accrues before the first ACK.
                # Whichever tag fails, the other cell cannot complete delivery.
                self.transfer(bytes(2 * t.CHUNK + 1), wrap)
                self.assertEqual([t._sequence(raw) for raw in first], [1, 2])
                self.assertEqual(repairs, [corrupt])

    def transfer(self, payload, wrap=lambda sock, role: sock, timeout=6, credit=t.WINDOW):
        delivered, errors = [], []
        with t.udp() as server, t.udp() as client:
            server.bind(('127.0.0.1', 0))
            address = server.getsockname()
            def receive():
                try:
                    t.receive(wrap(server, 'server'), self.server, self.client.public_key(),
                              delivered.append, timeout, credit=credit)
                except Exception as exc:
                    errors.append(exc)
            thread = threading.Thread(target=receive)
            thread.start()
            try:
                client.sendto(b'junk', address)
                client.sendto(os.urandom(1500), address)
                digest = t.send(wrap(client, 'client'), address, self.client, self.server.public_key(),
                                payload, timeout)
            finally:
                thread.join(timeout + 1)
            self.assertFalse(thread.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(delivered, [payload])
            self.assertEqual(digest, hashlib.sha256(payload).digest())


class FaultSocket:
    """Drop one chosen packet of each type and reorder stale/duplicate frames."""

    def __init__(self, sock, role, drops, trace):
        self.sock, self.role = sock, role
        self.drops, self.trace = drops, trace
        self.held = None

    def __getattr__(self, key):
        return getattr(self.sock, key)

    def sendto(self, data, addr):
        kind, _sid, body = w.parse(data)
        index = None
        if kind in (w.INIT, w.SERVER, w.AUTH):
            index = body[40] if kind == w.INIT else body[0]
        elif kind == w.RECORD:
            index = int.from_bytes(body[:8], "big")
        event = self.role, kind, index
        if event in self.drops:
            self.trace[event] = data
            self.drops.remove(event)
            return len(data)
        if event in self.trace and kind != w.RETRY and self.trace[event] != data:
            raise AssertionError("retry changed its wire bytes")
        if self.role == 'client' and kind == w.INIT and index == 0:
            self.held = data
            return len(data)
        result = self.sock.sendto(data, addr)
        if self.role == 'client' and kind == w.INIT and index == 1 and self.held:
            self.sock.sendto(self.held, addr)
            self.held = None
        if self.role == 'client' and kind == w.RECORD:
            if index == 0:
                self.held = data
            elif self.held and index == 2:
                self.sock.sendto(self.held, addr)
                self.sock.sendto(data, addr)
                self.held = None
        return result


class BoundsTests(unittest.TestCase):
    def test_valid_packet_returning_at_or_after_absolute_deadline(self):
        value = w.packet(w.PROBE, bytes(16), bytes(40))
        addr = ("127.0.0.1", 40000)
        for after in (99.9, 100.0, 100.1):
            with self.subTest(after=after), patch.object(t.time, "monotonic", side_effect=(99.0, after)):
                sock = Mock()
                sock.type, sock.family = socket.SOCK_DGRAM, socket.AF_INET
                sock.recvfrom.return_value = (value, addr)
                if after < 100:
                    self.assertEqual(t.read_packet(sock, 100)[0], addr)
                else:
                    with self.assertRaises(TimeoutError):
                        t.read_packet(sock, 100)
                sock.recvfrom.assert_called_once()

    def test_udp_soft_wake_accepts_dequeued_packet_but_stops_noise(self):
        addr = ("127.0.0.1", 40000)
        valid = w.packet(w.RECORD, bytes(16), bytes(24))
        for value in (valid, b"unrelated"):
            sock = Mock(type=socket.SOCK_DGRAM, family=socket.AF_INET)
            sock.recvfrom.return_value = value, addr
            with patch.object(t.time, "monotonic", side_effect=(99., 100.1, 100.1)):
                if value == valid:
                    self.assertEqual(t.read_packet(sock, 100., hard_end=101.)[-1], valid)
                else:
                    with self.assertRaises(TimeoutError):
                        t.read_packet(sock, 100., hard_end=101.)
                sock.recvfrom.assert_called_once()

    def test_handshake_fragment_spacing_and_absolute_deadlines(self):
        now, writes = 0., []
        sock = Mock()
        def write(packet, _addr):
            writes.append((packet, round(now * 1000, 3)))
            return len(packet)
        def sleep(interval):
            nonlocal now
            now += interval
        sock.sendto.side_effect = write
        packets = [bytes([i]) for i in range(12)]
        with (patch.object(t.time, "monotonic", side_effect=lambda: now),
              patch.object(t.time, "sleep", side_effect=sleep) as pauses):
            # A fresh flight sends immediately, then exactly once per millisecond.
            t.flight(sock, None, packets, .025)
            self.assertEqual(writes, list(zip(packets, range(12))))
            self.assertEqual(pauses.call_count, 11)

            # If the caller's deadline cuts through a gap, no further write occurs.
            now = 0.
            writes.clear()
            with self.assertRaises(TimeoutError):
                t.flight(sock, None, packets, .0025)
            self.assertEqual(writes, list(zip(packets[:3], range(3))))
            self.assertEqual(now, .0025)

            # Admission uses the earlier of its 25 ms budget and the caller's end.
            now = 0.
            writes.clear()
            cached = t.CachedFlight(packets)
            t._reply(cached, sock, None, .0025)
            self.assertEqual(writes, list(zip(packets[:3], range(3))))
            self.assertEqual((cached.cursor, cached.sent, now), (3, 1, .0025))
            now = .11
            writes.clear()
            t._reply(cached, sock, None, 1.)
            self.assertEqual(writes, list(zip(packets[3:] + packets[:3], range(110, 122))))
            self.assertEqual((cached.cursor, cached.sent), (3, 2))

            pauses.reset_mock()
            t.flight(sock, None, [b"probe"], 1.)
            t.CachedFlight([b"retry"]).transmit(sock, None, 1.)
            t.CachedFlight([b"ack"], established=True).transmit(sock, None, 1.)
            pauses.assert_not_called()

    def test_cached_flight_transmit_limit(self):
        payload = [b'cached wire bytes']
        with patch.object(t.time, 'monotonic') as clock, patch.object(t, '_write') as send:
            cached = t.CachedFlight(payload)
            now = 100.
            for i in range(6):
                wait = t.RESPACING + .001
                clock.return_value = now
                cached.transmit(None, None, 1000.)
                self.assertEqual(send.call_count, i + 1)
                clock.return_value = now + wait / 2
                for _ in range(20):
                    cached.transmit(None, None, 1000.)
                self.assertEqual(send.call_count, i + 1)
                now += wait
            clock.return_value = 999.
            cached.transmit(None, None, 1000.)
            self.assertEqual(send.call_count, len(t.WAITS))

    def test_file_sync_failure_aborts_exclusive_output(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(cli.os, "fsync", side_effect=OSError("delayed write failure")):
            output = Path(tmp) / "out"
            with self.assertRaisesRegex(OSError, "delayed write failure"):
                cli.write_new(output, b"accepted only after successful sync")
            self.assertFalse(output.exists())

    def test_no_pre_cookie_amplification(self):
        identity = MLDSA65PrivateKey.generate()
        with t.udp() as server, t.udp() as client:
            server.bind(('127.0.0.1', 0))
            addr = server.getsockname()
            sid = bytes(16)
            def listen():
                with self.assertRaises(TimeoutError):
                    t.receive(server, identity, MLDSA65PrivateKey.generate().public_key(), self.fail, .18)
            with ThreadPoolExecutor() as pool:
                future = pool.submit(listen)
                bogus = bytes(40) + w.fragments(bytes(w.INIT_SIZE))[0]
                client.sendto(w.packet(w.INIT, sid, bogus), addr)
                client.sendto(w.packet(w.AUTH, sid, bytes(48)), addr)
                client.settimeout(.05)
                with self.assertRaises(TimeoutError):
                    client.recvfrom(1500)
                probe = w.packet(w.PROBE, sid, bytes(40))
                client.sendto(probe, addr)
                reply, _ = client.recvfrom(1500)
                self.assertEqual(len(reply), len(probe))
                self.assertEqual(w.parse(reply)[:2], (w.RETRY, sid))
                future.result()

    def test_message_limit_precedes_hash_provider_and_carrier(self):
        self.assertEqual(t.MAX_MESSAGE, 68157440)
        self.assertEqual(t._chunks(t.MAX_MESSAGE), 170394)
        self.assertLess(t._chunks(t.MAX_MESSAGE) + 1, crypto.LIMIT)
        sock = Mock()
        with (patch.object(t.hashlib, "sha256", side_effect=AssertionError("unexpected digest")),
              self.assertRaisesRegex(ValueError, "65 MiB")):
            t.send(sock, None, None, None, bytes(t.MAX_MESSAGE + 1))
        self.assertFalse(sock.mock_calls)
        msg = t.Message()
        first = t.DATA + t.DATA_FIELDS.pack(bytes(16), 0, t.MAX_MESSAGE)
        self.assertFalse(msg.append(first + bytes(t.CHUNK), 0))
        self.assertEqual(len(msg.payload), t.CHUNK)

    def test_bounds_before_appending(self):
        msg = t.Message()
        mid = bytes(16)
        for start, size, chunk in ((0, t.MAX_MESSAGE + 1, b'x' * t.CHUNK),
                    (t.CHUNK, 2 * t.CHUNK, b'x' * t.CHUNK), (0, 2 * t.CHUNK, b'x')):
            with self.assertRaises(ValueError):
                msg.append(t.DATA + t.DATA_FIELDS.pack(mid, start, size) + chunk, start // t.CHUNK)
            self.assertEqual(msg.payload, b'')
        p = t.DATA + t.DATA_FIELDS.pack(mid, 0, t.CHUNK + 1) + bytes(t.CHUNK)
        self.assertFalse(msg.append(p, 0))
        with self.assertRaises(ValueError):
            msg.append(p[:-1] + b'x', 0)
        with self.assertRaises(ValueError):
            msg.append(t.DATA + t.DATA_FIELDS.pack(os.urandom(16), t.CHUNK, t.CHUNK + 1) + b'z', 1)
        self.assertEqual(len(msg.payload), t.CHUNK)
        self.assertTrue(msg.append(t.DATA + t.DATA_FIELDS.pack(mid, t.CHUNK, t.CHUNK + 1) + b'z', 1))

    def test_cli(self):
        cmd = [sys.executable, '-m', 'quantum_leap']
        with tempfile.TemporaryDirectory() as d:
            a, ap, b, bp, src, dst = [str(Path(d, name)) for name in ('a','ap','b','bp','src','dst')]
            for key, pin in [(a, ap), (b, bp)]:
                subprocess.run(cmd + ['keygen', '--private', key, '--public', pin], check=True, capture_output=True)
            first = Path(a).read_bytes()
            refused = subprocess.run(cmd + ['keygen', '--private', a, '--public', ap], capture_output=True)
            self.assertNotEqual(refused.returncode, 0)
            self.assertEqual(Path(a).read_bytes(), first)
            payload = os.urandom(3073)
            Path(src).write_bytes(payload)
            args = ['receive', '--port', '0', '--identity', b, '--peer', ap, '--output', dst, '--timeout', '4']
            with subprocess.Popen(cmd + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as receiver:
                line = receiver.stdout.readline().strip()
                port = line.rsplit(':', 1)[-1]
                send = subprocess.run(cmd + ['send', '--host', '127.0.0.1', '--port', port,
                        '--identity', a, '--peer', bp, '--input', src, '--timeout', '3'], capture_output=True, text=True)
                self.assertEqual(send.returncode, 0, send.stderr)
                self.assertIn(hashlib.sha256(payload).hexdigest(), send.stdout)
                out, err = receiver.communicate(timeout=5)
                self.assertEqual(receiver.returncode, 0, err)
                self.assertIn(hashlib.sha256(payload).hexdigest(), out)
                self.assertEqual(Path(dst).read_bytes(), payload)
            refused = subprocess.run(cmd + args, capture_output=True, timeout=1)
            self.assertNotEqual(refused.returncode, 0)
            self.assertEqual(Path(dst).read_bytes(), payload)
            demo = subprocess.run(cmd + ['demo'], check=True, capture_output=True, text=True)
            self.assertIn("SHA-256", demo.stdout)
