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

"""QLP3 admission and application-state regressions with synthetic time."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from quantum_leap import cli, crypto, transport as t, wire as w


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.a = MLDSA65PrivateKey.generate()
        self.b = MLDSA65PrivateKey.generate()
        self.clock = self.enterContext(patch.object(t.time, "monotonic", return_value=10.))
        self.enterContext(patch.object(t.time, "time", return_value=1000))
        self.real_reply = t._reply
        self.reply = self.enterContext(patch.object(t, "_reply"))
        self.table = t._Admission(self.b, self.a.public_key(), bytes(32), 1, 10.)

    def offer(self, addr, number):
        sid = number.to_bytes(16, 'big')
        proof = t.cookie(bytes(32), sid, addr, 1000, 1)
        owner = crypto._ClientOffer(self.a, self.b.public_key(), sid, proof, 1)
        return sid, owner, [proof + f for f in w.fragments(owner.hello)]

    def apply(self, addr, kind, sid, body):
        packet = w.packet(kind, sid, body)
        return self.table.packet(None, (addr, kind, sid, body, packet), self.clock(), 50.)

    def test_cookie_carrier_address_and_time(self):
        addr = ('127.0.0.1', 1000)
        sid = bytes(16)
        value = t.cookie(bytes(32), sid, addr, 100, 1)
        self.assertTrue(t.valid_cookie(bytes(32), sid, addr, value, 130, 1))
        for now, carrier, source in [(100, 2, addr), (131, 1, addr), (99, 1, addr),
                                     (100, 1, ('127.0.0.2', 1000))]:
            self.assertFalse(t.valid_cookie(bytes(32), sid, source, value, now, carrier))

    def test_slots_deadlines_and_reassembly_are_independent(self):
        for n in range(20):
            addr = ('127.0.0.' + str(n // 2 + 1), n + 1)
            sid, _, fragments = self.offer(addr, n)
            self.apply(addr, w.INIT, sid, fragments[0])
            self.assertEqual(len(self.table.contexts), min(16, n + 1))
        addr = ('127.0.0.1', 1)
        first = self.table.contexts[(addr, bytes(16))]
        self.clock.return_value = 33.9
        self.table.expire(33.9, 50.)
        self.assertIs(self.table.contexts[(addr, bytes(16))], first)
        self.assertEqual(first.expires, 34.)
        self.table.expire(34., 50.)
        self.assertFalse(self.table.contexts)

    def test_invalid_fragments_and_full_per_ip_preserve_other_context(self):
        first, second, third = [('127.0.0.1', p) for p in (1, 2, 3)]
        sid, _, parts = self.offer(first, 1)
        s2, sender, parts2 = self.offer(second, 2)
        s3, _, parts3 = self.offer(third, 3)
        self.apply(first, w.INIT, sid, parts[0][:-1])
        self.assertFalse(self.table.contexts)
        self.apply(first, w.INIT, sid, parts[0])
        self.apply(second, w.INIT, s2, parts2[1])
        self.apply(third, w.INIT, s3, parts3[1])
        self.assertEqual(len(self.table.contexts), 2)
        self.assertNotIn((third, s3), self.table.contexts)
        ctx = self.table.contexts[second, s2]
        original = ctx.offer.parts.copy()
        for bad in (parts2[1][:-1], parts2[1][:-1] + bytes([parts2[1][-1] ^ 1])):
            self.apply(second, w.INIT, s2, bad)
            self.assertEqual(ctx.offer.parts, original)
        self.apply(second, w.INIT, s2, parts2[0])
        saved = ctx.pending
        self.apply(second, w.INIT, s2, parts2[0])
        self.assertIs(ctx.pending, saved)
        auth, waiting = sender.authenticate(saved.response)
        # A partial AUTH has its own lifetime; the outer AUTH context stays live.
        auth_pieces = w.fragments(auth)
        self.apply(second, w.AUTH, s2, auth_pieces[1])
        self.assertEqual(ctx.auth.expires, 34.)
        self.clock.return_value = 34.1
        self.table.expire(34.1, 50.)
        self.assertIsNone(ctx.auth.collector)
        self.assertIn((second, s2), self.table.contexts)
        self.assertNotIn((first, sid), self.table.contexts)
        for part in reversed(auth_pieces):
            self.apply(second, w.AUTH, s2, part)
        self.assertAlmostEqual(ctx.expires, 58.1)
        established = ctx.established
        for part in parts2:
            self.apply(second, w.INIT, s2, part)
        self.apply(second, w.AUTH, s2, auth_pieces[2])
        self.assertIs(ctx.established, established)
        self.assertIsNone(ctx.pending)
        tx = waiting.confirm(established.packets[0])
        first_data = tx.seal(t.DATA + t.DATA_FIELDS.pack(bytes(16), 0, 1) + b'x')
        result = self.apply(second, w.RECORD, s2, w.parse(first_data)[2])
        self.assertEqual(result[4].payload, b'x')
        self.assertTrue(result[-1])

    def test_pre_data_tag_exhaustion_retires_one_owner_and_preserves_budgets(self):
        confirmed = []
        host = '127.0.0.1'
        for port in (1001, 1002):
            addr = (host, port)
            sid, offer, parts = self.offer(addr, port)
            for part in parts:
                self.apply(addr, w.INIT, sid, part)
            ctx = self.table.contexts[addr, sid]
            auth, waiting = offer.authenticate(ctx.pending.response)
            for part in w.fragments(auth):
                self.apply(addr, w.AUTH, sid, part)
            tx = waiting.confirm(ctx.established.packets[0])
            confirmed.append((addr, sid, ctx, tx))

        addr, sid, retired, first_sender = confirmed[0]
        survivor, other_sid, other_ctx, tx = confirmed[1]
        _, _, body = w.parse(first_sender.seal(t.DATA + t.DATA_FIELDS.pack(bytes(16), 0, 0)))
        wrong_tag = body[:-1] + bytes([body[-1] ^ 1])
        with patch.object(crypto, 'FAILED_TAG_LIMIT', 1):
            self.assertIsNone(self.apply(addr, w.RECORD, sid, wrong_tag))
        self.assertNotIn((addr, sid), self.table.contexts)
        with self.assertRaises(crypto.SecurityLimitError):
            retired.records.seal(b'closed')
        self.assertIs(self.table.contexts[survivor, other_sid], other_ctx)
        for category in (1, 2):
            self.assertEqual(self.table.budgets.global_buckets[category].tokens, 6)
            self.assertFalse(self.table.budgets.spend(category, host, self.clock()))
        data = tx.seal(t.DATA + t.DATA_FIELDS.pack(bytes(16), 0, 2) + b'ok')
        result = self.apply(survivor, w.RECORD, other_sid, w.parse(data)[2])
        self.assertEqual(result[:2], (survivor, other_sid))
        self.assertEqual(result[4].payload, b'ok')
        self.assertTrue(result[5])

    def test_idle_admission_wakes_for_least_recent_budget_expiry(self):
        self.table.budgets.spend(0, '127.0.0.1', 10.)
        self.table.budgets.spend(0, '127.0.0.2', 12.)
        self.assertEqual(self.table.expire(15., 150.), 70.)
        self.assertEqual(self.table.expire(70., 150.), 72.)
        self.assertNotIn('127.0.0.1', self.table.budgets.sources)
        self.assertEqual(self.table.expire(72., 150.), 150.)
        self.assertFalse(self.table.budgets.sources)

    def test_budget_accounting_and_cache_bounds(self):
        for category, burst, rate, agg in ((0, 4, 2, 32), (1, 2, 1, 8), (2, 2, 1, 8)):
            limits = t._Budgets(0.)
            for i in range(agg // burst):
                for _ in range(burst):
                    self.assertTrue(limits.spend(category, str(i), 0.))
                self.assertFalse(limits.spend(category, str(i), 0.))
            self.assertFalse(limits.spend(category, 'fresh', 0.))
            for i in range(200):
                self.assertFalse(limits.spend(category, 'new' + str(i), 0.))
            self.assertEqual(len(limits.sources), 128)
            self.assertTrue(limits.spend(category, 'fresh', 1 / rate))
            limits.expire(61.)
            self.assertFalse(limits.sources)

    def test_confirmation_expires_and_invalid_auth_tag_charges_only_on_complete(self):
        addr = ('127.0.0.1', 1)
        sid, _, parts = self.offer(addr, 1)
        for part in parts:
            self.apply(addr, w.INIT, sid, part)
        for attempt in range(4):
            for part in w.fragments(bytes(w.AUTH_SIZE)):
                self.apply(addr, w.AUTH, sid, part)
            self.assertEqual((addr, sid) in self.table.contexts, attempt < 3)
        sid, _, parts = self.offer(addr, 2)
        for part in parts:
            self.apply(addr, w.INIT, sid, part)
        self.clock.return_value = 50.
        self.table.expire(50., 60.)
        self.assertNotIn((addr, sid), self.table.contexts)

    def test_service_mismatch_precedes_kem_budget_and_dispatch(self):
        addr = ('127.0.0.1', 1)
        sid, offer, _ = self.offer(addr, 1)
        proof = offer.hello[:40]
        other = crypto._ClientOffer(self.a, self.b.public_key(), sid, proof, 1, crypto.service_id('other'))
        with patch.object(crypto, '_PendingAuth') as kem:
            for part in w.fragments(other.hello):
                self.apply(addr, w.INIT, sid, proof + part)
        kem.assert_not_called()
        self.assertNotIn((addr, sid), self.table.contexts)
        self.assertEqual(self.table.budgets.global_buckets[1].tokens, 8)

    def test_auth_assembled_at_partial_expiry_does_not_dispatch_verification(self):
        addr, sid = ('127.0.0.1', 1), bytes(16)
        ctx = t._Context(bytes(40), 10.)
        ctx.expires = 50.
        ctx.pending = Mock()
        self.table.contexts[(addr, sid)] = ctx
        pieces = w.fragments(bytes(w.AUTH_SIZE))
        for part in pieces[:-1]:
            self.table.auth(None, addr, sid, part, ctx, 10., 60.)
        self.clock.return_value = 34.
        self.table.auth(None, addr, sid, pieces[-1], ctx, 33.99, 60.)
        self.assertIsNone(ctx.auth.collector)
        self.assertIsNone(ctx.checked_auth)
        ctx.pending.activate.assert_not_called()
        self.assertIn((addr, sid), self.table.contexts)
        self.reply.assert_not_called()

    def test_auth_verification_uses_parent_deadline_after_collection(self):
        addr = ('127.0.0.1', 1)
        pieces = w.fragments(bytes(w.AUTH_SIZE))
        for deferred in (False, True):
            for finished, end, accepted in ((34.01, 60., True), (50., 60., False), (41., 41., False)):
                with self.subTest(deferred=deferred, finished=finished, end=end):
                    sid = bytes(16)
                    self.clock.return_value = 10.
                    self.reply.reset_mock()
                    ctx = t._Context(bytes(40), 10.)
                    ctx.expires = 50.
                    self.table.contexts[(addr, sid)] = ctx
                    ctx.pending = Mock()
                    records = Mock()
                    records.seal.return_value = b"established"
                    def activate(auth, allow):
                        self.assertEqual(auth, bytes(w.AUTH_SIZE))
                        permitted = allow()
                        if permitted:
                            self.clock.return_value = finished
                            return records
                    ctx.pending.activate.side_effect = activate
                    spend = Mock(side_effect=[False, True] if deferred else [True])
                    with patch.object(self.table.budgets, "spend", spend):
                        for part in pieces[:-1]:
                            self.table.auth(None, addr, sid, part, ctx, 10., end)
                        self.clock.return_value = 33.99
                        self.table.auth(None, addr, sid, pieces[-1], ctx, 33.99, end)
                        if deferred:
                            self.assertIsNone(ctx.records)
                            self.assertIsNone(ctx.auth.collector)
                            self.clock.return_value = 34.005
                            self.table.auth(None, addr, sid, pieces[0], ctx, 34.005, end)
                    self.assertEqual((addr, sid) in self.table.contexts, accepted)
                    self.assertEqual(self.reply.call_count, int(accepted))
                    self.assertEqual(records.seal.call_count, int(accepted))

    def test_provider_finishing_after_partial_init_expiry_cannot_extend_context(self):
        addr = ('127.0.0.1', 1)
        sid, offer, parts = self.offer(addr, 1)
        def finish_late(*args):
            self.clock.return_value = 35.
            return Mock(response=bytes(w.SERVER_SIZE))
        with patch.object(crypto, '_PendingAuth', side_effect=finish_late):
            for part in parts:
                self.apply(addr, w.INIT, sid, part)
        self.reply.assert_not_called()
        self.assertNotIn((addr, sid), self.table.contexts)

    def test_admission_reply_has_short_deadline_and_charges_failed_send(self):
        with patch.object(t, "flight", side_effect=TimeoutError) as send:
            cached = t.CachedFlight([b"x"])
            self.real_reply(cached, None, None, 11.)
            self.assertAlmostEqual(send.call_args.args[-1], 10.025)
            self.assertEqual(cached.sent, 1)
            cached.transmit(None, None, 11.)
            send.assert_called_once()


class ApplicationTests(unittest.TestCase):
    def setUp(self):
        self.a, self.b = MLDSA65PrivateKey.generate(), MLDSA65PrivateKey.generate()

    def test_reject_input_before_carrier_or_hash_and_reject_wildcard(self):
        sock = Mock()
        class CustomBytes(bytes):
            pass
        for bad in [bytearray(1), memoryview(b'x'), CustomBytes(b'x'), 4]:
            with patch.object(t.hashlib, 'sha256', side_effect=AssertionError), self.assertRaises(TypeError):
                t.send(sock, ('127.0.0.1', 1), self.a, self.b.public_key(), bad)
        self.assertFalse(sock.mock_calls)
        with t.udp() as listener:
            listener.bind(('0.0.0.0', 0))
            with self.assertRaises(ValueError):
                t.receive(listener, self.a, self.b.public_key(), self.fail, 1)
        with t.udp() as metadata:
            sock = Mock(wraps=metadata)
            sock.type, sock.family, sock.proto = metadata.type, metadata.family, metadata.proto
            for bad in [('0.0.0.0', 1), ('0.1.2.3', 1), ('224.1.2.3', 1), ('240.0.0.1', 1),
                        ('255.255.255.255', 1), ('127.0.0.1', 0), ('127.0.0.1', 65536)]:
                with self.assertRaises(ValueError):
                    t.send(sock, bad, self.a, self.b.public_key(), b'x')
            sock.sendto.assert_not_called()

    def test_empty_and_nonempty_completion_irreversible(self):
        for data in (b'', b'x'):
            message = t.Message()
            packet = t.DATA + t.DATA_FIELDS.pack(bytes(16), 0, len(data)) + data
            self.assertTrue(message.append(packet, 0))
            for more in (packet, b'', t.DATA + t.DATA_FIELDS.pack(bytes(16), 0, 0)):
                with self.assertRaises(ValueError):
                    message.append(more, 0)
                self.assertEqual(message.payload, data)

    def test_short_or_ambiguous_data_send_never_restarts_handshake(self):
        with t.udp() as sock:
            wrapped = Mock(wraps=sock)
            wrapped.type, wrapped.family = sock.type, sock.family
            for failure in (t._FlightTimeout("write timeout"), OSError("uncertain send")):
                wrapped.sendto.side_effect = failure
                with (patch.object(t, '_handshake', return_value=(bytes(16), Mock())) as start,
                      self.assertRaises(t.SendError) as caught):
                    t.send(wrapped, ('127.0.0.1', 1), self.a, self.b.public_key(), b'x')
                self.assertEqual(caught.exception.outcome, 'unconfirmed')
                self.assertIs(caught.exception.cause, failure)
                self.assertEqual(caught.exception.digest, hashlib.sha256(b'x').digest())
                self.assertEqual(len(caught.exception.message_id), 16)
                start.assert_called_once()
        short = Mock()
        short.sendto.return_value = 1
        with self.assertRaisesRegex(OSError, "short datagram"):
            t.flight(short, ('127.0.0.1', 2), [b'hello'], t.deadline(1))

    def test_failed_first_data_preparation_is_not_sent(self):
        with t.udp() as sock:
            records, wrapped = Mock(), Mock(wraps=sock)
            wrapped.type, wrapped.family = sock.type, sock.family
            failure = OSError("record preparation failed")
            records.seal.side_effect = failure
            with (patch.object(t, '_handshake', return_value=(bytes(16), records)) as start,
                  self.assertRaises(t.SendError) as caught):
                t.send(wrapped, ('127.0.0.1', 1), self.a, self.b.public_key(), b'')
            self.assertEqual(caught.exception.outcome, 'not-sent')
            self.assertIs(caught.exception.cause, failure)
            start.assert_called_once()
            wrapped.sendto.assert_not_called()

    def test_three_pre_data_attempts_share_original_deadline(self):
        with (t.udp() as sock, patch.object(t, '_handshake', side_effect=t._FlightTimeout) as start,
              self.assertRaises(t.SendError) as caught):
            t.send(sock, ('127.0.0.1', 1), self.a, self.b.public_key(), b'x')
        self.assertIsInstance(caught.exception.cause, t._FlightTimeout)
        self.assertEqual(caught.exception.outcome, 'not-sent')
        self.assertEqual(start.call_count, 3)
        self.assertEqual(len({call.args[-1] for call in start.call_args_list}), 1)
        self.assertEqual(len({call.args[-2] for call in start.call_args_list}), 1)

    def test_stale_cookie_recovers_using_fresh_offer(self):
        sids, offers, delivered = set(), [], []
        with t.udp() as server, t.udp() as client, ThreadPoolExecutor() as pool:
            server.bind(('127.0.0.1', 0))
            wrapped = Mock(wraps=client)
            wrapped.type = client.type
            wrapped.family = client.family
            wrapped.proto = client.proto
            def recvfrom(size):
                raw, addr = client.recvfrom(size)
                kind, sid, _ = w.parse(raw)
                if kind == w.RETRY:
                    sids.add(sid)
                    if len(sids) == 1:
                        return w.packet(w.RETRY, sid, bytes(40)), addr
                return raw, addr
            def sendto(raw, addr):
                kind, sid, body = w.parse(raw)
                if kind == w.INIT and body[40] == 0:
                    offers.append((sid, body[41:]))
                return client.sendto(raw, addr)
            wrapped.recvfrom.side_effect, wrapped.sendto.side_effect = recvfrom, sendto
            with patch.object(t, 'WAITS', (.08, .1, .15, .15, .15, .15)):
                task = pool.submit(t.receive, server, self.b, self.a.public_key(), delivered.append, 4)
                self.assertEqual(t.send(wrapped, server.getsockname(), self.a, self.b.public_key(), b'ok', 4),
                                 task.result())
        self.assertEqual(delivered, [b'ok'])
        self.assertEqual(len(sids), 2)
        self.assertEqual(len(set(offers)), 2)
        self.assertNotEqual(offers[0][1][41:], offers[-1][1][41:])

    def test_receipt_preparation_and_post_commit_failures(self):
        payload = b'committed'
        digest = hashlib.sha256(payload).digest()
        original = crypto._Records.seal
        for failed in (t.RECEIPT, t.CLOSE):
            def seal(records, clear):
                if clear[:1] == failed:
                    raise crypto.SecurityLimitError("synthetic provider failure")
                return original(records, clear)
            accepted = []
            with (patch.object(crypto._Records, 'seal', seal), patch.object(t, 'HORIZON', .2), t.udp() as rx, t.udp() as tx,
                  ThreadPoolExecutor() as pool):
                rx.bind(('127.0.0.1', 0))
                result = pool.submit(t.receive, rx, self.b, self.a.public_key(), accepted.append, 4.)
                if failed == t.RECEIPT:
                    with self.assertRaises(t.SendError):
                        t.send(tx, rx.getsockname(), self.a, self.b.public_key(), payload, 4.)
                    with self.assertRaises(crypto.SecurityLimitError):
                        result.result()
                    self.assertFalse(accepted)
                else:
                    self.assertEqual(t.send(tx, rx.getsockname(), self.a, self.b.public_key(), payload, 4.), digest)
                    self.assertEqual(result.result(), digest)
                    self.assertEqual(accepted, [payload])

    def test_own_raw_echo_skipped_before_tag_check(self):
        sid, addr = bytes(16), ('127.0.0.1', 0)
        sock = Mock()
        own = w.packet(w.RECORD, sid, bytes(24))
        peer = w.packet(w.RECORD, sid, bytes(25))
        def packet(raw):
            return addr, *w.parse(raw), raw
        with (patch.object(t, "read_packet", side_effect=[packet(own), packet(peer)]),
              patch.object(t, "flight")):
            verify = Mock(return_value=True)
            self.assertTrue(t.exchange(sock, addr, sid, [own], verify, t.deadline(1)))
            verify.assert_called_once_with(w.RECORD, bytes(25), peer)
        with (patch.object(t, "read_packet", side_effect=[packet(own), packet(peer)]),
              patch.object(t, "flight")):
            records = Mock()
            self.assertEqual(t.incoming_record(sock, addr, sid, records, [b'request'], own, [], t.deadline(1))[0], peer)
            records.open.assert_called_once_with(peer)

    def test_invalid_selected_data_and_security_limit_reach_the_caller(self):
        sid, addr = bytes(16), ('127.0.0.1', 1234)
        key = bytes(48)
        for error in (ValueError, crypto.SecurityLimitError):
            message = t.Message()
            payload = t.DATA + t.DATA_FIELDS.pack(bytes(16), 0, 1101) + bytes(1100)
            self.assertFalse(message.append(payload, 0))
            records = crypto._Records(sid, key, key[::-1])
            prior = (addr, sid, records, b'authenticated first record', message, False)
            sender = crypto._Records(sid, key[::-1], key)
            data = sender.seal(t.ACK)
            if error is crypto.SecurityLimitError:
                data = data[:-1] + bytes([data[-1] ^ 1])
            with (t.udp() as sock, patch.object(t, '_admit', return_value=prior),
                  patch.object(t, 'flight'), patch.object(crypto, 'FAILED_TAG_LIMIT', 1),
                  patch.object(t, 'read_packet', return_value=(addr, *w.parse(data), data)),
                  self.assertRaises(error)):
                sock.bind(('127.0.0.1', 0))
                t.receive(sock, self.a, self.b.public_key(), self.fail)

    def test_active_idle_deadline_uses_only_advancing_data(self):
        sid, addr = bytes(16), ('127.0.0.1', 1234)
        first = w.packet(w.RECORD, sid, bytes(24))
        second = w.packet(w.RECORD, sid, (1).to_bytes(8, "big") + bytes(16))
        records, message = Mock(), t.Message()
        mid, total = bytes(16), 2201
        self.assertFalse(message.append(t.DATA + t.DATA_FIELDS.pack(mid, 0, total) + bytes(1100), 0))
        selected = (addr, sid, records, first, message, False)
        expected = t.DATA + t.DATA_FIELDS.pack(mid, 1100, total) + bytes(1100)
        deadlines = []
        def next_record(_sock, _addr, _sid, _records, req, _ack, _echoes, end):
            deadlines.append(end)
            if req[-1] == first:
                clock.return_value = 104.
                return second, expected
            self.assertEqual(req[-1], second)
            raise TimeoutError
        with (t.udp() as sock, patch.object(t, '_admit', return_value=selected),
              patch.object(t.time, 'monotonic', return_value=100.) as clock,
              patch.object(t, 'incoming_record', side_effect=next_record),
              self.assertRaises(TimeoutError)):
            sock.bind(('127.0.0.1', 0))
            t.receive(sock, self.a, self.b.public_key(), self.fail, 60.)
        self.assertEqual(deadlines, [132., 136.])

    def test_closed_receiver_stdout_preserves_published_output_and_exit_status(self):
        cmd = [sys.executable, '-m', 'quantum_leap']
        with tempfile.TemporaryDirectory() as directory:
            seed, pin, peer_seed, peer_pin, output = [Path(directory) / name for name in
                                                      ('seed', 'pin', 'peer', 'peer-pin', 'out')]
            cli.keygen(seed, pin)
            cli.keygen(peer_seed, peer_pin)
            args = ['receive', '--identity', str(seed), '--peer', str(peer_pin), '--port', '0',
                    '--output', str(output), '--timeout', '5']
            with subprocess.Popen(cmd + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                ready = child.stdout.readline()
                self.assertTrue(ready.startswith(b'Listening on '), ready)
                port = int(ready.rsplit(b':', 1)[1])
                child.stdout.close()
                identity = MLDSA65PrivateKey.from_seed_bytes(peer_seed.read_bytes())
                peer = MLDSA65PrivateKey.from_seed_bytes(seed.read_bytes()).public_key()
                with t.udp() as tx:
                    t.send(tx, ('127.0.0.1', port), identity, peer, b'accepted', 5)
                self.assertEqual(child.wait(timeout=6), 0, child.stderr.read())
                self.assertEqual(output.read_bytes(), b'accepted')

    def test_cli_close_and_status_failures_preserve_success_and_prior_error(self):
        sock = Mock()
        sock.close.side_effect = OSError("close failed")
        args = Mock(command="send", host="127.0.0.1", local_ip=None)
        with (patch.object(cli, 'open_carrier', return_value=sock),
              patch.object(cli, 'read_regular', return_value=b'x'),
              patch.object(t, 'send', return_value=bytes(32)) as transfer,
              patch.object(sys, 'stdout') as output):
            output.write.side_effect = OSError("status write failed")
            cli._transfer(args, self.a, self.b.public_key(), 1234)
            transfer.side_effect = OSError("send failed")
            with self.assertRaisesRegex(OSError, "send failed"):
                cli._transfer(args, self.a, self.b.public_key(), 1234)
            self.assertEqual(sock.close.call_count, 2)

    def test_export_after_partial_keygen(self):
        with tempfile.TemporaryDirectory() as d:
            seed, occupied, public = [Path(d) / name for name in ('seed','occupied','public')]
            occupied.write_bytes(b'original')
            with self.assertRaisesRegex(OSError, 'export-public'):
                cli.keygen(seed, occupied)
            self.assertEqual(occupied.read_bytes(), b'original')
            raw = seed.read_bytes()
            self.assertEqual(len(raw), 32)
            self.assertEqual(cli.main(['export-public', '--identity', str(seed), '--public', str(public)]), 0)
            self.assertEqual(public.read_bytes(), MLDSA65PrivateKey.from_seed_bytes(raw).public_key().public_bytes_raw())


class WindowTests(unittest.TestCase):
    def test_ack_geometry_stale_merges_karn_and_recovery(self):
        state = t._Window(24)
        state.sent = 1
        state.pending[0] = t._Chunk(b'zero', 1, 10.)
        self.assertFalse(state.may_send())
        state.acknowledge(1, 1, 0, 10.2)
        self.assertEqual(state.cwnd, 2)
        self.assertAlmostEqual(state.srtt, .2)
        self.assertAlmostEqual(state.rto, .6)
        self.assertTrue(state.may_send())

        state.sent = 5
        state.pending = {i: t._Chunk(bytes([i]), 1, 11.) for i in range(1, 5)}
        state.pending[4].attempts = 2
        state.pending[2].first_sent = 11.2
        state.acknowledge(3, 1, 0b1010, 11.3)
        self.assertAlmostEqual(state.srtt, .1875)
        self.assertAlmostEqual(state.rttvar, .1)
        self.assertEqual(set(state.pending), {1, 3})
        self.assertEqual(state.cwnd, 4)
        keep = (state.timer, state.cwnd, state.srtt)
        state.acknowledge(2, 1, 0b1000, 20.)
        self.assertEqual((state.timer, state.cwnd, state.srtt), keep)
        state.loss()
        self.assertEqual((state.cwnd, state.ssthresh, state.recover_through), (1, 2, 4))
        first_backoff = state.rto
        state.loss()
        self.assertAlmostEqual(state.rto, 2 * first_backoff)
        self.assertEqual((state.ssthresh, state.recover_through), (2, 4))
        for i in state.pending:
            state.pending[i].attempts = 2
        state.acknowledge(5, 5, 0, 20.)
        self.assertIsNone(state.recover_through)
        self.assertEqual(state.cwnd, 1)
        self.assertEqual(state.srtt, keep[-1])
        self.assertEqual(state.timer, float('inf'))

    def test_ack_cannot_overrun_span_claim_unsent_or_merge_to_complete(self):
        state = t._Window(22)
        state.cwnd = 16
        state.sent = 17
        state.pending[1] = t._Chunk(b'x', 1, 10.)
        self.assertFalse(state.may_send())
        for seq, base, mask in ((17, 18, 0), (16, 1, 1), (18, 16, 2), (15, 16, 0), (22, 22, 0)):
            with self.subTest(seq=seq, base=base, mask=mask), self.assertRaises(crypto.ProtocolError):
                state.acknowledge(seq, base, mask, 10.)
            self.assertEqual(set(state.pending), {1})
        state.sent = state.count
        with self.assertRaisesRegex(crypto.ProtocolError, 'without RECEIPT'):
            state.acknowledge(2, 2, 0, 10.)
        self.assertEqual(set(state.pending), {1})

    def test_canonical_sequence_window_and_reassembly(self):
        msg = t.Message()
        mid, n = bytes(16), 19
        def piece(i):
            return t.DATA + t.DATA_FIELDS.pack(mid, i * t.CHUNK, n * t.CHUNK) + bytes([i]) * t.CHUNK
        with self.assertRaises(ValueError):
            msg.append(piece(1), 1)
        msg.append(piece(0), 0)
        with self.assertRaises(ValueError):
            msg.append(piece(2), 1)
        with self.assertRaises(ValueError):
            msg.append(piece(17), 17)
        for i in range(16, 1, -1):
            self.assertFalse(msg.append(piece(i), i))
        self.assertEqual(msg.ack(), t.ACK + t.ACK_FIELDS.pack(mid, 1, 0xfffe))
        self.assertEqual(len(msg.saved), 15)
        msg.append(piece(1), 1)
        self.assertFalse(msg.saved)
        self.assertEqual(msg.base, 17)
        for i in (18, 17):
            self.assertEqual(msg.append(piece(i), i), i == 17)
        self.assertEqual(msg.payload, b''.join(bytes([i]) * t.CHUNK for i in range(n)))

    def test_six_writes_of_identical_oldest_hole_then_stop(self):
        now, writes = [0.], []
        def read(_sock, until, **_):
            now[0] = until
            raise TimeoutError
        sock, records = Mock(), Mock()
        records.seal.return_value = b'sealed-zero'
        def write(data, _):
            writes.append((data, now[0]))
            return len(data)
        sock.sendto.side_effect = write
        payload = bytes(5 * t.CHUNK)
        marked = Mock()
        with (patch.object(t.time, 'monotonic', side_effect=lambda: now[0]),
              patch.object(t, 'read_packet', side_effect=read),
              self.assertRaisesRegex(TimeoutError, 'attempts exhausted')):
            t._send_message(sock, None, bytes(16), records, payload, bytes(16), bytes(32), 60., marked)
        records.seal.assert_called_once()
        self.assertEqual(marked.call_count, 6)
        self.assertEqual([b for b, _ in writes], [b'sealed-zero'] * 6)
        self.assertEqual([round(stamp, 3) for _, stamp in writes], [.001, 1.001, 3.001, 7.001, 11.001, 15.001])

    def test_premature_receipt_and_wrong_sequence(self):
        sid, mid, digest = bytes(16), bytes(16), bytes(32)
        addr = ('127.0.0.1', 1)
        for n, seq in ((2, 2), (1, 0)):
            payload = bytes(n * t.CHUNK)
            raw = w.packet(w.RECORD, sid, seq.to_bytes(8, 'big') + bytes(16))
            sock, records = Mock(), Mock()
            records.open.return_value = t.RECEIPT + mid + len(payload).to_bytes(4, 'big') + digest
            records.seal.return_value = b'x'
            sock.sendto.return_value = 1
            now = [0.]
            def read(_sock, until, **_):
                if not sock.sendto.called:
                    now[0] = until
                    raise TimeoutError
                return addr, *w.parse(raw), raw
            with (patch.object(t.time, 'monotonic', side_effect=lambda: now[0]),
                  patch.object(t, 'read_packet', side_effect=read),
                  self.assertRaisesRegex(crypto.ProtocolError, 'RECEIPT')):
                t._send_message(sock, addr, sid, records, payload, mid, digest, 10., Mock())
            sock.sendto.assert_called_once()


class ProofAndResponseTests(unittest.TestCase):
    def test_rotation_resumes_at_first_failed_fragment(self):
        cached, attempts = t.CachedFlight([b'a', b'b', b'c']), []
        def write(_sock, _addr, packets, _end):
            attempts.extend(packets)
            if len(attempts) == 2:
                raise TimeoutError
        with (patch.object(t.time, 'monotonic', return_value=1.) as clock,
              patch.object(t, 'flight', side_effect=write)):
            t._reply(cached, None, None, 10.)
            self.assertEqual((cached.sent, cached.cursor), (1, 1))
            t._reply(cached, None, None, 10.)
            self.assertEqual(attempts, [b'a', b'b'])
            clock.return_value = 1.2
            t._reply(cached, None, None, 10.)
            self.assertEqual(attempts, [b'a', b'b', b'b', b'c', b'a'])
            self.assertEqual((cached.sent, cached.cursor), (2, 1))
            clock.return_value = 1.4
            with patch.object(t, 'flight', side_effect=PermissionError), self.assertRaises(PermissionError):
                t._reply(cached, None, None, 10.)

    def test_shared_proof_budget_accepts_valid_sixteenth_or_stops_on_invalid(self):
        for successful_last in (False, True):
            budget, pending = t._ProofBudget(), Mock()
            def verify(data, before_verify):
                before_verify()
                if data == b'accepted first attempt' or (successful_last and data == b'last'):
                    return 'verified'
                raise ValueError('bad Finished')
            pending.authenticate.side_effect = verify
            self.assertEqual(budget.authenticate(pending, b'accepted first attempt'), 'verified')
            for i in range(14):
                self.assertIsNone(budget.authenticate(pending, bytes([i])))
                self.assertIsNone(budget.authenticate(pending, bytes([i])))
            self.assertEqual(budget.used, 15)
            self.assertEqual(pending.authenticate.call_count, 15)
            if successful_last:
                self.assertEqual(budget.authenticate(pending, b'last'), 'verified')
            else:
                with self.assertRaises(crypto.SecurityLimitError):
                    budget.authenticate(pending, b'last')
            self.assertEqual(budget.used, 16)
            with self.assertRaises(crypto.SecurityLimitError):
                budget.authenticate(pending, b'fresh')

    def test_valid_sixteenth_then_confirmation_timeout_prevents_new_attempt(self):
        a, b = MLDSA65PrivateKey.generate(), MLDSA65PrivateKey.generate()
        def attempt(_sock, _addr, _a, _b, _carrier, _service, budget, _end):
            for _ in range(16):
                budget.charge()
            raise t._FlightTimeout("no confirmation")
        with (t.udp() as sock, patch.object(t, '_handshake', side_effect=attempt) as handshake,
              self.assertRaises(t.SendError) as failure):
            t.send(sock, ('127.0.0.1', 1), a, b.public_key(), b'x')
        handshake.assert_called_once()
        self.assertEqual(failure.exception.outcome, 'not-sent')

    def test_local_provider_failure_never_retried_or_treated_as_peer_noise(self):
        a, b = MLDSA65PrivateKey.generate(), MLDSA65PrivateKey.generate()
        cause = crypto.ProviderError('synthetic local failure')
        with (t.udp() as sock, patch.object(t, '_handshake', side_effect=cause) as start,
              self.assertRaises(t.SendError) as caught):
            t.send(sock, ('127.0.0.1', 1), a, b.public_key(), b'')
        self.assertIs(caught.exception.cause, cause)
        self.assertEqual(caught.exception.outcome, 'not-sent')
        start.assert_called_once()


class LeaseAndAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.a, self.b = MLDSA65PrivateKey.generate(), MLDSA65PrivateKey.generate()

    def test_overlapping_transfer_rejected_and_original_mode_restored(self):
        import threading
        active, release = threading.Event(), threading.Event()
        def stall(*args):
            active.set()
            self.assertTrue(release.wait(3.))
            raise OSError('carrier failed')
        with t.udp() as sock, ThreadPoolExecutor() as pool, patch.object(t, '_admit', side_effect=stall):
            sock.bind(('127.0.0.1', 0))
            sock.setblocking(False)
            receiver = pool.submit(t.receive, sock, self.b, self.a.public_key(), self.fail)
            try:
                self.assertTrue(active.wait(3.))
                with self.assertRaises(t.SendError) as caught:
                    t.send(sock, sock.getsockname(), self.a, self.b.public_key(), b'x')
                self.assertEqual(caught.exception.outcome, 'not-sent')
                self.assertRegex(str(caught.exception.cause), 'already in use')
            finally:
                release.set()
            with self.assertRaisesRegex(OSError, 'carrier failed'):
                receiver.result()
            self.assertEqual(sock.gettimeout(), 0.)
            sock.settimeout(3.)
            with patch.object(t, '_handshake', side_effect=OSError('again')), self.assertRaises(t.SendError):
                t.send(sock, sock.getsockname(), self.a, self.b.public_key(), b'x')
            self.assertEqual(sock.gettimeout(), 3.)

    def test_restore_failure_preserves_commit_and_prior_error(self):
        payload = b'accepted'
        message = t.Message()
        message.append(t.DATA + t.DATA_FIELDS.pack(bytes(16), 0, len(payload)) + payload, 0)
        with t.udp() as sock:
            sock.bind(('127.0.0.1', 0))
            wrapper = Mock(wraps=sock)
            wrapper.type, wrapper.family = sock.type, sock.family
            wrapper.settimeout.side_effect = OSError('restore failed')
            records = Mock()
            prior = (sock.getsockname(), bytes(16), records, b'wire', message, True)
            with patch.object(t, '_admit', return_value=prior), patch.object(t, 'incoming_record', side_effect=OSError):
                accepted = []
                self.assertEqual(t.receive(wrapper, self.b, self.a.public_key(), accepted.append),
                                 hashlib.sha256(payload).digest())
                self.assertEqual(accepted, [payload])
            error = OSError('handshake failed')
            with patch.object(t, '_handshake', side_effect=error), self.assertRaises(t.SendError) as caught:
                t.send(wrapper, sock.getsockname(), self.a, self.b.public_key(), payload)
            self.assertIs(caught.exception.cause, error)
            self.assertEqual(wrapper.settimeout.call_count, 2)

    def test_deferred_functions_rejected_before_io_results_rejected_before_receipt(self):
        from functools import partial
        async def coroutine(_):
            return None
        def generator(_):
            yield None
        async def async_generator(_):
            yield None
        class Receiver:
            __call__ = coroutine
        unused = Mock()
        for callback in (coroutine, generator, async_generator, Receiver(), partial(Receiver())):
            with self.assertRaisesRegex(TypeError, 'synchronous'):
                t.receive(unused, self.a, self.b.public_key(), callback)
        self.assertFalse(unused.mock_calls)
        for value in (False, 0, object(), coroutine(None), generator(None)):
            with t.udp() as sock:
                sock.bind(('127.0.0.1', 0))
                message = t.Message()
                message.append(t.DATA + t.DATA_FIELDS.pack(bytes(16), 0, 0), 0)
                records, callback = Mock(), Mock(return_value=value)
                prior = (sock.getsockname(), bytes(16), records, b'request', message, True)
                with (patch.object(t, '_admit', return_value=prior), patch.object(t, 'incoming_record') as receipt,
                      self.assertRaisesRegex(TypeError, 'return None')):
                    t.receive(sock, self.b, self.a.public_key(), callback)
                receipt.assert_not_called()
                callback.assert_called_once_with(b'')
                records.seal.assert_called_once()
