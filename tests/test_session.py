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

"""Independent QLS6 bounds, state-machine, and real socket regressions."""
import copy
import hashlib
import pickle
import socket
import struct
import threading
import time
import unittest
from pathlib import Path
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from quantum_leap import crypto, session as s, transport as t, wire as w


def pair(left_socket=None, right_socket=None):
    sid = bytes(range(16))
    client = crypto._Records(sid, bytes([1]) * 48, bytes([2]) * 48)
    server = crypto._Records(sid, bytes([2]) * 48, bytes([1]) * 48)
    client.open(server.seal(t.ESTABLISHED))
    server.open(client.seal(s.OPEN))
    client.open(server.seal(s.READY))
    left = left_socket if left_socket is not None else Mock()
    right = right_socket if right_socket is not None else Mock()
    for sock in (left, right):
        if isinstance(sock, Mock):
            sock.sendto.side_effect = lambda data, addr: len(data)
    addr = ('127.0.0.1', 9000)
    return (s.Connection(left, addr, sid, client.export_session()),
            s.Connection(right, addr, sid, server.export_session(), server=True))


def feed(receiver, raw):
    kind, sid, body = w.parse(raw)
    receiver._receive((receiver.addr, kind, sid, body, raw), time.monotonic() + 5)


def frame(sender, receiver, plain):
    raw = sender._data.seal(plain)
    feed(receiver, raw)
    return raw


def direct(identifier, data=b'', priority=1):
    return bytes([s.DIRECT]) + struct.pack('!QBH', identifier, priority, len(data)) + data


def stream_data(identifier, offset, data):
    return bytes([s.STREAM_DATA]) + struct.pack('!QQH', identifier, offset, len(data)) + data


def acknowledgment(base, bitmap=0):
    mask = bitmap.to_bytes((bitmap.bit_length() + 7) // 8, 'little')
    return bytes([s.ACK]) + struct.pack('!QH', base, len(mask)) + mask


class SessionProtection(unittest.TestCase):
    def test_persistent_soft_tick_preserves_acquired_packet_and_legacy_deadline(self):
        addr = ('127.0.0.1', 9000)
        a, _ = pair()
        raw = a._data.seal(direct(1, b'acquired before wake'))
        for soft in (False, True):
            for poll in (False, True):
                clock = [0.]
                sock = Mock(family=socket.AF_INET, type=socket.SOCK_DGRAM)
                sock.gettimeout.return_value = None
                def recv(_):
                    clock[0] = 1.01
                    return raw, addr
                sock.recvfrom.side_effect = recv
                with patch.object(t.time, 'monotonic', side_effect=lambda: clock[0]):
                    if soft:
                        self.assertEqual(t.read_packet(sock, 1., poll=poll, soft=True)[-1], raw)
                    else:
                        with self.assertRaises(TimeoutError):
                            t.read_packet(sock, 1., poll=poll)
                self.assertEqual(sock.recvfrom.call_count, 1)

    def test_session_keeps_event_read_at_the_caller_tick(self):
        clock = [0.]
        sock = Mock(family=socket.AF_INET, type=socket.SOCK_DGRAM)
        sock.gettimeout.return_value = None
        with patch.object(s.time, 'monotonic', side_effect=lambda: clock[0]):
            a, b = pair(right_socket=sock)
            raw = a._data.seal(direct(1, b'late wake'))
            def recv(_):
                clock[0] = 1.01
                return raw, b.addr
            sock.recvfrom.side_effect = recv
            self.assertIsNone(b.poll(1.))
            self.assertEqual(len(b._events), 1)
            event = b.poll(2.)
            self.assertEqual((event.kind, event.data), ('Direct', b'late wake'))
            self.assertEqual(sock.recvfrom.call_count, 1)

    def test_independent_public_session_vectors(self):
        vector_path = Path(__file__).resolve().parents[1] / 'docs/vectors/session6.txt'
        vectors = dict(line.split('=', 1) for line in vector_path.read_text().splitlines()
                       if line and not line.startswith('#'))
        value = lambda name: bytes.fromhex(vectors[name])
        sid = value('base_sid')
        self.assertEqual(s.CONTEXT, value('context'))
        self.assertEqual(hashlib.sha384(b'QLS6/session lanes\0'+sid+s.CONTEXT).digest(), value('export_salt'))
        client = crypto._Records(sid, value('client_root'), value('server_root'))
        server = crypto._Records(sid, value('server_root'), value('client_root'))
        client.open(server.seal(t.ESTABLISHED))
        server.open(client.seal(s.OPEN))
        client.open(server.seal(s.READY))
        clients, servers = client.export_session(), server.export_session()
        for index, lane in enumerate(('data', 'feedback')):
            self.assertEqual(s._lane_sid(sid, ('QLS6/'+lane).encode()), value(lane+'_sid'))
            for label, sender, receiver in (('client', clients[index], servers[index]),
                                             ('server', servers[index], clients[index])):
                with self.subTest(lane=lane, direction=label):
                    self.assertEqual(sender._Records__tx._root, value(lane+'_'+label+'_root'))
                    plain = value(lane+'_plain')
                    for sequence in (0, 32767, 32768):
                        sender._Records__next = sequence
                        raw = sender.seal(plain)
                        self.assertEqual(raw, value(f'{lane}_{label}_record_{sequence}'))
                        altered = raw[:-1] + bytes([raw[-1]^1])
                        with self.assertRaises(InvalidTag): receiver.open(altered)
                        self.assertEqual(receiver.open(raw), plain)
                        with self.assertRaises(ValueError): receiver.open(raw)

    def test_consuming_exporter_and_domain_separation(self):
        sid = bytes(range(16))
        a = crypto._Records(sid, bytes([1]) * 48, bytes([2]) * 48)
        b = crypto._Records(sid, bytes([2]) * 48, bytes([1]) * 48)
        with self.assertRaises(crypto.SecurityLimitError):
            a.export_session()
        a.open(b.seal(t.ESTABLISHED))
        b.open(a.seal(s.OPEN))
        a.open(b.seal(s.READY))
        left, right = a.export_session(), b.export_session()
        for old in (a, b):
            with self.assertRaises(crypto.SecurityLimitError): old.export_session()
            with self.assertRaises(crypto.SecurityLimitError): old.seal(b'old')
        for index in (0, 1):
            raw = left[index].seal(b'traffic')
            self.assertEqual(right[index].open(raw), b'traffic')
            with self.assertRaises(ValueError): right[1-index].open(raw)
            self.assertNotEqual(w.parse(raw)[1], sid)
        self.assertNotEqual(s._lane_sid(sid, b'QLS6/data'), s._lane_sid(sid, b'QLS6/feedback'))

    def test_feedback_epoch_cannot_age_missing_reliable_record(self):
        a, b = pair()
        delayed = a._data.seal(direct(1, b'old reliable data'))
        ack = bytes([s.ACK]) + struct.pack('!QH', 0, 0)
        for _ in range(crypto.SESSION_EPOCH + 2):
            self.assertEqual(b._feedback.open(a._feedback.seal(ack)), ack)
        feed(b, delayed)
        self.assertEqual(b._event().data, b'old reliable data')

    def test_data_epoch_boundary_retains_previous_material(self):
        a, b = pair()
        a._data._Records__next = crypto.SESSION_EPOCH - 2
        delayed = a._data.seal(b'delayed')
        before = a._data.seal(b'before')
        after = a._data.seal(b'after')
        self.assertEqual(b._data.open(before), b'before')
        self.assertEqual(b._data.open(after), b'after')
        self.assertEqual(b._data.open(delayed), b'delayed')
        with self.assertRaises(ValueError): b._data.open(delayed)

    def test_lane_confusion_and_malformed_ack_are_terminal_protocol_errors(self):
        for plain in (direct(1), bytes([s.ACK]) + struct.pack('!QH', 1, 0),
                      bytes([s.ACK]) + struct.pack('!QH', 0, 1) + b'\x01',
                      bytes([s.ACK]) + struct.pack('!QH', 0, 1) + b'\x00'):
            with self.subTest(plain=plain):
                a, b = pair()
                raw = a._feedback.seal(plain)
                with self.assertRaises(crypto.ProtocolError): feed(b, raw)
        a, b = pair()
        with self.assertRaises(crypto.ProtocolError):
            frame(a, b, bytes([s.ACK]) + struct.pack('!QH', 0, 0))

    def test_budget_margin_and_provider_failure_close_whole_owner(self):
        for lane in ('_tx_next', '_feedback_next'):
            with self.subTest(lane=lane):
                a, _ = pair()
                setattr(a, lane, s.RECORD_LIMIT - s.CLOSE_RESERVE)
                with self.assertRaises(crypto.SecurityLimitError): a.queue_direct(b'no')
                self.assertTrue(a.closed)
                self.assertIsNone(a._data)
                self.assertIsNone(a._feedback)
        a, _ = pair()
        a.queue_direct(b'fail')
        with patch.object(crypto._Records, 'seal', side_effect=crypto.ProviderError('provider failed')):
            with self.assertRaises(crypto.ProviderError): a.poll(time.monotonic()+1)
        self.assertTrue(a.closed)

    def test_ownership_and_reserved_service(self):
        a, _ = pair()
        for operation in (copy.copy, copy.deepcopy, pickle.dumps):
            with self.assertRaises(TypeError): operation(a)
        with ThreadPoolExecutor(max_workers=1) as pool:
            with self.assertRaisesRegex(RuntimeError, 'different process or thread'):
                pool.submit(a.queue_direct, b'x').result()
        with self.assertRaises(ValueError): t._ordinary_service(s.SERVICE)
        self.assertEqual(t._ordinary_service(crypto.DEFAULT_SERVICE), crypto.DEFAULT_SERVICE)


class SessionState(unittest.TestCase):
    def test_out_of_order_records_do_not_block_other_streams_or_direct(self):
        a, b = pair()
        frame(a, b, bytes([s.STREAM_OPEN])+struct.pack('!QB', 1, 2))
        missing = a._data.seal(stream_data(1, 0, b'first'))
        frame(a, b, bytes([s.STREAM_OPEN])+struct.pack('!QB', 3, 0))
        frame(a, b, stream_data(3, 0, b'independent'))
        frame(a, b, direct(1, b'interactive', 0))
        events = [b._event() for _ in range(len(b._events))]
        self.assertIn(('StreamData', 3, b'independent'), [(e.kind, e.stream, e.data) for e in events])
        self.assertIn(('Direct', 0, b'interactive'), [(e.kind, e.stream, e.data) for e in events])
        self.assertEqual(b._rx_base, 1)
        feed(b, missing)
        self.assertEqual(b._event().data, b'first')
        self.assertEqual(b._rx_base, 5)

    def test_fin_waits_for_ordered_prefix_and_overlaps_reject(self):
        a, b = pair()
        frame(a, b, bytes([s.STREAM_OPEN])+struct.pack('!QB', 1, 1))
        frame(a, b, bytes([s.STREAM_FIN])+struct.pack('!QQ', 1, 6))
        frame(a, b, stream_data(1, 3, b'def'))
        self.assertEqual([e.kind for e in b._events], ['StreamOpened'])
        with self.assertRaises(crypto.ProtocolError): frame(a, b, stream_data(1, 4, b'x'))
        frame(a, b, stream_data(1, 0, b'abc'))
        events = [b._event() for _ in range(len(b._events))]
        self.assertEqual([(e.kind, e.data) for e in events],
                         [('StreamOpened', b''), ('StreamData', b'abc'), ('StreamData', b'def'), ('StreamFinished', b'')])
        with self.assertRaises(crypto.ProtocolError): frame(a, b, stream_data(1, 6, b'x'))
        with self.assertRaises(crypto.ProtocolError):
            frame(a, b, bytes([s.STREAM_FIN])+struct.pack('!QQ', 1, 7))

    def test_reset_accounts_missing_bytes_once_and_discards_late_data(self):
        a, b = pair()
        frame(a, b, bytes([s.STREAM_OPEN])+struct.pack('!QB', 1, 1))
        frame(a, b, stream_data(1, 3, b'def'))
        frame(a, b, bytes([s.STREAM_RESET])+struct.pack('!QQH', 1, 6, 9))
        self.assertEqual((b._received_bytes, b._consumed, b._rx_items), (6, 6, 0))
        self.assertEqual(s._decode(b._next_frame()[0]), (s.CREDIT, 6, 1, 6))
        frame(a, b, stream_data(1, 0, b'abc'))
        self.assertEqual((b._received_bytes, b._consumed), (6, 6))
        self.assertEqual([e.kind for e in b._events], ['StreamOpened', 'StreamReset'])
        with self.assertRaises(crypto.ProtocolError): frame(a, b, stream_data(1, 6, b'bad'))

    def test_fresh_terminal_is_unique_and_exact_terminal_retry_is_acknowledged(self):
        for kind in (s.STREAM_FIN, s.STREAM_RESET):
            with self.subTest(kind=kind):
                a, b = pair()
                frame(a, b, bytes([s.STREAM_OPEN])+struct.pack('!QB', 1, 1))
                plain = bytes([kind])+struct.pack('!QQ', 1, 0)
                if kind == s.STREAM_RESET: plain += b'\x00\x01'
                raw = frame(a, b, plain)
                before = b._feedback_next
                feed(b, raw)
                self.assertEqual(b._feedback_next, before)
                self.assertEqual(len(b._events), 2)
                with self.assertRaises(crypto.ProtocolError): frame(a, b, plain)

    def test_reset_discards_queued_events_but_preserves_other_directions(self):
        a, b = pair()
        frame(a, b, bytes([s.STREAM_OPEN])+struct.pack('!QB', 1, 1))
        frame(a, b, stream_data(1, 0, b'abc'))
        frame(a, b, direct(1, b'safe'))
        frame(a, b, bytes([s.STREAM_RESET])+struct.pack('!QQH', 1, 3, 0))
        self.assertEqual([e.kind for e in b._events], ['StreamOpened', 'Direct', 'StreamReset'])
        self.assertEqual(b._rx_items, 1)
        b.write_stream(1, b'opposite half remains usable')
        self.assertEqual(b.stats['queued_bytes'], len(b'opposite half remains usable'))

    def test_receive_item_bound_defers_before_replay_commit(self):
        a, b = pair()
        with patch.object(s, 'MAX_ITEMS', 2):
            frame(a, b, direct(1))
            frame(a, b, direct(2))
            delayed = frame(a, b, direct(3))
            self.assertEqual((b._rx_base, b._rx_items), (2, 2))
            self.assertEqual(b._snapshot(), acknowledgment(2))
            b._event()
            feed(b, delayed)
            self.assertEqual((b._rx_base, b._rx_items), (3, 2))
            self.assertEqual(b._snapshot(), acknowledgment(3))

    def test_credit_only_advances_when_events_are_consumed(self):
        a, b = pair()
        frame(a, b, direct(1, b'abc'))
        self.assertEqual((b._received_bytes, b._consumed), (3, 0))
        self.assertFalse(b._credits)
        b._event()
        self.assertFalse(b._credits)
        frame(a, b, direct(2, b'def'))
        with patch.object(s, 'CREDIT_CONNECTION_STEP', 6):
            b._event()
        plain, action = b._next_frame()
        self.assertEqual(s._decode(plain), (s.CREDIT, 6, 0, 0))
        b._commit_frame(action)
        self.assertFalse(b._credits)
        a, b = pair()
        a._sent_bytes = 3
        frame(b, a, bytes([s.CREDIT])+struct.pack('!QQQ', 3, 0, 0))
        frame(b, a, bytes([s.CREDIT])+struct.pack('!QQQ', 1, 0, 0))
        self.assertEqual(a._peer_consumed, 3)
        with self.assertRaises(crypto.ProtocolError):
            frame(b, a, bytes([s.CREDIT])+struct.pack('!QQQ', 4, 0, 0))
        with self.assertRaises(crypto.ProtocolError):
            frame(b, a, bytes([s.CREDIT])+struct.pack('!QQQ', 3, 0, 1))

    def test_flow_credit_and_lengths_checked_before_mutation(self):
        a, b = pair()
        with patch.object(s, 'CONNECTION_CREDIT', 2):
            with self.assertRaises(crypto.ProtocolError): frame(a, b, direct(1, b'abc'))
        self.assertEqual(b._received_bytes, 0)
        for plain in (b'', b'\xff', direct(0), direct(1)+b'trailing',
                      bytes([s.STREAM_DATA])+struct.pack('!QQH', 1, s.MAX_OFFSET, 1)+b'x'):
            with self.subTest(plain=plain), self.assertRaises(crypto.ProtocolError): s._decode(plain)

    def test_stream_caps_are_independent_per_initiator_and_ids_never_reused(self):
        a, b = pair()
        for _ in range(s.MAX_STREAMS):
            a.open_stream()
            b.open_stream()
        with self.assertRaises(BufferError): a.open_stream()
        for identifier in range(2, 2*s.MAX_STREAMS+1, 2):
            frame(b, a, bytes([s.STREAM_OPEN])+struct.pack('!QB', identifier, 1))
        self.assertEqual(len(a._streams), 2*s.MAX_STREAMS)
        with self.assertRaises(crypto.ProtocolError):
            frame(b, a, bytes([s.STREAM_OPEN])+struct.pack('!QB', 2, 1))
        with self.assertRaises(crypto.ProtocolError):
            frame(b, a, bytes([s.STREAM_OPEN])+struct.pack('!QB', 258, 1))
        with self.assertRaises(crypto.ProtocolError):
            frame(b, a, bytes([s.STREAM_OPEN])+struct.pack('!QB', 3, 1))

    def test_send_queue_bytes_items_and_terminal_state(self):
        a, _ = pair()
        stream = a.open_stream()
        with patch.object(s, 'MAX_QUEUED_BYTES', 3):
            with self.assertRaises(BufferError): a.write_stream(stream, b'1234')
            self.assertEqual(a.stats['queued_bytes'], 0)
            a.write_stream(stream, b'123')
            with self.assertRaises(BufferError): a.queue_direct(b'x')
        a.reset_stream(stream, 1)
        self.assertEqual(a.stats['queued_bytes'], 0)
        with self.assertRaises(ValueError): a.write_stream(stream, b'x')
        with patch.object(s, 'MAX_ITEMS', 2):
            a.queue_direct(b'')
            a.queue_direct(b'')
            with self.assertRaises(BufferError): a.queue_direct(b'')
        for value in (True, -1, 3):
            with self.assertRaises(ValueError): a.open_stream(value)

    def test_originator_waits_for_open_ack_and_reset_uses_dispatched_extent(self):
        a, _ = pair()
        stream = a.open_stream()
        a.write_stream(stream, b'x'*2000)
        a._send_one(time.monotonic()+5)
        self.assertIsNone(a._next_frame())
        a._acknowledge(bytes([s.ACK])+struct.pack('!QH', 1, 0))
        a._tokens = 2*s.SMSS
        a._send_one(time.monotonic()+5)
        pending_data = a._pending[1].raw
        a.reset_stream(stream, 7)
        plain, _ = a._next_frame()
        self.assertEqual(plain, bytes([s.STREAM_RESET])+struct.pack('!QQH', stream, 1000, 7))
        self.assertEqual(a._pending[1].raw, pending_data)
        self.assertEqual(a.stats['queued_bytes'], 0)

    def test_weighted_fairness_round_robin_and_blocked_stream_bypass(self):
        a, _ = pair()
        for priority in range(3):
            for _ in range(20): a.queue_direct(bytes([priority]), priority)
        chosen = []
        for _ in range(13):
            plain, action = a._next_frame()
            chosen.append(s._decode(plain)[2])
            a._commit_frame(action)
        self.assertEqual(Counter(chosen), {0: 8, 1: 4, 2: 1})
        a, _ = pair()
        first, second = a.open_stream(1), a.open_stream(1)
        a._opens.clear()
        for identifier in (first, second):
            a._streams[identifier].open_acked = True
            a.write_stream(identifier, b'x'*3000)
        order = []
        for _ in range(4):
            plain, action = a._next_frame(); order.append(s._decode(plain)[1]); a._commit_frame(action)
        self.assertEqual(order, [first, second, first, second])
        a._streams[first].tx_dispatched = s.STREAM_CREDIT
        plain, _ = a._next_frame()
        self.assertEqual(s._decode(plain)[1], second)

    def test_continuous_credit_controls_cannot_starve_runnable_application(self):
        a, _ = pair()
        for _ in range(3): a.queue_direct(b'outbound application')
        sent = []
        for index in range(27):
            a._credits[0] = index, 0
            plain, action = a._next_frame()
            sent.append(plain[0])
            a._commit_frame(action)
        self.assertEqual([index for index, kind in enumerate(sent) if kind == s.DIRECT], [8, 17, 26])
        a._control_burst = 8
        a._credits[0] = 100, 0
        a.queue_direct(b'blocked')
        a._sent_bytes = s.CONNECTION_CREDIT
        plain, _ = a._next_frame()
        self.assertEqual(plain[0], s.CREDIT)

    def test_outstanding_echo_is_excluded_after_fingerprint_cache_eviction(self):
        a, _ = pair()
        a.queue_direct(b'raw-IP echo')
        a._send_one(time.monotonic()+1)
        raw = a._pending[0].raw
        a._echoes.clear()
        before = a._data._Records__failed
        feed(a, raw)
        self.assertEqual(a._data._Records__failed, before)
        self.assertFalse(a._events)

    def test_ack_seals_only_once_for_multiple_accepted_records(self):
        a, b = pair()
        first = frame(a, b, direct(1, b'a'))
        frame(a, b, direct(2, b'b'))
        feed(b, first)
        self.assertEqual(b._feedback_next, 0)
        self.assertIsNone(b._ack_image)
        b._send_ack(time.monotonic() + 1)
        self.assertEqual(b._feedback_next, 1)
        self.assertEqual(b._ack_plain, acknowledgment(2))

    def test_duplicate_ack_is_exact_and_does_not_allocate_new_record(self):
        a, b = pair()
        raw = frame(a, b, direct(1, b'x'))
        original = b._ack_image
        count = b._feedback_next
        for _ in range(20): feed(b, raw)
        self.assertEqual((b._ack_image, b._feedback_next), (original, count))
        self.assertEqual(len(b._events), 1)
        altered = raw[:-1] + bytes([raw[-1]^1])
        feed(b, altered)
        self.assertEqual(b._feedback_next, count)

    def test_deadline_index_discards_replaced_and_acknowledged_entries(self):
        a, _ = pair()
        a._pending[1] = s._Sent(b'first', s.DIRECT)
        a._pending[2] = s._Sent(b'second', s.DIRECT)
        a._schedule_deadline(1, 1.)
        a._schedule_deadline(2, 2.)
        a._schedule_deadline(1, 3.)
        self.assertEqual(a._timer(), 2.)
        a._pending.pop(2)
        self.assertEqual(a._timer(), 3.)
        for deadline in range(4, 300):
            a._schedule_deadline(1, float(deadline))
        self.assertLessEqual(len(a._deadlines), 2 * len(a._pending) + 64)
        self.assertEqual(a._timer(), 299.)

    def test_retries_are_identical_and_single_rescue_respects_congestion(self):
        a, _ = pair()
        a.queue_direct(b'first')
        a.queue_direct(b'second')
        a._tokens = 2*s.SMSS
        end = time.monotonic()+30
        a._send_one(end); a._send_one(end)
        original = a._pending[0].raw
        for number in a._pending:
            a._schedule_deadline(number, 0)
        a._tokens = 2*s.SMSS
        a._send_one(end)
        self.assertEqual(a._pending[0].raw, original)
        self.assertEqual(a._pending[0].attempts, 2)
        self.assertEqual(a._flight, len(original))
        self.assertEqual(a._pending[1].charge, 0)
        _, sent = a._send_one(end)
        self.assertFalse(sent)
        self.assertLessEqual(a._flight, a._cwnd)
        before = a._cwnd
        a._acknowledge(bytes([s.ACK])+struct.pack('!QH', 0, 1)+b'\x02')
        self.assertEqual(a._cwnd, before)
        old_sample = a._srtt
        a._acknowledge(bytes([s.ACK])+struct.pack('!QH', 2, 0))
        self.assertFalse(a._pending)
        self.assertGreater(a._cwnd, before)
        self.assertEqual(a._srtt, old_sample)

    def test_fast_loss_needs_three_physical_witnesses_and_reordering_time(self):
        clock = [10.]
        with patch.object(s.time, 'monotonic', side_effect=lambda: clock[0]):
            a, _ = pair()
            a._cwnd = 12000
            a._sample(.1)
            for _ in range(5):
                a.queue_direct(b'x' * 1000)
                a._tokens = 2400
                self.assertTrue(a._send_one(20)[1])
            originals = [a._pending[n].raw for n in (0, 1)]
            clock[0] = 10.05
            a._acknowledge(acknowledgment(0, 0b11100))
            self.assertEqual(len(a._evidence), 3)
            self.assertGreater(a._loss_timer(), clock[0])
            self.assertFalse(a._repairs)
            self.assertEqual(a.stats['fast_loss_records'], 0)
            clock[0] = 10.2
            a._tokens = 2400
            self.assertTrue(a._send_one(20)[1])
            self.assertEqual(a._pending[0].raw, originals[0])
            self.assertEqual(a._pending[0].attempts, 2)
            self.assertEqual(a._flight, len(originals[0]))
            self.assertEqual(a.stats['fast_loss_records'], 2)
            self.assertEqual(a.stats['fast_retransmissions'], 1)
            self.assertEqual(a.stats['timeout_events'], 0)
            self.assertEqual(a.stats['recovery_events'], 1)
            a._tokens = 2400
            self.assertTrue(a._send_one(20)[1])
            self.assertEqual(a._pending[1].raw, originals[1])
            for _ in range(3):
                a.queue_direct(b'y')
                a._tokens = 2400
                self.assertTrue(a._send_one(20)[1])
            clock[0] = 10.25
            a._acknowledge(acknowledgment(0, 0b11100000))
            cwnd = a._cwnd
            a._fast_loss(10.4)
            self.assertFalse(a._repairs)
            self.assertEqual(a._cwnd, cwnd)
            self.assertEqual(a.stats['fast_loss_records'], 2)
            self.assertEqual(a.stats['fast_retransmissions'], 2)
            sample = a._srtt
            a._acknowledge(acknowledgment(8))
            self.assertFalse(a._pending)
            self.assertFalse(a.stats['recovery_active'])
            self.assertEqual(a._srtt, sample)  # Repaired records are ambiguous.

    def test_cached_fast_loss_timer_updates_when_new_feedback_removes_candidate(self):
        clock = [10.]
        with patch.object(s.time, 'monotonic', side_effect=lambda: clock[0]):
            a, _ = pair()
            a._cwnd = 12000
            for _ in range(4):
                a.queue_direct(b'x')
                a._tokens = 2400
                self.assertTrue(a._send_one(20)[1])
            clock[0] = 10.05
            a._acknowledge(acknowledgment(0, 0b1110))
            expected = a._loss_timer()
            self.assertGreater(expected, clock[0])
            with patch.object(a, '_loss_candidates', wraps=a._loss_candidates) as scan:
                a._fast_loss(clock[0])
                self.assertEqual(a._loss_timer(), expected)
                scan.assert_not_called()
            a._acknowledge(acknowledgment(4))
            self.assertEqual(a._loss_timer(), float('inf'))

    def test_duplicate_ack_and_short_reordering_never_create_fast_loss(self):
        clock = [10.]
        with patch.object(s.time, 'monotonic', side_effect=lambda: clock[0]):
            a, _ = pair()
            a._cwnd = 12000
            a._sample(.1)
            for _ in range(4):
                a.queue_direct(b'x')
                a._tokens = 2400
                a._send_one(20)
            clock[0] = 10.05
            snapshot = acknowledgment(0, 0b10)
            a._acknowledge(snapshot)
            prior = a._cwnd
            for _ in range(20):
                a._acknowledge(snapshot)
            self.assertEqual(len(a._evidence), 1)
            self.assertEqual(a._cwnd, prior)
            self.assertEqual(a._loss_timer(), float('inf'))
            a._acknowledge(acknowledgment(0, 0b1110))
            self.assertGreater(a._loss_timer(), clock[0])
            clock[0] = 10.08
            a._acknowledge(acknowledgment(4))
            a._fast_loss(10.3)
            self.assertEqual(a.stats['fast_loss_records'], 0)
            self.assertEqual(a.stats['recovery_events'], 0)
            self.assertEqual(a._loss_timer(), float('inf'))

    def test_lost_tail_uses_bounded_timeout_rescue_without_false_witnesses(self):
        clock = [10.]
        with patch.object(s.time, 'monotonic', side_effect=lambda: clock[0]):
            a, _ = pair()
            a._sample(.02)
            a.queue_direct(b'tail')
            a._send_one(30)
            original = a._pending[0].raw
            clock[0] = 10.1
            self.assertFalse(a._send_one(30)[1])
            self.assertEqual(a.stats['timeout_events'], 0)
            clock[0] = 10.21
            a._tokens = 2400
            self.assertTrue(a._send_one(30)[1])
            self.assertEqual(a._pending[0].raw, original)
            self.assertEqual(a.stats['timeout_events'], 1)
            self.assertEqual(a.stats['fast_loss_records'], 0)
            self.assertEqual(a._rescue, 0)
            self.assertLessEqual(a._flight, a._cwnd)
            sample = a._srtt
            a._acknowledge(acknowledgment(1))
            self.assertEqual(a._srtt, sample)
            self.assertEqual(a._evidence, [])
            self.assertFalse(a.stats['recovery_active'])

    def test_loss_never_raises_a_small_congestion_window(self):
        clock = [10.]
        with patch.object(s.time, 'monotonic', side_effect=lambda: clock[0]):
            a, _ = pair()
            for _ in range(4):
                a.queue_direct(b'tiny')
                a._tokens = 2400
                a._send_one(20)
            clock[0] = 10.05
            a._acknowledge(acknowledgment(0, 0b1110))
            cwnd = a._cwnd
            a._fast_loss(10.2)
            self.assertEqual(a.stats['fast_loss_records'], 1)
            self.assertLessEqual(a._cwnd, cwnd)
            self.assertEqual(a._ssthresh, 2 * s.SMSS)

    def test_fast_repair_waiting_for_space_keeps_rto_escape_and_rescue_retargets(self):
        clock = [10.]
        with patch.object(s.time, 'monotonic', side_effect=lambda: clock[0]):
            a, _ = pair()
            a._cwnd = 12000
            for _ in range(5):
                a.queue_direct(b'x' * 1000)
                a._tokens = 2400
                a._send_one(30)
            clock[0] = 10.05
            a._acknowledge(acknowledgment(0, 0b11100))
            a._fast_loss(10.2)
            self.assertEqual(len(a._repairs), 2)
            deadline = a._timer()
            self.assertLess(deadline, float('inf'))
            clock[0] = deadline + .01
            a._timeout()
            a._acknowledge(acknowledgment(1))
            self.assertEqual(a._rescue, 1)
            self.assertEqual(a._cwnd, s.SMSS)
            a._tokens = 2400
            self.assertTrue(a._send_one(30)[1])
            self.assertEqual(a._flight, len(a._pending[1].raw))
            self.assertEqual(a.stats['fast_retransmissions'], 0)

    def test_packet_span_and_receive_window_bound(self):
        a, b = pair()
        a.queue_direct(b'x')
        a._tx_next = s.SPAN
        a._pending[0] = s._Sent(b'old', s.DIRECT)
        _, sent = a._send_one(time.monotonic()+1)
        self.assertFalse(sent)
        a._data._Records__next = s.SPAN
        raw = a._data.seal(direct(1))
        feed(b, raw)
        self.assertEqual(b._received_records, 0)

    def test_reliable_span_reserves_control_capacity(self):
        a, _ = pair()
        a.queue_direct(b'application waits behind packet span')
        a._tx_next = s.SPAN - s.CONTROL_SLOTS
        a._pending[0] = s._Sent(b'old', s.DIRECT)
        self.assertIsNone(a._next_frame())
        a._credits[0] = 0, 0
        plain, action = a._next_frame()
        self.assertEqual((plain[0], action), (s.CREDIT, ('credit', 0, 0, 0)))

    def test_expired_write_tick_reschedules_the_exact_sealed_record(self):
        a, _ = pair()
        a.queue_direct(b'payload')
        deadline = time.monotonic() + 1
        with patch.object(t, '_write', side_effect=TimeoutError):
            with self.assertRaises(TimeoutError):
                a._send_one(deadline)
        staged = a._pending[0]
        self.assertEqual(staged.attempts, 0)
        self.assertEqual(a._flight, 0)
        self.assertEqual(a._timer(), float('inf'))
        self.assertEqual(list(a._repairs), [0])
        with patch.object(t, '_write') as write:
            self.assertTrue(a._send_one(deadline)[1])
        write.assert_called_once_with(a.sock, a.addr, staged.raw, deadline)
        self.assertEqual(staged.attempts, 1)
        self.assertEqual(a._tx_next, 1)
        self.assertEqual(a.stats['retransmissions'], 0)
        self.assertFalse(a._repairs)

    def test_expired_write_tick_keeps_authenticated_feedback_pending(self):
        a, b = pair()
        frame(a, b, direct(1, b'body'))
        self.assertIsNone(b._ack_image)
        deadline = time.monotonic() + 1
        with patch.object(t, '_write', side_effect=TimeoutError):
            with self.assertRaises(TimeoutError):
                b._send_ack(deadline)
        self.assertTrue(b._ack_due)
        image = b._ack_image
        self.assertIsNotNone(image)
        self.assertEqual(b._feedback_next, 1)
        with patch.object(t, '_write') as write:
            b._send_ack(deadline)
        write.assert_called_once_with(b.sock, b.addr, image, deadline)
        self.assertFalse(b._ack_due)

    def test_flush_poll_returns_after_authenticated_ack_without_application_event(self):
        a, b = pair()
        a.queue_direct(b'receipt')
        end = time.monotonic() + 5
        self.assertTrue(a._send_one(end)[1])
        raw = b._feedback.seal(acknowledgment(1))
        kind, sid, body = w.parse(raw)
        with patch.object(t, 'read_packet', return_value=(a.addr, kind, sid, body, raw)) as read:
            self.assertIsNone(a.poll_until_flushed(end))
        read.assert_called_once()
        self.assertFalse(a.pending)
        self.assertEqual(a._feedback_next, 0)

    def test_poll_tick_preserves_crypto_and_close_ack_precedes_event(self):
        with t.udp() as sock:
            sock.bind(('127.0.0.1', 0))
            a, _ = pair(left_socket=sock)
            for _ in range(3): self.assertIsNone(a.poll(time.monotonic()+.005))
            self.assertIsNotNone(a._data)
            self.assertFalse(a.closed)
            self.assertEqual(a._feedback_next, 0)
        a, b = pair()
        b.queue_direct(b'outbound now unconfirmed')
        b._feedback_at = time.monotonic()+1
        raw = frame(a, b, bytes([s.CLOSE])+b'\x00\x07')
        event = b.poll(time.monotonic()+.01)
        self.assertEqual((event.kind, event.code), ('Closed', 7))
        self.assertFalse(b._ack_due)
        self.assertEqual(b.sock.sendto.call_args.args[0], b._ack_image)
        self.assertFalse(b.pending)
        count = b._feedback_next
        feed(b, raw)
        self.assertEqual(b._feedback_next, count)
        self.assertTrue(b.pending)

    def test_release_and_reentrant_calls_reject_without_resetting_keys(self):
        a, _ = pair()
        original = a._data
        with a._operation_lock:
            with self.assertRaisesRegex(RuntimeError, 'already in progress'):
                a.queue_direct(b'no nested operation')
        self.assertIs(a._data, original)
        a.release()
        self.assertTrue(a.closed)
        self.assertFalse(a.pending)
        with self.assertRaisesRegex(RuntimeError, 'lease is released'):
            a.poll(time.monotonic()+.01)
        a.release()

    def test_local_close_ack_is_one_terminal_event_and_stops_fresh_admission(self):
        a, b = pair()
        old = frame(b, a, direct(1, b'queued before close'))
        a.close(19)
        a._send_one(time.monotonic()+1)
        ack = bytes([s.ACK])+struct.pack('!QH', 1, 0)
        feed(a, b._feedback.seal(ack))
        self.assertTrue(a._close_acked)
        self.assertEqual([event.kind for event in a._events], ['Direct', 'Closed'])
        received, feedback = a._received_records, a._feedback_next
        frame(b, a, direct(2, b'fresh data must not be delivered'))
        frame(b, a, bytes([s.STREAM_OPEN])+struct.pack('!QB', 2, 1))
        frame(b, a, bytes([s.CLOSE])+b'\x00\x00')
        self.assertEqual(a._received_records, received)
        self.assertNotIn(2, a._streams)
        self.assertEqual(a._feedback_next, feedback)
        event = a.poll(time.monotonic()+.01)
        self.assertEqual((event.kind, event.data), ('Direct', b'queued before close'))
        self.assertFalse(a._credits)
        event = a.poll(time.monotonic()+.01)
        self.assertEqual((event.kind, event.code), ('Closed', 19))
        feed(a, b._feedback.seal(ack))
        self.assertFalse(a._events)
        self.assertFalse(a.pending)
        self.assertEqual(a._feedback_next, feedback + 1)
        cached, feedback = a._ack_image, a._feedback_next
        feed(a, old)
        self.assertEqual((a._ack_image, a._feedback_next), (cached, feedback))
        self.assertTrue(a._ack_due)
        a._feedback_at = 0.
        a._send_ack(time.monotonic()+1)
        self.assertFalse(a.pending)
        a.release()


class _FaultSocket:
    def __init__(self, sock, *, ready=False, close_ack=False, drop_sequence=0):
        self.sock, self.drop_ready = sock, ready
        self.drop_close_ack = close_ack
        self.owner = None
        self.close_acks = []
        self.close_ack_dropped = False
        self.data_sid = None
        self.recorded = []
        self.base_sid = None
        self.dropped = False
        self.held = None
        self.duplicated = False
        self.reordered = False
        self.drop_sequence = drop_sequence

    def __getattr__(self, name):
        return getattr(self.sock, name)

    def sendto(self, raw, addr):
        kind, sid, _ = w.parse(raw)
        if kind == w.RECORD:
            sequence = t._sequence(raw)
            if (self.drop_close_ack and self.owner is not None and self.owner._remote_closed
                    and sid == self.owner._feedback_sid):
                self.close_acks.append(raw)
                if not self.close_ack_dropped:
                    self.close_ack_dropped = True
                    return len(raw)
            if self.base_sid is None:
                self.base_sid = sid
            if self.drop_ready and sid == self.base_sid and sequence == 1 and not self.dropped:
                self.dropped = True
                return len(raw)
            if self.data_sid == sid:
                self.recorded.append(raw)
                if sequence == self.drop_sequence and not self.dropped:
                    self.dropped = True
                    return len(raw)
                if sequence == 1 and not self.duplicated:
                    self.duplicated = True
                    self.sock.sendto(raw, addr)
                if sequence == 2 and not self.reordered:
                    self.held = raw, addr
                    self.reordered = True
                    return len(raw)
                if sequence == 3 and self.held is not None:
                    self.sock.sendto(raw, addr)
                    delayed, target = self.held
                    self.held = None
                    self.sock.sendto(delayed, target)
                    return len(raw)
        return self.sock.sendto(raw, addr)


class SessionSocketTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client_key = MLDSA65PrivateKey.generate()
        cls.server_key = MLDSA65PrivateKey.generate()

    def test_hybrid_session_recovers_two_lost_init_fragments_before_deadline(self):
        class DropInitFragment:
            def __init__(self, sock):
                self.sock = sock
                self.fragment = None
                self.attempts = 0

            def __getattr__(self, name):
                return getattr(self.sock, name)

            def sendto(self, raw, addr):
                kind, _, _ = w.parse(raw, 2)
                if kind == w.INIT:
                    if self.fragment is None:
                        self.fragment = raw
                    if raw == self.fragment:
                        self.attempts += 1
                        if self.attempts <= 2:
                            return len(raw)
                return self.sock.sendto(raw, addr)

        with t.udp() as listener, t.udp() as client_socket:
            listener.bind(("127.0.0.1", 0))
            sender = DropInitFragment(client_socket)

            def accept():
                with s.accept(listener, self.server_key, self.client_key.public_key(), 4, suite=2):
                    return

            with ThreadPoolExecutor(max_workers=1) as pool:
                accepted = pool.submit(accept)
                with s.connect(sender, listener.getsockname(), self.client_key,
                               self.server_key.public_key(), 3, suite=2):
                    self.assertEqual(sender.attempts, 3)
                accepted.result()

    def live(self, client_work, server_work, *, ipv6=False, drop_ready=False, faults=False, drop_close_ack=False, drop_sequence=0):
        family, host = (socket.AF_INET6, '::1') if ipv6 else (socket.AF_INET, '127.0.0.1')
        try:
            listener = t.udp(family)
            listener.bind((host, 0))
        except OSError as exc:
            if ipv6: self.skipTest(str(exc))
            raise
        endpoint = host, listener.getsockname()[1]
        server_sock = (_FaultSocket(listener, ready=drop_ready, close_ack=drop_close_ack)
                       if drop_ready or drop_close_ack else listener)
        results, failures = [], []
        def server():
            try:
                with s.accept(server_sock, self.server_key, self.client_key.public_key(), 6) as connection:
                    if isinstance(server_sock, _FaultSocket): server_sock.owner = connection
                    server_work(connection)
                    # Closed sends its ACK before returning, but that UDP packet
                    # can still be lost. Retain the owner for the first retry.
                    linger = time.monotonic()+.5
                    while connection.closed and time.monotonic()<linger:
                        connection.poll(min(linger, time.monotonic()+.01))
                    results.append(connection.stats)
            except BaseException as exc:
                failures.append(exc)
            finally:
                listener.close()
        thread = threading.Thread(target=server, daemon=True)
        thread.start()
        try:
            with t.udp(family) as sock:
                carrier = _FaultSocket(sock, drop_sequence=drop_sequence) if faults else sock
                with s.connect(carrier, endpoint, self.client_key, self.server_key.public_key(), 6) as connection:
                    if faults: carrier.data_sid = connection._data_sid
                    client_work(connection)
                    connection.close()
                    until = time.monotonic()+6
                    while not connection.is_idle() and time.monotonic()<until:
                        connection.poll(min(until, time.monotonic()+.01))
                    self.assertTrue(connection._close_acked, connection.stats)
                    results.append(connection.stats)
                    if faults:
                        grouped = defaultdict(list)
                        for raw in carrier.recorded: grouped[t._sequence(raw)].append(raw)
                        self.assertGreaterEqual(len(grouped[drop_sequence]), 2)
                        self.assertTrue(all(raw == grouped[drop_sequence][0] for raw in grouped[drop_sequence]))
        finally:
            thread.join(7)
        self.assertFalse(thread.is_alive(), 'server did not stop on acknowledged CLOSE')
        if failures: raise failures[0]
        self.assertEqual(len(results), 2)
        self.assertTrue(all(row['handshakes'] == 1 for row in results))
        if drop_close_ack:
            self.assertTrue(server_sock.close_ack_dropped)
            self.assertGreaterEqual(len(server_sock.close_acks), 2)
            self.assertTrue(all(raw == server_sock.close_acks[0] for raw in server_sock.close_acks))
        return results

    def test_udp_session_lease_grows_buffers_and_restores_settings(self):
        with t.udp() as sock:
            sock.bind(('127.0.0.1', 0))
            options = (socket.SO_RCVBUF, socket.SO_SNDBUF)
            before = [sock.getsockopt(socket.SOL_SOCKET, opt) for opt in options]
            lease, _ = s._lease(sock, self.client_key, self.server_key.public_key(), listening=True)
            with lease:
                during = [sock.getsockopt(socket.SOL_SOCKET, opt) for opt in options]
            self.assertTrue(all(new >= old for old, new in zip(before, during)))
            self.assertEqual([sock.getsockopt(socket.SOL_SOCKET, opt) for opt in options], before)

    def test_real_duplex_streams_credit_cancel_and_direct(self):
        for ipv6 in (False, True):
            with self.subTest(ipv6=ipv6):
                def server(connection):
                    own = connection.open_stream(s.Priority.INTERACTIVE)
                    connection.write_stream(own, b'from server')
                    connection.finish_stream(own)
                    until = time.monotonic()+10
                    while time.monotonic()<until:
                        event = connection.poll(min(until, time.monotonic()+.01))
                        if event is None: continue
                        if event.kind == 'Direct': connection.queue_direct(event.data, event.priority)
                        elif event.kind == 'StreamData' and event.stream != own:
                            connection.write_stream(event.stream, event.data)
                        elif event.kind == 'StreamFinished' and event.stream != own:
                            connection.finish_stream(event.stream)
                        elif event.kind == 'StreamReset': connection.queue_direct(b'cancelled')
                        elif event.kind == 'Closed': return
                    self.fail('server session deadline')
                def client(connection):
                    expected = {}
                    for priority, data in ((s.Priority.BULK, bytes(range(251))*1237),
                                           (s.Priority.INTERACTIVE, b'interactive'*1099)):
                        identifier = connection.open_stream(priority)
                        expected[identifier] = data
                        connection.write_stream(identifier, data)
                        connection.finish_stream(identifier)
                    cancelled = connection.open_stream()
                    connection.write_stream(cancelled, b'never dispatched')
                    connection.reset_stream(cancelled, 17)
                    connection.queue_direct(b'')
                    connection.queue_direct(b'control', s.Priority.INTERACTIVE)
                    received, finished, directs = defaultdict(bytearray), set(), []
                    until = time.monotonic()+10
                    while time.monotonic()<until:
                        event = connection.poll(min(until, time.monotonic()+.01))
                        if event is not None:
                            if event.kind == 'Direct': directs.append(event.data)
                            elif event.kind == 'StreamData': received[event.stream].extend(event.data)
                            elif event.kind == 'StreamFinished': finished.add(event.stream)
                        if (set(expected) <= finished and 2 in finished
                                and all(value in directs for value in (b'', b'control', b'cancelled'))):
                            break
                    for identifier, data in expected.items(): self.assertEqual(bytes(received[identifier]), data)
                    self.assertEqual(bytes(received[2]), b'from server')
                    self.assertTrue(set(expected) <= finished)
                    self.assertEqual(Counter(directs), Counter([b'', b'control', b'cancelled']))
                self.live(client, server, ipv6=ipv6)

    def test_real_midflight_loss_uses_exact_fast_repair(self):
        def server(connection):
            seen = set()
            until = time.monotonic() + 5
            while time.monotonic() < until:
                event = connection.poll(min(until, time.monotonic() + .01))
                if event is None:
                    continue
                if event.kind == 'Direct':
                    self.assertEqual(len(event.data), 1000)
                    self.assertEqual(event.data, event.data[:1] * 1000)
                    self.assertNotIn(event.data[0], seen)
                    seen.add(event.data[0])
                    if len(seen) == 20:
                        connection.queue_direct(b'verified all')
                elif event.kind == 'Closed':
                    self.assertEqual(len(seen), 20)
                    return
            self.fail('midflight loss receiver did not finish')

        def client(connection):
            for index in range(20):
                connection.queue_direct(bytes([index]) * 1000)
            until = time.monotonic() + 5
            while time.monotonic() < until:
                event = connection.poll(min(until, time.monotonic() + .01))
                if event is not None and event.kind == 'Direct':
                    self.assertEqual(event.data, b'verified all')
                    self.assertGreater(connection.stats['fast_retransmissions'], 0)
                    return
            self.fail('midflight loss sender did not receive confirmation')

        self.live(client, server, faults=True, drop_sequence=3)

    def test_real_loss_reorder_duplicate_and_exact_retransmission(self):
        accepted = []
        def server(connection):
            until = time.monotonic()+8
            while time.monotonic()<until:
                event = connection.poll(min(until, time.monotonic()+.01))
                if event is None: continue
                if event.kind == 'Direct':
                    accepted.append(event.data)
                    connection.queue_direct(event.data)
                elif event.kind == 'Closed': return
            self.fail('server deadline under loss')
        def client(connection):
            for item in range(8): connection.queue_direct(bytes([item]))
            got = []
            until = time.monotonic()+8
            while len(got)<8 and time.monotonic()<until:
                event = connection.poll(min(until, time.monotonic()+.01))
                if event is not None and event.kind == 'Direct': got.append(event.data)
            self.assertEqual(Counter(got), Counter(bytes([i]) for i in range(8)))
        rows = self.live(client, server, faults=True)
        self.assertEqual(Counter(accepted), Counter(bytes([i]) for i in range(8)))
        self.assertNotEqual(accepted[0], b'\0')
        self.assertGreater(max(row['retransmissions'] for row in rows), 0)

    def test_real_lost_ready_reuses_base_open_and_ready(self):
        def server(connection):
            until = time.monotonic()+6
            while time.monotonic()<until:
                event = connection.poll(min(until, time.monotonic()+.01))
                if event is not None:
                    if event.kind == 'Direct': connection.queue_direct(event.data)
                    elif event.kind == 'Closed': return
            self.fail('server deadline after lost READY')
        def client(connection):
            connection.queue_direct(b'one handshake')
            until = time.monotonic()+5
            while time.monotonic()<until:
                event = connection.poll(min(until, time.monotonic()+.01))
                if event is not None and event.kind == 'Direct':
                    self.assertEqual(event.data, b'one handshake')
                    return
            self.fail('no echo after recovered READY')
        self.live(client, server, drop_ready=True)

    def test_graceful_local_close_drains_queued_work_and_lost_records(self):
        observed = []
        output = bytearray()
        def server(connection):
            until = time.monotonic()+8
            while time.monotonic()<until:
                event = connection.poll(min(until, time.monotonic()+.01))
                if event is None: continue
                observed.append(event.kind)
                if event.kind == 'StreamData': output.extend(event.data)
                elif event.kind == 'Closed': return
            self.fail('graceful CLOSE did not arrive')
        def client(connection):
            for item in range(4): connection.queue_direct(bytes([item]))
            identifier = connection.open_stream()
            connection.write_stream(identifier, b'queued before close'*1000)
            connection.finish_stream(identifier)
            # live() calls close immediately; it must retain every queued byte.
        self.live(client, server, faults=True)
        self.assertEqual(output, b'queued before close'*1000)
        self.assertEqual(observed.count('Direct'), 4)
        self.assertEqual(observed.count('StreamFinished'), 1)
        self.assertEqual(observed[-1], 'Closed')

    def test_closed_owner_replays_exact_ack_after_final_ack_loss(self):
        def server(connection):
            until = time.monotonic()+5
            while time.monotonic()<until:
                event = connection.poll(min(until, time.monotonic()+.01))
                if event is not None:
                    if event.kind == 'Direct': connection.queue_direct(event.data)
                    elif event.kind == 'Closed': return
            self.fail('server final-ACK recovery deadline')
        def client(connection):
            connection.queue_direct(b'before close')
            until = time.monotonic()+5
            while time.monotonic()<until:
                event = connection.poll(min(until, time.monotonic()+.01))
                if event is not None and event.kind == 'Direct':
                    self.assertEqual(event.data, b'before close')
                    return
            self.fail('missing pre-close application receipt')
        self.live(client, server, drop_close_ack=True)


if __name__ == '__main__':
    unittest.main()
