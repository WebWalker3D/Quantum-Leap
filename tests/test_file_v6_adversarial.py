# SPDX-License-Identifier: CPAL-1.0
# Copyright (c) 2026 Blaine Bouvier. See LICENSE and NOTICE.

"""Focused QLF6 regressions from independent protocol/lifecycle review."""

from hashlib import sha256
import struct
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from quantum_leap import file_v6 as fv, session
if __package__:
    from . import test_ql_copy_v6 as fixtures
else:
    import test_ql_copy_v6 as fixtures


class FileV6AdversarialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.CopyV6Tests.setUpClass()

    def setUp(self):
        # Composition keeps unittest from rediscovering the full adapter suite.
        self.adapter = fixtures.CopyV6Tests()
        self.adapter.setUp()
        self.addCleanup(self.adapter.doCleanups)

    def test_receiver_linger_failure_preserves_durable_receipt(self):
        data = b"confirmed durable data despite final linger error"
        path, prepared = self.adapter.prepared(data)
        original = session.Connection.poll
        closed = set()
        injected = []

        def fail_linger(connection, end):
            if id(connection) in closed:
                injected.append(True)
                raise OSError("injected receiver close-linger failure")
            event = original(connection, end)
            if (event is not None and event.kind == "Closed"
                    and threading.current_thread() is not threading.main_thread()):
                closed.add(id(connection))
            return event

        with patch.object(session.Connection, "poll", fail_linger):
            self.adapter.assert_v6_receipt(self.adapter.push(path, prepared), data)
        self.assertTrue(injected, "receiver linger fault was not exercised")
        self.assertEqual((self.adapter.root / "remote").read_bytes(), data)

    def test_retired_sender_accepts_only_exact_previously_dispatched_completion(self):
        data = b"one immutable dispatched shard"
        _, prepared = self.adapter.prepared(data)

        def make_sender(dispatched):
            controls, sent = [], []
            connection = SimpleNamespace(reset_stream=lambda *_: None,
                                         write_stream=lambda *args: sent.append(args))
            link = SimpleNamespace(connection=connection, control=lambda *args: controls.append(args))
            state = {"confirmed": 0, "resumed_from": None, "resumed_bytes": 0,
                     "attempt_base": None, "attempts": bytearray(fv.MAX_SHARDS)}
            sender = fv._Sender(link, prepared.source, state, None, None)
            status = bytes(8) + sha256(b"").digest() + struct.pack(">H", 1) + bytes(16)
            sender.handle((1, fv.STATUS, status))
            sender.retire(1, notify=False)
            if dispatched:
                grant = struct.pack(">QBBH", 0, 0, 1, 1) + struct.pack(">HBB", 0, 1, 0)
                sender.handle((1, fv.GRANT, grant))
                sender.produce()
                self.assertEqual(len(sent), 1)
                sender.retire(0, notify=False)
            return sender

        sender = make_sender(False)
        # An unused retired lane and an all-zero attempt array are not a lease.
        with self.assertRaises(ValueError):
            sender.handle((1, fv.VERIFIED, struct.pack(">QBBH", 0, 1, 0, 0) + sha256(data).digest()))
        self.assertEqual(sender.bits, 0)
        # Correct index/attempt/hash on a different retired lane still rejects.
        sender = make_sender(True)
        with self.assertRaises(ValueError):
            sender.handle((1, fv.VERIFIED, struct.pack(">QBBH", 0, 1, 1, 0) + sha256(data).digest()))
        self.assertEqual(sender.bits, 0)
        # Protocol violations terminate an association, so use a fresh instance
        # for the independently valid late completion and its duplicate.
        sender = make_sender(True)
        accepted = struct.pack(">QBBH", 0, 0, 1, 0) + sha256(data).digest()
        sender.handle((1, fv.VERIFIED, accepted))
        self.assertEqual(sender.bits, 1)
        with self.assertRaises(ValueError):
            sender.handle((1, fv.VERIFIED, accepted))

    def test_eof_next_cannot_extend_phase_without_committing(self):
        manifest = fv.Manifest(bytes(16), 0, sha256(b"").digest(),
                               merkle_root=fixtures.independent_merkle(b""))
        emitted = []
        store = SimpleNamespace(offset=0, manifest=manifest,
                                status=lambda: emitted.append("unexpected STATUS"))
        receiver = fv._Receiver(SimpleNamespace(control=lambda *args: emitted.append(args)),
                                store, {"reassigned": 0, "recovered": 0}, None, None)
        receiver.phase = "next"
        with self.assertRaises(ValueError):
            receiver.handle((1, fv.NEXT, bytes(8)))
        self.assertEqual(emitted, [])
        self.assertEqual(receiver.phase, "next")

    def test_repeated_quiescence_cannot_keep_a_stalled_transfer_alive(self):
        receiver = fv._Receiver(SimpleNamespace(), SimpleNamespace(), {}, None, None)
        receiver.phase = "running"
        receiver.draining.add(0)
        # First quiescence is useful while its RESET is still pending.
        receiver.handle((1, fv.QUIESCED, b"\x00"))
        with self.assertRaises(ValueError):
            receiver.handle((1, fv.QUIESCED, b"\x00"))
        receiver.draining.clear()
        receiver.retired.add(0)
        with self.assertRaises(ValueError):
            receiver.handle((1, fv.QUIESCED, b"\x00"))

    def test_duplicate_cancellation_cannot_keep_either_endpoint_alive(self):
        receiver = fv._Receiver(SimpleNamespace(), SimpleNamespace(), {}, None, None)
        receiver.phase = "running"
        receiver.scheduler = SimpleNamespace(begin_failure=lambda lane: None)
        receiver.handle((1, fv.CANCEL_LANE, b"\x00\x01"))
        self.assertEqual(receiver.draining, {0})
        with self.assertRaises(ValueError):
            receiver.handle((1, fv.CANCEL_LANE, b"\x00\x01"))

        _, prepared = self.adapter.prepared(b"one pending source shard")
        link = SimpleNamespace(connection=SimpleNamespace(reset_stream=lambda *_: None),
                               control=lambda *_: None)
        sender = fv._Sender(link, prepared.source, {}, None, None)
        sender.phase, sender.base = "running", 0
        sender.handle((1, fv.CANCEL_LANE, b"\x00\x01"))
        self.assertEqual(sender.retired, {0})
        with self.assertRaises(ValueError):
            sender.handle((1, fv.CANCEL_LANE, b"\x00\x01"))


if __name__ == "__main__":
    unittest.main()
