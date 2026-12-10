# SPDX-License-Identifier: CPAL-1.0
#
# Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.
# Original Code: Quantum Leap. Original Developer: Blaine Bouvier.
# Licensed under the Common Public Attribution License Version 1.0.

"""QLE6 application acceptance, binding, bounds and outcome regression tests."""

from collections import deque
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import time
from unittest import TestCase
from unittest.mock import patch

from quantum_leap import session, session_cli as q, shards


CONTEXT = q.context_for("tests/session-cli/v6")
OP = bytes(range(16))


class FakeConnection:
    """Atomic queue API and prescribed authenticated application events."""

    def __init__(self, events=(), *, block_once=False):
        self.events = deque(events)
        self.directs = []
        self.opened = []
        self.writes = []
        self.finished = []
        self.polls = 0
        self.block_once = block_once
        self.pending = False
        self.closed = False

    def queue_direct(self, data, priority):
        self.directs.append((data, priority))
        return len(self.directs)

    def open_stream(self, priority):
        identifier = 2 * len(self.opened) + 1
        self.opened.append((identifier, priority))
        return identifier

    def write_stream(self, stream, data):
        if self.block_once:
            self.block_once = False
            raise BufferError("atomic application queue backpressure")
        self.writes.append((stream, data))

    def finish_stream(self, stream):
        self.finished.append(stream)

    def poll(self, deadline):
        self.polls += 1
        if not self.events:
            raise TimeoutError("injected session timeout")
        result = self.events.popleft()
        if isinstance(result, BaseException):
            raise result
        return result

    def close(self):
        self.closed = True


def stream_body(mode, data, *, op=OP, packed=None, context=CONTEXT):
    if packed is None:
        packed = data
    return (q._prefix(mode, context, op) + struct.pack(">QQ", len(packed), len(data))
            + sha256(data).digest() + packed)


def stream_events(body, *, stream=1, split=37, finish=True):
    result = [session.Event("StreamOpened", stream=stream)]
    for start in range(0, len(body), split):
        result.append(session.Event("StreamData", stream=stream, offset=start,
                                    data=body[start:start + split]))
    if finish:
        result.append(session.Event("StreamFinished", stream=stream))
    return result


def receipt_event(data, op=OP):
    return session.Event("Direct", data=q._receipt(CONTEXT, op, data))


def future_end():
    return time.monotonic() + 10


class RequestReceiptApplication(TestCase):
    def test_prefix_hash_binding_and_bytearray_operation_ids(self):
        raw = q._prefix(2, CONTEXT, OP)
        self.assertEqual(len(raw), 53)
        self.assertEqual(q._check_prefix(raw, CONTEXT), (2, OP))
        mode, operation = q._check_prefix(bytearray(raw), CONTEXT)
        self.assertEqual((mode, operation), (2, OP))
        self.assertIs(type(operation), bytes)
        receipt = q._receipt(CONTEXT, OP, b"state")
        self.assertEqual(receipt, q._prefix(3, CONTEXT, OP) + struct.pack(">Q", 5) + sha256(b"state").digest())
        for bad in (raw[:-1], b"BAD!" + raw[4:], raw[:5] + bytes(32) + raw[37:]):
            with self.assertRaises(ValueError):
                q._check_prefix(bad, CONTEXT)

    def test_three_modes_accept_only_verified_bytes_and_identical_duplicate(self):
        op2, op3 = bytes([2]) * 16, bytes([3]) * 16
        direct, raw, logical = b"status", b"streamed\0state", b"A" * 5000
        basis = logical + b"unused"
        packed = shards.encode(logical, q.shard_context(CONTEXT), op3, basis)
        events = [session.Event("Direct", data=q._prefix(0, CONTEXT, OP) + direct)]
        events += stream_events(stream_body(1, raw, op=op2), stream=1)
        events += stream_events(stream_body(2, logical, op=op3, packed=packed), stream=3)
        events += [session.Event("Direct", data=q._prefix(0, CONTEXT, OP) + direct), session.Event("Closed")]
        connection = FakeConnection(events)
        result = q.serve(connection, CONTEXT, basis, future_end())
        self.assertEqual(result, {"accepted": 3, "logical_bytes": len(direct) + len(raw) + len(logical)})
        self.assertEqual([item[0] for item in connection.directs], [
            q._receipt(CONTEXT, OP, direct), q._receipt(CONTEXT, op2, raw),
            q._receipt(CONTEXT, op3, logical), q._receipt(CONTEXT, OP, direct),
        ])
        self.assertEqual(connection.finished, [1, 3])

    def test_bad_shard_context_operation_digest_and_basis_never_accepted(self):
        logical = b"A" * shards.MAX_CHUNK
        basis = logical + b"!"
        correct = shards.encode(logical, q.shard_context(CONTEXT), OP, basis)
        cases = [
            (correct[:-1] + bytes((correct[-1] ^ 1,)), basis),
            (correct, basis[:-1] + b"?"),
            (shards.encode(logical, bytes(32), OP), basis),
            (shards.encode(logical, q.shard_context(CONTEXT), bytes(16)), basis),
        ]
        for packed, supplied in cases:
            connection = FakeConnection(stream_events(stream_body(2, logical, packed=packed)))
            with self.subTest(pack_size=len(packed)), self.assertRaises(ValueError):
                q.serve(connection, CONTEXT, supplied, future_end())
            self.assertEqual(connection.directs, [])
            self.assertEqual(connection.finished, [])
        body = bytearray(stream_body(2, logical, packed=correct))
        body[69] ^= 1
        connection = FakeConnection(stream_events(bytes(body)))
        with self.assertRaises(ValueError):
            q.serve(connection, CONTEXT, basis, future_end())
        self.assertEqual(connection.directs, [])

    def test_stream_declarations_offsets_and_framing_rejected_without_receipt(self):
        valid = stream_body(1, b"state")
        cases = [valid[:4] + b"\x03" + valid[5:],
                 valid[:53] + (shards.MAX_PACK + 1).to_bytes(8, "big") + valid[61:],
                 valid[:61] + (shards.MAX_OBJECT + 1).to_bytes(8, "big") + valid[69:],
                 valid[:53] + (6).to_bytes(8, "big") + valid[61:],
                 valid + b"trailing", valid[:-1], valid[:100]]
        for body in cases:
            connection = FakeConnection(stream_events(body))
            with self.subTest(length=len(body)), self.assertRaises(ValueError):
                q.serve(connection, CONTEXT, None, future_end())
            self.assertEqual(connection.directs, [])
        connection = FakeConnection([session.Event("StreamOpened", stream=1),
                                     session.Event("StreamData", stream=1, offset=1, data=b"x")])
        with self.assertRaises(ValueError):
            q.serve(connection, CONTEXT, None, future_end())
        self.assertEqual(connection.directs, [])

    def test_receiver_aggregate_buffer_and_partial_timeout(self):
        body = stream_body(1, b"x" * 600)
        events = stream_events(body, stream=1, finish=False, split=len(body))
        events += stream_events(body, stream=3, finish=False, split=len(body))
        connection = FakeConnection(events)
        with patch.object(q, "BUFFER_LIMIT", 1024), self.assertRaisesRegex(ValueError, "buffering"):
            q.serve(connection, CONTEXT, None, future_end())
        self.assertEqual(connection.directs, [])
        connection = FakeConnection(stream_events(body[:70], finish=False) + [TimeoutError("partial timeout")])
        with self.assertRaises(TimeoutError):
            q.serve(connection, CONTEXT, None, future_end())
        self.assertEqual(connection.directs, [])
        connection = FakeConnection(stream_events(body[:70], finish=False) + [session.Event("Closed")])
        with self.assertRaisesRegex(ValueError, "incomplete"):
            q.serve(connection, CONTEXT, None, future_end())
        self.assertEqual(connection.directs, [])

    def test_reset_discards_partial_buffer_and_conflicting_ids_fail(self):
        body = stream_body(1, b"partial")
        events = stream_events(body[:70], finish=False) + [session.Event("StreamReset", stream=1), session.Event("Closed")]
        connection = FakeConnection(events)
        self.assertEqual(q.serve(connection, CONTEXT, None, future_end()), {"accepted": 0, "logical_bytes": 0})
        self.assertEqual(connection.directs, [])
        for second in (q._prefix(0, CONTEXT, OP) + b"changed", q._prefix(0, CONTEXT, bytes(16)) + b"one"):
            connection = FakeConnection([session.Event("Direct", data=q._prefix(0, CONTEXT, OP) + b"one"),
                                         session.Event("Direct", data=second)])
            with self.assertRaises(ValueError):
                q.serve(connection, CONTEXT, None, future_end(), max_requests=1)
            self.assertEqual(len(connection.directs), 1)
            self.assertEqual(connection.directs[0][0], q._receipt(CONTEXT, OP, b"one"))

    def test_sender_rejects_incorrect_receipts_and_reports_uncertainty(self):
        receipt = q._receipt(CONTEXT, OP, b"request")
        wrong = [receipt[:-1], receipt + b"x", b"BAD!" + receipt[4:],
                 receipt[:5] + bytes(32) + receipt[37:], receipt[:37] + bytes(16) + receipt[53:],
                 receipt[:53] + (8).to_bytes(8, "big") + receipt[61:],
                 receipt[:-1] + bytes((receipt[-1] ^ 1,))]
        for reply in wrong:
            connection = FakeConnection([session.Event("Direct", data=reply)])
            with patch.object(q.os, "urandom", return_value=OP), self.assertRaises(q.UnconfirmedError):
                q.request_batch(connection, CONTEXT, [("direct", b"request")], None, future_end())
        connection = FakeConnection([TimeoutError("after dispatch")])
        with patch.object(q.os, "urandom", return_value=OP), self.assertRaises(q.UnconfirmedError):
            q.request_batch(connection, CONTEXT, [("direct", b"request")], None, future_end())

    def test_atomic_write_backpressure_retries_same_body(self):
        logical = b"stream state" * 50
        connection = FakeConnection([None, receipt_event(logical)], block_once=True)
        with patch.object(q.os, "urandom", return_value=OP):
            result = q.request_batch(connection, CONTEXT, [("stream", logical)], None, future_end())
        self.assertEqual(result["verified"], 1)
        self.assertEqual(connection.writes, [(1, stream_body(1, logical))])
        self.assertEqual(connection.finished, [1])
        self.assertEqual(connection.polls, 2)

    def test_preflight_errors_have_no_remote_acceptance(self):
        for mode, data in (("direct", b"x" * (q.DIRECT_MAX + 1)), ("unknown", b""), ("stream", bytearray())):
            connection = FakeConnection()
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                q.request_batch(connection, CONTEXT, [(mode, data)], None, future_end())
            self.assertEqual(connection.directs, [])
            self.assertEqual(connection.opened, [])
            self.assertEqual(connection.polls, 0)

    def test_sender_aggregate_and_stream_count_preflight_before_queueing(self):
        cases = ([("direct", b"")] * 1025, [("stream", b"")] * 129, [])
        for requests in cases:
            connection = FakeConnection()
            with self.subTest(count=len(requests)), self.assertRaises(ValueError):
                q.request_batch(connection, CONTEXT, requests, None, future_end())
            self.assertEqual(connection.directs, [])
            self.assertEqual(connection.opened, [])
            self.assertEqual(connection.polls, 0)
        connection = FakeConnection()
        with (patch.object(q, "BUFFER_LIMIT", 1024),
              patch.object(q.os, "urandom") as random_id,
              self.assertRaisesRegex(ValueError, "aggregate")):
            q.request_batch(connection, CONTEXT, [("stream", b"x" * 600), ("stream", b"y" * 600)],
                            None, future_end())
        random_id.assert_not_called()
        self.assertEqual(connection.opened, [])

    def test_duplicate_random_operation_id_cannot_collapse_batch(self):
        connection = FakeConnection([receipt_event(b"same")])
        with (patch.object(q.os, "urandom", return_value=OP),
              self.assertRaisesRegex(q.UnconfirmedError, "duplicate operation ID")):
            q.request_batch(connection, CONTEXT, [("direct", b"same"), ("direct", b"same")],
                            None, future_end())
        self.assertEqual(len(connection.directs), 1)
        self.assertEqual(connection.polls, 0)

    def test_partial_confirmation_reports_only_unconfirmed_operation(self):
        op2 = bytes([42]) * 16
        connection = FakeConnection([receipt_event(b"first"), TimeoutError("lost second receipt")])
        with patch.object(q.os, "urandom", side_effect=[OP, op2]):
            with self.assertRaises(q.UnconfirmedError) as failure:
                q.request_batch(connection, CONTEXT, [("direct", b"first"), ("direct", b"second")],
                                None, future_end())
        self.assertIn("1 request(s)", str(failure.exception))
        self.assertIn(op2.hex(), str(failure.exception))
        self.assertNotIn(OP.hex(), str(failure.exception))

    def test_deadline_expiring_in_codec_prevents_queue_and_acceptance(self):
        now = [0.0]
        encode = shards.encode

        def late_encode(*args, **kwargs):
            result = encode(*args, **kwargs)
            now[0] = 2.0
            return result

        connection = FakeConnection()
        with (patch.object(q.time, "monotonic", side_effect=lambda: now[0]),
              patch.object(q.shards, "encode", side_effect=late_encode),
              self.assertRaises(TimeoutError)):
            q.request_batch(connection, CONTEXT, [("shard", b"snapshot")], None, 1.0)
        self.assertEqual(connection.opened, [])
        self.assertEqual(connection.writes, [])
        self.assertEqual(connection.polls, 0)

        now[0] = 0.0
        logical = b"snapshot"
        packed = encode(logical, q.shard_context(CONTEXT), OP)
        connection = FakeConnection(stream_events(stream_body(2, logical, packed=packed)))
        decode = shards.decode

        def late_decode(*args, **kwargs):
            result = decode(*args, **kwargs)
            now[0] = 2.0
            return result

        with (patch.object(q.time, "monotonic", side_effect=lambda: now[0]),
              patch.object(q.shards, "decode", side_effect=late_decode),
              self.assertRaises(TimeoutError)):
            q.serve(connection, CONTEXT, None, 1.0)
        self.assertEqual(connection.directs, [])
        self.assertEqual(connection.finished, [])

    def test_cleanup_failure_cannot_erase_verified_receipt(self):
        connection = FakeConnection([receipt_event(b"accepted")])
        with patch.object(q.os, "urandom", return_value=OP):
            result = q.request_batch(connection, CONTEXT, [("direct", b"accepted")], None, future_end())
        self.assertEqual(result["verified"], 1)
        connection.pending = True
        connection.events.append(TimeoutError("close loss"))
        self.assertFalse(q.finish_session(connection, future_end()))
        self.assertEqual(result["verified"], 1)
        self.assertTrue(connection.closed)

    def test_invalid_shard_cli_does_not_publish_output(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source, output = root / "invalid.qsh", root / "decoded.bin"
            source.write_bytes(b"not a valid Shard pack")
            args = ["shard-decode", "--input", str(source), "--output", str(output), "--context", CONTEXT.hex()]
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(q.main(args), 1)
            self.assertFalse(output.exists())
            source.write_bytes(shards.encode(b"valid", CONTEXT, OP))
            output.write_bytes(b"existing")
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(q.main(args), 1)
            self.assertEqual(output.read_bytes(), b"existing")
