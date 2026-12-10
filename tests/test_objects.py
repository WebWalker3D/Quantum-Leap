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
from hashlib import sha256
from pathlib import Path
import errno
import os
import random
import stat
import traceback
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from quantum_leap import objects as o


GOLDEN = (Path(__file__).resolve().parents[1] / "docs/vectors/object5.bin").read_bytes()
OP = bytes(range(16))
GRID = 65536
A = b"A" * GRID
BASIS = A + b"!"
DATA = A * 2 + bytes(GRID) + b"end!\n"


class ObjectPacks(TestCase):
    def test_four_kind_golden(self):
        self.assertEqual(len(GOLDEN), 253)
        self.assertEqual(sha256(GOLDEN).hexdigest(), "d2a8c8dc57a6af34abf287f55db43c21a04c2b264ba24448dc69878c25e7a44f")
        self.assertEqual(o.encode(DATA, BASIS, OP, False), GOLDEN)
        self.assertEqual(o.decode(GOLDEN, BASIS), o.DecodedObject(OP, DATA, sha256(DATA).digest(), len(GOLDEN)))

    def test_empty_and_short_final(self):
        for data in (b"", b"\0", b"x", bytes(GRID), bytes(GRID) + b"\0", A + b"A"):
            with self.subTest(length=len(data)):
                pack = o.encode(data, b"", OP)
                obj = o.decode(pack)
                self.assertEqual((obj.operation_id, obj.data, obj.digest), (OP, data, sha256(data).digest()))
                self.assertEqual(pack[72:112], bytes(40))
        self.assertEqual(len(o.encode(b"", BASIS, OP)), 112)
        self.assertEqual(o.encode(A + b"A", None, OP)[112+33+GRID], 0)

    def test_canonical_precedence_and_earliest_repeat(self):
        # No descriptors consume literal space: the first two nonzero shards
        # match basis, then two repeat the first, and zero matches both basis and ZERO.
        data = A * 4 + bytes(GRID)
        basis = A * 2 + b"B" * (2 * GRID) + bytes(GRID)
        pack = o.encode(data, basis, OP)
        self.assertEqual([pack[i] for i in (112, 145, 178, 215, 252)], [2, 2, 3, 3, 1])
        self.assertEqual((pack[211:215], pack[248:252]), (bytes(4), bytes(4)))
        self.assertEqual(o.decode(pack, basis).data, data)
        raw = o.encode(data, basis, OP, True)
        self.assertEqual((raw[5], raw[72:112]), (0, bytes(40)))
        self.assertTrue(all(raw[112 + i * (33 + GRID)] == 0 for i in range(5)))
        self.assertEqual(o.decode(raw).data, data)

    def test_rejects_header_framing_and_digests(self):
        for position in (0, 4, 5, 6, 7, 24, 35, 39, 40, 72, 80, 112, 113, 146, 211, 252):
            bad = bytearray(GOLDEN)
            bad[position] ^= 0x80
            with self.subTest(position=position), self.assertRaises(ValueError):
                o.decode(bytes(bad), BASIS)
        for cut in range(len(GOLDEN)):
            with self.subTest(cut=cut), self.assertRaises(ValueError):
                o.decode(GOLDEN[:cut], BASIS)
        with self.assertRaisesRegex(ValueError, "trailing"):
            o.decode(GOLDEN + b"X", BASIS)

    def test_references_and_complete_basis_commitment(self):
        for basis in (None, b"", A, A + b"?"):
            with self.subTest(length=None if basis is None else len(basis)), self.assertRaises(ValueError):
                o.decode(GOLDEN, basis)
        for prior in (1, 3, 0xffffffff):
            bad = GOLDEN[:178] + prior.to_bytes(4, "big") + GOLDEN[182:]
            with self.subTest(prior=prior), self.assertRaisesRegex(ValueError, "earlier"):
                o.decode(bad, BASIS)
        # The final raw shard has 5 bytes. Repeating an earlier full shard is invalid.
        bad = GOLDEN[:215] + bytes([3]) + GOLDEN[216:248] + bytes(4)
        with self.assertRaisesRegex(ValueError, "earlier"):
            o.decode(bad, BASIS)
        # A first BASIS shard may not exceed a correctly committed local basis.
        short = BASIS[:4]
        bad = GOLDEN[:72] + len(short).to_bytes(8, "big") + sha256(short).digest() + GOLDEN[112:]
        with self.assertRaisesRegex(ValueError, "basis extent"):
            o.decode(bad, short)
        raw = o.encode(b"X", None, OP)
        claimed = raw[:5] + b"\x01" + raw[6:72] + len(BASIS).to_bytes(8, "big") + sha256(BASIS).digest() + raw[112:]
        with self.assertRaisesRegex(ValueError, "basis flag"):
            o.decode(claimed, BASIS)
        for pack, basis in ((raw[:80] + bytes([1]) + raw[81:], None),
                            (GOLDEN[:5] + b"\0" + GOLDEN[6:72] + bytes(40) + GOLDEN[112:], BASIS)):
            with self.assertRaises(ValueError):
                o.decode(pack, basis)

    def test_decoded_cap_and_bounded_expansion(self):
        data = bytes(o.MAX_OBJECT)
        pack = o.encode(data, None, OP)
        self.assertEqual(len(pack), 112 + 1024 * 33)
        self.assertTrue(o.decode(pack).data == data)
        for size in (o.MAX_OBJECT + 1, 2**64 - 1):
            bad = pack[:24] + size.to_bytes(8, "big") + pack[32:]
            with self.assertRaisesRegex(ValueError, "geometry"):
                o.decode(bad)
        bad = bytes(o.MAX_OBJECT + 1)
        with self.assertRaises(ValueError):
            o.encode(bad, None, OP)
        with self.assertRaises(ValueError):
            o.decode(pack, bad)
        with self.assertRaises(ValueError):
            o.encode(b"", bad, OP, True)
        with self.assertRaises(ValueError):
            o.decode(bytes(112 + o.MAX_OBJECT + 1024 * 33 + 1))

    def test_maximum_fresh_object(self):
        data = random.Random(4).randbytes(o.MAX_OBJECT)
        pack = o.encode(data, None, OP)
        self.assertEqual(len(pack), 112 + o.MAX_OBJECT + 1024 * 33)
        self.assertTrue(o.decode(pack).data == data)

    def test_strict_primitive_types(self):
        for x in (None, True, "", memoryview(b""), bytearray(), 0):
            with self.subTest(x=type(x).__name__):
                with self.assertRaises(TypeError):
                    o.encode(x, None, OP)
                with self.assertRaises(TypeError):
                    o.decode(x)
                with self.assertRaises(TypeError):
                    o.encode(b"", None, x)
                if x is not None:
                    with self.assertRaises(TypeError):
                        o.decode(GOLDEN, x)
        for flag in (0, 1, None, b"", ""):
            with self.subTest(flag=flag), self.assertRaises(TypeError):
                o.encode(b"", None, OP, flag)
        for op in (b"", bytes(15), bytes(17)):
            with self.assertRaises(ValueError):
                o.encode(b"", None, op)


class ObjectCallbacks(TestCase):
    def test_loopback_directory_sync_failure_is_unconfirmed_for_sender(self):
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
        from quantum_leap import files, transport

        sender, listener = (MLDSA65PrivateKey.generate() for _ in range(2))
        sync = os.fsync

        def fail_directory(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(errno.EIO, "injected directory sync failure")
            return sync(fd)

        with (TemporaryDirectory() as directory, transport.udp() as rx, transport.udp() as tx,
              ThreadPoolExecutor(max_workers=1) as pool, patch.object(os, "fsync", side_effect=fail_directory)):
            target = Path(directory) / "out"
            rx.bind(("127.0.0.1", 0))
            received = pool.submit(
                o.receive_object, rx, listener, sender.public_key(),
                lambda obj: files.write_new(target, obj.data), 5, basis=BASIS,
            )
            with self.assertRaises(transport.SendError) as failure:
                o.send_object(tx, rx.getsockname(), sender, listener.public_key(), DATA, 2,
                              basis=BASIS, operation_id=OP)
            self.assertEqual(failure.exception.outcome, "unconfirmed")
            self.assertEqual(failure.exception.operation_id, OP)
            self.assertEqual(failure.exception.digest, sha256(GOLDEN).digest())
            with self.assertRaisesRegex(OSError, "publication visible; durability unconfirmed"):
                received.result()
            self.assertEqual(target.read_bytes(), DATA)
            self.assertEqual(list(Path(directory).iterdir()), [target])


    def test_verified_pack_goes_to_receiver_callback(self):
        from quantum_leap import transport

        def accept(sock, identity, peer, deliver, timeout, *, credit, suite=1):
            self.assertEqual(suite, 1)
            self.assertEqual(credit, 17)
            self.assertIsNone(deliver(GOLDEN))
            return sha256(GOLDEN).digest()

        deliver = Mock(return_value=None)
        with patch.object(transport, "_receive_object_payload", side_effect=accept):
            digest = o.receive_object(None, None, None, deliver, basis=BASIS, credit=17)
            self.assertEqual(digest, sha256(DATA).digest())
            deliver.assert_called_once_with(o.DecodedObject(OP, DATA, digest, len(GOLDEN)))
            with self.assertRaisesRegex(ValueError, "basis digest"):
                o.receive_object(None, None, None, deliver, basis=A + b"?", credit=17)
            self.assertEqual(deliver.call_count, 1)
            with self.assertRaisesRegex(OSError, "durability unconfirmed"):
                o.receive_object(None, None, None, Mock(side_effect=OSError("durability unconfirmed")), basis=BASIS, credit=17)

    def test_object_deadline_expiring_during_encode_precedes_first_send(self):
        from quantum_leap import transport
        with (patch.object(transport.time, "monotonic", side_effect=(8., 10.)),
              patch.object(transport, "_lease") as lease, self.assertRaises(transport.SendError) as failure):
            o.send_object(None, None, None, None, DATA, 1, basis=BASIS, operation_id=OP)
        self.assertEqual(failure.exception.outcome, "not-sent")
        self.assertIsInstance(failure.exception.cause, TimeoutError)
        self.assertEqual(failure.exception.operation_id, OP)
        lease.assert_not_called()

    def test_scheduler_pause_at_core_handoff_honors_original_deadline(self):
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
        from quantum_leap import transport
        start = transport._send_object_payload
        now = [100.]

        def pause_at_handoff(*args, **kwargs):
            # Encoding has finished. The process resumes ten seconds later.
            now[0] = 110.
            return start(*args, **kwargs)

        sender, listener = (MLDSA65PrivateKey.generate() for _ in range(2))
        with (transport.udp() as tx, patch.object(transport.time, "monotonic", side_effect=lambda: now[0]),
              patch.object(transport, "_send_object_payload", side_effect=pause_at_handoff),
              patch.object(transport, "_handshake", side_effect=OSError("unexpected handshake")) as handshake,
              self.assertRaises(transport.SendError) as failure):
            sock = Mock(wraps=tx)
            sock.family, sock.type, sock.proto = tx.family, tx.type, tx.proto
            o.send_object(sock, ("127.0.0.1", 9), sender, listener.public_key(), DATA, 1, basis=BASIS, operation_id=OP)
        self.assertEqual(failure.exception.outcome, "not-sent")
        self.assertIsInstance(failure.exception.cause, TimeoutError)
        handshake.assert_not_called()
        self.assertEqual(sock.mock_calls, [])

    def test_default_operation_id_randomness_failure_is_not_sent(self):
        from quantum_leap import transport
        cause = OSError(errno.EIO, "entropy source failed")
        with (patch.object(o.os, "urandom", side_effect=cause),
              patch.object(transport, "_send_object_payload") as send,
              self.assertRaises(transport.SendError) as failure):
            o.send_object(None, None, None, None, DATA, 1, basis=BASIS)
        error = failure.exception
        self.assertEqual((error.outcome, error.message_id, error.digest), ("not-sent", None, None))
        self.assertIsNone(error.operation_id)
        self.assertIs(error.cause, cause)
        self.assertIs(error.__cause__, cause)
        send.assert_not_called()

    def test_object_senders_preserve_submission_id_and_original_transport_error(self):
        from quantum_leap import transport
        mid, digest = bytes.fromhex("11" * 16), sha256(GOLDEN).digest()
        for submit in (o.send_object, o.send_object_with_receipt):
            for supplied in (OP, None):
                with self.subTest(submit=submit.__name__, supplied=supplied):
                    cause = TimeoutError("receipt deadline expired")
                    error = transport.SendError("unconfirmed", mid, digest, cause)
                    def fail(_sock, _addr, _identity, _peer, pack, _end, *, suite=1):
                        self.assertEqual(suite, 1)
                        self.assertEqual(pack, GOLDEN)
                        raise error from cause
                    with (patch.object(o.os, "urandom", return_value=OP) as rng,
                          patch.object(transport, "_send_object_payload", new=fail)):
                        try:
                            submit(None, None, None, None, DATA, basis=BASIS, operation_id=supplied)
                        except transport.SendError as observed:
                            self.assertIs(observed, error)
                            self.assertEqual((observed.operation_id, observed.outcome), (OP, "unconfirmed"))
                            self.assertEqual((observed.message_id, observed.digest), (mid, digest))
                            self.assertIs(observed.cause, cause)
                            self.assertIs(observed.__cause__, cause)
                            frames = [frame.f_code.co_name for frame, _ in
                                      traceback.walk_tb(observed.__traceback__)]
                            self.assertEqual(frames[-1], "fail")
                            self.assertEqual(frames.count("send_object_with_receipt"), 1)
                        else:
                            self.fail("object sender returned after transport failure")
                    if supplied is None:
                        rng.assert_called_once_with(16)
                    else:
                        rng.assert_not_called()

    def test_invalid_object_arguments_retain_validation_errors(self):
        from quantum_leap import transport
        with patch.object(transport, "_send_object_payload") as send:
            with self.assertRaises(TypeError):
                o.send_object(None, None, None, None, bytearray(DATA), operation_id=OP)
            with self.assertRaises(ValueError):
                o.send_object(None, None, None, None, DATA, operation_id=b"")
        send.assert_not_called()

    def test_sender_waits_for_pack_receipt_and_returns_logical_digest(self):
        from quantum_leap import transport
        with patch.object(transport, "_send_object_payload", return_value=sha256(GOLDEN).digest()) as send:
            self.assertEqual(o.send_object(None, None, None, None, DATA, basis=BASIS, operation_id=OP), sha256(DATA).digest())
            self.assertEqual(send.call_args.args[4], GOLDEN)
            with patch.object(o, "encode", wraps=o.encode) as encode:
                receipt = o.send_object_with_receipt(None, None, None, None, DATA, basis=BASIS, operation_id=OP)
                self.assertEqual(receipt, o.ObjectReceipt(sha256(DATA).digest(), OP, len(GOLDEN)))
                encode.assert_called_once_with(DATA, BASIS, OP, False)
            send.side_effect = OSError("unconfirmed")
            with self.assertRaisesRegex(OSError, "unconfirmed"):
                o.send_object(None, None, None, None, DATA, basis=BASIS, operation_id=OP)
