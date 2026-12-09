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

"""Bounded generative checks. Set QLP_FUZZ_SEED to replay or add a corpus."""
import os
import random
import unittest

from cryptography.exceptions import InvalidTag

from quantum_leap import crypto, transport as t, wire as w

SEEDS = [0, 20261208, 0x514C5031]
if os.environ.get('QLP_FUZZ_SEED'):
    SEEDS.append(int(os.environ['QLP_FUZZ_SEED'], 0))


class ParserFuzzTests(unittest.TestCase):
    def test_datagrams(self):
        for seed in SEEDS:
            rng = random.Random(seed)
            for case in range(256):
                with self.subTest(seed=seed, case=case):
                    kind = rng.randrange(w.PROBE, w.BUNDLE + 1)
                    sid = rng.randbytes(16)
                    raw = bytearray(w.header(kind, sid) + rng.randbytes(rng.randrange(1220)))
                    if case % 3 == 0:
                        del raw[rng.randrange(len(raw)):]
                    elif case % 3 == 1:
                        raw[rng.randrange(len(raw))] ^= 1 << rng.randrange(8)
                    raw = bytes(raw)
                    valid = (23 <= len(raw) <= 1200 and raw[:6] == b'QLP4\x04\x01'
                             and 1 <= raw[6] <= 7)
                    if valid:
                        self.assertEqual(w.packet(*w.parse(raw)), raw)
                    else:
                        with self.assertRaises(ValueError):
                            w.parse(raw)

    def test_handshake_fragments(self):
        for seed in SEEDS:
            rng = random.Random(seed)
            for size in (w.INIT_SIZE, w.SERVER_SIZE, w.AUTH_SIZE):
                expected = rng.randbytes(size)
                good = w.fragments(expected)
                acc = w.Collector(size)
                for case in range(100):
                    with self.subTest(seed=seed, size=size, case=case):
                        part = rng.choice(good)
                        choice = rng.randrange(4)
                        if choice == 1:
                            part = part[:rng.randrange(len(part))]
                        elif choice == 2:
                            part = bytes([rng.randrange(len(good), 256)]) + part[1:]
                        elif choice == 3:
                            part += rng.randbytes(1)
                        if part in good:
                            assembled = acc.add(part)
                            if assembled is not None:
                                self.assertEqual(assembled, expected)
                        else:
                            before = acc.parts.copy()
                            with self.assertRaises(ValueError):
                                acc.add(part)
                            self.assertEqual(acc.parts, before)
                        self.assertLessEqual(sum(map(len, acc.parts.values())), size)
                for part in good:
                    assembled = acc.add(part)
                self.assertEqual(assembled, expected)
                offset = rng.randrange(len(good))
                bad = good[offset][:-1] + bytes([good[offset][-1] ^ 1])
                with self.assertRaises(ValueError):
                    acc.add(bad)

    def test_message_extents(self):
        for seed in SEEDS:
            rng = random.Random(seed)
            for case in range(60):
                with self.subTest(seed=seed, case=case):
                    msg = t.Message()
                    mid = rng.randbytes(16)
                    size = 0 if case % 10 == 0 else rng.randrange(1, 3 * t.CHUNK + 1)
                    payload = rng.randbytes(size)
                    for start in range(0, max(1, size), t.CHUNK):
                        piece = payload[start:start + t.CHUNK]
                        valid = t.DATA + t.DATA_FIELDS.pack(mid, start, size) + piece
                        bad_start = start + rng.randrange(1, 400)
                        bad_total = t.MAX_MESSAGE + rng.randrange(1, 1000)
                        variants = [valid[:-1], valid + b'x', rng.randbytes(rng.randrange(25)),
                                    t.DATA + t.DATA_FIELDS.pack(mid, bad_start, size) + piece,
                                    t.DATA + t.DATA_FIELDS.pack(mid, start, bad_total) + piece]
                        if start:
                            variants.append(t.DATA + t.DATA_FIELDS.pack(rng.randbytes(16), start, size) + piece)
                        rng.shuffle(variants)
                        for bad in variants:
                            with self.assertRaises(ValueError):
                                msg.append(bad, start // t.CHUNK)
                            self.assertEqual(msg.payload, payload[:start])
                        self.assertEqual(msg.append(valid, start // t.CHUNK), start + len(piece) == size)
                    with self.assertRaises(ValueError):
                        msg.append(valid, start // t.CHUNK)
                    self.assertEqual(msg.payload, payload)

    def test_aead_mutations(self):
        for seed in SEEDS:
            rng = random.Random(seed)
            sid = rng.randbytes(16)
            client, server = rng.randbytes(48), rng.randbytes(48)
            tx = crypto._Records(sid, client, server)
            rx = crypto._Records(sid, server, client)
            for _ in range(4060):
                tx.seal(b"warmup")
            for case in range(100):
                with self.subTest(seed=seed, case=case):
                    clear = rng.randbytes(rng.randrange(180))
                    authentic = tx.seal(clear)
                    for _ in range(4):
                        bad = bytearray(authentic)
                        bad[rng.randrange(len(bad))] ^= 1 << rng.randrange(8)
                        with self.assertRaises((ValueError, InvalidTag)):
                            rx.open(bytes(bad))
                    self.assertEqual(rx.open(authentic), clear)
                    with self.assertRaises(ValueError):
                        rx.open(authentic)

    def test_window_reordering_and_ack_snapshot_oracle(self):
        for seed in SEEDS:
            rng = random.Random(seed)
            mid = rng.randbytes(16)
            payload = rng.randbytes(t.CHUNK * 80 + 37)
            pieces = [payload[i:i + t.CHUNK] for i in range(0, len(payload), t.CHUNK)]
            message = t.Message()
            saved = set()
            base = 0
            while len(saved) < len(pieces):
                candidates = [i for i in range(base, min(base + 16, len(pieces))) if i not in saved]
                i = 0 if not saved else rng.choice(candidates)
                packet = t.DATA + t.DATA_FIELDS.pack(mid, i * t.CHUNK, len(payload)) + pieces[i]
                complete = message.append(packet, i)
                saved.add(i)
                while base in saved:
                    base += 1
                self.assertEqual(complete, base == len(pieces))
                self.assertEqual(message.payload, payload[:base * t.CHUNK])
                if not complete:
                    ack = message.ack()
                    _, first, limit = t.ACK_FIELDS.unpack_from(ack, 1)
                    mask = int.from_bytes(ack[1+t.ACK_FIELDS.size:], "little")
                    self.assertEqual(limit, min(base + t.WINDOW, len(pieces)))
                    self.assertEqual(first, base)
                    self.assertEqual(first + mask.bit_count(), len(saved))
                    self.assertEqual({base + k for k in range(16) if mask & (1 << k)},
                                     {j for j in saved if j >= base})
