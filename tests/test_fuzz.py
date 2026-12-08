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
                    kind = rng.randrange(w.PROBE, w.RECORD + 1)
                    sid = rng.randbytes(16)
                    raw = bytearray(w.header(kind, sid) + rng.randbytes(rng.randrange(1220)))
                    if case % 3 == 0:
                        del raw[rng.randrange(len(raw)):]
                    elif case % 3 == 1:
                        raw[rng.randrange(len(raw))] ^= 1 << rng.randrange(8)
                    raw = bytes(raw)
                    valid = (23 <= len(raw) <= 1200 and raw[:6] == b'QLP2\x02\x01'
                             and 1 <= raw[6] <= 6)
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
                            part = bytes([rng.randrange(5, 256)]) + part[1:]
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
                                msg.append(bad)
                            self.assertEqual(msg.payload, payload[:start])
                        self.assertEqual(msg.append(valid), start + len(piece) == size)
                    with self.assertRaises(ValueError):
                        msg.append(valid)
                    self.assertEqual(msg.payload, payload)

    def test_aead_mutations(self):
        for seed in SEEDS:
            rng = random.Random(seed)
            sid = rng.randbytes(16)
            client, server = rng.randbytes(48), rng.randbytes(48)
            tx = crypto._Records(sid, client, server)
            rx = crypto._Records(sid, server, client)
            for _ in range(990):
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
