from concurrent.futures import ThreadPoolExecutor
import hashlib
import unittest
from unittest.mock import patch
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from quantum_leap import crypto as c, transport as t, wire as w


class CryptoTests(unittest.TestCase):
    def setUp(self):
        self.a = MLDSA65PrivateKey.generate()
        self.b = MLDSA65PrivateKey.generate()
        self.sid = bytes(range(16))
        self.cookie = bytes(range(40))
        self.hello, self.eph = c.client_hello(self.a, self.b.public_key(), self.sid, self.cookie)

    def test_agreement_and_confirmation(self):
        server, finished, records = c.server_hello(self.b, self.a.public_key(), self.sid, self.hello)
        check, client = c.client_finish(self.eph, self.b.public_key(), self.sid, self.hello, server)
        self.assertEqual(check, finished)
        packet = client.seal(b'hello')
        self.assertEqual(records.open(packet), b'hello')
        with self.assertRaises(ValueError):
            records.open(packet)
        with self.assertRaises(InvalidTag):
            client.open(packet)
        self.assertNotEqual(records.seal(b'hello'), packet)

    def test_wrong_pins_and_transcript(self):
        other = MLDSA65PrivateKey.generate()
        for local, peer, sid, hello in ((other, self.a, self.sid, self.hello),
                                        (self.b, other, self.sid, self.hello),
                                        (self.b, self.a, bytes(16), self.hello),
                                        (self.b, self.a, self.sid, self.hello[:-1] + bytes([self.hello[-1]^1]))):
            with self.assertRaises((ValueError, InvalidSignature)):
                c.server_hello(local, peer.public_key(), sid, hello)
        server, _, _ = c.server_hello(self.b, self.a.public_key(), self.sid, self.hello)
        for index in (0, 32, 1120, -1):
            damaged = bytearray(server)
            damaged[index] ^= 1
            with self.assertRaises((ValueError, InvalidSignature)):
                c.client_finish(self.eph, self.b.public_key(), self.sid, self.hello, bytes(damaged))
        with self.assertRaises(InvalidSignature):
            c.client_finish(self.eph, other.public_key(), self.sid, self.hello, server)

    def test_aead_aad_and_exhaustion(self):
        server, _, rx = c.server_hello(self.b, self.a.public_key(), self.sid, self.hello)
        _, tx = c.client_finish(self.eph, self.b.public_key(), self.sid, self.hello, server)
        packet = tx.seal(b'secret')
        for index in (7, w.HEADER.size + 7, -1):
            bad = bytearray(packet)
            bad[index] ^= 1
            with self.assertRaises((ValueError, InvalidTag)):
                rx.open(bytes(bad))
        self.assertEqual(rx.open(packet), b'secret')
        # Exercise the last legal number after advancing through every epoch.
        for sequence in range(1024, c.LIMIT, 1024):
            tx.next_number = sequence
            self.assertEqual(rx.open(tx.seal(b'epoch')), b'epoch')
        tx.next_number = c.LIMIT - 1
        last = tx.seal(b'last')
        self.assertEqual(rx.open(last), b'last')
        with self.assertRaises(OverflowError):
            tx.seal(b'over')

    def test_kem_direction_and_freshness(self):
        from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
        key = MLKEM768PrivateKey.generate()
        shared, enc = key.public_key().encapsulate()
        self.assertEqual(shared, key.decapsulate(enc))
        self.assertNotEqual(shared, MLKEM768PrivateKey.generate().decapsulate(enc))
        fresh_hello, _ = c.client_hello(self.a, self.b.public_key(), self.sid, self.cookie)
        self.assertNotEqual(fresh_hello[168:1352], self.hello[168:1352])
        s1, cf1, r1 = c.server_hello(self.b, self.a.public_key(), self.sid, self.hello)
        s2, cf2, r2 = c.server_hello(self.b, self.a.public_key(), self.sid, self.hello)
        self.assertNotEqual(s1[:1120], s2[:1120])
        self.assertNotEqual(cf1, cf2)
        self.assertNotEqual(r1.seal(b'test'), r2.seal(b'test'))


class RotationTests(unittest.TestCase):
    def setUp(self):
        self.sid = bytes(range(16))
        self.initial = bytes(range(36))
        reverse = bytes(reversed(self.initial))
        self.tx = c.Records(self.sid, self.initial, reverse)
        self.rx = c.Records(self.sid, reverse, self.initial)

    def test_known_epoch_vectors_and_global_nonce(self):
        # Vectors calculated independently with RFC 5869 Extract/Expand using HMAC.
        materials = [
            self.initial,
            bytes.fromhex('3217875bb12cfc529d5d889990f37312e42142cae6db256b19a82d5007e38603002034b6'),
            bytes.fromhex('fbf2fc3d0a41b365c4c66a44b78225b8d4add7204df21d248b7ff350b3beb26938b43d22'),
        ]
        self.tx.next_number = 1023
        for n in (1023, 1024, 1025, 2047, 2048):
            self.tx.next_number = n
            packet = self.tx.seal(b'epoch test')
            material = materials[n // 1024]
            number = n.to_bytes(8, 'big')
            aad = w.header(w.RECORD, self.sid) + number
            expected = AESGCM(material[:32]).encrypt(material[32:] + number, b'epoch test', aad)
            self.assertEqual(packet, aad + expected)
            self.assertEqual(self.rx.open(packet), b'epoch test')

    def test_unverified_epoch_does_not_mutate_receiver(self):
        self.tx.next_number = 1022
        self.assertEqual(self.rx.open(self.tx.seal(b'previous')), b'previous')
        last = self.tx.seal(b'current')
        first = self.tx.seal(b'next')
        damaged = first[:-1] + bytes([first[-1] ^ 1])
        with self.assertRaises(InvalidTag):
            self.rx.open(damaged)
        # Bogus far-future inputs never enter HKDF or consume replay state.
        with patch.object(c, 'derive', side_effect=AssertionError("unexpected KDF")):
            for number in (2048, c.LIMIT - 1, c.LIMIT):
                far = first[:w.HEADER.size] + number.to_bytes(8, 'big') + first[w.HEADER.size + 8:]
                with self.assertRaises(ValueError):
                    self.rx.open(far)
        self.assertEqual(self.rx.open(last), b'current')
        self.assertEqual(self.rx.open(first), b'next')
        with self.assertRaises(ValueError):
            self.rx.open(last)

    def test_udp_transfer_through_rotation(self):
        sender, receiver = MLDSA65PrivateKey.generate(), MLDSA65PrivateKey.generate()
        payload = bytes(range(256)) * 5120  # 1.25 MiB spans both directional epoch boundaries.
        accepted = []
        with t.udp() as server, t.udp() as client, ThreadPoolExecutor(max_workers=1) as pool:
            server.bind(('127.0.0.1', 0))
            task = pool.submit(t.receive, server, receiver, sender.public_key(), accepted.append, 15)
            digest = t.send(client, server.getsockname(), sender, receiver.public_key(), payload, 15)
            self.assertEqual(task.result(), digest)
        self.assertEqual(digest, hashlib.sha256(payload).digest())
        self.assertEqual(accepted, [payload])
