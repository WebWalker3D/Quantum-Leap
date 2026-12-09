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
import copy
import hashlib
import os
from pathlib import Path
import pickle
import unittest
from unittest.mock import Mock, patch

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from quantum_leap import crypto as c, transport as t, wire as w


def damage(data, index=-1):
    bad = bytearray(data)
    bad[index] ^= 1
    return bytes(bad)


class CryptoTests(unittest.TestCase):
    def setUp(self):
        self.a = MLDSA65PrivateKey.generate()
        self.b = MLDSA65PrivateKey.generate()
        self.sid = bytes(range(16))
        self.cookie = bytes(range(40))
        self.offer = c._ClientOffer(self.a, self.b.public_key(), self.sid, self.cookie, 1)
        self.server = self.respond()

    def respond(self, **kwargs):
        params = dict(identity=self.b, peer=self.a.public_key(), sid=self.sid,
                      hello=self.offer.hello, cookie=self.cookie, carrier=1)
        return c._PendingAuth(**(params | kwargs))

    def test_agreement_activation_and_replay(self):
        self.assertEqual(len(self.offer.hello), w.INIT_SIZE)
        self.assertFalse(hasattr(self.server, 'seal'))
        auth, waiting = self.offer.authenticate(self.server.response)
        self.assertFalse(hasattr(waiting, 'seal'))
        with self.assertRaises(RuntimeError):
            self.offer.authenticate(self.server.response)
        rx = self.server.activate(auth, lambda: True)
        with self.assertRaises(RuntimeError):
            self.server.activate(auth, lambda: True)
        ack = rx.seal(t.ESTABLISHED)
        with self.assertRaises(InvalidTag):
            waiting.confirm(damage(ack))
        tx = waiting.confirm(ack)
        with self.assertRaises(RuntimeError):
            waiting.confirm(ack)
        packet = tx.seal(b'hello')
        self.assertEqual(rx.open(packet), b'hello')
        with self.assertRaises(ValueError):
            rx.open(packet)
        with self.assertRaises(InvalidTag):
            tx.open(tx.seal(b'reflection'))
        self.assertNotEqual(rx.seal(b'hello'), packet)

    def test_wrong_confirmation_consumes_provisional_owner(self):
        for skip, kind in ((False, t.DATA), (True, t.ESTABLISHED)):
            offer = c._ClientOffer(self.a, self.b.public_key(), self.sid, self.cookie, 1)
            pending = self.respond(hello=offer.hello)
            auth, waiting = offer.authenticate(pending.response)
            rx = pending.activate(auth, lambda: True)
            if skip:
                rx.seal(t.ESTABLISHED)
            with self.assertRaises(c.ProtocolError):
                waiting.confirm(rx.seal(kind))
            with self.assertRaises(RuntimeError):
                waiting.confirm(rx.seal(t.ESTABLISHED))

    def test_client_withholds_proof_until_valid_server_signature_and_finished(self):
        signer = Mock(wraps=self.a)
        offer = c._ClientOffer(signer, self.b.public_key(), self.sid, self.cookie, 1)
        self.assertFalse(signer.sign.called)
        self.assertNotIn(c.pin(self.a.public_key()), offer.hello)
        self.assertNotIn(c.pin(self.b.public_key()), offer.hello)
        response = self.respond(hello=offer.hello).response
        for index in (0, 32, 1120, -1):
            with self.assertRaises((ValueError, InvalidSignature)):
                offer.authenticate(damage(response, index))
        wrong = self.respond(hello=offer.hello, identity=MLDSA65PrivateKey.generate())
        with self.assertRaises(InvalidSignature):
            offer.authenticate(wrong.response)
        signer.sign.assert_not_called()
        offer.authenticate(response)
        signer.sign.assert_called_once()

    def test_wrong_client_pin_and_bad_client_finished(self):
        wrong = self.respond(peer=MLDSA65PrivateKey.generate().public_key())
        auth, _ = self.offer.authenticate(wrong.response)
        with self.assertRaises(InvalidSignature):
            wrong.activate(auth, lambda: True)
        with self.assertRaises(RuntimeError):
            wrong.activate(auth, lambda: True)
        offer = c._ClientOffer(self.a, self.b.public_key(), self.sid, self.cookie, 1)
        pending = self.respond(hello=offer.hello)
        with patch.object(c, "_cf", return_value=bytes(48)):
            bad, _ = offer.authenticate(pending.response)
        with self.assertRaises(c.ProtocolError):
            pending.activate(bad, self.fail)

    def test_carrier_cookie_kem_validation_and_freshness(self):
        for fields in (dict(carrier=3), dict(cookie=damage(self.cookie)),
                       dict(hello=self.offer.hello[:73] + bytes([255]) * 1184)):
            with self.assertRaises(ValueError):
                self.respond(**fields)
        with self.assertRaises(ValueError):
            self.respond(peer=self.b.public_key())
        new = c._ClientOffer(self.a, self.b.public_key(), self.sid, self.cookie, 1)
        self.assertNotEqual(new.hello[41:73], self.offer.hello[41:73])
        self.assertNotEqual(new.hello[73:], self.offer.hello[73:])
        self.assertNotEqual(self.respond().response[:1120], self.server.response[:1120])
        kem = MLKEM768PrivateKey.generate()
        shared, ct = kem.public_key().encapsulate()
        self.assertEqual(shared, kem.decapsulate(ct))
        self.assertNotEqual(shared, MLKEM768PrivateKey.generate().decapsulate(ct))

    def test_four_bad_auth_tags_and_deferred_verification(self):
        auth, _ = self.offer.authenticate(self.server.response)
        for _ in range(3):
            with self.assertRaises(InvalidTag):
                self.server.activate(damage(auth), self.fail)
        with self.assertRaises(c.SecurityLimitError):
            self.server.activate(damage(auth), self.fail)
        with self.assertRaises(RuntimeError):
            self.server.activate(auth, lambda: True)
        offer = c._ClientOffer(self.a, self.b.public_key(), self.sid, self.cookie, 1)
        pending = self.respond(hello=offer.hello)
        auth, _ = offer.authenticate(pending.response)
        self.assertIsNone(pending.activate(auth, lambda: False))
        with patch.object(c, "_auth_aead", side_effect=AssertionError("duplicate decrypt")):
            with self.assertRaises(ValueError):
                pending.activate(damage(auth), self.fail)
            self.assertIsNotNone(pending.activate(auth, lambda: True))

    def test_auth_provider_failure_spends_owner(self):
        with patch.object(c, '_auth_aead') as provider:
            provider.return_value.encrypt.side_effect = OSError("provider failed")
            with self.assertRaises(OSError):
                self.offer.authenticate(self.server.response)
        with self.assertRaises(RuntimeError):
            self.offer.authenticate(self.server.response)

    def test_reentrant_activation_does_not_release_an_extra_owner(self):
        auth, _ = self.offer.authenticate(self.server.response)
        def allow():
            with self.assertRaisesRegex(RuntimeError, "in progress"):
                self.server.activate(auth, lambda: True)
            return True
        self.assertIsNotNone(self.server.activate(auth, allow))
        with self.assertRaisesRegex(RuntimeError, "spent"):
            self.server.activate(auth, lambda: True)

    def test_copy_pickle_fork_and_thread_refused(self):
        auth, waiting = self.offer.authenticate(self.server.response)
        records = self.server.activate(auth, lambda: True)
        ack = records.seal(t.ESTABLISHED)
        checks = [(self.offer, lambda: self.offer.authenticate(self.server.response)),
                  (self.server, lambda: self.server.activate(auth, lambda: True)),
                  (waiting, lambda: waiting.confirm(ack)), (records, lambda: records.seal(b'x'))]
        with ThreadPoolExecutor() as pool:
            for owner, operation in checks:
                for clone in (copy.copy, copy.deepcopy, pickle.dumps):
                    with self.assertRaises(TypeError):
                        clone(owner)
                with self.assertRaisesRegex(RuntimeError, "different process or thread"):
                    pool.submit(operation).result()
        if hasattr(os, 'fork'):
            pid = os.fork()
            if pid == 0:
                try:
                    records.seal(b'child')
                except RuntimeError:
                    os._exit(0)
                os._exit(1)
            self.assertEqual(os.waitpid(pid, 0)[1], 0)
        self.assertEqual(waiting.confirm(ack).open(records.seal(b'parent')), b'parent')


class RotationTests(unittest.TestCase):
    def setUp(self):
        self.sid = bytes(range(16))
        root = bytes(range(48))
        rev = root[::-1]
        self.tx, self.rx = c._Records(self.sid, root, rev), c._Records(self.sid, rev, root)

    def test_fixed_agreement_and_epoch_vectors(self):
        path = Path(__file__).resolve().parents[1] / "docs/vectors/qlp2.txt"
        v = {k: bytes.fromhex(value) for line in path.read_text().splitlines() if not line.startswith('#')
             for k, value in [line.split('=', 1)]}
        client = MLDSA65PrivateKey.from_seed_bytes(v['client_seed'])
        signer = Mock(wraps=client)
        signer.sign.return_value = v['client_signature']
        peer = MLDSA65PrivateKey.from_seed_bytes(v['server_seed']).public_key()
        with (patch.object(c, 'MLKEM768PrivateKey') as module,
              patch.object(c.os, 'urandom', return_value=v['nonce_c'])):
            module.generate.return_value = MLKEM768PrivateKey.from_seed_bytes(v['ephemeral_seed'])
            offer = c._ClientOffer(signer, peer, v['sid'], v['cookie'], 1)
        self.assertEqual(c.digest(offer.hello), v['ci_sha384'])
        sc = v['nonce_s'] + v['kem_ciphertext']
        self.assertEqual(c._transcript(v['sid'], offer.hello, sc), v['t0'])
        auth, waiting = offer.authenticate(sc + v['server_signature'] + v['server_finished'])
        signer.sign.assert_called_once_with(v['client_input'])
        self.assertEqual(auth, v['auth'])
        rx = c._Records(v['sid'], v['server_root_0'], v['client_root_0'])
        tx = waiting.confirm(rx.seal(t.ESTABLISHED))
        for seq in range(2049):
            record = tx.seal(b'QLP2 public vector')
            if seq in (0, 1023, 1024, 2048):
                self.assertEqual(record, v[f'record_{seq}'])
                self.assertEqual(rx.open(record), b'QLP2 public vector')

    def test_preconditions_epoch_rejection_and_exhaustion(self):
        with patch.object(c, 'LIMIT', 1025):
            for _ in range(1023):
                self.tx.seal(b'warmup')
            last = self.tx.seal(b'current')
            for bad, error in ((bytearray(b'x'), TypeError), (bytes(w.MAX_UDP), ValueError)):
                with self.assertRaises(error):
                    self.tx.seal(bad)
            first = self.tx.seal(b'next')
            with self.assertRaises(c.SecurityLimitError):
                self.tx.seal(b'over')
        with self.assertRaises(InvalidTag):
            self.rx.open(damage(first))
        with patch.object(c, 'derive', side_effect=AssertionError("unexpected KDF")):
            for seq in (2048, c.LIMIT - 1, c.LIMIT):
                far = first[:w.HEADER.size] + seq.to_bytes(8, 'big') + first[w.HEADER.size + 8:]
                with self.assertRaises(ValueError):
                    self.rx.open(far)
            with self.assertRaises(InvalidTag):
                self.rx.open(damage(first))
            self.assertEqual(self.rx.open(last), b'current')
            self.assertEqual(self.rx.open(first), b'next')
        with self.assertRaises(ValueError):
            self.rx.open(last)

    def test_tag_limit_persists_across_success_and_epoch(self):
        one = self.tx.seal(b'zero')
        for _ in range(1023):
            self.tx.seal(b'advance')
        two = self.tx.seal(b'new epoch')
        for _ in range(1023):
            with self.assertRaises(InvalidTag):
                self.rx.open(damage(one))
        self.assertEqual(self.rx.open(one), b'zero')
        for bad in (one, damage(two, 7), two[:23]):
            with self.assertRaises(ValueError):
                self.rx.open(bad)
        self.assertEqual(self.rx.open(two), b'new epoch')
        three = self.tx.seal(b'three')
        with self.assertRaises(c.SecurityLimitError):
            self.rx.open(damage(three))
        with self.assertRaises(c.SecurityLimitError):
            self.rx.open(three)
        with self.assertRaises(c.SecurityLimitError):
            self.rx.seal(b'after closure')

    def test_nonce_reserved_and_send_poisoned_on_uncertain_failure(self):
        with patch.object(c, 'AESGCM') as provider:
            tx = c._Records(self.sid, bytes(48), bytes(48))
            provider.return_value.encrypt.side_effect = RuntimeError("uncertain")
            with self.assertRaisesRegex(RuntimeError, "uncertain"):
                tx.seal(b'data')
            with self.assertRaises(c.SecurityLimitError):
                tx.seal(b'other data')
            provider.return_value.encrypt.assert_called_once()
        self.assertFalse(hasattr(tx, "next_number"))
        self.assertFalse(hasattr(c, "Records"))

    def test_udp_transfer_through_rotation(self):
        sender, receiver = MLDSA65PrivateKey.generate(), MLDSA65PrivateKey.generate()
        payload = bytes(range(256)) * 5120
        accepted = []
        with t.udp() as server, t.udp() as client, ThreadPoolExecutor(max_workers=1) as pool:
            server.bind(('127.0.0.1', 0))
            task = pool.submit(t.receive, server, receiver, sender.public_key(), accepted.append, 15)
            digest = t.send(client, server.getsockname(), sender, receiver.public_key(), payload, 15)
            self.assertEqual(task.result(), digest)
        self.assertEqual(digest, hashlib.sha256(payload).digest())
        self.assertEqual(accepted, [payload])
