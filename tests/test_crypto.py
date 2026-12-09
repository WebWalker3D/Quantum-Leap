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
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA44PrivateKey, MLDSA65PrivateKey, MLDSA87PrivateKey,
)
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
                       dict(hello=self.offer.hello[:105] + bytes([255]) * 1184)):
            with self.assertRaises(ValueError):
                self.respond(**fields)
        with self.assertRaises(ValueError):
            self.respond(peer=self.b.public_key())
        new = c._ClientOffer(self.a, self.b.public_key(), self.sid, self.cookie, 1)
        self.assertNotEqual(new.hello[73:105], self.offer.hello[73:105])
        self.assertNotEqual(new.hello[105:], self.offer.hello[105:])
        self.assertNotEqual(self.respond().response[:1120], self.server.response[:1120])
        kem = MLKEM768PrivateKey.generate()
        shared, ct = kem.public_key().encapsulate()
        self.assertEqual(shared, kem.decapsulate(ct))
        self.assertNotEqual(shared, MLKEM768PrivateKey.generate().decapsulate(ct))

    def test_public_operations_reject_other_signature_suites_before_carrier_activity(self):
        for suite in (MLDSA44PrivateKey, MLDSA87PrivateKey):
            other = suite.generate()
            for identity, peer in ((other, self.b.public_key()), (self.a, other.public_key())):
                for operation in ("send", "receive"):
                    with self.subTest(suite=suite, identity=type(identity), operation=operation):
                        carrier = Mock()
                        with self.assertRaisesRegex(ValueError, "1952-byte public key"):
                            if operation == "send":
                                t.send(carrier, ("127.0.0.1", 12345), identity, peer, b"data")
                            else:
                                t.receive(carrier, identity, peer, self.fail)
                        self.assertEqual(carrier.mock_calls, [])

    def test_pin_export_provider_failure_retains_original_cause(self):
        peer = Mock(wraps=self.b.public_key())
        failure = ValueError("key export provider failed")
        peer.public_bytes_raw.side_effect = failure
        carrier = Mock()
        with self.assertRaises(t.SendError) as caught:
            t.send(carrier, ("127.0.0.1", 12345), self.a, peer, b"data")
        self.assertIsInstance(caught.exception.__cause__, c.ProviderError)
        self.assertIs(caught.exception.__cause__.__cause__, failure)
        with self.assertRaises(c.ProviderError) as caught:
            t.receive(carrier, self.a, peer, self.fail)
        self.assertIs(caught.exception.__cause__, failure)
        self.assertEqual(carrier.mock_calls, [])

    def test_local_signer_output_must_have_the_suite_signature_length(self):
        server = Mock(wraps=self.b)
        server.sign.return_value = bytes(3308)
        with self.assertRaisesRegex(c.ProviderError, "signature encoding"):
            self.respond(identity=server)
        client = Mock(wraps=self.a)
        client.sign.return_value = bytes(3310)
        offer = c._ClientOffer(client, self.b.public_key(), self.sid, self.cookie, 1)
        response = self.respond(hello=offer.hello).response
        with patch.object(c, "_auth_aead") as cipher:
            with self.assertRaisesRegex(c.ProviderError, "signature encoding"):
                offer.authenticate(response)
            cipher.assert_not_called()
        with self.assertRaisesRegex(RuntimeError, "spent"):
            offer.authenticate(response)
        client.sign.assert_called_once()

    def test_service_binding_grammar_and_mismatch_before_provider(self):
        for valid in ("9", "a._/-", "0" * 64):
            expected = hashlib.sha256(b"QLP5/service\0" + valid.encode()).digest()
            self.assertEqual(c.service_id(valid), expected)
        for bad in ("", ".a", "A", "a" * 65, "a\n", "a\0", "é", b"abc", None):
            with self.subTest(label=bad), self.assertRaises(ValueError):
                c.service_id(bad)
        service = c.service_id("example/v5")
        offer = c._ClientOffer(self.a, self.b.public_key(), self.sid, self.cookie, 1, service)
        self.assertEqual(offer.hello[41:73], service)
        with patch.object(c, "MLKEM768PublicKey") as provider:
            with self.assertRaises(ValueError):
                self.respond(hello=offer.hello)
            provider.from_public_bytes.assert_not_called()
        pending = self.respond(hello=offer.hello, service_id=service)
        changed = offer.hello[:41] + c.service_id(c.DEFAULT_SERVICE) + offer.hello[73:]
        other = self.respond(hello=changed)
        with self.assertRaises(InvalidSignature):
            offer.authenticate(other.response)
        auth, _ = offer.authenticate(pending.response)
        self.assertIsNotNone(pending.activate(auth, lambda: True))

    def test_local_verifier_error_preserves_cause_and_spends_context(self):
        for error in (ValueError("backend failure"), TimeoutError("provider timeout")):
            peer = Mock(wraps=self.b.public_key())
            peer.verify.side_effect = error
            offer = c._ClientOffer(self.a, peer, self.sid, self.cookie, 1)
            response = self.respond(hello=offer.hello).response
            charge = Mock()
            with self.assertRaises(c.ProviderError) as caught:
                offer.authenticate(response, before_verify=charge)
            self.assertIs(caught.exception.__cause__, error)
            with self.assertRaises(c.SecurityLimitError):
                offer.authenticate(response, before_verify=charge)
            peer.verify.assert_called_once()
            charge.assert_called_once()

    def test_invalid_kem_encoding_and_local_import_failure_are_distinct(self):
        # Each three-byte pair is two little-endian 12-bit coefficients.
        for x, y in ((3329, 0), (0, 3329)):
            bad_key = (x | y << 12).to_bytes(3, "little") + bytes(1181)
            with self.assertRaisesRegex(ValueError, "noncanonical"):
                self.respond(hello=self.offer.hello[:105] + bad_key)
        error = ValueError("backend refused a canonical key")
        with patch.object(c, "MLKEM768PublicKey") as provider:
            provider.from_public_bytes.side_effect = error
            with self.assertRaises(c.ProviderError) as caught:
                self.respond()
        self.assertIs(caught.exception.__cause__, error)

    def test_record_open_local_provider_failure_is_terminal(self):
        failure = ValueError("AES provider unavailable")
        with patch.object(c, "AESGCM") as provider:
            receiver = c._Records(self.sid, bytes(48), bytes(48))
            provider.return_value.decrypt.side_effect = failure
            packet = w.packet(w.RECORD, self.sid, bytes(24))
            with self.assertRaises(c.ProviderError) as caught:
                receiver.open(packet)
            self.assertIs(caught.exception.__cause__, failure)
            with self.assertRaises(c.SecurityLimitError):
                receiver.open(packet)
            provider.return_value.decrypt.assert_called_once()

    @unittest.skipUnless(hasattr(os, "fork"), "fork unavailable")
    def test_fork_inside_verification_never_releases_successor(self):
        peer = Mock(wraps=self.a.public_key())
        pending = self.respond(peer=peer)
        auth, _ = self.offer.authenticate(pending.response)
        original_pid = os.getpid()
        child = None

        def fork_after_verify(*args):
            nonlocal child
            self.a.public_key().verify(*args)
            child = os.fork()

        peer.verify.side_effect = fork_after_verify
        try:
            result = pending.activate(auth, lambda: True)
        except BaseException as exc:
            if os.getpid() != original_pid:
                os._exit(0 if isinstance(exc, RuntimeError) and "different process" in str(exc) else 1)
            raise
        if os.getpid() != original_pid:
            os._exit(2)
        self.assertEqual(os.waitpid(child, 0)[1], 0)
        self.assertIsNotNone(result.seal(b"parent"))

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
            failure = OSError("provider failed")
            provider.return_value.encrypt.side_effect = failure
            with self.assertRaises(c.ProviderError) as caught:
                self.offer.authenticate(self.server.response)
            self.assertIs(caught.exception.__cause__, failure)
            provider.return_value.encrypt.assert_called_once()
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
        path = Path(__file__).resolve().parents[1] / "docs/vectors/qlp5.txt"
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
        for seq in range(8193):
            record = tx.seal(b'QLP5 public vector')
            if seq in (0, 4094, 4095, 4096, 6142, 6143, 8192):
                self.assertEqual(record, v[f'record_{seq}'])
                self.assertEqual(rx.open(record), b'QLP5 public vector')

    def test_previous_material_and_exact_replay_window_edge(self):
        packets = {}
        for seq in range(8193):
            record = self.tx.seal(seq.to_bytes(8, "big"))
            if seq in (4094, 4095, 4096, 6142, 6143, 8192):
                packets[seq] = record
        for seq in (4096, 4094):
            self.assertEqual(self.rx.open(packets[seq]), seq.to_bytes(8, "big"))
            with self.assertRaises(ValueError):
                self.rx.open(packets[seq])
        with self.assertRaises(InvalidTag):
            self.rx.open(damage(packets[8192]))
        self.assertEqual(self.rx.open(packets[6142]), (6142).to_bytes(8, "big"))
        self.assertIsInstance(self.rx._Records__previous, c._Material)
        self.assertEqual(self.rx.open(packets[4095]), (4095).to_bytes(8, "big"))
        self.assertEqual(self.rx.open(packets[6143]), (6143).to_bytes(8, "big"))
        self.assertIsNone(self.rx._Records__previous)
        with self.assertRaises(ValueError):
            self.rx.open(damage(packets[4095]))
        self.assertEqual(self.rx._Records__failed, 1)
        self.assertEqual(self.rx.open(packets[8192]), (8192).to_bytes(8, "big"))

        # A fresh receiver never saw 4095. At distance 2048 the valid tag is
        # dropped before AEAD, even after a failed speculative successor tag.
        root = bytes(range(48))
        delayed = c._Records(self.sid, root[::-1], root)
        delayed.open(packets[4096])
        with self.assertRaises(InvalidTag):
            delayed.open(damage(packets[8192]))
        delayed.open(packets[6143])
        with self.assertRaises(ValueError):
            delayed.open(packets[4095])
        self.assertEqual(delayed._Records__failed, 1)

        across = c._Records(self.sid, root[::-1], root)
        across.open(packets[4096])
        for seq in [8192, 4095] + [6142] * 1021:
            with self.assertRaises(InvalidTag):
                across.open(damage(packets[seq]))
        across.open(packets[6142])
        with self.assertRaises(c.SecurityLimitError):
            across.open(damage(packets[4095]))
        with self.assertRaises(c.SecurityLimitError):
            across.open(packets[8192])

    def test_preconditions_epoch_rejection_and_exhaustion(self):
        with patch.object(c, 'LIMIT', 4097):
            for _ in range(4095):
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
            for seq in (8192, c.LIMIT - 1, c.LIMIT):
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
        for _ in range(4095):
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
        payload = bytes(range(256)) * 6800
        accepted = []
        with t.udp() as server, t.udp() as client, ThreadPoolExecutor(max_workers=1) as pool:
            server.bind(('127.0.0.1', 0))
            task = pool.submit(t.receive, server, receiver, sender.public_key(), accepted.append, 15)
            digest = t.send(client, server.getsockname(), sender, receiver.public_key(), payload, 15)
            self.assertEqual(task.result(), digest)
        self.assertEqual(digest, hashlib.sha256(payload).digest())
        self.assertEqual(accepted, [payload])
