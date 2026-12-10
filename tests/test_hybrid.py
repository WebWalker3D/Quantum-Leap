# SPDX-License-Identifier: CPAL-1.0
# Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.
"""Hybrid policy, provider, transcript, and live association regressions."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import socket
import struct
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import Mock, patch

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from quantum_leap import carriers, crypto as c, file_v7, session as s, transport as t, wire as w


def changed(raw, index):
    value = bytearray(raw)
    value[index] ^= 1
    return bytes(value)


class HybridTests(unittest.TestCase):
    def setUp(self):
        self.client = MLDSA65PrivateKey.generate()
        self.server = MLDSA65PrivateKey.generate()
        self.sid = bytes(range(16))
        self.cookie = bytes(range(40))

    def offer(self, **options):
        return c._ClientOffer(self.client, self.server.public_key(), self.sid,
                              self.cookie, 1, suite=2, **options)

    def respond(self, offer, **options):
        return c._PendingAuth(self.server, self.client.public_key(), self.sid,
                              offer.hello, self.cookie, 1, suite=2, **options)

    def records(self):
        offer = self.offer()
        pending = self.respond(offer)
        auth, waiting = offer.authenticate(pending.response)
        server = pending.activate(auth, lambda: True)
        return waiting.confirm(server.seal(t.ESTABLISHED)), server

    def test_full_handshake_is_single_use_and_suite_immutable(self):
        offer = self.offer()
        pending = self.respond(offer)
        self.assertEqual((len(offer.hello), len(pending.response)), (1321, 4509))
        auth, waiting = offer.authenticate(pending.response)
        self.assertEqual(len(auth), 3373)
        with self.assertRaises(RuntimeError):
            offer.authenticate(pending.response)
        server = pending.activate(auth, lambda: True)
        with self.assertRaises(RuntimeError):
            pending.activate(auth, lambda: True)
        client = waiting.confirm(server.seal(t.ESTABLISHED))
        for owner in (offer, pending, client, server):
            self.assertEqual(owner.suite, 2)
            with self.assertRaises(AttributeError):
                owner.suite = 1
        packet = client.seal(b"hybrid")
        self.assertEqual(packet[:6], b"QLP5\x05\x02")
        self.assertEqual(server.open(packet), b"hybrid")
        with self.assertRaises(ValueError):
            server.open(packet)

    def test_both_components_and_domains_change_derived_keys(self):
        kem, classical, salt = bytes(range(32)), bytes(reversed(range(32))), bytes(48)
        key = c.derive(kem + classical, salt, b"test", 48, 2)
        self.assertNotEqual(key, c.derive(bytes(32) + classical, salt, b"test", 48, 2))
        self.assertNotEqual(key, c.derive(kem + bytes(32), salt, b"test", 48, 2))
        self.assertNotEqual(key, c.derive(classical + kem, salt, b"test", 48, 2))
        self.assertNotEqual(key, c.derive(kem + classical, salt, b"test", 48, 1))

    def test_hybrid_fragments_have_exact_boundaries(self):
        for size, count, final in ((1321, 4, 121), (4509, 12, 109), (3373, 9, 173)):
            with self.subTest(size=size):
                body = bytes(i % 251 for i in range(size))
                fragments = w.fragments(body)
                self.assertEqual((len(fragments), len(fragments[-1]) - 1), (count, final))
                collector = w.Collector(size)
                for fragment in reversed(fragments):
                    assembled = collector.add(fragment)
                self.assertEqual(assembled, body)
                self.assertEqual(collector.add(fragments[0]), body)
                for invalid in (fragments[0][:-1], fragments[-1] + b"x", bytes([count]) + b"x"):
                    with self.assertRaises(ValueError):
                        collector.add(invalid)
                with self.assertRaises(ValueError):
                    collector.add(changed(fragments[0], 1))
                self.assertEqual(collector.add(fragments[0]), body)

    def test_cross_suite_packets_bundles_and_records_reject(self):
        client, server = self.records()
        a, b = client.seal(b"a"), client.seal(b"b")
        for packet in (a, w.bundle(self.sid, a, b, suite=2)):
            with self.assertRaises(ValueError):
                w.parse(packet, suite=1)
        legacy = bytearray(a)
        legacy[5] = 1
        with self.assertRaises(ValueError):
            server.open(bytes(legacy))
        with self.assertRaises(ValueError):
            w.bundle(self.sid, a, bytes(legacy), suite=2)
        bundle = w.bundle(self.sid, a, b, suite=2)
        self.assertEqual(w.bundle_members(self.sid, w.parse(bundle, 2)[2], 2), (a, b))
        mixed = bundle.replace(b, b[:5] + b"\x01" + b[6:])
        with self.assertRaises(ValueError):
            w.bundle_members(self.sid, w.parse(mixed, 2)[2], 2)
        # Structural rejection did not consume the independently authenticated child.
        self.assertEqual(server.open(a), b"a")

    def test_rewriting_suite_header_cannot_translate_traffic(self):
        client = c._Records(self.sid, bytes(48), bytes([1]) * 48, suite=2)
        server = c._Records(self.sid, bytes([1]) * 48, bytes(48), suite=1)
        raw = client.seal(b"cannot translate")
        with self.assertRaises(InvalidTag):
            server.open(raw[:5] + b"\x01" + raw[6:])

    def test_signature_checked_before_decapsulation_and_identity_proof(self):
        offer = self.offer()
        pending = self.respond(offer)
        for index in (0, 32, 1119, 1120, 1151, 1152, 4460):
            with self.subTest(index=index), patch.object(c._Owned, "_x_exchange") as ecdh:
                with self.assertRaises(InvalidSignature):
                    offer.authenticate(changed(pending.response, index))
                ecdh.assert_not_called()
        # A failed Finished must not spend the sole AUTH opportunity or sign.
        with patch.object(c._Owned, "_sign") as sign:
            with self.assertRaisesRegex(ValueError, "Finished"):
                offer.authenticate(changed(pending.response, -1))
            sign.assert_not_called()
        offer.authenticate(pending.response)

    def test_hello_response_and_auth_exact_lengths(self):
        offer = self.offer()
        pending = self.respond(offer)
        for value in (pending.response[:-1], pending.response + b"x", bytes(4477)):
            with self.assertRaises(ValueError):
                offer.authenticate(value)
        for value in (offer.hello[:-1], offer.hello + b"x", bytes(1289)):
            with self.assertRaises(ValueError):
                c._PendingAuth(self.server, self.client.public_key(), self.sid,
                               value, self.cookie, 1, suite=2)
        for value in (bytes(3372), bytes(3374)):
            with self.assertRaises(ValueError):
                pending.activate(value, lambda: True)

    def test_null_client_share_rejected_before_server_signature(self):
        for number in (0, 1, 2 ** 255 - 20, 2 ** 255 - 19, 2 ** 255 - 18):
            offer = self.offer()
            offer.hello = offer.hello[:-32] + number.to_bytes(32, "little")
            with self.subTest(number=number), patch.object(c._Owned, "_sign") as sign:
                with self.assertRaises(c.InvalidContribution):
                    self.respond(offer)
                sign.assert_not_called()

    def test_authenticated_null_server_share_spends_client_attempt(self):
        offer = self.offer()
        pending = self.respond(offer)
        core = pending.response[:1120] + bytes(32)
        t0 = c._transcript(self.sid, offer.hello, core, 2)
        signed = c.suite_prefix(2) + b"server signature\0" + t0 + c.pin(self.server.public_key())
        response = core + self.server.sign(signed) + bytes(48)
        with patch.object(c._Owned, "_sign") as sign:
            with self.assertRaises(c.InvalidContribution):
                offer.authenticate(response)
            sign.assert_not_called()
        with self.assertRaisesRegex(RuntimeError, "spent"):
            offer.authenticate(pending.response)

    def test_rfc7748_alternate_encodings_and_original_transcript_binding(self):
        private = X25519PrivateKey.from_private_bytes(bytes(range(32)))
        base = (9).to_bytes(32, "little")
        alternate = (2 ** 255 - 19 + 9).to_bytes(32, "little")
        high_bit = base[:-1] + bytes([base[-1] | 128])
        expected = private.exchange(X25519PublicKey.from_public_bytes(base))
        for encoded in (alternate, high_bit):
            self.assertEqual(private.exchange(X25519PublicKey.from_public_bytes(encoded)), expected)
            offer = self.offer()
            original = offer.hello[:-32] + base
            modified = offer.hello[:-32] + encoded
            self.assertNotEqual(c._transcript(self.sid, original, bytes(1152), 2),
                                c._transcript(self.sid, modified, bytes(1152), 2))

    def test_x25519_provider_failures_never_downgrade(self):
        problem = RuntimeError("provider stopped")
        owner = c._Owned()
        with self.assertRaises(c.ProviderError) as caught:
            owner._x_exchange(Mock(exchange=Mock(side_effect=problem)), bytes(32))
        self.assertIs(caught.exception.__cause__, problem)
        with self.assertRaises(c.SecurityLimitError):
            owner._check_owner()
        owner = c._Owned()
        with self.assertRaises(c.ProviderError):
            owner._x_exchange(Mock(exchange=Mock(return_value=bytes(31))), bytes(32))
        with self.assertRaises(c.SecurityLimitError):
            owner._check_owner()
        with patch.object(c, "X25519PrivateKey") as provider:
            provider.generate.side_effect = problem
            with self.assertRaises(c.ProviderError):
                self.offer()
            provider.generate.assert_called_once()

    def test_malformed_kem_provider_result_is_terminal_not_peer_noise(self):
        offer = self.offer()
        for malformed in (None, (), (bytes(32),), (bytes(32), bytes(1087)), (bytes(31), bytes(1088))):
            key = Mock(encapsulate=Mock(return_value=malformed))
            with self.subTest(result=type(malformed).__name__), patch.object(c, "MLKEM768PublicKey") as provider:
                provider.from_public_bytes.return_value = key
                with self.assertRaises(c.ProviderError) as caught:
                    self.respond(offer)
                self.assertIsInstance(caught.exception.__cause__, ValueError)

    def test_suite1_does_not_dispatch_x25519(self):
        with patch.object(c, "X25519PrivateKey") as provider:
            offer = c._ClientOffer(self.client, self.server.public_key(), self.sid, self.cookie, 1)
            pending = c._PendingAuth(self.server, self.client.public_key(), self.sid, offer.hello, self.cookie, 1)
            auth, waiting = offer.authenticate(pending.response)
            waiting.confirm(pending.activate(auth, lambda: True).seal(t.ESTABLISHED))
            provider.generate.assert_not_called()

    def test_terminal_provider_errors_drop_owned_key_references(self):
        cause = RuntimeError("signer stopped")
        signer = Mock(public_key=Mock(return_value=self.client.public_key()),
                      sign=Mock(side_effect=cause))
        offer = c._ClientOffer(signer, self.server.public_key(), self.sid, self.cookie, 1, suite=2)
        pending = self.respond(offer)
        with self.assertRaises(c.ProviderError):
            offer.authenticate(pending.response)
        self.assertIsNone(offer._ClientOffer__ephemeral)
        self.assertIsNone(offer._ClientOffer__x_ephemeral)
        client, _ = self.records()
        client._Records__tx.material.cipher = Mock(encrypt=Mock(side_effect=cause))
        with self.assertRaises(c.ProviderError):
            client.seal(b"uncertain encryption")
        self.assertIsNone(client._Records__tx)
        self.assertIsNone(client._Records__rx)
        self.assertIsNone(client._Records__speculative)
        self.assertIsNone(client._Records__previous)

    def test_low_order_failure_terminates_attempt_and_remembers_proof(self):
        budget = t._ProofBudget()
        pending = Mock(authenticate=Mock(side_effect=c.InvalidContribution("null key")))
        with self.assertRaises(t._FlightTimeout):
            budget.authenticate(pending, b"rejected flight")
        self.assertEqual(budget.rejected, {hashlib.sha384(b"rejected flight").digest()})

    def test_fresh_attempts_never_change_selected_suite(self):
        with t.udp() as sock, patch.object(t, "_handshake", side_effect=t._FlightTimeout) as handshake:
            with self.assertRaises(t.SendError):
                t.send(sock, ("127.0.0.1", 17000), self.client, self.server.public_key(), b"x", suite=2)
        self.assertEqual(handshake.call_count, 3)
        self.assertEqual([call.kwargs["suite"] for call in handshake.call_args_list], [2, 2, 2])
        self.assertEqual(len({id(call.args[6]) for call in handshake.call_args_list}), 1)
        self.assertEqual(len({call.args[7] for call in handshake.call_args_list}), 1)

    def test_native_carrier_parsers_bind_suite_in_both_ip_families(self):
        legacy = w.packet(w.PROBE, self.sid, bytes(40), 1)
        hybrid = w.packet(w.PROBE, self.sid, bytes(40), 2)
        for family in (socket.AF_INET, socket.AF_INET6):
            for protocol in (253, 254):
                for selected in (1, 2):
                    def ip_packet(payload):
                        if family == socket.AF_INET6:
                            return payload
                        return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0,
                                           0, 64, protocol, 0, socket.inet_aton("127.0.0.1"),
                                           socket.inet_aton("127.0.0.1")) + payload
                    source = ("::1", 0, 0, 0) if family == socket.AF_INET6 else ("127.0.0.1", 0)
                    expected, other = (hybrid, legacy) if selected == 2 else (legacy, hybrid)
                    kernel = Mock()
                    kernel.gettimeout.return_value = None
                    kernel.recvfrom.side_effect = [(ip_packet(other), source), (ip_packet(expected), source)]
                    with self.subTest(family=family, protocol=protocol, selected=selected), patch.object(carriers, "_open", return_value=kernel):
                        with carriers.raw_ip(protocol, family, suite=selected) as raw:
                            self.assertEqual(raw.suite, selected)
                            with self.assertRaises(AttributeError):
                                raw.suite = 3 - selected
                            self.assertEqual(raw.recvfrom(1201), (expected, source[:2]))
                            self.assertEqual(kernel.recvfrom.call_count, 2)

    def test_native_carrier_policy_mismatch_fails_before_network_or_crypto(self):
        kernel = Mock()
        with patch.object(carriers, "_open", return_value=kernel):
            with carriers.raw_ip(253, suite=2) as raw:
                with patch.object(c, "distinct_pins") as pins:
                    for operation in (s.connect,):
                        with self.assertRaisesRegex(ValueError, "raw carrier suite"):
                            operation(raw, ("127.0.0.1", 0), self.client, self.server.public_key(), suite=1)
                    with self.assertRaisesRegex(ValueError, "raw carrier suite"):
                        s.accept(raw, self.server, self.client.public_key(), suite=1)
                    pins.assert_not_called()
                kernel.sendto.assert_not_called()
                kernel.recvfrom.assert_not_called()

    def test_cookie_matches_suite2_formula_and_rejects_cross_suite(self):
        key, addr, issued = bytes(32), ("127.0.0.1", 17300), 1700000000
        stamp = issued.to_bytes(8, "big")
        message = (b"QLP5/suite2/cookie\0" + b"QLP5\x05\x02\x01" + self.sid
                   + b"\x01" + socket.inet_pton(socket.AF_INET, addr[0]) + struct.pack("!H", addr[1]) + stamp)
        expected = stamp + hmac.digest(key, message, "sha256")
        self.assertEqual(t.cookie(key, self.sid, addr, issued, 1, 2), expected)
        self.assertTrue(t.valid_cookie(key, self.sid, addr, expected, issued + 30, 1, 2))
        for suite in (1,):
            self.assertFalse(t.valid_cookie(key, self.sid, addr, expected, issued, 1, suite))
        self.assertFalse(t.valid_cookie(key, self.sid, addr, expected, issued + 31, 1, 2))
        self.assertFalse(t.valid_cookie(key, self.sid, (addr[0], addr[1] + 1), expected, issued, 1, 2))

    def test_suite_mismatch_drops_before_any_admission_work(self):
        for selected, incoming in ((1, 2), (2, 1)):
            table = t._Admission(self.server, self.client.public_key(), bytes(32), 1, time.monotonic(), suite=selected)
            raw = w.packet(w.PROBE, self.sid, bytes(40), incoming)
            packet = (('127.0.0.1', 17000), *w.parse(raw, incoming), raw)
            with patch.object(table.budgets, "spend") as budget, patch.object(t, "_reply") as reply:
                self.assertIsNone(table.packet(None, packet, time.monotonic(), time.monotonic() + 2))
                budget.assert_not_called()
                reply.assert_not_called()
            self.assertEqual(table.contexts, {})

    def test_admission_charges_work_before_x25519_provider(self):
        key, addr = bytes(32), ("127.0.0.1", 17000)
        now = time.monotonic()
        proof = t.cookie(key, self.sid, addr, time.time(), 1, 2)
        offer = c._ClientOffer(self.client, self.server.public_key(), self.sid, proof, 1, suite=2)
        table = t._Admission(self.server, self.client.public_key(), key, 1, now, suite=2)
        with patch.object(table.budgets, "spend", return_value=False) as budget, patch.object(c, "X25519PrivateKey") as provider:
            for fragment in w.fragments(offer.hello):
                table.init(None, addr, self.sid, proof + fragment, now, now + 10)
            budget.assert_called_once_with(1, addr[0], now)
            provider.generate.assert_not_called()

    def test_hybrid_exporter_binds_suite_and_consumes_base_owner(self):
        client, server = self.records()
        server.open(client.seal(s.OPEN))
        client.open(server.seal(s.READY))
        cl, sl = client.export_session(), server.export_session()
        for left, right, label in zip(cl, sl, (b"QLS6/data", b"QLS6/feedback")):
            raw = left.seal(label)
            self.assertEqual(w.parse(raw, 2)[1], s._lane_sid(self.sid, label, 2))
            self.assertNotEqual(w.parse(raw, 2)[1], s._lane_sid(self.sid, label, 1))
            self.assertEqual(right.open(raw), label)
        with self.assertRaises(c.SecurityLimitError):
            client.export_session()
        with self.assertRaises(c.SecurityLimitError):
            server.seal(b"no base reuse")
        self.assertNotEqual(w.parse(cl[0].seal(b"data"), 2)[1],
                            w.parse(cl[1].seal(b"feedback"), 2)[1])

    def test_unknown_suite_rejected_before_crypto_or_network(self):
        for suite in (True, False, 0, 3, 255, 1., "2", None):
            with self.subTest(suite=suite), patch.object(c, "MLKEM768PrivateKey") as provider:
                with self.assertRaises(ValueError):
                    c._ClientOffer(self.client, self.server.public_key(), self.sid, self.cookie, 1, suite=suite)
                provider.generate.assert_not_called()
                with self.assertRaises(ValueError):
                    s.connect(None, None, self.client, self.server.public_key(), suite=suite)

    def test_live_hybrid_message_bundle_transfer(self):
        data = bytes(range(251)) * 50
        delivered = []
        with t.udp() as receiver, t.udp() as sender, ThreadPoolExecutor() as pool:
            receiver.bind(("127.0.0.1", 0))
            future = pool.submit(t.receive, receiver, self.server, self.client.public_key(), delivered.append, 5, suite=2)
            digest = t.send(sender, receiver.getsockname(), self.client, self.server.public_key(), data, 5, suite=2)
            self.assertEqual(future.result(), digest)
        self.assertEqual(delivered, [data])

    def test_live_hybrid_session_and_authenticated_status(self):
        def receive(sock):
            with s.accept(sock, self.server, self.client.public_key(), 5, suite=2) as connection:
                self.assertEqual((connection.suite, connection.stats["suite"]), (2, 2))
                end = time.monotonic() + 5
                while time.monotonic() < end:
                    event = connection.poll(end)
                    if event is not None and event.kind == "Direct":
                        connection.queue_direct(event.data)
                    if event is not None and event.kind == "Closed":
                        return
                self.fail("no session close")
        with t.udp() as receiver, t.udp() as sender, ThreadPoolExecutor() as pool:
            receiver.bind(("127.0.0.1", 0))
            future = pool.submit(receive, receiver)
            with s.connect(sender, receiver.getsockname(), self.client, self.server.public_key(), 5, suite=2) as connection:
                self.assertEqual(connection.suite, 2)
                connection.queue_direct(b"hybrid session")
                end = time.monotonic() + 5
                echoed = False
                while time.monotonic() < end:
                    event = connection.poll(end)
                    if event is not None and event.kind == "Direct":
                        self.assertEqual(event.data, b"hybrid session")
                        echoed = True
                        connection.close()
                    if event is not None and event.kind == "Closed":
                        break
                self.assertTrue(echoed)
            future.result()

    def test_live_qlf7_hybrid_transfer_verifies_publication(self):
        data = bytes(range(251)) * 400
        with TemporaryDirectory() as directory, t.udp() as receiver, t.udp() as sender, ThreadPoolExecutor() as pool:
            root = Path(directory)
            source, output, state = (root / name for name in ("source", "output", "state"))
            source.write_bytes(data)
            receiver.bind(("127.0.0.1", 0))
            def receive():
                with file_v7.Store(output, state, self.server, self.client.public_key(), timeout=5) as store:
                    return file_v7.receive_file_on(receiver, self.server, self.client.public_key(), store, suite=2)
            result = pool.submit(receive)
            receipt = file_v7.send_file_on(sender, receiver.getsockname(), self.client,
                                           self.server.public_key(), source, timeout=5, suite=2)
            self.assertEqual(result.result().digest, receipt.digest)
            self.assertEqual(output.read_bytes(), data)
            self.assertEqual(receipt.digest, hashlib.sha256(data).digest())


if __name__ == "__main__":
    unittest.main()
