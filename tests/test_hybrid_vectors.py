# SPDX-License-Identifier: CPAL-1.0
"""Runtime comparisons to provider-independent, deterministic suite-2 vectors."""
import unittest
import importlib.util
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519
from quantum_leap import crypto as c, session as s, transport as t
_spec = importlib.util.spec_from_file_location(
    "ql_hybrid_independent_vectors", Path(__file__).resolve().parents[1] / "tools/check_hybrid_vectors.py")
_reference = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_reference)
derive, load = _reference.derive, _reference.load


class _FixedIdentity:
    def __init__(self, key, message, signature):
        self.key, self.message, self.signature = key, message, signature

    def public_key(self):
        return self.key.public_key()

    def sign(self, message):
        if message != self.message:
            raise AssertionError("runtime signature transcript differs from independent fixture")
        return self.signature


class HybridVectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = derive(load())

    def test_full_frozen_handshake_and_both_lane_exports(self):
        v = self.v
        client_key = mldsa.MLDSA65PrivateKey.from_seed_bytes(v["client_seed"])
        server_key = mldsa.MLDSA65PrivateKey.from_seed_bytes(v["server_seed"])
        client = _FixedIdentity(client_key, v["client_input"], v["client_signature"])
        server = _FixedIdentity(server_key, v["server_input"], v["server_signature"])
        ephemeral = mlkem.MLKEM768PrivateKey.from_seed_bytes(v["ephemeral_seed"])
        with patch.object(c.MLKEM768PrivateKey, "generate", return_value=ephemeral), \
                patch.object(c.X25519PrivateKey, "generate", return_value=x25519.X25519PrivateKey.from_private_bytes(v["x25519_client_seed"])), \
                patch.object(c.os, "urandom", return_value=v["nonce_c"]):
            offer = c._ClientOffer(client, server.public_key(), v["sid"], v["cookie"], 1, v["service_id"], suite=2)
        self.assertEqual(offer.hello, v["ci"])

        class Encapsulation:
            def encapsulate(self):
                return v["shared_secret"], v["kem_ciphertext"]

        def import_kem(raw):
            self.assertEqual(raw, v["ephemeral_public"])
            return Encapsulation()

        with patch.object(c.MLKEM768PublicKey, "from_public_bytes", side_effect=import_kem), \
                patch.object(c.X25519PrivateKey, "generate", return_value=x25519.X25519PrivateKey.from_private_bytes(v["x25519_server_seed"])), \
                patch.object(c.os, "urandom", return_value=v["nonce_s"]):
            pending = c._PendingAuth(server, client.public_key(), v["sid"], offer.hello, v["cookie"], 1, v["service_id"], suite=2)
        self.assertEqual(pending.response, v["sh"])
        auth, waiting = offer.authenticate(v["sh"])
        self.assertEqual(auth, v["auth"])
        receiver = pending.activate(auth, lambda: True)
        sender = waiting.confirm(receiver.seal(t.ESTABLISHED))
        self.assertEqual(receiver.open(sender.seal(s.OPEN)), s.OPEN)
        self.assertEqual(sender.open(receiver.seal(s.READY)), s.READY)
        client_lanes, server_lanes = sender.export_session(), receiver.export_session()
        for index, lane in enumerate(("data", "feedback")):
            client_packet = client_lanes[index].seal(b"QLP5 suite2 public vector")
            server_packet = server_lanes[index].seal(b"QLP5 suite2 public vector")
            self.assertEqual(client_packet, v[f"client_lane_{lane}_record_0"])
            self.assertEqual(server_packet, v[f"server_lane_{lane}_record_0"])
            self.assertEqual(server_lanes[index].open(client_packet), b"QLP5 suite2 public vector")
            self.assertEqual(client_lanes[index].open(server_packet), b"QLP5 suite2 public vector")

    def test_cookie_and_epoch_records_match_independent_bytes(self):
        v = self.v
        actual = t.cookie(v["cookie_key"], v["sid"], ("127.0.0.1", 49371), 1800000000, 1, suite=2)
        self.assertEqual(actual, v["cookie"])
        receiver = c._Records(v["sid"], v["server_root_0"], v["client_root_0"], suite=2)
        for sequence in (0, 4094, 4095, 4096, 6142, 6143, 8192):
            packet = v[f"client_record_{sequence}"]
            self.assertEqual(receiver.open(packet), b"QLP5 suite2 public vector")
            with self.assertRaises(ValueError):
                receiver.open(packet)
        for epoch in range(3):
            for side in ("client", "server"):
                material = c.derive(v[f"{side}_root_{epoch}"], epoch.to_bytes(8, "big"), b"aead key and iv", 36, 2)
                self.assertEqual(material, v[f"{side}_material_{epoch}"])


if __name__ == "__main__":
    unittest.main()
