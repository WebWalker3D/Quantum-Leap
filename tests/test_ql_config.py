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

"""Trust storage tests exercise actual files, permissions and concurrent writers."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import tempfile
import unittest

from quantum_leap.ql_config import Home, MAX_CONFIG, validate_alias


class ConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="qlcfg-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.home = Home(self.base / "local", create=True)
        self.other = Home(self.base / "peer", create=True)
        self.home.keygen()
        self.other.keygen()
        self.pin = self.other.identity().public_key().public_bytes_raw()

    def add(self, alias="peer", address="127.0.0.1", port=49400):
        return self.home.trust(alias, address, port, self.pin)

    def test_identity_is_reused_and_never_rotated(self):
        before = self.home.identity_seed()
        result = self.home.keygen()
        self.assertFalse(result["created"])
        self.assertEqual(self.home.identity_seed(), before)
        self.assertEqual((self.home.path / "identity.key").stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.home.path.stat().st_mode & 0o777, 0o700)

    def test_missing_public_export_repair_preserves_seed(self):
        before = self.home.identity_seed()
        (self.home.path / "identity.pub").unlink()
        self.assertFalse(self.home.keygen()["created"])
        self.assertEqual(self.home.identity_seed(), before)

    def test_interrupted_publication_recovers_only_proven_staging_link(self):
        before = self.home.identity_seed()
        for name in ("identity.key", "identity.pub"):
            stage = self.home.path / (".new-" + ("a" if name.endswith("key") else "b") * 32)
            os.link(self.home.path / name, stage)
        with self.assertRaises(PermissionError):
            self.home.identity()
        self.assertFalse(self.home.keygen()["created"])
        self.assertEqual(self.home.identity_seed(), before)
        self.assertEqual(list(self.home.path.glob(".new-*")), [])
        self.assertEqual((self.home.path / "identity.key").stat().st_nlink, 1)
        os.link(self.home.path / "identity.key", self.base / "outside-alias")
        with self.assertRaises(PermissionError):
            self.home.keygen()
        self.assertTrue((self.base / "outside-alias").exists())

    def test_corrupt_public_export_is_not_replaced(self):
        (self.home.path / "identity.pub").write_bytes(self.pin)
        with self.assertRaisesRegex(ValueError, "refusing replacement"):
            self.home.keygen()
        self.assertEqual((self.home.path / "identity.pub").read_bytes(), self.pin)

    def test_explicit_trust_idempotent_and_removal(self):
        peer = self.add()
        self.assertEqual(self.home.peer("peer"), peer)
        self.assertEqual(self.add(), peer)
        self.assertEqual(len(self.home.hosts()), 1)
        self.assertEqual(self.home.remove("peer"), peer)
        self.assertEqual(self.home.hosts(), [])

    def test_no_implicit_endpoint_or_pin_replacement(self):
        self.add()
        with self.assertRaises(FileExistsError):
            self.add(port=50000)
        third = Home(self.base / "third", create=True)
        third.keygen()
        with self.assertRaises(FileExistsError):
            self.home.trust("peer", "127.0.0.1", 49400, third.identity().public_key().public_bytes_raw())
        self.assertEqual(self.home.peer("peer").pin, self.pin)

    def test_wrong_fingerprint_and_self_identity_rejected(self):
        with self.assertRaisesRegex(ValueError, "fingerprint"):
            self.home.trust("peer", "127.0.0.1", 49400, self.pin, fingerprint="00" * 32)
        with self.assertRaisesRegex(ValueError, "distinct"):
            self.home.trust("self", "127.0.0.1", 49400, self.home.identity().public_key().public_bytes_raw())

    def test_unsafe_names_addresses_ports_and_pins_rejected(self):
        for alias in ("", "../evil", ".hidden", "a/b", "a:b", "white space", "x" * 65, "é"):
            with self.subTest(alias=alias), self.assertRaises(ValueError):
                validate_alias(alias)
        for address in ("example.com", "0.0.0.0", "::", "224.0.0.1", "fe80::1%lo",
                        "fe80::1", "::ffff:127.0.0.1", "0.1.2.3", "240.0.0.1"):
            with self.subTest(address=address), self.assertRaises(ValueError):
                self.add(address=address)
        for port in (0, -1, True, 65536):
            with self.subTest(port=port), self.assertRaises(ValueError):
                self.add(port=port)
        with self.assertRaises(ValueError):
            self.home.trust("peer", "127.0.0.1", 49400, b"short")

    def test_config_duplicate_fields_and_oversize_rejected(self):
        self.add()
        path = self.home.path / "hosts.json"
        path.write_text('{"version":1,"version":1,"revision":0,"hosts":{}}')
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.home.hosts()
        path.write_bytes(b"x" * (MAX_CONFIG + 1))
        with self.assertRaisesRegex(ValueError, "size limit"):
            self.home.hosts()

    def test_pin_digest_corruption_rejected(self):
        self.add()
        path = self.home.path / "hosts.json"
        config = json.loads(path.read_text())
        config["hosts"]["peer"]["fingerprint"] = "00" * 32
        path.write_text(json.dumps(config))
        with self.assertRaisesRegex(ValueError, "fingerprint"):
            self.home.hosts()

    def test_home_ancestor_symlink_and_runtime_symlink_rejected(self):
        (self.base / "link").symlink_to(self.home.path, target_is_directory=True)
        with self.assertRaises(OSError):
            Home(self.base / "link").validate()
        self.home.runtime.rmdir()
        self.home.runtime.symlink_to(self.other.runtime, target_is_directory=True)
        with self.assertRaises(OSError):
            self.home.validate()

    def test_private_modes_and_hardlinked_seed_rejected(self):
        self.home.path.chmod(0o755)
        with self.assertRaises(PermissionError):
            self.home.validate()
        self.home.path.chmod(0o700)
        path = self.home.path / "identity.key"
        path.chmod(0o644)
        with self.assertRaises(PermissionError):
            self.home.identity()
        path.chmod(0o600)
        os.link(path, self.base / "linked-seed")
        with self.assertRaises(PermissionError):
            self.home.identity()

    def test_concurrent_trust_updates_keep_every_host(self):
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(self.add, [f"peer{i}" for i in range(12)]))
        self.assertEqual(len(self.home.hosts()), 12)
        self.assertEqual(json.loads((self.home.path / "hosts.json").read_text())["revision"], 12)

    def test_socket_paths_separate_roles_and_bound_path_length(self):
        self.assertNotEqual(self.home.socket_path("peer"), self.home.socket_path("peer", "server"))
        self.assertNotEqual(self.home.socket_path("peer"), self.home.socket_path("Peer"))
        self.assertTrue(str(self.home.socket_path("peer")).startswith(str(self.home.runtime)))
        with self.assertRaisesRegex(ValueError, "too long"):
            Home(self.base / ("x" * 80)).socket_path("peer")

    def test_read_only_home_object_does_not_create_storage(self):
        absent = self.base / "absent"
        home = Home(absent)
        self.assertFalse(absent.exists())
        with self.assertRaises(FileNotFoundError):
            home.hosts()
        self.assertFalse(absent.exists())


if __name__ == "__main__":
    unittest.main()
