# SPDX-License-Identifier: CPAL-1.0
"""Local suite policy cannot be weakened by configuration ambiguity or old IPC."""
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from quantum_leap import ql_agent, ql_cli, ql_control
from quantum_leap.ql_config import Home


class HybridPolicyTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="ql-suite-policy-")
        self.addCleanup(temporary.cleanup)
        self.home = Home(Path(temporary.name) / "local", create=True)
        other = Home(Path(temporary.name) / "remote", create=True)
        self.home.keygen()
        other.keygen()
        self.pin = other.identity().public_key().public_bytes_raw()

    def trust(self, suite=2):
        return self.home.trust("remote", "127.0.0.1", 49400, self.pin, suite=suite)

    def test_cli_defaults_new_peers_to_hybrid_with_explicit_legacy_option(self):
        arguments = ["trust", "add", "remote", "--address", "127.0.0.1", "--public", "pin.pub"]
        self.assertEqual(ql_cli.parser().parse_args(arguments).suite, 2)
        self.assertEqual(ql_cli.parser().parse_args(arguments + ["--suite", "1"]).suite, 1)

    def test_legacy_record_is_preserved_without_implicit_upgrade(self):
        self.trust(1)
        path = self.home.path / "hosts.json"
        config = json.loads(path.read_text())
        del config["hosts"]["remote"]["suite"]
        path.write_text(json.dumps(config))
        before = path.read_bytes()
        self.assertEqual(self.home.peer("remote").suite, 1)
        self.assertEqual(self.trust(1).suite, 1)
        self.assertEqual(path.read_bytes(), before)
        with self.assertRaises(FileExistsError):
            self.trust(2)
        self.assertEqual(path.read_bytes(), before)

    def test_suite_is_strict_and_may_only_change_by_explicit_trust_edit(self):
        for bad in (0, 3, True, 2.0, "2", None):
            with self.subTest(suite=bad), self.assertRaises(ValueError):
                self.trust(bad)
        self.assertEqual(self.trust(2).public_dict()["suite"], 2)
        with self.assertRaises(FileExistsError):
            self.trust(1)
        self.home.remove("remote")
        self.assertEqual(self.trust(1).suite, 1)

    def test_hybrid_policy_rejects_old_wrong_or_unconfirmed_agent(self):
        host = self.trust(2)
        for state in ({"connected": True},
                      {"configured_suite": 1, "established_suite": 1},
                      {"configured_suite": 2, "established_suite": None},
                      {"configured_suite": 2, "established_suite": 1},
                      {"configured_suite": 2, "established_suite": 2.0}):
            with self.subTest(state=state), self.assertRaises(ql_control.ToolError):
                ql_control.require_suite(state, host)
        good = {"configured_suite": 2, "established_suite": 2}
        self.assertIs(ql_control.require_suite(good, host), good)

    def test_configured_suite_change_revokes_live_agent(self):
        host = self.trust(1)
        owner = ql_agent._Agent.__new__(ql_agent._Agent)
        owner.home, owner.alias, owner.host, owner.revoked = self.home, "remote", host, False
        owner._trust()
        self.home.remove("remote")
        self.trust(2)
        with self.assertRaises(ql_control.ToolError):
            owner._trust()
        self.assertTrue(owner.revoked)

    def test_wrong_suite_connection_is_released_before_agent_activation(self):
        owner = ql_agent._Agent.__new__(ql_agent._Agent)
        owner.host = self.trust(2)
        released = []
        connection = SimpleNamespace(suite=1, release=lambda: released.append(True))
        with self.assertRaises(ql_control.ToolError):
            owner._set_connection(connection)
        self.assertEqual(released, [True])
        self.assertFalse(hasattr(owner, "connection"))

    def test_ping_never_dispatches_through_a_stale_legacy_agent(self):
        self.trust(2)
        args = SimpleNamespace(command="ping", host="remote", timeout=1, incoming=False)
        with patch.object(ql_control, "rpc", return_value={"connected": True, "state": "connected"}) as rpc:
            with self.assertRaises(ql_control.ToolError):
                ql_cli._execute(args, self.home)
        self.assertEqual(rpc.call_count, 1)
        self.assertEqual(rpc.call_args.args[2], "status")

    def test_status_reports_stale_legacy_agent_as_suite_mismatch(self):
        host = self.trust(2)
        with patch.object(ql_control, "rpc", return_value={"connected": True, "state": "connected"}):
            row, = ql_cli._statuses(self.home, [host], 1)
        self.assertEqual(row["state"], "suite_mismatch")
        self.assertEqual(row["suite"], 2)
        self.assertTrue(all(not connection["connected"] for connection in row["connections"]))
        self.assertTrue(all("established_suite" not in connection for connection in row["connections"]))


if __name__ == "__main__":
    unittest.main()
