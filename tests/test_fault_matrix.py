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

from collections import Counter
from contextlib import redirect_stderr
from io import StringIO
import importlib.util
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from quantum_leap import cli


# The sdist ships the same relay exercised by the source-tree interoperability job.
MODULE = Path(__file__).resolve().parents[1] / "tools" / "fault_matrix.py"
spec = importlib.util.spec_from_file_location("qlp_test_relay", MODULE)
relay_tool = importlib.util.module_from_spec(spec)
with patch.object(sys, "path", [str(MODULE.parent), *sys.path]):
    spec.loader.exec_module(relay_tool)


class RelayArguments(unittest.TestCase):
    def test_latency_credit_rejected_before_setup(self):
        for value in ("0", "2049"):
            with (self.subTest(value=value), patch.object(sys, "argv", ["fault_matrix.py", "--latency-credit", value]),
                  patch.object(relay_tool.tempfile, "TemporaryDirectory") as tempdir, redirect_stderr(StringIO()) as stderr):
                with self.assertRaises(SystemExit) as result:
                    relay_tool.main()
                self.assertEqual(result.exception.code, 2)
                self.assertIn("--latency-credit must be between 1 and 2048", stderr.getvalue())
                tempdir.assert_not_called()

    def test_invalid_latency_timeout_rejected_before_child_or_socket_setup(self):
        for value in ("3600.01", "3000000", "nan", "inf", "-inf"):
            with (self.subTest(value=value),
                  patch.object(sys, "argv", ["fault_matrix.py", f"--latency-timeout={value}"]),
                  patch.object(relay_tool.subprocess, "Popen") as spawn,
                  patch.object(relay_tool.socket, "socket") as open_socket,
                  redirect_stderr(StringIO()) as stderr):
                with self.assertRaises(SystemExit) as result:
                    relay_tool.main()
                self.assertEqual(result.exception.code, 2)
                self.assertIn("--latency-timeout must be between", stderr.getvalue())
                spawn.assert_not_called()
                open_socket.assert_not_called()


class RelayEvidence(unittest.TestCase):
    def setUp(self):
        self.relay = relay_tool.Relay(("127.0.0.1", 1), 4, "latency")
        self.addCleanup(self.relay.client_side.close)
        self.addCleanup(self.relay.server_side.close)

    def forward_flights(self, last):
        for kind in range(1, last + 1):
            direction, prefix, lengths = relay_tool.FLIGHTS[kind]
            for index, length in enumerate(lengths):
                header = b"QLP5\x05\x01" + bytes([kind]) + bytes(16)
                body = bytes(prefix) + (bytes([index]) if kind >= 3 else b"") + bytes(length)
                self.relay.record_forwarded(direction, header + body, False)

    def check(self, scenario, stderr=""):
        relay_tool.check_wire_evidence(self.relay, scenario, "fixture", stderr)

    def test_latency_forwards_the_original_bundle_and_counts_its_two_records(self):
        prefix, sid = b"QLP5\x05\x01", bytes(16)
        children = [prefix + b"\x06" + sid + seq.to_bytes(8, "big") + bytes(16) for seq in (1, 2)]
        bundle = prefix + b"\x07" + sid + b"\x02" + b"".join(len(child).to_bytes(2, "big") + child for child in children)
        with self.assertRaisesRegex(RuntimeError, "invalid bundle extent"):
            self.relay.queue("c2s", bundle[:-1])
        self.assertFalse(self.relay.events)
        self.assertFalse(self.relay.data_transmissions)

        self.relay.queue("c2s", bundle)
        self.assertEqual([event[3] for event in self.relay.events], [bundle])
        self.assertEqual(self.relay.data_transmissions, Counter({1: 1, 2: 1}))
        self.assertFalse(self.relay.data_order)
        self.relay.record_forwarded("c2s", bundle, False)
        self.assertEqual(self.relay.data_order, [1, 2])
        self.assertEqual(self.relay.counts["forwarded-outer-bundle-datagrams"], 1)

        self.relay.events.clear()
        self.relay.scenario = "faults"
        self.relay.queue("c2s", bundle)
        self.assertCountEqual([event[3] for event in self.relay.events], children)

    def test_wrong_credentials_require_final_forwarded_fragment_and_stop_point(self):
        for scenario, last in (("wrong-service", 3), ("wrong-server-pin", 4), ("wrong-client-pin", 5)):
            with self.subTest(scenario=scenario):
                self.relay.forwarded_pieces.clear()
                self.relay.counts.clear()
                self.forward_flights(last)
                self.check(scenario)
                pieces = self.relay.forwarded_pieces[bytes(16)]
                piece = (last, len(relay_tool.FLIGHTS[last][2]) - 1)
                pieces.remove(piece)
                self.relay.forwarded_pieces[b"other SID"] = {piece}
                with self.assertRaisesRegex(RuntimeError, "incomplete forwarded handshake"):
                    self.check(scenario)
                pieces.add(piece)
                next_direction = "s2c" if last in (3, 5) else "c2s"
                self.relay.counts[f"{next_direction}-kind-{last + 1}"] += 1
                with self.assertRaisesRegex(RuntimeError, "unexpected"):
                    self.check(scenario)

    def test_receipt_loss_requires_real_suppressed_receipt(self):
        self.forward_flights(5)
        self.relay.data_order = list(range(4))
        self.relay.forwarded_control[0] = 1
        with self.assertRaisesRegex(RuntimeError, "receipt suppression"):
            self.check("receipt-loss")
        self.relay.observed["s2c", 6, 4] = self.relay.counts["dropped-receipts"] = 1
        self.check("receipt-loss")
        self.relay.forwarded_control[4] = 1
        with self.assertRaisesRegex(RuntimeError, "receipt suppression"):
            self.check("receipt-loss")

    def test_publication_conflict_requires_completed_data_and_specific_callback_error(self):
        self.forward_flights(5)
        self.relay.forwarded_control[0] = 1
        self.relay.data_order = [0, 1, 2, 3]
        with self.assertRaisesRegex(RuntimeError, "missing publication conflict"):
            self.check("publication-conflict", "deadline expired")
        marker = "output publication conflict: destination"
        self.check("publication-conflict", marker)
        self.relay.data_order.pop()
        with self.assertRaisesRegex(RuntimeError, "incomplete forwarded DATA"):
            self.check("publication-conflict", marker)

    def test_first_data_suppression_and_lossless_path_have_positive_witnesses(self):
        self.forward_flights(5)
        self.relay.forwarded_control[0] = 1
        with self.assertRaisesRegex(RuntimeError, "first-DATA suppression"):
            self.check("first-data-loss")
        self.relay.data_transmissions[0] = self.relay.counts["dropped-first-data"] = 1
        self.check("first-data-loss")
        self.relay.data_order = list(range(4))
        self.relay.data_transmissions = Counter(self.relay.data_order)
        self.relay.forwarded_control[4] = 1
        self.check("latency")
        self.relay.data_transmissions[0] += 1
        with self.assertRaisesRegex(RuntimeError, r"observed=5 \(4 unique\), forwarded=4 .*\(0, 2, 1\)"):
            self.check("latency")
        self.relay.data_transmissions[0] -= 1
        self.relay.data_order[2] = 3
        with self.assertRaisesRegex(RuntimeError, r"forwarded=4 \(3 unique\).*\(2, 1, 0\).*\(3, 1, 2\)"):
            self.check("latency")
        self.relay.data_order = list(range(4))
        self.relay.relay_ingress = [{"kernel_drop_packets": 1, "unread_queue_memory_bytes": 0}]
        with self.assertRaisesRegex(RuntimeError, "dropped or retained datagrams"):
            self.check("latency")
        self.relay.relay_ingress[0]["kernel_drop_packets"] = None
        self.check("latency")


class RelayGateIntegration(unittest.TestCase):
    def test_wrong_service_when_init_forwarding_disabled_fails_evidence_gate(self):
        # Both processes still return 1, and neither writes output. The live
        # gate must distinguish a blocked INIT from rejection of its service.
        schedule = relay_tool.Relay.schedule

        def omit_init(relay, direction, raw, delay, corrupted=False):
            if relay.envelope(raw)[0] != 3:
                schedule(relay, direction, raw, delay, corrupted)

        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            keys = [(directory / (name + ".seed"), directory / (name + ".pub"))
                    for name in ("server", "client", "stranger")]
            for seed, pin in keys:
                cli.keygen(seed, pin)
            command = [sys.executable, "-m", "quantum_leap"]
            with patch.object(relay_tool.Relay, "schedule", omit_init):
                with self.assertRaisesRegex(RuntimeError, "incomplete forwarded handshake through flight 3"):
                    relay_tool.run_case(command, command, keys, directory, "disabled-init", "wrong-service")
