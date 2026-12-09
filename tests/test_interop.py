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

from contextlib import redirect_stderr
import importlib.util
from io import StringIO
import os
from pathlib import Path
import socket
import subprocess
import sys
import unittest
from unittest.mock import patch


# Installed-suite discovery imports the interop helper from the unpacked sdist.
script = Path(__file__).resolve().parents[1] / "tools" / "interop.py"
spec = importlib.util.spec_from_file_location("qlp_test_interop", script)
interop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(interop)


class InteropArguments(unittest.TestCase):
    def test_timeout_outside_tool_range_rejected_before_resource_setup(self):
        for value in ("0", "3601", "3000000"):
            with (self.subTest(value=value), patch.object(sys, "argv", ["interop.py", "--timeout", value]),
                  patch.object(interop.tempfile, "TemporaryDirectory") as tempdir,
                  patch.object(interop.subprocess, "Popen") as spawn,
                  patch.object(socket, "socket") as open_socket,
                  redirect_stderr(StringIO()) as stderr):
                with self.assertRaises(SystemExit) as result:
                    interop.main()
                self.assertEqual(result.exception.code, 2)
                self.assertIn("--timeout must be between 1 and 3600 seconds", stderr.getvalue())
                tempdir.assert_not_called()
                spawn.assert_not_called()
                open_socket.assert_not_called()

    def test_selected_payload_size_bounds_before_setup(self):
        from quantum_leap import objects, transport
        for mode, limit in (([], transport.MAX_MESSAGE), (["--object"], objects.MAX_OBJECT)):
            for value in (0, limit):
                with self.subTest(mode=mode, value=value):
                    args = interop.parse_args([*mode, "--size", str(value)])
                    self.assertEqual((args.size, args.object), (value, bool(mode)))
            for value in (-1, limit + 1):
                with (self.subTest(mode=mode, value=value),
                      patch.object(sys, "argv", ["interop.py", *mode, "--size", str(value)]),
                      patch.object(interop.tempfile, "TemporaryDirectory") as tempdir,
                      redirect_stderr(StringIO()) as stderr):
                    with self.assertRaises(SystemExit) as result:
                        interop.main()
                    self.assertEqual(result.exception.code, 2)
                    self.assertIn(f"--size must be between 0 and {limit} bytes", stderr.getvalue())
                    tempdir.assert_not_called()

    def test_object_fixture_exercises_all_four_shard_encodings(self):
        from quantum_leap import objects
        payload, basis = interop.fixture(4 * interop.SHARD + 17, True)
        pack = objects.encode(payload, basis, bytes.fromhex(interop.OPERATION))
        offset = 112
        for kind, extra in ((0, 65536), (1, 0), (3, 4), (2, 0), (0, 17)):
            self.assertEqual(pack[offset], kind)
            offset += 33 + extra
        self.assertEqual(offset, len(pack))
        self.assertEqual(offset, 65834)


RUST = Path(os.environ.get("QLP_TEST_RUST_BINARY", script.parents[1] / "target/debug/quantum-leap"))


@unittest.skipUnless(RUST.is_file(), "build the Rust binary for cross-language CLI tests")
class IPv6ObjectInterop(unittest.TestCase):
    def test_receive_publish_and_receipt_in_both_directions(self):
        for options, deadline in (([], 20), (["--literal"], 20), (["--wrong-basis"], 4)):
            with self.subTest(options=options):
                proc = subprocess.run([sys.executable, str(script), "--binary", str(RUST.resolve()),
                                       "--ipv6", "--object", "--size", "262161",
                                       "--timeout", str(deadline), *options],
                                      capture_output=True, text=True, timeout=2 * deadline + 20)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("python-to-rust", proc.stdout)
                self.assertIn("rust-to-python", proc.stdout)
