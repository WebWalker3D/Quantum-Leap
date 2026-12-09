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
from pathlib import Path
import socket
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
