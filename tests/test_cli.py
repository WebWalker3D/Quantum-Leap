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

import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import quantum_leap


ROOT = Path(__file__).resolve().parents[1]
RUST = Path(os.environ.get("QLP_TEST_RUST_BINARY", ROOT / "target/debug/quantum-leap"))


def environment():
    # The child may run in a temporary working directory. Use the same package
    # as the parent, including when the checker loaded the installed wheel.
    env = os.environ.copy()
    if sys.flags.optimize:
        env["PYTHONOPTIMIZE"] = str(sys.flags.optimize)
    package_parent = str(Path(quantum_leap.__file__).resolve().parents[1])
    env["PYTHONPATH"] = os.pathsep.join(filter(None, (package_parent, env.get("PYTHONPATH"))))
    return env


class CLIOutcomes(unittest.TestCase):
    def check_command(self, command):
        with TemporaryDirectory() as directory:
            def invoke(args, code):
                proc = subprocess.run([*command, *args], cwd=directory, env=environment(),
                                      capture_output=True, text=True, timeout=6)
                self.assertEqual(proc.returncode, code, f"{args!r}: {proc.stderr}")

            keys = ["--identity", "missing", "--peer", "missing"]
            send = ["send", "--host", "127.0.0.1", "--input", "absent", *keys]
            receive = ["receive", "--output", "out", *keys]
            raw = ["--carrier", "raw-ip", "--ip-protocol", "253"]
            for args in (["demo", "--service", "quantum-leap/object/v5"],
                         send + ["--port", "9", "--service", "quantum-leap/object/v5"],
                         receive + ["--port", "0", "--service", "quantum-leap/object/v5"],
                         ["send-object", *send[1:], "--port", "9", "--operation-id", "ab" * 15],
                         ["send-object", *send[1:], "--port", "9", "--operation-id", "x" * 32],
                         ["send-object", *send[1:], "--port", "9", "--service", "example/other"],
                         ["receive-object", *receive[1:], "--port", "0", "--literal"],
                         receive + ["--port", "0", "--credit", "0"],
                         receive + ["--port", "0", "--credit", "2049"],
                         send + raw + ["--local-ip", "::1"],
                         receive + ["--port", "0", "--bind", "::ffff:127.0.0.1"],
                         receive + ["--port", "0", "--bind", "fe80::1"],
                         ["demo", "--carrier", "raw-ip"], ["demo", "--ip-protocol", "254"],
                         ["demo", "--no-such-option"], ["demo", "--service", "NO"],
                         send, receive, send + raw + ["--port", "5"], receive + raw + ["--port", "0"],
                         send + ["--port", "1", "--local-ip", "127.0.0.1"],
                         send + raw + ["--local-ip", "0.0.0.9"],
                         receive + ["--port", "5", "--bind", "0.0.0.0"],
                         receive + ["--port", "5", "--bind", "localhost"],
                         send + ["--port", "65536"], send + ["--port", "0"],
                         receive + ["--port", "-1"], receive + ["--port", "hello"],
                         receive + ["--port", "2_5"], receive + ["--port", "１"],
                         receive + ["--port", "5", "--timeout", "2_0"],
                         send + ["--port", "5", "--timeout", "nan"],
                         send + ["--port", "5", "--timeout", "inf"],
                         send + ["--port", "5", "--timeout", "-1"]):
                with self.subTest(command=command, args=args):
                    invoke(args, 2)
            object_id = "55" * 16
            failure = subprocess.run([*command, "send-object", *send[1:], "--port", "9",
                                      "--operation-id", object_id], cwd=directory, env=environment(),
                                     capture_output=True, text=True, timeout=6)
            self.assertEqual(failure.returncode, 1)
            self.assertIn(object_id, failure.stderr)
            self.assertEqual(failure.stdout, "")
            invoke(["export-public", "--private", "missing", "--public", "pin"], 1)
            invoke(receive + ["--port", "0"], 1)
            root = Path(directory)
            (root / "nested").mkdir()
            (root / "link").symlink_to(root / "nested")
            for parent in ("link", "link/.", "link/./."):
                invoke(["keygen", "--private", parent + "/seed", "--public", parent + "/pin"], 1)
                self.assertEqual(list((root / "nested").iterdir()), [])
            for suffix in ("/", "/.", "/.."):
                invoke(["keygen", "--private", "seed", "--public", "missing" + suffix], 1)
                self.assertFalse((root / "seed").exists())
            invoke(["keygen", "--private", "./seed", "--public", "nested/././pin"], 0)
            self.assertEqual((root / "seed").stat().st_size, 32)
            self.assertEqual((root / "nested/pin").stat().st_size, 1952)
            invoke(["keygen", "--private", "peer-seed", "--public", "peer-pin"], 0)
            invoke(["send", "--port", "1", "--host", "127.0.0.1", "--input", "absent",
                    "--identity", "seed", "--peer", "peer-pin"], 1)

    def test_python_cli_arguments_and_publication(self):
        self.check_command([sys.executable, "-m", "quantum_leap"])

    def check_large_file_cleanup(self, outcome):
        from contextlib import ExitStack, redirect_stderr, redirect_stdout
        from hashlib import sha256
        from io import StringIO
        import socket
        from unittest.mock import patch
        from quantum_leap import cli, file_transfer as ft

        class CloseFault:
            def __init__(self):
                self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

            def __getattr__(self, name):
                return getattr(self.socket, name)

            def __enter__(self):
                return self

            def __exit__(self, *_):
                self.close()

            def close(self):
                self.socket.close()
                raise OSError("injected socket cleanup failure")

        with TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("local", "peer"):
                cli.keygen(root / (name + ".seed"), root / (name + ".pub"))
            source = root / "source"
            source.write_bytes(b"file")
            operation = bytes.fromhex("42" * 16)
            receipt = ft.FileReceipt(operation, sha256(b"file").digest(), 4)
            for verb in ("send-file", "receive-file"):
                for cleanup in ("socket", "file"):
                    with self.subTest(verb=verb, cleanup=cleanup, outcome=outcome), ExitStack() as stack:
                        args = [verb, "--identity", str(root / "local.seed"), "--peer", str(root / "peer.pub"),
                                "--port", "9" if verb == "send-file" else "0"]
                        if verb == "send-file":
                            args += ["--host", "127.0.0.1", "--input", str(source)]
                            resource, action = ft.PreparedSource, "send_file_on"
                        else:
                            args += ["--output", str(root / "out"), "--state-dir", str(root / "state")]
                            resource, action = ft.Store, "receive_file_on"
                        if cleanup == "socket":
                            def fault_socket(*_, suite=1):
                                self.assertEqual(suite, 1)
                                return CloseFault()
                            stack.enter_context(patch.object(cli, "open_carrier", side_effect=fault_socket))
                        else:
                            close = resource.close

                            def fail_close(instance):
                                close(instance)
                                raise OSError("injected file cleanup failure")

                            stack.enter_context(patch.object(resource, "close", fail_close))
                        error = ft.FileTransferError(operation, 0, "unconfirmed", OSError("original transfer error"))
                        stack.enter_context(patch.object(ft, action, return_value=receipt,
                                                        side_effect=error if outcome == "unconfirmed" else None))
                        stdout, stderr = StringIO(), StringIO()
                        with redirect_stdout(stdout), redirect_stderr(stderr):
                            code = cli.main(args)
                        self.assertEqual(code, 3 if outcome == "unconfirmed" else 0, stderr.getvalue())
                        if outcome == "unconfirmed":
                            self.assertIn("original transfer error", stderr.getvalue())
                            self.assertIn(operation.hex(), stderr.getvalue())
                        else:
                            self.assertIn("SHA-256 " + receipt.digest.hex(), stdout.getvalue())

    def test_large_file_cleanup_preserves_verified_success(self):
        self.check_large_file_cleanup("success")

    def test_large_file_cleanup_preserves_original_uncertainty(self):
        self.check_large_file_cleanup("unconfirmed")

    @unittest.skipUnless(RUST.is_file(), "cross-language CLI regression requires a built Rust binary")
    def test_rust_cli_arguments_and_publication(self):
        self.check_command([str(RUST.resolve())])

    @unittest.skipUnless(RUST.is_file(), "requires the Rust CLI executable")
    def test_rust_receivers_reject_self_pin_before_readiness(self):
        with TemporaryDirectory() as directory:
            binary = str(RUST.resolve())
            subprocess.run([binary, "keygen", "--private", "seed", "--public", "pin"],
                           cwd=directory, capture_output=True, check=True, timeout=6)
            for verb in ("receive", "receive-object"):
                with self.subTest(verb=verb):
                    output = Path(directory, verb + ".out")
                    proc = subprocess.run([binary, verb, "--identity", "seed", "--peer", "pin",
                                           "--bind", "::1", "--port", "0", "--output", str(output)],
                                          cwd=directory, capture_output=True, timeout=6)
                    self.assertEqual(proc.returncode, 1, proc.stderr)
                    self.assertIn(b"local and peer pins must differ", proc.stderr)
                    self.assertFalse(output.exists())
                    self.assertEqual(proc.stdout, b"")

    def check_output_fd(self, fd):
        absent = [sys.executable, "-m", "quantum_leap", "export-public",
                  "--private", "absent", "--public", "new-pin"]
        typed = [sys.executable, "-c", """
from unittest.mock import patch
from quantum_leap import cli
from quantum_leap.transport import SendError
with patch.object(cli, 'demo', side_effect=SendError('unconfirmed', None, None, OSError('fixture'))):
    raise SystemExit(cli.main(['demo']))
"""]
        no_sink = [sys.executable, "-c", """
from unittest.mock import patch
from quantum_leap import cli
with patch.object(cli.os, 'dup2', side_effect=OSError('redirection unavailable')):
    raise SystemExit(cli.main(['demo', '--service', 'INVALID']))
"""]
        command = [sys.executable, "-m", "quantum_leap"]
        with TemporaryDirectory() as directory:
            for cmd, expected in ((absent, 1), (typed, 3), (no_sink, 2),
                                  (command + ["demo", "--service", "INVALID"], 2),
                                  (command + ["demo", "--nonsense"], 2),
                                  (command + ["demo", "--carrier", "unknown"], 2)):
                with self.subTest(cmd=cmd, expected=expected):
                    proc = subprocess.run(cmd, cwd=directory, env=environment(), stderr=fd, timeout=6)
                    self.assertEqual(proc.returncode, expected)

            for args in (["--version"], ["--help"], ["send", "--help"], ["demo"]):
                with self.subTest(args=args):
                    proc = subprocess.run(command + args, cwd=directory, env=environment(),
                                          stdout=fd, stderr=subprocess.PIPE, timeout=10)
                    self.assertEqual(proc.returncode, 0, proc.stderr)

            # Exercise real keys, file reads and a UDP bind. The sentinel makes
            # reaching the receive loop a different outcome from readiness failure.
            from quantum_leap import cli
            root = Path(directory)
            for name in ("server", "client"):
                cli.keygen(root / (name + ".seed"), root / (name + ".pub"))
            readiness = [sys.executable, "-c", """
from unittest.mock import patch
from quantum_leap import cli
with patch.object(cli.t, 'receive', side_effect=SystemExit(91)):
    raise SystemExit(cli.main(['receive', '--identity', 'server.seed', '--peer', 'client.pub',
                               '--output', 'out', '--port', '0']))
"""]
            proc = subprocess.run(readiness, cwd=directory, env=environment(),
                                  stdout=fd, stderr=subprocess.PIPE, timeout=6)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertIn(b"could not report receiver readiness", proc.stderr)
            self.assertFalse((root / "out").exists())

    def test_diagnostics_with_closed_pipe_preserve_exit_through_shutdown(self):
        reader, writer = os.pipe()
        os.close(reader)
        with os.fdopen(writer, "wb") as stream:
            self.check_output_fd(stream.fileno())

    @unittest.skipUnless(Path("/dev/full").exists(), "requires /dev/full")
    def test_full_diagnostic_device_preserves_exit_through_shutdown(self):
        with open("/dev/full", "wb", buffering=0) as stream:
            self.check_output_fd(stream.fileno())
