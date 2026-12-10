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

"""Real installed-style operator commands against isolated host configurations."""
from contextlib import contextmanager
import errno
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile
import time
import unittest

import quantum_leap
from quantum_leap import __version__
from quantum_leap.ql_config import Home


class CommandTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="qlcli-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.alice = self.base / "alice"
        self.bob = self.base / "bob"
        self.root = self.base / "export"
        self.root.mkdir(mode=0o700)
        self.env = os.environ.copy()
        self.env["PYTHONPATH"] = str(Path(quantum_leap.__file__).resolve().parent.parent)
        self.env["PYTHONDONTWRITEBYTECODE"] = "1"
        self.command = [sys.executable, "-m", "quantum_leap.ql_cli"]
        self.run_cli(self.alice, "keygen")
        self.run_cli(self.bob, "keygen")

    def run_cli(self, home, *args, expected=0, timeout=25):
        result = subprocess.run([*self.command, "--home", str(home), "--json", *map(str, args)],
                                cwd=self.base, env=self.env, text=True, capture_output=True, timeout=timeout)
        self.assertEqual(result.returncode, expected, msg=f"{args}: {result.stdout}\n{result.stderr}")
        stream = result.stdout if expected == 0 else result.stderr
        try:
            value = json.loads(stream)
        except (ValueError, TypeError):
            self.fail(f"non-JSON command result: {result.stdout!r} {result.stderr!r}")
        self.assertEqual(value["ok"], expected == 0)
        return value

    @contextmanager
    def serving(self, *, address="127.0.0.1", writable=True):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM):
                pass
        except OSError as exc:
            if exc.errno in (errno.EPERM, errno.EACCES, errno.EAFNOSUPPORT):
                self.skipTest(f"Unix-domain IPC unavailable on this runner: {exc}")
            raise
        self.run_cli(self.bob, "trust", "add", "alice", "--address", address,
                     "--port", "49400", "--public", self.alice / "identity.pub")
        errors = tempfile.TemporaryFile()
        command = [*self.command, "--home", str(self.bob), "serve", "--peer", "alice",
                   "--bind", address, "--port", "0", "--root", str(self.root), "--timeout", "5"]
        if writable:
            command.append("--allow-write")
        process = subprocess.Popen(command, cwd=self.base, env=self.env, text=True,
                                   stdout=subprocess.PIPE, stderr=errors)
        try:
            readable, _, _ = select.select([process.stdout], [], [], 10)
            if not readable:
                self.fail("QLServe did not publish readiness")
            line = process.stdout.readline()
            if not line:
                errors.seek(0)
                self.fail("QLServe exited before readiness: " + errors.read().decode())
            ready = json.loads(line)
            self.assertTrue(ready["ready"], ready)
            self.run_cli(self.alice, "trust", "add", "bob", "--address", address,
                         "--port", ready["port"], "--public", self.bob / "identity.pub")
            yield process
        finally:
            # Ask only this test's private agent to stop; never target a PID from
            # untrusted status data or interfere with another user's session.
            try:
                subprocess.run([*self.command, "--home", str(self.alice), "disconnect", "--all", "--timeout", "2"],
                               cwd=self.base, env=self.env, capture_output=True, timeout=5)
            except subprocess.TimeoutExpired:
                pass
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            process.stdout.close()
            errors.close()

    def test_keygen_export_trust_and_doctor(self):
        first = self.run_cli(self.alice, "keygen", "--export-public", self.base / "alice.pub")
        self.assertFalse(first["created"])
        seed = (self.alice / "identity.key").read_bytes()
        self.run_cli(self.alice, "keygen", "--export-public", self.base / "alice.pub", expected=1)
        self.assertEqual(seed, (self.alice / "identity.key").read_bytes())
        trusted = self.run_cli(self.alice, "trust", "add", "bob", "--address", "127.0.0.1",
                               "--public", self.bob / "identity.pub")
        self.assertTrue(trusted["trusted"])
        doctor = self.run_cli(self.alice, "doctor")
        self.assertTrue(doctor["healthy"])
        self.assertFalse(doctor["network_checked"])
        self.assertNotIn(seed.hex(), json.dumps(doctor))
        self.assertEqual(self.run_cli(self.alice, "status")["hosts"][0]["state"], "disconnected")
        self.assertFalse(self.run_cli(self.alice, "trust", "remove", "bob")["trusted"])
        self.assertEqual(self.run_cli(self.alice, "trust", "list")["hosts"], [])

    def test_two_machine_commands_push_pull_resume_and_disconnect(self):
        payload = os.urandom(65553)
        source = self.base / "source.bin"
        source.write_bytes(payload)
        with self.serving():
            before = self.run_cli(self.bob, "status", "alice")
            self.assertEqual(before["hosts"][0]["state"], "listening")
            connected = self.run_cli(self.alice, "connect", "bob", "--timeout", "5")
            self.assertTrue(connected["connected"])
            self.assertEqual(connected["peer_bulk_profiles"], ["qlf7", "qlf6", "qlf5"])
            self.assertEqual(self.run_cli(self.alice, "status", "bob")["hosts"][0]["state"], "connected")
            incoming = self.run_cli(self.bob, "status", "alice")["hosts"][0]
            self.assertEqual(incoming["state"], "connected")
            self.assertTrue(any(row["role"] == "inbound" for row in incoming["connections"]))
            self.run_cli(self.alice, "ping", "bob", "--timeout", "3")
            self.run_cli(self.bob, "ping", "alice", "--incoming", "--timeout", "3")
            pushed = self.run_cli(self.alice, "cp", source, "bob:received.bin", "--timeout", "5")
            self.assertEqual(pushed["profile"], "qlf7")
            self.assertEqual(pushed["verified_shards"], 2)
            self.assertEqual(len(pushed["merkle_root"]), 64)
            self.assertEqual(pushed["sha256"], hashlib.sha256(payload).hexdigest())
            self.assertEqual((self.root / "received.bin").read_bytes(), payload)
            repeated = self.run_cli(self.alice, "cp", source, "bob:received.bin", "--timeout", "5")
            self.assertEqual(repeated["resumed_from"], len(payload))
            self.assertEqual(repeated["resumed_bytes"], len(payload))
            self.assertEqual(repeated["encoded_bytes"], 0)
            pulled = self.run_cli(self.alice, "cp", "bob:received.bin", self.base / "pulled.bin", "--timeout", "5")
            self.assertEqual(pulled["sha256"], pushed["sha256"])
            self.assertEqual(pulled["profile"], "qlf7")
            self.assertEqual(pulled["merkle_root"], pushed["merkle_root"])
            self.assertEqual((self.base / "pulled.bin").read_bytes(), payload)
            legacy = self.run_cli(self.alice, "cp", source, "bob:legacy.bin", "--protocol", "5", "--timeout", "5")
            self.assertEqual(legacy["profile"], "qlf5")
            self.assertEqual((self.root / "legacy.bin").read_bytes(), payload)
            self.run_cli(self.alice, "cp", source, "bob:../escape.bin", expected=1)
            self.assertFalse((self.base / "escape.bin").exists())
            # A local publication conflict must cancel its prepared remote job,
            # permitting the next real copy on the same persistent connection.
            conflict = self.base / "conflict.bin"
            conflict.write_bytes(b"keep me")
            self.run_cli(self.alice, "cp", "bob:received.bin", conflict, "--timeout", "5", expected=1)
            self.assertEqual(conflict.read_bytes(), b"keep me")
            self.run_cli(self.alice, "cp", "bob:received.bin", self.base / "after-error.bin", "--timeout", "5")
            self.run_cli(self.bob, "disconnect", "alice", "--timeout", "3")
            self.assertEqual(self.run_cli(self.bob, "status", "alice")["hosts"][0]["state"], "listening")
            self.run_cli(self.alice, "connect", "bob", "--timeout", "5")
            self.run_cli(self.alice, "disconnect", "bob", "--timeout", "3")
            after = self.run_cli(self.alice, "status", "bob")["hosts"][0]
            self.assertEqual(after["state"], "disconnected")
            self.assertTrue(after["trusted"])

    def test_read_only_server_allows_pull_but_rejects_push(self):
        (self.root / "public.bin").write_bytes(b"allowed read")
        source = self.base / "source.bin"
        source.write_bytes(b"do not publish")
        with self.serving(writable=False):
            self.run_cli(self.alice, "cp", source, "bob:denied.bin", "--timeout", "3", expected=1)
            self.assertFalse((self.root / "denied.bin").exists())
            self.run_cli(self.alice, "cp", "bob:public.bin", self.base / "download.bin", "--timeout", "3")
            self.assertEqual((self.base / "download.bin").read_bytes(), b"allowed read")

    def test_ipv6_copy_and_disconnect_all(self):
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as probe:
                probe.bind(("::1", 0))
        except OSError as exc:
            self.skipTest(f"IPv6 loopback unavailable: {exc}")
        source = self.base / "six.bin"
        source.write_bytes(os.urandom(1025))
        with self.serving(address="::1"):
            copied = self.run_cli(self.alice, "cp", source, "bob:six.bin", "--timeout", "5")
            self.assertEqual(copied["profile"], "qlf7")
            self.assertEqual((self.root / "six.bin").read_bytes(), source.read_bytes())
            self.run_cli(self.alice, "disconnect", "--all")
            self.assertEqual(self.run_cli(self.alice, "status")["hosts"][0]["state"], "disconnected")

    def test_explicit_command_and_path_errors(self):
        self.run_cli(self.alice, "cp", "one", "two", expected=1)
        self.run_cli(self.alice, "cp", "alice:one", "bob:two", expected=1)
        self.run_cli(self.alice, "disconnect", expected=1)
        self.run_cli(self.alice, "disconnect", "bob", "--all", expected=1)
        self.run_cli(self.alice, "connect", "unknown", expected=1)
        self.run_cli(self.alice, "serve", "--peer", "bob", "--bind", "0.0.0.0", "--root", self.root, expected=1)
        missing = self.base / "never-created"
        self.assertEqual(self.run_cli(missing, "status")["state"], "uninitialized")
        self.assertFalse(missing.exists())

    def test_module_and_alias_help_and_version(self):
        commands = ("cp", "status", "connect", "disconnect", "keygen", "trust", "serve", "ping", "doctor")
        for name in commands:
            code = "from quantum_leap.ql_cli import " + name + "_main; raise SystemExit(" + name + "_main())"
            result = subprocess.run([sys.executable, "-c", code, "--version"], cwd=self.base, env=self.env,
                                    text=True, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(__version__, result.stdout)
        result = subprocess.run([sys.executable, "-m", "quantum_leap", "tools", "--help"], cwd=self.base,
                                env=self.env, text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("connect", result.stdout)
        self.assertNotIn("qlhttp", result.stdout.lower())


if __name__ == "__main__":
    unittest.main()
