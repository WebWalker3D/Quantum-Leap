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
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier, Event
from types import SimpleNamespace
from unittest import TestCase, skipUnless
from unittest.mock import patch
import errno
import os
import stat
import subprocess
import sys

from quantum_leap import files


@skipUnless(files._SUPPORTED, "requires POSIX descriptor-relative filesystem operations")
class SafeFiles(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.output = self.directory / "output"

    def test_regular_reads_seed_permissions_bounds_and_empty(self):
        self.output.write_bytes(b"seed")
        self.output.chmod(0o600)
        self.assertEqual(files.read_regular(self.output, 4, True), b"seed")
        with self.assertRaises(ValueError):
            files.read_regular(self.output, 3)
        for mode in (0o640, 0o601, 0o620):
            self.output.chmod(mode)
            with self.assertRaises(PermissionError):
                files.read_regular(self.output, 4, True)
        self.assertEqual(files.read_regular(self.output, 4), b"seed")
        self.output.write_bytes(b"")
        self.assertEqual(files.read_regular(self.output, 0), b"")

    def test_seed_and_parent_owner(self):
        self.output.write_bytes(b"kept")
        metadata = SimpleNamespace(st_uid=12345, st_size=4, st_mode=stat.S_IFREG | 0o600)
        with patch.object(os, "fstat", return_value=metadata):
            for caller in (0, 12346):
                with self.subTest(caller=caller), patch.object(os, "geteuid", return_value=caller):
                    with self.assertRaises(PermissionError):
                        files.read_regular(self.output, 4, True)
            with patch.object(os, "geteuid", return_value=12345):
                self.assertEqual(files.read_regular(self.output, 4, True), b"kept")
            metadata.st_uid = 0
            for caller in (0, 12346):
                with self.subTest(caller=caller), patch.object(os, "geteuid", return_value=caller):
                    self.assertEqual(files.read_regular(self.output, 4, True), b"kept")
            metadata.st_uid = 12345
            metadata.st_mode = stat.S_IFDIR | 0o1777
            with self.assertRaises(PermissionError):
                files.write_new(self.directory / "other", b"")

    def test_public_pin_integrity_policy_is_separate_from_payload_reads(self):
        self.output.write_bytes(b"public pin")
        for mode in (0o644, 0o600, 0o444):
            self.output.chmod(mode)
            self.assertEqual(files.read_pin(self.output, 10), b"public pin")
        for mode in (0o664, 0o646, 0o622, 0o777):
            self.output.chmod(mode)
            with self.subTest(mode=mode), self.assertRaises(PermissionError):
                files.read_pin(self.output, 10)
            self.assertEqual(files.read_regular(self.output, 10), b"public pin")
        metadata = SimpleNamespace(st_uid=12345, st_size=10, st_mode=stat.S_IFREG | 0o644)
        with patch.object(os, "fstat", return_value=metadata):
            for caller in (0, 12346):
                with patch.object(os, "geteuid", return_value=caller), self.assertRaises(PermissionError):
                    files.read_pin(self.output, 10)
            with patch.object(os, "geteuid", return_value=12345):
                self.assertEqual(files.read_pin(self.output, 10), b"public pin")
            metadata.st_uid = 0
            with patch.object(os, "geteuid", return_value=12346):
                self.assertEqual(files.read_pin(self.output, 10), b"public pin")

    def test_raw_output_spelling_cannot_create_a_directory_named_file(self):
        for suffix in ("/", "/.", "/.."):
            path = str(self.directory / "absent") + suffix
            with self.subTest(path=path), self.assertRaises(ValueError):
                files.write_new(path, b"not published")
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_cli_preserves_raw_path_spelling_before_key_publication(self):
        from contextlib import redirect_stderr
        from io import StringIO
        from quantum_leap import cli
        for suffix in ("/", "/.", "/.."):
            private = str(self.directory / "private")
            public = str(self.directory / "public") + suffix
            with self.subTest(suffix=suffix), redirect_stderr(StringIO()):
                self.assertEqual(cli.main(["keygen", "--private", private, "--public", public]), 1)
            self.assertEqual(list(self.directory.iterdir()), [])

    def test_reads_inspect_open_descriptor_and_enforce_actual_read_bound(self):
        self.output.write_bytes(b"original")
        inspect_fd = os.fstat

        def inspect_and_replace(fd):
            info = inspect_fd(fd)
            self.output.rename(self.directory / "old")
            self.output.write_bytes(b"replacement")
            return info

        with patch.object(os, "fstat", side_effect=inspect_and_replace):
            self.assertEqual(files.read_regular(self.output, 8), b"original")
        # A growing file or procfs can have more readable bytes than st_size.
        info = SimpleNamespace(st_size=0, st_mode=stat.S_IFREG | 0o600)
        with patch.object(os, "fstat", return_value=info), self.assertRaises(ValueError):
            files.read_regular(self.output, 4)

    def test_reject_symlink_directory_device_and_fifo_without_waiting(self):
        self.output.symlink_to(self.directory)
        for path in (self.output, self.directory, "/dev/null"):
            with self.subTest(path=path), self.assertRaises(OSError):
                files.read_regular(path, 8)
        fifo = self.directory / "fifo"
        os.mkfifo(fifo)
        # A regression to blocking open must fail the test in bounded time.
        command = ("import sys; from quantum_leap.files import read_regular\n"
                   "try: read_regular(sys.argv[1], 32)\n"
                   "except OSError: sys.exit(0)\n"
                   "sys.exit(1)")
        subprocess.run([sys.executable, "-c", command, str(fifo)], check=True, timeout=5)

    def test_no_replacement_of_file_or_dangling_link(self):
        self.output.write_bytes(b"prior")
        with self.assertRaises(FileExistsError):
            files.write_new(self.output, b"new")
        self.assertEqual(self.output.read_bytes(), b"prior")
        self.output.unlink()
        target = self.directory / "absent"
        self.output.symlink_to(target)
        with self.assertRaises(FileExistsError):
            files.write_new(self.output, b"new")
        self.assertEqual(self.output.readlink(), target)
        self.assertFalse(target.exists())
        self.assertEqual(list(self.directory.iterdir()), [self.output])

    def test_trusted_parent_and_parent_symlink(self):
        self.directory.chmod(0o777)
        with self.assertRaises(PermissionError):
            files.write_new(self.output, b"x")
        self.directory.chmod(0o1777)
        files.write_new(self.output, b"x")
        self.assertEqual(self.output.read_bytes(), b"x")
        alias = self.directory / "alias"
        alias.symlink_to(self.directory)
        for dots in ("", "/.", "/./.", "//.//."):
            with self.subTest(dots=dots), self.assertRaises(OSError):
                files.write_new(str(alias) + dots + "/new", b"no")
        self.assertFalse((self.directory / "new").exists())

    def test_parent_dots_preserve_kernel_parent_traversal(self):
        nested = self.directory / "real" / "child"
        nested.mkdir(parents=True)
        alias = self.directory / "alias"
        alias.symlink_to(nested)
        files.write_new(str(alias) + "/../././new", b"written")
        self.assertEqual((nested.parent / "new").read_bytes(), b"written")
        self.assertFalse((self.directory / "new").exists())

    def test_private_staging_modes_and_complete_only_visibility(self):
        started, resume = Event(), Event()
        sync = os.fsync

        def inspect(fd):
            sync(fd)
            started.set()
            if not resume.wait(5):
                raise TimeoutError("writer did not resume")

        with patch.object(os, "fsync", side_effect=inspect), ThreadPoolExecutor(1) as pool:
            job = pool.submit(files.write_new, self.output, b"complete")
            try:
                self.assertTrue(started.wait(5))
                self.assertFalse(self.output.exists())
                stage, = self.directory.iterdir()
                self.assertEqual(stat.S_IMODE(stage.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE((stage / "data").stat().st_mode), 0o600)
            finally:
                resume.set()
            job.result(5)
        self.assertEqual(self.output.read_bytes(), b"complete")
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o600)
        pin = self.directory / "pin"
        files.write_new(pin, b"pin", 0o644)
        # A conventional creation under the test runner's umask gives the
        # expected public mode without modifying process-wide umask.
        comparison = self.directory / "comparison"
        fd = os.open(comparison, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        os.close(fd)
        self.assertEqual(stat.S_IMODE(pin.stat().st_mode), stat.S_IMODE(comparison.stat().st_mode))

    def test_concurrent_writers_publish_one_complete_winner(self):
        candidates = [bytes([i]) * 32768 for i in range(8)]
        start = Barrier(len(candidates))

        def compete(data):
            start.wait(5)
            try:
                files.write_new(self.output, data)
                return data
            except FileExistsError:
                return None

        with ThreadPoolExecutor(len(candidates)) as pool:
            winners = [result for result in pool.map(compete, candidates) if result is not None]
        self.assertEqual(winners, [self.output.read_bytes()])
        self.assertEqual(list(self.directory.iterdir()), [self.output])

    def test_failures_before_commit_leave_final_absent_and_cleanup_stage(self):
        for operation in ("write", "fsync", "link"):
            with self.subTest(operation=operation):
                with patch.object(os, operation, side_effect=OSError(errno.EIO, "injected")), self.assertRaises(OSError):
                    files.write_new(self.output, b"uncommitted")
                self.assertEqual(list(self.directory.iterdir()), [])

    def test_failure_after_competing_publication_cannot_remove_winner(self):
        def competing_writer(*args, **kwargs):
            self.output.write_bytes(b"other writer")
            raise FileExistsError(errno.EEXIST, "already committed")

        with patch.object(os, "link", side_effect=competing_writer), self.assertRaises(FileExistsError):
            files.write_new(self.output, b"uncommitted")
        self.assertEqual(self.output.read_bytes(), b"other writer")

    def test_directory_sync_failure_reports_uncertainty_and_preserves_visible_file(self):
        sync = os.fsync
        calls = []

        def fail_parent(fd):
            info = os.fstat(fd)
            if stat.S_ISREG(info.st_mode):
                calls.append("file")
                self.assertFalse(self.output.exists())
                return sync(fd)
            self.assertEqual(info.st_ino, self.directory.stat().st_ino)
            self.assertEqual(self.output.read_bytes(), b"visible")
            calls.append("directory")
            raise OSError(errno.EIO, "injected directory sync failure")

        with patch.object(os, "fsync", side_effect=fail_parent):
            with self.assertRaisesRegex(OSError, "publication visible; durability unconfirmed"):
                files.write_new(self.output, b"visible")
        self.assertEqual(calls, ["file", "directory"])
        self.assertEqual(list(self.directory.iterdir()), [self.output])
        with self.assertRaises(FileExistsError):
            files.write_new(self.output, b"second")
        self.assertEqual(self.output.read_bytes(), b"visible")

    def test_cleanup_failure_after_commit_preserves_acceptance(self):
        with patch.object(os, "unlink", side_effect=OSError(errno.EIO, "injected")):
            files.write_new(self.output, b"accepted")
        self.assertEqual(self.output.read_bytes(), b"accepted")

    def test_parent_descriptor_survives_rename(self):
        old = self.directory / "parent"
        moved = self.directory / "moved"
        old.mkdir()
        sync = os.fsync

        def move_parent(fd):
            sync(fd)
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                self.assertEqual(os.fstat(fd).st_ino, moved.stat().st_ino)
            else:
                old.rename(moved)
                old.mkdir()

        with patch.object(os, "fsync", side_effect=move_parent):
            files.write_new(old / "result", b"complete")
        self.assertEqual((moved / "result").read_bytes(), b"complete")
        self.assertEqual(list(old.iterdir()), [])
