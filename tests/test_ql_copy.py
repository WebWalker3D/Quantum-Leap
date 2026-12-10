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

from hashlib import sha256
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import socket
import stat
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from quantum_leap import file_transfer as ft, files, ql_copy as q, transport


class CopyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = MLDSA65PrivateKey.from_seed_bytes(bytes(range(32)))
        cls.server = MLDSA65PrivateKey.from_seed_bytes(bytes(range(32, 64)))

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = self.base / "export"
        self.root.mkdir(mode=0o700)
        self.source = self.base / "source"
        self.output = self.base / "download"

    def prepared(self, data=b"streamed file data", path="remote", **options):
        self.source.write_bytes(data)
        prepared = q.prepare_push(self.source, self.client, self.server.public_key(), path,
                                  timeout=10, **options)
        self.addCleanup(prepared.close)
        return prepared

    def job(self, request, **options):
        args = dict(root=self.root, peer_alias="client", identity_seed=self.server.private_bytes_raw(),
                    peer_pin=self.client.public_key().public_bytes_raw(), bind_host="127.0.0.1",
                    peer_ip="127.0.0.1", request=request, allow_write=True,
                    maximum=32 * 1024 * 1024, timeout=10)
        args.update(options)
        job = q.ServerJob(**args).start()
        self.addCleanup(job.close)
        return job

    def event(self, job, kind, timeout=12):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            result = job.poll()
            if result is not None:
                self.assertEqual(result["type"], kind, result)
                return result
            time.sleep(.005)
        self.fail(f"job did not return {kind}: {job.status()}")

    def push(self, prepared, **options):
        job = self.job(prepared.request, **options)
        ready = self.event(job, "ready")
        receipt = q.run_transfer("push", self.source, ready, self.client, self.server.public_key(),
                                 "127.0.0.1", source=prepared.source, timeout=10)
        result = self.event(job, "result")
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["receipt"]["digest"], receipt.digest.hex())
        return receipt

    @contextmanager
    def cleanup_faults(self):
        """Fail only close operations, after actually releasing the resource."""
        failures = {"socket": 0, "directory": 0, "source": 0, "store": 0, "export": 0}
        udp, close_fd = transport.udp, os.close

        class CloseFaultSocket:
            def __init__(self, sock):
                self.sock = sock

            def __getattr__(self, name):
                return getattr(self.sock, name)

            def __enter__(self):
                return self

            def close(self):
                self.sock.close()
                failures["socket"] += 1
                raise OSError("injected socket cleanup failure")

        def close_directory(fd):
            directory = stat.S_ISDIR(os.fstat(fd).st_mode)
            close_fd(fd)
            if directory:
                failures["directory"] += 1
                raise OSError("injected directory cleanup failure")

        def close_owner(original, label):
            def broken(owner):
                failures[label] += 1
                original(owner)
                raise OSError(f"injected {label} cleanup failure")
            return broken

        with ExitStack() as stack:
            stack.enter_context(patch.object(transport, "udp", side_effect=lambda *a, **kw: CloseFaultSocket(udp(*a, **kw))))
            stack.enter_context(patch.object(os, "close", side_effect=close_directory))
            for cls, label in ((ft.PreparedSource, "source"), (ft.Store, "store"), (q.ExportRoot, "export")):
                stack.enter_context(patch.object(cls, "close", close_owner(cls.close, label)))
            yield failures

    def test_manifest_json_strict_and_operation_bound_to_destination(self):
        first = self.prepared(path="one")
        second = self.prepared(path="two")
        third = self.prepared(path="one")
        self.assertEqual(q.manifest_from_json(q.manifest_to_json(first.source.manifest)), first.source.manifest)
        self.assertNotEqual(first.source.manifest.operation_id, second.source.manifest.operation_id)
        self.assertEqual(first.source.manifest.operation_id, third.source.manifest.operation_id)
        raw = q.manifest_to_json(first.source.manifest)
        for bad in ({**raw, "extra": 1}, {**raw, "size": True}, {**raw, "digest": "AA" * 32},
                    {**raw, "operation_id": "0" * 31}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                q.manifest_from_json(bad)

    def test_export_rejects_traversal_internal_names_and_all_symlinks(self):
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "secret").write_bytes(b"outside")
        (self.root / "link").symlink_to(outside, target_is_directory=True)
        (self.root / "file-link").symlink_to(outside / "secret")
        with q.ExportRoot(self.root) as export:
            for name in ("/outside", "../outside", "a/../outside", "./x", "a//b", "x/",
                         ".qlcp-state/x", "a/.ql-secret", "x\0y", "x" * 241,
                         "line\nname", "escape\x1bname", "del\x7fname", "next\x85line"):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    with export.anchor(name):
                        self.fail("unsafe path accepted")
            with self.assertRaises(OSError):
                with export.anchor("link/secret"):
                    pass
            with export.anchor("file-link") as anchored, self.assertRaises(OSError):
                ft.prepare_source(anchored, self.server, self.client.public_key())
        parent_link = self.base / "root-link"
        parent_link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            q.ExportRoot(parent_link)

    def test_anchored_publication_survives_parent_rename_without_reopening(self):
        parent = self.root / "nested"
        parent.mkdir()
        outside = self.base / "outside"
        outside.mkdir()
        with q.ExportRoot(self.root) as export, export.anchor("nested/output") as output:
            parent.rename(self.root / "moved")
            parent.symlink_to(outside, target_is_directory=True)
            files.write_new(output, b"anchored")
            self.assertEqual(files.read_regular(output, 8), b"anchored")
        self.assertEqual((self.root / "moved/output").read_bytes(), b"anchored")
        self.assertFalse((outside / "output").exists())

    def test_push_pull_and_committed_stage_hardlink_round_trip(self):
        data = b"persistent copy\0" * 10000
        prepared = self.prepared(data)
        self.assertEqual(self.push(prepared).digest, sha256(data).digest())
        self.assertEqual((self.root / "remote").read_bytes(), data)
        self.assertEqual(os.stat(self.root / "remote").st_nlink, 2)
        job = self.job({"direction": "pull", "path": "remote", "timeout": 10})
        ready = self.event(job, "ready")
        receipt = q.run_transfer("pull", self.output, ready, self.client, self.server.public_key(),
                                 "127.0.0.1", timeout=10)
        self.assertTrue(self.event(job, "result")["ok"])
        self.assertEqual(receipt.digest, sha256(data).digest())
        self.assertEqual(self.output.read_bytes(), data)

    def test_large_file_resume_uses_durable_segment_after_worker_restart(self):
        data = b"a" * ft.SEGMENT_SIZE + b"tail" * 10000
        prepared = self.prepared(data)
        with q.ExportRoot(self.root) as export, export.anchor("remote") as output:
            with q._state_path(output, "client") as state:
                with ft.Store(output, state, self.server, self.client.public_key(),
                              expected_manifest=prepared.source.manifest) as store:
                    store.prepare(ft.Request(prepared.source.manifest, ft.BEGIN).encode()).commit()
                    store.prepare(prepared.source.segment(0).encode()).commit()
                    self.assertEqual(store.offset, ft.SEGMENT_SIZE)
                    # Simulate bytes written before a crash without a new checkpoint.
                    os.pwrite(store._stage_fd, b"unconfirmed-tail", store.offset)
                    os.fsync(store._stage_fd)
        self.assertFalse((self.root / "remote").exists())
        receipt = self.push(prepared)
        self.assertEqual(receipt.resumed_from, ft.SEGMENT_SIZE)
        self.assertEqual((self.root / "remote").read_bytes(), data)
        self.assertEqual(self.push(prepared).resumed_from, len(data))

    def test_source_hash_reads_are_bounded(self):
        self.source.write_bytes(b"x" * (ft.SEGMENT_SIZE + 20))
        read = os.pread
        lengths = []

        def bounded(fd, count, offset):
            lengths.append(count)
            return read(fd, count, offset)

        with patch.object(ft.os, "pread", side_effect=bounded):
            with q.prepare_push(self.source, self.client, self.server.public_key(), "large"):
                pass
        self.assertGreater(len(lengths), 1)
        self.assertLessEqual(max(lengths), 1024 * 1024)

    def test_pull_quota_checks_the_actual_opened_source_before_hashing(self):
        (self.root / "remote").write_bytes(b"small")
        replacement = self.root / "replacement"
        replacement.write_bytes(b"larger replacement" * 100)
        prepare = ft.prepare_source
        swapped = []

        def swap_before_preparation(path, *args, **kwargs):
            if isinstance(path, files.AnchoredPath) and path.leaf == b"remote":
                os.replace(replacement, self.root / "remote")
                swapped.append(True)
            return prepare(path, *args, **kwargs)

        with patch.object(ft, "prepare_source", side_effect=swap_before_preparation), patch.object(ft, "_hash_at") as hashing:
            result = self.event(self.job({"direction": "pull", "path": "remote"}, maximum=10), "result")
        self.assertEqual(swapped, [True])
        self.assertFalse(result["ok"])
        self.assertIn("maximum", result["error"])
        hashing.assert_not_called()

    def test_private_home_and_both_ancestry_directions_are_excluded(self):
        home = self.base / "private-home"
        home.mkdir(mode=0o700)
        child = home / "export"
        child.mkdir()
        for root in (home, self.base, child):
            with self.subTest(root=root), self.assertRaisesRegex(PermissionError, "separate export"):
                q.ExportRoot(root, protected_home=home)
        sibling = self.base / "private-home-export"
        sibling.mkdir()
        with q.ExportRoot(sibling, protected_home=home) as export:
            self.assertIsNotNone(export.fd)
        (home / "identity.key").write_bytes(self.server.private_bytes_raw())
        result = self.event(self.job({"direction": "pull", "path": "private-home/identity.key"},
                                     root=self.base, protected_home=home), "result")
        self.assertFalse(result["ok"])
        self.assertIn("private QL home", result["error"])
        self.assertEqual(result["outcome"], "not-sent")

    def test_manifest_binding_rejects_first_unapproved_begin(self):
        prepared = self.prepared()
        approved = prepared.source.manifest
        wrong = ft.Manifest(bytes(16), approved.size, approved.digest)
        with ft.Store(self.output, self.base / "state", self.server, self.client.public_key(),
                      expected_manifest=approved) as store:
            plan = store.prepare(ft.Request(wrong, ft.BEGIN).encode())
            self.assertEqual(ft.Response.decode(plan.response).state, ft.REJECTED)
            plan.commit()
            self.assertIsNone(store.manifest)
            self.assertFalse((self.base / "state/checkpoint").exists())

    def test_ready_manifest_cannot_replace_prepared_push(self):
        prepared = self.prepared()
        ready = {"port": 9999, "token": "00" * 32,
                 "manifest": q.manifest_to_json(ft.Manifest(bytes(16), 0, ft.EMPTY_HASH))}
        with self.assertRaisesRegex(ValueError, "manifest"):
            q.run_transfer("push", self.source, ready, self.client, self.server.public_key(),
                           "127.0.0.1", source=prepared.source)

    def test_existing_output_and_symlink_are_never_replaced(self):
        prepared = self.prepared()
        for symlink in (False, True):
            output = self.root / "remote"
            if symlink:
                output.unlink()
                output.symlink_to(self.source)
            else:
                output.write_bytes(b"keep")
            result = self.event(self.job(prepared.request), "result")
            self.assertFalse(result["ok"])
            self.assertEqual(output.is_symlink(), symlink)
            self.assertEqual(output.read_bytes(), self.source.read_bytes() if symlink else b"keep")

    def test_external_hardlink_cannot_be_exported(self):
        self.source.write_bytes(b"private outside export")
        os.link(self.source, self.root / "alias")
        result = self.event(self.job({"direction": "pull", "path": "alias"}), "result")
        self.assertFalse(result["ok"])
        self.assertEqual(result["outcome"], "not-sent")

    def test_internal_state_symlink_and_unprotected_directory_rejected(self):
        prepared = self.prepared()
        outside = self.base / "state"
        outside.mkdir(mode=0o700)
        (self.root / ".qlcp-state").symlink_to(outside, target_is_directory=True)
        self.assertFalse(self.event(self.job(prepared.request), "result")["ok"])
        self.assertEqual(list(outside.iterdir()), [])
        (self.root / ".qlcp-state").unlink()
        (self.root / ".qlcp-state").mkdir(mode=0o755)
        self.assertFalse(self.event(self.job(prepared.request), "result")["ok"])

    def test_duplicate_rendezvous_after_lost_ack_during_receiver_wait(self):
        prepared = self.prepared()
        job = self.job(prepared.request)
        ready = self.event(job, "ready")
        address = ("127.0.0.1", ready["port"])
        token = bytes.fromhex(ready["token"])
        with transport.udp() as sock:
            sock.bind(("127.0.0.1", 0))
            sock.connect(address)
            sock.settimeout(2)
            sock.sendto(b"QLR6" + token, address)
            self.assertEqual(sock.recvfrom(40)[0], b"QLA6" + token)  # discarded first ACK
            time.sleep(.03)
            sock.sendto(b"QLR6" + token, address)
            self.assertEqual(sock.recvfrom(40)[0], b"QLA6" + token)
            gate = q._JobSocket(sock, "127.0.0.1", peer=address)
            ft.send_file_on(gate, address, self.client, self.server.public_key(), prepared.source)
        self.assertTrue(self.event(job, "result")["ok"])

    def test_rendezvous_rejects_wrong_control_peer_ip(self):
        prepared = self.prepared()
        job = self.job(prepared.request, peer_ip="127.0.0.2")
        ready = self.event(job, "ready")
        with transport.udp() as sock:
            sock.bind(("127.0.0.1", 0))
            sock.settimeout(.15)
            sock.sendto(b"QLR6" + bytes.fromhex(ready["token"]), ("127.0.0.1", ready["port"]))
            with self.assertRaises(TimeoutError):
                sock.recvfrom(40)
        job.close()
        self.assertFalse(self.event(job, "result")["ok"])
        self.assertFalse((self.root / "remote").exists())

    def test_cancel_ready_worker_is_bounded_and_preserves_unpublished_state(self):
        prepared = self.prepared()
        job = self.job(prepared.request)
        self.event(job, "ready")
        start = time.monotonic()
        job.close()
        self.assertLess(time.monotonic() - start, .75)
        self.assertFalse(self.event(job, "result")["ok"])
        self.assertEqual(job.status()["state"], "cancelled")
        self.assertFalse((self.root / "remote").exists())

    def test_server_policy_and_fixed_port_do_not_silently_fallback(self):
        prepared = self.prepared()
        for options in ({"allow_write": False}, {"maximum": 0}, {"timeout": float("inf")},
                        {"transfer_timeout": True}, {"data_port": 65536}):
            with self.subTest(options=options), self.assertRaises((ValueError, PermissionError)):
                self.job(prepared.request, **options)
        with transport.udp() as sock:
            sock.bind(("127.0.0.1", 0))
            result = self.event(self.job(prepared.request, data_port=sock.getsockname()[1]), "result")
            self.assertFalse(result["ok"])
            self.assertEqual(result["outcome"], "not-sent")

    def test_progress_failure_cannot_undo_authenticated_commit(self):
        def broken_progress(offset):
            raise RuntimeError("diagnostic sink failed")

        prepared = self.prepared(b"already confirmed")
        job = self.job(prepared.request)
        ready = self.event(job, "ready")
        receipt = q.run_transfer("push", self.source, ready, self.client, self.server.public_key(),
                                 "127.0.0.1", source=prepared.source, progress=broken_progress)
        self.assertEqual(receipt.digest, sha256(b"already confirmed").digest())
        self.assertTrue(self.event(job, "result")["ok"])
        job = self.job({"direction": "pull", "path": "remote", "timeout": 10})
        ready = self.event(job, "ready")
        received = q.run_transfer("pull", self.output, ready, self.client, self.server.public_key(),
                                  "127.0.0.1", timeout=10, progress=broken_progress)
        self.assertEqual(received.digest, receipt.digest)
        self.assertTrue(self.event(job, "result")["ok"])

    def test_real_transfers_preserve_receipts_through_all_cleanup_failures(self):
        self.source.write_bytes(b"durably published despite cleanup")
        with self.cleanup_faults() as failures:
            with q.prepare_push(self.source, self.client, self.server.public_key(), "remote", timeout=10) as prepared:
                sent = self.push(prepared)
            job = self.job({"direction": "pull", "path": "remote", "timeout": 10})
            ready = self.event(job, "ready")
            received = q.run_transfer("pull", self.output, ready, self.client, self.server.public_key(),
                                      "127.0.0.1", timeout=10)
            result = self.event(job, "result")
            self.assertTrue(result["ok"], result)
            self.assertEqual(received.digest, sent.digest)
        self.assertEqual(self.output.read_bytes(), self.source.read_bytes())
        for kind, count in failures.items():
            self.assertGreater(count, 0, kind)

    def test_precommit_error_survives_source_socket_and_directory_cleanup(self):
        self.source.write_bytes(b"not yet committed")
        decode = ft.Response.decode

        def reject_response(raw):
            if threading.current_thread().name != "qlcp-bulk":
                raise ValueError("original receipt validation failure")
            return decode(raw)

        with self.cleanup_faults(), patch.object(ft.Response, "decode", side_effect=reject_response):
            with self.assertRaises(ft.FileTransferError) as caught:
                with q.prepare_push(self.source, self.client, self.server.public_key(), "remote", timeout=10) as prepared:
                    job = self.job(prepared.request)
                    ready = self.event(job, "ready")
                    q.run_transfer("push", self.source, ready, self.client, self.server.public_key(),
                                   "127.0.0.1", source=prepared.source, timeout=10)
            self.assertIsInstance(caught.exception.cause, ValueError)
            self.assertEqual(str(caught.exception.cause), "original receipt validation failure")
            self.assertEqual(caught.exception.offset, 0)
            job.close()
            self.event(job, "result")
        self.assertFalse((self.root / "remote").exists())

    def test_cleanup_wrapper_preserves_required_fsync_errors(self):
        prepared = self.prepared()
        with q._transfer_resource(ft.Store(self.output, self.base / "state", self.server,
                                           self.client.public_key(), expected_manifest=prepared.source.manifest)) as store:
            plan = store.prepare(ft.Request(prepared.source.manifest, ft.BEGIN).encode())
            with patch.object(ft.os, "fsync", side_effect=OSError("required fsync failed")):
                with self.assertRaisesRegex(OSError, "required fsync failed"):
                    plan.commit()
        self.assertFalse(self.output.exists())

    def test_malformed_network_endpoints_are_discarded_before_rendezvous(self):
        token = bytes(32)

        class Packets:
            family, type, proto = socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP

            def __init__(self, prefix):
                self.packets = [(prefix + token, ("127.0.0.1", 0)),
                                (prefix + token, ("127.0.0.1", 1234, 0, 2)),
                                (prefix + token, ("127.0.0.1", 1234))]
                self.sent = []

            def gettimeout(self):
                return 1

            def settimeout(self, timeout):
                pass

            def recvfrom(self, size):
                return self.packets.pop(0)

            def sendto(self, data, addr):
                self.sent.append((data, addr))
                return len(data)

            def connect(self, addr):
                pass

        server = Packets(b"QLR6")
        gate = q._JobSocket(server, "127.0.0.1", token=token)
        self.assertEqual(gate.wait_peer(1), ("127.0.0.1", 1234))
        self.assertEqual(server.sent, [(b"QLA6" + token, ("127.0.0.1", 1234))])
        client = Packets(b"QLA6")
        q._rendezvous(client, ("127.0.0.1", 1234), token, 1, None)

    def test_server_total_budget_includes_waiting_for_rendezvous(self):
        prepared = self.prepared()
        request = {**prepared.request, "timeout": 999, "transfer_timeout": 999}
        started = time.monotonic()
        job = self.job(request, timeout=1, transfer_timeout=.15)
        self.event(job, "ready")
        self.assertFalse(self.event(job, "result", timeout=2)["ok"])
        self.assertLess(time.monotonic() - started, 1.5)

    @unittest.skipUnless(socket.has_ipv6, "IPv6 unavailable")
    def test_real_ipv6_push(self):
        try:
            with transport.udp(socket.AF_INET6) as sock:
                sock.bind(("::1", 0))
        except OSError as exc:
            self.skipTest(f"IPv6 loopback unavailable: {exc}")
        prepared = self.prepared(b"IPv6 copy")
        job = self.job(prepared.request, bind_host="::1", peer_ip="::1")
        ready = self.event(job, "ready")
        receipt = q.run_transfer("push", self.source, ready, self.client, self.server.public_key(),
                                 "::1", source=prepared.source)
        self.assertEqual(receipt.size, len(b"IPv6 copy"))
        self.assertTrue(self.event(job, "result")["ok"])


if __name__ == "__main__":
    unittest.main()
