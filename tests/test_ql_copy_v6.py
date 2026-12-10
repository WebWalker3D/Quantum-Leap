# SPDX-License-Identifier: CPAL-1.0
# Copyright (c) 2026 Blaine Bouvier. See LICENSE and NOTICE.

"""QLCP's explicit QLF6 adapter, publication proof and verified resume paths.

These tests intentionally stand alone rather than inheriting the QLF5 test
suite. Small real UDP push/pull transfers exercise each address family; larger
resume cases seed only independently verified durable backend state.
"""

from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import Path
import random
import socket
import tempfile
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from quantum_leap import file_transfer as ft, file_v6 as fv, ql_copy as q, transport


SHARD = 65536
BLOCK = 8388608


def independent_merkle(data):
    hashes = [sha256(data[offset:offset + SHARD]).digest()
              for offset in range(0, len(data), SHARD)]
    nodes = [sha256(b"\x00" + index.to_bytes(8, "big") + digest).digest()
             for index, digest in enumerate(hashes)]
    while len(nodes) > 1:
        if len(nodes) % 2:
            nodes.append(nodes[-1])
        nodes = [sha256(b"\x01" + nodes[index] + nodes[index + 1]).digest()
                 for index in range(0, len(nodes), 2)]
    tree = nodes[0] if nodes else sha256(b"\x02").digest()
    return sha256(b"SRP/3 merkle manifest\0" + len(data).to_bytes(8, "big")
                  + SHARD.to_bytes(8, "big") + len(hashes).to_bytes(8, "big") + tree).digest()


class CopyV6Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = MLDSA65PrivateKey.from_seed_bytes(bytes(range(32)))
        cls.server = MLDSA65PrivateKey.from_seed_bytes(bytes(range(32, 64)))

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.root = self.base / "export"
        self.root.mkdir(mode=0o700)
        self.serial = 0

    def prepared(self, data, *, remote="remote", profile="qlf6", literal=False):
        self.serial += 1
        path = self.base / f"source-{self.serial}"
        path.write_bytes(data)
        prepared = q.prepare_push(path, self.client, self.server.public_key(), remote,
                                  timeout=20, transfer_timeout=60, profile=profile, literal=literal)
        self.addCleanup(prepared.close)
        return path, prepared

    def job(self, request, *, host="127.0.0.1", allow_write=True):
        job = q.ServerJob(root=self.root, peer_alias="client",
                          identity_seed=self.server.private_bytes_raw(),
                          peer_pin=self.client.public_key().public_bytes_raw(),
                          bind_host=host, peer_ip=host, request=request,
                          allow_write=allow_write, maximum=32 * 1024 * 1024,
                          timeout=20, transfer_timeout=60).start()
        self.addCleanup(job.close)
        return job

    def event(self, job, kind, timeout=25):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            value = job.poll()
            if value is not None:
                self.assertEqual(value["type"], kind, value)
                return value
            time.sleep(.005)
        self.fail(f"QLF6 job did not return {kind}: {job.status()}")

    def push(self, path, prepared, *, host="127.0.0.1", profile="qlf6"):
        job = self.job(prepared.request, host=host)
        ready = self.event(job, "ready")
        self.assertEqual(ready.get("profile", "qlf5"), profile)
        receipt = q.run_transfer("push", path, ready, self.client, self.server.public_key(), host,
                                 source=prepared.source, timeout=20, transfer_timeout=60,
                                 expected_profile=profile)
        result = self.event(job, "result")
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["outcome"], "committed")
        self.assertEqual(result["receipt"]["digest"], receipt.digest.hex())
        self.assertEqual(result["receipt"]["profile"], profile)
        if profile == "qlf6":
            self.assertEqual(result["receipt"]["merkle_root"], receipt.merkle_root.hex())
            self.assertEqual(result["receipt"]["verified_shards"], receipt.verified_shards)
            self.assertEqual(result["receipt"]["encoded_size"], receipt.encoded_size)
        return receipt

    def pull(self, remote, output, *, host="127.0.0.1", profile="qlf6", allow_write=True):
        request = {"direction": "pull", "path": remote, "timeout": 20}
        if profile != "qlf5":
            request["profile"] = profile
        job = self.job(request, host=host, allow_write=allow_write)
        ready = self.event(job, "ready")
        self.assertEqual(ready.get("profile", "qlf5"), profile)
        receipt = q.run_transfer("pull", output, ready, self.client, self.server.public_key(), host,
                                 timeout=20, transfer_timeout=60, expected_profile=profile)
        result = self.event(job, "result")
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["receipt"]["digest"], receipt.digest.hex())
        self.assertEqual(result["receipt"]["profile"], profile)
        return receipt

    def assert_v6_receipt(self, receipt, data, *, resumed_from=0, resumed_bytes=0, encoded=None):
        self.assertEqual(receipt.profile, "qlf6")
        self.assertEqual(receipt.digest, sha256(data).digest())
        self.assertEqual(receipt.merkle_root, independent_merkle(data))
        self.assertEqual(receipt.size, len(data))
        self.assertEqual(receipt.offset, len(data))
        self.assertEqual(receipt.verified_shards, (len(data) + SHARD - 1) // SHARD)
        self.assertEqual(receipt.resumed_from, resumed_from)
        self.assertEqual(receipt.resumed_bytes, resumed_bytes)
        self.assertEqual(receipt.reassigned_shards, 0)
        self.assertEqual(receipt.recovered_lanes, 0)
        if encoded is not None:
            self.assertEqual(receipt.encoded_size, encoded)
        elif data:
            self.assertGreater(receipt.encoded_size, 0)

    def test_explicit_profile6_push_pull_ipv4_and_committed_stage_export(self):
        data = b"A" * SHARD + bytes(SHARD) + random.Random(620).randbytes(SHARD + 17)
        path, prepared = self.prepared(data)
        self.assertEqual(prepared.request["profile"], "qlf6")
        self.assertEqual(prepared.source.manifest.merkle_root, independent_merkle(data))
        self.assert_v6_receipt(self.push(path, prepared), data)
        published = self.root / "remote"
        self.assertEqual(published.read_bytes(), data)
        self.assertEqual(published.stat().st_nlink, 2)
        output = self.base / "download"
        receipt = self.pull("remote", output)
        self.assert_v6_receipt(receipt, data)
        self.assertEqual(output.read_bytes(), data)

    @unittest.skipUnless(socket.has_ipv6, "IPv6 unavailable")
    def test_explicit_profile6_push_and_pull_ipv6(self):
        try:
            with transport.udp(socket.AF_INET6) as probe:
                probe.bind(("::1", 0))
        except OSError as exc:
            self.skipTest(f"IPv6 loopback unavailable: {exc}")
        data = random.Random(626).randbytes(2 * SHARD + 19)
        path, prepared = self.prepared(data)
        self.assert_v6_receipt(self.push(path, prepared, host="::1"), data)
        output = self.base / "ipv6-download"
        self.assert_v6_receipt(self.pull("remote", output, host="::1"), data)
        self.assertEqual(output.read_bytes(), data)

    def test_empty_file_and_committed_reaffirmation_have_no_encoded_shards(self):
        path, prepared = self.prepared(b"")
        self.assert_v6_receipt(self.push(path, prepared), b"", encoded=0)
        inode = (self.root / "remote").stat().st_ino
        self.assert_v6_receipt(self.push(path, prepared), b"", encoded=0)
        self.assertEqual((self.root / "remote").stat().st_ino, inode)

    def test_resume_after_one_window_retains_out_of_order_verified_shards(self):
        data = (bytes(range(256)) * ((BLOCK + 5 * SHARD) // 256)) + b"tail-byte-count17"
        self.assertEqual(len(data), BLOCK + 5 * SHARD + 17)
        path, prepared = self.prepared(data, literal=True)
        manifest = prepared.source.manifest
        with q.ExportRoot(self.root) as export, export.anchor("remote") as output:
            with q._state_path(output, "client", profile="qlf6") as state:
                with fv.Store(output, state, self.server, self.client.public_key(),
                              expected_manifest=manifest, timeout=20) as store:
                    store.bind(manifest)
                    for index in range(BLOCK // SHARD):
                        chunk = data[index * SHARD:(index + 1) * SHARD]
                        store.accept_shard(index, chunk, sha256(chunk).digest(), len(chunk) + 181)
                    store.advance()
                    self.assertEqual(store.offset, BLOCK)
                    for index in (3, 1):
                        chunk = data[BLOCK + index * SHARD:BLOCK + (index + 1) * SHARD]
                        store.accept_shard(index, chunk, sha256(chunk).digest(), len(chunk) + 181)
                    self.assertEqual(store.bits, (1 << 3) | (1 << 1))
        self.assertFalse((self.root / "remote").exists())
        receipt = self.push(path, prepared)
        # Four missing shards (three full and the final short shard) are sent.
        expected_encoded = len(data) - BLOCK - 2 * SHARD + 4 * 181
        self.assert_v6_receipt(receipt, data, resumed_from=BLOCK,
                               resumed_bytes=BLOCK + 2 * SHARD, encoded=expected_encoded)
        self.assertEqual((self.root / "remote").read_bytes(), data)
        repeated = self.push(path, prepared)
        self.assert_v6_receipt(repeated, data, resumed_from=len(data),
                               resumed_bytes=len(data), encoded=0)

    def test_complete_recovered_bitmap_advances_prefix_before_status(self):
        data = b"complete-but-not-advanced\0" * 6000 + b"tail"
        path, prepared = self.prepared(data)
        manifest = prepared.source.manifest
        count = (len(data) + SHARD - 1) // SHARD
        with q.ExportRoot(self.root) as export, export.anchor("remote") as output:
            with q._state_path(output, "client", profile="qlf6") as state:
                with fv.Store(output, state, self.server, self.client.public_key(),
                              expected_manifest=manifest, timeout=20) as store:
                    store.bind(manifest)
                    for index in reversed(range(count)):
                        chunk = data[index * SHARD:(index + 1) * SHARD]
                        store.accept_shard(index, chunk, sha256(chunk).digest(), len(chunk) + 181)
                    self.assertEqual(store.offset, 0)
                    self.assertEqual(store.bits, (1 << count) - 1)
                with fv.Store(output, state, self.server, self.client.public_key(),
                              expected_manifest=manifest, timeout=20) as recovered:
                    self.assertEqual(recovered.offset, len(data))
                    status = recovered.status()
                    self.assertEqual(int.from_bytes(status[:8], "big"), len(data))
                    self.assertEqual(status[8:40], sha256(data).digest())
                    self.assertEqual(status[40:], bytes(18))
        self.assertFalse((self.root / "remote").exists())
        self.assert_v6_receipt(self.push(path, prepared), data, resumed_from=len(data),
                               resumed_bytes=len(data), encoded=0)

    def test_profile_state_isolation_and_cross_profile_committed_export(self):
        data6 = random.Random(623).randbytes(SHARD + 31)
        path6, prepared6 = self.prepared(data6, remote="modern")
        self.assert_v6_receipt(self.push(path6, prepared6), data6)
        # A committed QLF6 stage remains a legitimate export over legacy QLF5.
        legacy_output = self.base / "legacy-download"
        self.assertEqual(self.pull("modern", legacy_output, profile="qlf5").digest, sha256(data6).digest())
        self.assertEqual(legacy_output.read_bytes(), data6)
        data5 = b"legacy publication remains exportable" * 3000
        path5, prepared5 = self.prepared(data5, remote="legacy", profile="qlf5")
        self.assertNotIn("profile", prepared5.request)
        self.assertEqual(self.push(path5, prepared5, profile="qlf5").digest, sha256(data5).digest())
        modern_output = self.base / "modern-download"
        self.assert_v6_receipt(self.pull("legacy", modern_output), data5)
        self.assertEqual(modern_output.read_bytes(), data5)

        with q.ExportRoot(self.root) as export:
            for remote, profile in (("modern", "qlf6"), ("legacy", "qlf5")):
                with export.anchor(remote) as output, q._state_path(output, "client", profile=profile) as state:
                    # Snapshot by anchored descriptors; do not follow an output path again.
                    fd = os.open(state.leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=state.parent_fd)
                    try:
                        checkpoint = os.open(b"checkpoint", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
                        try:
                            before = os.read(checkpoint, 769)
                        finally:
                            os.close(checkpoint)
                        wrong_store = ft.Store if profile == "qlf6" else fv.Store
                        with self.assertRaises(ValueError):
                            with wrong_store(output, state, self.server, self.client.public_key(), timeout=20):
                                self.fail("cross-profile checkpoint accepted")
                        checkpoint = os.open(b"checkpoint", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
                        try:
                            self.assertEqual(os.read(checkpoint, 769), before)
                        finally:
                            os.close(checkpoint)
                    finally:
                        os.close(fd)
        self.assertNotEqual(q._state_leaf("client", b"same", "qlf5"),
                            q._state_leaf("client", b"same", "qlf6"))

    def test_read_only_server_rejects_profile6_push_before_worker_and_allows_pull(self):
        data = b"authorized read-only export" * 1000
        path, prepared = self.prepared(data)
        with patch.object(q.threading, "Thread", side_effect=AssertionError("read-only push started a worker")):
            with self.assertRaises(PermissionError):
                self.job(prepared.request, allow_write=False)
        self.assertEqual(list(self.root.iterdir()), [])
        (self.root / "readable").write_bytes(data)
        output = self.base / "readonly-download"
        self.assert_v6_receipt(self.pull("readable", output, allow_write=False), data)
        self.assertEqual(output.read_bytes(), data)

    def test_ready_profile_and_merkle_cannot_replace_prepared_push(self):
        path, prepared = self.prepared(b"approved immutable manifest" * 1000)
        manifest = q.manifest_to_json(prepared.source.manifest)
        ready = {"port": 12345, "token": "00" * 32, "profile": "qlf6", "manifest": manifest}
        digest = bytes.fromhex(manifest["merkle_root"])
        bad_root = dict(manifest, merkle_root=(bytes([digest[0] ^ 1]) + digest[1:]).hex())
        for changed in ({**ready, "profile": "qlf5"}, {**ready, "manifest": bad_root},
                        {**ready, "manifest": {key: value for key, value in manifest.items() if key != "merkle_root"}}):
            with self.subTest(changed=changed):
                with patch.object(q.transport, "udp", side_effect=AssertionError("invalid readiness opened UDP")):
                    with self.assertRaises(ValueError):
                        q.run_transfer("push", path, changed, self.client, self.server.public_key(),
                                       "127.0.0.1", source=prepared.source, expected_profile="qlf6")
        self.assertEqual(list(self.root.iterdir()), [])

    def test_bad_pull_profile_or_merkle_shape_is_rejected_before_destination_mutation(self):
        _, prepared = self.prepared(b"peer-selected pull manifest")
        manifest = q.manifest_to_json(prepared.source.manifest)
        ready = {"port": 12345, "token": "00" * 32, "profile": "qlf6", "manifest": manifest}
        changed_root = dict(manifest, merkle_root="00" * 31)
        for changed in ({**ready, "profile": "qlf5"}, {**ready, "manifest": changed_root}):
            with ExitStack() as stack:
                stack.enter_context(patch.object(q.files, "output_parent", side_effect=AssertionError("invalid readiness opened output")))
                stack.enter_context(patch.object(q.transport, "udp", side_effect=AssertionError("invalid readiness opened UDP")))
                with self.assertRaises(ValueError):
                    q.run_transfer("pull", self.base / "must-not-exist", changed,
                                   self.client, self.server.public_key(), "127.0.0.1", expected_profile="qlf6")
        self.assertFalse((self.base / "must-not-exist").exists())

    def test_unknown_profile_rejects_before_job_or_source_allocation(self):
        with ExitStack() as stack:
            stack.enter_context(patch.object(q.threading, "Thread", side_effect=AssertionError("unknown profile started worker")))
            stack.enter_context(patch.object(q.secrets, "token_hex", side_effect=AssertionError("unknown profile allocated job")))
            stack.enter_context(patch.object(q.ft, "prepare_source", side_effect=AssertionError("unknown profile opened source")))
            with self.assertRaisesRegex(ValueError, "profile"):
                self.job({"direction": "push", "path": "remote", "profile": "qlf8"})
            with self.assertRaisesRegex(ValueError, "profile"):
                q.prepare_push(self.base / "missing", self.client, self.server.public_key(), "remote", profile="qlf8")
        self.assertEqual(list(self.root.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
