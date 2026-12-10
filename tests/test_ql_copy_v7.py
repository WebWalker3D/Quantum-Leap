# SPDX-License-Identifier: CPAL-1.0
# Copyright (c) 2026 Blaine Bouvier. See LICENSE and ATTRIBUTION.md.
"""Real QLCP progressive copies, lazy offers and cross-profile publication."""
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

from quantum_leap import file_transfer as ft, file_v6, file_v7 as fv, ql_copy as q, transport


class CopyV7Tests(unittest.TestCase):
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

    def prepare(self, data, remote="remote", profile="qlf7"):
        self.serial += 1
        path = self.base / f"source-{self.serial}"
        path.write_bytes(data)
        prepared = q.prepare_push(path, self.client, self.server.public_key(), remote,
                                  timeout=20, transfer_timeout=60, profile=profile)
        self.addCleanup(prepared.close)
        return path, prepared

    def job(self, request, host="127.0.0.1", allow_write=True):
        job = q.ServerJob(root=self.root, peer_alias="client",
                          identity_seed=self.server.private_bytes_raw(),
                          peer_pin=self.client.public_key().public_bytes_raw(),
                          bind_host=host, peer_ip=host, request=request,
                          allow_write=allow_write, maximum=32 * 1024 * 1024,
                          timeout=20, transfer_timeout=60).start()
        self.addCleanup(job.close)
        return job

    def event(self, job, kind):
        end = time.monotonic() + 25
        while time.monotonic() < end:
            value = job.poll()
            if value is not None:
                self.assertEqual(value["type"], kind, value)
                return value
            time.sleep(.005)
        self.fail(f"QLF7 job did not return {kind}: {job.status()}")

    def push(self, path, prepared, host="127.0.0.1", profile="qlf7"):
        job = self.job(prepared.request, host)
        ready = self.event(job, "ready")
        self.assertEqual(ready["profile"], profile)
        receipt = q.run_transfer("push", path, ready, self.client, self.server.public_key(), host,
                                 source=prepared.source, timeout=20, transfer_timeout=60,
                                 expected_profile=profile)
        result = self.event(job, "result")
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["outcome"], "committed")
        self.assertEqual(result["receipt"]["digest"], receipt.digest.hex())
        self.assertEqual(result["receipt"]["profile"], profile)
        if profile == "qlf7":
            self.assertEqual(result["receipt"]["encoded_size"], receipt.encoded_size)
            self.assertEqual(result["receipt"]["resumed_bytes"], receipt.resumed_bytes)
            self.assertEqual(result["receipt"]["merkle_root"], receipt.merkle_root.hex())
        return receipt

    def pull(self, remote, name, profile="qlf7", host="127.0.0.1"):
        request = {"direction": "pull", "path": remote, "timeout": 20, "profile": profile}
        job = self.job(request, host, allow_write=False)
        ready = self.event(job, "ready")
        target = self.base / name
        receipt = q.run_transfer("pull", target, ready, self.client, self.server.public_key(), host,
                                 timeout=20, transfer_timeout=60, expected_profile=profile)
        result = self.event(job, "result")
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["receipt"]["digest"], receipt.digest.hex())
        return target, receipt

    def test_offer_json_has_generation_and_no_placeholder_digest(self):
        path, prepared = self.prepare(b"model bytes" * 9000)
        encoded = q.manifest_to_json(prepared.source.manifest)
        self.assertEqual(set(encoded), {"operation_id", "generation", "size", "block_size", "count"})
        self.assertEqual(q.manifest_from_json(encoded, profile="qlf7"), prepared.source.manifest)
        for field, value in (("digest", "00" * 32), ("count", True), ("count", encoded["count"] + 1),
                             ("block_size", 4096), ("generation", "00" * 31)):
            bad = {**encoded, field: value}
            with self.subTest(field=field, value=value), self.assertRaises((ValueError, TypeError)):
                q.manifest_from_json(bad, profile="qlf7")
        with self.assertRaises(ValueError):
            q.manifest_from_json(encoded, profile="qlf6")
        self.assertEqual(path.stat().st_size, encoded["size"])

    def test_preparation_reads_no_payload_and_binds_destination(self):
        source = self.base / "lazy-source"
        source.write_bytes(random.Random(621).randbytes(3 * 65536 + 17))
        with patch.object(os, "pread", side_effect=AssertionError("source preparation read payload")):
            with q.prepare_push(source, self.client, self.server.public_key(), "first", profile="qlf7") as one:
                with q.prepare_push(source, self.client, self.server.public_key(), "second", profile="qlf7") as two:
                    self.assertEqual(one.source.manifest.generation, two.source.manifest.generation)
                    self.assertNotEqual(one.source.manifest.operation_id, two.source.manifest.operation_id)

    def test_push_pull_and_warm_reaffirmation_preserve_exact_bytes(self):
        data = random.Random(6211).randbytes(3 * 65536 + 17)
        path, prepared = self.prepare(data)
        receipt = self.push(path, prepared)
        self.assertEqual(receipt.profile, "qlf7")
        self.assertEqual(receipt.digest, sha256(data).digest())
        self.assertEqual(receipt.encoded_size, len(data))
        self.assertEqual(receipt.resumed_bytes, 0)
        self.assertEqual((self.root / "remote").read_bytes(), data)
        inode = (self.root / "remote").stat().st_ino
        repeated = self.push(path, prepared)
        self.assertEqual(repeated.encoded_size, 0)
        self.assertEqual(repeated.resumed_bytes, len(data))
        self.assertEqual(repeated.resumed_from, len(data))
        self.assertEqual((self.root / "remote").stat().st_ino, inode)
        target, pulled = self.pull("remote", "download")
        self.assertEqual(target.read_bytes(), data)
        self.assertEqual(pulled.digest, receipt.digest)
        self.assertEqual(pulled.merkle_root, receipt.merkle_root)

    @unittest.skipUnless(socket.has_ipv6, "IPv6 unavailable")
    def test_progressive_push_pull_ipv6(self):
        try:
            with transport.udp(socket.AF_INET6) as probe:
                probe.bind(("::1", 0))
        except OSError as exc:
            self.skipTest(f"IPv6 loopback unavailable: {exc}")
        data = random.Random(6216).randbytes(65536 + 19)
        path, prepared = self.prepare(data)
        self.push(path, prepared, host="::1")
        target, receipt = self.pull("remote", "ipv6-download", host="::1")
        self.assertEqual(target.read_bytes(), data)
        self.assertEqual(receipt.digest, sha256(data).digest())

    def test_empty_progressive_copy_and_reaffirmation(self):
        path, prepared = self.prepare(b"")
        for _ in range(2):
            receipt = self.push(path, prepared)
            self.assertEqual(receipt.verified_shards, 0)
            self.assertEqual(receipt.encoded_size, 0)
            self.assertEqual(receipt.digest, sha256(b"").digest())
        self.assertEqual((self.root / "remote").read_bytes(), b"")

    def test_live_diagnostics_cross_the_strict_tools_schema_in_both_directions(self):
        data = random.Random(6213).randbytes(4 * 65536 + 17)
        path, prepared = self.prepare(data)
        live = {"push": [], "pull": []}
        client = {"push": [], "pull": []}
        original_update = q.ServerJob._update

        def observe(job, **values):
            original_update(job, **values)
            status = job.status()
            if status["state"] == "transferring" and "verified_shards" in values:
                live[status["direction"]].append(status)

        with patch.object(q.ServerJob, "_update", observe):
            for direction in ("push", "pull"):
                request = (prepared.request if direction == "push" else
                           {"direction": "pull", "path": "remote", "profile": "qlf7", "timeout": 20})
                job = self.job(request)
                ready = self.event(job, "ready")
                target = path if direction == "push" else self.base / "diagnostic-download"
                receipt = q.run_transfer(
                    direction, target, ready, self.client, self.server.public_key(), "127.0.0.1",
                    source=prepared.source if direction == "push" else None,
                    timeout=20, transfer_timeout=60, expected_profile="qlf7",
                    metrics=lambda values: client[direction].append(q.copy_metrics(values)))
                self.assertTrue(self.event(job, "result")["ok"])
                self.assertEqual(receipt.digest, sha256(data).digest())

        for direction in ("push", "pull"):
            with self.subTest(direction=direction):
                self.assertTrue(client[direction], "client diagnostics were silently rejected")
                self.assertTrue(live[direction], "server live status never received diagnostics")
                for snapshots in (client[direction], live[direction]):
                    self.assertTrue(any(0 < row["verified_shards"] < 5 for row in snapshots))
                    self.assertTrue(any(0 < row["encoded_size"] <= len(data) for row in snapshots))
                    self.assertTrue(all(0 <= row["durable_prefix"] <= len(data) for row in snapshots))

    def test_sparse_hints_revalidate_and_corrupted_block_is_refetched(self):
        data = random.Random(6212).randbytes(4 * 65536 + 17)
        path, prepared = self.prepare(data)
        manifest = prepared.source.manifest
        with q.ExportRoot(self.root) as export, export.anchor("remote") as output:
            with q._state_path(output, "client", profile="qlf7") as state:
                with fv.Store(output, state, self.server, self.client.public_key(), expected_manifest=manifest) as store:
                    store.bind(manifest)
                    for index in (0, 3):
                        block = data[index * 65536:(index + 1) * 65536]
                        store.accept_block(index, block, fv.chunk_hash(block))
                fd = os.open(state.leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=state.parent_fd)
                try:
                    stage = os.open(b"qlf7.stage", os.O_RDWR | os.O_NOFOLLOW, dir_fd=fd)
                    try:
                        os.pwrite(stage, b"bad cached bytes", 3 * 65536)
                        os.fsync(stage)
                    finally:
                        os.close(stage)
                finally:
                    os.close(fd)
        self.assertFalse((self.root / "remote").exists())
        receipt = self.push(path, prepared)
        self.assertEqual(receipt.resumed_bytes, 65536)
        self.assertEqual(receipt.resumed_from, 65536)
        self.assertEqual(receipt.encoded_size, len(data) - 65536)
        self.assertEqual((self.root / "remote").read_bytes(), data)

    def test_cross_profile_exports_preserve_compatibility_and_state_isolation(self):
        for profile in ("qlf5", "qlf6", "qlf7"):
            data = (profile.encode() + b" transfer compatibility") * 100
            path, prepared = self.prepare(data, remote=profile, profile=profile)
            self.push(path, prepared, profile=profile)
            for target_profile in ("qlf5", "qlf6", "qlf7"):
                target, receipt = self.pull(profile, f"{profile}-via-{target_profile}", profile=target_profile)
                self.assertEqual(target.read_bytes(), data)
                self.assertEqual(receipt.digest, sha256(data).digest())
        self.assertEqual(len({q._state_leaf("client", b"same", p) for p in ("qlf5", "qlf6", "qlf7")}), 3)
        with q.ExportRoot(self.root) as export, export.anchor("qlf7") as output:
            with q._state_path(output, "client", profile="qlf7") as state:
                for wrong in (ft.Store, file_v6.Store):
                    with self.assertRaises(ValueError):
                        with wrong(output, state, self.server, self.client.public_key()):
                            self.fail("legacy profile adopted progressive state")

    def test_substituted_offer_rejected_before_network(self):
        path, prepared = self.prepare(b"authorized generation")
        manifest = q.manifest_to_json(prepared.source.manifest)
        manifest["generation"] = "00" * 32
        ready = {"port": 12345, "token": "00" * 32, "profile": "qlf7", "manifest": manifest}
        with patch.object(q, "_rendezvous", side_effect=AssertionError("unapproved offer reached network")):
            with self.assertRaises(ValueError):
                q.run_transfer("push", path, ready, self.client, self.server.public_key(), "127.0.0.1",
                               source=prepared.source, expected_profile="qlf7")

    def test_existing_destination_and_read_only_policy_are_preserved(self):
        path, prepared = self.prepare(b"must not overwrite")
        (self.root / "remote").write_bytes(b"keep me")
        result = self.event(self.job(prepared.request), "result")
        self.assertFalse(result["ok"])
        self.assertEqual((self.root / "remote").read_bytes(), b"keep me")
        with patch.object(q.threading, "Thread", side_effect=AssertionError("read-only push started worker")):
            with self.assertRaises(PermissionError):
                self.job(prepared.request, allow_write=False)


if __name__ == "__main__":
    unittest.main()
