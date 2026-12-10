# SPDX-License-Identifier: CPAL-1.0
# Copyright (c) 2026 Blaine Bouvier. See LICENSE and NOTICE.
"""Independent QLF7 source, sparse cache, and QLS6 session regressions."""
from hashlib import sha256
import os
from pathlib import Path
import struct
import tempfile
import threading
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from quantum_leap import file_transfer as legacy, file_v6, file_v7 as f, ql_control, session, transport


def reference_seal(data, block=65536):
    leaves = []
    for i, offset in enumerate(range(0, len(data), block)):
        piece = data[offset:offset + block]
        digest = sha256(b"SRP/4 chunk\0" + struct.pack(">Q", len(piece)) + piece).digest()
        leaves.append(sha256(b"SRP/4 leaf\0" + struct.pack(">QQQ", i, offset, len(piece)) + digest).digest())
    count = len(leaves)
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha256(b"SRP/4 node\0" + leaves[i] + leaves[i + 1]).digest()
                  for i in range(0, len(leaves), 2)]
    root = leaves[0] if leaves else sha256(b"SRP/4 empty\0").digest()
    return sha256(b"SRP/4 merkle seal\0" + struct.pack(">QQQ", len(data), block, count) + root).digest()


class FileV7Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sender = MLDSA65PrivateKey.from_seed_bytes(bytes(range(32)))
        cls.receiver = MLDSA65PrivateKey.from_seed_bytes(bytes(range(32, 64)))

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.input, self.output, self.state = (self.root / name for name in ("input", "output", "state"))

    def source(self, data, **options):
        self.input.write_bytes(data)
        source = f.prepare_source(self.input, self.sender, self.receiver.public_key(), timeout=5, **options)
        self.addCleanup(source.close)
        return source

    def store(self, manifest=None, **options):
        store = f.Store(self.output, self.state, self.receiver, self.sender.public_key(),
                        timeout=5, expected_manifest=manifest, **options)
        self.addCleanup(store.close)
        return store

    def test_source_preparation_does_not_read_and_generation_is_exact(self):
        self.input.write_bytes(b"prefix" * 65536 + b"tail")
        info = self.input.stat()
        sender_pin = sha256(self.sender.public_key().public_bytes_raw()).digest()
        receiver_pin = sha256(self.receiver.public_key().public_bytes_raw()).digest()
        generation = sha256(b"QLF7/generation\0" + sender_pin + struct.pack(">QQQQQQQQ",
                            info.st_dev, info.st_ino, info.st_size,
                            info.st_mtime_ns // 10**9, info.st_mtime_ns % 10**9,
                            info.st_ctime_ns // 10**9, info.st_ctime_ns % 10**9, 65536)).digest()
        with patch.object(os, "pread", side_effect=AssertionError("preparation read payload")):
            with f.prepare_source(self.input, self.sender, self.receiver.public_key()) as source:
                self.assertEqual(source.manifest.generation, generation)
                expected = sha256(b"QLF7/operation\0" + sender_pin + receiver_pin + generation
                                  + struct.pack(">QQ", info.st_size, 65536)).digest()[:16]
                self.assertEqual(source.manifest.operation_id, expected)
                self.assertEqual(f.Manifest.decode(source.manifest.encode()), source.manifest)
                self.assertEqual(len(source.manifest.encode()), 72)

    def test_exact_srp4_hash_and_odd_duplicate_tree(self):
        self.assertEqual(f.chunk_hash(b"abc").hex(),
                         "e9174d6e752b30201e6794b99a35f640aae3adf4f90e5375c34b06f5af4cb5c6")
        for data, block in ((b"", 65536), (b"abc", 65536), (bytes(range(251)) * 33, 4096),
                            (b"odd" * 65536, 65536)):
            chunks = [f.chunk_hash(data[i:i + block]) for i in range(0, len(data), block)]
            self.assertEqual(f.merkle_seal(len(data), block, chunks), reference_seal(data, block))

    def test_tail_verified_without_reading_or_publishing_prefix(self):
        source = self.source(b"prefix" * 32768 + b"tail-only")
        store = self.store(source.manifest)
        store.bind(source.manifest)
        index = source.manifest.count - 1
        seen = []
        original = os.pread
        def read(fd, length, offset):
            if fd == source.fd:
                seen.append(offset)
            return original(fd, length, offset)
        with patch.object(os, "pread", read):
            data, digest = source.block(index)
            store.accept_block(index, data, digest)
            self.assertEqual(store.read_verified(index * 65536, len(data)), b"tail-only")
        self.assertEqual(seen, [index * 65536])
        self.assertEqual(store.offset, 0)
        self.assertFalse(self.output.exists())
        with self.assertRaises(ValueError):
            store.read_verified(0, 1)

    def fill(self, store, source):
        store.bind(source.manifest)
        for index in range(source.manifest.count):
            data, digest = source.block(index)
            store.accept_block(index, data, digest, len(data))

    def exchange(self, source, reader_action=None, *, bulk_source=False, source_metrics=None, reader_metrics=None):
        server, client = transport.udp(), transport.udp()
        server.bind(("127.0.0.1", 0))
        client.bind(("127.0.0.1", 0))
        self.addCleanup(server.close)
        self.addCleanup(client.close)
        received = []
        def run():
            try:
                with f.Store(self.output, self.state, self.receiver, self.sender.public_key(),
                             timeout=5, transfer_timeout=30) as store:
                    if reader_action is None:
                        received.append(f.receive_file_on(server, self.receiver, self.sender.public_key(), store,
                                                          metrics=reader_metrics))
                    else:
                        with f.VerifiedReader(server, self.receiver, self.sender.public_key(), store,
                                              metrics=reader_metrics) as reader:
                            received.append(reader_action(reader))
            except BaseException as exc:
                received.append(exc)
        thread = threading.Thread(target=run)
        thread.start()
        try:
            send = f.send_file_on if bulk_source else f.serve_source_on
            result = send(client, server.getsockname(), self.sender, self.receiver.public_key(), source,
                          metrics=source_metrics)
        finally:
            thread.join(7)
        self.assertFalse(thread.is_alive(), "receiver did not terminate")
        self.assertEqual(len(received), 1)
        if isinstance(received[0], BaseException):
            raise received[0]
        return result, received[0]

    def test_actual_socket_empty_and_odd_bulk_transfers(self):
        for size in (0, 1, 262161):
            with self.subTest(size=size):
                # Each loop has its own state and output bindings.
                self.output, self.state = self.root / f"output-{size}", self.root / f"state-{size}"
                data = (bytes(range(251)) * ((size + 250) // 251))[:size]
                source = self.source(data)
                sent, received = self.exchange(source, bulk_source=True)
                self.assertEqual(self.output.read_bytes(), data)
                self.assertEqual(sent, received)
                self.assertEqual(sent.digest, sha256(data).digest())
                self.assertEqual(sent.merkle_root, reference_seal(data))
                self.assertEqual(sent.encoded_size, size)

    def test_source_and_reader_emit_strict_qlcp_metrics_with_progress(self):
        data = b"A" * (3 * f.MIN_BLOCK) + b"tail"
        source = self.source(data)
        allowed = {"verified_shards", "durable_prefix", "encoded_size", "active_lanes"}
        for warm in (False, True):
            source_values, reader_values = [], []
            def source_callback(value):
                source_values.append(ql_control.copy_metrics(value))
            def reader_callback(value):
                reader_values.append(ql_control.copy_metrics(value))
            def publish(reader):
                reader.complete()
                # Rich local introspection remains separate from the strict
                # QLCP diagnostic schema used by the two network callbacks.
                stats = reader.stats()
                self.assertTrue({"verified_blocks", "verified_bytes", "resumed_from",
                                 "resumed_bytes", "merkle_root"} <= set(stats))
                return reader.publish()
            sent, received = self.exchange(source, publish, source_metrics=source_callback,
                                           reader_metrics=reader_callback)
            self.assertEqual(sent, received)
            for side, values in (("source", source_values), ("reader", reader_values)):
                with self.subTest(side=side, warm=warm):
                    self.assertEqual(len(values), source.manifest.count,
                                     "strict QLCP validation swallowed all diagnostics")
                    self.assertTrue(any(0 < value["durable_prefix"] < len(data) for value in values))
                    self.assertTrue(all(set(value) <= allowed for value in values))
                    self.assertTrue(all(0 <= value["active_lanes"] <= 4 for value in values))
                    self.assertEqual(values[-1]["verified_shards"], source.manifest.count)
                    self.assertEqual(values[-1]["durable_prefix"], len(data))
                    self.assertEqual(values[-1]["encoded_size"], 0 if warm else len(data))

    def test_actual_tail_partial_close_restart_and_warm_committed_reuse(self):
        data = b"A" * 65536 + b"B" * 65536 + b"C" * 65536 + b"tail-data"
        source = self.source(data)
        offsets = []
        original = os.pread
        def read(fd, size, offset):
            if fd == source.fd:
                offsets.append(offset)
            return original(fd, size, offset)
        def tail(reader):
            value = reader.read_at(len(data) - 9, 9)
            self.assertFalse(self.output.exists())
            self.assertEqual(reader.stats()["durable_prefix"], 0)
            return value
        with patch.object(os, "pread", read):
            partial, value = self.exchange(source, tail)
        self.assertIsInstance(partial, f.PartialOutcome)
        self.assertEqual(value, b"tail-data")
        self.assertEqual(offsets, [3 * 65536])
        self.assertEqual(partial.verified_blocks, 1)
        self.assertFalse(self.output.exists())
        sent, received = self.exchange(source)
        self.assertEqual(sent, received)
        self.assertEqual(sent.resumed_bytes, 9)
        self.assertEqual(sent.resumed_from, 0)
        self.assertEqual(sent.encoded_size, len(data) - 9)
        warm, received = self.exchange(source)
        self.assertEqual(warm, received)
        self.assertEqual(warm.resumed_bytes, len(data))
        self.assertEqual(warm.resumed_from, len(data))
        self.assertEqual(warm.encoded_size, 0)

    def test_complete_verifies_without_publishing(self):
        data = b"verified but private" * 10000
        source = self.source(data)
        def finish(reader):
            seal = reader.complete()
            self.assertFalse(self.output.exists())
            self.assertEqual(reader.read_at(7, 13), data[7:20])
            return seal
        outcome, seal = self.exchange(source, finish)
        self.assertIsInstance(outcome, f.PartialOutcome)
        self.assertTrue(outcome.sealed)
        self.assertEqual(seal, reference_seal(data))
        self.assertFalse(self.output.exists())

    def test_normal_rotation_preserves_verified_state_and_fresh_request_ids(self):
        source = self.source(bytes(range(251)) * 3000)
        original = session.connect
        associations = []
        def connect(*args, **kwargs):
            connection = original(*args, **kwargs)
            associations.append(connection)
            return connection
        with patch.object(f, "ROTATE_BYTES", 1), patch.object(session, "connect", connect):
            sent, received = self.exchange(source)
        self.assertGreaterEqual(len(associations), 3)
        self.assertEqual(sent, received)
        self.assertEqual(sent.encoded_size, source.manifest.size)
        self.assertEqual(sent.resumed_bytes, 0)

    def test_open_never_scans_sparse_payload_or_hints(self):
        source = self.source(b"prefix" * 32768 + b"tail-only")
        store = self.store(source.manifest)
        store.bind(source.manifest)
        data, digest = source.block(3)
        store.accept_block(3, data, digest)
        stage_inode = os.fstat(store._stage_fd).st_ino
        hint_inode = os.fstat(store._hints_fd).st_ino
        store.close()
        original = os.pread
        def read(fd, length, offset):
            self.assertNotIn(os.fstat(fd).st_ino, (stage_inode, hint_inode), "open scanned sparse cache")
            return original(fd, length, offset)
        with patch.object(os, "pread", read):
            reopened = self.store(source.manifest)
        self.assertEqual(reopened.offset, 0)
        self.assertEqual(reopened.verified_blocks, 0)
        self.assertEqual(reopened.resumed_bytes, 0)
        self.assertEqual(reopened.hint(3), (digest, data))
        with self.assertRaises(ValueError):
            reopened.read_verified(3 * 65536, 1)

    def test_sparse_corruption_refetches_before_use_and_torn_hint_is_unavailable(self):
        source = self.source(b"first" * 20000 + b"second" * 20000)
        store = self.store(source.manifest)
        self.fill(store, source)
        store.close()
        with (self.state / "qlf7.stage").open("r+b") as stage:
            stage.write(b"bad")
        with (self.state / "qlf7.hints").open("r+b") as hints:
            hints.seek(64)
            hints.write(bytes(64))
        resumed = self.store(source.manifest)
        self.assertIsNone(resumed.hint(0))
        self.assertIsNone(resumed.hint(1))
        self.assertIsNotNone(resumed.hint(2))
        self.assertEqual(resumed.offset, 0)

    def test_publication_crash_after_link_reconciles_sealed_content(self):
        data = b"published durable recovery"
        source = self.source(data)
        store = self.store(source.manifest)
        self.fill(store, source)
        store.seal(*source.seal())
        original = os.fsync
        def fail_parent(fd):
            if fd == store.parent:
                raise OSError("injected directory sync failure")
            return original(fd)
        with patch.object(os, "fsync", fail_parent), self.assertRaisesRegex(OSError, "outcome uncertain"):
            store.publish()
        self.assertEqual(self.output.read_bytes(), data)
        self.assertEqual(f.decode_seal((self.state / "qlf7.seal").read_bytes()).phase, f.SEALED)
        store.close()
        reopened = self.store(source.manifest)
        receipt = reopened.publish()
        self.assertTrue(reopened.committed)
        self.assertEqual(receipt.digest, sha256(data).digest())

    def test_committed_corruption_cannot_be_silently_repaired(self):
        source = self.source(b"immutable published bytes")
        store = self.store(source.manifest)
        self.fill(store, source)
        store.seal(*source.seal())
        store.publish()
        store.close()
        with self.output.open("r+b") as output:
            output.write(b"corrupt")
        reopened = self.store(source.manifest)
        with self.assertRaisesRegex(ValueError, "published.*corrupt"):
            reopened.hint(0)
        data, digest = source.block(0)
        with self.assertRaises(ValueError):
            reopened.accept_block(0, data, digest, len(data))
        self.assertTrue(self.output.read_bytes().startswith(b"corrupt"))

    def test_profiles_reject_each_others_checkpoints(self):
        source = self.source(b"profile boundary")
        store = self.store(source.manifest)
        store.bind(source.manifest)
        store.close()
        for module in (legacy, file_v6):
            with self.subTest(module=module.__name__), self.assertRaisesRegex(ValueError, "QLF7"):
                module.Store(self.output, self.state, self.receiver, self.sender.public_key())
        other = self.root / "legacy-state"
        other.mkdir(mode=0o700)
        (other / "checkpoint").write_bytes(b"legacy")
        with self.assertRaisesRegex(ValueError, "legacy"):
            f.Store(self.root / "legacy-output", other, self.receiver, self.sender.public_key())


if __name__ == "__main__":
    unittest.main()
