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
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
import struct
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from quantum_leap import file_transfer as old, file_v6 as f, session, transport


def reference_root(data):
    level = [sha256(b"\0" + i.to_bytes(8, "big") + sha256(data[start:start + f.SHARD_SIZE]).digest()).digest()
             for i, start in enumerate(range(0, len(data), f.SHARD_SIZE))]
    count = len(level)
    while len(level) > 1:
        if len(level) & 1:
            level.append(level[-1])
        level = [sha256(b"\1" + level[i] + level[i + 1]).digest() for i in range(0, len(level), 2)]
    tree = level[0] if level else sha256(b"\2").digest()
    return sha256(b"SRP/3 merkle manifest\0" + struct.pack(">QQQ", len(data), f.SHARD_SIZE, count) + tree).digest()


class FileV6Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sender = MLDSA65PrivateKey.from_seed_bytes(bytes(range(32)))
        cls.receiver = MLDSA65PrivateKey.from_seed_bytes(bytes(range(32, 64)))

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.input, self.output, self.state = self.root / "input", self.root / "output", self.root / "state"

    def source(self, data, **options):
        self.input.write_bytes(data)
        source = f.prepare_source(self.input, self.sender, self.receiver.public_key(), timeout=5, **options)
        self.addCleanup(source.close)
        return source

    def store(self, manifest=None, **options):
        store = f.Store(self.output, self.state, self.receiver, self.sender.public_key(), timeout=5,
                        expected_manifest=manifest, **options)
        self.addCleanup(store.close)
        return store

    def put(self, store, source, index):
        data = source.shard(store.offset, index)
        store.accept_shard(index, data, sha256(data).digest(), len(data))

    def transfer(self, data, *, timeout=3, hooks=None, source_metrics=None):
        self.input.write_bytes(data)
        server, client = transport.udp(), transport.udp()
        server.bind(("127.0.0.1", 0))
        client.bind(("127.0.0.1", 0))
        self.addCleanup(server.close)
        self.addCleanup(client.close)
        received = []
        metrics = []

        def run_receiver():
            try:
                with f.Store(self.output, self.state, self.receiver, self.sender.public_key(),
                             timeout=timeout, transfer_timeout=25) as store:
                    received.append(f.receive_file_on(server, self.receiver, self.sender.public_key(), store,
                                                     metrics=metrics.append))
            except BaseException as exc:
                received.append(exc)

        with f.prepare_source(self.input, self.sender, self.receiver.public_key(), timeout=timeout,
                              transfer_timeout=25) as source:
            worker = threading.Thread(target=run_receiver)
            worker.start()
            try:
                result = f.send_file_on(client, server.getsockname(), self.sender, self.receiver.public_key(), source,
                                        metrics=source_metrics)
            finally:
                worker.join(8)
        self.assertFalse(worker.is_alive(), "receiver worker did not finish")
        self.assertEqual(len(received), 1)
        if isinstance(received[0], BaseException):
            raise received[0]
        self.assertEqual(result.digest, sha256(data).digest())
        self.assertEqual(result.merkle_root, reference_root(data))
        self.assertEqual(self.output.read_bytes(), data)
        return result, received[0], metrics

    def test_source_merkle_matches_independent_tree_and_manifest_roundtrip(self):
        for size in (0, 1, 65536, 65537, 196609):
            with self.subTest(size=size):
                source = self.source((bytes(range(251)) * ((size + 250) // 251))[:size])
                self.assertEqual(source.manifest.merkle_root, reference_root(self.input.read_bytes()))
                self.assertEqual(f.Manifest.decode(source.manifest.encode()), source.manifest)

    def test_independent_wire_marker_and_journal_vectors(self):
        path = Path(__file__).resolve().parents[1] / "docs/vectors/file6.txt"
        vectors = {key: bytes.fromhex(value) for line in path.read_text().splitlines()
                   if line and not line.startswith("#") for key, value in [line.split("=", 1)]}
        number = lambda key: int.from_bytes(vectors[key], "big")
        with self.input.open("wb") as output:
            for index in range(128):
                output.write(bytes([index]) * f.SHARD_SIZE)
            output.write(vectors["tail_bytes"])
        source = f.prepare_source(self.input, self.sender, self.receiver.public_key(),
                                  operation_id=vectors["operation_id"], literal_only=True)
        self.addCleanup(source.close)
        manifest = source.manifest
        self.assertEqual(manifest.encode(), vectors["manifest"])
        self.assertEqual(manifest.digest, vectors["file_sha256"])
        self.assertEqual(manifest.merkle_root, vectors["merkle_root"])
        self.assertEqual(source.prefix(f.BLOCK_SIZE), vectors["prefix_sha256"])
        self.assertEqual(f._context(manifest, 128), vectors["tail_context"])
        digest, encoded = f._encode_shard(source, f.BLOCK_SIZE, f.Lease(0, 3, 4))
        self.assertEqual(digest, vectors["shard_128_sha256"])
        self.assertEqual(encoded, vectors["frame_data"])
        self.assertEqual(encoded[5 + f._DATA.size:], vectors["tail_qsh_literal"])
        lease, decoded, actual_digest, _ = f._decode_shard(manifest, f.BLOCK_SIZE, 9,
                                                           encoded[5:], literal=True)
        self.assertEqual((lease, decoded, actual_digest),
                         (f.Lease(0, 3, 4), vectors["tail_bytes"], digest))

        # Fixed descriptor identities make these bytes portable across both
        # implementations without relying on any host's inode allocation.
        store = object.__new__(f.Store)
        store._manifest = manifest
        store.expected_manifest = manifest
        store.sender_pin, store.receiver_pin = vectors["sender_pin_sha256"], vectors["receiver_pin_sha256"]
        store.base = SimpleNamespace(parent_identity=(number("parent_device"), number("parent_inode")),
                                     leaf=vectors["output_leaf"], maximum=f.MAX_FILE_SIZE, manifest=None,
                                     _cp=SimpleNamespace(stage_dev=number("stage_device"),
                                                         stage_ino=number("stage_inode")))
        self.assertEqual(store._marker(manifest), vectors["marker"])
        store._load_marker(vectors["marker"])
        hashes = [bytes(32)] * f.MAX_SHARDS
        hashes[0], hashes[127] = vectors["shard_0_sha256"], vectors["shard_127_sha256"]
        self.assertEqual(store._journal(0, 1 | (1 << 127), hashes), vectors["journal"])
        for key, value in vectors.items():
            if not key.startswith("frame_"):
                continue
            with self.subTest(frame=key):
                self.assertEqual(f._frame(value[4], value[5:]), value)
                framer = f._Framer(66389 if value[4] == f.DATA else 8192)
                frames = []
                for start in range(0, len(value), 7):
                    frames.extend(framer.feed(value[start:start + 7]))
                self.assertEqual(frames, [(value[4], value[5:])])
        empty = f.Manifest.decode(vectors["empty_manifest"])
        self.assertEqual(empty.size, 0)
        self.assertEqual(empty.merkle_root, reference_root(b""))
        for offset in (4, 5, 6, 32, 36, 104, 112):
            bad = bytearray(vectors["manifest"])
            bad[offset] ^= 1
            with self.subTest(manifest_offset=offset), self.assertRaises(ValueError):
                f.Manifest.decode(bytes(bad))
        bad = bytearray(vectors["marker"])
        bad[216] ^= 1
        with self.assertRaisesRegex(ValueError, "binding"):
            store._load_marker(bytes(bad))

    def test_bounded_framer_rejects_length_before_accumulating_payload(self):
        for length in (0, 8193, 2**32 - 1):
            framer = f._Framer(8192)
            with self.assertRaises(ValueError):
                framer.feed(struct.pack(">I", length))
            self.assertEqual(len(framer.buffer), 0)
        framed = f._frame(f.RESUME, struct.pack(">Q", 0))
        decoder = f._Framer(8192)
        result = []
        for byte in framed:
            result.extend(decoder.feed(bytes([byte])))
        self.assertEqual(result, [(f.RESUME, bytes(8))])

    def test_out_of_order_shards_reopen_revalidate_and_keep_valid_bits(self):
        source = self.source(bytes(range(256)) * 1024)
        store = self.store(source.manifest)
        store.bind(source.manifest)
        self.put(store, source, 3)
        self.put(store, source, 1)
        stage = store.base._cp.stage_name
        self.assertEqual(store.bits, 0b1010)
        store.close()
        with open(self.state / os.fsdecode(stage), "r+b") as file:
            file.seek(f.SHARD_SIZE)
            file.write(b"corrupt")
            file.flush()
            os.fsync(file.fileno())
        resumed = self.store(source.manifest)
        self.assertEqual(resumed.bits, 0b1000)
        self.assertEqual(resumed.resumed_from, 0)
        self.assertEqual(resumed.resumed_bytes, f.SHARD_SIZE)
        self.assertFalse(self.output.exists())
        for index in (2, 0, 1):
            self.put(resumed, source, index)
        resumed.advance()
        receipt = resumed.commit()
        self.assertEqual(receipt.merkle_root, source.manifest.merkle_root)

    def test_complete_window_journal_crash_advances_before_status(self):
        source = self.source(b"x" * 70000)
        store = self.store(source.manifest)
        store.bind(source.manifest)
        for index in (1, 0):
            self.put(store, source, index)
        self.assertEqual(store.offset, 0)
        store.close()
        resumed = self.store(source.manifest)
        self.assertEqual(resumed.offset, 70000)
        self.assertEqual(resumed.resumed_from, 70000)
        self.assertEqual(int.from_bytes(resumed.status()[:8], "big"), 70000)
        self.assertFalse(self.output.exists())
        resumed.commit()

    def test_prefix_advance_before_journal_reset_recovers_without_rewrite(self):
        source = self.source(b"z" * 70000)
        store = self.store(source.manifest)
        store.bind(source.manifest)
        for index in (0, 1):
            self.put(store, source, index)
        with patch.object(store, "_write_journal", side_effect=OSError("crash after prefix")):
            with self.assertRaisesRegex(OSError, "after prefix"):
                store.advance()
        store.close()
        resumed = self.store(source.manifest)
        self.assertEqual(resumed.offset, 70000)
        self.assertEqual(resumed.bits, 0)
        resumed.commit()
        self.assertEqual(self.output.read_bytes(), b"z" * 70000)

    def test_journal_and_profile_binding_fail_without_truncating_tail(self):
        source = self.source(b"y" * 200000)
        store = self.store(source.manifest)
        store.bind(source.manifest)
        self.put(store, source, 2)
        stage = self.state / os.fsdecode(store.base._cp.stage_name)
        store.close()
        size = stage.stat().st_size
        with self.assertRaisesRegex(ValueError, "QLF6"):
            old.Store(self.output, self.state, self.receiver, self.sender.public_key())
        raw = bytearray((self.state / "qlf6.window").read_bytes())
        raw[37] ^= 1
        (self.state / "qlf6.window").write_bytes(raw)
        with self.assertRaisesRegex(ValueError, "journal"):
            self.store(source.manifest)
        self.assertEqual(stage.stat().st_size, size)

    def test_wrong_merkle_never_publishes_even_with_matching_conventional_hash(self):
        source = self.source(b"full conventional digest is insufficient")
        manifest = replace(source.manifest, merkle_root=bytes(32))
        store = self.store(manifest)
        store.bind(manifest)
        data = source.shard(0, 0)
        store.accept_shard(0, data, sha256(data).digest(), len(data))
        store.advance()
        with self.assertRaisesRegex(ValueError, "Merkle"):
            store.commit()
        self.assertFalse(self.output.exists())

    def test_data_context_operation_and_literal_mode_are_bound_before_decode(self):
        source = self.source(b"a" * 70000, literal_only=True)
        _, frame = f._encode_shard(source, 0, f.Lease(0, 0, 1))
        payload = frame[5:]
        self.assertEqual(len(f._decode_shard(source.manifest, 0, 3, payload, literal=True)[1]), 65536)
        for position in (f._DATA.size + 8, f._DATA.size + 40, f._DATA.size + 56):
            bad = bytearray(payload)
            bad[position] ^= 1
            with self.subTest(position=position), self.assertRaises(ValueError):
                f._decode_shard(source.manifest, 0, 3, bytes(bad), literal=True)
        with self.assertRaises(ValueError):
            f._decode_shard(source.manifest, 0, 3, payload, literal=False)

    def test_fin_is_not_reset_evidence(self):
        class Connection:
            def poll(self, end):
                return session.Event("StreamFinished", stream=3)
        link = f._Link(Connection(), sending=False)
        with self.assertRaisesRegex(ValueError, "quiescence"):
            link.poll(time.monotonic() + 1)

    def test_control_fin_is_terminal_and_stream_priorities_are_exact(self):
        for stream in (1, 3, 5, 7, 9):
            expected = session.Priority.INTERACTIVE if stream == 1 else session.Priority.BULK
            for priority in session.Priority:
                connection = SimpleNamespace(poll=lambda end, stream=stream, priority=priority:
                                             session.Event("StreamOpened", stream=stream, priority=priority))
                link = f._Link(connection, sending=False)
                if priority == expected:
                    self.assertIsNone(link.poll(time.monotonic() + 1))
                else:
                    with self.subTest(stream=stream, priority=priority), self.assertRaisesRegex(ValueError, "priority"):
                        link.poll(time.monotonic() + 1)
        connection = SimpleNamespace(poll=lambda end: session.Event("StreamFinished", stream=1))
        with self.assertRaisesRegex(ValueError, "control FIN"):
            f._Link(connection, sending=False).poll(time.monotonic() + 1)
        connection = SimpleNamespace(poll=lambda end: session.Event("StreamReset", stream=1))
        with self.assertRaises(f._Reconnect):
            f._Link(connection, sending=False).poll(time.monotonic() + 1)

    def test_actual_lane_failure_reclaims_only_after_reset_and_quiescence(self):
        encode = f._encode_shard
        failed = []

        def fail_first_lane(source, base, lease):
            if lease.lane == 0 and not failed:
                failed.append(lease)
                raise f._LaneFailure()
            return encode(source, base, lease)

        with patch.object(f, "_encode_shard", side_effect=fail_first_lane):
            sender, receiver, metrics = self.transfer(b"q" * (f.SHARD_SIZE * 12 + 1))
        self.assertEqual(len(failed), 1)
        self.assertEqual(sender.recovered_lanes, 1)
        self.assertGreater(sender.reassigned_shards, 0)
        self.assertEqual(sender.reassigned_shards, receiver.reassigned_shards)
        self.assertTrue(any(item["active_lanes"] == 3 for item in metrics))

    def test_source_metrics_show_partial_progress_and_exact_final_receipt_despite_callback_errors(self):
        encode = f._encode_shard
        failed, updates = [], []

        def fail_first_lane(source, base, lease):
            if lease.lane == 0 and not failed:
                failed.append(lease)
                raise f._LaneFailure()
            return encode(source, base, lease)

        def report(values):
            updates.append(values)
            raise RuntimeError("diagnostic callback cannot change the outcome")

        data = b"m" * (12 * f.SHARD_SIZE + 1)
        with patch.object(f, "_encode_shard", side_effect=fail_first_lane):
            receipt, receiver, _ = self.transfer(data, source_metrics=report)
        self.assertEqual([item["verified_shards"] for item in updates],
                         sorted(item["verified_shards"] for item in updates))
        self.assertEqual([item["durable_prefix"] for item in updates],
                         sorted(item["durable_prefix"] for item in updates))
        self.assertTrue(any(0 < item["verified_shards"] < receipt.verified_shards
                            and item["durable_prefix"] == 0 for item in updates))
        self.assertTrue(any(item["active_lanes"] == 3 for item in updates[:-1]))
        for item in updates[:-1]:
            self.assertEqual(set(item), {"verified_shards", "durable_prefix", "active_lanes"})
        self.assertEqual(updates[-1], {"verified_shards": receiver.verified_shards,
                                     "durable_prefix": len(data), "active_lanes": 3,
                                     "encoded_size": receiver.encoded_size,
                                     "reassigned_shards": receiver.reassigned_shards,
                                     "recovered_lanes": receiver.recovered_lanes})
        self.assertEqual(receipt.recovered_lanes, 1)
        self.assertGreater(receipt.reassigned_shards, 0)

    def test_grant_crossing_local_retirement_never_restarts_producer(self):
        source = self.source(b"c" * 70000)
        controls, writes, resets = [], [], []
        connection = SimpleNamespace(write_stream=lambda stream, frame: writes.append((stream, frame)),
                                     reset_stream=lambda stream, code: resets.append((stream, code)))
        link = SimpleNamespace(connection=connection, control=lambda kind, body: controls.append((kind, body)))
        state = {"confirmed": 0, "resumed_from": None, "attempt_base": None,
                 "attempts": bytearray(f.MAX_SHARDS)}
        sender = f._Sender(link, source, state, None, None)
        sender.handle((1, f.STATUS, bytes(8) + sha256(b"").digest() + struct.pack(">H", 2) + bytes(16)))

        def grant(lane, entries):
            body = struct.pack(">QBBH", 0, lane, 2, len(entries))
            body += b"".join(struct.pack(">HBB", index, attempt, 0) for index, attempt in entries)
            sender.handle((1, f.GRANT, body))

        grant(0, [(0, 1)])
        with patch.object(f, "_encode_shard", side_effect=f._LaneFailure()):
            sender.produce()
        grant(0, [(1, 1)])
        sender.produce()
        self.assertEqual(state["attempts"][:2], bytearray([1, 1]))
        self.assertEqual(writes, [])
        self.assertEqual(sender.jobs, {})
        self.assertEqual(len(resets), 1)
        grant(1, [(0, 2), (1, 2)])
        sender.produce()
        self.assertEqual(state["attempts"][:2], bytearray([2, 2]))
        self.assertEqual([stream for stream, _ in writes], [5, 5])

    def test_all_lane_failure_uses_fresh_association_and_preserves_attempts(self):
        encode, grant, connect = f._encode_shard, f._Receiver.grant, session.connect
        failed, attempts, associations, first_owner, retired = set(), [], [], [], []

        def observed_connect(*args, **kwargs):
            connection = connect(*args, **kwargs)
            associations.append(connection._data_sid)
            return connection

        def simultaneous_outage(receiver):
            # Model one simultaneous four-lane outage. Without this boundary,
            # staggered RESET/QUIESCED delivery can spend a shard's retry budget
            # on other lanes whose first producer failure is still pending.
            if first_owner and receiver is first_owner[0]:
                if len(receiver.retired) != f.LANES:
                    return
                retired.append((set(receiver.reset_seen), set(receiver.quiesced)))
            grant(receiver)
            if not first_owner and receiver.granted:
                first_owner.append(receiver)

        def fail_once_each_lane(source, base, lease):
            attempts.append((len(associations), lease.index, lease.lane, lease.attempt))
            if lease.lane not in failed:
                failed.add(lease.lane)
                raise f._LaneFailure()
            return encode(source, base, lease)

        with (patch.object(f, "_encode_shard", side_effect=fail_once_each_lane),
              patch.object(f._Receiver, "grant", simultaneous_outage),
              patch.object(session, "connect", side_effect=observed_connect)):
            sender, receiver, _ = self.transfer(b"r" * (f.SHARD_SIZE * 12), timeout=2)
        self.assertEqual(failed, {0, 1, 2, 3})
        self.assertEqual(retired, [({0, 1, 2, 3}, {0, 1, 2, 3})])
        self.assertEqual(len(associations), 2)
        self.assertNotEqual(associations[0], associations[1])
        self.assertEqual(sender, receiver)
        self.assertEqual(sender.recovered_lanes, 4)
        self.assertEqual({attempt for association, _, _, attempt in attempts if association == 1}, {1})
        self.assertEqual({index for association, index, _, _ in attempts if association == 2}, set(range(12)))
        self.assertEqual({attempt for association, _, _, attempt in attempts if association == 2}, {2})
        self.assertLessEqual(max(attempt for _, _, _, attempt in attempts), 4)

    def test_window_boundary_rotation_uses_fresh_qls6_keys(self):
        connect = session.connect
        calls = []

        def observed(*args, **kwargs):
            result = connect(*args, **kwargs)
            calls.append(result._data_sid)
            return result

        with patch.object(f, "ROTATE_WINDOWS", 1), patch.object(session, "connect", side_effect=observed):
            sender, _, _ = self.transfer(b"\0" * (f.BLOCK_SIZE + 17), timeout=5)
        self.assertEqual(len(calls), 2)
        self.assertNotEqual(calls[0], calls[1])
        self.assertEqual(sender.verified_shards, 129)

    def test_empty_transfer_and_reaffirmation_commit_without_final_window(self):
        first, _, _ = self.transfer(b"")
        second, _, _ = self.transfer(b"")
        self.assertEqual(first.verified_shards, 0)
        self.assertEqual(second.encoded_size, 0)
        self.assertEqual(second.resumed_bytes, 0)

    def test_committed_reaffirmation_has_no_new_shard_payload(self):
        data = b"verified" * 10000
        self.transfer(data)
        receipt, _, _ = self.transfer(data)
        self.assertEqual(receipt.resumed_from, len(data))
        self.assertEqual(receipt.resumed_bytes, len(data))
        self.assertEqual(receipt.encoded_size, 0)


if __name__ == "__main__":
    unittest.main()
