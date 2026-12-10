# SPDX-License-Identifier: CPAL-1.0
#
# Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.
# Original Code: Quantum Leap. Original Developer: Blaine Bouvier.
# Licensed under the Common Public Attribution License Version 1.0.

"""Independent tree vectors and bounded exclusive-work scheduling regressions."""

from hashlib import sha256
import math
from pathlib import Path
import random
from unittest import TestCase

from quantum_leap import transfer_policy as p


def reference_root(total, size, hashes):
    """Full tree, independently of the production streaming peak accumulator."""
    nodes = [sha256(b"\x00" + i.to_bytes(8, "big") + value).digest()
             for i, value in enumerate(hashes)]
    while len(nodes) > 1:
        if len(nodes) % 2:
            nodes.append(nodes[-1])
        nodes = [sha256(b"\x01" + nodes[i] + nodes[i + 1]).digest()
                 for i in range(0, len(nodes), 2)]
    tree = nodes[0] if nodes else sha256(b"\x02").digest()
    return sha256(b"SRP/3 merkle manifest\0" + total.to_bytes(8, "big")
                  + size.to_bytes(8, "big") + len(hashes).to_bytes(8, "big") + tree).digest()


class TransferPolicy(TestCase):
    def test_shared_fixed_vectors(self):
        counts = {"merkle": 0, "window": 0}
        for line in Path(__file__).with_name("transfer_policy_vectors.tsv").read_text().splitlines():
            if line.startswith("#") or not line:
                continue
            fields = line.split("\t")
            kind, name = fields[:2]
            with self.subTest(name=name):
                if kind == "merkle":
                    _, _, total, size, encoded_hashes, expected = fields
                    hashes = [] if encoded_hashes == "-" else [
                        bytes.fromhex(value) for value in encoded_hashes.split(",")]
                    accumulator = p.MerkleAccumulator(int(total), int(size))
                    for index, value in enumerate(hashes):
                        accumulator.push(index, value)
                    self.assertEqual(accumulator.count(), len(hashes))
                    self.assertEqual(accumulator.expected_count(), len(hashes))
                    self.assertEqual(accumulator.root().hex(), expected)
                    self.assertEqual(accumulator.root(), reference_root(int(total), int(size), hashes))
                elif kind == "window":
                    _, _, maximum, depth, samples, remaining, lanes, size, rtt, batch, expected_depth = fields
                    window = p.AdaptiveLaneWindow(int(maximum), int(depth))
                    if samples != "-":
                        for sample in samples.split(","):
                            count, elapsed = sample.split(":")
                            window.observe(int(count), float(elapsed))
                    self.assertEqual(window.choose(int(remaining), int(lanes), int(size), float(rtt)),
                                     p.WindowChoice(int(batch), int(expected_depth)))
                else:
                    self.fail(f"unknown shared vector {kind}")
                counts[kind] += 1
        self.assertEqual(counts, {"merkle": 16, "window": 11})

    def test_streaming_merkle_matches_every_small_tree_and_logarithmic_storage(self):
        for count in range(130):
            hashes = [sha256(b"tree" + i.to_bytes(8, "big")).digest() for i in range(count)]
            total = count * 31 - 7 if count else 0
            accumulator = p.MerkleAccumulator(total, 31)
            for i, value in enumerate(hashes):
                accumulator.push(i, value)
                self.assertEqual(sum(peak is not None for peak in accumulator._peaks), (i + 1).bit_count())
            self.assertEqual(accumulator.root(), reference_root(total, 31, hashes))
        accumulator = p.MerkleAccumulator(4097, 1)
        for index in range(4097):
            accumulator.push(index, sha256(index.to_bytes(8, "big")).digest())
        self.assertEqual(len(accumulator._peaks), 64)
        self.assertEqual(sum(peak is not None for peak in accumulator._peaks), 2)

    def test_merkle_index_geometry_and_completion_are_bound(self):
        digest = sha256(b"payload").digest()
        accumulator = p.MerkleAccumulator(3, 2)
        with self.assertRaisesRegex(ValueError, "incomplete"):
            accumulator.root()
        with self.assertRaises(ValueError):
            accumulator.push(1, digest)
        for invalid in (b"", bytes(31), bytes(33), "x" * 32, bytearray(32)):
            with self.assertRaises(ValueError):
                accumulator.push(0, invalid)
        self.assertEqual(accumulator.count(), 0)
        accumulator.push(0, digest)
        with self.assertRaises(ValueError):
            accumulator.push(0, digest)
        with self.assertRaises(ValueError):
            accumulator.root()
        accumulator.push(1, digest)
        expected = accumulator.root()
        with self.assertRaises(ValueError):
            accumulator.push(2, digest)
        self.assertEqual(accumulator.root(), expected)
        other = p.MerkleAccumulator(4, 2)
        other.push(0, digest)
        other.push(1, digest)
        self.assertNotEqual(other.root(), expected)
        huge = p.MerkleAccumulator((1 << 64) - 1, 1)
        self.assertEqual(huge.expected_count(), (1 << 64) - 1)
        self.assertEqual(huge.count(), 0)
        with self.assertRaises(ValueError):
            huge.root()

    def test_merkle_rejects_unrepresentable_geometry(self):
        for total, size in ((-1, 1), (0, 0), (1 << 64, 1), (0, 1 << 64), (True, 1), (1, False)):
            with self.subTest(total=total, size=size), self.assertRaises(ValueError):
                p.MerkleAccumulator(total, size)

    def test_window_ewma_bad_samples_and_rtt_are_bounded(self):
        window = p.AdaptiveLaneWindow(64, 4)
        window.observe(1024, .25)
        self.assertEqual(window.rate_bytes_per_second(), 4096.)
        for count, elapsed in ((0, .1), (1, 0), (1, -1), (1, math.nan), (1, math.inf)):
            window.observe(count, elapsed)
        self.assertEqual(window.rate_bytes_per_second(), 4096.)
        window.observe(1024, 1.)
        self.assertEqual(window.rate_bytes_per_second(), 3328.)
        for rtt in (-100, 0, math.nan, math.inf):
            self.assertEqual(window.choose(1000, 4, 65536, rtt), window.choose(1000, 4, 65536, 0))
        window.observe((1 << 64) - 1, .000000001)
        for remaining in (0, 1, 8, 9, 128, 4096, (1 << 64) - 1):
            for lanes in range(1, p.MAX_LANES + 1):
                choice = window.choose(remaining, lanes, 1, 500.)
                self.assertTrue(1 <= choice.batch <= 64)
                self.assertTrue(1 <= choice.depth <= 4)
                if remaining <= 2 * lanes:
                    self.assertEqual(choice, p.WindowChoice(1, 1))

    def test_window_rejects_invalid_limits_and_geometry(self):
        for maximum, depth in ((0, 1), (257, 1), (1, 0), (1, 9), (True, 1)):
            with self.assertRaises(ValueError):
                p.AdaptiveLaneWindow(maximum, depth)
        window = p.AdaptiveLaneWindow(64, 4)
        for remaining, lanes, size in ((-1, 1, 1), (1 << 64, 1, 1), (1, 0, 1), (1, 9, 1), (1, 1, 0)):
            with self.assertRaises(ValueError):
                window.choose(remaining, lanes, size, .1)
        with self.assertRaises(ValueError):
            window.observe(-1, 1)
        with self.assertRaises(ValueError):
            window.choose(1, 1, 1, "bad")

    def test_verified_restore_is_before_scheduling_and_never_reissued(self):
        scheduler = p.LeaseScheduler(6, 2)
        scheduler.restore_verified(1)
        scheduler.restore_verified(4)
        with self.assertRaises(ValueError):
            scheduler.restore_verified(1)
        self.assertEqual(scheduler.verified_count(), 2)
        first = scheduler.grant(0, 2)
        second = scheduler.grant(1, 256)
        self.assertEqual([lease.index for lease in first], [0, 2])
        self.assertEqual([lease.index for lease in second], [3, 5])
        with self.assertRaises(ValueError):
            scheduler.restore_verified(5)
        for lease in first + second:
            scheduler.verify(lease)
        with self.assertRaises(ValueError):
            scheduler.verify(first[0])
        self.assertEqual(scheduler.verified_count(), 6)
        self.assertEqual(scheduler.remaining_count(), 0)
        self.assertEqual(scheduler.assigned_count(), 0)
        self.assertEqual(scheduler.grant(0, 256), [])

    def test_failure_retains_ownership_until_unwind_and_stale_completion_rejects(self):
        scheduler = p.LeaseScheduler(5, 3)
        old = scheduler.grant(0, 3)
        scheduler.verify(old[0])
        scheduler.begin_failure(0)
        with self.assertRaises(ValueError):
            scheduler.grant(0, 1)
        fresh = scheduler.grant(1, 256)
        self.assertEqual([lease.index for lease in fresh], [3, 4])
        self.assertEqual(scheduler.grant(2, 1), [])
        # A worker that finishes while draining still owns its prior lease.
        scheduler.verify(old[1])
        self.assertEqual(scheduler.worker_unwound(0), [2])
        retry = scheduler.grant(2, 256)
        self.assertEqual(retry, [p.Lease(2, 2, 2)])
        with self.assertRaisesRegex(ValueError, "stale"):
            scheduler.verify(old[2])
        with self.assertRaises(ValueError):
            scheduler.worker_unwound(0)
        self.assertEqual(scheduler.reassigned_shards(), 1)
        self.assertEqual(scheduler.recovered_lanes(), 1)
        for lease in fresh + retry:
            scheduler.verify(lease)
        self.assertEqual(scheduler.verified_count(), 5)
        self.assertEqual(scheduler.assigned_count(), 0)

    def test_retry_budget_is_four_and_rejected_grant_is_atomic(self):
        scheduler = p.LeaseScheduler(2, 8)
        for attempt in range(1, 5):
            lane = attempt - 1
            self.assertEqual(scheduler.grant(lane, 1), [p.Lease(0, lane, attempt)])
            scheduler.begin_failure(lane)
            self.assertEqual(scheduler.worker_unwound(lane), [0])
        with self.assertRaisesRegex(ValueError, "budget"):
            scheduler.grant(4, 2)
        self.assertEqual(scheduler.assigned_count(), 0)
        self.assertEqual(scheduler.remaining_count(), 2)
        self.assertEqual(scheduler.reassigned_shards(), 4)
        self.assertEqual(scheduler.recovered_lanes(), 4)
        # A failed grant did not silently consume the exhausted retry.
        with self.assertRaisesRegex(ValueError, "budget"):
            scheduler.grant(5, 1)

    def test_scheduler_bounds_and_unowned_completions(self):
        for count, lanes in ((4097, 1), (-1, 1), (1, 0), (1, 9), (True, 1)):
            with self.assertRaises(ValueError):
                p.LeaseScheduler(count, lanes)
        scheduler = p.LeaseScheduler(1, 1)
        for lane, limit in ((0, 0), (0, 257), (1, 1)):
            with self.assertRaises(ValueError):
                scheduler.grant(lane, limit)
        with self.assertRaises(ValueError):
            scheduler.worker_unwound(0)
        for lease in (p.Lease(0, 0, 1), p.Lease(0, 0, 0), p.Lease(0, 1, 1), p.Lease(1, 0, 1), None):
            with self.assertRaises(ValueError):
                scheduler.verify(lease)
        # Invalid calls do not seal the restore phase.
        scheduler.restore_verified(0)
        self.assertEqual(scheduler.grant(0, 1), [])
        empty = p.LeaseScheduler(0, 1)
        self.assertEqual(empty.remaining_count(), 0)
        self.assertEqual(empty.grant(0, 1), [])

    def test_deterministic_scheduler_state_sequences_keep_exclusive_ownership(self):
        for seed in range(20):
            rng = random.Random(seed)
            scheduler = p.LeaseScheduler(47, 8)
            verified = {3, 11, 29}
            for index in verified:
                scheduler.restore_verified(index)
            owned = {}
            active = list(range(8))
            for _ in range(300):
                if not active or scheduler.remaining_count() == 0:
                    break
                lane = rng.choice(active)
                if owned and rng.randrange(3) == 0:
                    index = rng.choice(list(owned))
                    scheduler.verify(owned.pop(index))
                    verified.add(index)
                elif rng.randrange(9) == 0:
                    scheduler.begin_failure(lane)
                    expected = sorted(index for index, lease in owned.items() if lease.lane == lane)
                    self.assertEqual(scheduler.worker_unwound(lane), expected)
                    for index in expected:
                        del owned[index]
                    active.remove(lane)
                else:
                    try:
                        grant = scheduler.grant(lane, rng.randrange(1, 8))
                    except ValueError as exc:
                        self.assertIn("budget", str(exc))
                        break
                    for lease in grant:
                        self.assertNotIn(lease.index, owned)
                        self.assertNotIn(lease.index, verified)
                        self.assertTrue(1 <= lease.attempt <= 4)
                        owned[lease.index] = lease
                self.assertEqual(scheduler.assigned_count(), len(owned))
                self.assertEqual(scheduler.verified_count(), len(verified))
                self.assertEqual(scheduler.remaining_count(), 47 - len(verified))

    def test_restored_attempt_budget_survives_reassociation(self):
        scheduler = p.LeaseScheduler(3, 2)
        scheduler.restore_verified(1)
        with self.assertRaises(ValueError):
            scheduler.restore_attempts(1, 1)
        scheduler.restore_attempts(0, 3)
        scheduler.restore_attempts(0, 3)
        with self.assertRaises(ValueError):
            scheduler.restore_attempts(0, 2)
        for index, count in ((3, 1), (0, 5), (0, -1)):
            with self.assertRaises(ValueError):
                scheduler.restore_attempts(index, count)
        self.assertEqual(scheduler.attempts(0), 3)
        lease = scheduler.grant(0, 1)[0]
        self.assertEqual(lease, p.Lease(0, 0, 4))
        self.assertEqual(scheduler.attempts(0), 4)
        with self.assertRaises(ValueError):
            scheduler.restore_attempts(2, 1)
        scheduler.begin_failure(0)
        scheduler.worker_unwound(0)
        replacement = p.LeaseScheduler(3, 2)
        replacement.restore_verified(1)
        replacement.restore_attempts(0, scheduler.attempts(0))
        with self.assertRaisesRegex(ValueError, "budget"):
            replacement.grant(0, 256)
        self.assertEqual(replacement.assigned_count(), 0)
        self.assertEqual(replacement.attempts(2), 0)
        self.assertEqual(replacement.remaining_count(), 2)
