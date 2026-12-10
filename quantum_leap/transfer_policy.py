# SPDX-License-Identifier: CPAL-1.0
#
# Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.
# Original Code: Quantum Leap. Original Developer: Blaine Bouvier.
# Licensed under the Common Public Attribution License Version 1.0.

"""Bounded transfer scheduling and streaming SRP/3-compatible Merkle roots.

The grant heuristic, exclusive work ownership and Merkle domains are adapted
from Shard Rush 0.4.0 (CPAL-1.0), by Blaine Bouvier, commit
53678038fe573396e9e6fbb141bbc9543074fed0, src/srp3.hpp and src/peer.cpp:
https://github.com/WebWalker3D/Shard-Rush/tree/53678038fe573396e9e6fbb141bbc9543074fed0

These are local policy primitives, not a wire protocol or an authentication
layer. A transfer must authenticate geometry and the expected manifest, verify
each shard before recording it, enforce its aggregate byte/pacing budget and
serialize scheduler access. A lane failure is reclaimable only after its worker
has actually stopped all reads and writes; ``worker_unwound`` records that
external lifecycle fact rather than stopping a worker itself.
"""

from collections import deque
from dataclasses import dataclass
from hashlib import sha256
from itertools import islice
import math


MAX_ATTEMPTS = 4
MAX_SHARDS = 4096
MAX_LANES = 8
MAX_GRANT = 256
MAX_DEPTH = 8
MERKLE_DOMAIN = b"SRP/3 merkle manifest\0"
_U64_MAX = (1 << 64) - 1
_MISSING, _ASSIGNED, _VERIFIED = range(3)
_ACTIVE, _DRAINING, _RETIRED = range(3)
_NO_OWNER = 255


def _uint(value, maximum, name, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"invalid {name}")
    return value


def _float(value, name):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"invalid {name}")
    try:
        return float(value)
    except OverflowError as exc:
        raise ValueError(f"invalid {name}") from exc


@dataclass(frozen=True, slots=True)
class WindowChoice:
    batch: int
    depth: int


class AdaptiveLaneWindow:
    """Receiver-local verified-byte EWMA; never a congestion-control override.

    Nonpositive/nonfinite elapsed samples and zero-byte samples are ignored.
    Missing/nonfinite RTT is represented by zero; finite RTT is clamped to
    [0, 2] seconds. A choice of 1/1 for zero remaining work does not create work:
    the scheduler still returns an empty grant. Limits are fixed at construction.
    """

    def __init__(self, max_batch, max_depth):
        self._maximum = _uint(max_batch, MAX_GRANT, "maximum batch", 1)
        self._depth = _uint(max_depth, MAX_DEPTH, "maximum depth", 1)
        self._rate = 0.0

    def observe(self, verified_bytes, elapsed_seconds):
        _uint(verified_bytes, _U64_MAX, "verified byte count")
        elapsed = _float(elapsed_seconds, "elapsed seconds")
        if not verified_bytes or not math.isfinite(elapsed) or elapsed <= 0:
            return
        sample = verified_bytes / max(.001, elapsed)
        self._rate = sample if self._rate == 0 else .75 * self._rate + .25 * sample

    def rate_bytes_per_second(self):
        return self._rate

    def choose(self, remaining, lanes, shard_size, rtt_seconds):
        _uint(remaining, _U64_MAX, "remaining shard count")
        _uint(lanes, MAX_LANES, "lane count", 1)
        _uint(shard_size, _U64_MAX, "shard size", 1)
        rtt = _float(rtt_seconds, "RTT seconds")
        if not math.isfinite(rtt):
            rtt = 0.0
        if remaining <= 2 * lanes:
            return WindowChoice(1, 1)
        depth = min(self._depth, max(1, remaining // lanes))
        cap = min(self._maximum, max(1, remaining // (lanes * depth)))
        if self._rate <= 0:
            return WindowChoice(cap, depth)
        horizon = .05 + 2 * min(2.0, max(0.0, rtt))
        desired = math.ceil(self._rate * horizon / shard_size / depth)
        return WindowChoice(min(cap, max(1, desired)), depth)


@dataclass(frozen=True, slots=True)
class Lease:
    """One assignment; its attempt prevents an old worker completing a retry."""

    index: int
    lane: int
    attempt: int


class LeaseScheduler:
    """Exclusive assignments for one bounded window, with no internal threads.

    Retry grants precede fresh indices. Verified indices are never reissued.
    A draining lane retains its assignments until ``worker_unwound``; a valid
    completion may still arrive during that drain. Retired lane IDs are never
    reused in this scheduler. All operations, including file writes followed by
    ``verify``, require the owner's normal synchronization discipline.
    """

    def __init__(self, count, lanes):
        self._count = _uint(count, MAX_SHARDS, "shard count")
        self._lanes = bytearray(_uint(lanes, MAX_LANES, "lane count", 1))
        self._state = bytearray(count)
        self._owner = bytearray([_NO_OWNER]) * count
        self._attempts = bytearray(count)
        self._retries = deque()
        self._cursor = 0
        self._started = False
        self._verified = self._assigned = self._reassigned = self._recovered = 0

    def _lane(self, lane):
        return _uint(lane, len(self._lanes) - 1, "lane index")

    def total_count(self):
        return self._count

    def verified_count(self):
        return self._verified

    def remaining_count(self):
        return self._count - self._verified

    def assigned_count(self):
        return self._assigned

    def reassigned_shards(self):
        """Assignments returned after a failed worker unwinds, as in SRP/3."""
        return self._reassigned

    def recovered_lanes(self):
        return self._recovered

    def attempts(self, index):
        _uint(index, self._count - 1, "shard index")
        return self._attempts[index]

    def restore_attempts(self, index, count):
        """Carry an unfinished shard's attempt budget across reassociation.

        Call before any grant, for missing indices only. Repeated restoration
        cannot lower a count. The caller supplies trusted local transfer state;
        rebuilding a scheduler must not reset an unfinished shard's budget.
        """
        _uint(index, self._count - 1, "shard index")
        _uint(count, MAX_ATTEMPTS, "restored attempt count")
        if self._started or self._state[index] != _MISSING:
            raise ValueError("attempts can only be restored for unscheduled missing shards")
        if count < self._attempts[index]:
            raise ValueError("cannot lower a restored attempt count")
        self._attempts[index] = count

    def restore_verified(self, index):
        """Preload one independently revalidated shard before the first grant."""
        _uint(index, self._count - 1, "shard index")
        if self._started:
            raise ValueError("cannot restore verified shards after scheduling starts")
        if self._state[index] != _MISSING:
            raise ValueError("duplicate restored shard")
        self._state[index] = _VERIFIED
        self._verified += 1

    def grant(self, lane, limit):
        self._lane(lane)
        _uint(limit, MAX_GRANT, "grant limit", 1)
        if self._lanes[lane] != _ACTIVE:
            raise ValueError("cannot grant work to a draining or retired lane")
        indices = list(islice(self._retries, limit))
        retries = len(indices)
        cursor = self._cursor
        while len(indices) < limit and cursor < self._count:
            if self._state[cursor] == _MISSING:
                indices.append(cursor)
            cursor += 1
        # Validate the complete grant before consuming a retry or mutating state.
        if any(self._attempts[index] >= MAX_ATTEMPTS for index in indices):
            raise ValueError("shard retry budget exhausted")
        self._started = True
        self._cursor = cursor
        for _ in range(retries):
            self._retries.popleft()
        result = []
        for index in indices:
            self._attempts[index] += 1
            self._owner[index] = lane
            self._state[index] = _ASSIGNED
            result.append(Lease(index, lane, self._attempts[index]))
        self._assigned += len(result)
        return result

    def verify(self, lease):
        if not isinstance(lease, Lease):
            raise ValueError("invalid shard lease")
        _uint(lease.index, self._count - 1, "shard index")
        self._lane(lease.lane)
        _uint(lease.attempt, MAX_ATTEMPTS, "lease attempt", 1)
        index = lease.index
        if (self._state[index] != _ASSIGNED or self._owner[index] != lease.lane
                or self._attempts[index] != lease.attempt):
            raise ValueError("stale or unowned shard lease")
        self._state[index] = _VERIFIED
        self._owner[index] = _NO_OWNER
        self._assigned -= 1
        self._verified += 1

    def begin_failure(self, lane):
        self._lane(lane)
        if self._lanes[lane] != _ACTIVE:
            raise ValueError("lane is already draining or retired")
        self._lanes[lane] = _DRAINING

    def worker_unwound(self, lane):
        """Record actual worker quiescence; return unfinished indices to retries."""
        self._lane(lane)
        if self._lanes[lane] != _DRAINING:
            raise ValueError("lane must begin failure before worker unwind")
        released = []
        for index in range(self._count):
            if self._state[index] == _ASSIGNED and self._owner[index] == lane:
                self._state[index] = _MISSING
                self._owner[index] = _NO_OWNER
                released.append(index)
        self._retries.extend(released)
        self._assigned -= len(released)
        self._reassigned += len(released)
        self._recovered += 1
        self._lanes[lane] = _RETIRED
        return released


def _parent(left, right):
    return sha256(b"\x01" + left + right).digest()


class MerkleAccumulator:
    """Ordered SHA-256 shard hashes, using at most 64 retained subtree hashes.

    ``push`` accepts an already verified SHA-256 digest at the next global shard
    index. It never reads file content. Geometry and digests must be authenticated
    by the caller; this root is not the conventional SHA-256 of the whole file.
    ``root`` is non-consuming and succeeds only after the complete geometry.
    """

    def __init__(self, total_size, shard_size):
        self._total = _uint(total_size, _U64_MAX, "total size")
        self._shard = _uint(shard_size, _U64_MAX, "shard size", 1)
        self._expected = total_size // shard_size + bool(total_size % shard_size)
        self._count = 0
        self._peaks = [None] * 64

    def count(self):
        return self._count

    def expected_count(self):
        return self._expected

    def push(self, index, shard_hash):
        _uint(index, _U64_MAX, "shard index")
        if not isinstance(shard_hash, bytes) or len(shard_hash) != 32:
            raise ValueError("shard hash must be 32 bytes")
        if self._count >= self._expected or index != self._count:
            raise ValueError("shard index is not the next manifest index")
        value = sha256(b"\x00" + index.to_bytes(8, "big") + shard_hash).digest()
        level = 0
        while self._peaks[level] is not None:
            value = _parent(self._peaks[level], value)
            self._peaks[level] = None
            level += 1
        self._peaks[level] = value
        self._count += 1

    def root(self):
        if self._count != self._expected:
            raise ValueError("manifest is incomplete")
        value = None
        height = 0
        for level, peak in enumerate(self._peaks):
            if peak is None:
                continue
            if value is None:
                value, height = peak, level
                continue
            while height < level:
                value = _parent(value, value)
                height += 1
            value = _parent(peak, value)
            height = level + 1
        if value is None:
            value = sha256(b"\x02").digest()
        return sha256(MERKLE_DOMAIN + self._total.to_bytes(8, "big")
                      + self._shard.to_bytes(8, "big")
                      + self._count.to_bytes(8, "big") + value).digest()
