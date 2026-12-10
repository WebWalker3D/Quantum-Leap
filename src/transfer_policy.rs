// SPDX-License-Identifier: CPAL-1.0
//
// Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.
// Original Code: Quantum Leap. Original Developer: Blaine Bouvier.
// Licensed under the Common Public Attribution License Version 1.0.

//! Bounded transfer policy and streaming SRP/3-compatible Merkle roots.
//!
//! The grant heuristic, exclusive work ownership and Merkle domains are adapted
//! from Shard Rush 0.4.0 (CPAL-1.0), by Blaine Bouvier, commit
//! 53678038fe573396e9e6fbb141bbc9543074fed0, src/srp3.hpp and src/peer.cpp:
//! <https://github.com/WebWalker3D/Shard-Rush/tree/53678038fe573396e9e6fbb141bbc9543074fed0>.
//!
//! These local primitives supply neither a wire protocol nor authentication.
//! Callers authenticate geometry and manifests, verify shard contents, enforce
//! aggregate byte/pacing budgets and serialize scheduler/file access. Calling
//! `worker_unwound` records actual worker quiescence; it does not stop a worker.

use crate::invalid;
use sha2::{Digest, Sha256};
use std::{collections::VecDeque, io};

pub const MAX_ATTEMPTS: u8 = 4;
pub const MAX_SHARDS: u64 = 4096;
pub const MAX_LANES: u32 = 8;
pub const MAX_GRANT: u32 = 256;
pub const MAX_DEPTH: u32 = 8;
pub const MERKLE_DOMAIN: &[u8] = b"SRP/3 merkle manifest\0";
const MISSING: u8 = 0;
const ASSIGNED: u8 = 1;
const VERIFIED: u8 = 2;
const ACTIVE: u8 = 0;
const DRAINING: u8 = 1;
const RETIRED: u8 = 2;
const NO_OWNER: u8 = u8::MAX;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WindowChoice {
    pub batch: u32,
    pub depth: u32,
}

/// Receiver-local verified-byte EWMA, not a congestion-control override.
#[derive(Debug)]
pub struct AdaptiveLaneWindow {
    maximum: u32,
    depth: u32,
    rate: f64,
}

impl AdaptiveLaneWindow {
    pub fn new(max_batch: u32, max_depth: u32) -> io::Result<Self> {
        if !(1..=MAX_GRANT).contains(&max_batch) || !(1..=MAX_DEPTH).contains(&max_depth) {
            return Err(invalid("invalid transfer window limits"));
        }
        Ok(Self {
            maximum: max_batch,
            depth: max_depth,
            rate: 0.0,
        })
    }

    /// Ignore zero bytes and nonpositive/nonfinite elapsed samples.
    pub fn observe(&mut self, verified_bytes: u64, elapsed_seconds: f64) {
        if verified_bytes == 0 || !elapsed_seconds.is_finite() || elapsed_seconds <= 0.0 {
            return;
        }
        let sample = verified_bytes as f64 / elapsed_seconds.max(0.001);
        self.rate = if self.rate == 0.0 {
            sample
        } else {
            0.75 * self.rate + 0.25 * sample
        };
    }

    pub fn rate_bytes_per_second(&self) -> f64 {
        self.rate
    }

    /// Unknown/nonfinite RTT means zero; finite RTT is clamped to [0, 2] s.
    /// Zero remaining work still selects 1/1; an empty scheduler grants nothing.
    pub fn choose(
        &self,
        remaining: u64,
        lanes: u32,
        shard_size: u64,
        rtt_seconds: f64,
    ) -> io::Result<WindowChoice> {
        if !(1..=MAX_LANES).contains(&lanes) || shard_size == 0 {
            return Err(invalid("invalid transfer window geometry"));
        }
        if remaining <= 2 * u64::from(lanes) {
            return Ok(WindowChoice { batch: 1, depth: 1 });
        }
        let depth = u64::from(self.depth).min((remaining / u64::from(lanes)).max(1)) as u32;
        let share = (remaining / (u64::from(lanes) * u64::from(depth))).max(1);
        let cap = u64::from(self.maximum).min(share) as u32;
        if self.rate <= 0.0 {
            return Ok(WindowChoice { batch: cap, depth });
        }
        let rtt = if rtt_seconds.is_finite() {
            rtt_seconds.clamp(0.0, 2.0)
        } else {
            0.0
        };
        let horizon = 0.05 + 2.0 * rtt;
        let desired = (self.rate * horizon / shard_size as f64 / f64::from(depth)).ceil();
        Ok(WindowChoice {
            batch: desired.clamp(1.0, f64::from(cap)) as u32,
            depth,
        })
    }
}

/// One assignment; its attempt number rejects completions from old workers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lease {
    pub index: u64,
    pub lane: u32,
    pub attempt: u8,
}

/// Exclusive assignments for one bounded window. No internal threads or locks.
/// A draining worker retains ownership until it has actually unwound. A valid
/// completion is still accepted during the drain. Lane IDs are never recycled.
#[derive(Debug)]
pub struct LeaseScheduler {
    state: Vec<u8>,
    owner: Vec<u8>,
    attempts: Vec<u8>,
    lanes: Vec<u8>,
    retries: VecDeque<u64>,
    cursor: usize,
    started: bool,
    verified: u64,
    assigned: u64,
    reassigned: u64,
    recovered: u64,
}

impl LeaseScheduler {
    pub fn new(count: u64, lanes: u32) -> io::Result<Self> {
        if count > MAX_SHARDS || !(1..=MAX_LANES).contains(&lanes) {
            return Err(invalid("invalid transfer scheduler limits"));
        }
        Ok(Self {
            state: vec![MISSING; count as usize],
            owner: vec![NO_OWNER; count as usize],
            attempts: vec![0; count as usize],
            lanes: vec![ACTIVE; lanes as usize],
            retries: VecDeque::new(),
            cursor: 0,
            started: false,
            verified: 0,
            assigned: 0,
            reassigned: 0,
            recovered: 0,
        })
    }

    fn lane(&self, lane: u32) -> io::Result<usize> {
        if lane as usize >= self.lanes.len() {
            return Err(invalid("invalid lane index"));
        }
        Ok(lane as usize)
    }

    fn index(&self, index: u64) -> io::Result<usize> {
        if index >= self.state.len() as u64 {
            return Err(invalid("invalid shard index"));
        }
        Ok(index as usize)
    }

    pub fn total_count(&self) -> u64 {
        self.state.len() as u64
    }
    pub fn verified_count(&self) -> u64 {
        self.verified
    }
    pub fn remaining_count(&self) -> u64 {
        self.total_count() - self.verified
    }
    pub fn assigned_count(&self) -> u64 {
        self.assigned
    }
    /// Assignments returned after a failed worker unwinds, as in SRP/3.
    pub fn reassigned_shards(&self) -> u64 {
        self.reassigned
    }
    pub fn recovered_lanes(&self) -> u64 {
        self.recovered
    }

    pub fn attempts(&self, index: u64) -> io::Result<u8> {
        Ok(self.attempts[self.index(index)?])
    }

    /// Carry trusted local attempt counts across reassociation, before any grant.
    /// Only missing indices may be restored; a repeated restore cannot lower one.
    pub fn restore_attempts(&mut self, index: u64, count: u8) -> io::Result<()> {
        let index = self.index(index)?;
        if count > MAX_ATTEMPTS {
            return Err(invalid("invalid restored attempt count"));
        }
        if self.started || self.state[index] != MISSING {
            return Err(invalid(
                "attempts can only be restored for unscheduled missing shards",
            ));
        }
        if count < self.attempts[index] {
            return Err(invalid("cannot lower a restored attempt count"));
        }
        self.attempts[index] = count;
        Ok(())
    }

    /// Preload an independently revalidated shard, before the first grant.
    pub fn restore_verified(&mut self, index: u64) -> io::Result<()> {
        let index = self.index(index)?;
        if self.started {
            return Err(invalid(
                "cannot restore verified shards after scheduling starts",
            ));
        }
        if self.state[index] != MISSING {
            return Err(invalid("duplicate restored shard"));
        }
        self.state[index] = VERIFIED;
        self.verified += 1;
        Ok(())
    }

    /// Retry grants precede fresh indices. A rejected grant mutates no state.
    pub fn grant(&mut self, lane: u32, limit: u32) -> io::Result<Vec<Lease>> {
        let lane_index = self.lane(lane)?;
        if !(1..=MAX_GRANT).contains(&limit) {
            return Err(invalid("invalid grant limit"));
        }
        if self.lanes[lane_index] != ACTIVE {
            return Err(invalid("cannot grant work to a draining or retired lane"));
        }
        let mut indices: Vec<u64> = self.retries.iter().take(limit as usize).copied().collect();
        let retries = indices.len();
        let mut cursor = self.cursor;
        while indices.len() < limit as usize && cursor < self.state.len() {
            if self.state[cursor] == MISSING {
                indices.push(cursor as u64);
            }
            cursor += 1;
        }
        if indices
            .iter()
            .any(|&i| self.attempts[i as usize] >= MAX_ATTEMPTS)
        {
            return Err(invalid("shard retry budget exhausted"));
        }
        self.started = true;
        self.cursor = cursor;
        self.retries.drain(..retries);
        let mut result = Vec::with_capacity(indices.len());
        for index in indices {
            let i = index as usize;
            self.attempts[i] += 1;
            self.owner[i] = lane as u8;
            self.state[i] = ASSIGNED;
            result.push(Lease {
                index,
                lane,
                attempt: self.attempts[i],
            });
        }
        self.assigned += result.len() as u64;
        Ok(result)
    }

    pub fn verify(&mut self, lease: Lease) -> io::Result<()> {
        let index = self.index(lease.index)?;
        self.lane(lease.lane)?;
        if !(1..=MAX_ATTEMPTS).contains(&lease.attempt) {
            return Err(invalid("invalid lease attempt"));
        }
        if self.state[index] != ASSIGNED
            || self.owner[index] != lease.lane as u8
            || self.attempts[index] != lease.attempt
        {
            return Err(invalid("stale or unowned shard lease"));
        }
        self.state[index] = VERIFIED;
        self.owner[index] = NO_OWNER;
        self.assigned -= 1;
        self.verified += 1;
        Ok(())
    }

    pub fn begin_failure(&mut self, lane: u32) -> io::Result<()> {
        let lane = self.lane(lane)?;
        if self.lanes[lane] != ACTIVE {
            return Err(invalid("lane is already draining or retired"));
        }
        self.lanes[lane] = DRAINING;
        Ok(())
    }

    /// Record actual worker quiescence, then return unfinished indices to retries.
    pub fn worker_unwound(&mut self, lane: u32) -> io::Result<Vec<u64>> {
        let lane_index = self.lane(lane)?;
        if self.lanes[lane_index] != DRAINING {
            return Err(invalid("lane must begin failure before worker unwind"));
        }
        let mut released = Vec::new();
        for index in 0..self.state.len() {
            if self.state[index] == ASSIGNED && self.owner[index] == lane as u8 {
                self.state[index] = MISSING;
                self.owner[index] = NO_OWNER;
                released.push(index as u64);
            }
        }
        self.retries.extend(released.iter().copied());
        self.assigned -= released.len() as u64;
        self.reassigned += released.len() as u64;
        self.recovered += 1;
        self.lanes[lane_index] = RETIRED;
        Ok(released)
    }
}

fn parent(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update([1]);
    hash.update(left);
    hash.update(right);
    hash.finalize().into()
}

/// Ordered SHA-256 shard hashes, using at most 64 retained subtree hashes.
/// The caller verifies the input digests and authenticates geometry/manifests.
/// This root is not the conventional SHA-256 of the entire file.
#[derive(Clone, Debug)]
pub struct MerkleAccumulator {
    total: u64,
    shard: u64,
    expected: u64,
    count: u64,
    peaks: [Option<[u8; 32]>; 64],
}

impl MerkleAccumulator {
    pub fn new(total_size: u64, shard_size: u64) -> io::Result<Self> {
        if shard_size == 0 {
            return Err(invalid("invalid shard size"));
        }
        let expected = total_size / shard_size + u64::from(!total_size.is_multiple_of(shard_size));
        Ok(Self {
            total: total_size,
            shard: shard_size,
            expected,
            count: 0,
            peaks: [None; 64],
        })
    }

    pub fn count(&self) -> u64 {
        self.count
    }
    pub fn expected_count(&self) -> u64 {
        self.expected
    }

    /// Add one already verified digest at the next global shard index.
    pub fn push(&mut self, index: u64, shard_hash: [u8; 32]) -> io::Result<()> {
        if self.count >= self.expected || index != self.count {
            return Err(invalid("shard index is not the next manifest index"));
        }
        let mut hash = Sha256::new();
        hash.update([0]);
        hash.update(index.to_be_bytes());
        hash.update(shard_hash);
        let mut value: [u8; 32] = hash.finalize().into();
        let mut level = 0;
        while let Some(left) = self.peaks[level].take() {
            value = parent(&left, &value);
            level += 1;
        }
        self.peaks[level] = Some(value);
        self.count += 1;
        Ok(())
    }

    /// Non-consuming final root, available only after the complete geometry.
    pub fn root(&self) -> io::Result<[u8; 32]> {
        if self.count != self.expected {
            return Err(invalid("manifest is incomplete"));
        }
        let mut value = None;
        let mut height = 0;
        for (level, peak) in self.peaks.iter().enumerate() {
            let Some(peak) = peak else {
                continue;
            };
            let Some(mut right) = value else {
                value = Some(*peak);
                height = level;
                continue;
            };
            while height < level {
                right = parent(&right, &right);
                height += 1;
            }
            value = Some(parent(peak, &right));
            height = level + 1;
        }
        let tree = value.unwrap_or_else(|| Sha256::digest([2]).into());
        let mut hash = Sha256::new();
        hash.update(MERKLE_DOMAIN);
        hash.update(self.total.to_be_bytes());
        hash.update(self.shard.to_be_bytes());
        hash.update(self.count.to_be_bytes());
        hash.update(tree);
        Ok(hash.finalize().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(text: &str) -> [u8; 32] {
        assert_eq!(text.len(), 64);
        let mut out = [0; 32];
        for (index, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            out[index] = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
        }
        out
    }

    // Full binary tree, independently of the production streaming peak stack.
    fn reference_root(total: u64, size: u64, hashes: &[[u8; 32]]) -> [u8; 32] {
        let mut nodes: Vec<[u8; 32]> = hashes
            .iter()
            .enumerate()
            .map(|(index, digest)| {
                let mut bytes = vec![0];
                bytes.extend_from_slice(&(index as u64).to_be_bytes());
                bytes.extend_from_slice(digest);
                Sha256::digest(bytes).into()
            })
            .collect();
        while nodes.len() > 1 {
            if !nodes.len().is_multiple_of(2) {
                nodes.push(*nodes.last().unwrap());
            }
            nodes = nodes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| {
                    let mut bytes = vec![1];
                    bytes.extend_from_slice(&pair[0]);
                    bytes.extend_from_slice(&pair[1]);
                    Sha256::digest(bytes).into()
                })
                .collect();
        }
        let tree = nodes
            .first()
            .copied()
            .unwrap_or_else(|| Sha256::digest([2]).into());
        let mut bytes = b"SRP/3 merkle manifest\0".to_vec();
        bytes.extend_from_slice(&total.to_be_bytes());
        bytes.extend_from_slice(&size.to_be_bytes());
        bytes.extend_from_slice(&(hashes.len() as u64).to_be_bytes());
        bytes.extend_from_slice(&tree);
        Sha256::digest(bytes).into()
    }

    #[test]
    fn shared_fixed_vectors() {
        let mut merkle_count = 0;
        let mut window_count = 0;
        for line in include_str!("../tests/transfer_policy_vectors.tsv").lines() {
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            match f[0] {
                "merkle" => {
                    assert_eq!(f.len(), 6);
                    let total = f[2].parse::<u64>().unwrap();
                    let size = f[3].parse::<u64>().unwrap();
                    let hashes: Vec<[u8; 32]> = if f[4] == "-" {
                        Vec::new()
                    } else {
                        f[4].split(',').map(hex32).collect()
                    };
                    let mut accumulator = MerkleAccumulator::new(total, size).unwrap();
                    for (index, digest) in hashes.iter().enumerate() {
                        accumulator.push(index as u64, *digest).unwrap();
                    }
                    assert_eq!(accumulator.count(), hashes.len() as u64, "{}", f[1]);
                    assert_eq!(
                        accumulator.expected_count(),
                        hashes.len() as u64,
                        "{}",
                        f[1]
                    );
                    assert_eq!(accumulator.root().unwrap(), hex32(f[5]), "{}", f[1]);
                    assert_eq!(
                        accumulator.root().unwrap(),
                        reference_root(total, size, &hashes),
                        "{}",
                        f[1]
                    );
                    merkle_count += 1;
                }
                "window" => {
                    assert_eq!(f.len(), 11);
                    let mut window =
                        AdaptiveLaneWindow::new(f[2].parse().unwrap(), f[3].parse().unwrap())
                            .unwrap();
                    if f[4] != "-" {
                        for sample in f[4].split(',') {
                            let (count, elapsed) = sample.split_once(':').unwrap();
                            window.observe(count.parse().unwrap(), elapsed.parse().unwrap());
                        }
                    }
                    let result = window
                        .choose(
                            f[5].parse().unwrap(),
                            f[6].parse().unwrap(),
                            f[7].parse().unwrap(),
                            f[8].parse().unwrap(),
                        )
                        .unwrap();
                    assert_eq!(
                        result,
                        WindowChoice {
                            batch: f[9].parse().unwrap(),
                            depth: f[10].parse().unwrap()
                        },
                        "{}",
                        f[1]
                    );
                    window_count += 1;
                }
                _ => panic!("unknown shared vector"),
            }
        }
        assert_eq!((merkle_count, window_count), (16, 11));
    }

    #[test]
    fn streaming_merkle_matches_every_small_tree_and_logarithmic_storage() {
        for count in 0u64..130 {
            let hashes: Vec<[u8; 32]> = (0..count)
                .map(|index| {
                    let mut bytes = b"tree".to_vec();
                    bytes.extend_from_slice(&index.to_be_bytes());
                    Sha256::digest(bytes).into()
                })
                .collect();
            let total = if count == 0 { 0 } else { count * 31 - 7 };
            let mut accumulator = MerkleAccumulator::new(total, 31).unwrap();
            for (index, digest) in hashes.iter().enumerate() {
                accumulator.push(index as u64, *digest).unwrap();
                assert_eq!(
                    accumulator.peaks.iter().flatten().count(),
                    (index + 1).count_ones() as usize
                );
            }
            assert_eq!(
                accumulator.root().unwrap(),
                reference_root(total, 31, &hashes)
            );
        }
        let mut accumulator = MerkleAccumulator::new(4097, 1).unwrap();
        for index in 0u64..4097 {
            accumulator
                .push(index, Sha256::digest(index.to_be_bytes()).into())
                .unwrap();
        }
        assert_eq!(accumulator.peaks.len(), 64);
        assert_eq!(accumulator.peaks.iter().flatten().count(), 2);
    }

    #[test]
    fn merkle_binds_index_geometry_and_complete_count() {
        let digest = Sha256::digest(b"payload").into();
        let mut accumulator = MerkleAccumulator::new(3, 2).unwrap();
        assert!(accumulator.root().is_err());
        assert!(accumulator.push(1, digest).is_err());
        assert_eq!(accumulator.count(), 0);
        accumulator.push(0, digest).unwrap();
        assert!(accumulator.push(0, digest).is_err());
        assert!(accumulator.root().is_err());
        accumulator.push(1, digest).unwrap();
        let expected = accumulator.root().unwrap();
        assert!(accumulator.push(2, digest).is_err());
        assert_eq!(accumulator.root().unwrap(), expected);
        let mut other = MerkleAccumulator::new(4, 2).unwrap();
        other.push(0, digest).unwrap();
        other.push(1, digest).unwrap();
        assert_ne!(other.root().unwrap(), expected);
        assert!(MerkleAccumulator::new(0, 0).is_err());
        let huge = MerkleAccumulator::new(u64::MAX, 1).unwrap();
        assert_eq!(huge.expected_count(), u64::MAX);
        assert_eq!(huge.count(), 0);
        assert!(huge.root().is_err());
    }

    #[test]
    fn window_ewma_bad_samples_and_rtt_remain_bounded() {
        let mut window = AdaptiveLaneWindow::new(64, 4).unwrap();
        window.observe(1024, 0.25);
        assert_eq!(window.rate_bytes_per_second(), 4096.0);
        for (count, elapsed) in [
            (0, 0.1),
            (1, 0.0),
            (1, -1.0),
            (1, f64::NAN),
            (1, f64::INFINITY),
        ] {
            window.observe(count, elapsed);
        }
        assert_eq!(window.rate_bytes_per_second(), 4096.0);
        window.observe(1024, 1.0);
        assert_eq!(window.rate_bytes_per_second(), 3328.0);
        for rtt in [-100.0, 0.0, f64::NAN, f64::INFINITY] {
            assert_eq!(
                window.choose(1000, 4, 65536, rtt).unwrap(),
                window.choose(1000, 4, 65536, 0.0).unwrap()
            );
        }
        window.observe(u64::MAX, 0.000000001);
        for remaining in [0, 1, 8, 9, 128, 4096, u64::MAX] {
            for lanes in 1..=MAX_LANES {
                let choice = window.choose(remaining, lanes, 1, 500.0).unwrap();
                assert!((1..=64).contains(&choice.batch));
                assert!((1..=4).contains(&choice.depth));
                if remaining <= 2 * u64::from(lanes) {
                    assert_eq!(choice, WindowChoice { batch: 1, depth: 1 });
                }
            }
        }
        for (maximum, depth) in [(0, 1), (257, 1), (1, 0), (1, 9)] {
            assert!(AdaptiveLaneWindow::new(maximum, depth).is_err());
        }
        for (lanes, size) in [(0, 1), (9, 1), (1, 0)] {
            assert!(window.choose(1, lanes, size, 0.1).is_err());
        }
    }

    #[test]
    fn restored_verified_shards_are_never_reissued() {
        let mut scheduler = LeaseScheduler::new(6, 2).unwrap();
        scheduler.restore_verified(1).unwrap();
        scheduler.restore_verified(4).unwrap();
        assert!(scheduler.restore_verified(1).is_err());
        assert_eq!(scheduler.verified_count(), 2);
        let first = scheduler.grant(0, 2).unwrap();
        let second = scheduler.grant(1, 256).unwrap();
        assert_eq!(first.iter().map(|l| l.index).collect::<Vec<_>>(), [0, 2]);
        assert_eq!(second.iter().map(|l| l.index).collect::<Vec<_>>(), [3, 5]);
        assert!(scheduler.restore_verified(5).is_err());
        for lease in first.iter().chain(&second) {
            scheduler.verify(*lease).unwrap();
        }
        assert!(scheduler.verify(first[0]).is_err());
        assert_eq!(scheduler.verified_count(), 6);
        assert_eq!(scheduler.remaining_count(), 0);
        assert_eq!(scheduler.assigned_count(), 0);
        assert!(scheduler.grant(0, 256).unwrap().is_empty());
    }

    #[test]
    fn failure_retains_ownership_until_unwind_and_rejects_stale_completion() {
        let mut scheduler = LeaseScheduler::new(5, 3).unwrap();
        let old = scheduler.grant(0, 3).unwrap();
        scheduler.verify(old[0]).unwrap();
        scheduler.begin_failure(0).unwrap();
        assert!(scheduler.grant(0, 1).is_err());
        let fresh = scheduler.grant(1, 256).unwrap();
        assert_eq!(fresh.iter().map(|l| l.index).collect::<Vec<_>>(), [3, 4]);
        assert!(scheduler.grant(2, 1).unwrap().is_empty());
        scheduler.verify(old[1]).unwrap();
        assert_eq!(scheduler.worker_unwound(0).unwrap(), [2]);
        let retry = scheduler.grant(2, 256).unwrap();
        assert_eq!(
            retry,
            [Lease {
                index: 2,
                lane: 2,
                attempt: 2
            }]
        );
        assert!(scheduler.verify(old[2]).is_err());
        assert!(scheduler.worker_unwound(0).is_err());
        assert_eq!(scheduler.reassigned_shards(), 1);
        assert_eq!(scheduler.recovered_lanes(), 1);
        for lease in fresh.into_iter().chain(retry) {
            scheduler.verify(lease).unwrap();
        }
        assert_eq!(scheduler.verified_count(), 5);
        assert_eq!(scheduler.assigned_count(), 0);
    }

    #[test]
    fn four_attempt_budget_and_atomic_grant_rejection() {
        let mut scheduler = LeaseScheduler::new(2, 8).unwrap();
        for attempt in 1..=4 {
            let lane = u32::from(attempt - 1);
            assert_eq!(
                scheduler.grant(lane, 1).unwrap(),
                [Lease {
                    index: 0,
                    lane,
                    attempt
                }]
            );
            scheduler.begin_failure(lane).unwrap();
            assert_eq!(scheduler.worker_unwound(lane).unwrap(), [0]);
        }
        assert!(
            scheduler
                .grant(4, 2)
                .unwrap_err()
                .to_string()
                .contains("budget")
        );
        assert_eq!(scheduler.assigned_count(), 0);
        assert_eq!(scheduler.remaining_count(), 2);
        assert_eq!(scheduler.reassigned_shards(), 4);
        assert_eq!(scheduler.recovered_lanes(), 4);
        assert!(
            scheduler
                .grant(5, 1)
                .unwrap_err()
                .to_string()
                .contains("budget")
        );
    }

    #[test]
    fn scheduler_bounds_and_unowned_completions() {
        for (count, lanes) in [(4097, 1), (1, 0), (1, 9)] {
            assert!(LeaseScheduler::new(count, lanes).is_err());
        }
        let mut scheduler = LeaseScheduler::new(1, 1).unwrap();
        for (lane, limit) in [(0, 0), (0, 257), (1, 1)] {
            assert!(scheduler.grant(lane, limit).is_err());
        }
        assert!(scheduler.worker_unwound(0).is_err());
        for lease in [
            Lease {
                index: 0,
                lane: 0,
                attempt: 1,
            },
            Lease {
                index: 0,
                lane: 0,
                attempt: 0,
            },
            Lease {
                index: 0,
                lane: 1,
                attempt: 1,
            },
            Lease {
                index: 1,
                lane: 0,
                attempt: 1,
            },
        ] {
            assert!(scheduler.verify(lease).is_err());
        }
        scheduler.restore_verified(0).unwrap();
        assert!(scheduler.grant(0, 1).unwrap().is_empty());
        let mut empty = LeaseScheduler::new(0, 1).unwrap();
        assert_eq!(empty.remaining_count(), 0);
        assert!(empty.grant(0, 1).unwrap().is_empty());
    }

    #[test]
    fn restored_attempt_budget_survives_reassociation() {
        let mut scheduler = LeaseScheduler::new(3, 2).unwrap();
        scheduler.restore_verified(1).unwrap();
        assert!(scheduler.restore_attempts(1, 1).is_err());
        scheduler.restore_attempts(0, 3).unwrap();
        scheduler.restore_attempts(0, 3).unwrap();
        assert!(scheduler.restore_attempts(0, 2).is_err());
        assert!(scheduler.restore_attempts(3, 1).is_err());
        assert!(scheduler.restore_attempts(0, 5).is_err());
        assert_eq!(scheduler.attempts(0).unwrap(), 3);
        let lease = scheduler.grant(0, 1).unwrap()[0];
        assert_eq!(
            lease,
            Lease {
                index: 0,
                lane: 0,
                attempt: 4
            }
        );
        assert_eq!(scheduler.attempts(0).unwrap(), 4);
        assert!(scheduler.restore_attempts(2, 1).is_err());
        scheduler.begin_failure(0).unwrap();
        scheduler.worker_unwound(0).unwrap();
        let mut replacement = LeaseScheduler::new(3, 2).unwrap();
        replacement.restore_verified(1).unwrap();
        replacement
            .restore_attempts(0, scheduler.attempts(0).unwrap())
            .unwrap();
        assert!(
            replacement
                .grant(0, 256)
                .unwrap_err()
                .to_string()
                .contains("budget")
        );
        assert_eq!(replacement.assigned_count(), 0);
        assert_eq!(replacement.attempts(2).unwrap(), 0);
        assert_eq!(replacement.remaining_count(), 2);
    }

    #[test]
    fn all_window_indices_stay_exclusive_across_multiple_lane_failures() {
        let mut scheduler = LeaseScheduler::new(MAX_SHARDS, MAX_LANES).unwrap();
        let mut verified = vec![false; MAX_SHARDS as usize];
        for index in (0..MAX_SHARDS).step_by(7) {
            scheduler.restore_verified(index).unwrap();
            verified[index as usize] = true;
        }
        let mut owned = vec![None; MAX_SHARDS as usize];
        for lane in 0..MAX_LANES {
            for lease in scheduler.grant(lane, MAX_GRANT).unwrap() {
                assert!(!verified[lease.index as usize]);
                assert!(owned[lease.index as usize].replace(lease).is_none());
            }
        }
        for lane in [1, 3, 5] {
            scheduler.begin_failure(lane).unwrap();
            for index in scheduler.worker_unwound(lane).unwrap() {
                assert_eq!(owned[index as usize].take().unwrap().lane, lane);
            }
        }
        for lane in [0, 2, 4, 6, 7] {
            loop {
                let batch = scheduler.grant(lane, MAX_GRANT).unwrap();
                if batch.is_empty() {
                    break;
                }
                for lease in batch {
                    assert!(!verified[lease.index as usize]);
                    assert!(owned[lease.index as usize].replace(lease).is_none());
                }
            }
        }
        for lease in owned.into_iter().flatten() {
            assert!(!verified[lease.index as usize]);
            scheduler.verify(lease).unwrap();
            verified[lease.index as usize] = true;
        }
        assert!(verified.iter().all(|&value| value));
        assert_eq!(scheduler.verified_count(), MAX_SHARDS);
        assert_eq!(scheduler.remaining_count(), 0);
        assert_eq!(scheduler.assigned_count(), 0);
        assert_eq!(scheduler.recovered_lanes(), 3);
        assert_eq!(scheduler.reassigned_shards(), 3 * u64::from(MAX_GRANT));
    }
}
