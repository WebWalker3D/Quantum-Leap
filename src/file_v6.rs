// SPDX-License-Identifier: CPAL-1.0
//
// The contents of this file are subject to the Common Public Attribution License Version 1.0
// (the “License”); you may not use this file except in compliance with the License. You may
// obtain a copy of the License at https://opensource.org/license/CPAL-1.0. The License is
// based on the Mozilla Public License Version 1.1 but Sections 14 and 15 have been added to
// cover use of software over a computer network and provide for limited attribution for the
// Original Developer. In addition, Exhibit A has been modified to be consistent with Exhibit
// B.
// Software distributed under the License is distributed on an “AS IS” basis, WITHOUT WARRANTY
// OF ANY KIND, either express or implied. See the License for the specific language governing
// rights and limitations under the License.
// The Original Code is Quantum Leap.
// The Original Developer is the Initial Developer.
// The Initial Developer of the Original Code is Blaine Bouvier. All portions of the code
// written by Blaine Bouvier are Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.
// Contributor: none designated in this notice.

//! QLF6 receiver-granted, bounded-memory files over persistent QLS6 sessions.
//! See docs/FILE_V6.md for the independent Python/Rust wire and disk contract.

use crate::{
    carrier::Carrier,
    crypto::{self, Identity, Pin},
    file_transfer::{self as legacy, Budget, Input, ProfileBinding},
    invalid,
    session::{self, Connection, Event, Priority},
    shard,
    transfer_policy::{AdaptiveLaneWindow, Lease, LeaseScheduler, MerkleAccumulator},
    transport,
};
use ml_dsa::KeyExport;
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    io,
    net::SocketAddr,
    path::Path,
    time::{Duration, Instant},
};

pub use legacy::{SendOptions, StoreOptions};
pub const BLOCK_SIZE: usize = 8 * 1024 * 1024;
pub const SHARD_SIZE: usize = 65536;
pub const DEFAULT_MAX_FILE_SIZE: u64 = legacy::DEFAULT_MAX_FILE_SIZE;
const LANES: usize = 4;
const MAX_SHARDS: usize = BLOCK_SIZE / SHARD_SIZE;
const MAX_PACK: usize = 144 + SHARD_SIZE + 16 * 41;
const MAX_DATA_FRAME: usize = 53 + MAX_PACK;
const MAX_CONTROL_FRAME: usize = 8192;
const START: u8 = 1;
const STATUS: u8 = 2;
const RESUME: u8 = 3;
const GRANT: u8 = 4;
const VERIFIED: u8 = 5;
const WINDOW: u8 = 6;
const NEXT: u8 = 7;
const ROTATE: u8 = 8;
const COMMIT: u8 = 9;
const RECEIPT: u8 = 10;
const ERROR: u8 = 11;
const CANCEL_LANE: u8 = 12;
const QUIESCED: u8 = 13;
const DATA: u8 = 32;

fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
fn u16_at(bytes: &[u8], n: usize) -> u16 {
    u16::from_be_bytes(bytes[n..n + 2].try_into().unwrap())
}
fn u32_at(bytes: &[u8], n: usize) -> u32 {
    u32::from_be_bytes(bytes[n..n + 4].try_into().unwrap())
}
fn u64_at(bytes: &[u8], n: usize) -> u64 {
    u64::from_be_bytes(bytes[n..n + 8].try_into().unwrap())
}
fn timeout() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "QLF6 progress deadline expired")
}
fn disconnected() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "QLF6 association closed before affirmation",
    )
}
fn check_end(end: Instant) -> io::Result<()> {
    if Instant::now() >= end {
        Err(timeout())
    } else {
        Ok(())
    }
}
fn recoverable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::TimedOut
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionRefused
    )
}
fn count_at(total: u64, base: u64) -> io::Result<usize> {
    if base > total || (base != total && !base.is_multiple_of(BLOCK_SIZE as u64)) {
        return Err(invalid("invalid QLF6 durable prefix"));
    }
    Ok((total - base)
        .min(BLOCK_SIZE as u64)
        .div_ceil(SHARD_SIZE as u64) as usize)
}
fn shard_length(total: u64, base: u64, index: usize) -> io::Result<usize> {
    if index >= count_at(total, base)? {
        return Err(invalid("invalid QLF6 shard index"));
    }
    Ok((total - base - index as u64 * SHARD_SIZE as u64).min(SHARD_SIZE as u64) as usize)
}
fn set(bitmap: &mut [u8; 16], index: usize, value: bool) {
    if value {
        bitmap[index / 8] |= 1 << (index % 8);
    } else {
        bitmap[index / 8] &= !(1 << (index % 8));
    }
}
fn bit(bitmap: &[u8; 16], index: usize) -> bool {
    bitmap[index / 8] & (1 << (index % 8)) != 0
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Manifest {
    pub operation_id: [u8; 16],
    pub total: u64,
    pub digest: [u8; 32],
    pub merkle_root: [u8; 32],
    pub basis: bool,
    pub basis_size: u64,
    pub basis_digest: [u8; 32],
}
impl Manifest {
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        if self.total > i64::MAX as u64
            || self.basis
            || self.basis_size != 0
            || self.basis_digest != [0; 32]
            || (self.total == 0
                && (self.digest != hash(b"")
                    || self.merkle_root != MerkleAccumulator::new(0, SHARD_SIZE as u64)?.root()?))
        {
            return Err(invalid("invalid QLF6 manifest"));
        }
        let mut raw = vec![0; 144];
        raw[..5].copy_from_slice(b"QLF6\x01");
        raw[8..24].copy_from_slice(&self.operation_id);
        raw[24..32].copy_from_slice(&self.total.to_be_bytes());
        raw[32..36].copy_from_slice(&(BLOCK_SIZE as u32).to_be_bytes());
        raw[36..40].copy_from_slice(&(SHARD_SIZE as u32).to_be_bytes());
        raw[40..72].copy_from_slice(&self.digest);
        raw[72..104].copy_from_slice(&self.merkle_root);
        Ok(raw)
    }
    pub fn decode(raw: &[u8]) -> io::Result<Self> {
        if raw.len() != 144
            || &raw[..5] != b"QLF6\x01"
            || raw[5..8] != [0; 3]
            || u32_at(raw, 32) != BLOCK_SIZE as u32
            || u32_at(raw, 36) != SHARD_SIZE as u32
            || raw[104..144] != [0; 40]
        {
            return Err(invalid("invalid QLF6 manifest encoding"));
        }
        let result = Self {
            operation_id: raw[8..24].try_into().unwrap(),
            total: u64_at(raw, 24),
            digest: raw[40..72].try_into().unwrap(),
            merkle_root: raw[72..104].try_into().unwrap(),
            basis: false,
            basis_size: 0,
            basis_digest: [0; 32],
        };
        result.encode()?;
        Ok(result)
    }
    fn legacy(&self) -> legacy::Manifest {
        legacy::Manifest {
            operation_id: self.operation_id,
            total: self.total,
            digest: self.digest,
            basis: false,
            basis_size: 0,
            basis_digest: [0; 32],
        }
    }
    fn context(&self, global: u64) -> io::Result<[u8; 32]> {
        let mut h = Sha256::new();
        h.update(b"QLF6/shard\0");
        h.update(self.encode()?);
        h.update(global.to_be_bytes());
        Ok(h.finalize().into())
    }
}

pub struct PreparedSource {
    source: Input,
    pub manifest: Manifest,
    literal: bool,
    budget: Budget,
    sender: [u8; 32],
    receiver: [u8; 32],
    prefix: Sha256,
    prefix_offset: u64,
}
pub fn prepare_source(
    path: &Path,
    me: &Identity,
    peer: &Pin,
    options: SendOptions<'_>,
) -> io::Result<PreparedSource> {
    if options.basis.is_some() {
        return Err(invalid("QLF6 does not select an external basis"));
    }
    crypto::distinct(me, peer)?;
    let budget = Budget::new(options.timeout, options.transfer_timeout)?;
    let mut source = Input::open(path)?;
    if source.len() > DEFAULT_MAX_FILE_SIZE {
        return Err(invalid("QLF6 source exceeds quota"));
    }
    let total = source.len();
    let mut digest = Sha256::new();
    let mut merkle = MerkleAccumulator::new(total, SHARD_SIZE as u64)?;
    let end = budget.end()?;
    let mut offset = 0;
    while offset < total {
        let bytes = source.read(
            offset,
            (total - offset).min(SHARD_SIZE as u64) as usize,
            end,
        )?;
        digest.update(&bytes);
        merkle.push(offset / SHARD_SIZE as u64, hash(&bytes))?;
        offset += bytes.len() as u64;
    }
    source.check()?;
    let digest = digest.finalize().into();
    let merkle_root = merkle.root()?;
    let sender = hash(&crypto::public_key(me));
    let receiver = hash(&peer.to_bytes());
    let operation_id = options.operation_id.unwrap_or_else(|| {
        let mut h = Sha256::new();
        h.update(b"QLF6/operation\0");
        h.update(sender);
        h.update(receiver);
        h.update(total.to_be_bytes());
        h.update(digest);
        h.update(merkle_root);
        h.finalize()[..16].try_into().unwrap()
    });
    Ok(PreparedSource {
        source,
        manifest: Manifest {
            operation_id,
            total,
            digest,
            merkle_root,
            basis: false,
            basis_size: 0,
            basis_digest: [0; 32],
        },
        literal: options.literal_only,
        budget,
        sender,
        receiver,
        prefix: Sha256::new(),
        prefix_offset: 0,
    })
}
impl PreparedSource {
    fn prefix_digest(&mut self, offset: u64) -> io::Result<[u8; 32]> {
        if offset < self.prefix_offset || offset > self.manifest.total {
            return Err(invalid("QLF6 prefix regressed or exceeds source"));
        }
        let end = self.budget.end()?;
        while self.prefix_offset < offset {
            let bytes = self.source.read(
                self.prefix_offset,
                (offset - self.prefix_offset).min(1024 * 1024) as usize,
                end,
            )?;
            self.prefix.update(&bytes);
            self.prefix_offset += bytes.len() as u64;
        }
        self.source.check()?;
        Ok(self.prefix.clone().finalize().into())
    }
    fn shard(&mut self, base: u64, index: usize) -> io::Result<Vec<u8>> {
        let length = shard_length(self.manifest.total, base, index)?;
        self.source.read(
            base + index as u64 * SHARD_SIZE as u64,
            length,
            self.budget.end()?,
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileReceipt {
    pub operation_id: [u8; 16],
    pub digest: [u8; 32],
    pub size: u64,
    pub resumed_from: u64,
    pub resumed_bytes: u64,
    pub encoded_size: u64,
    pub profile: &'static str,
    pub merkle_root: [u8; 32],
    pub verified_shards: u64,
    pub reassigned_shards: u64,
    pub recovered_lanes: u64,
}

fn marker(manifest: &Manifest, binding: &ProfileBinding) -> io::Result<Vec<u8>> {
    if binding.leaf.is_empty() || binding.leaf.len() > 255 {
        return Err(invalid("invalid QLF6 leaf"));
    }
    let mut bytes = vec![0; 544];
    bytes[..5].copy_from_slice(b"QFC6\x01");
    bytes[8..152].copy_from_slice(&manifest.encode()?);
    bytes[152..184].copy_from_slice(&binding.sender);
    bytes[184..216].copy_from_slice(&binding.receiver);
    bytes[216..224].copy_from_slice(&binding.parent_dev.to_be_bytes());
    bytes[224..232].copy_from_slice(&binding.parent_ino.to_be_bytes());
    bytes[232..234].copy_from_slice(&(binding.leaf.len() as u16).to_be_bytes());
    bytes[234..234 + binding.leaf.len()].copy_from_slice(&binding.leaf);
    let digest = hash(&bytes[..512]);
    bytes[512..].copy_from_slice(&digest);
    Ok(bytes)
}
fn read_marker(bytes: &[u8], binding: &ProfileBinding) -> io::Result<Manifest> {
    if bytes.len() != 544 {
        return Err(invalid("invalid QLF6 marker size"));
    }
    let manifest = Manifest::decode(&bytes[8..152])?;
    if bytes != marker(&manifest, binding)? {
        return Err(invalid("QLF6 marker binding or checksum mismatch"));
    }
    Ok(manifest)
}

#[derive(Clone, Debug)]
struct WindowState {
    base: u64,
    dev: u64,
    ino: u64,
    count: usize,
    bitmap: [u8; 16],
    hashes: [[u8; 32]; MAX_SHARDS],
}
impl WindowState {
    fn new(total: u64, base: u64, dev: u64, ino: u64) -> io::Result<Self> {
        Ok(Self {
            base,
            dev,
            ino,
            count: count_at(total, base)?,
            bitmap: [0; 16],
            hashes: [[0; 32]; MAX_SHARDS],
        })
    }
    fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![0; 4180];
        bytes[..5].copy_from_slice(b"QLW6\x01");
        bytes[8..16].copy_from_slice(&self.base.to_be_bytes());
        bytes[16..24].copy_from_slice(&self.dev.to_be_bytes());
        bytes[24..32].copy_from_slice(&self.ino.to_be_bytes());
        bytes[32..34].copy_from_slice(&(self.count as u16).to_be_bytes());
        bytes[36..52].copy_from_slice(&self.bitmap);
        for (i, h) in self.hashes.iter().enumerate() {
            bytes[52 + i * 32..84 + i * 32].copy_from_slice(h);
        }
        let digest = hash(&bytes[..4148]);
        bytes[4148..].copy_from_slice(&digest);
        bytes
    }
    fn decode(bytes: &[u8], total: u64) -> io::Result<Self> {
        if bytes.len() != 4180
            || &bytes[..5] != b"QLW6\x01"
            || bytes[5..8] != [0; 3]
            || bytes[34..36] != [0; 2]
            || hash(&bytes[..4148]) != bytes[4148..]
        {
            return Err(invalid("invalid QLF6 journal encoding"));
        }
        let mut window = Self::new(
            total,
            u64_at(bytes, 8),
            u64_at(bytes, 16),
            u64_at(bytes, 24),
        )?;
        if u16_at(bytes, 32) as usize != window.count {
            return Err(invalid("invalid QLF6 journal geometry"));
        }
        window.bitmap.copy_from_slice(&bytes[36..52]);
        for i in 0..MAX_SHARDS {
            window.hashes[i].copy_from_slice(&bytes[52 + 32 * i..84 + 32 * i]);
            if (i >= window.count && bit(&window.bitmap, i))
                || (!bit(&window.bitmap, i) && window.hashes[i] != [0; 32])
            {
                return Err(invalid("noncanonical QLF6 journal bitmap"));
            }
        }
        Ok(window)
    }
    fn complete(&self) -> bool {
        (0..self.count).all(|i| bit(&self.bitmap, i))
    }
}

pub struct Store {
    inner: legacy::Store,
    pub manifest: Option<Manifest>,
    window: Option<WindowState>,
    merkle: Option<MerkleAccumulator>,
    attempts: [u8; MAX_SHARDS],
    maximum: u64,
    budget: Budget,
    resumed_from: u64,
    resumed_bytes: u64,
    encoded_size: u64,
    reassigned_shards: u64,
    recovered_lanes: u64,
}
impl Store {
    pub fn open(
        output: &Path,
        state_path: &Path,
        me: &Identity,
        peer: &Pin,
        options: StoreOptions<'_>,
    ) -> io::Result<Self> {
        if options.basis.is_some() {
            return Err(invalid("QLF6 does not select an external basis"));
        }
        let maximum = options.max_file_size;
        let inner = legacy::Store::open_profile(output, state_path, me, peer, options, true)?;
        let manifest = inner
            .profile_read(true)?
            .map(|raw| read_marker(&raw, &inner.profile_binding()?))
            .transpose()?;
        let budget = inner.profile_budget();
        let resumed_from = inner.offset();
        let mut store = Self {
            inner,
            manifest,
            window: None,
            merkle: None,
            attempts: [0; MAX_SHARDS],
            maximum,
            budget,
            resumed_from,
            resumed_bytes: resumed_from,
            encoded_size: 0,
            reassigned_shards: 0,
            recovered_lanes: 0,
        };
        if let Some(m) = store.manifest.clone() {
            store.initialize(&m)?;
            store.resumed_from = store.offset();
        } else if store.inner.profile_read(false)?.is_some() {
            return Err(invalid("QLF6 journal has no marker"));
        }
        Ok(store)
    }
    pub fn offset(&self) -> u64 {
        self.inner.offset()
    }
    pub fn operation_id(&self) -> Option<[u8; 16]> {
        self.manifest.as_ref().map(|m| m.operation_id)
    }
    pub fn committed(&self) -> bool {
        self.inner.committed()
    }
    fn initialize(&mut self, manifest: &Manifest) -> io::Result<()> {
        manifest.encode()?;
        if manifest.total > self.maximum {
            return Err(invalid("QLF6 manifest exceeds receiver quota"));
        }
        if self.manifest.as_ref().is_some_and(|m| m != manifest) {
            return Err(invalid("QLF6 manifest differs from durable profile"));
        }
        let binding = self.inner.profile_binding()?;
        if let Some(raw) = self.inner.profile_read(true)? {
            if read_marker(&raw, &binding)? != *manifest {
                return Err(invalid("QLF6 marker manifest conflict"));
            }
        } else {
            self.inner
                .profile_write(true, &marker(manifest, &binding)?)?;
        }
        self.manifest = Some(manifest.clone());
        self.inner.profile_begin(&manifest.legacy())?;
        let snapshot = self.inner.profile_snapshot()?;
        if snapshot.manifest.as_ref() != Some(&manifest.legacy()) {
            return Err(invalid("QLF6 prefix manifest mismatch"));
        }
        let base = self.offset();
        let bound = base.saturating_add(BLOCK_SIZE as u64).min(manifest.total);
        if snapshot.size > bound {
            return Err(invalid("QLF6 stage has a larger unbound tail"));
        }
        let mut window =
            WindowState::new(manifest.total, base, snapshot.stage_dev, snapshot.stage_ino)?;
        match self.inner.profile_read(false)? {
            Some(raw) => {
                let old = WindowState::decode(&raw, manifest.total)?;
                if old.dev != window.dev || old.ino != window.ino {
                    return Err(invalid("QLF6 journal stage binding mismatch"));
                }
                if old.base == base {
                    window = old;
                } else if old.base < base
                    && (old.base + BLOCK_SIZE as u64).min(manifest.total) == base
                {
                    if snapshot.size != base {
                        return Err(invalid("stale QLF6 journal has unbound tail"));
                    }
                } else {
                    return Err(invalid(
                        "QLF6 journal is ahead of or unrelated to checkpoint",
                    ));
                }
            }
            None => self.inner.profile_discard_tail()?,
        }
        for i in 0..window.count {
            if bit(&window.bitmap, i) {
                let length = shard_length(manifest.total, base, i)?;
                let bytes = self
                    .inner
                    .profile_read_stage(base + i as u64 * SHARD_SIZE as u64, length);
                let valid = match bytes {
                    Ok(bytes) => hash(&bytes) == window.hashes[i],
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => false,
                    Err(e) => return Err(e),
                };
                if !valid {
                    set(&mut window.bitmap, i, false);
                    window.hashes[i] = [0; 32];
                }
            }
        }
        self.inner.profile_write(false, &window.encode())?;
        let mut merkle = MerkleAccumulator::new(manifest.total, SHARD_SIZE as u64)?;
        let mut offset = 0;
        while offset < base {
            let length = (base - offset).min(SHARD_SIZE as u64) as usize;
            let bytes = self.inner.profile_read_stage(offset, length)?;
            merkle.push(offset / SHARD_SIZE as u64, hash(&bytes))?;
            offset += length as u64;
        }
        if base == manifest.total && merkle.root()? != manifest.merkle_root {
            return Err(invalid("QLF6 recovered Merkle root mismatch"));
        }
        self.resumed_bytes = base
            + (0..window.count)
                .filter(|&i| bit(&window.bitmap, i))
                .map(|i| shard_length(manifest.total, base, i).unwrap() as u64)
                .sum::<u64>();
        self.window = Some(window);
        self.merkle = Some(merkle);
        if self
            .window
            .as_ref()
            .is_some_and(|w| w.count > 0 && w.complete())
        {
            self.advance()?;
        }
        Ok(())
    }
    fn status(&self) -> io::Result<Vec<u8>> {
        let window = self
            .window
            .as_ref()
            .ok_or_else(|| invalid("QLF6 status without manifest"))?;
        let mut raw = vec![STATUS];
        raw.extend_from_slice(&window.base.to_be_bytes());
        raw.extend_from_slice(&self.inner.profile_snapshot()?.prefix);
        raw.extend_from_slice(&(window.count as u16).to_be_bytes());
        raw.extend_from_slice(&window.bitmap);
        for i in 0..window.count {
            if bit(&window.bitmap, i) {
                raw.extend_from_slice(&window.hashes[i]);
            }
        }
        Ok(raw)
    }
    fn accept_shard(
        &mut self,
        index: usize,
        bytes: &[u8],
        digest: [u8; 32],
        encoded: usize,
    ) -> io::Result<()> {
        let window = self
            .window
            .as_ref()
            .ok_or_else(|| invalid("QLF6 DATA without active window"))?;
        if index >= window.count || bit(&window.bitmap, index) {
            return Err(invalid("QLF6 shard is already verified or out of range"));
        }
        if bytes.len() != shard_length(self.manifest.as_ref().unwrap().total, window.base, index)?
            || hash(bytes) != digest
        {
            return Err(invalid("QLF6 shard digest or extent mismatch"));
        }
        let mut next = window.clone();
        set(&mut next.bitmap, index, true);
        next.hashes[index] = digest;
        self.inner
            .profile_write_shard(window.base + index as u64 * SHARD_SIZE as u64, bytes)?;
        self.inner.profile_write(false, &next.encode())?;
        self.window = Some(next);
        self.encoded_size = self
            .encoded_size
            .checked_add(encoded as u64)
            .ok_or_else(|| invalid("QLF6 encoded counter overflow"))?;
        Ok(())
    }
    fn advance(&mut self) -> io::Result<()> {
        let window = self
            .window
            .as_ref()
            .ok_or_else(|| invalid("QLF6 has no window"))?;
        if window.count == 0 || !window.complete() {
            return Err(invalid("QLF6 window is incomplete"));
        }
        let mut merkle = self.merkle.as_ref().unwrap().clone();
        for i in 0..window.count {
            merkle.push(window.base / SHARD_SIZE as u64 + i as u64, window.hashes[i])?;
        }
        self.inner.commit_verified_extent()?;
        let m = self.manifest.as_ref().unwrap();
        if self.offset() == m.total && merkle.root()? != m.merkle_root {
            return Err(invalid("QLF6 complete Merkle root mismatch"));
        }
        let next = WindowState::new(m.total, self.offset(), window.dev, window.ino)?;
        self.inner.profile_write(false, &next.encode())?;
        self.window = Some(next);
        self.merkle = Some(merkle);
        self.attempts = [0; MAX_SHARDS];
        Ok(())
    }
    fn commit(&mut self) -> io::Result<FileReceipt> {
        let m = self
            .manifest
            .as_ref()
            .ok_or_else(|| invalid("QLF6 COMMIT without manifest"))?;
        if self.offset() != m.total || self.merkle.as_ref().unwrap().root()? != m.merkle_root {
            return Err(invalid("QLF6 final commitment mismatch"));
        }
        self.inner.profile_commit()?;
        self.receipt()
    }
    fn receipt(&self) -> io::Result<FileReceipt> {
        let m = self
            .manifest
            .as_ref()
            .ok_or_else(|| invalid("QLF6 receipt without manifest"))?;
        if !self.committed() {
            return Err(invalid("QLF6 receipt before publication"));
        }
        Ok(FileReceipt {
            operation_id: m.operation_id,
            digest: m.digest,
            size: m.total,
            resumed_from: self.resumed_from,
            resumed_bytes: self.resumed_bytes,
            encoded_size: self.encoded_size,
            profile: "qlf6",
            merkle_root: m.merkle_root,
            verified_shards: m.total.div_ceil(SHARD_SIZE as u64),
            reassigned_shards: self.reassigned_shards,
            recovered_lanes: self.recovered_lanes,
        })
    }
}

#[derive(Default)]
struct Framer {
    bytes: Vec<u8>,
}
impl Framer {
    fn feed(&mut self, bytes: &[u8], maximum: usize) -> io::Result<Vec<Vec<u8>>> {
        if bytes.len() > session::MAX_DIRECT
            || self.bytes.len() + bytes.len() > maximum + 4 + session::MAX_DIRECT
        {
            return Err(invalid("QLF6 stream framing buffer exceeds bound"));
        }
        self.bytes.extend_from_slice(bytes);
        let mut result = Vec::new();
        loop {
            if self.bytes.len() < 4 {
                break;
            }
            let length = u32_at(&self.bytes, 0) as usize;
            if length == 0 || length > maximum {
                return Err(invalid("QLF6 frame length exceeds profile limit"));
            }
            if self.bytes.len() < 4 + length {
                break;
            }
            if result.len() == 256 {
                return Err(invalid("QLF6 tiny-frame flood"));
            }
            result.push(self.bytes[4..4 + length].to_vec());
            self.bytes.drain(..4 + length);
        }
        Ok(result)
    }
}
enum Incoming {
    Frame(usize, Vec<u8>),
    Reset(usize),
    Closed,
}
struct Link<'a> {
    conn: Connection<'a>,
    parsers: [Framer; 5],
    incoming: VecDeque<Incoming>,
    controls: VecDeque<Vec<u8>>,
    server: bool,
    opened: [bool; 5],
}
impl<'a> Link<'a> {
    fn new(mut conn: Connection<'a>, server: bool) -> io::Result<Self> {
        if !server {
            for stream in 0..5 {
                let id = conn.open_stream(if stream == 0 {
                    Priority::Interactive
                } else {
                    Priority::Bulk
                })?;
                if id != stream as u64 * 2 + 1 {
                    return Err(invalid("QLF6 stream mapping conflict"));
                }
            }
        }
        Ok(Self {
            conn,
            parsers: std::array::from_fn(|_| Framer::default()),
            incoming: VecDeque::new(),
            controls: VecDeque::new(),
            server,
            opened: [!server; 5],
        })
    }
    fn control(&mut self, bytes: Vec<u8>) -> io::Result<()> {
        if bytes.is_empty() || bytes.len() > MAX_CONTROL_FRAME || self.controls.len() >= 256 {
            return Err(invalid("QLF6 control queue exceeds bound"));
        }
        self.controls.push_back(bytes);
        Ok(())
    }
    fn write(&mut self, stream: usize, bytes: &[u8]) -> io::Result<bool> {
        let maximum = if stream == 0 {
            MAX_CONTROL_FRAME
        } else {
            MAX_DATA_FRAME
        };
        if bytes.is_empty() || bytes.len() > maximum {
            return Err(invalid("invalid outgoing QLF6 frame"));
        }
        let mut raw = Vec::with_capacity(4 + bytes.len());
        raw.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        raw.extend_from_slice(bytes);
        match self.conn.write_stream(stream as u64 * 2 + 1, &raw) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(false),
            Err(e) => Err(e),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        while let Some(bytes) = self.controls.pop_front() {
            if !self.write(0, &bytes)? {
                self.controls.push_front(bytes);
                break;
            }
        }
        Ok(())
    }
    fn next(&mut self, end: Instant) -> io::Result<Option<Incoming>> {
        if let Some(item) = self.incoming.pop_front() {
            return Ok(Some(item));
        }
        while Instant::now() < end {
            let Some(event) = self.conn.poll(end)? else {
                return Ok(None);
            };
            match event {
                Event::StreamOpened { stream, priority } => {
                    let index = stream_index(stream)?;
                    if !self.server
                        || self.opened[index]
                        || priority
                            != if index == 0 {
                                Priority::Interactive
                            } else {
                                Priority::Bulk
                            }
                    {
                        return Err(invalid("unexpected QLF6 application stream"));
                    }
                    self.opened[index] = true;
                }
                Event::StreamData { stream, data, .. } => {
                    let index = stream_index(stream)?;
                    if !self.opened[index] || (!self.server && index != 0) {
                        return Err(invalid("unexpected QLF6 stream direction"));
                    }
                    let max = if index == 0 {
                        MAX_CONTROL_FRAME
                    } else {
                        MAX_DATA_FRAME
                    };
                    for frame in self.parsers[index].feed(&data, max)? {
                        if (index != 0 && frame[0] != DATA)
                            || (index == 0 && !(START..=QUIESCED).contains(&frame[0]))
                        {
                            return Err(invalid("invalid QLF6 frame kind for stream"));
                        }
                        if self.incoming.len() >= 256 {
                            return Err(invalid("QLF6 frame queue exceeds bound"));
                        }
                        self.incoming.push_back(Incoming::Frame(index, frame));
                    }
                }
                Event::StreamReset { stream, .. } => {
                    let index = stream_index(stream)?;
                    if index == 0 {
                        return Err(disconnected());
                    }
                    self.parsers[index].bytes.clear();
                    self.incoming.push_back(Incoming::Reset(index - 1));
                }
                Event::Closed { .. } => return Ok(Some(Incoming::Closed)),
                Event::StreamFinished { .. } | Event::Direct { .. } => {
                    return Err(invalid("unexpected QLF6 application event"));
                }
            }
            if let Some(item) = self.incoming.pop_front() {
                return Ok(Some(item));
            }
        }
        Ok(None)
    }
    fn error(&mut self, error: &io::Error) {
        let message = error.to_string();
        let mut n = message.len().min(240);
        while !message.is_char_boundary(n) {
            n -= 1;
        }
        let mut body = vec![ERROR, 0, 1];
        body.extend_from_slice(&message.as_bytes()[..n]);
        if self.control(body).is_ok() && self.flush().is_ok() {
            let end = Instant::now() + Duration::from_millis(200);
            while Instant::now() < end && !self.conn.is_idle() {
                if self.conn.poll(end).is_err() {
                    break;
                }
            }
        }
    }
    fn close(&mut self) {
        if self.flush().is_err() || !self.controls.is_empty() || self.conn.close(0).is_err() {
            return;
        }
        let end = Instant::now() + Duration::from_millis(750);
        while Instant::now() < end {
            match self.conn.poll(end) {
                Ok(Some(Event::Closed { .. })) | Err(_) => break,
                _ => {}
            }
        }
    }
    fn linger(&mut self) {
        let end = Instant::now() + Duration::from_millis(500);
        while Instant::now() < end {
            if self.conn.poll(end).is_err() {
                break;
            }
        }
    }
}
fn stream_index(stream: u64) -> io::Result<usize> {
    if stream == 0 || stream > 9 || stream.is_multiple_of(2) {
        return Err(invalid("unexpected QLF6 stream identifier"));
    }
    Ok((stream / 2) as usize)
}
fn remote_error(frame: &[u8]) -> io::Error {
    if frame.len() < 3 || frame.len() > 243 {
        return invalid("invalid QLF6 ERROR frame");
    }
    match std::str::from_utf8(&frame[3..]) {
        Ok(text) => io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "QLF6 peer rejected operation ({}): {text}",
                u16_at(frame, 1)
            ),
        ),
        Err(_) => invalid("QLF6 ERROR text is not UTF-8"),
    }
}
fn control_offset(kind: u8, base: u64) -> Vec<u8> {
    let mut b = vec![kind];
    b.extend_from_slice(&base.to_be_bytes());
    b
}
fn receipt_frame(manifest: &Manifest, receipt: &FileReceipt) -> io::Result<Vec<u8>> {
    let mut raw = vec![RECEIPT];
    raw.extend_from_slice(&manifest.encode()?);
    for n in [
        receipt.verified_shards,
        receipt.reassigned_shards,
        receipt.recovered_lanes,
        receipt.encoded_size,
    ] {
        raw.extend_from_slice(&n.to_be_bytes());
    }
    Ok(raw)
}

enum AssociationResult {
    Rotate,
    Complete(FileReceipt),
}
#[derive(Clone)]
struct SendLease {
    lease: Lease,
    digest: Option<[u8; 32]>,
    queued: bool,
}
struct Producer {
    work: VecDeque<Lease>,
    frame: Option<(Lease, Vec<u8>)>,
    depth: usize,
    live: bool,
}
impl Default for Producer {
    fn default() -> Self {
        Self {
            work: VecDeque::new(),
            frame: None,
            depth: 1,
            live: true,
        }
    }
}
struct Grant {
    lane: usize,
    depth: usize,
    leases: Vec<Lease>,
}
fn parse_grant(
    frame: &[u8],
    base: u64,
    count: usize,
    live: &[bool; LANES],
    owned: &[Option<SendLease>; MAX_SHARDS],
    seen: &[bool; MAX_SHARDS],
    attempts: &[u8; MAX_SHARDS],
) -> io::Result<Grant> {
    if frame.len() < 13 || frame[0] != GRANT {
        return Err(invalid("short QLF6 GRANT"));
    }
    let lane = frame[9] as usize;
    let depth = frame[10] as usize;
    let n = u16_at(frame, 11) as usize;
    if u64_at(frame, 1) != base
        || lane >= LANES
        || !(1..=8).contains(&depth)
        || n == 0
        || n > count
        || frame.len() != 13 + 4 * n
    {
        return Err(invalid("invalid QLF6 GRANT geometry"));
    }
    let mut leases = Vec::with_capacity(n);
    for entry in frame[13..].as_chunks::<4>().0 {
        let index = u16_at(entry, 0) as usize;
        let attempt = entry[2];
        if index >= count
            || entry[3] != 0
            || !(1..=4).contains(&attempt)
            || seen[index]
            || attempt <= attempts[index]
            || owned[index]
                .as_ref()
                .is_some_and(|old| live[old.lease.lane as usize])
            || leases.iter().any(|g: &Lease| g.index == index as u64)
        {
            return Err(invalid("stale or overlapping QLF6 grant"));
        }
        // A lost control GRANT can consume a receiver attempt that the source
        // never saw. Strict increase, rather than adjacency, preserves the
        // four-assignment bound across independent reassociation histories.
        leases.push(Lease {
            index: index as u64,
            lane: lane as u32,
            attempt,
        });
    }
    Ok(Grant {
        lane,
        depth,
        leases,
    })
}
fn stop_producer(
    link: &mut Link<'_>,
    lanes: &mut [Producer; LANES],
    lane: usize,
) -> io::Result<()> {
    if lane >= LANES {
        return Err(invalid("invalid QLF6 lane cancellation"));
    }
    if lanes[lane].live {
        lanes[lane].live = false;
        lanes[lane].work.clear();
        lanes[lane].frame = None;
        link.conn.reset_stream(3 + lane as u64 * 2, 1)?;
        link.control(vec![QUIESCED, lane as u8])?;
    }
    Ok(())
}
fn source_association(
    link: &mut Link<'_>,
    source: &mut PreparedSource,
    confirmed: &mut u64,
    resumed: &mut Option<(u64, u64)>,
    outcome: &mut transport::SendOutcome,
    attempt_base: &mut Option<u64>,
    attempts: &mut [u8; MAX_SHARDS],
) -> io::Result<AssociationResult> {
    let mut start = vec![START];
    start.extend_from_slice(&source.manifest.encode()?);
    start.extend_from_slice(&[u8::from(source.literal), LANES as u8, 0, 0]);
    link.control(start)?;
    *outcome = transport::SendOutcome::Unconfirmed;
    let mut base = None;
    let mut seen = [false; MAX_SHARDS];
    let mut owned: [Option<SendLease>; MAX_SHARDS] = std::array::from_fn(|_| None);
    let mut lanes: [Producer; LANES] = std::array::from_fn(|_| Producer::default());
    let mut phase_end = source.budget.end()?;
    let mut rotating = false;
    let mut committing = false;
    let mut cancel_seen = [false; LANES];
    loop {
        check_end(phase_end)?;
        source.source.check()?;
        link.flush()?;
        if let Some(base) = base
            && !rotating
            && !committing
        {
            let limit = lanes.iter().map(|l| l.depth).max().unwrap_or(1);
            for burst in 0..limit {
                for (lane, producer) in lanes.iter_mut().enumerate() {
                    if !producer.live || burst >= producer.depth {
                        continue;
                    }
                    if producer.frame.is_none()
                        && let Some(lease) = producer.work.pop_front()
                    {
                        let bytes = source.shard(base, lease.index as usize)?;
                        let digest = hash(&bytes);
                        let context = source
                            .manifest
                            .context(base / SHARD_SIZE as u64 + lease.index)?;
                        let pack = shard::encode(
                            &bytes,
                            &context,
                            &source.manifest.operation_id,
                            None,
                            source.literal,
                            true,
                        )?;
                        if pack.len() > MAX_PACK {
                            return Err(invalid("QLF6 shard pack exceeds limit"));
                        }
                        let mut frame = vec![DATA];
                        frame.extend_from_slice(&base.to_be_bytes());
                        frame.extend_from_slice(&(lease.index as u16).to_be_bytes());
                        frame.extend_from_slice(&[lane as u8, lease.attempt]);
                        frame.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                        frame.extend_from_slice(&digest);
                        frame.extend_from_slice(&(pack.len() as u32).to_be_bytes());
                        frame.extend_from_slice(&pack);
                        owned[lease.index as usize].as_mut().unwrap().digest = Some(digest);
                        producer.frame = Some((lease, frame));
                    }
                    if let Some((lease, frame)) = producer.frame.as_ref()
                        && link.write(lane + 1, frame)?
                    {
                        owned[lease.index as usize].as_mut().unwrap().queued = true;
                        producer.frame = None;
                    }
                }
            }
        }
        let tick = phase_end.min(Instant::now() + Duration::from_millis(5));
        let Some(item) = link.next(tick)? else {
            continue;
        };
        let frame = match item {
            Incoming::Frame(0, frame) => frame,
            Incoming::Frame(_, _) => return Err(invalid("receiver sent QLF6 DATA")),
            Incoming::Reset(lane) => {
                stop_producer(link, &mut lanes, lane)?;
                continue;
            }
            Incoming::Closed => return Err(disconnected()),
        };
        match frame[0] {
            STATUS if base.is_none() => {
                if frame.len() < 59 {
                    return Err(invalid("short QLF6 STATUS"));
                }
                let offset = u64_at(&frame, 1);
                let count = count_at(source.manifest.total, offset)?;
                let bitmap: [u8; 16] = frame[43..59].try_into().unwrap();
                if u16_at(&frame, 41) as usize != count
                    || (count..MAX_SHARDS).any(|i| bit(&bitmap, i))
                    || frame.len()
                        != 59
                            + bitmap
                                .iter()
                                .map(|b| b.count_ones() as usize)
                                .sum::<usize>()
                                * 32
                    || source.prefix_digest(offset)? != frame[9..41]
                {
                    return Err(invalid("QLF6 STATUS prefix or geometry mismatch"));
                }
                let mut position = 59;
                let mut saved = offset;
                for (i, present) in seen.iter_mut().enumerate().take(count) {
                    if bit(&bitmap, i) {
                        let bytes = source.shard(offset, i)?;
                        if hash(&bytes) != frame[position..position + 32] {
                            return Err(invalid("QLF6 resumed shard differs from source"));
                        }
                        *present = true;
                        position += 32;
                        saved += bytes.len() as u64;
                    }
                }
                resumed.get_or_insert((offset, saved));
                if *attempt_base != Some(offset) {
                    *attempt_base = Some(offset);
                    *attempts = [0; MAX_SHARDS];
                }
                *confirmed = offset;
                base = Some(offset);
                link.control(control_offset(RESUME, offset))?;
                if offset == source.manifest.total {
                    let mut frame = vec![COMMIT];
                    frame.extend_from_slice(&source.manifest.digest);
                    frame.extend_from_slice(&source.manifest.merkle_root);
                    link.control(frame)?;
                    committing = true;
                }
                phase_end = source.budget.end()?;
            }
            GRANT if base.is_some() && !rotating && !committing => {
                let offset = base.unwrap();
                let count = count_at(source.manifest.total, offset)?;
                let grant = parse_grant(
                    &frame,
                    offset,
                    count,
                    &std::array::from_fn(|i| lanes[i].live),
                    &owned,
                    &seen,
                    attempts,
                )?;
                let lane = grant.lane;
                lanes[lane].depth = grant.depth;
                for lease in grant.leases {
                    attempts[lease.index as usize] = lease.attempt;
                    // This GRANT may have crossed a local cancellation. Its
                    // attempt is spent, but a retired producer does no work.
                    if !lanes[lane].live {
                        continue;
                    }
                    owned[lease.index as usize] = Some(SendLease {
                        lease,
                        digest: None,
                        queued: false,
                    });
                    lanes[lane].work.push_back(lease);
                }
            }
            VERIFIED if base.is_some() && !rotating && !committing => {
                if frame.len() != 45 || u64_at(&frame, 1) != base.unwrap() {
                    return Err(invalid("invalid QLF6 VERIFIED"));
                }
                let index = u16_at(&frame, 11) as usize;
                let old = owned
                    .get(index)
                    .and_then(Option::as_ref)
                    .ok_or_else(|| invalid("QLF6 verification has no owner"))?;
                if old.lease.lane != u32::from(frame[9])
                    || old.lease.attempt != frame[10]
                    || !old.queued
                    || old.digest.as_ref().is_none_or(|h| h[..] != frame[13..45])
                {
                    return Err(invalid("QLF6 verification does not match sent shard"));
                }
                seen[index] = true;
                owned[index] = None;
                phase_end = source.budget.end()?;
            }
            WINDOW if base.is_some() && !rotating && !committing => {
                let old = base.unwrap();
                if frame.len() != 49
                    || frame[41] > 1
                    || frame[42..49] != [0; 7]
                    || u64_at(&frame, 1) != (old + BLOCK_SIZE as u64).min(source.manifest.total)
                    || !(0..count_at(source.manifest.total, old)?).all(|i| seen[i])
                {
                    return Err(invalid("QLF6 WINDOW is premature or malformed"));
                }
                let offset = u64_at(&frame, 1);
                if source.prefix_digest(offset)? != frame[9..41] {
                    return Err(invalid("QLF6 WINDOW prefix differs from source"));
                }
                *confirmed = offset;
                base = Some(offset);
                seen = [false; MAX_SHARDS];
                *attempts = [0; MAX_SHARDS];
                *attempt_base = Some(offset);
                owned = std::array::from_fn(|_| None);
                phase_end = source.budget.end()?;
                if offset == source.manifest.total {
                    let mut commit = vec![COMMIT];
                    commit.extend_from_slice(&source.manifest.digest);
                    commit.extend_from_slice(&source.manifest.merkle_root);
                    link.control(commit)?;
                    committing = true;
                } else if frame[41] == 1 || link.conn.stats().sent_records >= 524288 {
                    link.control(vec![ROTATE, 0])?;
                    rotating = true;
                } else {
                    link.control(control_offset(NEXT, offset))?;
                }
            }
            ROTATE if rotating && frame == [ROTATE, 1] => {
                link.close();
                return Ok(AssociationResult::Rotate);
            }
            RECEIPT if committing => {
                if frame.len() != 177
                    || Manifest::decode(&frame[1..145])? != source.manifest
                    || u64_at(&frame, 145) != source.manifest.total.div_ceil(SHARD_SIZE as u64)
                    || u64_at(&frame, 153) > 3 * source.manifest.total.div_ceil(SHARD_SIZE as u64)
                    || u64_at(&frame, 161)
                        > 16 * (source.manifest.total.div_ceil(BLOCK_SIZE as u64) + 1)
                    || u64_at(&frame, 169)
                        > source.manifest.total
                            + 800 * source.manifest.total.div_ceil(SHARD_SIZE as u64)
                {
                    return Err(invalid("QLF6 receipt does not bind complete manifest"));
                }
                let (resumed_from, resumed_bytes) = resumed.unwrap_or((0, 0));
                let receipt = FileReceipt {
                    operation_id: source.manifest.operation_id,
                    digest: source.manifest.digest,
                    merkle_root: source.manifest.merkle_root,
                    size: source.manifest.total,
                    profile: "qlf6",
                    resumed_from,
                    resumed_bytes,
                    verified_shards: u64_at(&frame, 145),
                    reassigned_shards: u64_at(&frame, 153),
                    recovered_lanes: u64_at(&frame, 161),
                    encoded_size: u64_at(&frame, 169),
                };
                link.close();
                return Ok(AssociationResult::Complete(receipt));
            }
            CANCEL_LANE if frame.len() == 3 && base.is_some() && !rotating && !committing => {
                let lane = frame[1] as usize;
                if lane >= LANES || cancel_seen[lane] {
                    return Err(invalid("duplicate or invalid QLF6 lane cancellation"));
                }
                cancel_seen[lane] = true;
                stop_producer(link, &mut lanes, lane)?;
            }
            ERROR => return Err(remote_error(&frame)),
            _ => return Err(invalid("unexpected QLF6 sender control state")),
        }
    }
}

pub fn send_file_on(
    carrier: &mut Carrier,
    addr: SocketAddr,
    me: &Identity,
    peer: &Pin,
    source: &mut PreparedSource,
) -> io::Result<FileReceipt> {
    let mut confirmed = 0;
    let mut resumed = None;
    let mut failures = 0;
    let mut failure_base = 0;
    let mut outcome = transport::SendOutcome::NotSent;
    let mut attempt_base = None;
    let mut attempts = [0u8; MAX_SHARDS];
    let result = (|| {
        if source.sender != hash(&crypto::public_key(me))
            || source.receiver != hash(&peer.to_bytes())
        {
            return Err(invalid("QLF6 prepared source identity binding changed"));
        }
        source.manifest.encode()?;
        source.source.check()?;
        loop {
            let attempt = (|| {
                let conn = session::connect(carrier, addr, me, peer, source.budget.end()?)?;
                let mut link = Link::new(conn, false)?;
                let result = source_association(
                    &mut link,
                    source,
                    &mut confirmed,
                    &mut resumed,
                    &mut outcome,
                    &mut attempt_base,
                    &mut attempts,
                );
                if let Err(e) = &result
                    && !recoverable(e)
                {
                    link.error(e);
                }
                result
            })();
            if confirmed != failure_base {
                failure_base = confirmed;
                failures = 0;
            }
            match attempt {
                Ok(AssociationResult::Complete(receipt)) => return Ok(receipt),
                Ok(AssociationResult::Rotate) => {}
                Err(error) if recoverable(&error) && failures < 3 => {
                    failures += 1;
                    source.budget.end()?;
                }
                Err(error) => return Err(error),
            }
        }
    })();
    result.map_err(|cause| {
        io::Error::new(
            cause.kind(),
            legacy::FileTransferError {
                outcome,
                operation_id: source.manifest.operation_id,
                offset: confirmed,
                cause,
            },
        )
    })
}

#[derive(Debug)]
struct DurableFailure(io::Error);
impl std::fmt::Display for DurableFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "QLF6 durable state: {}", self.0)
    }
}
impl std::error::Error for DurableFailure {}
fn durable(error: io::Error) -> io::Error {
    // A failed disk barrier, validation or immutable source check does not
    // authorize a new network association and a second attempt to write.
    io::Error::new(io::ErrorKind::InvalidData, DurableFailure(error))
}
fn scheduler_for(store: &Store) -> io::Result<LeaseScheduler> {
    let window = store
        .window
        .as_ref()
        .ok_or_else(|| invalid("QLF6 has no active window"))?;
    let mut scheduler = LeaseScheduler::new(window.count as u64, LANES as u32)?;
    for (i, &attempt) in store.attempts.iter().enumerate().take(window.count) {
        if bit(&window.bitmap, i) {
            scheduler.restore_verified(i as u64)?;
        } else {
            scheduler.restore_attempts(i as u64, attempt)?;
        }
    }
    Ok(scheduler)
}
fn grant_work(
    link: &mut Link<'_>,
    store: &mut Store,
    scheduler: &mut LeaseScheduler,
    owned: &mut [Option<Lease>; MAX_SHARDS],
    state: &[u8; LANES],
    policy: &AdaptiveLaneWindow,
) -> io::Result<()> {
    let live = state.iter().filter(|&&s| s == 0).count();
    if live == 0 {
        return Err(disconnected());
    }
    let choice = policy.choose(
        scheduler.remaining_count(),
        live as u32,
        SHARD_SIZE as u64,
        link.conn.stats().srtt_seconds.unwrap_or(0.0),
    )?;
    let capacity = choice
        .batch
        .saturating_mul(choice.depth)
        .min(MAX_SHARDS as u32);
    for (lane, &lane_state) in state.iter().enumerate() {
        if lane_state != 0 {
            continue;
        }
        let held = owned
            .iter()
            .flatten()
            .filter(|l| l.lane == lane as u32)
            .count() as u32;
        if held >= capacity {
            continue;
        }
        let leases = scheduler.grant(lane as u32, capacity - held)?;
        if leases.is_empty() {
            continue;
        }
        let mut frame = control_offset(GRANT, store.offset());
        frame.extend_from_slice(&[lane as u8, choice.depth as u8]);
        frame.extend_from_slice(&(leases.len() as u16).to_be_bytes());
        for lease in leases {
            store.attempts[lease.index as usize] = lease.attempt;
            owned[lease.index as usize] = Some(lease);
            frame.extend_from_slice(&(lease.index as u16).to_be_bytes());
            frame.extend_from_slice(&[lease.attempt, 0]);
        }
        link.control(frame)?;
    }
    Ok(())
}
fn start_lane_failure(
    link: &mut Link<'_>,
    scheduler: &mut LeaseScheduler,
    state: &mut [u8; LANES],
    lane: usize,
) -> io::Result<()> {
    if lane >= LANES {
        return Err(invalid("invalid QLF6 lane cancellation"));
    }
    if state[lane] == 0 {
        scheduler.begin_failure(lane as u32)?;
        state[lane] = 1;
        link.control(vec![CANCEL_LANE, lane as u8, 1])?;
    }
    Ok(())
}
fn finish_lane_failure(
    store: &mut Store,
    scheduler: &mut LeaseScheduler,
    owned: &mut [Option<Lease>; MAX_SHARDS],
    state: &mut [u8; LANES],
    reset: &[bool; LANES],
    quiesced: &[bool; LANES],
    lane: usize,
) -> io::Result<()> {
    if state[lane] == 1 && reset[lane] && quiesced[lane] {
        let released = scheduler.worker_unwound(lane as u32)?;
        store.reassigned_shards += released.len() as u64;
        store.recovered_lanes += 1;
        for index in released {
            owned[index as usize] = None;
        }
        state[lane] = 2;
    }
    Ok(())
}
fn decode_data(
    manifest: &Manifest,
    frame: &[u8],
    stream_lane: usize,
    owned: &[Option<Lease>; MAX_SHARDS],
    base: u64,
    state: &[u8; LANES],
    literal: bool,
) -> io::Result<(Lease, Vec<u8>, [u8; 32], usize)> {
    if frame.len() < 53 || frame[0] != DATA {
        return Err(invalid("short QLF6 DATA"));
    }
    let index = u16_at(frame, 9) as usize;
    let lane = frame[11] as usize;
    let attempt = frame[12];
    let pack_length = u32_at(frame, 49) as usize;
    if u64_at(frame, 1) != base
        || lane != stream_lane
        || lane >= LANES
        || state[lane] == 2
        || !(144..=MAX_PACK).contains(&pack_length)
        || frame.len() != 53 + pack_length
        || u32_at(frame, 13) as usize != shard_length(manifest.total, base, index)?
    {
        return Err(invalid("invalid QLF6 DATA geometry"));
    }
    let lease = Lease {
        index: index as u64,
        lane: lane as u32,
        attempt,
    };
    if owned.get(index).copied().flatten() != Some(lease) {
        return Err(invalid("QLF6 DATA is stale or not exclusively leased"));
    }
    let pack = &frame[53..];
    let context = manifest.context(base / SHARD_SIZE as u64 + index as u64)?;
    if pack[8..40] != context
        || pack[40..56] != manifest.operation_id
        || u64_at(pack, 56) != u64::from(u32_at(frame, 13))
        || pack[5] & 1 != 0
        || pack[6] != u8::from(!literal)
        || pack[104..144] != [0; 40]
    {
        return Err(invalid("QLF6 inner shard is not bound to its exact lease"));
    }
    let bytes = shard::decode(pack, &context, None)?;
    let digest: [u8; 32] = frame[17..49].try_into().unwrap();
    if hash(&bytes) != digest {
        return Err(invalid("QLF6 outer shard hash mismatch"));
    }
    Ok((lease, bytes, digest, pack_length))
}

fn receiver_deadline(store: &Store, final_end: Option<Instant>) -> io::Result<Instant> {
    let end = store.budget.end()?;
    Ok(final_end.map_or(end, |last| end.min(last)))
}
fn receiver_association(
    link: &mut Link<'_>,
    store: &mut Store,
    affirmed: &mut bool,
    final_end: &mut Option<Instant>,
) -> io::Result<AssociationResult> {
    // 0 START; 1 RESUME; 2 active window; 3 boundary/COMMIT; 4 rotation;
    // 5 receipt awaiting the sender's graceful close.
    let mut phase = 0u8;
    let mut phase_end = receiver_deadline(store, *final_end)?;
    let mut windows = 0;
    let mut scheduler = None;
    let mut policy = AdaptiveLaneWindow::new(16, 8)?;
    let mut owned = [None; MAX_SHARDS];
    let mut state = [0u8; LANES];
    let mut reset = [false; LANES];
    let mut quiesced = [false; LANES];
    let mut observed = [Instant::now(); LANES];
    let mut literal = false;
    let mut rotation_required = false;
    let mut cancel_seen = [false; LANES];
    let result = (|| {
        loop {
            check_end(phase_end)?;
            if phase == 2 {
                if state.iter().all(|&s| s == 2) {
                    link.close();
                    return Err(disconnected());
                }
                grant_work(
                    link,
                    store,
                    scheduler.as_mut().unwrap(),
                    &mut owned,
                    &state,
                    &policy,
                )?;
            }
            link.flush()?;
            let tick = phase_end.min(Instant::now() + Duration::from_millis(5));
            let Some(item) = link.next(tick)? else {
                continue;
            };
            let (stream, frame) = match item {
                Incoming::Frame(stream, frame) => (stream, frame),
                Incoming::Reset(lane) => {
                    let scheduler = scheduler
                        .as_mut()
                        .ok_or_else(|| invalid("QLF6 lane reset before RESUME"))?;
                    if reset[lane] {
                        return Err(invalid("duplicate QLF6 lane reset"));
                    }
                    reset[lane] = true;
                    start_lane_failure(link, scheduler, &mut state, lane)?;
                    finish_lane_failure(
                        store, scheduler, &mut owned, &mut state, &reset, &quiesced, lane,
                    )?;
                    continue;
                }
                Incoming::Closed => {
                    if phase == 4 {
                        link.linger();
                        return Ok(AssociationResult::Rotate);
                    }
                    if phase == 5 {
                        link.linger();
                        return Ok(AssociationResult::Complete(store.receipt()?));
                    }
                    return Err(disconnected());
                }
            };
            if stream != 0 {
                if phase != 2 {
                    return Err(invalid("QLF6 DATA outside active window"));
                }
                let manifest = store.manifest.as_ref().unwrap();
                let (lease, bytes, digest, encoded) = decode_data(
                    manifest,
                    &frame,
                    stream - 1,
                    &owned,
                    store.offset(),
                    &state,
                    literal,
                )?;
                let base = store.offset();
                store
                    .accept_shard(lease.index as usize, &bytes, digest, encoded)
                    .map_err(durable)?;
                scheduler.as_mut().unwrap().verify(lease)?;
                owned[lease.index as usize] = None;
                let lane = lease.lane as usize;
                let now = Instant::now();
                policy.observe(
                    bytes.len() as u64,
                    now.duration_since(observed[lane]).as_secs_f64(),
                );
                observed[lane] = now;
                let mut verified = control_offset(VERIFIED, base);
                verified.extend_from_slice(&[lane as u8, lease.attempt]);
                verified.extend_from_slice(&(lease.index as u16).to_be_bytes());
                verified.extend_from_slice(&digest);
                link.control(verified)?;
                phase_end = receiver_deadline(store, *final_end)?;
                if scheduler.as_ref().unwrap().remaining_count() == 0 {
                    store.advance().map_err(durable)?;
                    windows += 1;
                    let mut frame = control_offset(WINDOW, store.offset());
                    frame.extend_from_slice(
                        &store.inner.profile_snapshot().map_err(durable)?.prefix,
                    );
                    rotation_required = windows >= 32
                        || link.conn.stats().sent_records >= 524288
                        || link.conn.stats().received_records >= 524288;
                    frame.push(u8::from(rotation_required));
                    frame.extend_from_slice(&[0; 7]);
                    link.control(frame)?;
                    phase = 3;
                }
                continue;
            }
            match frame[0] {
                START if phase == 0 => {
                    if frame.len() != 149
                        || frame[145] > 1
                        || frame[146] != LANES as u8
                        || frame[147..149] != [0; 2]
                    {
                        return Err(invalid("invalid QLF6 START"));
                    }
                    let manifest = Manifest::decode(&frame[1..145])?;
                    literal = frame[145] != 0;
                    if store.window.is_none() {
                        store.initialize(&manifest).map_err(durable)?;
                    } else if store.manifest.as_ref() != Some(&manifest) {
                        return Err(invalid("QLF6 START conflicts with durable manifest"));
                    }
                    link.control(store.status().map_err(durable)?)?;
                    phase = 1;
                    phase_end = receiver_deadline(store, *final_end)?;
                }
                RESUME if phase == 1 && frame.len() == 9 && u64_at(&frame, 1) == store.offset() => {
                    if store.offset() == store.manifest.as_ref().unwrap().total {
                        phase = 3;
                    } else {
                        scheduler = Some(scheduler_for(store)?);
                        phase = 2;
                    }
                    phase_end = receiver_deadline(store, *final_end)?;
                }
                NEXT if phase == 3
                    && !rotation_required
                    && frame.len() == 9
                    && u64_at(&frame, 1) == store.offset()
                    && store.offset() < store.manifest.as_ref().unwrap().total =>
                {
                    scheduler = Some(scheduler_for(store)?);
                    owned = [None; MAX_SHARDS];
                    // Retired physical streams remain retired across windows.
                    for (lane, &lane_state) in state.iter().enumerate() {
                        if lane_state == 2 {
                            scheduler.as_mut().unwrap().begin_failure(lane as u32)?;
                            scheduler.as_mut().unwrap().worker_unwound(lane as u32)?;
                        } else if lane_state == 1 {
                            scheduler.as_mut().unwrap().begin_failure(lane as u32)?;
                        }
                    }
                    phase = 2;
                    phase_end = receiver_deadline(store, *final_end)?;
                }
                ROTATE
                    if phase == 3
                        && frame == [ROTATE, 0]
                        && store.offset() < store.manifest.as_ref().unwrap().total =>
                {
                    link.control(vec![ROTATE, 1])?;
                    phase = 4;
                    phase_end = receiver_deadline(store, *final_end)?;
                }
                COMMIT if phase == 3 => {
                    let manifest = store.manifest.as_ref().unwrap();
                    if frame.len() != 65
                        || frame[1..33] != manifest.digest
                        || frame[33..65] != manifest.merkle_root
                        || store.offset() != manifest.total
                    {
                        return Err(invalid("invalid QLF6 final COMMIT"));
                    }
                    let receipt = store.commit().map_err(durable)?;
                    *affirmed = true;
                    final_end.get_or_insert(Instant::now() + Duration::from_secs(3));
                    phase = 5;
                    link.control(receipt_frame(store.manifest.as_ref().unwrap(), &receipt)?)?;
                    phase_end = receiver_deadline(store, *final_end)?;
                }
                CANCEL_LANE if frame.len() == 3 && (phase == 2 || phase == 3) => {
                    let scheduler = scheduler
                        .as_mut()
                        .ok_or_else(|| invalid("QLF6 cancellation without scheduler"))?;
                    let lane = frame[1] as usize;
                    if lane >= LANES || cancel_seen[lane] {
                        return Err(invalid("duplicate or invalid QLF6 lane cancellation"));
                    }
                    cancel_seen[lane] = true;
                    start_lane_failure(link, scheduler, &mut state, lane)?;
                    finish_lane_failure(
                        store, scheduler, &mut owned, &mut state, &reset, &quiesced, lane,
                    )?;
                }
                QUIESCED if frame.len() == 2 && (phase == 2 || phase == 3) => {
                    let lane = frame[1] as usize;
                    if lane >= LANES || state[lane] != 1 || quiesced[lane] {
                        return Err(invalid("unsolicited QLF6 lane quiescence"));
                    }
                    quiesced[lane] = true;
                    finish_lane_failure(
                        store,
                        scheduler.as_mut().unwrap(),
                        &mut owned,
                        &mut state,
                        &reset,
                        &quiesced,
                        lane,
                    )?;
                }
                ERROR => return Err(remote_error(&frame)),
                _ => return Err(invalid("unexpected QLF6 receiver control state")),
            }
        }
    })();
    if let Err(error) = &result
        && recoverable(error)
        && phase != 5
        && scheduler.is_some()
    {
        // This owner is about to be dropped. No producer or old-session event
        // can use the store when a new QLS6 association reconstructs its leases.
        for (lane, &lane_state) in state.iter().enumerate() {
            if lane_state == 2 {
                continue;
            }
            let n = owned
                .iter()
                .flatten()
                .filter(|lease| lease.lane == lane as u32)
                .count();
            store.reassigned_shards += n as u64;
            store.recovered_lanes += 1;
        }
    }
    // Once publication and both commitments were affirmed, a later session
    // framing/authentication/close error cannot undo the receiver's receipt.
    // Ordinary connection loss still takes the bounded reaffirmation path.
    if phase == 5 && result.as_ref().is_err_and(|e| !recoverable(e)) {
        return Ok(AssociationResult::Complete(store.receipt()?));
    }
    result
}

pub fn receive_file_on(
    carrier: &mut Carrier,
    me: &Identity,
    peer: &Pin,
    store: &mut Store,
    credit: u16,
) -> io::Result<FileReceipt> {
    if credit == 0 {
        return Err(invalid("file receive credit must be positive"));
    }
    let mut failures = 0;
    let mut failure_base = store.offset();
    let mut affirmed = false;
    let mut final_end = None;
    loop {
        let end = match store.budget.end() {
            Ok(end) => final_end.map_or(end, |last: Instant| end.min(last)),
            Err(_) if affirmed => return store.receipt(),
            Err(error) => return Err(error),
        };
        if Instant::now() >= end && affirmed {
            return store.receipt();
        }
        let result = (|| {
            let conn = session::accept(carrier, me, peer, end)?;
            let mut link = Link::new(conn, true)?;
            let result = receiver_association(&mut link, store, &mut affirmed, &mut final_end);
            if let Err(error) = &result
                && !recoverable(error)
            {
                link.error(error);
            }
            result
        })();
        if store.offset() != failure_base {
            failures = 0;
            failure_base = store.offset();
        }
        match result {
            Ok(AssociationResult::Complete(receipt)) => return Ok(receipt),
            Ok(AssociationResult::Rotate) => {}
            Err(error) if recoverable(&error) && affirmed => {
                let until = *final_end.get_or_insert(Instant::now() + Duration::from_secs(3));
                if Instant::now() >= until {
                    return store.receipt();
                }
            }
            Err(error) if recoverable(&error) && failures < 3 => {
                failures += 1;
            }
            Err(error) if affirmed && error.get_ref().is_none_or(|e| !e.is::<DurableFailure>()) => {
                return store.receipt();
            }
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!(
                        "QLF6 operation {:?}, checkpoint offset {}: {error}",
                        store.operation_id().map(u128::from_be_bytes),
                        store.offset()
                    ),
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        io::{Seek, SeekFrom, Write},
        os::unix::fs::PermissionsExt,
        path::PathBuf,
    };
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "qlf6-test-{:032x}",
                u128::from_be_bytes(crate::random::<16>().unwrap())
            ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn keys(seed: u8) -> Identity {
        crypto::identity(&[seed; 32]).unwrap()
    }
    fn pin(key: &Identity) -> Pin {
        crypto::pin(&crypto::public_key(key)).unwrap()
    }
    fn options() -> StoreOptions<'static> {
        StoreOptions {
            basis: None,
            max_file_size: DEFAULT_MAX_FILE_SIZE,
            timeout: Duration::from_secs(30),
            transfer_timeout: Some(Duration::from_secs(90)),
        }
    }
    fn send_options(literal: bool) -> SendOptions<'static> {
        SendOptions {
            basis: None,
            operation_id: None,
            literal_only: literal,
            timeout: Duration::from_secs(30),
            transfer_timeout: Some(Duration::from_secs(90)),
        }
    }
    fn manifest(bytes: &[u8]) -> Manifest {
        let mut merkle = MerkleAccumulator::new(bytes.len() as u64, SHARD_SIZE as u64).unwrap();
        for (index, part) in bytes.chunks(SHARD_SIZE).enumerate() {
            merkle.push(index as u64, hash(part)).unwrap();
        }
        Manifest {
            operation_id: [17; 16],
            total: bytes.len() as u64,
            digest: hash(bytes),
            merkle_root: merkle.root().unwrap(),
            basis: false,
            basis_size: 0,
            basis_digest: [0; 32],
        }
    }
    fn stage(temp: &Temp) -> PathBuf {
        fs::read_dir(temp.path("state"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| {
                p.file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .starts_with("part-")
            })
            .unwrap()
    }
    fn open(temp: &Temp) -> Store {
        Store::open(
            &temp.path("out"),
            &temp.path("state"),
            &keys(2),
            &pin(&keys(1)),
            options(),
        )
        .unwrap()
    }

    #[test]
    fn canonical_manifest_marker_window_and_framing_are_bounded() {
        let m = manifest(b"abc");
        let raw = m.encode().unwrap();
        assert_eq!(raw.len(), 144);
        assert_eq!(Manifest::decode(&raw).unwrap(), m);
        for index in [4, 5, 6, 7, 32, 36, 104, 143] {
            let mut bad = raw.clone();
            bad[index] ^= 1;
            assert!(Manifest::decode(&bad).is_err());
        }
        let binding = ProfileBinding {
            sender: [1; 32],
            receiver: [2; 32],
            parent_dev: 3,
            parent_ino: 4,
            leaf: b"out".to_vec(),
        };
        let raw = marker(&m, &binding).unwrap();
        assert_eq!(raw.len(), 544);
        assert_eq!(read_marker(&raw, &binding).unwrap(), m);
        let mut bad = raw;
        bad[512] ^= 1;
        assert!(read_marker(&bad, &binding).is_err());
        let mut w = WindowState::new(SHARD_SIZE as u64 * 3, 0, 3, 4).unwrap();
        set(&mut w.bitmap, 2, true);
        w.hashes[2] = [7; 32];
        let raw = w.encode();
        assert_eq!(raw.len(), 4180);
        assert_eq!(
            WindowState::decode(&raw, SHARD_SIZE as u64 * 3)
                .unwrap()
                .bitmap[0],
            4
        );
        let mut bad = raw;
        bad[10] ^= 1;
        assert!(WindowState::decode(&bad, SHARD_SIZE as u64 * 3).is_err());
        let mut f = Framer::default();
        assert!(f.feed(&[0, 0], 8).unwrap().is_empty());
        assert_eq!(
            f.feed(&[0, 2, ROTATE, 1], 8).unwrap(),
            vec![vec![ROTATE, 1]]
        );
        assert!(f.feed(&[0, 1, 0, 0], MAX_CONTROL_FRAME).is_err());
        assert!(Framer::default().feed(&[0; 4], MAX_CONTROL_FRAME).is_err());
    }

    #[test]
    fn independent_public_file6_vectors_bind_wire_and_durable_state() {
        use std::collections::BTreeMap;
        let vectors: BTreeMap<_, Vec<u8>> = include_str!("../docs/vectors/file6.txt")
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| {
                let (key, value) = line.split_once('=').unwrap();
                let bytes = value
                    .as_bytes()
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
                    .collect();
                (key, bytes)
            })
            .collect();
        let v = |key: &str| vectors.get(key).unwrap().as_slice();
        let m = Manifest::decode(v("manifest")).unwrap();
        assert_eq!(m.encode().unwrap(), v("manifest"));
        assert_eq!(Manifest::decode(v("empty_manifest")).unwrap().total, 0);
        let mut tree = MerkleAccumulator::new(m.total, SHARD_SIZE as u64).unwrap();
        let mut full = Sha256::new();
        for index in 0..128 {
            let bytes = vec![index as u8; SHARD_SIZE];
            let h = hash(&bytes);
            if [0, 1, 127].contains(&index) {
                assert_eq!(h, v(&format!("shard_{index}_sha256")));
            }
            tree.push(index, h).unwrap();
            full.update(bytes);
        }
        assert_eq!(full.clone().finalize().as_slice(), v("prefix_sha256"));
        tree.push(128, hash(v("tail_bytes"))).unwrap();
        full.update(v("tail_bytes"));
        assert_eq!(tree.root().unwrap(), m.merkle_root);
        assert_eq!(full.finalize().as_slice(), m.digest);
        let binding = ProfileBinding {
            sender: v("sender_pin_sha256").try_into().unwrap(),
            receiver: v("receiver_pin_sha256").try_into().unwrap(),
            parent_dev: u64_at(v("parent_device"), 0),
            parent_ino: u64_at(v("parent_inode"), 0),
            leaf: v("output_leaf").to_vec(),
        };
        assert_eq!(marker(&m, &binding).unwrap(), v("marker"));
        assert_eq!(read_marker(v("marker"), &binding).unwrap(), m);
        let journal = WindowState::decode(v("journal"), m.total).unwrap();
        assert_eq!(journal.encode(), v("journal"));
        assert_eq!(journal.count, 128);
        assert!(bit(&journal.bitmap, 0) && bit(&journal.bitmap, 127));
        assert_eq!(journal.dev, u64_at(v("stage_device"), 0));
        assert_eq!(journal.ino, u64_at(v("stage_inode"), 0));
        assert_eq!(m.context(128).unwrap(), v("tail_context"));
        let pack = shard::encode(
            v("tail_bytes"),
            &m.context(128).unwrap(),
            &m.operation_id,
            None,
            true,
            true,
        )
        .unwrap();
        assert_eq!(pack, v("tail_qsh_literal"));
        for (&name, bytes) in &vectors {
            if name.starts_with("frame_") {
                let mut framer = Framer::default();
                let mut frames = Vec::new();
                for part in bytes.chunks(37) {
                    frames.extend(
                        framer
                            .feed(
                                part,
                                if name == "frame_data" {
                                    MAX_DATA_FRAME
                                } else {
                                    MAX_CONTROL_FRAME
                                },
                            )
                            .unwrap(),
                    );
                }
                assert_eq!(frames.len(), 1, "{name}");
                assert!(framer.bytes.is_empty());
                assert_eq!(frames[0].len(), u32_at(bytes, 0) as usize);
            }
        }
        let mut expected = vec![START];
        expected.extend_from_slice(&m.encode().unwrap());
        expected.extend_from_slice(&[1, 4, 0, 0]);
        assert_eq!(expected, v("frame_start")[4..]);
        let mut expected = control_offset(STATUS, 0);
        expected.extend_from_slice(&hash(b""));
        expected.extend_from_slice(&128u16.to_be_bytes());
        expected.extend_from_slice(&journal.bitmap);
        expected.extend_from_slice(&journal.hashes[0]);
        expected.extend_from_slice(&journal.hashes[127]);
        assert_eq!(expected, v("frame_status")[4..]);
        assert_eq!(control_offset(RESUME, 0), v("frame_resume")[4..]);
        assert_eq!(
            control_offset(NEXT, BLOCK_SIZE as u64),
            v("frame_next")[4..]
        );
        let grant = parse_grant(
            &v("frame_grant")[4..],
            0,
            128,
            &[true; LANES],
            &std::array::from_fn(|_| None),
            &[false; MAX_SHARDS],
            &[0; MAX_SHARDS],
        )
        .unwrap();
        assert_eq!((grant.lane, grant.depth), (2, 3));
        assert_eq!(
            grant.leases[1],
            Lease {
                index: 2,
                lane: 2,
                attempt: 2
            }
        );
        let mut owned = [None; MAX_SHARDS];
        owned[0] = Some(Lease {
            index: 0,
            lane: 3,
            attempt: 4,
        });
        let (_, decoded, _, encoded) = decode_data(
            &m,
            &v("frame_data")[4..],
            3,
            &owned,
            BLOCK_SIZE as u64,
            &[0; LANES],
            true,
        )
        .unwrap();
        assert_eq!(decoded, v("tail_bytes"));
        assert_eq!(encoded, pack.len());
        let receipt = FileReceipt {
            operation_id: m.operation_id,
            digest: m.digest,
            size: m.total,
            merkle_root: m.merkle_root,
            profile: "qlf6",
            resumed_from: 0,
            resumed_bytes: 0,
            verified_shards: 129,
            reassigned_shards: 2,
            recovered_lanes: 1,
            encoded_size: u64_at(v("frame_receipt"), 173),
        };
        assert_eq!(
            receipt_frame(&m, &receipt).unwrap(),
            v("frame_receipt")[4..]
        );
    }

    #[test]
    fn lost_grant_reassociation_accepts_strict_increase_and_keeps_exclusivity() {
        let mut receiver = LeaseScheduler::new(1, LANES as u32).unwrap();
        // The receiver spent attempt2 in an association whose GRANT was lost.
        receiver.restore_attempts(0, 2).unwrap();
        let lease = receiver.grant(0, 1).unwrap()[0];
        assert_eq!(lease.attempt, 3);
        let frame = |attempt| {
            let mut b = control_offset(GRANT, 0);
            b.extend_from_slice(&[0, 1, 0, 1, 0, 0, attempt, 0]);
            b
        };
        let mut attempts = [0; MAX_SHARDS];
        attempts[0] = 1;
        let mut owned = std::array::from_fn(|_| None);
        assert_eq!(
            parse_grant(
                &frame(3),
                0,
                1,
                &[true; LANES],
                &owned,
                &[false; MAX_SHARDS],
                &attempts
            )
            .unwrap()
            .leases,
            vec![lease]
        );
        for bad in [0, 1, 5, 255] {
            assert!(
                parse_grant(
                    &frame(bad),
                    0,
                    1,
                    &[true; LANES],
                    &owned,
                    &[false; MAX_SHARDS],
                    &attempts
                )
                .is_err()
            );
        }
        owned[0] = Some(SendLease {
            lease: Lease {
                index: 0,
                lane: 1,
                attempt: 1,
            },
            digest: Some([3; 32]),
            queued: true,
        });
        assert!(
            parse_grant(
                &frame(3),
                0,
                1,
                &[true; LANES],
                &owned,
                &[false; MAX_SHARDS],
                &attempts
            )
            .is_err()
        );
        // A well-formed grant can cross local cancellation, but validation
        // never revives the retired producer or invents verified data.
        assert!(
            parse_grant(
                &frame(3),
                0,
                1,
                &[false; LANES],
                &owned,
                &[false; MAX_SHARDS],
                &attempts
            )
            .is_ok()
        );
        attempts[0] = 3;
        assert!(
            parse_grant(
                &frame(2),
                0,
                1,
                &[false; LANES],
                &owned,
                &[false; MAX_SHARDS],
                &attempts
            )
            .is_err()
        );
    }

    #[test]
    fn lane_reassignment_waits_for_both_reset_and_actual_quiescence() {
        let temp = Temp::new();
        let bytes = vec![8; SHARD_SIZE * 2];
        let mut store = open(&temp);
        store.initialize(&manifest(&bytes)).unwrap();
        let mut scheduler = LeaseScheduler::new(2, LANES as u32).unwrap();
        let leases = scheduler.grant(0, 2).unwrap();
        let mut owned = [None; MAX_SHARDS];
        for lease in &leases {
            owned[lease.index as usize] = Some(*lease);
        }
        scheduler.begin_failure(0).unwrap();
        let mut state = [1, 0, 0, 0];
        finish_lane_failure(
            &mut store,
            &mut scheduler,
            &mut owned,
            &mut state,
            &[true, false, false, false],
            &[false; LANES],
            0,
        )
        .unwrap();
        assert_eq!(scheduler.assigned_count(), 2);
        assert!(scheduler.grant(1, 2).unwrap().is_empty());
        let part = &bytes[..SHARD_SIZE];
        store
            .accept_shard(0, part, hash(part), SHARD_SIZE + 181)
            .unwrap();
        scheduler.verify(leases[0]).unwrap();
        owned[0] = None;
        finish_lane_failure(
            &mut store,
            &mut scheduler,
            &mut owned,
            &mut state,
            &[true, false, false, false],
            &[true, false, false, false],
            0,
        )
        .unwrap();
        assert_eq!(state[0], 2);
        assert_eq!(store.reassigned_shards, 1);
        assert_eq!(store.recovered_lanes, 1);
        assert_eq!(
            scheduler.grant(1, 2).unwrap(),
            vec![Lease {
                index: 1,
                lane: 1,
                attempt: 2
            }]
        );
        assert!(
            store
                .accept_shard(0, part, hash(part), SHARD_SIZE + 181)
                .is_err()
        );
        assert_eq!(store.window.as_ref().unwrap().bitmap[0], 1);
    }

    #[test]
    fn verified_shards_survive_reopen_and_corrupt_shards_are_not_promised() {
        let temp = Temp::new();
        let bytes = vec![91; SHARD_SIZE * 2 + 13];
        let m = manifest(&bytes);
        {
            let mut store = open(&temp);
            store.initialize(&m).unwrap();
            for i in [2, 0] {
                let part = &bytes[i * SHARD_SIZE..((i + 1) * SHARD_SIZE).min(bytes.len())];
                store
                    .accept_shard(i, part, hash(part), part.len() + 181)
                    .unwrap();
            }
            assert_eq!(store.offset(), 0);
        }
        {
            let store = open(&temp);
            assert_eq!(store.window.as_ref().unwrap().bitmap[0], 5);
            assert_eq!(store.resumed_bytes, SHARD_SIZE as u64 + 13);
            assert_eq!(store.status().unwrap().len(), 123);
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .open(stage(&temp))
            .unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(b"x").unwrap();
        file.sync_all().unwrap();
        drop(file);
        let store = open(&temp);
        assert_eq!(store.window.as_ref().unwrap().bitmap[0], 4);
        assert_eq!(store.resumed_bytes, 13);
        assert_eq!(
            fs::metadata(stage(&temp)).unwrap().len(),
            bytes.len() as u64
        );
    }

    #[test]
    fn complete_recovered_window_advances_before_status_and_preserves_receipt() {
        let temp = Temp::new();
        let bytes = vec![42; SHARD_SIZE + 7];
        let m = manifest(&bytes);
        {
            let mut store = open(&temp);
            store.initialize(&m).unwrap();
            for (i, part) in bytes.chunks(SHARD_SIZE).enumerate() {
                store
                    .accept_shard(i, part, hash(part), part.len() + 181)
                    .unwrap();
            }
            assert_eq!(store.offset(), 0);
        }
        {
            let mut store = open(&temp);
            assert_eq!(store.offset(), bytes.len() as u64);
            assert_eq!(store.resumed_from, bytes.len() as u64);
            assert_eq!(u64_at(&store.status().unwrap(), 1), bytes.len() as u64);
            assert_eq!(store.commit().unwrap().encoded_size, 0);
            assert_eq!(fs::read(temp.path("out")).unwrap(), bytes);
        }
        let mut store = open(&temp);
        assert!(store.committed());
        assert_eq!(store.commit().unwrap().verified_shards, 2);
        assert_eq!(store.receipt().unwrap().resumed_bytes, bytes.len() as u64);
    }

    #[test]
    fn cross_profile_and_malformed_journal_fail_closed_without_tail_truncation() {
        let temp = Temp::new();
        let bytes = vec![7; SHARD_SIZE * 2];
        let m = manifest(&bytes);
        {
            let mut store = open(&temp);
            store.initialize(&m).unwrap();
            let part = &bytes[SHARD_SIZE..];
            store.accept_shard(1, part, hash(part), part.len()).unwrap();
        }
        assert!(
            legacy::Store::open(
                &temp.path("out"),
                &temp.path("state"),
                &keys(2),
                &pin(&keys(1)),
                options()
            )
            .is_err()
        );
        let journal = temp.path("state/qlf6.window");
        let mut raw = fs::read(&journal).unwrap();
        raw[4148] ^= 1;
        fs::write(&journal, &raw).unwrap();
        assert!(
            Store::open(
                &temp.path("out"),
                &temp.path("state"),
                &keys(2),
                &pin(&keys(1)),
                options()
            )
            .is_err()
        );
        assert_eq!(
            fs::metadata(stage(&temp)).unwrap().len(),
            bytes.len() as u64
        );
        fs::remove_file(temp.path("state/qlf6.marker")).unwrap();
        assert!(
            Store::open(
                &temp.path("out"),
                &temp.path("state"),
                &keys(2),
                &pin(&keys(1)),
                options()
            )
            .is_err()
        );
    }

    #[test]
    fn marker_pins_merkle_quota_and_destination_are_bound() {
        let temp = Temp::new();
        let bytes = b"immutable";
        let m = manifest(bytes);
        {
            let mut store = open(&temp);
            store.initialize(&m).unwrap();
            let mut other = m.clone();
            other.merkle_root[0] ^= 1;
            assert!(store.initialize(&other).is_err());
            fs::write(temp.path("out"), b"someone else").unwrap();
            assert!(store.accept_shard(0, bytes, hash(bytes), 190).is_err());
            assert_eq!(fs::read(temp.path("out")).unwrap(), b"someone else");
        }
        assert!(
            Store::open(
                &temp.path("out"),
                &temp.path("state"),
                &keys(2),
                &pin(&keys(3)),
                options()
            )
            .is_err()
        );
        let temp = Temp::new();
        let mut opt = options();
        opt.max_file_size = 2;
        let mut store = Store::open(
            &temp.path("out"),
            &temp.path("state"),
            &keys(2),
            &pin(&keys(1)),
            opt,
        )
        .unwrap();
        assert!(store.initialize(&m).is_err());
        assert!(!temp.path("state/qlf6.marker").exists());
    }

    #[test]
    fn exact_lease_and_inner_bounds_precede_shard_decode() {
        let bytes = b"one shard";
        let m = manifest(bytes);
        let context = m.context(0).unwrap();
        let pack = shard::encode(bytes, &context, &m.operation_id, None, false, true).unwrap();
        let mut frame = vec![DATA];
        frame.extend_from_slice(&0u64.to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.extend_from_slice(&[2, 1]);
        frame.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        frame.extend_from_slice(&hash(bytes));
        frame.extend_from_slice(&(pack.len() as u32).to_be_bytes());
        frame.extend_from_slice(&pack);
        let mut owned = [None; MAX_SHARDS];
        owned[0] = Some(Lease {
            index: 0,
            lane: 2,
            attempt: 1,
        });
        assert_eq!(
            decode_data(&m, &frame, 2, &owned, 0, &[0; LANES], false)
                .unwrap()
                .1,
            bytes
        );
        assert!(decode_data(&m, &frame, 2, &owned, 0, &[0; LANES], true).is_err());
        let mut bad = frame.clone();
        bad[12] = 2;
        assert!(decode_data(&m, &bad, 2, &owned, 0, &[0; LANES], false).is_err());
        let mut bad = frame;
        bad[53 + 56..53 + 64].copy_from_slice(&(64u64 * 1024 * 1024).to_be_bytes());
        assert!(decode_data(&m, &bad, 2, &owned, 0, &[0; LANES], false).is_err());
    }

    fn committed_receiver_survives_later_delivery_failure(protocol_error: bool) {
        let temp = Temp::new();
        let m = manifest(b"");
        let mut socket = Carrier::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap(), None).unwrap();
        let address = socket.local_addr().unwrap();
        let output = temp.path("out");
        let state = temp.path("state");
        let server = std::thread::spawn(move || {
            let mut store =
                Store::open(&output, &state, &keys(2), &pin(&keys(1)), options()).unwrap();
            receive_file_on(&mut socket, &keys(2), &pin(&keys(1)), &mut store, 8)
        });
        let mut socket = Carrier::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap(), None).unwrap();
        let end = Instant::now() + Duration::from_secs(10);
        let conn = session::connect(&mut socket, address, &keys(1), &pin(&keys(2)), end).unwrap();
        let mut link = Link::new(conn, false).unwrap();
        let mut start = vec![START];
        start.extend_from_slice(&m.encode().unwrap());
        start.extend_from_slice(&[0, 4, 0, 0]);
        link.control(start).unwrap();
        for wanted in [STATUS, RECEIPT] {
            loop {
                check_end(end).unwrap();
                link.flush().unwrap();
                if let Some(Incoming::Frame(0, frame)) = link
                    .next(end.min(Instant::now() + Duration::from_millis(5)))
                    .unwrap()
                {
                    assert_eq!(frame[0], wanted);
                    break;
                }
            }
            if wanted == STATUS {
                link.control(control_offset(RESUME, 0)).unwrap();
                let mut commit = vec![COMMIT];
                commit.extend_from_slice(&m.digest);
                commit.extend_from_slice(&m.merkle_root);
                link.control(commit).unwrap();
            }
        }
        if protocol_error {
            // An authenticated but invalid application event after publication
            // exercises a non-timeout poll/framing failure during final delivery.
            link.conn
                .queue_direct(b"invalid after file receipt", Priority::Interactive)
                .unwrap();
            let until = Instant::now() + Duration::from_millis(100);
            while Instant::now() < until {
                let _ = link.conn.poll(until);
            }
        }
        // No graceful close: the receiver must preserve its durable result and
        // enforce its single absolute final-delivery cap without a fresh timer.
        drop(link);
        drop(socket);
        let wait = Instant::now();
        let receipt = server.join().unwrap().unwrap();
        assert!(wait.elapsed() < Duration::from_secs(5));
        assert_eq!(receipt.digest, m.digest);
        assert_eq!(fs::read(temp.path("out")).unwrap(), b"");
    }
    #[test]
    fn committed_receipt_survives_post_commit_protocol_error() {
        committed_receiver_survives_later_delivery_failure(true);
    }
    #[test]
    fn committed_receipt_survives_missing_close_with_absolute_delivery_cap() {
        committed_receiver_survives_later_delivery_failure(false);
    }

    fn live(bytes: Vec<u8>, literal: bool, ipv6: bool) {
        let temp = Temp::new();
        fs::write(temp.path("source"), &bytes).unwrap();
        let sender = keys(1);
        let receiver = keys(2);
        let mut receive_socket = Carrier::bind(
            if ipv6 {
                "[::1]:0".parse::<SocketAddr>().unwrap()
            } else {
                "127.0.0.1:0".parse().unwrap()
            },
            None,
        )
        .unwrap();
        let addr = receive_socket.local_addr().unwrap();
        let output = temp.path("out");
        let state = temp.path("state");
        let mut source = prepare_source(
            &temp.path("source"),
            &sender,
            &pin(&receiver),
            send_options(literal),
        )
        .unwrap();
        let expected = source.manifest.clone();
        let handle = std::thread::spawn(move || {
            let receiver = keys(2);
            let mut store =
                Store::open(&output, &state, &receiver, &pin(&keys(1)), options()).unwrap();
            receive_file_on(
                &mut receive_socket,
                &receiver,
                &pin(&keys(1)),
                &mut store,
                8,
            )
        });
        let mut send_socket = Carrier::bind(
            if ipv6 {
                "[::1]:0".parse::<SocketAddr>().unwrap()
            } else {
                "127.0.0.1:0".parse().unwrap()
            },
            None,
        )
        .unwrap();
        let result = send_file_on(
            &mut send_socket,
            addr,
            &sender,
            &pin(&receiver),
            &mut source,
        );
        let received = handle.join().unwrap();
        let receipt = result.unwrap();
        let received = received.unwrap();
        assert_eq!(receipt.digest, expected.digest);
        assert_eq!(receipt.merkle_root, expected.merkle_root);
        assert_eq!(
            receipt.verified_shards,
            bytes.len().div_ceil(SHARD_SIZE) as u64
        );
        assert_eq!(receipt.encoded_size, received.encoded_size);
        assert_eq!(fs::read(temp.path("out")).unwrap(), bytes);
    }
    #[test]
    fn real_udp_empty_and_small_ipv6_receipts() {
        live(vec![], false, false);
        live(vec![9; 100001], false, true);
    }
    #[test]
    fn real_udp_literal_crosses_window_boundary() {
        live(
            (0..BLOCK_SIZE + 73)
                .map(|i| ((i * 17 + i / 65521) % 251) as u8)
                .collect(),
            true,
            false,
        );
    }
}
