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

//! QLF7 progressive, authenticated sparse reads over unchanged QLS6.
//! The wire and durable formats are specified in docs/FILE_V7.md.

use crate::{
    carrier::Carrier,
    crypto::{self, Identity, Pin},
    file_transfer::{self as legacy, Budget, Input},
    invalid,
    session::{self, Connection, Event, Priority},
    transport,
};
use ml_dsa::KeyExport;
use rustix::{
    fd::OwnedFd,
    fs::{self as rfs, AtFlags, FlockOperation, Mode, OFlags},
    process::geteuid,
};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    ffi::OsStr,
    fs::{File, Metadata},
    io::{self, Read, Seek, SeekFrom, Write},
    net::SocketAddr,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::Path,
    time::{Duration, Instant},
};

pub use legacy::{SendOptions, StoreOptions};
pub const MIN_BLOCK: u32 = 65536;
pub const MAX_BLOCK: u32 = 67108864;
pub const MAX_BLOCKS: u32 = 1048576;
pub const MAX_FILE_SIZE: u64 = MAX_BLOCK as u64 * MAX_BLOCKS as u64;
pub const MAX_READ: usize = 8 * 1024 * 1024;
pub const DEFAULT_MAX_FILE_SIZE: u64 = legacy::DEFAULT_MAX_FILE_SIZE;
const MAX_DEMANDS: usize = 4;
const MAX_CONTROL: usize = 1024;
const ROTATE_BYTES: u64 = 256 * 1024 * 1024;
const ROTATE_RECORDS: u64 = 524288;
const OFFER: u8 = 1;
const DEMAND: u8 = 2;
const BLOCK: u8 = 3;
const VERIFIED: u8 = 4;
const SEAL_REQUEST: u8 = 5;
const SEAL: u8 = 6;
const RECEIPT: u8 = 7;
const ROTATE: u8 = 8;
const ROTATE_ACK: u8 = 9;
const CLOSE_READER: u8 = 10;
const CLOSE_ACK: u8 = 11;
const ERROR: u8 = 12;
const DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const READ: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const PRIVATE: Mode = Mode::RUSR.union(Mode::WUSR);

fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
fn u32_at(bytes: &[u8], n: usize) -> u32 {
    u32::from_be_bytes(bytes[n..n + 4].try_into().unwrap())
}
fn u64_at(bytes: &[u8], n: usize) -> u64 {
    u64::from_be_bytes(bytes[n..n + 8].try_into().unwrap())
}
fn check_end(end: Instant) -> io::Result<()> {
    if Instant::now() >= end {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "QLF7 phase deadline expired",
        ))
    } else {
        Ok(())
    }
}
fn disconnected() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "QLF7 association lost; sparse state retained",
    )
}
fn bit(bitmap: &[u8], index: u64) -> bool {
    bitmap[index as usize / 8] & (1 << (index % 8)) != 0
}
fn set(bitmap: &mut [u8], index: u64) {
    bitmap[index as usize / 8] |= 1 << (index % 8);
}

/// The smallest admissible geometry; construction is independent of payload bytes.
pub fn choose_block_size(size: u64) -> io::Result<u32> {
    if size > MAX_FILE_SIZE {
        return Err(invalid("QLF7 file exceeds 64 TiB profile limit"));
    }
    let mut block = MIN_BLOCK;
    while size.div_ceil(block as u64) > MAX_BLOCKS as u64 {
        block *= 2;
    }
    Ok(block)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Manifest {
    pub operation_id: [u8; 16],
    pub total: u64,
    pub generation: [u8; 32],
    pub block_size: u32,
}
impl Manifest {
    pub fn count(&self) -> u32 {
        if self.block_size == 0 {
            0
        } else {
            self.total.div_ceil(self.block_size as u64) as u32
        }
    }
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        if self.block_size != choose_block_size(self.total)? {
            return Err(invalid("noncanonical QLF7 block geometry"));
        }
        let mut raw = vec![0; 72];
        raw[..5].copy_from_slice(b"QLF7\x01");
        raw[8..24].copy_from_slice(&self.operation_id);
        raw[24..32].copy_from_slice(&self.total.to_be_bytes());
        raw[32..36].copy_from_slice(&self.block_size.to_be_bytes());
        raw[36..40].copy_from_slice(&self.count().to_be_bytes());
        raw[40..72].copy_from_slice(&self.generation);
        Ok(raw)
    }
    pub fn decode(raw: &[u8]) -> io::Result<Self> {
        if raw.len() != 72 || &raw[..5] != b"QLF7\x01" || raw[5..8] != [0; 3] {
            return Err(invalid("invalid QLF7 manifest encoding"));
        }
        let m = Self {
            operation_id: raw[8..24].try_into().unwrap(),
            total: u64_at(raw, 24),
            block_size: u32_at(raw, 32),
            generation: raw[40..72].try_into().unwrap(),
        };
        if m.encode()? != raw {
            return Err(invalid("QLF7 manifest count mismatch"));
        }
        Ok(m)
    }
    pub fn block_length(&self, index: u64) -> io::Result<usize> {
        if index >= self.count() as u64 {
            return Err(invalid("QLF7 block index out of range"));
        }
        Ok((self.total - index * self.block_size as u64).min(self.block_size as u64) as usize)
    }
}

/// Exact SRP/4 domain-separated chunk digest (SRP/3 remains unchanged).
pub fn chunk_hash(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SRP/4 chunk\0");
    h.update((bytes.len() as u64).to_be_bytes());
    h.update(bytes);
    h.finalize().into()
}
fn leaf_hash(index: u64, offset: u64, length: u64, digest: [u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SRP/4 leaf\0");
    h.update(index.to_be_bytes());
    h.update(offset.to_be_bytes());
    h.update(length.to_be_bytes());
    h.update(digest);
    h.finalize().into()
}
fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SRP/4 node\0");
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Streaming SRP/4 Merkle tree, including odd-child duplication at every level.
#[derive(Clone)]
pub struct MerkleAccumulator {
    size: u64,
    block: u64,
    count: u64,
    peaks: [Option<[u8; 32]>; 64],
}
impl MerkleAccumulator {
    pub fn new(size: u64, block: u64) -> io::Result<Self> {
        if block == 0 || size.div_ceil(block) > MAX_BLOCKS as u64 {
            return Err(invalid("invalid SRP/4 Merkle geometry"));
        }
        Ok(Self {
            size,
            block,
            count: 0,
            peaks: [None; 64],
        })
    }
    pub fn push(&mut self, index: u64, digest: [u8; 32]) -> io::Result<()> {
        if index != self.count || index >= self.size.div_ceil(self.block) {
            return Err(invalid("SRP/4 Merkle index is not next"));
        }
        let offset = index * self.block;
        let length = (self.size - offset).min(self.block);
        let mut value = leaf_hash(index, offset, length, digest);
        let mut level = 0;
        while let Some(left) = self.peaks[level].take() {
            value = node_hash(&left, &value);
            level += 1;
        }
        self.peaks[level] = Some(value);
        self.count += 1;
        Ok(())
    }
    pub fn root(&self) -> io::Result<[u8; 32]> {
        if self.count != self.size.div_ceil(self.block) {
            return Err(invalid("incomplete SRP/4 Merkle tree"));
        }
        let mut value = None;
        let mut height = 0;
        for (level, peak) in self.peaks.iter().enumerate() {
            let Some(peak) = peak else { continue };
            let Some(mut right) = value else {
                value = Some(*peak);
                height = level;
                continue;
            };
            while height < level {
                right = node_hash(&right, &right);
                height += 1;
            }
            value = Some(node_hash(peak, &right));
            height = level + 1;
        }
        let root = value.unwrap_or_else(|| hash(b"SRP/4 empty\0"));
        let mut h = Sha256::new();
        h.update(b"SRP/4 merkle seal\0");
        h.update(self.size.to_be_bytes());
        h.update(self.block.to_be_bytes());
        h.update(self.count.to_be_bytes());
        h.update(root);
        Ok(h.finalize().into())
    }
}

fn generation(pin: [u8; 32], meta: &Metadata, block: u32) -> io::Result<[u8; 32]> {
    let values = [
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    ];
    if values.iter().any(|v| *v < 0) || values[1] >= 1_000_000_000 || values[3] >= 1_000_000_000 {
        return Err(invalid("source timestamps cannot be represented by QLF7"));
    }
    let mut h = Sha256::new();
    h.update(b"QLF7/generation\0");
    h.update(pin);
    for v in [
        meta.dev(),
        meta.ino(),
        meta.len(),
        values[0] as u64,
        values[1] as u64,
        values[2] as u64,
        values[3] as u64,
        block as u64,
    ] {
        h.update(v.to_be_bytes());
    }
    Ok(h.finalize().into())
}
fn operation_id(
    sender: [u8; 32],
    receiver: [u8; 32],
    generation: [u8; 32],
    size: u64,
    block: u32,
) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(b"QLF7/operation\0");
    h.update(sender);
    h.update(receiver);
    h.update(generation);
    h.update(size.to_be_bytes());
    h.update((block as u64).to_be_bytes());
    h.finalize()[..16].try_into().unwrap()
}

#[derive(Clone)]
struct Catalog {
    hashes: Vec<u8>,
    seen: Vec<u8>,
    verified: Vec<u8>,
    reused: Vec<u8>,
    count: u64,
}
impl Catalog {
    fn new(count: u32) -> Self {
        Self {
            hashes: vec![0; count as usize * 32],
            seen: vec![0; (count as usize).div_ceil(8)],
            verified: vec![0; (count as usize).div_ceil(8)],
            reused: vec![0; (count as usize).div_ceil(8)],
            count: 0,
        }
    }
    fn record(&mut self, index: u64, digest: [u8; 32]) -> io::Result<()> {
        let start = index as usize * 32;
        if start + 32 > self.hashes.len() {
            return Err(invalid("QLF7 descriptor index out of range"));
        }
        if bit(&self.seen, index) && self.hashes[start..start + 32] != digest {
            return Err(invalid(
                "QLF7 descriptor changed for authenticated generation",
            ));
        }
        self.hashes[start..start + 32].copy_from_slice(&digest);
        set(&mut self.seen, index);
        Ok(())
    }
    fn verify(&mut self, index: u64, reused: bool) {
        if !bit(&self.verified, index) {
            self.count += 1;
        }
        set(&mut self.verified, index);
        if reused {
            set(&mut self.reused, index);
        }
    }
    fn digest(&self, index: u64) -> [u8; 32] {
        self.hashes[index as usize * 32..index as usize * 32 + 32]
            .try_into()
            .unwrap()
    }
    fn prefix(&self, manifest: &Manifest, reused: bool) -> u64 {
        let bitmap = if reused { &self.reused } else { &self.verified };
        let blocks = (0..manifest.count() as u64)
            .take_while(|&i| bit(bitmap, i))
            .count() as u64;
        (blocks * manifest.block_size as u64).min(manifest.total)
    }
}

pub struct PreparedSource {
    source: Input,
    pub manifest: Manifest,
    budget: Budget,
    sender: [u8; 32],
    receiver: [u8; 32],
    literal: bool,
    catalog: Catalog,
    bytes_read: u64,
    encoded_size: u64,
    reused_bytes: u64,
    seal: Option<Seal>,
}
pub fn prepare_source(
    path: &Path,
    me: &Identity,
    peer: &Pin,
    options: SendOptions<'_>,
) -> io::Result<PreparedSource> {
    if options.basis.is_some() {
        return Err(invalid("QLF7 does not accept an external basis"));
    }
    crypto::distinct(me, peer)?;
    let budget = Budget::new(options.timeout, options.transfer_timeout)?;
    let source = Input::open(path)?;
    let total = source.len();
    let block_size = choose_block_size(total)?;
    let sender = hash(&crypto::public_key(me));
    let receiver = hash(&peer.to_bytes());
    let generation = generation(sender, &source.metadata()?, block_size)?;
    let manifest = Manifest {
        operation_id: options
            .operation_id
            .unwrap_or_else(|| operation_id(sender, receiver, generation, total, block_size)),
        total,
        generation,
        block_size,
    };
    let catalog = Catalog::new(manifest.count());
    check_end(budget.end()?)?;
    Ok(PreparedSource {
        source,
        manifest,
        budget,
        sender,
        receiver,
        literal: options.literal_only,
        catalog,
        bytes_read: 0,
        encoded_size: 0,
        reused_bytes: 0,
        seal: None,
    })
}
impl PreparedSource {
    /// Payload bytes actually read; preparation always leaves this at zero.
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }
    fn block(&mut self, index: u64, end: Instant) -> io::Result<Vec<u8>> {
        let length = self.manifest.block_length(index)?;
        let bytes = self
            .source
            .read(index * self.manifest.block_size as u64, length, end)?;
        self.bytes_read += length as u64;
        self.catalog.record(index, chunk_hash(&bytes))?;
        check_end(end)?;
        Ok(bytes)
    }
    fn final_seal(&mut self, end: Instant) -> io::Result<Seal> {
        if self.catalog.count != self.manifest.count() as u64 {
            return Err(invalid("QLF7 sealing requires every block verified"));
        }
        self.source.check()?;
        let mut whole = Sha256::new();
        let mut merkle =
            MerkleAccumulator::new(self.manifest.total, self.manifest.block_size as u64)?;
        for index in 0..self.manifest.count() as u64 {
            let bytes = self.block(index, end)?;
            whole.update(&bytes);
            merkle.push(index, chunk_hash(&bytes))?;
            check_end(end)?;
        }
        self.source.check()?;
        let seal = Seal {
            digest: whole.finalize().into(),
            merkle_root: merkle.root()?,
        };
        self.seal = Some(seal.clone());
        Ok(seal)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Seal {
    pub digest: [u8; 32],
    pub merkle_root: [u8; 32],
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileReceipt {
    pub operation_id: [u8; 16],
    pub digest: [u8; 32],
    pub size: u64,
    pub offset: u64,
    pub resumed_from: u64,
    pub resumed_bytes: u64,
    pub encoded_size: u64,
    pub profile: &'static str,
    pub merkle_root: [u8; 32],
    pub verified_shards: u64,
}

fn private(meta: &Metadata) -> bool {
    (meta.uid() == geteuid().as_raw() || meta.uid() == 0) && meta.mode() & 0o077 == 0
}
fn trusted_directory(fd: &OwnedFd, private_only: bool) -> io::Result<()> {
    let st = rfs::fstat(fd)?;
    if (st.st_uid != geteuid().as_raw() && st.st_uid != 0)
        || if private_only {
            st.st_mode & 0o077 != 0
        } else {
            st.st_mode & 0o022 != 0 && st.st_mode & 0o1000 == 0
        }
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "QLF7 directory ownership or permissions are not trusted",
        ));
    }
    Ok(())
}
fn exists_at(fd: &OwnedFd, name: &OsStr) -> io::Result<bool> {
    match rfs::statat(fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(rustix::io::Errno::NOENT) => Ok(false),
        Err(e) => Err(e.into()),
    }
}
fn metadata_temp_limit(name: &[u8]) -> Option<(u64, bool)> {
    for (prefix, maximum, generic) in [
        (b"qlf7.marker.new-".as_slice(), 512, false),
        (b"qlf7.seal.new-".as_slice(), 160, false),
        (b"qlf7.new-".as_slice(), 512, true),
    ] {
        if let Some(suffix) = name.strip_prefix(prefix)
            && suffix.len() == 32
            && suffix
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        {
            return Some((maximum, generic));
        }
    }
    None
}

#[cfg(test)]
fn metadata_crash_point(point: &str) {
    if std::env::var("QUANTUM_LEAP_TEST_METADATA_CRASH").as_deref() == Ok(point) {
        // Abrupt exit deliberately skips Store and temporary-file cleanup.
        std::process::exit(74);
    }
}
fn read_exact_at(file: &mut File, offset: u64, length: usize, end: Instant) -> io::Result<Vec<u8>> {
    check_end(end)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = vec![0; length];
    for part in bytes.chunks_mut(1024 * 1024) {
        check_end(end)?;
        file.read_exact(part)?;
    }
    check_end(end)?;
    Ok(bytes)
}

struct Binding {
    sender: [u8; 32],
    receiver: [u8; 32],
    parent_dev: u64,
    parent_ino: u64,
    stage_dev: u64,
    stage_ino: u64,
    leaf: Vec<u8>,
}
fn marker(manifest: &Manifest, b: &Binding) -> io::Result<Vec<u8>> {
    if b.leaf.is_empty() || b.leaf.len() > 255 || b.leaf.contains(&0) {
        return Err(invalid("invalid QLF7 marker leaf"));
    }
    let mut raw = vec![0; 512];
    raw[..5].copy_from_slice(b"QFC7\x01");
    raw[8..80].copy_from_slice(&manifest.encode()?);
    raw[80..112].copy_from_slice(&b.sender);
    raw[112..144].copy_from_slice(&b.receiver);
    for (offset, value) in [
        (144, b.parent_dev),
        (152, b.parent_ino),
        (160, b.stage_dev),
        (168, b.stage_ino),
    ] {
        raw[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
    }
    raw[176..178].copy_from_slice(&(b.leaf.len() as u16).to_be_bytes());
    raw[178..178 + b.leaf.len()].copy_from_slice(&b.leaf);
    let digest = hash(&raw[..480]);
    raw[480..].copy_from_slice(&digest);
    Ok(raw)
}
fn hint_record(manifest: &Manifest, index: u64, digest: [u8; 32]) -> io::Result<[u8; 64]> {
    let mut h = Sha256::new();
    h.update(b"QLF7/hint\0");
    h.update(manifest.encode()?);
    h.update(index.to_be_bytes());
    h.update(digest);
    let mut raw = [0; 64];
    raw[..32].copy_from_slice(&digest);
    raw[32..].copy_from_slice(&h.finalize());
    Ok(raw)
}
#[derive(Clone)]
struct Checkpoint {
    phase: u8,
    seal: Seal,
}
impl Checkpoint {
    fn encode(&self, m: &Manifest) -> Vec<u8> {
        let mut raw = vec![0; 160];
        raw[..5].copy_from_slice(b"QFS7\x01");
        raw[5] = self.phase;
        raw[8..24].copy_from_slice(&m.operation_id);
        raw[24..56].copy_from_slice(&m.generation);
        raw[56..88].copy_from_slice(&self.seal.digest);
        raw[88..120].copy_from_slice(&self.seal.merkle_root);
        raw[120..128].copy_from_slice(&m.total.to_be_bytes());
        let digest = hash(&raw[..128]);
        raw[128..].copy_from_slice(&digest);
        raw
    }
    fn decode(raw: &[u8], m: &Manifest) -> io::Result<Self> {
        if raw.len() != 160 || !matches!(raw[5], 1 | 2) {
            return Err(invalid("invalid QLF7 seal checkpoint"));
        }
        let cp = Self {
            phase: raw[5],
            seal: Seal {
                digest: raw[56..88].try_into().unwrap(),
                merkle_root: raw[88..120].try_into().unwrap(),
            },
        };
        if cp.encode(m) != raw {
            return Err(invalid("QLF7 seal checkpoint binding or checksum mismatch"));
        }
        Ok(cp)
    }
}

/// Private sparse cache. Persisted hints never count as authenticated coverage.
pub struct Store {
    parent: OwnedFd,
    state: OwnedFd,
    _lock: OwnedFd,
    stage: File,
    hints: File,
    binding: Binding,
    pub manifest: Option<Manifest>,
    catalog: Catalog,
    checkpoint: Option<Checkpoint>,
    maximum: u64,
    budget: Budget,
    tainted: bool,
    visible: bool,
    encoded_size: u64,
    resumed_bytes: u64,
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
            return Err(invalid("QLF7 does not accept an external basis"));
        }
        if options.max_file_size > MAX_FILE_SIZE {
            return Err(invalid("QLF7 quota exceeds profile size limit"));
        }
        crypto::distinct(me, peer)?;
        let budget = Budget::new(options.timeout, options.transfer_timeout)?;
        crate::files::preflight_output(output)?;
        let leaf = output
            .file_name()
            .ok_or_else(|| invalid("output must name a file"))?
            .as_bytes()
            .to_vec();
        if leaf.is_empty() || leaf.len() > 255 || leaf.contains(&0) {
            return Err(invalid("invalid QLF7 output filename"));
        }
        let parent_path = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = rfs::open(parent_path, DIR, Mode::empty())?;
        trusted_directory(&parent, false)?;
        crate::files::validate_output_path(state_path)?;
        let state_leaf = state_path
            .file_name()
            .ok_or_else(|| invalid("state must name a directory"))?;
        let state_parent_path = state_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let state_parent = rfs::open(state_parent_path, DIR, Mode::empty())?;
        trusted_directory(&state_parent, false)?;
        match rfs::mkdirat(&state_parent, state_leaf, Mode::RWXU) {
            Ok(()) => rfs::fsync(&state_parent)?,
            Err(rustix::io::Errno::EXIST) => {}
            Err(e) => return Err(e.into()),
        }
        let state = rfs::openat(&state_parent, state_leaf, DIR, Mode::empty())?;
        trusted_directory(&state, true)?;
        let ps = rfs::fstat(&parent)?;
        let ss = rfs::fstat(&state)?;
        if ps.st_dev != ss.st_dev || ps.st_ino == ss.st_ino {
            return Err(invalid(
                "QLF7 state must be a separate same-device directory",
            ));
        }
        let lock = rfs::openat(
            &state,
            "lock",
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            PRIVATE,
        )?;
        let lock_meta = File::from(rustix::io::dup(&lock)?).metadata()?;
        if !lock_meta.is_file()
            || !private(&lock_meta)
            || lock_meta.nlink() != 1
            || lock_meta.len() != 0
        {
            return Err(invalid("invalid QLF7 private lock"));
        }
        rfs::flock(&lock, FlockOperation::NonBlockingLockExclusive).map_err(|e| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("QLF7 state is already in use: {e}"),
            )
        })?;
        Self::recover_metadata_temps(&state, &parent, &leaf, budget.end()?)?;
        let marker_bytes = Self::metadata_read(&state, "qlf7.marker", 512)?;
        let manifest = marker_bytes
            .as_ref()
            .map(|raw| Manifest::decode(&raw[8..80]))
            .transpose()?;
        if manifest
            .as_ref()
            .is_some_and(|m| m.total > options.max_file_size)
        {
            return Err(invalid("QLF7 saved manifest exceeds receiver quota"));
        }
        let visible = exists_at(&parent, OsStr::from_bytes(&leaf))?;
        if visible && manifest.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "output exists without QLF7 marker",
            ));
        }
        let stage_flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let stage = match rfs::openat(&state, "qlf7.stage", stage_flags, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) if manifest.is_none() => File::from(rfs::openat(
                &state,
                "qlf7.stage",
                stage_flags | OFlags::CREATE | OFlags::EXCL,
                PRIVATE,
            )?),
            Err(e) => return Err(e.into()),
        };
        let st = stage.metadata()?;
        if !st.is_file()
            || !private(&st)
            || st.nlink() != if visible { 2 } else { 1 }
            || manifest.as_ref().is_some_and(|m| st.len() > m.total)
            || (manifest.is_none() && st.len() != 0)
        {
            return Err(invalid("invalid QLF7 private stage"));
        }
        let hints = File::from(rfs::openat(
            &state,
            "qlf7.hints",
            stage_flags | OFlags::CREATE,
            PRIVATE,
        )?);
        let hs = hints.metadata()?;
        if !hs.is_file()
            || !private(&hs)
            || hs.nlink() != 1
            || hs.len() > manifest.as_ref().map_or(0, |m| m.count() as u64 * 64)
        {
            return Err(invalid("invalid QLF7 private hints"));
        }
        let binding = Binding {
            sender: hash(&peer.to_bytes()),
            receiver: hash(&crypto::public_key(me)),
            parent_dev: ps.st_dev,
            parent_ino: ps.st_ino,
            stage_dev: st.dev(),
            stage_ino: st.ino(),
            leaf,
        };
        if let (Some(raw), Some(m)) = (&marker_bytes, &manifest)
            && *raw != marker(m, &binding)?
        {
            return Err(invalid(
                "QLF7 marker does not bind pins, stage inode and destination",
            ));
        }
        let checkpoint_bytes = Self::metadata_read(&state, "qlf7.seal", 160)?;
        let checkpoint = match (&checkpoint_bytes, &manifest) {
            (Some(raw), Some(m)) => Some(Checkpoint::decode(raw, m)?),
            (Some(_), None) => return Err(invalid("QLF7 seal has no marker")),
            (None, _) => None,
        };
        if visible && checkpoint.is_none() {
            return Err(invalid("visible QLF7 output has no seal"));
        }
        if checkpoint.as_ref().is_some_and(|cp| cp.phase == 2) && !visible {
            return Err(invalid("committed QLF7 destination is absent"));
        }
        if manifest.is_none() {
            stage.sync_all()?;
            hints.sync_all()?;
            rfs::fsync(&state)?;
        }
        let catalog = Catalog::new(manifest.as_ref().map_or(0, Manifest::count));
        let store = Self {
            parent,
            state,
            _lock: lock,
            stage,
            hints,
            binding,
            manifest,
            catalog,
            checkpoint,
            maximum: options.max_file_size,
            budget,
            tainted: false,
            visible,
            encoded_size: 0,
            resumed_bytes: 0,
        };
        store.live()?;
        Ok(store)
    }
    fn recover_metadata_temps(
        state: &OwnedFd,
        parent: &OwnedFd,
        leaf: &[u8],
        end: Instant,
    ) -> io::Result<()> {
        // Only these exact private namespaces are written by the independent
        // Python/Rust implementations. Their contents are never authoritative.
        // Keep all descriptors until the complete directory has been validated.
        let mut abandoned: Vec<(Vec<u8>, File, Metadata)> = Vec::new();
        let mut entries = 0;
        for entry in rfs::Dir::read_from(state)? {
            check_end(end)?;
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            entries += 1;
            if entries > 69 {
                return Err(invalid("QLF7 state directory exceeds recovery bound"));
            }
            if matches!(
                name,
                b"lock" | b"qlf7.marker" | b"qlf7.stage" | b"qlf7.hints" | b"qlf7.seal"
            ) {
                continue;
            }
            let (maximum, generic) = metadata_temp_limit(name)
                .ok_or_else(|| invalid("QLF7 refuses unrelated or legacy state"))?;
            if abandoned.len() == 64 {
                return Err(invalid("too many abandoned QLF7 metadata files"));
            }
            let file = File::from(rfs::openat(
                state,
                OsStr::from_bytes(name),
                READ,
                Mode::empty(),
            )?);
            let meta = file.metadata()?;
            let named = rfs::statat(state, OsStr::from_bytes(name), AtFlags::SYMLINK_NOFOLLOW)?;
            if !meta.is_file()
                || !private(&meta)
                || meta.len() > maximum
                || meta.dev() != named.st_dev
                || meta.ino() != named.st_ino
            {
                return Err(invalid("unsafe abandoned QLF7 metadata file"));
            }
            if meta.nlink() != 1 {
                if !generic
                    || meta.nlink() != 2
                    || meta.len() != 512
                    || exists_at(parent, OsStr::from_bytes(leaf))?
                    || exists_at(state, OsStr::new("qlf7.seal"))?
                {
                    return Err(invalid("unrelated QLF7 temporary hardlink"));
                }
                let marker = File::from(rfs::openat(state, "qlf7.marker", READ, Mode::empty())?);
                let canonical = marker.metadata()?;
                if !canonical.is_file()
                    || !private(&canonical)
                    || canonical.nlink() != 2
                    || canonical.len() != 512
                    || canonical.dev() != meta.dev()
                    || canonical.ino() != meta.ino()
                {
                    return Err(invalid("QLF7 temporary is not the initial marker link"));
                }
                for name in ["qlf7.stage", "qlf7.hints"] {
                    let file = File::from(rfs::openat(state, name, READ, Mode::empty())?);
                    let meta = file.metadata()?;
                    if !meta.is_file() || !private(&meta) || meta.nlink() != 1 || meta.len() != 0 {
                        return Err(invalid(
                            "QLF7 initial marker recovery requires empty private data files",
                        ));
                    }
                }
            }
            abandoned.push((name.to_vec(), file, meta));
        }
        for (name, file, before) in &abandoned {
            check_end(end)?;
            let after = file.metadata()?;
            let named = rfs::statat(state, OsStr::from_bytes(name), AtFlags::SYMLINK_NOFOLLOW)?;
            if before.dev() != after.dev()
                || before.ino() != after.ino()
                || before.dev() != named.st_dev
                || before.ino() != named.st_ino
                || before.len() != after.len()
                || before.mode() != after.mode()
                || before.uid() != after.uid()
                || before.nlink() != after.nlink()
                || before.mtime() != after.mtime()
                || before.mtime_nsec() != after.mtime_nsec()
                || before.ctime() != after.ctime()
                || before.ctime_nsec() != after.ctime_nsec()
            {
                return Err(invalid("abandoned QLF7 metadata changed during recovery"));
            }
        }
        for (name, _, _) in &abandoned {
            check_end(end)?;
            rfs::unlinkat(state, OsStr::from_bytes(name), AtFlags::empty())?;
        }
        if !abandoned.is_empty() {
            rfs::fsync(state)?;
        }
        check_end(end)
    }
    fn metadata_read(state: &OwnedFd, name: &str, length: usize) -> io::Result<Option<Vec<u8>>> {
        let fd = match rfs::openat(state, name, READ, Mode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let mut file = File::from(fd);
        let before = file.metadata()?;
        if !before.is_file()
            || !private(&before)
            || before.nlink() != 1
            || before.len() != length as u64
        {
            return Err(invalid("invalid QLF7 metadata file"));
        }
        let mut raw = vec![0; length];
        file.read_exact(&mut raw)?;
        let after = file.metadata()?;
        if before.dev() != after.dev()
            || before.ino() != after.ino()
            || before.len() != after.len()
            || before.mtime() != after.mtime()
            || before.mtime_nsec() != after.mtime_nsec()
            || before.ctime() != after.ctime()
            || before.ctime_nsec() != after.ctime_nsec()
        {
            return Err(invalid("QLF7 metadata changed while reading"));
        }
        Ok(Some(raw))
    }
    fn live(&self) -> io::Result<()> {
        if self.tainted {
            return Err(invalid("QLF7 cache is tainted; reopen to recover"));
        }
        trusted_directory(&self.parent, false)?;
        trusted_directory(&self.state, true)?;
        let lock = rfs::fstat(&self._lock)?;
        let named_lock = rfs::statat(&self.state, "lock", AtFlags::SYMLINK_NOFOLLOW)?;
        if lock.st_dev != named_lock.st_dev
            || lock.st_ino != named_lock.st_ino
            || lock.st_nlink != 1
            || lock.st_size != 0
            || lock.st_mode & 0o077 != 0
        {
            return Err(invalid("QLF7 exclusive lock binding changed"));
        }
        let ps = rfs::fstat(&self.parent)?;
        let st = self.stage.metadata()?;
        let named = rfs::statat(&self.state, "qlf7.stage", AtFlags::SYMLINK_NOFOLLOW)?;
        let visible = exists_at(&self.parent, OsStr::from_bytes(&self.binding.leaf))?;
        if ps.st_dev != self.binding.parent_dev
            || ps.st_ino != self.binding.parent_ino
            || st.dev() != self.binding.stage_dev
            || st.ino() != self.binding.stage_ino
            || named.st_dev != st.dev()
            || named.st_ino != st.ino()
            || !st.is_file()
            || !private(&st)
            || st.nlink() != if visible { 2 } else { 1 }
            || self.manifest.as_ref().is_some_and(|m| st.len() > m.total)
        {
            return Err(invalid("QLF7 anchored stage binding changed"));
        }
        if visible {
            let dest = rfs::statat(
                &self.parent,
                OsStr::from_bytes(&self.binding.leaf),
                AtFlags::SYMLINK_NOFOLLOW,
            )?;
            if self.checkpoint.is_none() || dest.st_dev != st.dev() || dest.st_ino != st.ino() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "destination differs from QLF7 stage",
                ));
            }
        } else if self.visible || self.checkpoint.as_ref().is_some_and(|cp| cp.phase == 2) {
            return Err(invalid("QLF7 published destination disappeared"));
        }
        if let Some(m) = &self.manifest {
            let raw = Self::metadata_read(&self.state, "qlf7.marker", 512)?
                .ok_or_else(|| invalid("QLF7 durable marker disappeared"))?;
            if raw != marker(m, &self.binding)? {
                return Err(invalid("QLF7 durable marker binding changed"));
            }
            if let Some(cp) = &self.checkpoint {
                let raw = Self::metadata_read(&self.state, "qlf7.seal", 160)?
                    .ok_or_else(|| invalid("QLF7 durable seal disappeared"))?;
                if raw != cp.encode(m) {
                    return Err(invalid("QLF7 durable seal checkpoint changed"));
                }
            }
        }
        let hs = self.hints.metadata()?;
        let hn = rfs::statat(&self.state, "qlf7.hints", AtFlags::SYMLINK_NOFOLLOW)?;
        if !hs.is_file()
            || !private(&hs)
            || hs.nlink() != 1
            || hn.st_dev != hs.dev()
            || hn.st_ino != hs.ino()
            || hs.len() > self.manifest.as_ref().map_or(0, |m| m.count() as u64 * 64)
        {
            return Err(invalid("QLF7 hints binding changed"));
        }
        Ok(())
    }
    fn metadata_write(
        &mut self,
        name: &str,
        raw: &[u8],
        create: bool,
        end: Instant,
    ) -> io::Result<()> {
        let result = (|| {
            self.live()?;
            check_end(end)?;
            let temp = format!(
                "qlf7.new-{:032x}",
                u128::from_be_bytes(crate::random::<16>()?)
            );
            let mut file = File::from(rfs::openat(
                &self.state,
                temp.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                PRIVATE,
            )?);
            let write = (|| {
                file.write_all(raw)?;
                check_end(end)?;
                file.sync_all()?;
                #[cfg(test)]
                metadata_crash_point(if create {
                    "marker-before-link"
                } else if raw[5] == 1 {
                    "sealed-before-replace"
                } else {
                    "committed-before-replace"
                });
                if create {
                    rfs::linkat(
                        &self.state,
                        temp.as_str(),
                        &self.state,
                        name,
                        AtFlags::empty(),
                    )?;
                    #[cfg(test)]
                    metadata_crash_point("marker-after-link");
                    rfs::unlinkat(&self.state, temp.as_str(), AtFlags::empty())?;
                } else {
                    rfs::renameat(&self.state, temp.as_str(), &self.state, name)?;
                }
                rfs::fsync(&self.state)?;
                check_end(end)?;
                Ok(())
            })();
            if write.is_err() {
                let _ = rfs::unlinkat(&self.state, temp.as_str(), AtFlags::empty());
            }
            write
        })();
        if result.is_err() {
            self.tainted = true;
        }
        result
    }
    pub fn initialize(&mut self, manifest: &Manifest) -> io::Result<()> {
        self.live()?;
        manifest.encode()?;
        if manifest.total > self.maximum {
            return Err(invalid("QLF7 manifest exceeds receiver quota"));
        }
        if let Some(old) = &self.manifest {
            if old != manifest {
                return Err(invalid("QLF7 OFFER conflicts with sparse cache generation"));
            }
        } else {
            self.stage.sync_all()?;
            self.hints.sync_all()?;
            rfs::fsync(&self.state)?;
            self.metadata_write(
                "qlf7.marker",
                &marker(manifest, &self.binding)?,
                true,
                self.budget.end()?,
            )?;
            self.manifest = Some(manifest.clone());
            self.catalog = Catalog::new(manifest.count());
        }
        Ok(())
    }
    pub fn operation_id(&self) -> Option<[u8; 16]> {
        self.manifest.as_ref().map(|m| m.operation_id)
    }
    pub fn offset(&self) -> u64 {
        self.manifest
            .as_ref()
            .map_or(0, |m| self.catalog.prefix(m, false))
    }
    pub fn committed(&self) -> bool {
        self.checkpoint.as_ref().is_some_and(|cp| cp.phase == 2)
    }
    pub fn verified_blocks(&self) -> u64 {
        self.catalog.count
    }
    fn hint(&mut self, index: u64, end: Instant) -> io::Result<Option<([u8; 32], Vec<u8>)>> {
        self.live()?;
        let m = self
            .manifest
            .as_ref()
            .ok_or_else(|| invalid("QLF7 cache has no OFFER"))?
            .clone();
        let length = m.block_length(index)?;
        let raw = match read_exact_at(&mut self.hints, index * 64, 64, end) {
            Ok(raw) => raw,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        };
        let digest: [u8; 32] = raw[..32].try_into().unwrap();
        if raw != hint_record(&m, index, digest)? {
            return Ok(None);
        }
        let bytes = match read_exact_at(&mut self.stage, index * m.block_size as u64, length, end) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !self.visible => return Ok(None),
            Err(e) => return Err(e),
        };
        self.live()?;
        if chunk_hash(&bytes) != digest {
            if self.visible {
                return Err(invalid("committed QLF7 content changed"));
            }
            return Ok(None);
        }
        check_end(end)?;
        Ok(Some((digest, bytes)))
    }
    fn accept_block(
        &mut self,
        index: u64,
        bytes: &[u8],
        digest: [u8; 32],
        reused: bool,
        end: Instant,
    ) -> io::Result<()> {
        self.live()?;
        let m = self
            .manifest
            .as_ref()
            .ok_or_else(|| invalid("QLF7 cache has no OFFER"))?
            .clone();
        if bytes.len() != m.block_length(index)?
            || chunk_hash(bytes) != digest
            || bit(&self.catalog.verified, index)
        {
            return Err(invalid(
                "QLF7 BLOCK extent, chunk hash or duplicate coverage mismatch",
            ));
        }
        self.catalog.record(index, digest)?;
        let result = (|| {
            check_end(end)?;
            if self.visible || reused {
                self.stage
                    .seek(SeekFrom::Start(index * m.block_size as u64))?;
                let mut scratch = vec![0; bytes.len().min(1024 * 1024)];
                for expected in bytes.chunks(1024 * 1024) {
                    check_end(end)?;
                    self.stage.read_exact(&mut scratch[..expected.len()])?;
                    if scratch[..expected.len()] != *expected {
                        return Err(invalid(
                            "QLF7 retained or committed backing bytes changed before verification",
                        ));
                    }
                }
            } else if !reused {
                self.stage
                    .seek(SeekFrom::Start(index * m.block_size as u64))?;
                for part in bytes.chunks(1024 * 1024) {
                    check_end(end)?;
                    self.stage.write_all(part)?;
                }
            }
            self.stage.sync_all()?;
            self.hints.seek(SeekFrom::Start(index * 64))?;
            self.hints.write_all(&hint_record(&m, index, digest)?)?;
            self.hints.sync_all()?;
            self.live()?;
            check_end(end)?;
            Ok(())
        })();
        if result.is_err() {
            self.tainted = true;
        }
        result?;
        self.catalog.verify(index, reused);
        if reused {
            self.resumed_bytes += bytes.len() as u64;
        } else {
            self.encoded_size += bytes.len() as u64;
        }
        Ok(())
    }
    /// Return only current-operation verified bytes, rechecking complete backing blocks.
    pub fn read_verified(&mut self, offset: u64, length: usize) -> io::Result<Vec<u8>> {
        self.live()?;
        let m = self
            .manifest
            .as_ref()
            .ok_or_else(|| invalid("QLF7 cache has no OFFER"))?
            .clone();
        validate_range(&m, offset, length)?;
        if length == 0 {
            return Ok(Vec::new());
        }
        let end = self.budget.end()?;
        let first = offset / m.block_size as u64;
        let last = (offset + length as u64 - 1) / m.block_size as u64;
        let mut result = Vec::with_capacity(length);
        for index in first..=last {
            if !bit(&self.catalog.verified, index) {
                return Err(invalid("QLF7 range is not currently verified"));
            }
            let bytes = read_exact_at(
                &mut self.stage,
                index * m.block_size as u64,
                m.block_length(index)?,
                end,
            )?;
            if chunk_hash(&bytes) != self.catalog.digest(index) {
                self.tainted = true;
                return Err(invalid("QLF7 verified backing bytes changed"));
            }
            let base = index * m.block_size as u64;
            let start = offset.saturating_sub(base) as usize;
            let stop = (offset + length as u64 - base).min(bytes.len() as u64) as usize;
            result.extend_from_slice(&bytes[start..stop]);
        }
        self.live()?;
        check_end(end)?;
        Ok(result)
    }
    fn verify_full(&mut self, seal: &Seal, coverage: bool, end: Instant) -> io::Result<()> {
        self.live()?;
        let m = self
            .manifest
            .as_ref()
            .ok_or_else(|| invalid("QLF7 cache has no OFFER"))?
            .clone();
        if self.stage.metadata()?.len() != m.total
            || (coverage && self.catalog.count != m.count() as u64)
        {
            return Err(invalid(
                "QLF7 sealing requires complete verified sparse coverage",
            ));
        }
        let mut whole = Sha256::new();
        let mut merkle = MerkleAccumulator::new(m.total, m.block_size as u64)?;
        let mut recovered = (!coverage).then(|| Catalog::new(m.count()));
        for index in 0..m.count() as u64 {
            let bytes = read_exact_at(
                &mut self.stage,
                index * m.block_size as u64,
                m.block_length(index)?,
                end,
            )?;
            let digest = chunk_hash(&bytes);
            if coverage && digest != self.catalog.digest(index) {
                return Err(invalid(
                    "QLF7 stage disagrees with authenticated descriptor",
                ));
            }
            if let Some(catalog) = &mut recovered {
                catalog.record(index, digest)?;
                catalog.verify(index, true);
            }
            whole.update(&bytes);
            merkle.push(index, digest)?;
            check_end(end)?;
        }
        if <[u8; 32]>::from(whole.finalize()) != seal.digest || merkle.root()? != seal.merkle_root {
            return Err(invalid("QLF7 full content or SRP/4 seal mismatch"));
        }
        self.live()?;
        check_end(end)?;
        if let Some(catalog) = recovered {
            self.catalog = catalog;
            self.resumed_bytes = m.total;
            self.encoded_size = 0;
        }
        Ok(())
    }
    fn seal_complete(&mut self, seal: &Seal, end: Instant) -> io::Result<()> {
        self.verify_full(seal, true, end)?;
        if self.checkpoint.as_ref().is_some_and(|cp| cp.seal != *seal) {
            return Err(invalid("QLF7 final seal changed"));
        }
        self.stage.sync_all()?;
        if self.checkpoint.is_none() {
            let cp = Checkpoint {
                phase: 1,
                seal: seal.clone(),
            };
            let raw = cp.encode(self.manifest.as_ref().unwrap());
            self.metadata_write("qlf7.seal", &raw, false, end)?;
            self.checkpoint = Some(cp);
        }
        Ok(())
    }
    /// Publish a fully verified seal with no replacement and durable reconciliation.
    pub fn publish(&mut self) -> io::Result<FileReceipt> {
        self.publish_with_sync(|parent| Ok(rfs::fsync(parent)?))
    }
    fn publish_with_sync(
        &mut self,
        sync: impl FnOnce(&OwnedFd) -> io::Result<()>,
    ) -> io::Result<FileReceipt> {
        let cp = self
            .checkpoint
            .clone()
            .ok_or_else(|| invalid("QLF7 publish requires a complete seal"))?;
        let end = self.budget.end()?;
        // Direct recovery may reauthorize coverage from the exact durable seal;
        // both hashes must match before locally recovered bytes count as reuse.
        let current = self.catalog.count == self.manifest.as_ref().unwrap().count() as u64;
        self.verify_full(&cp.seal, current, end)?;
        self.stage.sync_all()?;
        self.live()?;
        let name = OsStr::from_bytes(&self.binding.leaf);
        if !exists_at(&self.parent, name)? {
            rfs::linkat(
                &self.state,
                "qlf7.stage",
                &self.parent,
                name,
                AtFlags::empty(),
            )?;
        }
        self.visible = true;
        let commit = (|| {
            self.live()?;
            sync(&self.parent)?;
            check_end(end)?;
            let committed = Checkpoint {
                phase: 2,
                seal: cp.seal,
            };
            let raw = committed.encode(self.manifest.as_ref().unwrap());
            self.metadata_write("qlf7.seal", &raw, false, end)?;
            self.checkpoint = Some(committed);
            self.receipt()
        })();
        if let Err(e) = commit {
            self.tainted = true;
            return Err(io::Error::new(
                e.kind(),
                format!("QLF7 publication visible; durability unconfirmed: {e}"),
            ));
        }
        commit
    }
    fn receipt(&self) -> io::Result<FileReceipt> {
        self.live()?;
        let m = self
            .manifest
            .as_ref()
            .ok_or_else(|| invalid("QLF7 receipt without manifest"))?;
        let cp = self
            .checkpoint
            .as_ref()
            .ok_or_else(|| invalid("QLF7 receipt without seal"))?;
        if cp.phase != 2
            || self.catalog.count != m.count() as u64
            || self.encoded_size.checked_add(self.resumed_bytes) != Some(m.total)
        {
            return Err(invalid(
                "QLF7 receipt requires durable complete publication",
            ));
        }
        Ok(FileReceipt {
            operation_id: m.operation_id,
            digest: cp.seal.digest,
            size: m.total,
            offset: m.total,
            resumed_from: self.catalog.prefix(m, true),
            resumed_bytes: self.resumed_bytes,
            encoded_size: self.encoded_size,
            profile: "qlf7",
            merkle_root: cp.seal.merkle_root,
            verified_shards: m.count() as u64,
        })
    }
}
fn validate_range(m: &Manifest, offset: u64, length: usize) -> io::Result<()> {
    if length > MAX_READ
        || offset
            .checked_add(length as u64)
            .is_none_or(|last| last > m.total)
    {
        return Err(invalid(
            "QLF7 positional read exceeds file or 8 MiB result limit",
        ));
    }
    Ok(())
}

#[derive(Default)]
struct Framer {
    bytes: Vec<u8>,
}
impl Framer {
    #[cfg(test)]
    fn feed(&mut self, bytes: &[u8], maximum: usize) -> io::Result<Vec<Vec<u8>>> {
        self.feed_checked(bytes, maximum, None)
    }
    fn feed_checked(
        &mut self,
        bytes: &[u8],
        maximum: usize,
        demands: Option<&[(u64, u64, usize)]>,
    ) -> io::Result<Vec<Vec<u8>>> {
        if bytes.len() > session::MAX_DIRECT
            || self.bytes.len() + bytes.len() > maximum + 4 + session::MAX_DIRECT
        {
            return Err(invalid("QLF7 framing buffer exceeds bound"));
        }
        self.bytes.extend_from_slice(bytes);
        let mut frames = Vec::new();
        loop {
            if self.bytes.len() < 4 {
                break;
            }
            let length = u32_at(&self.bytes, 0) as usize;
            if length == 0 || length > maximum {
                return Err(invalid("QLF7 frame length exceeds profile bound"));
            }
            if let Some(demands) = demands {
                if demands.is_empty() || length < 65 {
                    return Err(invalid("unsolicited QLF7 data frame"));
                }
                if self.bytes.len() >= 69 {
                    let header = &self.bytes[4..69];
                    let request = u64_at(header, 1);
                    let index = u64_at(header, 9);
                    let (_, _, requested) = demands
                        .iter()
                        .find(|d| d.0 == request && d.1 == index)
                        .ok_or_else(|| invalid("unsolicited QLF7 BLOCK header"))?;
                    if header[0] != BLOCK
                        || header[29] > 1
                        || header[30..33] != [0; 3]
                        || u32_at(header, 25) as usize != *requested
                        || length != 65 + if header[29] == 1 { 0 } else { *requested }
                    {
                        return Err(invalid("QLF7 BLOCK header exceeds retained demand"));
                    }
                }
            }
            if self.bytes.len() < length + 4 {
                break;
            }
            if frames.len() >= 16 {
                return Err(invalid("QLF7 tiny frame flood"));
            }
            let rest = self.bytes.split_off(length + 4);
            let mut frame = std::mem::replace(&mut self.bytes, rest);
            frame.drain(..4);
            frames.push(frame);
        }
        Ok(frames)
    }
}
struct Link<'a> {
    conn: Connection<'a>,
    parsers: [Framer; 2],
    opened: [bool; 2],
    receiver: bool,
    incoming: VecDeque<Vec<u8>>,
    data_max: usize,
    closed: bool,
    expected_blocks: Vec<(u64, u64, usize)>,
    #[cfg(test)]
    fail_final_retire: bool,
}
impl<'a> Link<'a> {
    fn new(mut conn: Connection<'a>, receiver: bool) -> io::Result<Self> {
        if !receiver
            && (conn.open_stream(Priority::Interactive)? != 1
                || conn.open_stream(Priority::Bulk)? != 3)
        {
            return Err(invalid("QLF7 stream mapping conflict"));
        }
        Ok(Self {
            conn,
            parsers: std::array::from_fn(|_| Framer::default()),
            opened: [!receiver; 2],
            receiver,
            incoming: VecDeque::new(),
            data_max: if receiver { 0 } else { MAX_BLOCK as usize + 65 },
            closed: false,
            expected_blocks: Vec::with_capacity(MAX_DEMANDS),
            #[cfg(test)]
            fail_final_retire: false,
        })
    }
    fn event(&mut self, event: Event) -> io::Result<()> {
        match event {
            Event::StreamOpened { stream, priority } => {
                let i = stream_index(stream)?;
                if !self.receiver
                    || self.opened[i]
                    || priority
                        != if i == 0 {
                            Priority::Interactive
                        } else {
                            Priority::Bulk
                        }
                {
                    return Err(invalid("unexpected QLF7 stream or priority"));
                }
                self.opened[i] = true;
            }
            Event::StreamData { stream, data, .. } => {
                let i = stream_index(stream)?;
                if !self.opened[i] || (!self.receiver && i != 0) {
                    return Err(invalid("unexpected QLF7 stream direction"));
                }
                let allowed = if i == 1 {
                    Some(self.expected_blocks.as_slice())
                } else {
                    None
                };
                let frames = self.parsers[i].feed_checked(
                    &data,
                    if i == 0 { MAX_CONTROL } else { self.data_max },
                    allowed,
                )?;
                for frame in frames {
                    if (i == 1 && frame[0] != BLOCK)
                        || (i == 0 && (frame[0] == BLOCK || !(OFFER..=ERROR).contains(&frame[0])))
                    {
                        return Err(invalid("unexpected QLF7 kind on application stream"));
                    }
                    if self.incoming.len() >= 16 {
                        return Err(invalid("QLF7 incoming queue exceeds bounded demands"));
                    }
                    self.incoming.push_back(frame);
                }
            }
            Event::Closed { .. } => self.closed = true,
            Event::Direct { .. } | Event::StreamFinished { .. } | Event::StreamReset { .. } => {
                return Err(invalid("unexpected QLF7 application event"));
            }
        }
        Ok(())
    }
    fn pump(&mut self, end: Instant) -> io::Result<()> {
        check_end(end)?;
        if let Some(event) = self
            .conn
            .poll(end.min(Instant::now() + Duration::from_millis(20)))?
        {
            self.event(event)?;
        }
        check_end(end)
    }
    fn send(&mut self, stream: u64, parts: &[&[u8]], end: Instant) -> io::Result<()> {
        let length = parts
            .iter()
            .try_fold(0usize, |n, p| n.checked_add(p.len()))
            .ok_or_else(|| invalid("QLF7 frame overflow"))?;
        let max = if stream == 1 {
            MAX_CONTROL
        } else {
            self.data_max
        };
        if length == 0 || length > max || !matches!(stream, 1 | 3) {
            return Err(invalid("invalid outgoing QLF7 frame"));
        }
        let prefix = (length as u32).to_be_bytes();
        for part in std::iter::once(prefix.as_slice()).chain(parts.iter().copied()) {
            for chunk in part.chunks(65536) {
                loop {
                    check_end(end)?;
                    match self.conn.write_stream(stream, chunk) {
                        Ok(()) => break,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.pump(end)?,
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        Ok(())
    }
    fn control(&mut self, frame: &[u8], end: Instant) -> io::Result<()> {
        self.send(1, &[frame], end)
    }
    fn next(&mut self, end: Instant) -> io::Result<Vec<u8>> {
        loop {
            if let Some(frame) = self.incoming.pop_front() {
                if frame[0] == ERROR {
                    return Err(remote_error(&frame));
                }
                return Ok(frame);
            }
            if self.closed {
                return Err(disconnected());
            }
            self.pump(end)?;
        }
    }
    fn drain(&mut self, end: Instant) -> io::Result<()> {
        while !self.conn.is_idle() {
            self.pump(end)?;
        }
        if !self.incoming.is_empty() || self.parsers.iter().any(|p| !p.bytes.is_empty()) {
            return Err(invalid(
                "QLF7 association has unexpected undrained application work",
            ));
        }
        Ok(())
    }
    fn retire(&mut self, end: Instant) -> io::Result<()> {
        self.drain(end)?;
        if self.closed {
            return Ok(());
        }
        self.conn.close(0)?;
        #[cfg(test)]
        if self.fail_final_retire {
            // Dispatch the final CLOSE, then model exhaustion caused by losing
            // its feedback. The peer still receives the real authenticated CLOSE.
            let _ = self
                .conn
                .poll(end.min(Instant::now() + Duration::from_millis(50)));
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "injected final CLOSE ACK loss",
            ));
        }
        while !self.conn.is_idle() {
            check_end(end)?;
            if let Some(event) = self
                .conn
                .poll(end.min(Instant::now() + Duration::from_millis(20)))?
            {
                match event {
                    Event::Closed { .. } => {
                        self.closed = true;
                        break;
                    }
                    _ => self.event(event)?,
                }
            }
        }
        Ok(())
    }
    fn wait_closed(&mut self, end: Instant) -> io::Result<()> {
        while !self.closed {
            self.pump(end)?;
            if !self.incoming.is_empty() {
                return Err(invalid("unexpected QLF7 traffic while closing"));
            }
        }
        // poll() may return Closed exactly at its short drive deadline. Flush
        // the final QLS6 acknowledgement before releasing the old owner.
        while !self.conn.is_idle() {
            self.pump(end)?;
        }
        if self.parsers.iter().any(|p| !p.bytes.is_empty()) {
            return Err(invalid("truncated QLF7 frame on close"));
        }
        Ok(())
    }
    fn error(&mut self, error: &io::Error) {
        let text = error.to_string();
        let mut n = text.len().min(240);
        while !text.is_char_boundary(n) {
            n -= 1;
        }
        let mut raw = vec![ERROR, 0, 1];
        raw.extend_from_slice(&text.as_bytes()[..n]);
        let end = Instant::now() + Duration::from_millis(200);
        if self.control(&raw, end).is_ok() {
            let _ = self.drain(end);
        }
    }
    fn should_rotate(&self, logical: u64, limit: u64) -> bool {
        let stats = self.conn.stats();
        logical >= limit
            || stats.sent_records >= ROTATE_RECORDS
            || stats.received_records >= ROTATE_RECORDS
    }
}
fn stream_index(stream: u64) -> io::Result<usize> {
    match stream {
        1 => Ok(0),
        3 => Ok(1),
        _ => Err(invalid("unexpected QLF7 application stream identifier")),
    }
}
fn remote_error(frame: &[u8]) -> io::Error {
    if frame.len() < 3 || frame.len() > 243 {
        return invalid("invalid QLF7 ERROR frame");
    }
    match std::str::from_utf8(&frame[3..]) {
        Ok(text) => io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "QLF7 peer error {}: {text}",
                u16::from_be_bytes([frame[1], frame[2]])
            ),
        ),
        Err(_) => invalid("QLF7 ERROR message is not UTF-8"),
    }
}
fn receipt_frame(m: &Manifest, receipt: &FileReceipt) -> Vec<u8> {
    let mut raw = vec![RECEIPT];
    raw.extend_from_slice(&m.operation_id);
    raw.extend_from_slice(&receipt.digest);
    raw.extend_from_slice(&receipt.merkle_root);
    for n in [
        m.total,
        receipt.verified_shards,
        receipt.resumed_bytes,
        receipt.encoded_size,
    ] {
        raw.extend_from_slice(&n.to_be_bytes());
    }
    raw
}
fn demand_frame(request: u64, index: u64, hint: Option<[u8; 32]>) -> Vec<u8> {
    let mut raw = vec![0; 57];
    raw[0] = DEMAND;
    raw[1..9].copy_from_slice(&request.to_be_bytes());
    raw[9..17].copy_from_slice(&index.to_be_bytes());
    if let Some(digest) = hint {
        raw[17] = 1;
        raw[25..57].copy_from_slice(&digest);
    }
    raw
}
fn verified_frame(request: u64, index: u64) -> Vec<u8> {
    let mut raw = vec![VERIFIED];
    raw.extend_from_slice(&request.to_be_bytes());
    raw.extend_from_slice(&index.to_be_bytes());
    raw
}
#[derive(Clone)]
struct Pending {
    request: u64,
    index: u64,
    length: u64,
    reused: bool,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServeOutcome {
    Complete(FileReceipt),
    Partial {
        operation_id: [u8; 16],
        verified_blocks: u64,
        verified_prefix: u64,
    },
}
enum AssociationOutcome {
    Rotate,
    Done(ServeOutcome),
}
fn source_association(
    link: &mut Link<'_>,
    source: &mut PreparedSource,
) -> io::Result<AssociationOutcome> {
    source.source.check()?;
    link.data_max = source.manifest.block_size as usize + 65;
    let mut offer = vec![OFFER];
    offer.extend_from_slice(&source.manifest.encode()?);
    let mut end = source.budget.end()?;
    link.control(&offer, end)?;
    let mut pending: Vec<Pending> = Vec::with_capacity(MAX_DEMANDS);
    let mut next_request = 1;
    let mut sealed = false;
    loop {
        let frame = link.next(end)?;
        match frame[0] {
            DEMAND => {
                if sealed
                    || frame.len() != 57
                    || frame[17] > 1
                    || frame[18..25] != [0; 7]
                    || (frame[17] == 0 && frame[25..57] != [0; 32])
                {
                    return Err(invalid("malformed or misplaced QLF7 DEMAND"));
                }
                let request = u64_at(&frame, 1);
                let index = u64_at(&frame, 9);
                let length = source.manifest.block_length(index)? as u64;
                if request != next_request
                    || pending.len() >= MAX_DEMANDS
                    || bit(&source.catalog.verified, index)
                    || pending.iter().any(|p| p.index == index)
                    || (!pending.is_empty()
                        && (length > MAX_READ as u64
                            || pending.iter().map(|p| p.length).sum::<u64>() + length
                                > MAX_READ as u64))
                {
                    return Err(invalid(
                        "QLF7 demand IDs, duplicate or pipeline bound violation",
                    ));
                }
                next_request = next_request
                    .checked_add(1)
                    .ok_or_else(|| invalid("QLF7 request ID exhausted"))?;
                let bytes = source.block(index, end)?;
                let digest = source.catalog.digest(index);
                let reused = !source.literal && frame[17] == 1 && frame[25..57] == digest;
                let mut header = vec![0; 65];
                header[0] = BLOCK;
                header[1..9].copy_from_slice(&request.to_be_bytes());
                header[9..17].copy_from_slice(&index.to_be_bytes());
                header[17..25]
                    .copy_from_slice(&(index * source.manifest.block_size as u64).to_be_bytes());
                header[25..29].copy_from_slice(&(length as u32).to_be_bytes());
                header[29] = u8::from(reused);
                header[33..65].copy_from_slice(&digest);
                source.source.check()?;
                link.send(3, &[&header, if reused { &[] } else { &bytes }], end)?;
                source.source.check()?;
                pending.push(Pending {
                    request,
                    index,
                    length,
                    reused,
                });
            }
            VERIFIED => {
                if frame.len() != 17 {
                    return Err(invalid("malformed QLF7 VERIFIED"));
                }
                let request = u64_at(&frame, 1);
                let index = u64_at(&frame, 9);
                let pos = pending
                    .iter()
                    .position(|p| p.request == request && p.index == index)
                    .ok_or_else(|| invalid("unsolicited QLF7 VERIFIED"))?;
                let p = pending.remove(pos);
                source.catalog.verify(index, p.reused);
                if p.reused {
                    source.reused_bytes += p.length;
                } else {
                    source.encoded_size += p.length;
                }
                end = source.budget.end()?;
            }
            SEAL_REQUEST => {
                if frame.len() != 1 || sealed || !pending.is_empty() {
                    return Err(invalid("misplaced QLF7 SEAL_REQUEST"));
                }
                let seal = source.final_seal(end)?;
                let mut raw = vec![SEAL];
                raw.extend_from_slice(&seal.digest);
                raw.extend_from_slice(&seal.merkle_root);
                source.source.check()?;
                link.control(&raw, end)?;
                sealed = true;
                end = source.budget.end()?;
            }
            RECEIPT => {
                let seal = source
                    .seal
                    .as_ref()
                    .ok_or_else(|| invalid("QLF7 RECEIPT before sealing"))?;
                if !sealed
                    || !pending.is_empty()
                    || frame.len() != 113
                    || frame[1..17] != source.manifest.operation_id
                    || frame[17..49] != seal.digest
                    || frame[49..81] != seal.merkle_root
                    || u64_at(&frame, 81) != source.manifest.total
                    || u64_at(&frame, 89) != source.manifest.count() as u64
                    || u64_at(&frame, 97) != source.reused_bytes
                    || u64_at(&frame, 105) != source.encoded_size
                    || source.reused_bytes.checked_add(source.encoded_size)
                        != Some(source.manifest.total)
                {
                    return Err(invalid(
                        "QLF7 receipt does not match manifest, seal or counters",
                    ));
                }
                source.source.check()?;
                let receipt = FileReceipt {
                    operation_id: source.manifest.operation_id,
                    digest: seal.digest,
                    size: source.manifest.total,
                    offset: source.manifest.total,
                    resumed_from: source.catalog.prefix(&source.manifest, true),
                    resumed_bytes: source.reused_bytes,
                    encoded_size: source.encoded_size,
                    profile: "qlf7",
                    merkle_root: seal.merkle_root,
                    verified_shards: source.catalog.count,
                };
                // The authenticated durable receipt is authoritative. A lost
                // final transport ACK cannot revoke an already proven commit.
                let _ = link.retire(end.min(Instant::now() + Duration::from_millis(750)));
                return Ok(AssociationOutcome::Done(ServeOutcome::Complete(receipt)));
            }
            ROTATE => {
                if frame.len() != 1 || !pending.is_empty() || sealed {
                    return Err(invalid("QLF7 ROTATE requires drained demand batch"));
                }
                source.source.check()?;
                link.control(&[ROTATE_ACK], end)?;
                link.retire(end)?;
                return Ok(AssociationOutcome::Rotate);
            }
            CLOSE_READER => {
                if frame.len() != 1 || !pending.is_empty() {
                    return Err(invalid("QLF7 CLOSE_READER requires no pending work"));
                }
                source.source.check()?;
                link.control(&[CLOSE_ACK], end)?;
                // A validated reader close with no outstanding demands already
                // establishes the distinct partial outcome. Final transport
                // feedback cannot revoke it or turn it into bulk publication.
                let _ = link.retire(end.min(Instant::now() + Duration::from_millis(750)));
                return Ok(AssociationOutcome::Done(ServeOutcome::Partial {
                    operation_id: source.manifest.operation_id,
                    verified_blocks: source.catalog.count,
                    verified_prefix: source.catalog.prefix(&source.manifest, false),
                }));
            }
            _ => return Err(invalid("unexpected QLF7 reader control")),
        }
    }
}

/// Serve a progressive reader; a partial close is a separate non-publication outcome.
pub fn serve_reader_on(
    carrier: &mut Carrier,
    addr: SocketAddr,
    me: &Identity,
    peer: &Pin,
    source: &mut PreparedSource,
) -> io::Result<ServeOutcome> {
    if source.sender != hash(&crypto::public_key(me)) || source.receiver != hash(&peer.to_bytes()) {
        return Err(invalid("QLF7 prepared source identity binding changed"));
    }
    source.manifest.encode()?;
    source.source.check()?;
    if source.manifest.total != source.source.len()
        || source.manifest.generation
            != generation(
                source.sender,
                &source.source.metadata()?,
                source.manifest.block_size,
            )?
    {
        return Err(invalid(
            "QLF7 prepared manifest no longer binds source metadata",
        ));
    }
    source.catalog.verified.fill(0);
    source.catalog.reused.fill(0);
    source.catalog.count = 0;
    source.encoded_size = 0;
    source.reused_bytes = 0;
    source.seal = None;
    loop {
        let conn = session::connect(carrier, addr, me, peer, source.budget.end()?)?;
        let mut link = Link::new(conn, false)?;
        let result = source_association(&mut link, source);
        if let Err(e) = &result {
            link.error(e);
        }
        match result? {
            AssociationOutcome::Rotate => {}
            AssociationOutcome::Done(outcome) => return Ok(outcome),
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
    let result =
        serve_reader_on(carrier, addr, me, peer, source).and_then(|outcome| match outcome {
            ServeOutcome::Complete(receipt) => Ok(receipt),
            ServeOutcome::Partial { .. } => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "QLF7 reader closed without complete-file publication",
            )),
        });
    result.map_err(|cause| {
        io::Error::new(
            cause.kind(),
            legacy::FileTransferError {
                outcome: transport::SendOutcome::Unconfirmed,
                operation_id: source.manifest.operation_id,
                offset: source.catalog.prefix(&source.manifest, false),
                cause,
            },
        )
    })
}

struct ReadDemand {
    request: u64,
    index: u64,
    hint: Option<([u8; 32], Vec<u8>)>,
}

/// Positional authenticated reader. Its exclusive public carrier borrow guarantees
/// one active QLS6 owner; rotation drops that owner before internal shared reaccept.
/// Neither `read_at` nor `complete` publishes the reserved output pathname.
pub struct VerifiedReader<'a, 's> {
    carrier: &'a Carrier,
    me: &'a Identity,
    peer: &'a Pin,
    store: &'s mut Store,
    link: Option<Link<'a>>,
    next_request: u64,
    logical: u64,
    rotation_bytes: u64,
    seal: Option<Seal>,
    closed: bool,
}
impl<'a, 's> VerifiedReader<'a, 's> {
    pub fn accept(
        carrier: &'a mut Carrier,
        me: &'a Identity,
        peer: &'a Pin,
        store: &'s mut Store,
    ) -> io::Result<Self> {
        if store.binding.sender != hash(&peer.to_bytes())
            || store.binding.receiver != hash(&crypto::public_key(me))
        {
            return Err(invalid("QLF7 reader identity binding changed"));
        }
        store.live()?;
        // A new public reader invocation authenticates every range again. Saved
        // checkpoints/hints and a prior in-process reader confer no coverage.
        store.catalog = Catalog::new(store.manifest.as_ref().map_or(0, Manifest::count));
        store.encoded_size = 0;
        store.resumed_bytes = 0;
        let mut reader = Self {
            carrier,
            me,
            peer,
            store,
            link: None,
            next_request: 1,
            logical: 0,
            rotation_bytes: ROTATE_BYTES,
            seal: None,
            closed: false,
        };
        reader.associate()?;
        Ok(reader)
    }
    fn associate(&mut self) -> io::Result<()> {
        if self.link.is_some() {
            return Err(invalid("QLF7 old association still owns carrier"));
        }
        let end = self.store.budget.end()?;
        let conn = session::accept_shared(self.carrier, self.me, self.peer, end)?;
        let mut link = Link::new(conn, true)?;
        let offer = (|| {
            let first = link.next(end)?;
            if first.len() != 73 || first[0] != OFFER {
                return Err(invalid("QLF7 first control must be OFFER"));
            }
            self.store.initialize(&Manifest::decode(&first[1..])?)
        })();
        if let Err(e) = offer {
            link.error(&e);
            return Err(e);
        }
        link.data_max = 0;
        self.link = Some(link);
        self.next_request = 1;
        self.logical = 0;
        Ok(())
    }
    pub fn manifest(&self) -> &Manifest {
        self.store.manifest.as_ref().unwrap()
    }
    pub fn verified_prefix(&self) -> u64 {
        self.store.offset()
    }
    pub fn verified_blocks(&self) -> u64 {
        self.store.verified_blocks()
    }
    fn live(&self) -> io::Result<()> {
        if self.closed || self.link.is_none() {
            return Err(invalid("QLF7 reader is closed"));
        }
        self.store.live()
    }
    fn rotate_if_needed(&mut self) -> io::Result<()> {
        self.live()?;
        if !self
            .link
            .as_ref()
            .unwrap()
            .should_rotate(self.logical, self.rotation_bytes)
        {
            return Ok(());
        }
        let end = self.store.budget.end()?;
        let mut link = self.link.take().unwrap();
        link.control(&[ROTATE], end)?;
        if link.next(end)? != [ROTATE_ACK] {
            return Err(invalid("QLF7 rotation acknowledgement mismatch"));
        }
        link.wait_closed(end)?;
        drop(link);
        self.associate()
    }
    fn fetch(&mut self, indices: &[u64]) -> io::Result<()> {
        self.live()?;
        if self.seal.is_some() {
            return Err(invalid("QLF7 demands after sealing"));
        }
        if indices.is_empty() || indices.len() > MAX_DEMANDS {
            return Err(invalid("QLF7 demand batch count exceeds limit"));
        }
        self.rotate_if_needed()?;
        let m = self.manifest().clone();
        let total = indices.iter().try_fold(0u64, |n, &i| {
            Ok::<_, io::Error>(n + m.block_length(i)? as u64)
        })?;
        if total > MAX_READ as u64 && indices.len() != 1 {
            return Err(invalid("QLF7 demand batch payload exceeds limit"));
        }
        let end = self.store.budget.end()?;
        let mut demands = Vec::with_capacity(indices.len());
        for &index in indices {
            if bit(&self.store.catalog.verified, index)
                || demands.iter().any(|d: &ReadDemand| d.index == index)
            {
                return Err(invalid("QLF7 duplicate demand"));
            }
            let hint = self.store.hint(index, end)?;
            let request = self.next_request;
            self.next_request = request
                .checked_add(1)
                .ok_or_else(|| invalid("QLF7 request ID exhausted"))?;
            let link = self.link.as_mut().unwrap();
            link.expected_blocks
                .push((request, index, m.block_length(index)?));
            link.data_max = link
                .expected_blocks
                .iter()
                .map(|d| d.2 + 65)
                .max()
                .unwrap_or(0);
            self.link.as_mut().unwrap().control(
                &demand_frame(request, index, hint.as_ref().map(|h| h.0)),
                end,
            )?;
            demands.push(ReadDemand {
                request,
                index,
                hint,
            });
        }
        while !demands.is_empty() {
            let mut frame = self.link.as_mut().unwrap().next(end)?;
            if frame[0] != BLOCK || frame.len() < 65 || frame[29] > 1 || frame[30..33] != [0; 3] {
                return Err(invalid("malformed or misplaced QLF7 BLOCK"));
            }
            let request = u64_at(&frame, 1);
            let index = u64_at(&frame, 9);
            let offset = u64_at(&frame, 17);
            let length = u32_at(&frame, 25) as usize;
            let reused = frame[29] == 1;
            let digest: [u8; 32] = frame[33..65].try_into().unwrap();
            let pos = demands
                .iter()
                .position(|d| d.request == request && d.index == index)
                .ok_or_else(|| invalid("unsolicited QLF7 BLOCK"))?;
            let demand = demands.remove(pos);
            let link = self.link.as_mut().unwrap();
            link.expected_blocks.retain(|d| d.0 != request);
            link.data_max = link
                .expected_blocks
                .iter()
                .map(|d| d.2 + 65)
                .max()
                .unwrap_or(0);
            if offset != index * m.block_size as u64
                || length != m.block_length(index)?
                || frame.len() != 65 + if reused { 0 } else { length }
            {
                return Err(invalid("QLF7 BLOCK extent mismatch"));
            }
            let bytes = if reused {
                let (local_digest, bytes) = demand
                    .hint
                    .ok_or_else(|| invalid("QLF7 reused BLOCK has no retained disk buffer"))?;
                if local_digest != digest {
                    return Err(invalid(
                        "QLF7 reused descriptor differs from retained disk buffer",
                    ));
                }
                bytes
            } else {
                frame.drain(..65);
                frame
            };
            self.store
                .accept_block(index, &bytes, digest, reused, end)?;
            self.link
                .as_mut()
                .unwrap()
                .control(&verified_frame(request, index), end)?;
            self.logical += length as u64;
        }
        self.link.as_mut().unwrap().drain(end)
    }
    /// Fetch only whole blocks covering the requested range and return immutable bytes.
    pub fn read_at(&mut self, offset: u64, length: usize) -> io::Result<Vec<u8>> {
        let result = self.read_at_inner(offset, length);
        if let Err(e) = &result {
            if let Some(link) = self.link.as_mut() {
                link.error(e);
            }
            self.closed = true;
            self.link.take();
        }
        result
    }
    fn read_at_inner(&mut self, offset: u64, length: usize) -> io::Result<Vec<u8>> {
        self.live()?;
        let m = self.manifest().clone();
        validate_range(&m, offset, length)?;
        if length == 0 {
            return Ok(Vec::new());
        }
        let first = offset / m.block_size as u64;
        let last = (offset + length as u64 - 1) / m.block_size as u64;
        let mut index = first;
        while index <= last {
            let mut batch = Vec::with_capacity(MAX_DEMANDS);
            let mut bytes = 0;
            while index <= last && batch.len() < MAX_DEMANDS {
                if bit(&self.store.catalog.verified, index) {
                    index += 1;
                    continue;
                }
                let length = m.block_length(index)?;
                if !batch.is_empty() && bytes + length > MAX_READ {
                    break;
                }
                batch.push(index);
                bytes += length;
                index += 1;
                if bytes >= MAX_READ {
                    break;
                }
            }
            if !batch.is_empty() {
                self.fetch(&batch)?;
            }
        }
        self.store.read_verified(offset, length)
    }
    /// Verify every block and both final hashes, without publishing the output.
    pub fn complete(&mut self) -> io::Result<Seal> {
        let result = self.complete_inner();
        if let Err(e) = &result {
            if let Some(link) = self.link.as_mut() {
                link.error(e);
            }
            self.closed = true;
            self.link.take();
        }
        result
    }
    fn complete_inner(&mut self) -> io::Result<Seal> {
        self.live()?;
        if let Some(seal) = self.seal.clone() {
            self.store
                .verify_full(&seal, true, self.store.budget.end()?)?;
            return Ok(seal);
        }
        let m = self.manifest().clone();
        let mut index = 0;
        while index < m.count() as u64 {
            let mut batch = Vec::with_capacity(MAX_DEMANDS);
            let mut bytes = 0;
            while index < m.count() as u64 && batch.len() < MAX_DEMANDS {
                if bit(&self.store.catalog.verified, index) {
                    index += 1;
                    continue;
                }
                let length = m.block_length(index)?;
                if !batch.is_empty() && bytes + length > MAX_READ {
                    break;
                }
                batch.push(index);
                bytes += length;
                index += 1;
                if bytes >= MAX_READ {
                    break;
                }
            }
            if !batch.is_empty() {
                self.fetch(&batch)?;
            }
        }
        self.rotate_if_needed()?;
        let end = self.store.budget.end()?;
        let link = self.link.as_mut().unwrap();
        link.control(&[SEAL_REQUEST], end)?;
        let frame = link.next(end)?;
        if frame.len() != 65 || frame[0] != SEAL {
            return Err(invalid("QLF7 SEAL response mismatch"));
        }
        let seal = Seal {
            digest: frame[1..33].try_into().unwrap(),
            merkle_root: frame[33..65].try_into().unwrap(),
        };
        self.store.seal_complete(&seal, end)?;
        self.seal = Some(seal.clone());
        Ok(seal)
    }
    /// Bulk-only publication, followed by an authenticated receipt exchange.
    pub fn publish(&mut self) -> io::Result<FileReceipt> {
        let result = self.publish_inner();
        if let Err(e) = result {
            if let Some(link) = self.link.as_mut() {
                link.error(&e);
            }
            self.closed = true;
            self.link.take();
            if self.store.visible {
                let status = if self.store.committed() {
                    "publication durable; remote confirmation uncertain"
                } else {
                    "publication visible; durability and remote confirmation uncertain"
                };
                return Err(io::Error::new(e.kind(), format!("QLF7 {status}: {e}")));
            }
            return Err(e);
        }
        result
    }
    fn publish_inner(&mut self) -> io::Result<FileReceipt> {
        self.complete()?;
        let receipt = self.store.publish()?;
        let end = self.store.budget.end()?;
        let m = self.manifest().clone();
        let link = self.link.as_mut().unwrap();
        link.control(&receipt_frame(&m, &receipt), end)?;
        let result = link.wait_closed(end);
        self.closed = true;
        self.link.take();
        result?;
        Ok(receipt)
    }
    /// Retain sparse hints and end the reader, without a complete-file receipt.
    pub fn close(&mut self) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }
        let result = self.close_inner();
        if let Err(e) = &result {
            if let Some(link) = self.link.as_mut() {
                link.error(e);
            }
            self.closed = true;
            self.link.take();
        }
        result
    }
    fn close_inner(&mut self) -> io::Result<()> {
        let end = self.store.budget.end()?;
        let link = self
            .link
            .as_mut()
            .ok_or_else(|| invalid("QLF7 reader has no association"))?;
        link.control(&[CLOSE_READER], end)?;
        if link.next(end)? != [CLOSE_ACK] {
            return Err(invalid("QLF7 close acknowledgement mismatch"));
        }
        link.wait_closed(end)?;
        self.closed = true;
        self.link.take();
        Ok(())
    }
}
pub fn receive_file_on(
    carrier: &mut Carrier,
    me: &Identity,
    peer: &Pin,
    store: &mut Store,
    credit: u16,
) -> io::Result<FileReceipt> {
    if credit == 0 {
        return Err(invalid("QLF7 credit must be positive"));
    }
    let mut reader = VerifiedReader::accept(carrier, me, peer, store)?;
    reader.publish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
        path::PathBuf,
    };
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "qlf7-test-{:032x}",
                u128::from_be_bytes(crate::random::<16>().unwrap())
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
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
    fn keys(n: u8) -> Identity {
        crypto::identity(&[n; 32]).unwrap()
    }
    fn pin(key: &Identity) -> Pin {
        crypto::pin(&crypto::public_key(key)).unwrap()
    }
    fn options() -> StoreOptions<'static> {
        StoreOptions {
            basis: None,
            max_file_size: DEFAULT_MAX_FILE_SIZE,
            timeout: Duration::from_secs(10),
            transfer_timeout: Some(Duration::from_secs(40)),
        }
    }
    fn send_options() -> SendOptions<'static> {
        SendOptions {
            basis: None,
            operation_id: None,
            literal_only: false,
            timeout: Duration::from_secs(10),
            transfer_timeout: Some(Duration::from_secs(40)),
        }
    }
    fn open(t: &Temp) -> Store {
        Store::open(
            &t.path("out"),
            &t.path("state"),
            &keys(2),
            &pin(&keys(1)),
            options(),
        )
        .unwrap()
    }
    fn m(bytes: &[u8]) -> Manifest {
        Manifest {
            operation_id: [1; 16],
            total: bytes.len() as u64,
            generation: [2; 32],
            block_size: MIN_BLOCK,
        }
    }
    fn seal(bytes: &[u8]) -> Seal {
        let mut merkle = MerkleAccumulator::new(bytes.len() as u64, MIN_BLOCK as u64).unwrap();
        for (index, part) in bytes.chunks(MIN_BLOCK as usize).enumerate() {
            merkle.push(index as u64, chunk_hash(part)).unwrap();
        }
        Seal {
            digest: hash(bytes),
            merkle_root: merkle.root().unwrap(),
        }
    }
    fn fill(store: &mut Store, bytes: &[u8], reuse: bool) {
        store.initialize(&m(bytes)).unwrap();
        for (index, part) in bytes.chunks(MIN_BLOCK as usize).enumerate() {
            store
                .accept_block(
                    index as u64,
                    part,
                    chunk_hash(part),
                    reuse,
                    store.budget.end().unwrap(),
                )
                .unwrap();
        }
    }
    fn vector(name: &str) -> Vec<u8> {
        let text = include_str!("../docs/vectors/file7.txt")
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name}=")))
            .unwrap();
        text.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
            .collect()
    }
    fn v32(name: &str) -> [u8; 32] {
        vector(name).try_into().unwrap()
    }
    fn v64(name: &str) -> u64 {
        u64::from_be_bytes(vector(name).try_into().unwrap())
    }
    fn fixture() -> Vec<u8> {
        let mut bytes = Vec::new();
        for i in 0..4 {
            bytes.extend(vec![i; MIN_BLOCK as usize]);
        }
        bytes.extend(0..17);
        bytes
    }
    #[test]
    fn independent_srp4_manifest_hint_checkpoint_and_frame_vectors() {
        assert_eq!(chunk_hash(b"abc"), v32("chunk_abc"));
        assert_eq!(chunk_hash(b""), v32("chunk_empty"));
        assert_eq!(
            MerkleAccumulator::new(0, MIN_BLOCK as u64)
                .unwrap()
                .root()
                .unwrap(),
            v32("empty_seal")
        );
        let bytes = fixture();
        assert_eq!(seal(&bytes).digest, v32("file_sha256"));
        assert_eq!(seal(&bytes).merkle_root, v32("merkle_seal"));
        let mut merkle = MerkleAccumulator::new(8195, 4096).unwrap();
        for (i, part) in [vec![b'a'; 4096], vec![b'b'; 4096], vec![b'c'; 3]]
            .iter()
            .enumerate()
        {
            let digest = chunk_hash(part);
            assert_eq!(digest, v32(&format!("upstream_odd_chunk_{i}")));
            merkle.push(i as u64, digest).unwrap();
        }
        assert_eq!(merkle.root().unwrap(), v32("upstream_odd_seal"));
        let manifest = Manifest::decode(&vector("manifest")).unwrap();
        assert_eq!(manifest.encode().unwrap(), vector("manifest"));
        assert_eq!(manifest.count(), 5);
        assert_eq!(manifest.total, v64("size"));
        assert_eq!(
            operation_id(
                v32("sender_pin_sha256"),
                v32("receiver_pin_sha256"),
                manifest.generation,
                manifest.total,
                manifest.block_size
            )
            .to_vec(),
            vector("derived_operation_id")
        );
        let b = Binding {
            sender: v32("sender_pin_sha256"),
            receiver: v32("receiver_pin_sha256"),
            parent_dev: v64("parent_device"),
            parent_ino: v64("parent_inode"),
            stage_dev: v64("stage_device"),
            stage_ino: v64("stage_inode"),
            leaf: vector("output_leaf"),
        };
        assert_eq!(marker(&manifest, &b).unwrap(), vector("marker"));
        for i in [0, 3, 4] {
            assert_eq!(
                hint_record(&manifest, i, v32(&format!("block_{i}_chunk")))
                    .unwrap()
                    .to_vec(),
                vector(&format!("hint_{i}"))
            );
        }
        for (phase, name) in [(1, "seal_sealed"), (2, "seal_committed")] {
            let cp = Checkpoint {
                phase,
                seal: seal(&bytes),
            };
            let raw = cp.encode(&manifest);
            assert_eq!(raw, vector(name));
            assert_eq!(Checkpoint::decode(&raw, &manifest).unwrap().phase, phase);
            let mut bad = raw.clone();
            bad[6] = 1;
            let h = hash(&bad[..128]);
            bad[128..].copy_from_slice(&h);
            assert!(Checkpoint::decode(&bad, &manifest).is_err());
        }
        assert_eq!(demand_frame(1, 4, None), vector("frame_demand_absent")[4..]);
        assert_eq!(
            demand_frame(2, 3, Some(v32("block_3_chunk"))),
            vector("frame_demand_present")[4..]
        );
        assert_eq!(verified_frame(1, 4), vector("frame_verified")[4..]);
        let r = FileReceipt {
            operation_id: manifest.operation_id,
            digest: v32("file_sha256"),
            size: manifest.total,
            offset: manifest.total,
            resumed_from: 0,
            resumed_bytes: MIN_BLOCK as u64,
            encoded_size: manifest.total - MIN_BLOCK as u64,
            profile: "qlf7",
            merkle_root: v32("merkle_seal"),
            verified_shards: 5,
        };
        assert_eq!(receipt_frame(&manifest, &r), vector("frame_receipt")[4..]);
    }
    #[test]
    fn canonical_geometry_and_framing_reject_malformed_before_allocating() {
        assert_eq!(choose_block_size(0).unwrap(), MIN_BLOCK);
        assert_eq!(choose_block_size(MAX_FILE_SIZE).unwrap(), MAX_BLOCK);
        assert!(choose_block_size(MAX_FILE_SIZE + 1).is_err());
        assert_eq!(
            choose_block_size(MIN_BLOCK as u64 * MAX_BLOCKS as u64 + 1).unwrap(),
            MIN_BLOCK * 2
        );
        let raw = vector("manifest");
        for n in 0..raw.len() {
            assert!(Manifest::decode(&raw[..n]).is_err());
        }
        for i in [0, 4, 5, 6, 7, 32, 36] {
            let mut bad = raw.clone();
            bad[i] ^= 1;
            assert!(Manifest::decode(&bad).is_err());
        }
        let mut noncanonical = m(b"a");
        noncanonical.block_size *= 2;
        assert!(noncanonical.encode().is_err());
        for size in [0, 1025, u32::MAX] {
            let mut f = Framer::default();
            assert!(f.feed(&size.to_be_bytes(), 1024).is_err());
            assert!(f.bytes.len() <= 4);
        }
        let mut f = Framer::default();
        let raw = vector("frame_demand_absent");
        let mut frames = Vec::new();
        for part in raw.chunks(3) {
            frames.extend(f.feed(part, 1024).unwrap());
        }
        assert_eq!(frames, vec![raw[4..].to_vec()]);
        let mut cat = Catalog::new(1);
        cat.record(0, [3; 32]).unwrap();
        assert!(cat.record(0, [4; 32]).is_err());
    }
    #[test]
    fn preparation_is_stat_only_tail_read_and_source_mutation_fail_closed() {
        let t = Temp::new();
        let path = t.path("source");
        let mut f = File::create(&path).unwrap();
        f.set_len(1024 * 1024 * 1024 + 3).unwrap();
        f.seek(SeekFrom::End(-3)).unwrap();
        f.write_all(b"abc").unwrap();
        let mut source = prepare_source(&path, &keys(1), &pin(&keys(2)), send_options()).unwrap();
        assert_eq!(source.bytes_read(), 0);
        let last = source.manifest.count() as u64 - 1;
        let bytes = source.block(last, source.budget.end().unwrap()).unwrap();
        assert_eq!(bytes, b"abc");
        assert_eq!(source.bytes_read(), 3);
        f.seek(SeekFrom::End(-1)).unwrap();
        f.write_all(b"d").unwrap();
        assert!(source.block(last, source.budget.end().unwrap()).is_err());
    }
    #[test]
    fn sparse_reopen_rehashes_only_demanded_ranges_and_repairs_corrupt_hints() {
        let t = Temp::new();
        let bytes = fixture();
        let mut store = open(&t);
        store.initialize(&m(&bytes)).unwrap();
        let tail = &bytes[4 * MIN_BLOCK as usize..];
        store
            .accept_block(
                4,
                tail,
                chunk_hash(tail),
                false,
                store.budget.end().unwrap(),
            )
            .unwrap();
        assert_eq!(store.offset(), 0);
        assert_eq!(store.read_verified(4 * MIN_BLOCK as u64, 17).unwrap(), tail);
        assert!(store.read_verified(0, 1).is_err());
        drop(store);
        let mut store = open(&t);
        assert_eq!(store.verified_blocks(), 0);
        assert_eq!(store.offset(), 0);
        assert!(
            store
                .hint(0, store.budget.end().unwrap())
                .unwrap()
                .is_none()
        );
        let (digest, cached) = store.hint(4, store.budget.end().unwrap()).unwrap().unwrap();
        assert_eq!(cached, tail);
        store
            .accept_block(4, &cached, digest, true, store.budget.end().unwrap())
            .unwrap();
        assert_eq!(store.resumed_bytes, 17);
        assert_eq!(store.catalog.prefix(&m(&bytes), true), 0);
        drop(store);
        let mut stage = File::options()
            .write(true)
            .open(t.path("state/qlf7.stage"))
            .unwrap();
        stage.seek(SeekFrom::Start(4 * MIN_BLOCK as u64)).unwrap();
        stage.write_all(b"x").unwrap();
        drop(stage);
        let mut store = open(&t);
        assert!(
            store
                .hint(4, store.budget.end().unwrap())
                .unwrap()
                .is_none()
        );
        store
            .accept_block(
                4,
                tail,
                chunk_hash(tail),
                false,
                store.budget.end().unwrap(),
            )
            .unwrap();
    }
    #[test]
    fn verified_reads_detect_local_corruption_and_out_of_bounds() {
        let t = Temp::new();
        let bytes = fixture();
        let mut store = open(&t);
        fill(&mut store, &bytes, false);
        assert!(store.read_verified(u64::MAX, 1).is_err());
        assert!(store.read_verified(0, MAX_READ + 1).is_err());
        assert_eq!(
            store.read_verified(bytes.len() as u64, 0).unwrap(),
            Vec::<u8>::new()
        );
        let mut f = File::options()
            .write(true)
            .open(t.path("state/qlf7.stage"))
            .unwrap();
        f.write_all(b"changed").unwrap();
        assert!(store.read_verified(0, 1).is_err());
        assert!(store.live().is_err());
    }
    #[test]
    fn publication_crash_reconciles_exact_inode_and_preserves_visible_corruption() {
        let t = Temp::new();
        let bytes = fixture();
        let mut store = open(&t);
        fill(&mut store, &bytes, false);
        let seal = seal(&bytes);
        store
            .seal_complete(&seal, store.budget.end().unwrap())
            .unwrap();
        assert!(!t.path("out").exists());
        let err = store
            .publish_with_sync(|_| Err(io::Error::other("injected parent fsync failure")))
            .unwrap_err();
        assert!(err.to_string().contains("publication visible"));
        assert_eq!(fs::read(t.path("out")).unwrap(), bytes);
        assert!(store.live().is_err());
        drop(store);
        let mut store = open(&t);
        assert!(!store.committed());
        assert_eq!(store.verified_blocks(), 0);
        for index in 0..m(&bytes).count() as u64 {
            let (digest, part) = store
                .hint(index, store.budget.end().unwrap())
                .unwrap()
                .unwrap();
            store
                .accept_block(index, &part, digest, true, store.budget.end().unwrap())
                .unwrap();
        }
        store
            .seal_complete(&seal, store.budget.end().unwrap())
            .unwrap();
        let receipt = store.publish().unwrap();
        assert_eq!(receipt.encoded_size, 0);
        assert_eq!(receipt.resumed_bytes, bytes.len() as u64);
        assert!(store.committed());
        drop(store);
        let mut f = File::options().write(true).open(t.path("out")).unwrap();
        f.write_all(b"x").unwrap();
        drop(f);
        let mut store = open(&t);
        assert!(store.hint(0, store.budget.end().unwrap()).is_err());
        assert_eq!(fs::read(t.path("out")).unwrap()[0], b'x');
        assert!(
            store
                .accept_block(
                    0,
                    &bytes[..MIN_BLOCK as usize],
                    chunk_hash(&bytes[..MIN_BLOCK as usize]),
                    false,
                    store.budget.end().unwrap()
                )
                .is_err()
        );
    }
    #[test]
    fn private_state_lock_profile_symlink_and_publication_collisions_fail_closed() {
        let t = Temp::new();
        let mut store = open(&t);
        assert!(
            Store::open(
                &t.path("out"),
                &t.path("state"),
                &keys(2),
                &pin(&keys(1)),
                options()
            )
            .is_err()
        );
        store.initialize(&m(b"abc")).unwrap();
        drop(store);
        assert!(
            legacy::Store::open(
                &t.path("out"),
                &t.path("state"),
                &keys(2),
                &pin(&keys(1)),
                options()
            )
            .is_err()
        );
        assert!(
            crate::file_v6::Store::open(
                &t.path("out"),
                &t.path("state"),
                &keys(2),
                &pin(&keys(1)),
                options()
            )
            .is_err()
        );
        assert!(
            Store::open(
                &t.path("other"),
                &t.path("state"),
                &keys(2),
                &pin(&keys(1)),
                options()
            )
            .is_err()
        );
        assert!(
            Store::open(
                &t.path("out"),
                &t.path("state"),
                &keys(2),
                &pin(&keys(3)),
                options()
            )
            .is_err()
        );
        fs::rename(t.path("state/qlf7.stage"), t.path("saved")).unwrap();
        symlink(t.path("saved"), t.path("state/qlf7.stage")).unwrap();
        assert!(
            Store::open(
                &t.path("out"),
                &t.path("state"),
                &keys(2),
                &pin(&keys(1)),
                options()
            )
            .is_err()
        );
        let t = Temp::new();
        let mut store = open(&t);
        fill(&mut store, b"abc", false);
        store
            .seal_complete(&seal(b"abc"), store.budget.end().unwrap())
            .unwrap();
        fs::write(t.path("out"), b"other").unwrap();
        assert!(store.publish().is_err());
        assert_eq!(fs::read(t.path("out")).unwrap(), b"other");
    }
    #[test]
    fn unmarked_empty_recovery_rejects_unrelated_nonempty_and_changed_lock() {
        let t = Temp::new();
        drop(open(&t));
        let mut store = open(&t);
        store.initialize(&m(b"abc")).unwrap();
        fs::rename(t.path("state/lock"), t.path("old_lock")).unwrap();
        fs::write(t.path("state/lock"), b"").unwrap();
        fs::set_permissions(t.path("state/lock"), fs::Permissions::from_mode(0o600)).unwrap();
        assert!(store.live().is_err());
        drop(store);
        let t = Temp::new();
        drop(open(&t));
        fs::write(t.path("state/qlf7.stage"), b"unbound").unwrap();
        assert!(
            Store::open(
                &t.path("out"),
                &t.path("state"),
                &keys(2),
                &pin(&keys(1)),
                options()
            )
            .is_err()
        );
        let t = Temp::new();
        drop(open(&t));
        fs::write(t.path("state/checkpoint"), b"legacy").unwrap();
        assert!(
            Store::open(
                &t.path("out"),
                &t.path("state"),
                &keys(2),
                &pin(&keys(1)),
                options()
            )
            .is_err()
        );
    }
    fn live_roundtrip(bytes: Vec<u8>, partial: bool, rotate: bool) {
        let t = Temp::new();
        fs::write(t.path("source"), &bytes).unwrap();
        let mut recv = Carrier::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap(), None).unwrap();
        let addr = recv.local_addr().unwrap();
        let output = t.path("out");
        let state = t.path("state");
        let expected = bytes.clone();
        let receive = std::thread::spawn(move || -> io::Result<Option<FileReceipt>> {
            let key = keys(2);
            let peer = pin(&keys(1));
            let mut store = Store::open(&output, &state, &key, &peer, options())?;
            let mut reader = VerifiedReader::accept(&mut recv, &key, &peer, &mut store)?;
            if rotate {
                reader.rotation_bytes = MIN_BLOCK as u64;
            }
            let offset = expected.len().saturating_sub(17);
            assert_eq!(
                reader.read_at(offset as u64, expected.len() - offset)?,
                expected[offset..]
            );
            if expected.len() > MIN_BLOCK as usize {
                assert_eq!(reader.verified_prefix(), 0);
                assert_eq!(reader.verified_blocks(), 1);
            }
            assert!(!output.exists());
            if partial {
                reader.complete()?;
                assert!(!output.exists());
                reader.close()?;
                Ok(None)
            } else {
                reader.publish().map(Some)
            }
        });
        let sender = keys(1);
        let peer = pin(&keys(2));
        let mut source = prepare_source(&t.path("source"), &sender, &peer, send_options()).unwrap();
        assert_eq!(source.bytes_read(), 0);
        let mut socket = Carrier::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap(), None).unwrap();
        let outcome = serve_reader_on(&mut socket, addr, &sender, &peer, &mut source);
        let receipt = receive.join().unwrap();
        if partial {
            assert!(matches!(outcome.unwrap(), ServeOutcome::Partial { .. }));
            assert!(receipt.unwrap().is_none());
            assert!(!t.path("out").exists());
        } else {
            let ServeOutcome::Complete(sent) = outcome.unwrap() else {
                panic!("partial")
            };
            assert_eq!(sent, receipt.unwrap().unwrap());
            assert_eq!(sent.digest, hash(&bytes));
            assert_eq!(fs::read(t.path("out")).unwrap(), bytes);
        }
    }
    #[test]
    fn real_udp_tail_first_odd_complete_and_rotation() {
        live_roundtrip(fixture(), false, true);
    }
    #[test]
    fn real_udp_empty_and_complete_reader_close_never_publish() {
        live_roundtrip(vec![], false, false);
        live_roundtrip(fixture(), true, false);
    }
    #[test]
    fn pending_descriptor_checks_reject_unsolicited_and_oversized_payload_before_allocation() {
        let raw = vector("frame_block_literal");
        let allowed = [(1, 4, 17)];
        let mut f = Framer::default();
        assert_eq!(
            f.feed_checked(&raw, 82, Some(&allowed)).unwrap(),
            vec![raw[4..].to_vec()]
        );
        for position in [4, 5, 13, 29, 33, 34] {
            let mut bad = raw[..69].to_vec();
            bad[position] ^= 1;
            let mut parser = Framer::default();
            assert!(
                parser
                    .feed_checked(&bad, MAX_BLOCK as usize + 65, Some(&allowed))
                    .is_err()
            );
            assert!(parser.bytes.len() <= 69);
        }
        let mut parser = Framer::default();
        assert!(
            parser
                .feed_checked(&raw[..4], MAX_BLOCK as usize + 65, Some(&[]))
                .is_err()
        );
        let mut parser = Framer::default();
        assert!(
            parser
                .feed_checked(&(MAX_BLOCK + 65).to_be_bytes(), 82, Some(&allowed))
                .is_err()
        );
    }

    #[test]
    fn retained_reuse_is_rechecked_before_verified_and_failed_write_taints() {
        let t = Temp::new();
        let mut store = open(&t);
        fill(&mut store, b"abc", false);
        drop(store);
        let mut store = open(&t);
        let (digest, bytes) = store.hint(0, store.budget.end().unwrap()).unwrap().unwrap();
        let mut fd = File::options()
            .write(true)
            .open(t.path("state/qlf7.stage"))
            .unwrap();
        fd.write_all(b"xbc").unwrap();
        assert!(
            store
                .accept_block(0, &bytes, digest, true, store.budget.end().unwrap())
                .is_err()
        );
        assert!(store.tainted);
        assert_eq!(store.verified_blocks(), 0);
        assert_eq!(store.resumed_bytes, 0);
        drop(store);
        let mut store = open(&t);
        assert!(
            store
                .hint(0, store.budget.end().unwrap())
                .unwrap()
                .is_none()
        );
        store
            .accept_block(
                0,
                b"abc",
                chunk_hash(b"abc"),
                false,
                store.budget.end().unwrap(),
            )
            .unwrap();
        drop(store);
        let mut store = open(&t);
        assert!(
            store
                .accept_block(
                    0,
                    b"abc",
                    chunk_hash(b"abc"),
                    false,
                    Instant::now() - Duration::from_millis(1)
                )
                .is_err()
        );
        assert!(store.tainted);
        assert_eq!(store.verified_blocks(), 0);
    }

    #[test]
    fn direct_sealed_recovery_rehashes_both_hashes_before_local_reuse_receipt() {
        let t = Temp::new();
        let mut store = open(&t);
        fill(&mut store, b"sealed without a published path", false);
        store
            .seal_complete(
                &seal(b"sealed without a published path"),
                store.budget.end().unwrap(),
            )
            .unwrap();
        drop(store);
        let mut store = open(&t);
        assert_eq!(store.verified_blocks(), 0);
        let receipt = store.publish().unwrap();
        assert_eq!(receipt.resumed_from, receipt.size);
        assert_eq!(receipt.resumed_bytes, receipt.size);
        assert_eq!(receipt.encoded_size, 0);
        assert_eq!(receipt.verified_shards, 1);
        assert_eq!(
            fs::read(t.path("out")).unwrap(),
            b"sealed without a published path"
        );
    }

    #[test]
    fn exact_receipt_survives_final_close_ack_loss() {
        let t = Temp::new();
        fs::write(t.path("source"), b"").unwrap();
        let mut recv = Carrier::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap(), None).unwrap();
        let address = recv.local_addr().unwrap();
        let output = t.path("out");
        let state = t.path("state");
        let receiver = std::thread::spawn(move || {
            let key = keys(2);
            let peer = pin(&keys(1));
            let mut store = Store::open(&output, &state, &key, &peer, options()).unwrap();
            receive_file_on(&mut recv, &key, &peer, &mut store, 2048)
        });
        let key = keys(1);
        let peer = pin(&keys(2));
        let mut source = prepare_source(&t.path("source"), &key, &peer, send_options()).unwrap();
        let mut socket = Carrier::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap(), None).unwrap();
        let conn = session::connect(
            &mut socket,
            address,
            &key,
            &peer,
            source.budget.end().unwrap(),
        )
        .unwrap();
        let mut link = Link::new(conn, false).unwrap();
        link.fail_final_retire = true;
        let outcome = source_association(&mut link, &mut source).unwrap();
        let AssociationOutcome::Done(ServeOutcome::Complete(receipt)) = outcome else {
            panic!("valid durable receipt was lost");
        };
        assert_eq!(receipt, receiver.join().unwrap().unwrap());
        assert_eq!(receipt.digest, hash(b""));
        assert!(t.path("out").exists());
    }

    #[test]
    fn validated_partial_close_survives_final_close_ack_loss() {
        let t = Temp::new();
        let bytes = fixture();
        fs::write(t.path("source"), &bytes).unwrap();
        let mut recv = Carrier::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap(), None).unwrap();
        let address = recv.local_addr().unwrap();
        let output = t.path("out");
        let state = t.path("state");
        let receiver = std::thread::spawn(move || -> io::Result<()> {
            let key = keys(2);
            let peer = pin(&keys(1));
            let mut store = Store::open(&output, &state, &key, &peer, options())?;
            let mut reader = VerifiedReader::accept(&mut recv, &key, &peer, &mut store)?;
            assert_eq!(
                reader.read_at(4 * MIN_BLOCK as u64, 17)?,
                (0..17).collect::<Vec<u8>>()
            );
            assert_eq!(reader.verified_prefix(), 0);
            assert_eq!(reader.verified_blocks(), 1);
            reader.close()?;
            assert!(!output.exists());
            Ok(())
        });
        let key = keys(1);
        let peer = pin(&keys(2));
        let mut source = prepare_source(&t.path("source"), &key, &peer, send_options()).unwrap();
        let mut socket = Carrier::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap(), None).unwrap();
        let conn = session::connect(
            &mut socket,
            address,
            &key,
            &peer,
            source.budget.end().unwrap(),
        )
        .unwrap();
        let mut link = Link::new(conn, false).unwrap();
        link.fail_final_retire = true;
        let outcome = source_association(&mut link, &mut source).unwrap();
        let AssociationOutcome::Done(ServeOutcome::Partial {
            operation_id,
            verified_blocks,
            verified_prefix,
        }) = outcome
        else {
            panic!("validated partial outcome was lost or misreported as publication");
        };
        assert_eq!(operation_id, source.manifest.operation_id);
        assert_eq!(verified_blocks, 1);
        assert_eq!(verified_prefix, 0);
        assert!(source.seal.is_none());
        receiver.join().unwrap().unwrap();
        assert!(!t.path("out").exists());
    }

    #[test]
    fn bulk_sender_rejects_partial_close_even_when_serving_api_allows_it() {
        let t = Temp::new();
        fs::write(t.path("source"), b"one block").unwrap();
        let mut recv = Carrier::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap(), None).unwrap();
        let address = recv.local_addr().unwrap();
        let output = t.path("out");
        let state = t.path("state");
        let receiver = std::thread::spawn(move || -> io::Result<()> {
            let key = keys(2);
            let peer = pin(&keys(1));
            let mut store = Store::open(&output, &state, &key, &peer, options())?;
            let mut reader = VerifiedReader::accept(&mut recv, &key, &peer, &mut store)?;
            assert_eq!(reader.read_at(0, 3)?, b"one");
            reader.close()?;
            assert!(!output.exists());
            Ok(())
        });
        let key = keys(1);
        let peer = pin(&keys(2));
        let mut source = prepare_source(&t.path("source"), &key, &peer, send_options()).unwrap();
        let mut socket = Carrier::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap(), None).unwrap();
        let err = send_file_on(&mut socket, address, &key, &peer, &mut source).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert!(
            err.to_string()
                .contains("without complete-file publication")
        );
        receiver.join().unwrap().unwrap();
    }

    const CRASH_BYTES: &[u8] = b"verified data after abrupt metadata process exit";

    #[test]
    fn metadata_crash_child() {
        let Ok(root) = std::env::var("QUANTUM_LEAP_TEST_METADATA_ROOT") else {
            return;
        };
        let root = PathBuf::from(root);
        let mut store = Store::open(
            &root.join("out"),
            &root.join("state"),
            &keys(2),
            &pin(&keys(1)),
            options(),
        )
        .unwrap();
        fill(&mut store, CRASH_BYTES, false);
        store
            .seal_complete(&seal(CRASH_BYTES), store.budget.end().unwrap())
            .unwrap();
        store.publish().unwrap();
        panic!("the requested metadata crash point was not reached");
    }

    #[test]
    fn abrupt_metadata_process_exit_recovers_marker_seal_and_committed_windows() {
        for point in [
            "marker-before-link",
            "marker-after-link",
            "sealed-before-replace",
            "committed-before-replace",
        ] {
            let t = Temp::new();
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "file_v7::tests::metadata_crash_child",
                    "--nocapture",
                ])
                .env("QUANTUM_LEAP_TEST_METADATA_ROOT", &t.0)
                .env("QUANTUM_LEAP_TEST_METADATA_CRASH", point)
                .output()
                .unwrap();
            assert_eq!(
                child.status.code(),
                Some(74),
                "{point}: {}",
                String::from_utf8_lossy(&child.stderr)
            );
            let temps: Vec<_> = fs::read_dir(t.path("state"))
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.file_name().unwrap().as_bytes().starts_with(b"qlf7.new-"))
                .collect();
            assert_eq!(temps.len(), 1, "{point}");
            if point == "marker-after-link" {
                let a = fs::metadata(&temps[0]).unwrap();
                let b = fs::metadata(t.path("state/qlf7.marker")).unwrap();
                assert_eq!(a.nlink(), 2);
                assert_eq!((a.dev(), a.ino()), (b.dev(), b.ino()));
            }
            let marker_before = fs::read(t.path("state/qlf7.marker")).ok();
            let seal_before = fs::read(t.path("state/qlf7.seal")).ok();
            let mut store = open(&t);
            assert!(!temps[0].exists(), "{point}");
            assert_eq!(store.verified_blocks(), 0);
            assert_eq!(fs::read(t.path("state/qlf7.marker")).ok(), marker_before);
            assert_eq!(fs::read(t.path("state/qlf7.seal")).ok(), seal_before);
            if point == "committed-before-replace" {
                assert_eq!(fs::read(t.path("out")).unwrap(), CRASH_BYTES);
                assert!(!store.committed());
                let receipt = store.publish().unwrap();
                assert_eq!(receipt.resumed_bytes, CRASH_BYTES.len() as u64);
                assert_eq!(receipt.encoded_size, 0);
            } else {
                assert!(!t.path("out").exists());
                fill(&mut store, CRASH_BYTES, false);
                store
                    .seal_complete(&seal(CRASH_BYTES), store.budget.end().unwrap())
                    .unwrap();
                store.publish().unwrap();
            }
            assert!(store.committed());
            assert_eq!(fs::read(t.path("out")).unwrap(), CRASH_BYTES);
        }
    }

    fn private_temp(t: &Temp, name: &str, bytes: &[u8]) -> PathBuf {
        let path = t.path(&format!("state/{name}"));
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    #[test]
    fn portable_temporary_names_are_discarded_without_adopting_contents() {
        let t = Temp::new();
        drop(open(&t));
        let names = [
            "qlf7.marker.new-0123456789abcdef0123456789abcdef",
            "qlf7.seal.new-0123456789abcdef0123456789abcdef",
            "qlf7.new-0123456789abcdef0123456789abcdef",
        ];
        let paths = [
            private_temp(&t, names[0], &vec![9; 512]),
            private_temp(&t, names[1], &[8; 160]),
            private_temp(&t, names[2], b"truncated"),
        ];
        let store = open(&t);
        assert!(store.manifest.is_none());
        assert!(!t.path("state/qlf7.marker").exists());
        assert!(!t.path("state/qlf7.seal").exists());
        assert!(paths.iter().all(|p| !p.exists()));
        drop(store);
        for i in 0..65 {
            private_temp(&t, &format!("qlf7.new-{i:032x}"), b"");
        }
        assert!(
            Store::open(
                &t.path("out"),
                &t.path("state"),
                &keys(2),
                &pin(&keys(1)),
                options()
            )
            .is_err()
        );
        for i in 0..65 {
            assert!(t.path(&format!("state/qlf7.new-{i:032x}")).exists());
        }
        fs::remove_file(t.path("state/qlf7.new-00000000000000000000000000000040")).unwrap();
        drop(open(&t));
        assert_eq!(fs::read_dir(t.path("state")).unwrap().count(), 3);
    }

    #[test]
    fn unsafe_temporary_lookalikes_leave_all_names_untouched() {
        for case in [
            "uppercase",
            "short",
            "oversize",
            "seal-oversize",
            "mode",
            "symlink",
            "directory",
            "foreign-hardlink",
            "unrelated",
            "progressed-marker-hardlink",
            "python-marker-hardlink",
        ] {
            let t = Temp::new();
            let mut store = open(&t);
            if matches!(
                case,
                "progressed-marker-hardlink" | "python-marker-hardlink"
            ) {
                if case == "progressed-marker-hardlink" {
                    fill(&mut store, CRASH_BYTES, false);
                } else {
                    store.initialize(&m(CRASH_BYTES)).unwrap();
                }
            }
            drop(store);
            let valid = private_temp(
                &t,
                "qlf7.seal.new-00000000000000000000000000000001",
                b"partial",
            );
            let name = match case {
                "uppercase" => "qlf7.new-ABCDEF0123456789abcdef0123456789",
                "short" => "qlf7.new-0123456789abcdef0123456789abcde",
                "seal-oversize" => "qlf7.seal.new-00000000000000000000000000000002",
                "unrelated" => "foreign-file",
                "python-marker-hardlink" => "qlf7.marker.new-00000000000000000000000000000002",
                _ => "qlf7.new-00000000000000000000000000000002",
            };
            let bad = t.path(&format!("state/{name}"));
            match case {
                "symlink" => {
                    fs::write(t.path("outside"), b"outside").unwrap();
                    symlink(t.path("outside"), &bad).unwrap();
                }
                "directory" => fs::create_dir(&bad).unwrap(),
                "foreign-hardlink" => {
                    let outside = t.path("outside");
                    fs::write(&outside, b"outside").unwrap();
                    fs::set_permissions(&outside, fs::Permissions::from_mode(0o600)).unwrap();
                    fs::hard_link(outside, &bad).unwrap();
                }
                "progressed-marker-hardlink" | "python-marker-hardlink" => {
                    fs::hard_link(t.path("state/qlf7.marker"), &bad).unwrap()
                }
                "oversize" => {
                    private_temp(&t, name, &vec![0; 513]);
                }
                "seal-oversize" => {
                    private_temp(&t, name, &[0; 161]);
                }
                _ => {
                    private_temp(&t, name, b"");
                }
            }
            if case == "mode" {
                fs::set_permissions(&bad, fs::Permissions::from_mode(0o644)).unwrap();
            }
            assert!(
                Store::open(
                    &t.path("out"),
                    &t.path("state"),
                    &keys(2),
                    &pin(&keys(1)),
                    options()
                )
                .is_err(),
                "{case}"
            );
            assert!(
                valid.exists(),
                "known temp removed before all entries validated: {case}"
            );
            assert!(
                fs::symlink_metadata(&bad).is_ok(),
                "unsafe entry changed: {case}"
            );
        }
    }
}
