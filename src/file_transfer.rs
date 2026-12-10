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

//! Resumable, bounded-memory QLF5 large-file transfer. Checkpoints are portable
//! across the independent Rust and Python implementations. File contents are
//! always carried in authenticated QLP5 sessions.

use crate::{
    carrier::Carrier,
    crypto::{self, Identity, Pin},
    invalid, object, transport,
};
use ml_dsa::KeyExport;
use rustix::{
    fd::OwnedFd,
    fs::{self as rfs, AtFlags, FlockOperation, Mode, OFlags},
    process::geteuid,
};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    fmt,
    fs::{File, Metadata},
    io::{self, Read, Seek, SeekFrom, Write},
    net::SocketAddr,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::Path,
    time::{Duration, Instant},
};

pub const SEGMENT_SIZE: usize = 8 * 1024 * 1024;
pub const MAX_REQUEST: usize = 152 + 112 + SEGMENT_SIZE + 33 * (SEGMENT_SIZE / 65536);
pub const DEFAULT_MAX_FILE_SIZE: u64 = 1 << 40;
const HEADER: usize = 152;
const CHECKPOINT_SIZE: usize = 768;
const STATUS: u8 = 0;
const BEGIN: u8 = 1;
const DATA: u8 = 2;
const COMMIT: u8 = 3;
const ABSENT: u8 = 0;
const RECEIVING: u8 = 1;
const COMMITTED: u8 = 2;
const CONFLICT: u8 = 3;
const REJECTED: u8 = 4;
const DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const READ: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
fn empty_hash() -> [u8; 32] {
    hash(b"")
}
fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "file transfer deadline expired")
}
fn check_end(end: Instant) -> io::Result<()> {
    if Instant::now() >= end {
        Err(timed_out())
    } else {
        Ok(())
    }
}
fn u64_at(bytes: &[u8], start: usize) -> u64 {
    u64::from_be_bytes(bytes[start..start + 8].try_into().unwrap())
}
fn u32_at(bytes: &[u8], start: usize) -> u32 {
    u32::from_be_bytes(bytes[start..start + 4].try_into().unwrap())
}
fn private(info: &Metadata) -> bool {
    (info.uid() == geteuid().as_raw() || info.uid() == 0) && info.mode() & 0o077 == 0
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
            "directory ownership or permissions are not trusted",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Manifest {
    pub operation_id: [u8; 16],
    pub total: u64,
    pub digest: [u8; 32],
    pub basis: bool,
    pub basis_size: u64,
    pub basis_digest: [u8; 32],
}
impl Manifest {
    fn validate(&self) -> io::Result<()> {
        if self.total > i64::MAX as u64
            || self.basis_size > i64::MAX as u64
            || (!self.basis && (self.basis_size != 0 || self.basis_digest != [0; 32]))
            || (self.total == 0 && self.digest != empty_hash())
            || (self.basis && self.basis_size == 0 && self.basis_digest != empty_hash())
        {
            return Err(invalid("invalid file manifest"));
        }
        Ok(())
    }
    fn header(
        &self,
        magic: &[u8; 4],
        kind: u8,
        offset: u64,
        length: u32,
        payload: [u8; 32],
    ) -> Vec<u8> {
        let mut b = Vec::with_capacity(HEADER);
        b.extend_from_slice(magic);
        b.push(1);
        b.push(kind);
        b.extend_from_slice(&u16::from(self.basis).to_be_bytes());
        b.extend_from_slice(&self.operation_id);
        b.extend_from_slice(&self.total.to_be_bytes());
        b.extend_from_slice(&(SEGMENT_SIZE as u32).to_be_bytes());
        b.extend_from_slice(&offset.to_be_bytes());
        b.extend_from_slice(&length.to_be_bytes());
        b.extend_from_slice(&self.digest);
        b.extend_from_slice(&self.basis_size.to_be_bytes());
        b.extend_from_slice(&self.basis_digest);
        b.extend_from_slice(&payload);
        b
    }
    fn from_header(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < HEADER
            || bytes[4] != 1
            || bytes[6] != 0
            || bytes[7] > 1
            || u32_at(bytes, 32) != SEGMENT_SIZE as u32
        {
            return Err(invalid("invalid file header"));
        }
        let m = Self {
            operation_id: bytes[8..24].try_into().unwrap(),
            total: u64_at(bytes, 24),
            digest: bytes[48..80].try_into().unwrap(),
            basis: bytes[7] == 1,
            basis_size: u64_at(bytes, 80),
            basis_digest: bytes[88..120].try_into().unwrap(),
        };
        m.validate()?;
        Ok(m)
    }
}

#[derive(Debug)]
pub struct Request<'a> {
    pub manifest: Manifest,
    pub kind: u8,
    pub offset: u64,
    pub length: u32,
    pub payload: &'a [u8],
}
impl<'a> Request<'a> {
    pub fn decode(bytes: &'a [u8]) -> io::Result<Self> {
        if bytes.len() < HEADER || bytes.len() > MAX_REQUEST || &bytes[..4] != b"QLF5" {
            return Err(invalid("invalid file request size or magic"));
        }
        let manifest = Manifest::from_header(bytes)?;
        let kind = bytes[5];
        let offset = u64_at(bytes, 36);
        let length = u32_at(bytes, 44);
        let payload = &bytes[HEADER..];
        if kind > COMMIT || hash(payload) != bytes[120..152] {
            return Err(invalid("invalid file request kind or payload hash"));
        }
        if kind == DATA {
            let end = offset
                .checked_add(length as u64)
                .ok_or_else(|| invalid("file extent overflow"))?;
            if offset >= manifest.total
                || !offset.is_multiple_of(SEGMENT_SIZE as u64)
                || length as u64 != (manifest.total - offset).min(SEGMENT_SIZE as u64)
                || end > manifest.total
                || payload.len() < 112
                || &payload[..5] != b"QLO5\x01"
                || payload[8..24] != manifest.operation_id
                || u64_at(payload, 24) != length as u64
            {
                return Err(invalid("invalid bounded file segment"));
            }
        } else if !payload.is_empty()
            || length != 0
            || offset != if kind == COMMIT { manifest.total } else { 0 }
        {
            return Err(invalid("noncanonical file control request"));
        }
        Ok(Self {
            manifest,
            kind,
            offset,
            length,
            payload,
        })
    }
    fn encode(manifest: &Manifest, kind: u8, offset: u64, data: &[u8], length: u32) -> Vec<u8> {
        let mut b = manifest.header(b"QLF5", kind, offset, length, hash(data));
        b.extend_from_slice(data);
        b
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Response {
    pub manifest: Manifest,
    pub state: u8,
    pub offset: u64,
    pub prefix: [u8; 32],
}
impl Response {
    pub fn encode(&self) -> Vec<u8> {
        self.manifest
            .header(b"QLR5", self.state, self.offset, 0, self.prefix)
    }
    pub fn decode(bytes: &[u8], expected: &Manifest) -> io::Result<Self> {
        if bytes.len() != HEADER || &bytes[..4] != b"QLR5" {
            return Err(invalid("invalid file response"));
        }
        let manifest = Manifest::from_header(bytes)?;
        let state = bytes[5];
        let offset = u64_at(bytes, 36);
        let prefix: [u8; 32] = bytes[120..152].try_into().unwrap();
        if &manifest != expected
            || state > REJECTED
            || u32_at(bytes, 44) != 0
            || offset > manifest.total
            || (matches!(state, ABSENT | CONFLICT | REJECTED)
                && (offset != 0 || prefix != empty_hash()))
            || (state == RECEIVING
                && offset != manifest.total
                && !offset.is_multiple_of(SEGMENT_SIZE as u64))
            || (matches!(state, RECEIVING | COMMITTED)
                && ((offset == 0 && prefix != empty_hash())
                    || (offset == manifest.total && prefix != manifest.digest)))
            || (state == COMMITTED && offset != manifest.total)
        {
            return Err(invalid("noncanonical or mismatched file response"));
        }
        Ok(Self {
            manifest,
            state,
            offset,
            prefix,
        })
    }
    fn simple(manifest: &Manifest, state: u8) -> Self {
        Self {
            manifest: manifest.clone(),
            state,
            offset: 0,
            prefix: empty_hash(),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Budget {
    pub(crate) phase: Duration,
    pub(crate) overall: Option<Instant>,
}
impl Budget {
    pub(crate) fn new(phase: Duration, overall: Option<Duration>) -> io::Result<Self> {
        if phase.is_zero() || overall.is_some_and(|t| t.is_zero()) {
            return Err(invalid("timeout must be positive"));
        }
        let now = Instant::now();
        let overall = overall
            .map(|d| {
                now.checked_add(d)
                    .ok_or_else(|| invalid("timeout overflow"))
            })
            .transpose()?;
        now.checked_add(phase)
            .ok_or_else(|| invalid("timeout overflow"))?;
        Ok(Self { phase, overall })
    }
    pub(crate) fn end(&self) -> io::Result<Instant> {
        let end = Instant::now()
            .checked_add(self.phase)
            .ok_or_else(|| invalid("timeout overflow"))?;
        let end = self.overall.map_or(end, |overall| overall.min(end));
        check_end(end)?;
        Ok(end)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Stamp {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    mtime_ns: i64,
    ctime: i64,
    ctime_ns: i64,
}
impl Stamp {
    fn of(file: &File) -> io::Result<Self> {
        let s = file.metadata()?;
        if !s.is_file() {
            return Err(invalid("expected a regular file"));
        }
        Ok(Self {
            dev: s.dev(),
            ino: s.ino(),
            size: s.len(),
            mtime: s.mtime(),
            mtime_ns: s.mtime_nsec(),
            ctime: s.ctime(),
            ctime_ns: s.ctime_nsec(),
        })
    }
}
pub(crate) struct Input {
    file: File,
    stamp: Stamp,
}
impl Input {
    pub(crate) fn metadata(&self) -> io::Result<Metadata> {
        self.check()?;
        self.file.metadata()
    }
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let file = File::from(rfs::open(path, READ, Mode::empty())?);
        let stamp = Stamp::of(&file)?;
        if stamp.size > i64::MAX as u64 {
            return Err(invalid("file exceeds signed 64-bit filesystem limit"));
        }
        Ok(Self { file, stamp })
    }
    pub(crate) fn len(&self) -> u64 {
        self.stamp.size
    }
    pub(crate) fn check(&self) -> io::Result<()> {
        if Stamp::of(&self.file)? != self.stamp {
            return Err(invalid("source or basis changed during transfer"));
        }
        Ok(())
    }
    pub(crate) fn read(&mut self, offset: u64, len: usize, end: Instant) -> io::Result<Vec<u8>> {
        self.check()?;
        check_end(end)?;
        if offset
            .checked_add(len as u64)
            .is_none_or(|n| n > self.stamp.size)
        {
            return Err(invalid("input extent exceeds file"));
        }
        self.file.seek(SeekFrom::Start(offset))?;
        let mut out = vec![0; len];
        for part in out.chunks_mut(1024 * 1024) {
            check_end(end)?;
            self.file.read_exact(part)?;
        }
        self.check()?;
        check_end(end)?;
        Ok(out)
    }
    pub(crate) fn digest(&mut self, len: u64, end: Instant) -> io::Result<[u8; 32]> {
        self.check()?;
        let digest = hash_file(&mut self.file, len, end)?;
        self.check()?;
        Ok(digest)
    }
}
fn hash_file(file: &mut File, len: u64, end: Instant) -> io::Result<[u8; 32]> {
    file.seek(SeekFrom::Start(0))?;
    let mut buf = vec![0; 1024 * 1024];
    let mut hash = Sha256::new();
    let mut left = len;
    while left != 0 {
        check_end(end)?;
        let n = left.min(buf.len() as u64) as usize;
        file.read_exact(&mut buf[..n])?;
        hash.update(&buf[..n]);
        left -= n as u64;
    }
    check_end(end)?;
    Ok(hash.finalize().into())
}
fn basis_slice(
    basis: &mut Option<Input>,
    offset: u64,
    len: usize,
    end: Instant,
) -> io::Result<Option<Vec<u8>>> {
    basis
        .as_mut()
        .map(|b| {
            let n = b.stamp.size.saturating_sub(offset).min(len as u64) as usize;
            if n == 0 {
                b.check()?;
                Ok(Vec::new())
            } else {
                b.read(offset, n, end)
            }
        })
        .transpose()
}

pub struct SendOptions<'a> {
    pub basis: Option<&'a Path>,
    pub operation_id: Option<[u8; 16]>,
    pub literal_only: bool,
    pub timeout: Duration,
    pub transfer_timeout: Option<Duration>,
}
pub struct PreparedSource {
    source: Input,
    basis: Option<Input>,
    manifest: Manifest,
    literal_only: bool,
    budget: Budget,
    sender: [u8; 32],
    receiver: [u8; 32],
    prefix_hash: Sha256,
    prefix_offset: u64,
}
pub fn prepare_source(
    path: &Path,
    me: &Identity,
    peer: &Pin,
    options: SendOptions<'_>,
) -> io::Result<PreparedSource> {
    let budget = Budget::new(options.timeout, options.transfer_timeout)?;
    let sender = hash(&crypto::public_key(me));
    let receiver = hash(&peer.to_bytes());
    if sender == receiver {
        return Err(invalid("local identity and peer pin must differ"));
    }
    let mut source = Input::open(path)?;
    let total = source.stamp.size;
    let digest = source.digest(total, budget.end()?)?;
    let mut basis = options.basis.map(Input::open).transpose()?;
    let basis_size = basis.as_ref().map_or(0, |b| b.stamp.size);
    let basis_digest = if let Some(b) = &mut basis {
        b.digest(basis_size, budget.end()?)?
    } else {
        [0; 32]
    };
    let mut manifest = Manifest {
        operation_id: options.operation_id.unwrap_or([0; 16]),
        total,
        digest,
        basis: basis.is_some(),
        basis_size,
        basis_digest,
    };
    if options.operation_id.is_none() {
        let mut h = Sha256::new();
        h.update(b"QLF5/operation\0");
        h.update(sender);
        h.update(receiver);
        h.update(u16::from(manifest.basis).to_be_bytes());
        h.update(total.to_be_bytes());
        h.update((SEGMENT_SIZE as u32).to_be_bytes());
        h.update(digest);
        h.update(basis_size.to_be_bytes());
        h.update(basis_digest);
        manifest.operation_id.copy_from_slice(&h.finalize()[..16]);
    }
    Ok(PreparedSource {
        source,
        basis,
        manifest,
        literal_only: options.literal_only,
        budget,
        sender,
        receiver,
        prefix_hash: Sha256::new(),
        prefix_offset: 0,
    })
}

impl PreparedSource {
    fn prefix_digest(&mut self, offset: u64, end: Instant) -> io::Result<[u8; 32]> {
        if offset < self.prefix_offset {
            return Err(invalid("source prefix regressed"));
        }
        self.source.check()?;
        self.source.file.seek(SeekFrom::Start(self.prefix_offset))?;
        let mut buffer = vec![0; 1024 * 1024];
        while self.prefix_offset < offset {
            check_end(end)?;
            let n = (offset - self.prefix_offset).min(buffer.len() as u64) as usize;
            self.source.file.read_exact(&mut buffer[..n])?;
            self.prefix_hash.update(&buffer[..n]);
            self.prefix_offset += n as u64;
        }
        self.source.check()?;
        check_end(end)?;
        Ok(self.prefix_hash.clone().finalize().into())
    }
}

#[derive(Debug)]
pub struct FileTransferError {
    pub outcome: transport::SendOutcome,
    pub operation_id: [u8; 16],
    pub offset: u64,
    pub cause: io::Error,
}
impl fmt::Display for FileTransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "file operation {:032x}, confirmed offset {}, {:?}: {}",
            u128::from_be_bytes(self.operation_id),
            self.offset,
            self.outcome,
            self.cause
        )
    }
}
impl std::error::Error for FileTransferError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileReceipt {
    pub operation_id: [u8; 16],
    pub digest: [u8; 32],
    pub size: u64,
    pub resumed_from: u64,
    pub encoded_size: u64,
}

pub fn send_file_on(
    carrier: &mut Carrier,
    addr: SocketAddr,
    me: &Identity,
    peer: &Pin,
    source: &mut PreparedSource,
) -> io::Result<FileReceipt> {
    let mut offset = 0;
    let mut may_have_effect = false;
    let result = send_prepared(
        carrier,
        addr,
        me,
        peer,
        source,
        &mut offset,
        &mut may_have_effect,
    );
    result.map_err(|cause| {
        io::Error::new(
            cause.kind(),
            FileTransferError {
                outcome: if may_have_effect {
                    transport::SendOutcome::Unconfirmed
                } else {
                    transport::SendOutcome::NotSent
                },
                operation_id: source.manifest.operation_id,
                offset,
                cause,
            },
        )
    })
}
fn send_prepared(
    carrier: &mut Carrier,
    addr: SocketAddr,
    me: &Identity,
    peer: &Pin,
    source: &mut PreparedSource,
    confirmed: &mut u64,
    effect: &mut bool,
) -> io::Result<FileReceipt> {
    if source.sender != hash(&crypto::public_key(me)) || source.receiver != hash(&peer.to_bytes()) {
        return Err(invalid("prepared source identity binding changed"));
    }
    let mut kind = STATUS;
    let mut offset = 0;
    let mut payload = Vec::new();
    let mut length = 0;
    let mut retries = 0;
    let mut seen_receiving = false;
    let mut resumed = None;
    let mut encoded = 0u64;
    loop {
        source.source.check()?;
        if let Some(b) = &source.basis {
            b.check()?;
        }
        let request = Request::encode(&source.manifest, kind, offset, &payload, length);
        let raw = match transport::send_file_request(
            carrier,
            addr,
            me,
            peer,
            &request,
            source.budget.end()?,
        ) {
            Ok(raw) => {
                *effect = true;
                raw
            }
            Err(error) => {
                if error.outcome == transport::SendOutcome::Unconfirmed {
                    *effect = true;
                }
                if retries >= 3 {
                    return Err(error.into());
                }
                retries += 1;
                kind = STATUS;
                offset = 0;
                payload.clear();
                length = 0;
                continue;
            }
        };
        let response = Response::decode(&raw, &source.manifest)?;
        if response.state == CONFLICT {
            return Err(invalid("receiver conflicts with the file operation"));
        }
        if response.state == REJECTED {
            retries += 1;
            if retries > 3 {
                return Err(invalid("receiver repeatedly rejected the file request"));
            }
            kind = STATUS;
            offset = 0;
            payload.clear();
            length = 0;
            continue;
        }
        if response.state == ABSENT {
            if seen_receiving {
                return Err(invalid("receiver durable state regressed to absent"));
            }
            if kind == BEGIN {
                retries += 1;
                if retries > 3 {
                    return Err(invalid("receiver made no durable progress"));
                }
            }
            kind = BEGIN;
            offset = 0;
            payload.clear();
            length = 0;
            continue;
        }
        if response.offset < *confirmed {
            return Err(invalid("receiver durable prefix regressed"));
        }
        let local_prefix = source.prefix_digest(response.offset, source.budget.end()?)?;
        if local_prefix != response.prefix {
            return Err(invalid("receiver prefix does not match source"));
        }
        if resumed.is_none() {
            resumed = Some(response.offset);
        }
        if response.state == COMMITTED {
            return Ok(FileReceipt {
                operation_id: source.manifest.operation_id,
                digest: source.manifest.digest,
                size: source.manifest.total,
                resumed_from: resumed.unwrap_or(0),
                encoded_size: encoded,
            });
        }
        if kind == DATA && response.offset != offset + length as u64 {
            return Err(invalid(
                "receiver did not acknowledge the exact segment extent",
            ));
        }
        if response.offset > *confirmed || !seen_receiving {
            retries = 0;
        } else if kind != STATUS {
            retries += 1;
            if retries > 3 {
                return Err(invalid("receiver made no durable progress"));
            }
        }
        *confirmed = response.offset;
        seen_receiving = true;
        if response.offset == source.manifest.total {
            kind = COMMIT;
            offset = source.manifest.total;
            payload.clear();
            length = 0;
            continue;
        }
        offset = response.offset;
        length = (source.manifest.total - offset).min(SEGMENT_SIZE as u64) as u32;
        let end = source.budget.end()?;
        let bytes = source.source.read(offset, length as usize, end)?;
        let basis = basis_slice(&mut source.basis, offset, length as usize, end)?;
        payload = object::encode(
            &bytes,
            basis.as_deref(),
            source.manifest.operation_id,
            source.literal_only,
        )?;
        check_end(end)?;
        encoded = encoded
            .checked_add(payload.len() as u64)
            .ok_or_else(|| invalid("encoded byte count overflow"))?;
        kind = DATA;
    }
}

#[derive(Clone)]
struct Checkpoint {
    manifest: Manifest,
    phase: u8,
    sender: [u8; 32],
    receiver: [u8; 32],
    service: [u8; 32],
    parent_dev: u64,
    parent_ino: u64,
    stage_dev: u64,
    stage_ino: u64,
    offset: u64,
    prefix: [u8; 32],
    leaf: Vec<u8>,
    stage: String,
}
impl Checkpoint {
    fn encode(&self) -> Vec<u8> {
        let mut b = vec![0; CHECKPOINT_SIZE];
        b[..4].copy_from_slice(b"QLC5");
        b[4] = 1;
        b[5] = self.phase;
        b[8..160].copy_from_slice(&Request::encode(&self.manifest, STATUS, 0, &[], 0));
        b[160..192].copy_from_slice(&self.sender);
        b[192..224].copy_from_slice(&self.receiver);
        b[224..256].copy_from_slice(&self.service);
        for (at, value) in [
            (256, self.parent_dev),
            (264, self.parent_ino),
            (272, self.stage_dev),
            (280, self.stage_ino),
            (288, self.offset),
        ] {
            b[at..at + 8].copy_from_slice(&value.to_be_bytes());
        }
        b[296..328].copy_from_slice(&self.prefix);
        b[328..330].copy_from_slice(&(self.leaf.len() as u16).to_be_bytes());
        b[336..336 + self.leaf.len()].copy_from_slice(&self.leaf);
        b[592..592 + self.stage.len()].copy_from_slice(self.stage.as_bytes());
        let checksum = hash(&b[..736]);
        b[736..].copy_from_slice(&checksum);
        b
    }
    fn decode(b: &[u8]) -> io::Result<Self> {
        if b.len() != CHECKPOINT_SIZE
            || &b[..5] != b"QLC5\x01"
            || b[5] > COMMITTED
            || b[6..8] != [0; 2]
            || b[330..336] != [0; 6]
            || b[632..736] != [0; 104]
            || b[736..] != hash(&b[..736])
        {
            return Err(invalid("invalid file checkpoint"));
        }
        let req = Request::decode(&b[8..160])?;
        if req.kind != STATUS {
            return Err(invalid("checkpoint requires canonical STATUS manifest"));
        }
        let n = u16::from_be_bytes(b[328..330].try_into().unwrap()) as usize;
        if !(1..=255).contains(&n)
            || b[336..336 + n].iter().any(|c| *c == 0 || *c == b'/')
            || matches!(&b[336..336 + n], b"." | b"..")
            || b[336 + n..592].iter().any(|c| *c != 0)
            || b[629..632] != [0; 3]
            || &b[592..597] != b"part-"
            || !b[597..629]
                .iter()
                .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
        {
            return Err(invalid("invalid checkpoint names"));
        }
        let phase = b[5];
        let offset = u64_at(b, 288);
        let prefix: [u8; 32] = b[296..328].try_into().unwrap();
        let stage_dev = u64_at(b, 272);
        let stage_ino = u64_at(b, 280);
        if offset > req.manifest.total
            || (offset != req.manifest.total && !offset.is_multiple_of(SEGMENT_SIZE as u64))
            || (offset == 0 && prefix != empty_hash())
            || (offset == req.manifest.total && prefix != req.manifest.digest)
            || (phase == 0 && (stage_dev != 0 || stage_ino != 0 || offset != 0))
            || (phase == COMMITTED && offset != req.manifest.total)
        {
            return Err(invalid("invalid checkpoint progress"));
        }
        Ok(Self {
            manifest: req.manifest,
            phase,
            sender: b[160..192].try_into().unwrap(),
            receiver: b[192..224].try_into().unwrap(),
            service: b[224..256].try_into().unwrap(),
            parent_dev: u64_at(b, 256),
            parent_ino: u64_at(b, 264),
            stage_dev,
            stage_ino,
            offset,
            prefix,
            leaf: b[336..336 + n].to_vec(),
            stage: String::from_utf8(b[592..629].to_vec()).unwrap(),
        })
    }
}

pub struct StoreOptions<'a> {
    pub basis: Option<&'a Path>,
    pub max_file_size: u64,
    pub timeout: Duration,
    pub transfer_timeout: Option<Duration>,
}
pub(crate) struct ProfileBinding {
    pub(crate) sender: [u8; 32],
    pub(crate) receiver: [u8; 32],
    pub(crate) parent_dev: u64,
    pub(crate) parent_ino: u64,
    pub(crate) leaf: Vec<u8>,
}
pub(crate) struct ProfileSnapshot {
    pub(crate) manifest: Option<Manifest>,
    pub(crate) stage_dev: u64,
    pub(crate) stage_ino: u64,
    pub(crate) size: u64,
    pub(crate) prefix: [u8; 32],
}
pub struct Store {
    parent: OwnedFd,
    state: OwnedFd,
    _lock: OwnedFd,
    leaf: Vec<u8>,
    sender: [u8; 32],
    receiver: [u8; 32],
    basis: Option<Input>,
    basis_digest: [u8; 32],
    checkpoint: Option<Checkpoint>,
    stage: Option<File>,
    // The rolling prefix hash is valid only while this durable stamp holds.
    stage_stamp: Option<Stamp>,
    maximum: u64,
    budget: Budget,
    requires_status: bool,
    tainted: bool,
    resumed_from: u64,
    encoded_size: u64,
    prefix_hash: Sha256,
    // Only the explicit QLF6 adapter may retain a journaled staging tail.
    qlf6: bool,
}
type DurableReply<'a> = transport::PreparedReply<Box<dyn FnOnce() -> io::Result<()> + 'a>>;

enum Plan {
    None,
    Begin(Checkpoint),
    Recover(Checkpoint),
    Data(Checkpoint, Vec<u8>, Sha256, u64),
    Commit(Checkpoint),
}

impl Store {
    pub fn open(
        output: &Path,
        state_path: &Path,
        me: &Identity,
        peer: &Pin,
        options: StoreOptions<'_>,
    ) -> io::Result<Self> {
        Self::open_profile(output, state_path, me, peer, options, false)
    }
    pub(crate) fn open_profile(
        output: &Path,
        state_path: &Path,
        me: &Identity,
        peer: &Pin,
        options: StoreOptions<'_>,
        qlf6: bool,
    ) -> io::Result<Self> {
        let budget = Budget::new(options.timeout, options.transfer_timeout)?;
        crate::files::preflight_output(output)?;
        let leaf = output
            .file_name()
            .ok_or_else(|| invalid("output must name a file"))?
            .as_bytes()
            .to_vec();
        if leaf.is_empty() || leaf.len() > 255 || leaf.contains(&0) {
            return Err(invalid("invalid output filename"));
        }
        let parent_path = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = rfs::open(parent_path, DIR, Mode::empty())?;
        trusted_directory(&parent, false)?;
        let state_leaf = state_path
            .file_name()
            .ok_or_else(|| invalid("state directory must name a directory"))?;
        if matches!(state_leaf.as_bytes(), b"" | b"." | b"..") {
            return Err(invalid("invalid state directory name"));
        }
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
        if ps.st_dev != ss.st_dev {
            return Err(invalid("state and output must be on the same filesystem"));
        }
        if ps.st_ino == ss.st_ino {
            return Err(invalid("output parent must differ from state directory"));
        }
        let lock = rfs::openat(
            &state,
            "lock",
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?;
        let lock_meta = File::from(rustix::io::dup(&lock)?).metadata()?;
        if !lock_meta.is_file() || !private(&lock_meta) || lock_meta.nlink() != 1 {
            return Err(invalid("invalid private lock file"));
        }
        rfs::flock(&lock, FlockOperation::NonBlockingLockExclusive).map_err(|e| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("file state is already in use: {e}"),
            )
        })?;
        match rfs::statat(&state, "qlf7.marker", AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => {
                return Err(invalid(
                    "QLF7 state cannot be opened by a legacy file profile",
                ));
            }
            Err(rustix::io::Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        let has_marker = match rfs::statat(&state, "qlf6.marker", AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => true,
            Err(rustix::io::Errno::NOENT) => false,
            Err(e) => return Err(e.into()),
        };
        if has_marker && !qlf6 {
            return Err(invalid("QLF6 state cannot be opened by the QLF5 profile"));
        }
        let sender = hash(&peer.to_bytes());
        let receiver = hash(&crypto::public_key(me));
        if sender == receiver {
            return Err(invalid("local identity and peer pin must differ"));
        }
        if options.max_file_size > i64::MAX as u64 {
            return Err(invalid("file quota exceeds signed 64-bit filesystem limit"));
        }
        let mut basis = options.basis.map(Input::open).transpose()?;
        let basis_digest = if let Some(b) = &mut basis {
            b.digest(b.stamp.size, budget.end()?)?
        } else {
            [0; 32]
        };
        let checkpoint = match rfs::openat(&state, "checkpoint", READ, Mode::empty()) {
            Ok(fd) => {
                let mut f = File::from(fd);
                let meta = f.metadata()?;
                if !meta.is_file()
                    || !private(&meta)
                    || meta.len() != CHECKPOINT_SIZE as u64
                    || meta.nlink() != 1
                {
                    return Err(invalid("invalid private checkpoint file"));
                }
                let mut b = vec![0; CHECKPOINT_SIZE];
                f.read_exact(&mut b)?;
                Some(Checkpoint::decode(&b)?)
            }
            Err(rustix::io::Errno::NOENT) => None,
            Err(e) => return Err(e.into()),
        };
        if qlf6 && checkpoint.is_some() && !has_marker {
            return Err(invalid("legacy checkpoint has no QLF6 profile marker"));
        }
        let mut store = Self {
            parent,
            state,
            _lock: lock,
            leaf,
            sender,
            receiver,
            basis,
            basis_digest,
            requires_status: checkpoint.is_some(),
            resumed_from: checkpoint.as_ref().map_or(0, |c| c.offset),
            checkpoint,
            stage: None,
            stage_stamp: None,
            maximum: options.max_file_size,
            budget,
            tainted: false,
            encoded_size: 0,
            prefix_hash: Sha256::new(),
            qlf6,
        };
        if let Some(cp) = store.checkpoint.clone() {
            let parent_meta = rfs::fstat(&store.parent)?;
            if cp.sender != sender
                || cp.receiver != receiver
                || cp.service != crypto::service_id(crypto::FILE_SERVICE)?
                || cp.parent_dev != parent_meta.st_dev
                || cp.parent_ino != parent_meta.st_ino
                || cp.leaf != store.leaf
                || cp.manifest.total > store.maximum
                || !store.basis_matches(&cp.manifest)
            {
                return Err(invalid(
                    "checkpoint does not match pins, service, output, quota or basis",
                ));
            }
            match store.open_stage(&cp, cp.phase == 0) {
                Ok(file) => {
                    store.stage_stamp = Some(Stamp::of(&file)?);
                    store.stage = Some(file);
                }
                Err(e) if cp.phase == 0 && e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            if cp.phase != 0 {
                let h = store.stage_prefix(cp.offset, store.budget.end()?)?;
                if <[u8; 32]>::from(h.clone().finalize()) != cp.prefix {
                    return Err(invalid("checkpoint prefix differs from staging file"));
                }
                store.prefix_hash = h;
            }
            if cp.phase == COMMITTED {
                store.check_destination(&cp, true)?;
                if store.stage_hash(cp.manifest.total, store.budget.end()?)? != cp.manifest.digest {
                    return Err(invalid("committed file content changed"));
                }
            }
        } else if rfs::statat(
            &store.parent,
            OsStr::from_bytes(&store.leaf),
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .is_ok()
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "output exists without matching file checkpoint",
            ));
        }
        Ok(store)
    }
    pub fn operation_id(&self) -> Option<[u8; 16]> {
        self.checkpoint.as_ref().map(|c| c.manifest.operation_id)
    }
    pub fn offset(&self) -> u64 {
        self.checkpoint.as_ref().map_or(0, |c| c.offset)
    }
    pub fn committed(&self) -> bool {
        self.checkpoint
            .as_ref()
            .is_some_and(|c| c.phase == COMMITTED)
    }
    fn profile_live(&self) -> io::Result<()> {
        if !self.qlf6 || self.tainted {
            return Err(invalid("QLF6 store is unavailable or tainted"));
        }
        self.check_stage_stamp()?;
        if let Some(cp) = &self.checkpoint
            && cp.phase != 0
        {
            self.check_stage_name(cp)?;
        }
        Ok(())
    }
    pub(crate) fn profile_budget(&self) -> Budget {
        self.budget
    }
    pub(crate) fn profile_binding(&self) -> io::Result<ProfileBinding> {
        self.profile_live()?;
        let parent = rfs::fstat(&self.parent)?;
        Ok(ProfileBinding {
            sender: self.sender,
            receiver: self.receiver,
            parent_dev: parent.st_dev,
            parent_ino: parent.st_ino,
            leaf: self.leaf.clone(),
        })
    }
    pub(crate) fn profile_snapshot(&self) -> io::Result<ProfileSnapshot> {
        self.profile_live()?;
        Ok(ProfileSnapshot {
            manifest: self.checkpoint.as_ref().map(|c| c.manifest.clone()),
            stage_dev: self.checkpoint.as_ref().map_or(0, |c| c.stage_dev),
            stage_ino: self.checkpoint.as_ref().map_or(0, |c| c.stage_ino),
            size: self
                .stage
                .as_ref()
                .map(|f| f.metadata().map(|s| s.len()))
                .transpose()?
                .unwrap_or(0),
            prefix: self
                .checkpoint
                .as_ref()
                .map_or_else(empty_hash, |c| c.prefix),
        })
    }
    pub(crate) fn profile_read(&self, marker: bool) -> io::Result<Option<Vec<u8>>> {
        self.profile_live()?;
        let (name, size) = if marker {
            ("qlf6.marker", 544)
        } else {
            ("qlf6.window", 4180)
        };
        let fd = match rfs::openat(&self.state, name, READ, Mode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let mut file = File::from(fd);
        let meta = file.metadata()?;
        if !meta.is_file() || !private(&meta) || meta.nlink() != 1 || meta.len() != size as u64 {
            return Err(invalid("invalid private QLF6 state file"));
        }
        let stamp = Stamp::of(&file)?;
        let mut bytes = vec![0; size];
        file.read_exact(&mut bytes)?;
        if Stamp::of(&file)? != stamp {
            return Err(invalid("QLF6 state changed while reading"));
        }
        Ok(Some(bytes))
    }
    pub(crate) fn profile_write(&mut self, marker: bool, bytes: &[u8]) -> io::Result<()> {
        let result = (|| {
            self.profile_live()?;
            let (name, size) = if marker {
                ("qlf6.marker", 544)
            } else {
                ("qlf6.window", 4180)
            };
            if bytes.len() != size {
                return Err(invalid("invalid QLF6 state size"));
            }
            let end = self.budget.end()?;
            let mut made = None;
            for _ in 0..32 {
                let temp = format!(
                    "qlf6.new-{:032x}",
                    u128::from_be_bytes(crate::random::<16>()?)
                );
                match rfs::openat(
                    &self.state,
                    temp.as_str(),
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::RUSR | Mode::WUSR,
                ) {
                    Ok(fd) => {
                        made = Some((temp, File::from(fd)));
                        break;
                    }
                    Err(rustix::io::Errno::EXIST) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            let (temp, mut file) =
                made.ok_or_else(|| invalid("could not allocate QLF6 state temporary"))?;
            let write = (|| {
                file.write_all(bytes)?;
                check_end(end)?;
                file.sync_all()?;
                if marker {
                    rfs::linkat(
                        &self.state,
                        temp.as_str(),
                        &self.state,
                        name,
                        AtFlags::empty(),
                    )?;
                    rfs::unlinkat(&self.state, temp.as_str(), AtFlags::empty())?;
                } else {
                    rfs::renameat(&self.state, temp.as_str(), &self.state, name)?;
                }
                rfs::fsync(&self.state)?;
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
    /// Prepare a QLF6 stage without invoking QLF5 STATUS's tail truncation.
    pub(crate) fn profile_begin(&mut self, manifest: &Manifest) -> io::Result<()> {
        let result = (|| {
            self.profile_live()?;
            manifest.validate()?;
            if manifest.total > self.maximum || manifest.basis || self.basis.is_some() {
                return Err(invalid("QLF6 manifest exceeds quota or selects a basis"));
            }
            if self.profile_read(true)?.is_none() {
                return Err(invalid("QLF6 marker must be durable before BEGIN"));
            }
            let end = self.budget.end()?;
            if let Some(cp) = self.checkpoint.clone() {
                if cp.manifest != *manifest {
                    return Err(invalid("QLF6 checkpoint manifest mismatch"));
                }
                if cp.phase == 0 {
                    let before = self.stage.as_ref().map(Stamp::of).transpose()?;
                    self.apply(Plan::Recover(cp), before, end)?;
                }
            } else {
                let (_, plan) = self.plan(&Request::encode(manifest, BEGIN, 0, &[], 0), end)?;
                self.apply(plan, None, end)?;
            }
            self.requires_status = false;
            Ok(())
        })();
        if result.is_err() {
            self.tainted = true;
        }
        result
    }
    pub(crate) fn profile_read_stage(&mut self, offset: u64, length: usize) -> io::Result<Vec<u8>> {
        self.profile_live()?;
        if length > SEGMENT_SIZE || offset.checked_add(length as u64).is_none() {
            return Err(invalid("unbounded QLF6 stage read"));
        }
        let end = self.budget.end()?;
        let file = self
            .stage
            .as_mut()
            .ok_or_else(|| invalid("QLF6 stage is absent"))?;
        file.seek(SeekFrom::Start(offset))?;
        let mut bytes = vec![0; length];
        for part in bytes.chunks_mut(1024 * 1024) {
            check_end(end)?;
            file.read_exact(part)?;
        }
        self.profile_live()?;
        Ok(bytes)
    }
    pub(crate) fn profile_write_shard(&mut self, offset: u64, bytes: &[u8]) -> io::Result<()> {
        let result = (|| {
            self.profile_live()?;
            let cp = self
                .checkpoint
                .as_ref()
                .ok_or_else(|| invalid("QLF6 checkpoint is absent"))?;
            if cp.phase != RECEIVING
                || offset < cp.offset
                || offset
                    >= cp
                        .offset
                        .saturating_add(SEGMENT_SIZE as u64)
                        .min(cp.manifest.total)
                || !offset.is_multiple_of(65536)
                || bytes.len() as u64 != (cp.manifest.total - offset).min(65536)
            {
                return Err(invalid("invalid QLF6 shard extent"));
            }
            self.check_destination(cp, false)?;
            let end = self.budget.end()?;
            let file = self.stage.as_mut().unwrap();
            file.seek(SeekFrom::Start(offset))?;
            check_end(end)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            self.stage_stamp = Some(Stamp::of(file)?);
            Ok(())
        })();
        if result.is_err() {
            self.tainted = true;
        }
        result
    }
    pub(crate) fn profile_discard_tail(&mut self) -> io::Result<()> {
        let result = (|| {
            self.profile_live()?;
            let offset = self.offset();
            let file = self
                .stage
                .as_mut()
                .ok_or_else(|| invalid("QLF6 stage is absent"))?;
            file.set_len(offset)?;
            file.sync_all()?;
            self.stage_stamp = Some(Stamp::of(file)?);
            Ok(())
        })();
        if result.is_err() {
            self.tainted = true;
        }
        result
    }
    /// Advance an independently verified, already written complete window.
    /// No QLF5 DATA encoding or second write of its bytes is involved.
    pub(crate) fn commit_verified_extent(&mut self) -> io::Result<()> {
        let result = (|| {
            self.profile_live()?;
            let old = self
                .checkpoint
                .as_ref()
                .ok_or_else(|| invalid("QLF6 checkpoint is absent"))?;
            if old.phase != RECEIVING || old.offset == old.manifest.total {
                return Err(invalid("no QLF6 extent to commit"));
            }
            self.check_destination(old, false)?;
            let mut next = old.clone();
            let length = (old.manifest.total - old.offset).min(SEGMENT_SIZE as u64) as usize;
            if self.stage.as_ref().unwrap().metadata()?.len() != old.offset + length as u64 {
                return Err(invalid("QLF6 stage has an unbound extent"));
            }
            let bytes = self.profile_read_stage(old.offset, length)?;
            let mut h = self.prefix_hash.clone();
            h.update(&bytes);
            next.offset += length as u64;
            next.prefix = h.clone().finalize().into();
            if next.offset == next.manifest.total && next.prefix != next.manifest.digest {
                return Err(invalid("completed QLF6 source digest mismatch"));
            }
            self.stage.as_ref().unwrap().sync_all()?;
            self.write_checkpoint(&next, self.budget.end()?)?;
            self.checkpoint = Some(next);
            self.prefix_hash = h;
            Ok(())
        })();
        if result.is_err() {
            self.tainted = true;
        }
        result
    }
    pub(crate) fn profile_commit(&mut self) -> io::Result<FileReceipt> {
        let result = (|| {
            self.profile_live()?;
            let cp = self
                .checkpoint
                .as_ref()
                .ok_or_else(|| invalid("QLF6 checkpoint is absent"))?;
            let request = Request::encode(&cp.manifest, COMMIT, cp.manifest.total, &[], 0);
            {
                let prepared = self.prepare(&request)?;
                if prepared.response[5] != COMMITTED {
                    return Err(invalid("QLF6 publication was rejected"));
                }
                (prepared.commit)()?;
            }
            self.receipt()
        })();
        if result.is_err() {
            self.tainted = true;
        }
        result
    }
    fn basis_matches(&self, m: &Manifest) -> bool {
        m.basis == self.basis.is_some()
            && m.basis_size == self.basis.as_ref().map_or(0, |b| b.stamp.size)
            && m.basis_digest == self.basis_digest
    }
    fn open_stage(&self, cp: &Checkpoint, preparing: bool) -> io::Result<File> {
        let file = File::from(rfs::openat(
            &self.state,
            cp.stage.as_str(),
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let st = file.metadata()?;
        if !st.is_file()
            || !private(&st)
            || if preparing {
                st.len() != 0 || st.nlink() != 1
            } else {
                st.dev() != cp.stage_dev || st.ino() != cp.stage_ino || st.len() < cp.offset
            }
        {
            return Err(invalid("staging inode does not match checkpoint"));
        }
        Ok(file)
    }
    fn stage_hash(&mut self, len: u64, end: Instant) -> io::Result<[u8; 32]> {
        let f = self
            .stage
            .as_mut()
            .ok_or_else(|| invalid("missing staging file"))?;
        let before = Stamp::of(f)?;
        let h = hash_file(f, len, end)?;
        if Stamp::of(f)? != before {
            return Err(invalid("staging file changed while hashing"));
        }
        Ok(h)
    }
    fn stage_prefix(&mut self, len: u64, end: Instant) -> io::Result<Sha256> {
        let f = self
            .stage
            .as_mut()
            .ok_or_else(|| invalid("missing staging file"))?;
        let before = Stamp::of(f)?;
        f.seek(SeekFrom::Start(0))?;
        let mut h = Sha256::new();
        let mut buffer = vec![0; 1024 * 1024];
        let mut left = len;
        while left > 0 {
            check_end(end)?;
            let n = left.min(buffer.len() as u64) as usize;
            f.read_exact(&mut buffer[..n])?;
            h.update(&buffer[..n]);
            left -= n as u64;
        }
        check_end(end)?;
        if Stamp::of(f)? != before {
            return Err(invalid("staging file changed while hashing"));
        }
        Ok(h)
    }
    fn check_stage_name(&self, cp: &Checkpoint) -> io::Result<()> {
        self.check_stage_stamp()?;
        let f = self
            .stage
            .as_ref()
            .ok_or_else(|| invalid("missing staging file"))?;
        let st = Stamp::of(f)?;
        let named = rfs::statat(&self.state, cp.stage.as_str(), AtFlags::SYMLINK_NOFOLLOW)?;
        if named.st_dev != st.dev
            || named.st_ino != st.ino
            || rfs::FileType::from_raw_mode(named.st_mode) != rfs::FileType::RegularFile
            || st.dev != cp.stage_dev
            || st.ino != cp.stage_ino
        {
            return Err(invalid("named staging inode changed"));
        }
        Ok(())
    }
    fn check_stage_stamp(&self) -> io::Result<()> {
        if self.stage.as_ref().map(Stamp::of).transpose()? != self.stage_stamp {
            return Err(invalid("staging file changed between file requests"));
        }
        Ok(())
    }
    fn check_destination(&self, cp: &Checkpoint, required: bool) -> io::Result<bool> {
        match rfs::statat(
            &self.parent,
            OsStr::from_bytes(&self.leaf),
            AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Ok(st) => {
                if st.st_dev != cp.stage_dev
                    || st.st_ino != cp.stage_ino
                    || st.st_size < 0
                    || st.st_size as u64 != cp.manifest.total
                {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "output is not the committed staging inode",
                    ));
                }
                Ok(true)
            }
            Err(rustix::io::Errno::NOENT) if !required => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
    fn write_checkpoint(&self, cp: &Checkpoint, end: Instant) -> io::Result<()> {
        check_end(end)?;
        let bytes = cp.encode();
        let mut made = None;
        for _ in 0..32 {
            let random = crate::random::<16>()?;
            let name = format!("checkpoint.new-{:032x}", u128::from_be_bytes(random));
            match rfs::openat(
                &self.state,
                name.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            ) {
                Ok(fd) => {
                    made = Some((name, File::from(fd)));
                    break;
                }
                Err(rustix::io::Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
        }
        let (name, mut file) =
            made.ok_or_else(|| invalid("could not allocate checkpoint temporary"))?;
        let result = (|| {
            file.write_all(&bytes)?;
            check_end(end)?;
            file.sync_all()?;
            rfs::renameat(&self.state, name.as_str(), &self.state, "checkpoint")?;
            rfs::fsync(&self.state)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = rfs::unlinkat(&self.state, name.as_str(), AtFlags::empty());
        }
        result
    }
    fn response(cp: &Checkpoint) -> Response {
        Response {
            manifest: cp.manifest.clone(),
            state: if cp.phase == COMMITTED {
                COMMITTED
            } else {
                RECEIVING
            },
            offset: cp.offset,
            prefix: cp.prefix,
        }
    }
    fn plan(&mut self, raw: &[u8], end: Instant) -> io::Result<(Response, Plan)> {
        if self.tainted {
            return Err(invalid(
                "file store must be reopened after durability failure",
            ));
        }
        check_end(end)?;
        let req = Request::decode(raw)?;
        if req.manifest.total > self.maximum || !self.basis_matches(&req.manifest) {
            return Ok((Response::simple(&req.manifest, REJECTED), Plan::None));
        }
        if let Some(b) = &self.basis {
            b.check()?;
        }
        self.check_stage_stamp()?;
        if let Some(cp) = self.checkpoint.clone() {
            if cp.manifest != req.manifest {
                return Ok((Response::simple(&req.manifest, CONFLICT), Plan::None));
            }
            if self.requires_status && req.kind != STATUS {
                return Ok((Response::simple(&req.manifest, REJECTED), Plan::None));
            }
            if cp.phase == COMMITTED {
                self.check_stage_name(&cp)?;
                self.check_destination(&cp, true)?;
                if self.stage_hash(cp.manifest.total, end)? != cp.manifest.digest {
                    return Err(invalid("committed output content changed"));
                }
                return Ok((Self::response(&cp), Plan::Recover(cp)));
            }
            if req.kind == STATUS {
                if cp.phase == 0 {
                    return Ok((Self::response(&cp), Plan::Recover(cp)));
                }
                self.check_stage_name(&cp)?;
                if self.stage_hash(cp.offset, end)? != cp.prefix {
                    return Err(invalid("staging prefix differs from checkpoint"));
                }
                let mut next = cp.clone();
                if self.check_destination(&cp, false)? {
                    if cp.offset != cp.manifest.total
                        || self.stage_hash(cp.manifest.total, end)? != cp.manifest.digest
                    {
                        return Err(invalid(
                            "incomplete checkpoint cannot reconcile published file",
                        ));
                    }
                    next.phase = COMMITTED;
                }
                return Ok((Self::response(&next), Plan::Recover(next)));
            }
            if cp.phase == 0 {
                return Ok((Response::simple(&req.manifest, REJECTED), Plan::None));
            }
            self.check_stage_name(&cp)?;
            if self.stage.as_ref().unwrap().metadata()?.len() != cp.offset {
                return Err(invalid("staging tail requires STATUS recovery"));
            }
            if req.kind == BEGIN {
                return Ok((Self::response(&cp), Plan::None));
            }
            if req.kind == DATA {
                if req.offset != cp.offset {
                    return Ok((Response::simple(&req.manifest, REJECTED), Plan::None));
                }
                let basis = basis_slice(&mut self.basis, req.offset, req.length as usize, end)?;
                let decoded = object::decode(req.payload, basis.as_deref())?;
                if decoded.operation_id != cp.manifest.operation_id
                    || decoded.data.len() != req.length as usize
                {
                    return Err(invalid("decoded file segment extent mismatch"));
                }
                let mut next = cp.clone();
                next.offset += req.length as u64;
                let mut h = self.prefix_hash.clone();
                h.update(&decoded.data);
                next.prefix = h.clone().finalize().into();
                if next.offset == next.manifest.total && next.prefix != next.manifest.digest {
                    return Err(invalid("completed source digest does not match manifest"));
                }
                let encoded_size = self
                    .encoded_size
                    .checked_add(req.payload.len() as u64)
                    .ok_or_else(|| invalid("accepted encoded byte count overflow"))?;
                return Ok((
                    Self::response(&next),
                    Plan::Data(next, decoded.data, h, encoded_size),
                ));
            }
            if req.kind == COMMIT {
                if cp.offset != cp.manifest.total {
                    return Ok((Response::simple(&req.manifest, REJECTED), Plan::None));
                }
                if self.stage_hash(cp.manifest.total, end)? != cp.manifest.digest {
                    return Err(invalid("whole file digest mismatch at COMMIT"));
                }
                self.check_destination(&cp, false)?;
                let mut next = cp;
                next.phase = COMMITTED;
                return Ok((Self::response(&next), Plan::Commit(next)));
            }
            return Err(invalid("invalid file request state"));
        }
        if req.kind == STATUS {
            return Ok((Response::simple(&req.manifest, ABSENT), Plan::None));
        }
        if req.kind != BEGIN {
            return Ok((Response::simple(&req.manifest, REJECTED), Plan::None));
        }
        let parent = rfs::fstat(&self.parent)?;
        let cp = Checkpoint {
            manifest: req.manifest,
            phase: 0,
            sender: self.sender,
            receiver: self.receiver,
            service: crypto::service_id(crypto::FILE_SERVICE)?,
            parent_dev: parent.st_dev,
            parent_ino: parent.st_ino,
            stage_dev: 0,
            stage_ino: 0,
            offset: 0,
            prefix: empty_hash(),
            leaf: self.leaf.clone(),
            stage: format!("part-{:032x}", u128::from_be_bytes(crate::random::<16>()?)),
        };
        Ok((Self::response(&cp), Plan::Begin(cp)))
    }
    pub fn prepare<'a>(&'a mut self, raw: &[u8]) -> io::Result<DurableReply<'a>> {
        let end = self.budget.end()?;
        let (response, plan) = self.plan(raw, end)?;
        let before = self.stage.as_ref().map(Stamp::of).transpose()?;
        let response = response.encode();
        Ok(transport::PreparedReply {
            response,
            commit: Box::new(move || {
                let result = self.apply(plan, before, end);
                if result.is_err() {
                    self.tainted = true;
                }
                result
            }),
        })
    }
    fn apply(&mut self, plan: Plan, before: Option<Stamp>, end: Instant) -> io::Result<()> {
        check_end(end)?;
        if self.tainted {
            return Err(invalid("file store is tainted"));
        }
        if let Some(b) = &self.basis {
            b.check()?;
        }
        if let Some(before) = before
            && self.stage.as_ref().map(Stamp::of).transpose()? != Some(before)
        {
            return Err(invalid("staging file changed between prepare and commit"));
        }
        if let Some(cp) = &self.checkpoint
            && cp.phase != 0
        {
            self.check_stage_name(cp)?;
        }
        match plan {
            Plan::None => Ok(()),
            Plan::Begin(mut cp) => {
                // The destination may have appeared after planning. Refuse it
                // before writing PREPARING or creating a staging inode.
                match rfs::statat(
                    &self.parent,
                    OsStr::from_bytes(&self.leaf),
                    AtFlags::SYMLINK_NOFOLLOW,
                ) {
                    Err(rustix::io::Errno::NOENT) => {}
                    Ok(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            "output appeared before file BEGIN commit",
                        ));
                    }
                    Err(e) => return Err(e.into()),
                }
                self.write_checkpoint(&cp, end)?;
                let mut file = File::from(rfs::openat(
                    &self.state,
                    cp.stage.as_str(),
                    OFlags::RDWR
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::RUSR | Mode::WUSR,
                )?);
                file.flush()?;
                let meta = file.metadata()?;
                cp.stage_dev = meta.dev();
                cp.stage_ino = meta.ino();
                cp.phase = RECEIVING;
                file.sync_all()?;
                let stamp = Stamp::of(&file)?;
                self.write_checkpoint(&cp, end)?;
                self.stage = Some(file);
                self.stage_stamp = Some(stamp);
                self.checkpoint = Some(cp);
                self.requires_status = false;
                Ok(())
            }
            Plan::Recover(mut cp) => {
                if cp.phase == 0 {
                    if self.stage.is_none() {
                        self.stage = Some(File::from(rfs::openat(
                            &self.state,
                            cp.stage.as_str(),
                            OFlags::RDWR
                                | OFlags::CREATE
                                | OFlags::EXCL
                                | OFlags::NOFOLLOW
                                | OFlags::CLOEXEC,
                            Mode::RUSR | Mode::WUSR,
                        )?));
                        self.stage_stamp = Some(Stamp::of(self.stage.as_ref().unwrap())?);
                    }
                    let meta = self.stage.as_ref().unwrap().metadata()?;
                    if !meta.is_file() || !private(&meta) || meta.len() != 0 || meta.nlink() != 1 {
                        return Err(invalid("invalid preparing stage"));
                    }
                    cp.stage_dev = meta.dev();
                    cp.stage_ino = meta.ino();
                    cp.phase = RECEIVING;
                }
                self.check_stage_name(&cp)?;
                let file = self.stage.as_mut().unwrap();
                file.set_len(cp.offset)?;
                file.sync_all()?;
                if cp.phase == COMMITTED {
                    self.check_destination(&cp, true)?;
                    rfs::fsync(&self.parent)?;
                }
                let stamp = Stamp::of(self.stage.as_ref().unwrap())?;
                self.write_checkpoint(&cp, end)?;
                self.checkpoint = Some(cp);
                self.stage_stamp = Some(stamp);
                self.requires_status = false;
                Ok(())
            }
            Plan::Data(cp, bytes, next_hash, encoded_size) => {
                let old = self.checkpoint.as_ref().unwrap();
                self.check_destination(old, false)?;
                let file = self.stage.as_mut().unwrap();
                file.seek(SeekFrom::Start(old.offset))?;
                for part in bytes.chunks(1024 * 1024) {
                    check_end(end)?;
                    file.write_all(part)?;
                }
                file.sync_all()?;
                let stamp = Stamp::of(file)?;
                self.write_checkpoint(&cp, end)?;
                self.checkpoint = Some(cp);
                self.stage_stamp = Some(stamp);
                self.prefix_hash = next_hash;
                self.encoded_size = encoded_size;
                Ok(())
            }
            Plan::Commit(cp) => {
                self.stage.as_ref().unwrap().sync_all()?;
                if !self.check_destination(&cp, false)? {
                    rfs::linkat(
                        &self.state,
                        cp.stage.as_str(),
                        &self.parent,
                        OsStr::from_bytes(&self.leaf),
                        AtFlags::empty(),
                    )?;
                }
                rfs::fsync(&self.parent)?;
                let stamp = Stamp::of(self.stage.as_ref().unwrap())?;
                self.write_checkpoint(&cp, end)?;
                self.checkpoint = Some(cp);
                self.stage_stamp = Some(stamp);
                self.requires_status = false;
                Ok(())
            }
        }
    }
    fn receipt(&self) -> io::Result<FileReceipt> {
        let cp = self
            .checkpoint
            .as_ref()
            .filter(|c| c.phase == COMMITTED)
            .ok_or_else(|| invalid("file has no committed receipt"))?;
        Ok(FileReceipt {
            operation_id: cp.manifest.operation_id,
            digest: cp.manifest.digest,
            size: cp.manifest.total,
            resumed_from: self.resumed_from,
            encoded_size: self.encoded_size,
        })
    }
}

fn receive_error(
    store: &Store,
    affirmed_commit: bool,
    application_failure: bool,
    error: io::Error,
) -> io::Result<FileReceipt> {
    // Once this invocation has durably affirmed the matching operation,
    // failure of receipt recovery cannot reverse that accepted result.
    // Revalidation or durability failures remain errors.
    if affirmed_commit && store.committed() && !application_failure {
        return store.receipt();
    }
    Err(io::Error::new(
        error.kind(),
        format!(
            "file operation {:?}, checkpoint offset {}: {error}",
            store.operation_id().map(u128::from_be_bytes),
            store.offset()
        ),
    ))
}

pub fn receive_file_on(
    carrier: &mut Carrier,
    me: &Identity,
    peer: &Pin,
    store: &mut Store,
    credit: u16,
) -> io::Result<FileReceipt> {
    let mut receiver = transport::FileReceiver::new(carrier, me, peer, usize::from(credit))?;
    let mut final_end = None;
    loop {
        let phase_end = match store.budget.end() {
            Ok(end) => end,
            Err(_) if final_end.is_some() && store.committed() => return store.receipt(),
            Err(e) => return Err(e),
        };
        let admission_end = final_end.map_or(phase_end, |end: Instant| end.min(phase_end));
        let phase = store.budget.phase;
        let hard_end = store.budget.overall;
        let stop = final_end.is_some() && store.committed();
        let mut matching_commit = false;
        let mut application_failure = false;
        let result = receiver.receive_request(
            |raw| match store.prepare(raw) {
                Ok(prepared) => {
                    matching_commit = prepared.response[5] == COMMITTED;
                    Ok(transport::PreparedReply {
                        response: prepared.response,
                        commit: || {
                            let result = (prepared.commit)();
                            if result.is_err() {
                                application_failure = true;
                            }
                            result
                        },
                    })
                }
                Err(e) => {
                    application_failure = true;
                    Err(e)
                }
            },
            phase,
            admission_end,
            hard_end,
            stop,
        );
        match result {
            Ok(None) if final_end.is_some() && store.committed() => return store.receipt(),
            Ok(Some(_)) => {
                if matching_commit && store.committed() {
                    final_end = Some(Instant::now() + Duration::from_secs(26));
                }
            }
            Ok(None) => {}
            Err(e) => return receive_error(store, final_end.is_some(), application_failure, e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::HashMap,
        fs::{self, DirBuilder},
        os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
        path::PathBuf,
    };
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "qlf5-test-{:032x}",
                u128::from_be_bytes(crate::random().unwrap())
            ));
            DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn keys() -> (Identity, Pin) {
        let me = crypto::identity(&[7; 32]).unwrap();
        let other = crypto::identity(&[8; 32]).unwrap();
        (me, crypto::pin(&crypto::public_key(&other)).unwrap())
    }
    fn options() -> StoreOptions<'static> {
        StoreOptions {
            basis: None,
            max_file_size: DEFAULT_MAX_FILE_SIZE,
            timeout: Duration::from_secs(30),
            transfer_timeout: None,
        }
    }
    fn manifest(data: &[u8]) -> Manifest {
        Manifest {
            operation_id: [11; 16],
            total: data.len() as u64,
            digest: hash(data),
            basis: false,
            basis_size: 0,
            basis_digest: [0; 32],
        }
    }
    fn apply(store: &mut Store, m: &Manifest, kind: u8, offset: u64, data: &[u8]) -> Response {
        let payload = if kind == DATA {
            object::encode(data, None, m.operation_id, false).unwrap()
        } else {
            Vec::new()
        };
        let raw = Request::encode(
            m,
            kind,
            offset,
            &payload,
            if kind == DATA { data.len() as u32 } else { 0 },
        );
        let bytes = {
            let plan = store.prepare(&raw).unwrap();
            let response = plan.response.clone();
            (plan.commit)().unwrap();
            response
        };
        Response::decode(&bytes, m).unwrap()
    }
    fn fixture() -> HashMap<String, Vec<u8>> {
        include_str!("../docs/vectors/file5.txt")
            .lines()
            .filter(|line| !line.starts_with('#') && !line.is_empty())
            .map(|line| {
                let (key, value) = line.split_once('=').unwrap();
                (
                    key.to_string(),
                    (0..value.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
                        .collect(),
                )
            })
            .collect()
    }
    #[test]
    fn independent_vectors_cover_64_bit_extents_and_portable_checkpoints() {
        let v = fixture();
        for suffix in ["plain", "basis"] {
            let m = Request::decode(&v[&format!("status_{suffix}")])
                .unwrap()
                .manifest;
            assert!(m.total > u32::MAX as u64);
            for kind in ["status", "begin", "data", "commit"] {
                let bytes = &v[&format!("{kind}_{suffix}")];
                let r = Request::decode(bytes).unwrap();
                assert_eq!(
                    Request::encode(&r.manifest, r.kind, r.offset, r.payload, r.length),
                    *bytes
                );
            }
            for state in ["absent", "receiving", "committed", "conflict", "rejected"] {
                let bytes = &v[&format!("{state}_{suffix}")];
                assert_eq!(Response::decode(bytes, &m).unwrap().encode(), *bytes);
            }
        }
        for key in [
            "checkpoint_preparing",
            "checkpoint_receiving",
            "checkpoint_committed",
        ] {
            let cp = Checkpoint::decode(&v[key]).unwrap();
            assert_eq!(cp.encode(), v[key]);
        }
    }
    #[test]
    fn request_rejects_extent_overflow_inflation_and_noncanonical_controls() {
        let v = fixture();
        let mut data = v["data_plain"].clone();
        data[36..44].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(Request::decode(&data).is_err());
        let mut data = v["data_plain"].clone();
        data[HEADER + 24..HEADER + 32].copy_from_slice(&(64u64 * 1024 * 1024).to_be_bytes());
        let payload_hash = hash(&data[HEADER..]);
        data[120..152].copy_from_slice(&payload_hash);
        assert!(Request::decode(&data).is_err());
        let mut status = v["status_plain"].clone();
        status.push(0);
        assert!(Request::decode(&status).is_err());
    }
    #[test]
    fn responses_bind_manifest_state_extent_and_digest() {
        let v = fixture();
        let m = Request::decode(&v["status_plain"]).unwrap().manifest;
        let mut raw = v["receiving_plain"].clone();
        raw[8] ^= 1;
        assert!(Response::decode(&raw, &m).is_err());
        let mut raw = v["absent_plain"].clone();
        raw[120] ^= 1;
        assert!(Response::decode(&raw, &m).is_err());
        let mut raw = v["committed_plain"].clone();
        raw[36..44].copy_from_slice(&0u64.to_be_bytes());
        assert!(Response::decode(&raw, &m).is_err());
    }
    #[test]
    fn checkpoint_corruption_and_reserved_fields_are_rejected() {
        let v = fixture();
        for at in [5, 6, 330, 631, 735] {
            let mut raw = v["checkpoint_receiving"].clone();
            raw[at] ^= 8;
            let check = hash(&raw[..736]);
            raw[736..].copy_from_slice(&check);
            assert!(Checkpoint::decode(&raw).is_err(), "offset {at}");
        }
        let mut raw = v["checkpoint_receiving"].clone();
        raw[300] ^= 1;
        assert!(Checkpoint::decode(&raw).is_err());
    }
    #[test]
    fn empty_file_begin_commit_and_reopen() {
        let d = Temp::new();
        let (me, peer) = keys();
        let output = d.0.join("empty");
        let state = d.0.join("state");
        let m = manifest(b"");
        let mut store = Store::open(&output, &state, &me, &peer, options()).unwrap();
        assert_eq!(apply(&mut store, &m, STATUS, 0, &[]).state, ABSENT);
        assert_eq!(apply(&mut store, &m, BEGIN, 0, &[]).state, RECEIVING);
        assert_eq!(apply(&mut store, &m, COMMIT, 0, &[]).state, COMMITTED);
        assert_eq!(fs::read(&output).unwrap(), b"");
        drop(store);
        let mut store = Store::open(&output, &state, &me, &peer, options()).unwrap();
        assert_eq!(apply(&mut store, &m, COMMIT, 0, &[]).state, REJECTED);
        assert_eq!(apply(&mut store, &m, STATUS, 0, &[]).state, COMMITTED);
    }
    #[test]
    fn two_segments_resume_status_truncates_only_after_commit() {
        let d = Temp::new();
        let (me, peer) = keys();
        let output = d.0.join("model");
        let state = d.0.join("state");
        let mut data = vec![0; SEGMENT_SIZE + 17];
        data[SEGMENT_SIZE..].copy_from_slice(b"a seventeen bytes");
        let m = manifest(&data);
        let mut store = Store::open(&output, &state, &me, &peer, options()).unwrap();
        apply(&mut store, &m, BEGIN, 0, &[]);
        apply(&mut store, &m, DATA, 0, &data[..SEGMENT_SIZE]);
        let stage = store.checkpoint.as_ref().unwrap().stage.clone();
        store
            .stage
            .as_mut()
            .unwrap()
            .write_all(b"unconfirmed tail")
            .unwrap();
        drop(store);
        let mut store = Store::open(&output, &state, &me, &peer, options()).unwrap();
        assert_eq!(apply(&mut store, &m, BEGIN, 0, &[]).state, REJECTED);
        let raw = Request::encode(&m, STATUS, 0, &[], 0);
        {
            let plan = store.prepare(&raw).unwrap();
            assert_eq!(
                fs::metadata(state.join(&stage)).unwrap().len(),
                SEGMENT_SIZE as u64 + 16
            );
            (plan.commit)().unwrap();
        }
        assert_eq!(
            fs::metadata(state.join(&stage)).unwrap().len(),
            SEGMENT_SIZE as u64
        );
        apply(
            &mut store,
            &m,
            DATA,
            SEGMENT_SIZE as u64,
            &data[SEGMENT_SIZE..],
        );
        apply(&mut store, &m, COMMIT, m.total, &[]);
        assert_eq!(fs::read(&output).unwrap(), data);
        assert_eq!(store.receipt().unwrap().resumed_from, SEGMENT_SIZE as u64);
        // The counter covers only DATA accepted in this invocation; the
        // durable segment received before reopening is not counted again.
        let final_encoded =
            object::encode(&data[SEGMENT_SIZE..], None, m.operation_id, false).unwrap();
        assert_eq!(
            store.receipt().unwrap().encoded_size,
            final_encoded.len() as u64
        );
    }
    #[test]
    fn preparing_checkpoint_recovers_missing_stage() {
        let d = Temp::new();
        let (me, peer) = keys();
        let output = d.0.join("model");
        let state = d.0.join("state");
        let m = manifest(b"x");
        let mut store = Store::open(&output, &state, &me, &peer, options()).unwrap();
        let raw = Request::encode(&m, BEGIN, 0, &[], 0);
        let (_, plan) = store.plan(&raw, store.budget.end().unwrap()).unwrap();
        let Plan::Begin(cp) = plan else {
            panic!("begin plan")
        };
        store
            .write_checkpoint(&cp, store.budget.end().unwrap())
            .unwrap();
        assert!(!state.join(&cp.stage).exists());
        drop(store);
        let mut store = Store::open(&output, &state, &me, &peer, options()).unwrap();
        assert_eq!(apply(&mut store, &m, STATUS, 0, &[]).state, RECEIVING);
        assert!(state.join(&cp.stage).exists());
        apply(&mut store, &m, DATA, 0, b"x");
        apply(&mut store, &m, COMMIT, 1, &[]);
        assert_eq!(fs::read(output).unwrap(), b"x");
    }
    #[test]
    fn status_reconciles_link_before_committed_checkpoint() {
        let d = Temp::new();
        let (me, peer) = keys();
        let output = d.0.join("model");
        let state = d.0.join("state");
        let m = manifest(b"recover");
        let mut store = Store::open(&output, &state, &me, &peer, options()).unwrap();
        apply(&mut store, &m, BEGIN, 0, &[]);
        apply(&mut store, &m, DATA, 0, b"recover");
        let cp = store.checkpoint.as_ref().unwrap();
        fs::hard_link(state.join(&cp.stage), &output).unwrap();
        drop(store);
        let mut store = Store::open(&output, &state, &me, &peer, options()).unwrap();
        assert_eq!(apply(&mut store, &m, STATUS, 0, &[]).state, COMMITTED);
        assert_eq!(fs::read(output).unwrap(), b"recover");
    }
    #[test]
    fn equal_bytes_other_inode_are_not_overwritten_or_reconciled() {
        let d = Temp::new();
        let (me, peer) = keys();
        let output = d.0.join("model");
        let state = d.0.join("state");
        let m = manifest(b"recover");
        let mut store = Store::open(&output, &state, &me, &peer, options()).unwrap();
        apply(&mut store, &m, BEGIN, 0, &[]);
        apply(&mut store, &m, DATA, 0, b"recover");
        fs::write(&output, b"recover").unwrap();
        let request = Request::encode(&m, COMMIT, m.total, &[], 0);
        assert!(store.prepare(&request).is_err());
        assert_eq!(fs::read(output).unwrap(), b"recover");
    }
    #[test]
    fn durable_callback_rechecks_stage_and_does_not_publish_bad_content() {
        let d = Temp::new();
        let (me, peer) = keys();
        let output = d.0.join("model");
        let state = d.0.join("state");
        let m = manifest(b"good");
        let mut store = Store::open(&output, &state, &me, &peer, options()).unwrap();
        apply(&mut store, &m, BEGIN, 0, &[]);
        apply(&mut store, &m, DATA, 0, b"good");
        let name = store.checkpoint.as_ref().unwrap().stage.clone();
        let raw = Request::encode(&m, COMMIT, m.total, &[], 0);
        {
            let plan = store.prepare(&raw).unwrap();
            let stage = state.join(name);
            let before = fs::metadata(&stage).unwrap().modified().unwrap();
            fs::write(&stage, b"evil").unwrap();
            File::open(&stage)
                .unwrap()
                .set_times(fs::FileTimes::new().set_modified(before + Duration::from_secs(2)))
                .unwrap();
            assert_ne!(fs::metadata(stage).unwrap().modified().unwrap(), before);
            assert!((plan.commit)().is_err());
        }
        assert!(!output.exists());
        assert!(store.tainted);
    }
    #[test]
    fn changed_durable_prefix_is_rejected_before_acknowledging_more_data() {
        let d = Temp::new();
        let (me, peer) = keys();
        let output = d.0.join("model");
        let state = d.0.join("state");
        let data = vec![b'a'; SEGMENT_SIZE + 1];
        let m = manifest(&data);
        let mut store = Store::open(&output, &state, &me, &peer, options()).unwrap();
        apply(&mut store, &m, BEGIN, 0, &[]);
        apply(&mut store, &m, DATA, 0, &data[..SEGMENT_SIZE]);
        let checkpoint_before = fs::read(state.join("checkpoint")).unwrap();
        let stage = state.join(&store.checkpoint.as_ref().unwrap().stage);
        let before = fs::metadata(&stage).unwrap().modified().unwrap();
        let mut changed = fs::OpenOptions::new().write(true).open(&stage).unwrap();
        changed.write_all(b"x").unwrap();
        changed
            .set_times(fs::FileTimes::new().set_modified(before + Duration::from_secs(2)))
            .unwrap();
        changed.sync_all().unwrap();
        assert_ne!(fs::metadata(&stage).unwrap().modified().unwrap(), before);
        let payload = object::encode(&data[SEGMENT_SIZE..], None, m.operation_id, false).unwrap();
        let raw = Request::encode(&m, DATA, SEGMENT_SIZE as u64, &payload, 1);
        assert!(store.prepare(&raw).is_err());
        assert_eq!(
            fs::read(state.join("checkpoint")).unwrap(),
            checkpoint_before
        );
        assert_eq!(fs::metadata(stage).unwrap().len(), SEGMENT_SIZE as u64);
        assert!(!output.exists());
    }
    #[test]
    fn state_lock_private_policy_and_alias_paths_fail_before_transfer() {
        let d = Temp::new();
        let (me, peer) = keys();
        let output = d.0.join("model");
        let state = d.0.join("state");
        let store = Store::open(&output, &state, &me, &peer, options()).unwrap();
        assert!(Store::open(&output, &state, &me, &peer, options()).is_err());
        drop(store);
        fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Store::open(&output, &state, &me, &peer, options()).is_err());
        let alias = d.0.join("alias");
        symlink(&d.0, &alias).unwrap();
        assert!(Store::open(&alias.join("out"), &state, &me, &peer, options()).is_err());
        assert!(Store::open(&d.0.join("checkpoint"), &d.0, &me, &peer, options()).is_err());
    }
    #[test]
    fn quota_and_wrong_manifest_are_bounded_rejections() {
        let d = Temp::new();
        let (me, peer) = keys();
        let mut o = options();
        o.max_file_size = 1;
        let mut store = Store::open(&d.0.join("model"), &d.0.join("state"), &me, &peer, o).unwrap();
        assert_eq!(
            apply(&mut store, &manifest(b"xx"), BEGIN, 0, &[]).state,
            REJECTED
        );
        assert!(store.checkpoint.is_none());
        let one = manifest(b"x");
        apply(&mut store, &one, BEGIN, 0, &[]);
        let mut wrong = one.clone();
        wrong.operation_id[0] ^= 1;
        assert_eq!(apply(&mut store, &wrong, STATUS, 0, &[]).state, CONFLICT);
    }
    #[test]
    fn longer_basis_short_final_segment_matches_bounded_object() {
        let d = Temp::new();
        let (me, peer) = keys();
        let basis = d.0.join("basis");
        fs::write(&basis, b"short tail with excess local basis bytes").unwrap();
        let mut o = options();
        o.basis = Some(&basis);
        let mut store = Store::open(&d.0.join("out"), &d.0.join("state"), &me, &peer, o).unwrap();
        let bytes = b"short tail";
        let mut m = manifest(bytes);
        m.basis = true;
        m.basis_size = fs::metadata(&basis).unwrap().len();
        m.basis_digest = hash(&fs::read(&basis).unwrap());
        apply(&mut store, &m, BEGIN, 0, &[]);
        let encoded = object::encode(bytes, Some(bytes), m.operation_id, false).unwrap();
        let raw = Request::encode(&m, DATA, 0, &encoded, bytes.len() as u32);
        {
            let plan = store.prepare(&raw).unwrap();
            (plan.commit)().unwrap();
        }
        apply(&mut store, &m, COMMIT, m.total, &[]);
        assert_eq!(fs::read(d.0.join("out")).unwrap(), bytes);
        assert_eq!(store.receipt().unwrap().encoded_size, encoded.len() as u64);
    }
    #[test]
    fn prepared_source_ids_are_stable_role_bound_and_detect_mutation() {
        let d = Temp::new();
        let (me, peer) = keys();
        let path = d.0.join("source");
        fs::write(&path, b"model weights").unwrap();
        let opts = || SendOptions {
            basis: None,
            operation_id: None,
            literal_only: false,
            timeout: Duration::from_secs(30),
            transfer_timeout: None,
        };
        let first = prepare_source(&path, &me, &peer, opts()).unwrap();
        let second = prepare_source(&path, &me, &peer, opts()).unwrap();
        assert_eq!(first.manifest.operation_id, second.manifest.operation_id);
        fs::write(&path, b"edited weights").unwrap();
        assert!(first.source.check().is_err());
    }
    #[test]
    fn committed_file_is_rehashed_for_status() {
        let d = Temp::new();
        let (me, peer) = keys();
        let output = d.0.join("model");
        let state = d.0.join("state");
        let m = manifest(b"good");
        let mut store = Store::open(&output, &state, &me, &peer, options()).unwrap();
        apply(&mut store, &m, BEGIN, 0, &[]);
        apply(&mut store, &m, DATA, 0, b"good");
        apply(&mut store, &m, COMMIT, m.total, &[]);
        fs::write(&output, b"evil").unwrap();
        let raw = Request::encode(&m, STATUS, 0, &[], 0);
        assert!(store.prepare(&raw).is_err());
    }
    #[test]
    fn committed_receipt_survives_fatal_transport_failure_only_after_affirmation() {
        let d = Temp::new();
        let (me, peer) = keys();
        let output = d.0.join("model");
        let state = d.0.join("state");
        let m = manifest(b"accepted");
        let mut store = Store::open(&output, &state, &me, &peer, options()).unwrap();
        apply(&mut store, &m, BEGIN, 0, &[]);
        apply(&mut store, &m, DATA, 0, b"accepted");
        apply(&mut store, &m, COMMIT, m.total, &[]);
        let disconnected =
            || io::Error::new(io::ErrorKind::ConnectionReset, "receipt carrier failed");
        let receipt = receive_error(&store, true, false, disconnected()).unwrap();
        assert_eq!(receipt.digest, m.digest);
        assert_eq!(fs::read(&output).unwrap(), b"accepted");
        // Merely opening a previously committed checkpoint does not affirm a
        // different request handled during this receiver invocation.
        assert!(receive_error(&store, false, false, disconnected()).is_err());
        // A later matching STATUS must revalidate the actual local contents.
        fs::write(&output, b"tampered").unwrap();
        let raw = Request::encode(&m, STATUS, 0, &[], 0);
        let failure = match store.prepare(&raw) {
            Err(e) => e,
            Ok(_) => panic!("modified committed contents must fail revalidation"),
        };
        assert!(receive_error(&store, true, true, failure).is_err());
    }

    #[test]
    fn begin_rechecks_destination_before_any_checkpoint_or_stage_write() {
        let d = Temp::new();
        let (me, peer) = keys();
        let output = d.0.join("model");
        let state = d.0.join("state");
        let m = manifest(b"incoming");
        let mut store = Store::open(&output, &state, &me, &peer, options()).unwrap();
        let raw = Request::encode(&m, BEGIN, 0, &[], 0);
        {
            let prepared = store.prepare(&raw).unwrap();
            fs::write(&output, b"already here").unwrap();
            assert_eq!(
                (prepared.commit)().unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
        }
        assert_eq!(fs::read(&output).unwrap(), b"already here");
        assert!(!state.join("checkpoint").exists());
        assert_eq!(fs::read_dir(&state).unwrap().count(), 1); // lock only
        assert!(store.checkpoint.is_none());
    }
}
