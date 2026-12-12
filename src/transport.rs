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

use crate::{
    carrier::{Carrier, DatagramIo, remaining},
    crypto::{self, Identity, Pin, Records},
    invalid,
    message::{
        ACK, CLOSE, DATA, FILE_CLOSE, FILE_RECEIPT, MAX_FILE_REQUEST, MAX_FILE_RESPONSE,
        MAX_MESSAGE, Message, RECEIPT, WINDOW, chunks,
    },
    random,
    wire::{self, Collector, Flight, Sid, Suite},
};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha384};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    fmt, io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub type MessageDigest = [u8; 32];
type Address = SocketAddr;
pub(crate) const WAITS: [u64; 6] = [1000, 2000, 4000, 4000, 4000, 4000];
pub(crate) const SESSION_WAITS: [u64; 6] = [400, 800, 1600, 3200, 4000, 4000];
const HANDSHAKE_SPACING: Duration = Duration::from_millis(1);
const HORIZON: Duration = Duration::from_secs(26);

fn timeout() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "peer did not authenticate or acknowledge in time",
    )
}

pub(crate) fn seconds() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| invalid("system clock before Unix epoch"))
}

#[cfg(test)]
pub(crate) fn cookie(key: &[u8], carrier: u8, sid: &Sid, addr: Address, stamp: u64) -> [u8; 40] {
    cookie_for_suite(key, carrier, sid, addr, stamp, Suite::Legacy)
}

pub(crate) fn cookie_for_suite(
    key: &[u8],
    carrier: u8,
    sid: &Sid,
    addr: Address,
    stamp: u64,
    suite: Suite,
) -> [u8; 40] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key");
    mac.update(&suite.domain(b"cookie\0"));
    if suite == Suite::Hybrid {
        mac.update(&wire::header_for_suite(wire::PROBE, sid, suite));
    }
    mac.update(&[carrier]);
    match addr.ip() {
        IpAddr::V4(ip) => mac.update(&ip.octets()),
        IpAddr::V6(ip) => mac.update(&ip.octets()),
    }
    mac.update(&addr.port().to_be_bytes());
    if suite == Suite::Legacy {
        mac.update(sid);
    }
    mac.update(&stamp.to_be_bytes());
    let mut out = [0; 40];
    out[..8].copy_from_slice(&stamp.to_be_bytes());
    out[8..].copy_from_slice(&mac.finalize().into_bytes());
    out
}

#[cfg(test)]
pub(crate) fn valid_cookie(
    key: &[u8],
    carrier: u8,
    sid: &Sid,
    addr: Address,
    proof: &[u8; 40],
    now: u64,
) -> bool {
    valid_cookie_for_suite(key, carrier, sid, addr, proof, now, Suite::Legacy)
}

pub(crate) fn valid_cookie_for_suite(
    key: &[u8],
    carrier: u8,
    sid: &Sid,
    addr: Address,
    proof: &[u8; 40],
    now: u64,
    suite: Suite,
) -> bool {
    let issued = u64::from_be_bytes(proof[..8].try_into().unwrap());
    now.checked_sub(issued).is_some_and(|age| age <= 30)
        && crypto::equal(
            proof,
            &cookie_for_suite(key, carrier, sid, addr, issued, suite),
        )
}

fn send_flight_fragment(
    socket: &dyn DatagramIo,
    addr: Address,
    packet: &[u8],
    end: Instant,
    index_in_flight: usize,
) -> io::Result<()> {
    if index_in_flight > 0 {
        std::thread::sleep(HANDSHAKE_SPACING.min(remaining(end)?));
    }
    remaining(end)?;
    socket.send(addr, packet, end)
}

fn send_flight(
    socket: &dyn DatagramIo,
    addr: Address,
    packets: &[Vec<u8>],
    end: Instant,
) -> io::Result<()> {
    for (index, packet) in packets.iter().enumerate() {
        send_flight_fragment(socket, addr, packet, end, index)?;
    }
    Ok(())
}

pub(crate) struct CachedFlight {
    packets: Vec<Vec<u8>>,
    cursor: usize,
    sent: usize,
    eligible: Instant,
}

impl CachedFlight {
    pub(crate) fn new(packets: Vec<Vec<u8>>) -> Self {
        Self {
            packets,
            cursor: 0,
            sent: 0,
            eligible: Instant::now(),
        }
    }
    pub(crate) fn contains(&self, packet: &[u8]) -> bool {
        self.packets.iter().any(|p| p == packet)
    }
    pub(crate) fn transmit(
        &mut self,
        socket: &dyn DatagramIo,
        addr: Address,
        end: Instant,
    ) -> io::Result<()> {
        let now = Instant::now();
        if self.sent < WAITS.len() && now >= self.eligible && now < end {
            self.eligible = now + Duration::from_millis(100);
            self.sent += 1;
            for index in 0..self.packets.len() {
                send_flight_fragment(socket, addr, &self.packets[self.cursor], end, index)?;
                self.cursor = (self.cursor + 1) % self.packets.len();
            }
        }
        Ok(())
    }
}

const SERVER_COLLECTOR: Duration = Duration::from_secs(24);

fn server_wake(
    fragments: &mut Option<(Collector, Instant)>,
    now: Instant,
    retry: Instant,
) -> Instant {
    if fragments.as_ref().is_some_and(|(_, expiry)| *expiry <= now) {
        *fragments = None;
    }
    fragments
        .as_ref()
        .map_or(retry, |(_, expiry)| retry.min(*expiry))
}

#[allow(clippy::too_many_arguments)]
fn exchange<T>(
    socket: &dyn DatagramIo,
    addr: Address,
    sid: &Sid,
    outgoing: &[Vec<u8>],
    end: Instant,
    expected_kind: u8,
    waits: [u64; 6],
    mut accept: impl FnMut(&[u8], &[u8]) -> io::Result<Option<T>>,
) -> io::Result<T> {
    let mut fragments: Option<(Collector, Instant)> = None;
    for wait in waits {
        remaining(end)?;
        send_flight(socket, addr, outgoing, end)?;
        let until = end.min(Instant::now() + Duration::from_millis(wait));
        loop {
            let wake = server_wake(&mut fragments, Instant::now(), until);
            let (source, data) = match socket.read_until(wake, end) {
                Err(e) if e.kind() == io::ErrorKind::TimedOut && wake < until => {
                    // The independent collector timer fired. Keep the current flight's retry schedule.
                    fragments = None;
                    continue;
                }
                Err(e) if e.kind() == io::ErrorKind::TimedOut => break,
                r => r?,
            };
            remaining(end)?;
            let Ok((kind, cid, body)) = wire::parse_for_suite(&data, socket.suite()) else {
                continue;
            };
            if addr != source || *sid != cid || kind != expected_kind || outgoing.contains(&data) {
                continue;
            }
            let result = if kind == wire::SERVER {
                if Flight::Server
                    .fragment_for_suite(body, socket.suite())
                    .is_err()
                {
                    continue;
                }
                // A dequeued packet may cross the read wake while this attempt is live.
                server_wake(&mut fragments, Instant::now(), until);
                let (collector, expires) = fragments.get_or_insert_with(|| {
                    (
                        Collector::with_suite(Flight::Server, socket.suite()),
                        end.min(Instant::now() + SERVER_COLLECTOR),
                    )
                });
                let Ok(Some(response)) = collector.add(body) else {
                    continue;
                };
                remaining(*expires)?;
                let result = accept(response, &data)?;
                remaining(*expires)?;
                fragments = None;
                result
            } else {
                accept(body, &data)?
            };
            if let Some(value) = result {
                remaining(end)?;
                return Ok(value);
            }
        }
    }
    Err(timeout())
}

#[derive(Default)]
pub(crate) struct ProofBudget {
    spent: usize,
    rejected: Vec<[u8; 48]>,
}

impl ProofBudget {
    fn verify<T>(
        &mut self,
        response: &[u8],
        check: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<Option<T>> {
        let digest: [u8; 48] = Sha384::digest(response).into();
        if self.rejected.contains(&digest) {
            return Ok(None);
        }
        if self.spent == 16 {
            return Err(io::Error::other("server proof verification limit"));
        }
        self.spent += 1;
        match check() {
            Ok(value) => Ok(Some(value)),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                self.rejected.push(digest);
                if self.spent == 16 {
                    Err(io::Error::other("server proof verification limit"))
                } else {
                    Ok(None)
                }
            }
            Err(e) => Err(e),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn handshake(
    socket: &dyn DatagramIo,
    carrier: u8,
    addr: Address,
    me: &Identity,
    peer: &Pin,
    service: &[u8; 32],
    budget: &mut ProofBudget,
    end: Instant,
    waits: [u64; 6],
) -> io::Result<(Sid, Records)> {
    let sid = random()?;
    let proof: [u8; 40] = exchange(
        socket,
        addr,
        &sid,
        &[wire::packet_for_suite(
            wire::PROBE,
            &sid,
            &[0; 40],
            socket.suite(),
        )],
        end,
        wire::RETRY,
        waits,
        |body, _| Ok(body.try_into().ok()),
    )?;
    let mut owner =
        crypto::ClientOffer::new_for_suite(sid, &proof, carrier, service, socket.suite())?;
    let offer = wire::flight_for_suite(wire::INIT, &sid, &proof, owner.hello(), socket.suite());
    let (auth, mut provisional) = exchange(
        socket,
        addr,
        &sid,
        &offer,
        end,
        wire::SERVER,
        waits,
        |response, _| budget.verify(response, || owner.authenticate(me, peer, response)),
    )?;
    let packets = wire::flight_for_suite(wire::AUTH, &sid, &[], &auth, socket.suite());
    let records = exchange(
        socket,
        addr,
        &sid,
        &packets,
        end,
        wire::RECORD,
        waits,
        |_, raw| provisional.confirm(raw),
    )?;
    Ok((sid, records))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendOutcome {
    NotSent,
    Unconfirmed,
}

#[derive(Debug)]
pub struct SendError {
    pub outcome: SendOutcome,
    pub message_id: Option<[u8; 16]>,
    pub digest: Option<MessageDigest>,
    cause: io::Error,
}

impl SendError {
    pub fn kind(&self) -> io::ErrorKind {
        self.cause.kind()
    }
}
impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let phase = match self.outcome {
            SendOutcome::NotSent => "not-sent",
            SendOutcome::Unconfirmed => "unconfirmed",
        };
        write!(f, "{phase}: {}", self.cause)
    }
}
impl std::error::Error for SendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}
impl From<io::Error> for SendError {
    fn from(cause: io::Error) -> Self {
        Self {
            outcome: SendOutcome::NotSent,
            message_id: None,
            digest: None,
            cause,
        }
    }
}
impl From<SendError> for io::Error {
    fn from(error: SendError) -> Self {
        io::Error::new(error.kind(), error)
    }
}

const SMSS: usize = 1200;
const MAX_CWND: f64 = (1024 * 1024) as f64;

struct Sent {
    wire: Arc<[u8]>,
    last: Instant,
    due: Option<Instant>,
    attempts: u8,
    serial: u64,
    charge: usize,
    bundled: bool,
    fast_episode: Option<usize>,
}

enum Slot {
    Pending(Sent),
    Saved(Option<u64>),
}

struct Window {
    count: usize,
    base: usize,
    grant: usize,
    entries: VecDeque<Slot>,
    outstanding: usize,
    // Selectively saved cells, counted by their physical transmission serial.
    evidence: BTreeMap<u64, usize>,
    // Live charged sends that can still earn a fast repair in this episode.
    candidates: BTreeSet<(u64, usize)>,
    repairs: BTreeSet<usize>,
    flight: usize,
    serial: u64,
    cwnd: f64,
    threshold: f64,
    recovery: Option<usize>,
    rescue: Option<usize>,
    rebuilding_after_timeout: bool,
    srtt: Option<f64>,
    latest_rtt: Option<f64>,
    min_rtt: Option<f64>,
    variation: f64,
    rto: Duration,
    tokens: f64,
    refilled: Instant,
    bundles: bool,
}

impl Window {
    fn new(count: usize, now: Instant) -> Self {
        Self {
            count,
            base: 0,
            grant: 1,
            entries: VecDeque::new(),
            outstanding: 0,
            evidence: BTreeMap::new(),
            candidates: BTreeSet::new(),
            repairs: BTreeSet::new(),
            flight: 0,
            serial: 0,
            cwnd: (10 * SMSS) as f64,
            threshold: MAX_CWND,
            recovery: None,
            rescue: None,
            rebuilding_after_timeout: false,
            srtt: None,
            latest_rtt: None,
            min_rtt: None,
            variation: 0.,
            rto: Duration::from_secs(1),
            tokens: SMSS as f64,
            refilled: now,
            bundles: true,
        }
    }
    fn next(&self) -> usize {
        self.base + self.entries.len()
    }
    fn available(&self) -> usize {
        self.grant
            .min(self.base + WINDOW)
            .saturating_sub(self.next())
    }
    fn rate(&self) -> f64 {
        self.cwnd / self.srtt.unwrap_or(0.1).max(0.001)
    }
    fn refill(&mut self, now: Instant) {
        self.tokens = (self.tokens + now.duration_since(self.refilled).as_secs_f64() * self.rate())
            .min((2 * SMSS) as f64);
        self.refilled = now;
    }
    fn fits(&self, n: usize) -> bool {
        self.flight + n <= self.cwnd as usize
    }
    fn paced_at(&self, bytes: usize, now: Instant) -> Instant {
        now + Duration::from_secs_f64(((bytes as f64 - self.tokens).max(0.)) / self.rate())
    }
    fn add_new(&mut self, wire: Arc<[u8]>, now: Instant) {
        self.outstanding += 1;
        self.entries.push_back(Slot::Pending(Sent {
            wire,
            last: now,
            due: None,
            attempts: 0,
            serial: 0,
            charge: 0,
            bundled: false,
            fast_episode: None,
        }));
    }
    fn cell(&self, index: usize) -> &Sent {
        let Slot::Pending(cell) = &self.entries[index - self.base] else {
            unreachable!()
        };
        cell
    }
    fn dispatch(&mut self, indices: &[usize], now: Instant) -> io::Result<()> {
        let bundled = indices.len() == 2;
        self.serial += 1;
        for &index in indices {
            let Slot::Pending(cell) = &mut self.entries[index - self.base] else {
                unreachable!()
            };
            if cell.attempts == 6 {
                return Err(timeout());
            }
            debug_assert_eq!(cell.charge, 0);
            cell.attempts += 1;
            cell.serial = self.serial;
            if cell.fast_episode.is_none() || cell.fast_episode != self.recovery {
                self.candidates.insert((cell.serial, index));
            }
            cell.last = now;
            cell.due = Some(now + self.rto);
            cell.bundled = bundled;
            cell.charge = cell.wire.len()
                + if bundled {
                    wire::BUNDLE_OVERHEAD / 2
                } else {
                    0
                };
            self.flight += cell.charge;
            self.tokens -= cell.charge as f64;
            self.repairs.remove(&index);
        }
        debug_assert!(self.flight <= self.cwnd as usize);
        debug_assert!(self.tokens >= 0.);
        Ok(())
    }
    fn declare_loss(&mut self, index: usize) {
        let Slot::Pending(cell) = &mut self.entries[index - self.base] else {
            unreachable!()
        };
        self.candidates.remove(&(cell.serial, index));
        self.flight -= std::mem::take(&mut cell.charge);
        self.repairs.insert(index);
    }
    fn enter_recovery(&mut self) {
        if self.recovery.is_none() {
            self.recovery = Some(self.next() - 1);
            self.threshold = (self.cwnd / 2.).max((2 * SMSS) as f64);
            self.cwnd = self.threshold;
        }
    }
    fn timer(&self) -> Option<Instant> {
        if self.entries.is_empty() {
            return None;
        }
        // A fast repair waiting for space retains its original deadline.
        // Explicitly expired timeout losses are already queued for repair.
        self.cell(self.base).due
    }
    fn on_timeout(&mut self) {
        if self.cell(self.base).bundled {
            self.bundles = false;
        }
        self.enter_recovery();
        self.rto = (self.rto * 2).min(Duration::from_secs(4));
        self.cwnd = SMSS as f64;
        self.rescue = Some(self.base);
        self.rebuilding_after_timeout = true;
        self.candidates.clear();
        // Retain all ciphertexts and their attempt counters. Only the oldest
        // gets a rescue transmission before its acknowledgement.
        for (offset, slot) in self.entries.iter_mut().enumerate() {
            if let Slot::Pending(cell) = slot {
                cell.charge = 0;
                cell.due = None;
                self.repairs.insert(self.base + offset);
            }
        }
        self.flight = 0;
    }
    fn loss_delay(&self) -> Duration {
        Duration::from_secs_f64(
            self.srtt.unwrap_or(0.1).max(self.latest_rtt.unwrap_or(0.))
                + (self.min_rtt.unwrap_or(0.1) / 4.).max(0.001),
        )
    }
    fn loss_timer(&self) -> Option<Instant> {
        if self.rescue.is_some() {
            return None;
        }
        let cutoff = *self.evidence.keys().rev().nth(2)?;
        self.candidates
            .iter()
            .take_while(|(serial, _)| *serial < cutoff)
            .map(|(_, index)| self.cell(*index).last + self.loss_delay())
            .min()
    }
    fn recovery_timer(&self) -> Option<Instant> {
        self.timer().into_iter().chain(self.loss_timer()).min()
    }
    fn fast_loss(&mut self, now: Instant) {
        if self.rescue.is_some() {
            return;
        }
        let Some(&cutoff) = self.evidence.keys().rev().nth(2) else {
            return;
        };
        let eligible: Vec<_> = self
            .candidates
            .iter()
            .take_while(|(serial, _)| *serial < cutoff)
            .filter_map(|(_, index)| {
                (now >= self.cell(*index).last + self.loss_delay()).then_some(*index)
            })
            .collect();
        for index in eligible {
            self.enter_recovery();
            let Slot::Pending(hole) = &mut self.entries[index - self.base] else {
                unreachable!()
            };
            hole.fast_episode = self.recovery;
            self.declare_loss(index);
        }
    }
    fn grow(&mut self, bytes: usize) {
        let slow = (self.threshold - self.cwnd).max(0.).min(bytes as f64);
        self.cwnd += slow;
        let avoidance = SMSS as f64 * (bytes as f64 - slow) / self.cwnd;
        self.cwnd = (self.cwnd + avoidance).min(MAX_CWND);
    }
    fn sample(&mut self, seconds: f64) {
        self.latest_rtt = Some(seconds);
        self.min_rtt = Some(self.min_rtt.map_or(seconds, |old| old.min(seconds)));
        if let Some(old) = self.srtt {
            self.variation = 0.75 * self.variation + 0.25 * (old - seconds).abs();
            self.srtt = Some(0.875 * old + 0.125 * seconds);
        } else {
            self.srtt = Some(seconds);
            self.variation = seconds / 2.;
        }
        self.rto = Duration::from_secs_f64(
            (self.srtt.unwrap() + (4. * self.variation).max(0.001)).clamp(0.2, 4.),
        );
    }
    fn acknowledge(
        &mut self,
        seq: u64,
        base: usize,
        limit: usize,
        mask: &[u8],
        now: Instant,
    ) -> io::Result<()> {
        let sent = self.next();
        if base >= self.count
            || base > sent
            || limit < base
            || limit > self.count.min(base + WINDOW)
            || mask.len() > WINDOW / 8
            || mask.last() == Some(&0)
            || mask.first().is_some_and(|b| b & 1 != 0)
            || seq == 0
            || seq != base as u64 + mask.iter().map(|b| u64::from(b.count_ones())).sum::<u64>()
        {
            return Err(invalid("invalid ACK snapshot or sequence"));
        }
        let mut fresh = Vec::new();
        for index in self.base..base {
            if matches!(self.entries[index - self.base], Slot::Pending(_)) {
                fresh.push(index);
            }
        }
        for (byte, &octet) in mask.iter().enumerate() {
            let mut bits = octet;
            while bits != 0 {
                let index = base + byte * 8 + bits.trailing_zeros() as usize;
                if index >= limit || index >= sent {
                    return Err(invalid("ACK names ungranted or unsent cell"));
                }
                if index >= self.base && matches!(self.entries[index - self.base], Slot::Pending(_))
                {
                    fresh.push(index);
                }
                bits &= bits - 1;
            }
        }
        if sent == self.count && fresh.len() == self.outstanding {
            return Err(invalid("ACK cannot complete a message"));
        }
        self.grant = self.grant.max(limit);
        if fresh.is_empty() {
            return Ok(());
        }
        self.refill(now);
        let first_proof = self.base == 0;
        let mut sample = None;
        let mut bytes = 0;
        self.outstanding -= fresh.len();
        for index in fresh {
            // An ACK for exact retransmitted ciphertext cannot identify which attempt arrived.
            let pending = self.cell(index);
            let serial = (pending.attempts == 1).then_some(pending.serial);
            let slot = &mut self.entries[index - self.base];
            let Slot::Pending(cell) = std::mem::replace(slot, Slot::Saved(serial)) else {
                unreachable!()
            };
            if let Some(serial) = serial {
                *self.evidence.entry(serial).or_default() += 1;
            }
            self.candidates.remove(&(cell.serial, index));
            self.repairs.remove(&index);
            if self.rescue == Some(index) && cell.charge != 0 {
                self.rescue = None;
            }
            bytes += cell.charge;
            if cell.attempts == 1 {
                sample = Some(now.duration_since(cell.last).as_secs_f64());
            }
        }
        self.flight -= bytes;
        while let Some(Slot::Saved(serial)) = self.entries.front() {
            if let Some(serial) = serial {
                let n = self.evidence.get_mut(serial).unwrap();
                *n -= 1;
                if *n == 0 {
                    self.evidence.remove(serial);
                }
            }
            self.entries.pop_front();
            self.base += 1;
        }
        if let Some(rtt) = sample {
            self.sample(rtt);
        }
        // A delayed pre-timeout ACK can satisfy the designated rescue before it
        // is dispatched. Transfer its single-send gate to the next remaining hole.
        if self.rescue.is_some_and(|i| i < self.base) {
            self.rescue = (!self.entries.is_empty()).then_some(self.base);
        }
        if first_proof && !self.rebuilding_after_timeout {
            self.cwnd = (10 * SMSS) as f64;
        } else if self.recovery.is_none() || self.rebuilding_after_timeout && self.rescue.is_none()
        {
            // RTO clears all earlier charges; only post-timeout sends can contribute bytes.
            self.grow(bytes);
        }
        if self.recovery.is_some_and(|end| self.base > end) {
            self.recovery = None;
            self.rebuilding_after_timeout = false;
            // Any repaired cells issued beyond the old frontier are eligible in the new episode.
            for (offset, slot) in self.entries.iter().enumerate() {
                if let Slot::Pending(cell) = slot
                    && cell.fast_episode.is_some()
                    && cell.charge > 0
                {
                    self.candidates.insert((cell.serial, self.base + offset));
                }
            }
        }
        self.fast_loss(now);
        Ok(())
    }
}

pub fn send(
    socket: &mut Carrier,
    addr: impl Into<SocketAddr>,
    me: &Identity,
    peer: &Pin,
    message: &[u8],
    end: Instant,
) -> Result<MessageDigest, SendError> {
    send_for_service(
        socket,
        addr,
        me,
        peer,
        message,
        crypto::DEFAULT_SERVICE,
        end,
    )
}

pub fn send_for_service(
    socket: &mut Carrier,
    addr: impl Into<SocketAddr>,
    me: &Identity,
    peer: &Pin,
    message: &[u8],
    service: &str,
    end: Instant,
) -> Result<MessageDigest, SendError> {
    if [
        crypto::OBJECT_SERVICE,
        crypto::FILE_SERVICE,
        crypto::SESSION_SERVICE,
    ]
    .contains(&service)
    {
        return Err(invalid("reserved service requires its protocol API").into());
    }
    let addr = addr.into();
    socket.check_peer(addr)?;
    send_on(socket, socket.id(), addr, me, peer, message, service, end)
}

pub(crate) fn send_object_payload(
    socket: &mut Carrier,
    addr: Address,
    me: &Identity,
    peer: &Pin,
    message: &[u8],
    end: Instant,
) -> Result<MessageDigest, SendError> {
    socket.check_peer(addr)?;
    send_on(
        socket,
        socket.id(),
        addr,
        me,
        peer,
        message,
        crypto::OBJECT_SERVICE,
        end,
    )
}

#[allow(clippy::too_many_arguments)]
fn send_on(
    socket: &dyn DatagramIo,
    carrier: u8,
    addr: Address,
    me: &Identity,
    peer: &Pin,
    message: &[u8],
    service: &str,
    end: Instant,
) -> Result<MessageDigest, SendError> {
    if message.len() > MAX_MESSAGE {
        return Err(invalid("message exceeds 65 MiB").into());
    }
    crypto::distinct(me, peer)?;
    let service = crypto::service_id(service)?;
    let id = random::<16>()?;
    let digest: MessageDigest = Sha256::digest(message).into();
    let mut outcome = SendOutcome::NotSent;
    let mut operation = || -> io::Result<()> {
        let mut budget = ProofBudget::default();
        let mut attempts = 0;
        let (sid, records) = loop {
            remaining(end)?;
            attempts += 1;
            match handshake(
                socket,
                carrier,
                addr,
                me,
                peer,
                &service,
                &mut budget,
                end,
                WAITS,
            ) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::ConnectionAborted
                    ) && attempts < 3
                        && budget.spent < 16 =>
                {
                    continue;
                }
                result => break result?,
            }
        };
        send_message(
            socket,
            Session { addr, sid, records },
            &id,
            &digest,
            message,
            &mut outcome,
            end,
        )
    };
    operation().map_err(|cause| SendError {
        outcome,
        message_id: Some(id),
        digest: Some(digest),
        cause,
    })?;
    Ok(digest)
}

#[derive(Default)]
struct Recent {
    order: VecDeque<u64>,
    images: HashMap<u64, Arc<[u8]>>,
}
impl Recent {
    fn keep(&mut self, image: impl Into<Arc<[u8]>>) {
        let image = image.into();
        let sequence = authenticated_sequence(&image);
        if self.order.len() == WINDOW {
            self.images.remove(&self.order.pop_front().unwrap());
        }
        self.order.push_back(sequence);
        self.images.insert(sequence, image);
    }
    fn contains(&self, raw: &[u8]) -> bool {
        raw.len() >= wire::HEADER + 8
            && self
                .images
                .get(&authenticated_sequence(raw))
                .is_some_and(|p| &**p == raw)
    }
}

pub(crate) fn authenticated_sequence(raw: &[u8]) -> u64 {
    u64::from_be_bytes(
        raw[wire::HEADER..wire::HEADER + 8]
            .try_into()
            .expect("authenticated record header"),
    )
}

fn send_message(
    socket: &dyn DatagramIo,
    session: Session,
    id: &[u8; 16],
    digest: &MessageDigest,
    message: &[u8],
    outcome: &mut SendOutcome,
    end: Instant,
) -> io::Result<()> {
    send_message_mode(socket, session, id, digest, message, outcome, end, false).map(|_| ())
}

#[allow(clippy::too_many_arguments)]
fn send_message_mode(
    socket: &dyn DatagramIo,
    mut session: Session,
    id: &[u8; 16],
    digest: &MessageDigest,
    message: &[u8],
    outcome: &mut SendOutcome,
    end: Instant,
    file_response: bool,
) -> io::Result<Option<Vec<u8>>> {
    let mut window = Window::new(chunks(message.len()), Instant::now());
    let total = (message.len() as u32).to_be_bytes();
    let receipt = [&[RECEIPT], id.as_slice(), &total, digest].concat();
    let mut outgoing = Recent::default();
    let mut writes = 0;
    let mut due_polls = 2;
    let mut passive = false;
    let wire_size = |index: usize| {
        (message.len() - index * wire::PIECE).min(wire::PIECE) + wire::MAX_CHILD - wire::PIECE
    };
    loop {
        remaining(end)?;
        let now = Instant::now();
        window.refill(now);
        let due = !passive && window.recovery_timer().is_some_and(|due| due <= now);
        if !due {
            due_polls = 2;
        }
        let mut polled = if due && due_polls > 0 {
            due_polls -= 1;
            let packet = socket.poll_read(end)?;
            remaining(end)?;
            if packet.is_none() {
                due_polls = 0;
            }
            packet
        } else {
            None
        };
        if polled.is_none() && !passive {
            if window.timer().is_some_and(|due| due <= now) {
                window.on_timeout();
            } else {
                window.fast_loss(now);
            }
        }
        if polled.is_none() && writes == 2 {
            writes = 0;
            polled = socket.poll_read(end)?;
        }
        let (addr, raw) = if let Some(packet) = polled {
            packet
        } else {
            let mut wake = if passive {
                end
            } else {
                end.min(window.recovery_timer().unwrap_or(end))
            };
            let repair = window
                .repairs
                .first()
                .copied()
                .filter(|i| window.rescue.is_none_or(|r| r == *i));
            let index = repair.unwrap_or_else(|| window.next());
            let new = repair.is_none()
                && window.repairs.is_empty()
                && window.rescue.is_none()
                && window.available() > 0;
            if file_response
                && window.next() == window.count
                && repair.is_some_and(|i| window.cell(i).attempts >= 6)
            {
                passive = true;
                wake = end;
            }
            if !passive && (repair.is_some() || new) {
                let single = if new {
                    wire_size(index)
                } else {
                    window.cell(index).wire.len()
                };
                let mut size = single;
                let mut bundled = false;
                if new && index != 0 && window.bundles && window.available() >= 2 {
                    let pair = single + wire_size(index + 1) + wire::BUNDLE_OVERHEAD;
                    if window.fits(pair) && window.tokens >= pair as f64 {
                        size = pair;
                        bundled = true;
                    }
                }
                if window.fits(size) {
                    if window.tokens >= size as f64 {
                        let pair = [index, index + 1];
                        let indices = &pair[..if bundled { 2 } else { 1 }];
                        if new {
                            for &i in indices {
                                let start = i * wire::PIECE;
                                let part =
                                    &message[start..(start + wire::PIECE).min(message.len())];
                                let packet: Arc<[u8]> = session
                                    .records
                                    .seal(
                                        &[
                                            &[DATA],
                                            id.as_slice(),
                                            &(start as u32).to_be_bytes(),
                                            &total,
                                            part,
                                        ]
                                        .concat(),
                                    )?
                                    .into();
                                outgoing.keep(Arc::clone(&packet));
                                window.add_new(packet, now);
                            }
                        }
                        remaining(end)?;
                        window.dispatch(indices, Instant::now())?;
                        let aggregate;
                        let wire = if bundled {
                            aggregate = wire::bundle_for_suite(
                                &session.sid,
                                &window.cell(index).wire,
                                &window.cell(index + 1).wire,
                                socket.suite(),
                            );
                            aggregate.as_slice()
                        } else {
                            window.cell(index).wire.as_ref()
                        };
                        *outcome = SendOutcome::Unconfirmed;
                        if let Err(e) = socket.send(session.addr, wire, end) {
                            if !bundled
                                || e.raw_os_error()
                                    != Some(rustix::io::Errno::MSGSIZE.raw_os_error())
                            {
                                return Err(e);
                            }
                            window.bundles = false;
                            for &i in indices {
                                window.declare_loss(i);
                            }
                        }
                        writes += 1;
                        continue;
                    }
                    wake = wake.min(window.paced_at(size, now));
                }
            }
            writes = 0;
            match socket.read_until(wake, end) {
                Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                result => result?,
            }
        };
        remaining(end)?;
        let Ok((wire::RECORD, sid, _)) = wire::parse_for_suite(&raw, socket.suite()) else {
            continue;
        };
        if addr != session.addr || sid != session.sid || outgoing.contains(&raw) {
            continue;
        }
        let Some(plain) = session.records.try_open(&raw)? else {
            continue;
        };
        remaining(end)?;
        let sequence = authenticated_sequence(&raw);
        if file_response && plain.first() == Some(&FILE_RECEIPT) {
            if plain.len() < 55
                || plain[1..17] != *id
                || plain[17..21] != total
                || plain[21..53] != *digest
            {
                return Err(invalid("invalid FILE_RECEIPT binding"));
            }
            let size = u16::from_be_bytes(plain[53..55].try_into().unwrap()) as usize;
            if size > MAX_FILE_RESPONSE
                || plain.len() != 55 + size
                || sequence != window.count as u64
                || window.next() != window.count
            {
                return Err(invalid("invalid FILE_RECEIPT length or sequence"));
            }
            let response = plain[55..].to_vec();
            let response_hash: MessageDigest = Sha256::digest(&response).into();
            if let Ok(close) = session
                .records
                .seal(&[&[FILE_CLOSE], id.as_slice(), digest, &response_hash].concat())
            {
                let _ = socket.send(addr, &close, end);
            }
            return Ok(Some(response));
        }
        if !file_response && crypto::equal(&receipt, &plain) {
            if sequence != window.count as u64 || window.next() != window.count {
                return Err(invalid("premature receipt or invalid receipt sequence"));
            }
            if let Ok(close) = session
                .records
                .seal(&[&[CLOSE], id.as_slice(), digest].concat())
            {
                let _ = socket.send(addr, &close, end);
            }
            return Ok(None);
        }
        if plain.len() < 25 || plain[0] != ACK || plain[1..17] != *id {
            return Err(invalid("authenticated invalid acknowledgment"));
        }
        window.acknowledge(
            sequence,
            u32::from_be_bytes(plain[17..21].try_into().unwrap()) as usize,
            u32::from_be_bytes(plain[21..25].try_into().unwrap()) as usize,
            &plain[25..],
            Instant::now(),
        )?;
    }
}

pub(crate) struct Session {
    pub(crate) addr: Address,
    pub(crate) sid: Sid,
    pub(crate) records: Records,
}
pub(crate) fn asynchronous_route_error(error: &io::Error) -> bool {
    use io::ErrorKind::*;
    matches!(
        error.kind(),
        HostUnreachable | NetworkUnreachable | ConnectionRefused | ConnectionReset
    )
}

fn respond_to_data(
    socket: &dyn DatagramIo,
    cached: &mut CachedFlight,
    addr: Address,
    end: Instant,
) -> io::Result<()> {
    match cached.transmit(socket, addr, end) {
        Err(e) if asynchronous_route_error(&e) => Ok(()),
        result => result,
    }
}

struct Reader {
    pending: Option<Vec<u8>>,
}
impl Reader {
    #[allow(clippy::too_many_arguments)]
    fn next(
        &mut self,
        socket: &dyn DatagramIo,
        session: &mut Session,
        requests: &Recent,
        echoes: &Recent,
        cached: &mut CachedFlight,
        message: Option<&Message>,
        end: Instant,
    ) -> io::Result<(Vec<u8>, Vec<u8>)> {
        loop {
            remaining(end)?;
            let (raw, bundled) = if let Some(inner) = self.pending.take() {
                (inner, true)
            } else {
                let (addr, raw) = match socket.read(end) {
                    Err(e) if asynchronous_route_error(&e) => continue,
                    result => result?,
                };
                remaining(end)?;
                let Ok((kind, sid, body)) = wire::parse_for_suite(&raw, socket.suite()) else {
                    continue;
                };
                if addr != session.addr || sid != session.sid {
                    continue;
                }
                match kind {
                    wire::RECORD => (raw, false),
                    wire::BUNDLE => {
                        let Ok([first, second]) =
                            wire::bundle_members_for_suite(&sid, body, socket.suite())
                        else {
                            continue;
                        };
                        self.pending = Some(second.to_vec());
                        (first.to_vec(), true)
                    }
                    _ => continue,
                }
            };
            if requests.contains(&raw) {
                respond_to_data(socket, cached, session.addr, end)?;
            } else if !(bundled && message.is_none() || echoes.contains(&raw))
                && let Some(plain) = session.records.open_if(&raw, |plain| {
                    !bundled
                        || message.is_some_and(|m| m.accepts(authenticated_sequence(&raw), plain))
                })?
            {
                remaining(end)?;
                return Ok((raw, plain));
            }
        }
    }
}

pub fn receive(
    socket: &mut Carrier,
    me: &Identity,
    peer: &Pin,
    deliver: impl FnOnce(&[u8]) -> io::Result<()>,
    end: Instant,
) -> io::Result<MessageDigest> {
    receive_for_service(socket, me, peer, deliver, crypto::DEFAULT_SERVICE, end)
}
pub fn receive_for_service(
    socket: &mut Carrier,
    me: &Identity,
    peer: &Pin,
    deliver: impl FnOnce(&[u8]) -> io::Result<()>,
    service: &str,
    end: Instant,
) -> io::Result<MessageDigest> {
    receive_for_service_with_credit(socket, me, peer, deliver, service, WINDOW, end)
}
pub fn receive_with_credit(
    socket: &mut Carrier,
    me: &Identity,
    peer: &Pin,
    deliver: impl FnOnce(&[u8]) -> io::Result<()>,
    credit: usize,
    end: Instant,
) -> io::Result<MessageDigest> {
    receive_for_service_with_credit(
        socket,
        me,
        peer,
        deliver,
        crypto::DEFAULT_SERVICE,
        credit,
        end,
    )
}
pub fn receive_for_service_with_credit(
    socket: &mut Carrier,
    me: &Identity,
    peer: &Pin,
    deliver: impl FnOnce(&[u8]) -> io::Result<()>,
    service: &str,
    credit: usize,
    end: Instant,
) -> io::Result<MessageDigest> {
    if [
        crypto::OBJECT_SERVICE,
        crypto::FILE_SERVICE,
        crypto::SESSION_SERVICE,
    ]
    .contains(&service)
    {
        return Err(invalid("reserved service requires its protocol API"));
    }
    receive_bound(socket, me, peer, deliver, service, credit, end)
}
pub(crate) fn receive_object_payload(
    socket: &mut Carrier,
    me: &Identity,
    peer: &Pin,
    deliver: impl FnOnce(&[u8]) -> io::Result<()>,
    credit: usize,
    end: Instant,
) -> io::Result<MessageDigest> {
    receive_bound(
        socket,
        me,
        peer,
        deliver,
        crypto::OBJECT_SERVICE,
        credit,
        end,
    )
}
fn receive_bound(
    socket: &mut Carrier,
    me: &Identity,
    peer: &Pin,
    deliver: impl FnOnce(&[u8]) -> io::Result<()>,
    service: &str,
    credit: usize,
    end: Instant,
) -> io::Result<MessageDigest> {
    if socket.local_addr()?.ip().is_unspecified() {
        return Err(invalid("receiver requires a concrete IP bind address"));
    }
    receive_on(socket, socket.id(), me, peer, deliver, service, credit, end)
}

fn accept_message(
    message: &Message,
    seal: impl FnOnce(&[u8]) -> io::Result<Vec<u8>>,
    deliver: impl FnOnce(&[u8]) -> io::Result<()>,
) -> io::Result<(MessageDigest, Vec<u8>, Vec<u8>)> {
    let digest: MessageDigest = Sha256::digest(message.bytes()).into();
    let id = message.id().as_slice();
    let size = (message.bytes().len() as u32).to_be_bytes();
    let receipt = seal(&[&[RECEIPT], id, &size, &digest].concat())?;
    let close = [&[CLOSE], id, &digest].concat();
    deliver(message.bytes())?;
    Ok((digest, receipt, close))
}

#[allow(clippy::too_many_arguments)]
fn receive_on(
    socket: &dyn DatagramIo,
    carrier: u8,
    me: &Identity,
    peer: &Pin,
    deliver: impl FnOnce(&[u8]) -> io::Result<()>,
    service: &str,
    credit: usize,
    end: Instant,
) -> io::Result<MessageDigest> {
    if !(1..=WINDOW).contains(&credit) {
        return Err(invalid("receiver credit outside 1..2048"));
    }
    crypto::distinct(me, peer)?;
    let service = crypto::service_id(service)?;
    let key = Zeroizing::new(random::<32>()?);
    let mut selected =
        crate::admission::admit(socket, carrier, me, peer, key.as_ref(), service, end)?;
    drop(key);
    selected.2.set_credit(credit)?;
    receive_selected(socket, selected, deliver, end)
}

fn receive_selected(
    socket: &dyn DatagramIo,
    selected: (Session, Vec<u8>, Message, bool),
    deliver: impl FnOnce(&[u8]) -> io::Result<()>,
    end: Instant,
) -> io::Result<MessageDigest> {
    let (mut session, mut request, mut message, mut complete) = selected;
    let mut requests = Recent::default();
    let mut reader = Reader { pending: None };
    let mut echoes = Recent::default();
    loop {
        requests.keep(request);
        if complete {
            let count = chunks(message.bytes().len()) as u64;
            let (digest, receipt, close) = accept_message(
                &message,
                |payload| {
                    let sealed = session.records.seal(payload)?;
                    remaining(end)?;
                    Ok(sealed)
                },
                deliver,
            )?;
            drop(message);
            let until = end.min(Instant::now() + HORIZON);
            echoes.keep(receipt.clone());
            let mut cached = CachedFlight::new(vec![receipt]);
            // The callback committed; all further network operations are best effort.
            if respond_to_data(socket, &mut cached, session.addr, until).is_ok() {
                let _ = reader
                    .next(
                        socket,
                        &mut session,
                        &requests,
                        &echoes,
                        &mut cached,
                        None,
                        until,
                    )
                    .and_then(|(raw, plain)| {
                        if authenticated_sequence(&raw) == count && crypto::equal(&plain, &close) {
                            Ok(())
                        } else {
                            Err(invalid("authenticated invalid CLOSE"))
                        }
                    });
            }
            return Ok(digest);
        }
        let idle = end.min(Instant::now() + Duration::from_secs(32));
        let reply = session.records.seal(&message.ack())?;
        echoes.keep(reply.clone());
        let mut cached = CachedFlight::new(vec![reply]);
        respond_to_data(socket, &mut cached, session.addr, idle)?;
        let (raw, plain) = reader.next(
            socket,
            &mut session,
            &requests,
            &echoes,
            &mut cached,
            Some(&message),
            idle,
        )?;
        complete = message.append(authenticated_sequence(&raw), &plain)?;
        request = raw;
    }
}

/// A response is sealed and validated before the one durability action runs.
pub struct PreparedReply<P> {
    pub response: Vec<u8>,
    pub commit: P,
}

pub fn send_file_request(
    socket: &mut Carrier,
    addr: Address,
    me: &Identity,
    peer: &Pin,
    message: &[u8],
    end: Instant,
) -> Result<Vec<u8>, SendError> {
    if message.len() > MAX_FILE_REQUEST {
        return Err(invalid("file request exceeds bounded envelope").into());
    }
    socket.check_peer(addr)?;
    crypto::distinct(me, peer)?;
    let service = crypto::service_id(crypto::FILE_SERVICE)?;
    let id = random::<16>()?;
    let digest: MessageDigest = Sha256::digest(message).into();
    let mut outcome = SendOutcome::NotSent;
    let mut operation = || -> io::Result<Vec<u8>> {
        let mut budget = ProofBudget::default();
        let mut attempts = 0;
        let (sid, records) = loop {
            remaining(end)?;
            attempts += 1;
            match handshake(
                socket,
                socket.id(),
                addr,
                me,
                peer,
                &service,
                &mut budget,
                end,
                WAITS,
            ) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::ConnectionAborted
                    ) && attempts < 3
                        && budget.spent < 16 =>
                {
                    continue;
                }
                result => break result?,
            }
        };
        send_message_mode(
            socket,
            Session { addr, sid, records },
            &id,
            &digest,
            message,
            &mut outcome,
            end,
            true,
        )?
        .ok_or_else(|| invalid("missing file response"))
    };
    operation().map_err(|cause| SendError {
        outcome,
        message_id: Some(id),
        digest: Some(digest),
        cause,
    })
}

struct FileRetired {
    session: Session,
    requests: Recent,
    cached: CachedFlight,
    close: Vec<u8>,
    count: u64,
    expires: Instant,
    next_retry: Instant,
}
impl FileRetired {
    fn transmit(&mut self, socket: &dyn DatagramIo, end: Instant) -> io::Result<()> {
        if Instant::now() >= self.expires {
            return Ok(());
        }
        let result = respond_to_data(
            socket,
            &mut self.cached,
            self.session.addr,
            end.min(self.expires),
        );
        self.next_retry = if self.cached.sent < WAITS.len() {
            Instant::now() + Duration::from_millis(WAITS[self.cached.sent.saturating_sub(1)])
        } else {
            self.expires
        };
        result
    }
    fn packet(
        &mut self,
        socket: &dyn DatagramIo,
        addr: Address,
        raw: &[u8],
        end: Instant,
    ) -> io::Result<(bool, bool)> {
        let Ok((kind, sid, _)) = wire::parse_for_suite(raw, socket.suite()) else {
            return Ok((false, false));
        };
        if addr != self.session.addr || sid != self.session.sid {
            return Ok((false, false));
        }
        if kind != wire::RECORD {
            return Ok((true, false));
        }
        if self.requests.contains(raw) {
            self.transmit(socket, end)?;
            return Ok((true, false));
        }
        if self.cached.contains(raw) {
            return Ok((true, false));
        }
        match self.session.records.try_open(raw) {
            Ok(Some(plain)) => Ok((
                true,
                authenticated_sequence(raw) == self.count && crypto::equal(&plain, &self.close),
            )),
            Ok(None) => Ok((true, false)),
            Err(_) => Ok((true, true)),
        }
    }
}

/// A serialized file listener keeps admission budgets and one retired receipt.
pub struct FileReceiver<'a> {
    socket: &'a dyn DatagramIo,
    listener: crate::admission::Listener<'a>,
    credit: usize,
    retired: Option<FileRetired>,
}
impl<'a> FileReceiver<'a> {
    pub fn new(
        socket: &'a mut Carrier,
        me: &'a Identity,
        peer: &'a Pin,
        credit: usize,
    ) -> io::Result<Self> {
        if !(1..=WINDOW).contains(&credit) {
            return Err(invalid("receiver credit outside 1..2048"));
        }
        if socket.local_addr()?.ip().is_unspecified() {
            return Err(invalid("receiver requires a concrete IP bind address"));
        }
        crypto::distinct(me, peer)?;
        let service = crypto::service_id(crypto::FILE_SERVICE)?;
        let listener = crate::admission::Listener::new(
            socket,
            socket.id(),
            me,
            peer,
            random::<32>()?.to_vec(),
            service,
            Instant::now(),
            MAX_FILE_REQUEST,
        );
        Ok(Self {
            socket,
            listener,
            credit,
            retired: None,
        })
    }
    /// Admission has its own idle horizon. Authenticated DATA0 starts a fresh
    /// bounded request phase, always capped by the caller's overall deadline.
    pub fn receive_request<P>(
        &mut self,
        prepare: impl FnOnce(&[u8]) -> io::Result<PreparedReply<P>>,
        phase_timeout: Duration,
        admission_end: Instant,
        hard_end: Option<Instant>,
        stop_on_close: bool,
    ) -> io::Result<Option<MessageDigest>>
    where
        P: FnOnce() -> io::Result<()>,
    {
        let admission_end = hard_end.map_or(admission_end, |e| e.min(admission_end));
        self.listener.end = admission_end;
        let selected = loop {
            let now = Instant::now();
            if self.retired.as_ref().is_some_and(|r| now >= r.expires) {
                self.retired = None;
                if stop_on_close {
                    return Ok(None);
                }
            }
            if now >= admission_end {
                return if stop_on_close {
                    Ok(None)
                } else {
                    Err(timeout())
                };
            }
            if let Some(retired) = &mut self.retired
                && now >= retired.next_retry
                && retired.cached.sent < WAITS.len()
            {
                retired.transmit(self.socket, admission_end)?;
            }
            self.listener.expire(now);
            let mut wake = self.listener.next_wake();
            if let Some(retired) = &self.retired {
                wake = wake.min(retired.expires).min(retired.next_retry);
            }
            let (addr, raw) = match self.socket.read_until(wake, admission_end) {
                Err(e) if e.kind() == io::ErrorKind::TimedOut || asynchronous_route_error(&e) => {
                    continue;
                }
                result => result?,
            };
            remaining(admission_end)?;
            if let Some(retired) = &mut self.retired {
                let (matched, closed) = retired.packet(self.socket, addr, &raw, admission_end)?;
                if closed {
                    self.retired = None;
                    if stop_on_close {
                        return Ok(None);
                    }
                }
                if matched {
                    continue;
                }
            }
            if let Some(selected) = self.listener.packet(addr, raw)? {
                // An unauthenticated new SID never evicts a durable receipt.
                self.retired = None;
                break selected;
            }
        };
        let phase_end = Instant::now()
            .checked_add(phase_timeout)
            .ok_or_else(|| invalid("file timeout overflow"))?;
        let end = hard_end.map_or(phase_end, |e| e.min(phase_end));
        let (mut session, mut request, mut message, mut complete) = selected;
        message.set_credit(self.credit)?;
        let mut requests = Recent::default();
        let mut reader = Reader { pending: None };
        let mut echoes = Recent::default();
        loop {
            requests.keep(request);
            if complete {
                break;
            }
            let idle = end.min(Instant::now() + Duration::from_secs(32));
            let reply = session.records.seal(&message.ack())?;
            echoes.keep(reply.clone());
            let mut cached = CachedFlight::new(vec![reply]);
            respond_to_data(self.socket, &mut cached, session.addr, idle)?;
            let (raw, plain) = reader.next(
                self.socket,
                &mut session,
                &requests,
                &echoes,
                &mut cached,
                Some(&message),
                idle,
            )?;
            complete = message.append(authenticated_sequence(&raw), &plain)?;
            request = raw;
        }
        let value = message.bytes();
        let digest: MessageDigest = Sha256::digest(value).into();
        let plan = prepare(value)?;
        if plan.response.len() > MAX_FILE_RESPONSE {
            return Err(invalid("file response exceeds 256 bytes"));
        }
        remaining(end)?;
        let plain = [
            &[FILE_RECEIPT],
            message.id().as_slice(),
            &(value.len() as u32).to_be_bytes(),
            &digest,
            &(plan.response.len() as u16).to_be_bytes(),
            &plan.response,
        ]
        .concat();
        let receipt = session.records.seal(&plain)?;
        remaining(end)?;
        (plan.commit)()?;
        let response_hash: MessageDigest = Sha256::digest(&plan.response).into();
        let close = [
            &[FILE_CLOSE],
            message.id().as_slice(),
            &digest,
            &response_hash,
        ]
        .concat();
        let count = chunks(value.len()) as u64;
        let expires = Instant::now() + HORIZON;
        let expires = hard_end.map_or(expires, |e| e.min(expires));
        let mut retired = FileRetired {
            session,
            requests,
            cached: CachedFlight::new(vec![receipt]),
            close,
            count,
            expires,
            next_retry: Instant::now(),
        };
        let _ = retired.transmit(self.socket, end);
        self.retired = Some(retired);
        Ok(Some(digest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::carrier::deadline;
    use ml_dsa::Keypair;
    use std::net::Ipv4Addr;

    fn issue(w: &mut Window, members: usize, now: Instant) {
        // A deterministic monotonic clock controls token refill in the caller.
        let start = w.next();
        for _ in 0..members {
            w.add_new(vec![0; wire::MAX_CHILD].into(), now);
        }
        let pair = [start, start + 1];
        w.dispatch(&pair[..members], now).unwrap();
    }
    #[test]
    fn physical_evidence_charge_pacing_and_one_fast_repair() {
        let t = Instant::now();
        let ms = |n| t + Duration::from_millis(n);
        let mut w = Window::new(30, t);
        assert_eq!(w.available(), 1);
        issue(&mut w, 1, t);
        assert_eq!((w.flight, w.available()), (472, 0));
        w.acknowledge(1, 1, 30, &[], ms(100)).unwrap();
        assert_eq!(w.cwnd, 12000.);
        assert_eq!(w.rto, Duration::from_millis(300));
        for (at, members) in [(110, 2), (120, 2), (130, 2), (140, 1)] {
            w.refill(ms(at));
            issue(&mut w, members, ms(at));
        }
        assert_eq!(w.flight, 3 * 972 + 472);
        let due = w.timer();
        // Cells 3,4,5,6 establish two later physical writes.
        w.acknowledge(5, 1, 30, &[0b111100], ms(150)).unwrap();
        assert!(w.repairs.is_empty());
        assert_eq!(w.timer(), due);
        assert_eq!(w.flight, 972 + 472);
        // Cell 7 is a third later physical write.
        w.acknowledge(6, 1, 30, &[0b1111100], ms(160)).unwrap();
        // Three witnesses alone do not prove loss before the reordering guard.
        assert!(w.repairs.is_empty());
        assert!(w.loss_timer().is_some());
        w.fast_loss(ms(250));
        assert_eq!(w.repairs, BTreeSet::from([1, 2]));
        assert_eq!(w.flight, 0);
        let threshold = w.threshold;
        let srtt = w.srtt;
        w.refill(ms(270));
        w.dispatch(&[1], ms(270)).unwrap();
        assert_eq!(w.flight, 472);
        assert_eq!(w.repairs.first(), Some(&2));
        assert!(w.fits(472) && w.tokens >= 472.);
        w.dispatch(&[2], ms(270)).unwrap();
        assert!(w.repairs.is_empty());
        let due = w.timer();
        w.acknowledge(6, 1, 20, &[0b1111100], ms(280)).unwrap();
        assert_eq!(
            (w.flight, w.threshold, w.timer(), w.grant),
            (944, threshold, due, 30)
        );
        assert!(w.repairs.is_empty());
        w.acknowledge(7, 2, 30, &[0b111110], ms(300)).unwrap();
        assert_eq!(w.srtt, srtt); // Karn excludes repaired cell 1.
        assert_eq!(w.threshold, threshold); // same recovery episode for cell 2
        w.refill(ms(3000));
        assert_eq!(w.tokens, 2400.);
        assert_eq!(w.cwnd, threshold);
    }
    #[test]
    fn oldest_hole_timeout_expires_charges_releases_one_repair_and_caps_attempts() {
        let t = Instant::now();
        let mut w = Window::new(12, t);
        issue(&mut w, 1, t);
        let at = t + Duration::from_millis(100);
        w.acknowledge(1, 1, 12, &[], at).unwrap();
        issue(&mut w, 2, at);
        let due = w.timer().unwrap();
        w.refill(due);
        w.on_timeout();
        assert_eq!(
            (w.flight, w.rescue, w.cwnd, w.bundles),
            (0, Some(1), 1200., false)
        );
        assert_eq!(w.timer(), None);
        for attempt in 2..=6 {
            let at = w.refilled;
            w.dispatch(&[1], at).unwrap();
            assert_eq!(w.cell(1).attempts, attempt);
            assert_eq!(w.flight, 472);
            assert_eq!(w.cell(2).attempts, 1);
            assert_eq!(w.rescue, Some(1));
            w.acknowledge(1, 1, 12, &[], at).unwrap();
            assert_eq!(w.rescue, Some(1));
            w.refill(w.timer().unwrap());
            w.on_timeout();
        }
        assert_eq!(w.rto, Duration::from_secs(4));
        assert_eq!(
            w.dispatch(&[1], w.refilled).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }
    #[test]
    fn rescue_ack_grows_charged_bytes_while_expired_and_duplicate_acks_cannot() {
        let t = Instant::now();
        let ms = |v| t + Duration::from_millis(v);
        let mut w = Window::new(30, t);
        issue(&mut w, 1, t);
        w.acknowledge(1, 1, 30, &[], ms(100)).unwrap();
        for i in 1..=5 {
            w.refill(ms(100 + i * 10));
            issue(&mut w, 2, ms(100 + i * 10));
        }
        w.refill(ms(500));
        w.on_timeout();
        let boundary = w.recovery;
        assert_eq!(w.flight, 0);
        w.dispatch(&[1], ms(500)).unwrap();
        // Delayed ACK for original cell 3. Its charge had already expired.
        w.acknowledge(2, 1, 30, &[4], ms(510)).unwrap();
        assert_eq!((w.cwnd, w.flight, w.rescue), (1200., 472, Some(1)));
        w.acknowledge(3, 2, 30, &[2], ms(520)).unwrap();
        assert_eq!(
            (w.cwnd, w.flight, w.rescue, w.recovery),
            (1672., 0, None, boundary)
        );
        w.acknowledge(3, 2, 30, &[2], ms(530)).unwrap();
        assert_eq!(w.cwnd, 1672.);
        // Another old ACK with no new charge, after the rescue gate opened.
        w.acknowledge(4, 2, 30, &[0b110], ms(540)).unwrap();
        assert_eq!(w.cwnd, 1672.);
        w.refill(ms(600));
        w.dispatch(&[2], ms(600)).unwrap();
        w.dispatch(&[5], ms(600)).unwrap();
        assert!(w.fits(472));
        w.dispatch(&[6], ms(600)).unwrap();
        assert!(!w.fits(472));
        // A crossing ACK caps slow start at ssthresh and applies avoidance to the remainder.
        w.threshold = 2400.;
        w.acknowledge(7, 7, 30, &[], ms(700)).unwrap();
        assert_eq!(w.cwnd, 2400. + 1200. * (1416. - 728.) / 2400.);
        assert_eq!((w.flight, w.recovery), (0, boundary));
    }

    #[test]
    fn uncharged_ack_before_rescue_dispatch_transfers_single_send_gate() {
        let t = Instant::now();
        let mut w = Window::new(10, t);
        issue(&mut w, 1, t);
        let later = t + Duration::from_millis(100);
        w.acknowledge(1, 1, 10, &[], later).unwrap();
        issue(&mut w, 2, later);
        w.refill(later + Duration::from_secs(1));
        w.on_timeout();
        w.acknowledge(2, 2, 10, &[], w.refilled).unwrap();
        assert_eq!((w.rescue, w.flight, w.cwnd), (Some(2), 0, 1200.));
        w.dispatch(&[2], w.refilled).unwrap();
        w.acknowledge(3, 3, 10, &[], w.refilled).unwrap();
        assert_eq!((w.rescue, w.flight, w.cwnd), (None, 0, 1672.));
    }

    #[test]
    fn canonical_credit_and_stale_ack_union_are_validated_before_mutation() {
        let t = Instant::now();
        let mut w = Window::new(2051, t);
        issue(&mut w, 1, t);
        w.acknowledge(1, 1, 3, &[], t).unwrap();
        assert_eq!(w.available(), 2);
        for bad in [&[0][..], &[1], &[2, 0], &[2], &[0xff; 257]] {
            assert!(w.acknowledge(2, 1, 3, bad, t).is_err());
        }
        for limit in [0, 2050, 2052] {
            assert!(w.acknowledge(1, 1, limit, &[], t).is_err());
        }
        w.acknowledge(1, 1, 2049, &[], t).unwrap();
        w.cwnd = MAX_CWND;
        for i in 1..=1024 {
            let now = t + Duration::from_micros(i * 10);
            w.refill(now);
            issue(&mut w, 2, now);
        }
        let t = w.refilled;
        assert_eq!(w.available(), 0);
        let mut full = [0xff; 256];
        full[0] = 0xfe;
        assert!(w.acknowledge(2048, 1, 2048, &full, t).is_err());
        w.acknowledge(2048, 1, 2049, &full, t).unwrap();
        assert_eq!((w.base, w.outstanding, w.available()), (1, 1, 0));
        w.acknowledge(1, 1, 2, &[], t).unwrap();
        assert_eq!((w.outstanding, w.grant), (1, 2049));
        let mut w = Window::new(5, t);
        for i in 0..5 {
            let now = t + Duration::from_millis(i * 10);
            w.refill(now);
            issue(&mut w, 1, now);
        }
        let t = w.refilled;
        w.acknowledge(2, 1, 5, &[8], t).unwrap();
        let before = (w.flight, w.grant, w.outstanding, w.timer());
        assert!(w.acknowledge(4, 4, 5, &[], t).is_err());
        assert_eq!((w.flight, w.grant, w.outstanding, w.timer()), before);
    }

    #[test]
    fn proof_limit_includes_valid_dispatches_and_deduplicates_rejections() {
        let mut budget = ProofBudget::default();
        assert_eq!(budget.verify(b"previous valid", || Ok(1)).unwrap(), Some(1));
        for i in 0..14 {
            assert!(
                budget
                    .verify::<()>(&[i], || Err(invalid("bad signature")))
                    .unwrap()
                    .is_none()
            );
            assert!(
                budget
                    .verify::<()>(&[i], || panic!("duplicate verification"))
                    .unwrap()
                    .is_none()
            );
        }
        assert_eq!(budget.spent, 15);
        assert_eq!(budget.verify(b"last", || Ok(2)).unwrap(), Some(2));
        assert!(budget.verify::<()>(b"extra", || panic!()).is_err());
        let mut budget = ProofBudget {
            spent: 15,
            ..Default::default()
        };
        assert!(
            budget
                .verify::<()>(b"last", || Err(invalid("bad signature")))
                .is_err()
        );
        let mut budget = ProofBudget::default();
        assert_eq!(
            budget
                .verify::<()>(b"local", || Err(io::Error::other("provider failed")))
                .unwrap_err()
                .to_string(),
            "provider failed"
        );
        assert!(budget.rejected.is_empty());
    }

    #[test]
    fn exhausted_proof_budget_survives_confirmation_timeout() {
        use std::cell::{Cell, RefCell};
        struct Responder<'a> {
            server: &'a Identity,
            client: Pin,
            addr: Address,
            pending: RefCell<VecDeque<Vec<u8>>>,
            collector: RefCell<Collector>,
            attempts: Cell<usize>,
            confirmations: Cell<usize>,
        }
        impl DatagramIo for Responder<'_> {
            fn read(&self, _: Instant) -> io::Result<(Address, Vec<u8>)> {
                self.pending
                    .borrow_mut()
                    .pop_front()
                    .map(|p| (self.addr, p))
                    .ok_or_else(timeout)
            }
            fn send(&self, _: Address, p: &[u8], _: Instant) -> io::Result<()> {
                let (kind, sid, body) = wire::parse(p)?;
                let mut pending = self.pending.borrow_mut();
                match kind {
                    wire::PROBE => {
                        self.attempts.set(self.attempts.get() + 1);
                        assert!(
                            self.attempts.get() <= 2,
                            "exhausted verification budget allowed a fresh attempt"
                        );
                        *self.collector.borrow_mut() = Collector::new(Flight::Init);
                        pending.push_back(wire::packet(wire::RETRY, &sid, &[5; 40]));
                    }
                    wire::INIT => {
                        if let Some(hello) = self.collector.borrow_mut().add(&body[40..])? {
                            let (response, _) = crypto::server_hello(
                                self.server,
                                &self.client,
                                sid,
                                &[5; 40],
                                1,
                                hello,
                            )?;
                            if self.attempts.get() == 2 {
                                for i in 1..=14 {
                                    let mut invalid = response.clone();
                                    *invalid.last_mut().unwrap() ^= i;
                                    pending.extend(wire::flight(wire::SERVER, &sid, &[], &invalid));
                                    pending.extend(wire::flight(wire::SERVER, &sid, &[], &invalid));
                                }
                            }
                            pending.extend(wire::flight(wire::SERVER, &sid, &[], &response));
                        }
                    }
                    wire::AUTH => {
                        self.confirmations.set(self.confirmations.get() + 1);
                        return Err(timeout());
                    }
                    _ => panic!("unexpected DATA"),
                }
                Ok(())
            }
        }
        let me = crypto::identity(&[41; 32]).unwrap();
        let server = crypto::identity(&[43; 32]).unwrap();
        let addr = Address::new(Ipv4Addr::LOCALHOST.into(), 17);
        let script = Responder {
            server: &server,
            client: me.verifying_key(),
            addr,
            pending: Default::default(),
            collector: RefCell::new(Collector::new(Flight::Init)),
            attempts: Cell::new(0),
            confirmations: Cell::new(0),
        };
        let err = send_on(
            &script,
            1,
            addr,
            &me,
            &server.verifying_key(),
            b"data",
            crypto::DEFAULT_SERVICE,
            deadline(3.).unwrap(),
        )
        .unwrap_err();
        assert_eq!(script.attempts.get(), 2);
        assert_eq!(script.confirmations.get(), 2);
        assert_eq!(err.outcome, SendOutcome::NotSent);
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn fresh_and_cached_handshake_fragments_are_spaced() {
        use std::cell::RefCell;
        struct Writes(RefCell<Vec<Instant>>);
        impl DatagramIo for Writes {
            fn read(&self, _: Instant) -> io::Result<(Address, Vec<u8>)> {
                unreachable!()
            }
            fn send(&self, _: Address, _: &[u8], _: Instant) -> io::Result<()> {
                self.0.borrow_mut().push(Instant::now());
                Ok(())
            }
        }
        let addr = Address::new(Ipv4Addr::LOCALHOST.into(), 1);
        let socket = Writes(RefCell::default());
        let packets = vec![vec![0], vec![1], vec![2]];
        let end = deadline(5.).unwrap();
        send_flight(&socket, addr, &packets, end).unwrap();
        CachedFlight::new(packets)
            .transmit(&socket, addr, end)
            .unwrap();
        let writes = socket.0.borrow();
        assert_eq!(writes.len(), 6);
        for flight in writes.as_chunks::<3>().0 {
            for pair in flight.windows(2) {
                assert!(pair[1].duration_since(pair[0]) >= HANDSHAKE_SPACING);
            }
        }
    }

    #[test]
    fn cached_flight_partial_writes_continue_at_failed_fragment_and_charge() {
        use std::cell::{Cell, RefCell};
        struct Writes {
            log: RefCell<Vec<u8>>,
            fail: Cell<bool>,
            failed_piece: u8,
        }
        impl DatagramIo for Writes {
            fn read(&self, _: Instant) -> io::Result<(Address, Vec<u8>)> {
                unreachable!()
            }
            fn send(&self, _: Address, p: &[u8], _: Instant) -> io::Result<()> {
                self.log.borrow_mut().push(p[0]);
                if p[0] == self.failed_piece && self.fail.replace(false) {
                    Err(timeout())
                } else {
                    Ok(())
                }
            }
        }
        let dest = Address::new(Ipv4Addr::LOCALHOST.into(), 1);
        for failed_piece in [0u8, 1, 2, 4] {
            let socket = Writes {
                failed_piece,
                log: Default::default(),
                fail: Cell::new(true),
            };
            let mut flight = CachedFlight::new((0..5).map(|i| vec![i]).collect());
            let end = deadline(1.).unwrap();
            assert!(flight.transmit(&socket, dest, end).is_err());
            assert_eq!(flight.cursor, failed_piece as usize);
            let start = flight.eligible;
            flight.transmit(&socket, dest, end).unwrap();
            assert_eq!(flight.eligible, start);
            assert_eq!(flight.sent, 1);
            for _ in 0..6 {
                flight.eligible = Instant::now();
                flight.transmit(&socket, dest, end).unwrap();
            }
            assert_eq!(flight.sent, 6);
            let log = socket.log.borrow();
            let first = usize::from(failed_piece) + 1;
            assert_eq!(log[..first], (0..=failed_piece).collect::<Vec<_>>());
            let cycle = (0..5).map(|i| (failed_piece + i) % 5).collect::<Vec<_>>();
            for round in log[first..].chunks(5) {
                assert_eq!(round, cycle);
            }
            assert_eq!(log.len(), first + 5 * 5);
        }
    }

    fn record_pair() -> (Session, Records) {
        let me = crypto::identity(&[21; 32]).unwrap();
        let them = crypto::identity(&[22; 32]).unwrap();
        let (cp, sp) = (me.verifying_key(), them.verifying_key());
        let sid = [3; 16];
        let proof = [4; 40];
        let mut offer = crypto::ClientOffer::new(sid, &proof, 1).unwrap();
        let (sh, mut owner) =
            crypto::server_hello(&them, &cp, sid, &proof, 1, offer.hello()).unwrap();
        let (auth, mut provisional) = offer.authenticate(&me, &sp, &sh).unwrap();
        let crypto::AuthCheck::Proof(p) = owner.check(&auth) else {
            panic!("bad fixture")
        };
        let (mut server, _) = owner.activate(p).unwrap();
        let established = server.seal(&[crate::message::ESTABLISHED]).unwrap();
        let client = provisional.confirm(&established).unwrap().unwrap();
        (
            Session {
                addr: Address::new(Ipv4Addr::LOCALHOST.into(), 1),
                sid,
                records: server,
            },
            client,
        )
    }

    #[test]
    fn final_hole_linger_accepts_recent_exact_data_and_ignores_altered_duplicate() {
        use std::cell::RefCell;
        struct Script {
            packets: RefCell<VecDeque<Vec<u8>>>,
            replies: RefCell<Vec<Vec<u8>>>,
            addr: Address,
        }
        impl DatagramIo for Script {
            fn read(&self, _: Instant) -> io::Result<(Address, Vec<u8>)> {
                let mut packets = self.packets.borrow_mut();
                if packets.len() == 2 {
                    std::thread::sleep(Duration::from_millis(105));
                }
                Ok((self.addr, packets.pop_front().expect("unexpected read")))
            }
            fn send(&self, _: Address, p: &[u8], _: Instant) -> io::Result<()> {
                self.replies.borrow_mut().push(p.to_vec());
                Ok(())
            }
        }
        let (mut server, mut client) = record_pair();
        let id = [5; 16];
        let data = vec![8; wire::PIECE * 2 + 3];
        let total = (data.len() as u32).to_be_bytes();
        let digest: MessageDigest = Sha256::digest(&data).into();
        let mut packets = data
            .chunks(wire::PIECE)
            .enumerate()
            .map(|(i, part)| {
                let offset = ((i * wire::PIECE) as u32).to_be_bytes();
                client
                    .seal(&[&[DATA], id.as_slice(), &offset, &total, part].concat())
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let (p2, p1, p0) = (
            packets.pop().unwrap(),
            packets.pop().unwrap(),
            packets.pop().unwrap(),
        );
        let close = client
            .seal(&[&[CLOSE], id.as_slice(), &digest].concat())
            .unwrap();
        let mut changed = p2.clone();
        *changed.last_mut().unwrap() ^= 1;
        let io = Script {
            addr: server.addr,
            packets: RefCell::new(VecDeque::from([p2.clone(), p1, changed, p2, close])),
            replies: Default::default(),
        };
        let mut message = Message::default();
        let done = message
            .append(0, &server.records.try_open(&p0).unwrap().unwrap())
            .unwrap();
        assert_eq!(
            receive_selected(
                &io,
                (server, p0, message, done),
                |bytes| {
                    assert_eq!(bytes, data);
                    assert_eq!(io.replies.borrow().len(), 2);
                    Ok(())
                },
                deadline(3.).unwrap()
            )
            .unwrap(),
            digest
        );
        let replies = io.replies.into_inner();
        assert_eq!(replies.len(), 4);
        assert_eq!(replies[2], replies[3]);
        assert_eq!(authenticated_sequence(&replies[2]), 3);
        for (i, expected) in [(0, &[][..]), (1, &[2][..])] {
            let ack = client.try_open(&replies[i]).unwrap().unwrap();
            assert_eq!(
                ack,
                [
                    &[ACK],
                    id.as_slice(),
                    &1u32.to_be_bytes(),
                    &3u32.to_be_bytes(),
                    expected
                ]
                .concat()
            );
        }
        assert_eq!(
            client.try_open(&replies[2]).unwrap().unwrap(),
            [&[RECEIPT], id.as_slice(), &total, &digest].concat()
        );
        assert!(io.packets.into_inner().is_empty());
    }

    #[test]
    fn bundle_members_authenticate_independently_and_controls_require_standalone() {
        use std::cell::RefCell;
        struct Script {
            packets: RefCell<VecDeque<Vec<u8>>>,
            replies: RefCell<Vec<Vec<u8>>>,
            addr: Address,
        }
        impl DatagramIo for Script {
            fn read(&self, _: Instant) -> io::Result<(Address, Vec<u8>)> {
                Ok((
                    self.addr,
                    self.packets
                        .borrow_mut()
                        .pop_front()
                        .expect("unexpected read"),
                ))
            }
            fn send(&self, _: Address, p: &[u8], _: Instant) -> io::Result<()> {
                self.replies.borrow_mut().push(p.to_vec());
                Ok(())
            }
        }
        let (mut server, mut client) = record_pair();
        let data = vec![21; wire::PIECE * 4];
        let id = [7; 16];
        let total = (data.len() as u32).to_be_bytes();
        let digest: MessageDigest = Sha256::digest(&data).into();
        let cells: Vec<_> = data
            .chunks(wire::PIECE)
            .enumerate()
            .map(|(i, bytes)| {
                client
                    .seal(
                        &[
                            &[DATA],
                            id.as_slice(),
                            &((i * wire::PIECE) as u32).to_be_bytes(),
                            &total,
                            bytes,
                        ]
                        .concat(),
                    )
                    .unwrap()
            })
            .collect();
        let mut changed = cells[2].clone();
        *changed.last_mut().unwrap() ^= 1;
        let close = client
            .seal(&[&[CLOSE], id.as_slice(), &digest].concat())
            .unwrap();
        let frames = [
            wire::bundle(&server.sid, &cells[1], &changed),
            wire::bundle(&server.sid, &changed, &cells[3]),
            wire::bundle(&server.sid, &cells[1], &close),
            cells[2].clone(),
            close,
        ];
        let io = Script {
            packets: RefCell::new(frames.into()),
            replies: Default::default(),
            addr: server.addr,
        };
        let mut m = Message::default();
        let complete = m
            .append(0, &server.records.try_open(&cells[0]).unwrap().unwrap())
            .unwrap();
        assert_eq!(
            receive_selected(
                &io,
                (server, cells[0].clone(), m, complete),
                |p| {
                    assert_eq!(p, data);
                    Ok(())
                },
                deadline(2.).unwrap()
            )
            .unwrap(),
            digest
        );
        assert!(io.packets.into_inner().is_empty());
        let replies = io.replies.into_inner();
        assert_eq!(
            replies
                .iter()
                .map(|r| authenticated_sequence(r))
                .collect::<Vec<_>>(),
            [1, 2, 3, 4]
        );
        assert_eq!(
            client.try_open(replies.last().unwrap()).unwrap().unwrap()[0],
            RECEIPT
        );
    }
    #[test]
    fn invalid_authenticated_bundle_cannot_retire_material_for_outstanding_cell() {
        use std::cell::RefCell;
        struct Script {
            packets: RefCell<VecDeque<Vec<u8>>>,
            replies: RefCell<Vec<Vec<u8>>>,
            addr: Address,
        }
        impl DatagramIo for Script {
            fn read(&self, _: Instant) -> io::Result<(Address, Vec<u8>)> {
                Ok((
                    self.addr,
                    self.packets
                        .borrow_mut()
                        .pop_front()
                        .expect("missing previous-epoch repair"),
                ))
            }
            fn send(&self, _: Address, p: &[u8], _: Instant) -> io::Result<()> {
                self.replies.borrow_mut().push(p.to_vec());
                Ok(())
            }
        }
        let (mut server, mut client) = record_pair();
        let id = [7; 16];
        let total = 4097 * wire::PIECE;
        let data = |i: usize| {
            [
                &[DATA],
                id.as_slice(),
                &((i * wire::PIECE) as u32).to_be_bytes(),
                &(total as u32).to_be_bytes(),
                &[i as u8; wire::PIECE],
            ]
            .concat()
        };
        let mut message = Message::default();
        let mut prior = Vec::new();
        for i in 0..4095 {
            prior = client.seal(&data(i)).unwrap();
            let received = server.records.try_open(&prior).unwrap().unwrap();
            assert!(!message.append(i as u64, &received).unwrap());
            if i < 4094 {
                server.records.seal(&message.ack()).unwrap();
            }
        }
        let missing = client.seal(&data(4095)).unwrap();
        let sibling = client.seal(&data(4096)).unwrap();
        let expected: Vec<u8> = (0..4097).flat_map(|i| [i as u8; wire::PIECE]).collect();
        let digest: MessageDigest = Sha256::digest(&expected).into();
        let close = client
            .seal(&[&[CLOSE], id.as_slice(), &digest].concat())
            .unwrap();
        for _ in 4098..6143 {
            client.seal(b"skip").unwrap();
        }
        // Valid tag at the previous-key retirement offset, but beyond message extent and credit.
        let invalid = client.seal(&data(6143)).unwrap();
        for _ in 6144..8192 {
            client.seal(b"skip").unwrap();
        }
        // A valid candidate-epoch tag for DATA whose encrypted offset disagrees with sequence 8192.
        let future = client.seal(&data(4095)).unwrap();
        let frames = [
            wire::bundle(&server.sid, &sibling, &invalid),
            wire::bundle(&server.sid, &invalid, &future),
            missing,
            close,
        ];
        let io = Script {
            packets: RefCell::new(frames.into()),
            replies: Default::default(),
            addr: server.addr,
        };
        assert_eq!(
            receive_selected(
                &io,
                (server, prior, message, false),
                |bytes| {
                    assert_eq!(bytes, expected);
                    Ok(())
                },
                deadline(3.).unwrap()
            )
            .unwrap(),
            digest
        );
        assert!(io.packets.into_inner().is_empty());
        let replies = io.replies.into_inner();
        assert_eq!(
            replies
                .iter()
                .map(|r| authenticated_sequence(r))
                .collect::<Vec<_>>(),
            [4095, 4096, 4097]
        );
        let ack = client.try_open(&replies[1]).unwrap().unwrap();
        assert_eq!(
            &ack[17..],
            &[
                4095u32.to_be_bytes().as_slice(),
                &4097u32.to_be_bytes(),
                &[2]
            ]
            .concat()
        );
        assert_eq!(client.try_open(&replies[2]).unwrap().unwrap()[0], RECEIPT);
    }

    #[test]
    fn bundle_emsgsize_and_black_hole_recover_with_identical_single_records() {
        use std::cell::{Cell, RefCell};
        struct Impaired<'a> {
            real: &'a Carrier,
            emsgsize: bool,
            bundles: Cell<usize>,
            failed: RefCell<BTreeMap<u64, Vec<u8>>>,
            repaired: RefCell<BTreeSet<u64>>,
        }
        impl DatagramIo for Impaired<'_> {
            fn read(&self, end: Instant) -> io::Result<(Address, Vec<u8>)> {
                self.real.read(end)
            }
            fn poll_read(&self, end: Instant) -> io::Result<Option<(Address, Vec<u8>)>> {
                self.real.poll_read(end)
            }
            fn send(&self, addr: Address, raw: &[u8], end: Instant) -> io::Result<()> {
                let (kind, sid, body) = wire::parse(raw)?;
                if kind == wire::BUNDLE {
                    let count = self.bundles.get() + 1;
                    self.bundles.set(count);
                    if count >= 2 {
                        assert!(self.repaired.borrow().is_empty() || !self.emsgsize);
                        for cell in wire::bundle_members(&sid, body)? {
                            self.failed
                                .borrow_mut()
                                .insert(authenticated_sequence(cell), cell.to_vec());
                        }
                        return if self.emsgsize {
                            Err(io::Error::from_raw_os_error(
                                rustix::io::Errno::MSGSIZE.raw_os_error(),
                            ))
                        } else {
                            Ok(())
                        };
                    }
                } else if kind == wire::RECORD {
                    let seq = authenticated_sequence(raw);
                    if let Some(original) = self.failed.borrow().get(&seq) {
                        assert_eq!(raw, original);
                        self.repaired.borrow_mut().insert(seq);
                    }
                }
                self.real.send(addr, raw, end)
            }
        }
        let local = Address::new(Ipv4Addr::LOCALHOST.into(), 0);
        let client = crypto::identity(&[31; 32]).unwrap();
        let server = crypto::identity(&[32; 32]).unwrap();
        let cp = client.verifying_key();
        let sp = server.verifying_key();
        let data = vec![13; wire::PIECE * 100];
        for emsgsize in [true, false] {
            let mut rx = Carrier::bind(local, None).unwrap();
            let tx = Carrier::bind(local, None).unwrap();
            let dest = rx.local_addr().unwrap();
            let io = Impaired {
                real: &tx,
                emsgsize,
                bundles: Cell::new(0),
                failed: Default::default(),
                repaired: Default::default(),
            };
            let end = deadline(10.).unwrap();
            std::thread::scope(|s| {
                let receiver = s.spawn(|| {
                    receive_with_credit(
                        &mut rx,
                        &server,
                        &cp,
                        |p| {
                            assert_eq!(p, data);
                            Ok(())
                        },
                        16,
                        end,
                    )
                });
                let digest = send_on(
                    &io,
                    1,
                    dest,
                    &client,
                    &sp,
                    &data,
                    crypto::DEFAULT_SERVICE,
                    end,
                )
                .unwrap();
                assert_eq!(receiver.join().unwrap().unwrap(), digest);
            });
            if emsgsize {
                assert_eq!(io.bundles.get(), 2);
            }
            assert!(!io.failed.borrow().is_empty());
            assert_eq!(
                io.failed.borrow().keys().copied().collect::<BTreeSet<_>>(),
                *io.repaired.borrow()
            );
        }
    }

    #[test]
    fn sender_rejects_authentic_premature_receipt_with_correct_sequence() {
        use std::cell::{Cell, RefCell};
        struct Early {
            receipt: RefCell<Option<Vec<u8>>>,
            addr: Address,
            writes: Cell<usize>,
        }
        impl DatagramIo for Early {
            fn read(&self, _: Instant) -> io::Result<(Address, Vec<u8>)> {
                Ok((self.addr, self.receipt.borrow_mut().take().unwrap()))
            }
            fn send(&self, _: Address, _: &[u8], _: Instant) -> io::Result<()> {
                self.writes.set(self.writes.get() + 1);
                Ok(())
            }
        }
        let (mut server, client) = record_pair();
        let data = vec![3; wire::PIECE + 1];
        let id = [4; 16];
        let digest: MessageDigest = Sha256::digest(&data).into();
        let total = (data.len() as u32).to_be_bytes();
        server.records.seal(b"withheld ack").unwrap();
        let receipt = server
            .records
            .seal(&[&[RECEIPT], id.as_slice(), &total, &digest].concat())
            .unwrap();
        let io = Early {
            addr: server.addr,
            receipt: RefCell::new(Some(receipt)),
            writes: Cell::new(0),
        };
        let mut phase = SendOutcome::NotSent;
        let e = send_message(
            &io,
            Session {
                records: client,
                ..server
            },
            &id,
            &digest,
            &data,
            &mut phase,
            deadline(1.).unwrap(),
        )
        .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert_eq!(io.writes.get(), 1);
        assert_eq!(phase, SendOutcome::Unconfirmed);
    }

    #[test]
    fn different_service_times_out_before_data_with_reconcilable_diagnostics() {
        let local = Address::new(Ipv4Addr::LOCALHOST.into(), 0);
        let mut rx = Carrier::bind(local, None).unwrap();
        let mut tx = Carrier::bind(local, None).unwrap();
        let dest = rx.local_addr().unwrap();
        let client = crypto::identity(&[11; 32]).unwrap();
        let server = crypto::identity(&[12; 32]).unwrap();
        let (cp, sp) = (client.verifying_key(), server.verifying_key());
        let end = deadline(0.4).unwrap();
        std::thread::scope(|scope| {
            let receiver = scope.spawn(|| {
                receive_for_service(
                    &mut rx,
                    &server,
                    &cp,
                    |_| panic!("wrong service"),
                    "inbox",
                    end,
                )
            });
            let send = send_for_service(&mut tx, dest, &client, &sp, b"pending", "outbox", end)
                .unwrap_err();
            assert_eq!(send.kind(), io::ErrorKind::TimedOut);
            assert_eq!(send.outcome, SendOutcome::NotSent);
            assert!(send.message_id.is_some());
            assert_eq!(send.digest, Some(Sha256::digest(b"pending").into()));
            let wrapped: io::Error = send.into();
            let typed = wrapped
                .get_ref()
                .unwrap()
                .downcast_ref::<SendError>()
                .unwrap();
            assert!(std::error::Error::source(typed).unwrap().is::<io::Error>());
            assert_eq!(
                receiver.join().unwrap().unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
        });
    }

    #[test]
    fn carrier_failure_before_first_data_syscall_is_unconfirmed() {
        struct Refused;
        impl DatagramIo for Refused {
            fn read(&self, _: Instant) -> io::Result<(Address, Vec<u8>)> {
                panic!("read after failed DATA")
            }
            fn send(&self, _: Address, _: &[u8], _: Instant) -> io::Result<()> {
                Err(io::Error::other("socket preparation failed"))
            }
        }
        let (server, client) = record_pair();
        let mut phase = SendOutcome::NotSent;
        let err = send_message(
            &Refused,
            Session {
                records: client,
                ..server
            },
            &[5; 16],
            &[0; 32],
            b"x",
            &mut phase,
            deadline(1.).unwrap(),
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "socket preparation failed");
        assert_eq!(phase, SendOutcome::Unconfirmed);
    }

    #[test]
    fn message_endpoints_reject_reserved_service_and_invalid_credit_before_io() {
        let local = Address::new(Ipv4Addr::LOCALHOST.into(), 0);
        let mut socket = Carrier::bind(local, None).unwrap();
        let dest = socket.local_addr().unwrap();
        let client = crypto::identity(&[8; 32]).unwrap();
        let peer = crypto::identity(&[9; 32]).unwrap().verifying_key();
        let end = deadline(1.).unwrap();
        for service in [
            crypto::OBJECT_SERVICE,
            crypto::FILE_SERVICE,
            crypto::SESSION_SERVICE,
        ] {
            let send = send_for_service(&mut socket, dest, &client, &peer, b"x", service, end)
                .unwrap_err();
            assert_eq!(send.outcome, SendOutcome::NotSent);
            assert_eq!(send.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                receive_for_service(&mut socket, &client, &peer, |_| panic!(), service, end)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        for invalid in [0, WINDOW + 1] {
            assert_eq!(
                receive_with_credit(&mut socket, &client, &peer, |_| panic!(), invalid, end)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn cookie_bound_to_source_and_expiry() {
        let addr = Address::new(Ipv4Addr::LOCALHOST.into(), 5000);
        let key = [9; 32];
        let sid = [4; 16];
        let p = cookie(&key, 1, &sid, addr, 20);
        assert!(valid_cookie(&key, 1, &sid, addr, &p, 50));
        assert!(!valid_cookie(&key, 2, &sid, addr, &p, 20));
        assert!(!valid_cookie(&key, 1, &sid, addr, &p, 19));
        assert!(!valid_cookie(&key, 1, &sid, addr, &p, 51));
        assert!(!valid_cookie(&key, 1, &[5; 16], addr, &p, 20));
        assert!(!valid_cookie(
            &key,
            1,
            &sid,
            Address::new(addr.ip(), 5001),
            &p,
            20
        ));
    }

    #[test]
    fn deadline_bounds_silent_peer_and_rejects_nonfinite_timeouts() {
        for t in [0., -0.1, f64::NAN, f64::INFINITY] {
            assert!(deadline(t).is_err());
        }
        let mut socket = Carrier::bind(Address::new(Ipv4Addr::LOCALHOST.into(), 0), None).unwrap();
        let sk = crypto::identity(&[7; 32]).unwrap();
        let peer = crypto::identity(&[8; 32]).unwrap().verifying_key();
        let start = Instant::now();
        let result = receive(
            &mut socket,
            &sk,
            &peer,
            |_| panic!("delivery before authentication"),
            deadline(0.025).unwrap(),
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn receipt_preparation_failure_prevents_delivery() {
        let mut message = Message::default();
        let p = [&[DATA][..], &[8; 16], &[0; 8]].concat();
        assert!(message.append(0, &p).unwrap());
        let e = accept_message(
            &message,
            |_| Err(io::Error::other("seal failure")),
            |_| panic!("callback before receipt seal"),
        )
        .unwrap_err();
        assert_eq!(e.to_string(), "seal failure");
    }

    #[test]
    fn pre_data_timeout_restarts_but_ambiguous_first_data_send_is_terminal() {
        use std::cell::{Cell, RefCell};
        struct Client<'a> {
            socket: &'a Carrier,
            ids: RefCell<Vec<Sid>>,
            data_calls: Cell<u32>,
        }
        impl DatagramIo for Client<'_> {
            fn read(&self, end: Instant) -> io::Result<(Address, Vec<u8>)> {
                self.socket.read(end)
            }
            fn send(&self, addr: Address, p: &[u8], end: Instant) -> io::Result<()> {
                let (kind, sid, _) = wire::parse(p)?;
                if kind == wire::PROBE {
                    let mut ids = self.ids.borrow_mut();
                    if ids.last() != Some(&sid) {
                        ids.push(sid);
                    }
                    if ids.len() == 1 {
                        return Err(timeout());
                    }
                }
                self.socket.send(addr, p, end)?;
                if kind == wire::RECORD {
                    self.data_calls.set(self.data_calls.get() + 1);
                    return Err(timeout());
                }
                Ok(())
            }
        }
        let local = Address::new(Ipv4Addr::LOCALHOST.into(), 0);
        let mut rx = Carrier::bind(local, None).unwrap();
        let tx = Carrier::bind(local, None).unwrap();
        let client = crypto::identity(&[8; 32]).unwrap();
        let server = crypto::identity(&[9; 32]).unwrap();
        let sp = server.verifying_key();
        let cp = client.verifying_key();
        let end = deadline(2.5).unwrap();
        let dest = rx.local_addr().unwrap();
        std::thread::scope(|s| {
            let listener = s.spawn(|| {
                receive(
                    &mut rx,
                    &server,
                    &cp,
                    |p| {
                        assert_eq!(p, b"once");
                        Ok(())
                    },
                    end,
                )
            });
            let socket = Client {
                socket: &tx,
                ids: Default::default(),
                data_calls: Cell::new(0),
            };
            let e = send_on(
                &socket,
                1,
                dest,
                &client,
                &sp,
                b"once",
                crypto::DEFAULT_SERVICE,
                end,
            )
            .unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::TimedOut);
            assert_eq!(e.outcome, SendOutcome::Unconfirmed);
            assert!(e.message_id.is_some() && e.digest.is_some());
            let ids = socket.ids.into_inner();
            assert_eq!(ids.len(), 2);
            assert_ne!(ids[0], ids[1]);
            assert_eq!(socket.data_calls.get(), 1);
            assert!(listener.join().unwrap().is_ok());
        });
    }

    #[test]
    fn wildcard_receiver_and_self_pin_rejected_before_io() {
        let me = crypto::identity(&[1; 32]).unwrap();
        let pin = crypto::identity(&[2; 32]).unwrap().verifying_key();
        let mut wildcard =
            Carrier::bind(Address::new(Ipv4Addr::UNSPECIFIED.into(), 0), None).unwrap();
        assert!(
            receive(
                &mut wildcard,
                &me,
                &pin,
                |_| panic!(),
                deadline(1.).unwrap()
            )
            .unwrap_err()
            .to_string()
            .contains("concrete")
        );
        let mut local = Carrier::bind(Address::new(Ipv4Addr::LOCALHOST.into(), 0), None).unwrap();
        assert!(
            receive(
                &mut local,
                &me,
                &me.verifying_key(),
                |_| panic!(),
                deadline(1.).unwrap()
            )
            .unwrap_err()
            .to_string()
            .contains("pins")
        );
    }

    #[test]
    fn delayed_route_errors_on_selected_ack_and_read_preserve_transfer() {
        use std::cell::Cell;
        struct Delayed<'a> {
            real: &'a Carrier,
            ack_failed: Cell<bool>,
            read_failed: Cell<bool>,
        }
        impl DatagramIo for Delayed<'_> {
            fn read(&self, end: Instant) -> io::Result<(Address, Vec<u8>)> {
                if self.ack_failed.get() && !self.read_failed.replace(true) {
                    return Err(io::ErrorKind::ConnectionRefused.into());
                }
                self.real.read(end)
            }
            fn send(&self, addr: Address, p: &[u8], end: Instant) -> io::Result<()> {
                let (kind, _, body) = wire::parse(p)?;
                if kind == wire::RECORD
                    && body[..8] == 1u64.to_be_bytes()
                    && !self.ack_failed.replace(true)
                {
                    return Err(io::ErrorKind::HostUnreachable.into());
                }
                self.real.send(addr, p, end)
            }
        }
        let local = Address::new(Ipv4Addr::LOCALHOST.into(), 0);
        let rx = Carrier::bind(local, None).unwrap();
        let mut tx = Carrier::bind(local, None).unwrap();
        let dest = rx.local_addr().unwrap();
        let client = crypto::identity(&[8; 32]).unwrap();
        let server = crypto::identity(&[9; 32]).unwrap();
        let sp = server.verifying_key();
        let cp = client.verifying_key();
        let end = deadline(5.).unwrap();
        let data = [4; wire::PIECE + 1];
        std::thread::scope(|s| {
            let receiver = s.spawn(|| {
                let fake = Delayed {
                    real: &rx,
                    ack_failed: Cell::new(false),
                    read_failed: Cell::new(false),
                };
                let digest = receive_on(
                    &fake,
                    1,
                    &server,
                    &cp,
                    |bytes| {
                        assert_eq!(bytes, data);
                        Ok(())
                    },
                    crypto::DEFAULT_SERVICE,
                    WINDOW,
                    end,
                )
                .unwrap();
                assert!(fake.ack_failed.get() && fake.read_failed.get());
                digest
            });
            assert_eq!(
                send(&mut tx, dest, &client, &sp, &data, end).unwrap(),
                receiver.join().unwrap()
            );
        });
    }

    #[test]
    fn server_collector_expires_between_retries_without_pinning_a_stale_piece() {
        assert_eq!(WAITS, [1000, 2000, 4000, 4000, 4000, 4000]);
        assert!(Duration::from_millis(WAITS.iter().sum()) < SERVER_COLLECTOR);
        assert_eq!(SERVER_COLLECTOR, Duration::from_secs(24));
        let now = Instant::now();
        let expiry = now + SERVER_COLLECTOR;
        let retry = expiry + Duration::from_secs(1);
        let mut old = Collector::new(Flight::Server);
        old.add(&vec![0; wire::PIECE + 1]).unwrap();
        let mut parts = Some((old, expiry));
        assert_eq!(server_wake(&mut parts, now, retry), expiry);
        assert!(parts.is_some());
        assert_eq!(server_wake(&mut parts, expiry, retry), retry);
        assert!(parts.is_none());
        let correct = vec![42; wire::SERVER_SIZE];
        let mut fragments = wire::flight(wire::SERVER, &[4; 16], &[], &correct);
        fragments.rotate_left(1);
        let (collector, _) = parts.get_or_insert_with(|| (Collector::new(Flight::Server), retry));
        for (index, p) in fragments.iter().enumerate() {
            let response = collector.add(wire::parse(p).unwrap().2).unwrap();
            assert_eq!(
                response,
                (index + 1 == fragments.len()).then_some(correct.as_slice())
            );
        }
    }

    #[test]
    fn receiver_acceptance_survives_receipt_send_deadline() {
        let local = Address::new(Ipv4Addr::LOCALHOST.into(), 0);
        let mut rx = Carrier::bind(local, None).unwrap();
        let mut tx = Carrier::bind(local, None).unwrap();
        let addr = rx.local_addr().unwrap();
        let client = crypto::identity(&[12; 32]).unwrap();
        let server = crypto::identity(&[13; 32]).unwrap();
        let cpin = crypto::pin(&crypto::public_key(&client)).unwrap();
        let spin = crypto::pin(&crypto::public_key(&server)).unwrap();
        let end = deadline(1.).unwrap();
        let value = b"accepted";
        std::thread::scope(|s| {
            let receiver = s.spawn(|| {
                receive(
                    &mut rx,
                    &server,
                    &cpin,
                    |bytes| {
                        assert_eq!(bytes, value);
                        std::thread::sleep(
                            end.saturating_duration_since(Instant::now())
                                + Duration::from_millis(2),
                        );
                        Ok(())
                    },
                    end,
                )
            });
            assert_eq!(
                send(
                    &mut tx,
                    addr,
                    &client,
                    &spin,
                    value,
                    end + Duration::from_millis(250)
                )
                .unwrap_err()
                .kind(),
                io::ErrorKind::TimedOut
            );
            assert_eq!(
                receiver.join().unwrap().unwrap().as_slice(),
                Sha256::digest(value).as_slice()
            );
        });
    }

    #[derive(Clone, Copy, PartialEq)]
    enum DeliveryFault {
        ReceiptSend,
        DelayedRoute,
        CloseRead,
        Callback,
    }

    fn exercise_delivery_fault(fault: DeliveryFault) {
        use std::{
            cell::{Cell, RefCell},
            sync::mpsc,
        };

        struct Receiver<'a> {
            carrier: &'a Carrier,
            fault: DeliveryFault,
            calls: Cell<usize>,
            receipt_attempts: Cell<usize>,
            first_receipt: RefCell<Option<Vec<u8>>>,
            peer_verified: mpsc::Receiver<()>,
        }
        impl DatagramIo for Receiver<'_> {
            fn send(&self, addr: Address, data: &[u8], end: Instant) -> io::Result<()> {
                if self.calls.get() != 0 {
                    self.receipt_attempts.set(self.receipt_attempts.get() + 1);
                    if self.fault == DeliveryFault::DelayedRoute {
                        let mut first = self.first_receipt.borrow_mut();
                        if let Some(original) = first.as_ref() {
                            assert_eq!(original, data);
                        } else {
                            *first = Some(data.to_vec());
                            return Err(io::ErrorKind::HostUnreachable.into());
                        }
                    }
                    if self.fault == DeliveryFault::ReceiptSend {
                        return Err(io::ErrorKind::NetworkDown.into());
                    }
                }
                self.carrier.send(addr, data, end)
            }
            fn read(&self, end: Instant) -> io::Result<(Address, Vec<u8>)> {
                if self.fault == DeliveryFault::CloseRead && self.receipt_attempts.get() != 0 {
                    self.peer_verified
                        .recv_timeout(Duration::from_secs(3))
                        .expect("peer verified the receipt");
                    return Err(io::ErrorKind::NetworkDown.into());
                }
                self.carrier.read(end)
            }
        }

        let local = Address::new(Ipv4Addr::LOCALHOST.into(), 0);
        let rx = Carrier::bind(local, None).unwrap();
        let mut tx = Carrier::bind(local, None).unwrap();
        let dest = rx.local_addr().unwrap();
        let client = crypto::identity(&[15; 32]).unwrap();
        let server = crypto::identity(&[16; 32]).unwrap();
        let cp = crypto::pin(&crypto::public_key(&client)).unwrap();
        let sp = crypto::pin(&crypto::public_key(&server)).unwrap();
        let end = deadline(1.5).unwrap();
        let value = b"accepted message";
        let digest: MessageDigest = Sha256::digest(value).into();
        let (verified, signal) = mpsc::channel();
        let listener = &rx;
        std::thread::scope(|scope| {
            let receiver = scope.spawn(move || {
                let io = Receiver {
                    carrier: listener,
                    fault,
                    calls: Cell::new(0),
                    receipt_attempts: Cell::new(0),
                    first_receipt: RefCell::new(None),
                    peer_verified: signal,
                };
                let accepted = receive_on(
                    &io,
                    1,
                    &server,
                    &cp,
                    |bytes| {
                        assert_eq!(bytes, value);
                        io.calls.set(io.calls.get() + 1);
                        if fault == DeliveryFault::Callback {
                            return Err(io::Error::other("application write failed"));
                        }
                        Ok(())
                    },
                    crypto::DEFAULT_SERVICE,
                    WINDOW,
                    end,
                );
                (accepted, io.calls.get(), io.receipt_attempts.get())
            });
            let sent = send(&mut tx, dest, &client, &sp, value, end);
            match fault {
                DeliveryFault::CloseRead => {
                    assert_eq!(sent.unwrap(), digest);
                    verified.send(()).unwrap();
                }
                DeliveryFault::DelayedRoute => assert_eq!(sent.unwrap(), digest),
                _ => assert_eq!(sent.unwrap_err().kind(), io::ErrorKind::TimedOut),
            }
            let (accepted, calls, receipts) = receiver.join().unwrap();
            assert_eq!(calls, 1);
            if fault == DeliveryFault::Callback {
                assert_eq!(
                    accepted.unwrap_err().to_string(),
                    "application write failed"
                );
                assert_eq!(receipts, 0);
            } else {
                assert_eq!(accepted.unwrap(), digest);
                assert_eq!(
                    receipts,
                    if fault == DeliveryFault::DelayedRoute {
                        2
                    } else {
                        1
                    }
                );
            }
        });
    }

    #[test]
    fn initial_receipt_route_error_recovers_with_exact_cached_receipt() {
        exercise_delivery_fault(DeliveryFault::DelayedRoute);
    }

    #[test]
    fn acceptance_after_receipt_send_error() {
        exercise_delivery_fault(DeliveryFault::ReceiptSend);
    }

    #[test]
    fn acceptance_after_verified_receipt_and_close_read_error() {
        exercise_delivery_fault(DeliveryFault::CloseRead);
    }

    #[test]
    fn failed_callback_propagates_without_a_receipt() {
        exercise_delivery_fault(DeliveryFault::Callback);
    }

    #[test]
    fn retries_reuse_ciphertext_and_deliver_once() {
        use std::net::UdpSocket;

        let local = Address::new(Ipv4Addr::LOCALHOST.into(), 0);
        let mut rx = Carrier::bind(local, None).unwrap();
        let mut tx = Carrier::bind(local, None).unwrap();
        let relay = UdpSocket::bind(local).unwrap();
        let server_addr = rx.local_addr().unwrap();
        let client_addr = tx.local_addr().unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let client = crypto::identity(&[7; 32]).unwrap();
        let server = crypto::identity(&[8; 32]).unwrap();
        let cpin = crypto::pin(&crypto::public_key(&client)).unwrap();
        let spin = crypto::pin(&crypto::public_key(&server)).unwrap();
        let end = deadline(6.).unwrap();
        let payload = b"final chunk";
        std::thread::scope(|scope| {
            let proxy = scope.spawn(|| {
                let mut dropped_fragment = false;
                let mut first_receipt = None;
                let mut verified_retry = false;
                loop {
                    relay
                        .set_read_timeout(Some(remaining(end).unwrap()))
                        .unwrap();
                    let mut buf = [0u8; wire::MAX + 1];
                    let (len, src) = relay.recv_from(&mut buf).unwrap();
                    let data = &buf[..len];
                    let (kind, _, body) = wire::parse(data).unwrap();
                    if src == server_addr
                        && kind == wire::SERVER
                        && body[0] == 2
                        && !dropped_fragment
                    {
                        dropped_fragment = true;
                        continue;
                    }
                    let number = (kind == wire::RECORD)
                        .then(|| u64::from_be_bytes(body[..8].try_into().unwrap()));
                    if src == server_addr && number == Some(1) {
                        match &first_receipt {
                            None => {
                                first_receipt = Some(data.to_vec());
                                continue;
                            }
                            Some(previous) => {
                                assert_eq!(data, previous);
                                verified_retry = true;
                            }
                        }
                    }
                    let dest = if src == client_addr {
                        server_addr
                    } else {
                        client_addr
                    };
                    relay.send_to(data, dest).unwrap();
                    if src == client_addr && number == Some(1) {
                        assert!(dropped_fragment && verified_retry);
                        break;
                    }
                }
            });
            let receiver = scope.spawn(|| {
                receive(
                    &mut rx,
                    &server,
                    &cpin,
                    |data| {
                        assert_eq!(data, payload);
                        Ok(())
                    },
                    end,
                )
            });
            let digest = send(&mut tx, relay_addr, &client, &spin, payload, end).unwrap();
            assert_eq!(digest, receiver.join().unwrap().unwrap());
            proxy.join().unwrap();
        });
    }

    #[test]
    fn file_requests_keep_admission_and_commit_once_each() {
        let local = Address::new(Ipv4Addr::LOCALHOST.into(), 0);
        let mut rx = Carrier::bind(local, None).unwrap();
        let mut tx = Carrier::bind(local, None).unwrap();
        let addr = rx.local_addr().unwrap();
        let client = crypto::identity(&[61; 32]).unwrap();
        let server = crypto::identity(&[62; 32]).unwrap();
        let cp = client.verifying_key();
        let sp = server.verifying_key();
        let end = deadline(5.).unwrap();
        let requests = [vec![7; 4097], b"next".to_vec()];
        std::thread::scope(|scope| {
            let receive = scope.spawn(|| {
                let mut receiver = FileReceiver::new(&mut rx, &server, &cp, WINDOW).unwrap();
                let mut commits = 0;
                for expected in &requests {
                    let digest = receiver
                        .receive_request(
                            |bytes| {
                                assert_eq!(bytes, expected);
                                Ok(PreparedReply {
                                    response: b"durable".to_vec(),
                                    commit: || {
                                        commits += 1;
                                        Ok(())
                                    },
                                })
                            },
                            Duration::from_secs(5),
                            end,
                            Some(end),
                            false,
                        )
                        .unwrap();
                    assert_eq!(digest, Some(Sha256::digest(expected).into()));
                }
                type EmptyPlan = PreparedReply<fn() -> io::Result<()>>;
                let result = receiver
                    .receive_request(
                        |_| -> io::Result<EmptyPlan> { panic!("unexpected request") },
                        Duration::from_secs(1),
                        end,
                        Some(end),
                        true,
                    )
                    .unwrap();
                assert_eq!(result, None);
                assert_eq!(commits, 2);
            });
            for request in &requests {
                assert_eq!(
                    send_file_request(&mut tx, addr, &client, &sp, request, end).unwrap(),
                    b"durable"
                );
            }
            receive.join().unwrap();
        });
    }

    #[test]
    fn file_reply_validation_precedes_durable_callback() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let committed = AtomicBool::new(false);
        let local = Address::new(Ipv4Addr::LOCALHOST.into(), 0);
        let mut rx = Carrier::bind(local, None).unwrap();
        let mut tx = Carrier::bind(local, None).unwrap();
        let addr = rx.local_addr().unwrap();
        let client = crypto::identity(&[63; 32]).unwrap();
        let server = crypto::identity(&[64; 32]).unwrap();
        let cp = client.verifying_key();
        let sp = server.verifying_key();
        let end = deadline(0.5).unwrap();
        std::thread::scope(|scope| {
            let receive = scope.spawn(|| {
                let mut receiver = FileReceiver::new(&mut rx, &server, &cp, WINDOW).unwrap();
                let result = receiver.receive_request(
                    |_| {
                        Ok(PreparedReply {
                            response: vec![0; MAX_FILE_RESPONSE + 1],
                            commit: || {
                                committed.store(true, Ordering::SeqCst);
                                Ok(())
                            },
                        })
                    },
                    Duration::from_secs(1),
                    end,
                    Some(end),
                    false,
                );
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
            });
            assert_eq!(
                send_file_request(&mut tx, addr, &client, &sp, b"request", end)
                    .unwrap_err()
                    .outcome,
                SendOutcome::Unconfirmed
            );
            receive.join().unwrap();
        });
        assert!(!committed.load(Ordering::SeqCst));
    }

    #[test]
    fn reordered_hole_before_guard_does_not_reduce_congestion_window() {
        let now = Instant::now();
        let ms = |n| now + Duration::from_millis(n);
        let mut window = Window::new(20, now);
        issue(&mut window, 1, now);
        window.acknowledge(1, 1, 20, &[], ms(100)).unwrap();
        window.refill(ms(200));
        for _ in 1..5 {
            issue(&mut window, 1, ms(200));
        }
        window.acknowledge(4, 1, 20, &[0b1110], ms(250)).unwrap();
        let cwnd = window.cwnd;
        assert!(window.loss_timer().unwrap() > ms(250));
        assert!(window.repairs.is_empty());
        window.acknowledge(5, 5, 20, &[], ms(280)).unwrap();
        assert!(window.loss_timer().is_none());
        assert!(window.repairs.is_empty());
        assert!(window.cwnd >= cwnd);
        assert!(window.recovery.is_none());
    }

    #[test]
    fn live_udp_delivery_and_empty_message() {
        for payload in [Vec::new(), (0..4097).map(|n| n as u8).collect()] {
            let local = Address::new(Ipv4Addr::LOCALHOST.into(), 0);
            let mut rx = Carrier::bind(local, None).unwrap();
            let mut tx = Carrier::bind(local, None).unwrap();
            let dest = rx.local_addr().unwrap();
            let client = crypto::identity(&[3; 32]).unwrap();
            let server = crypto::identity(&[4; 32]).unwrap();
            let cpin = crypto::pin(&crypto::public_key(&client)).unwrap();
            let spin = crypto::pin(&crypto::public_key(&server)).unwrap();
            let end = deadline(8.).unwrap();
            std::thread::scope(|s| {
                let receiver = s.spawn(|| {
                    receive(
                        &mut rx,
                        &server,
                        &cpin,
                        |bytes| {
                            assert_eq!(bytes, payload);
                            Ok(())
                        },
                        end,
                    )
                });
                let digest = send(&mut tx, dest, &client, &spin, &payload, end).unwrap();
                assert_eq!(receiver.join().unwrap().unwrap(), digest);
                assert_eq!(digest.as_slice(), Sha256::digest(&payload).as_slice());
            });
        }
    }
}
