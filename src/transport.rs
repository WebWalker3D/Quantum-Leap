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
    message::{ACK, CLOSE, DATA, MAX_MESSAGE, Message, RECEIPT, WINDOW, chunks},
    random,
    wire::{self, Collector, Flight, Sid},
};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha384};
use std::{
    collections::VecDeque,
    fmt, io,
    net::SocketAddrV4,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub type MessageDigest = [u8; 32];
type Address = SocketAddrV4;
const WAITS: [u64; 6] = [1000, 2000, 4000, 4000, 4000, 4000];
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

pub(crate) fn cookie(key: &[u8], carrier: u8, sid: &Sid, addr: Address, stamp: u64) -> [u8; 40] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key");
    for part in [
        b"QLP3/cookie\0".as_slice(),
        &[carrier],
        &addr.ip().octets(),
        &addr.port().to_be_bytes(),
        sid,
        &stamp.to_be_bytes(),
    ] {
        mac.update(part);
    }
    let mut out = [0; 40];
    out[..8].copy_from_slice(&stamp.to_be_bytes());
    out[8..].copy_from_slice(&mac.finalize().into_bytes());
    out
}

pub(crate) fn valid_cookie(
    key: &[u8],
    carrier: u8,
    sid: &Sid,
    addr: Address,
    proof: &[u8; 40],
    now: u64,
) -> bool {
    let issued = u64::from_be_bytes(proof[..8].try_into().unwrap());
    now.checked_sub(issued).is_some_and(|age| age <= 30)
        && crypto::equal(proof, &cookie(key, carrier, sid, addr, issued))
}

fn send_flight(
    socket: &dyn DatagramIo,
    addr: Address,
    packets: &[Vec<u8>],
    end: Instant,
) -> io::Result<()> {
    for packet in packets {
        socket.send(addr, packet, end)?;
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
            for _ in 0..self.packets.len() {
                remaining(end)?;
                socket.send(addr, &self.packets[self.cursor], end)?;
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

fn exchange<T>(
    socket: &dyn DatagramIo,
    addr: Address,
    sid: &Sid,
    outgoing: &[Vec<u8>],
    end: Instant,
    expected_kind: u8,
    mut accept: impl FnMut(&[u8], &[u8]) -> io::Result<Option<T>>,
) -> io::Result<T> {
    let mut fragments: Option<(Collector, Instant)> = None;
    for wait in WAITS {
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
            let Ok((kind, cid, body)) = wire::parse(&data) else {
                continue;
            };
            if addr != source || *sid != cid || kind != expected_kind || outgoing.contains(&data) {
                continue;
            }
            let result = if kind == wire::SERVER {
                if Flight::Server.fragment(body).is_err() {
                    continue;
                }
                // A dequeued packet may cross the read wake while this attempt is live.
                server_wake(&mut fragments, Instant::now(), until);
                let (collector, expires) = fragments.get_or_insert_with(|| {
                    (
                        Collector::new(Flight::Server),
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
struct ProofBudget {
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
fn handshake(
    socket: &dyn DatagramIo,
    carrier: u8,
    addr: Address,
    me: &Identity,
    peer: &Pin,
    service: &[u8; 32],
    budget: &mut ProofBudget,
    end: Instant,
) -> io::Result<(Sid, Records)> {
    let sid = random()?;
    let proof: [u8; 40] = exchange(
        socket,
        addr,
        &sid,
        &[wire::packet(wire::PROBE, &sid, &[0; 40])],
        end,
        wire::RETRY,
        |body, _| Ok(body.try_into().ok()),
    )?;
    let mut owner = crypto::ClientOffer::new_for_service(sid, &proof, carrier, service)?;
    let offer = wire::flight(wire::INIT, &sid, &proof, owner.hello());
    let (auth, mut provisional) = exchange(
        socket,
        addr,
        &sid,
        &offer,
        end,
        wire::SERVER,
        |response, _| budget.verify(response, || owner.authenticate(me, peer, response)),
    )?;
    let packets = wire::flight(wire::AUTH, &sid, &[], &auth);
    let records = exchange(socket, addr, &sid, &packets, end, wire::RECORD, |_, raw| {
        provisional.confirm(raw)
    })?;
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

struct Sent {
    wire: Vec<u8>,
    first: Instant,
    attempts: usize,
}

struct Window {
    count: usize,
    // The deque starts at the earliest unacknowledged position. None is a selective ACK.
    base: usize,
    entries: VecDeque<Option<Sent>>,
    cwnd: f64,
    threshold: f64,
    recovery: Option<usize>,
    srtt: Option<f64>,
    variation: f64,
    rto: Duration,
    timer: Option<Instant>,
    last_write: Option<Instant>,
}

impl Window {
    fn new(count: usize) -> Self {
        Self {
            count,
            base: 0,
            entries: VecDeque::new(),
            cwnd: 1.,
            threshold: WINDOW as f64,
            recovery: None,
            srtt: None,
            variation: 0.,
            rto: Duration::from_secs(1),
            timer: None,
            last_write: None,
        }
    }

    fn next(&self) -> usize {
        self.base + self.entries.len()
    }

    fn can_send(&self) -> bool {
        self.next() < self.count
            && self.entries.len() < WINDOW
            && (self.base > 0 || self.next() == 0)
            && self.entries.iter().flatten().count() < self.cwnd as usize
    }

    fn pace(&self) -> Duration {
        Duration::from_secs_f64((self.srtt.unwrap_or(0.) / self.cwnd).max(0.001))
    }

    fn record_send(&mut self, wire: Vec<u8>, now: Instant) -> &[u8] {
        self.entries.push_back(Some(Sent {
            wire,
            first: now,
            attempts: 1,
        }));
        self.timer.get_or_insert(now + self.rto);
        &self.entries.back().unwrap().as_ref().unwrap().wire
    }

    fn loss(&mut self, now: Instant) -> io::Result<&[u8]> {
        if self.recovery.is_none() {
            self.recovery = Some(self.next() - 1);
            self.threshold = (self.cwnd / 2.).max(2.);
        }
        self.cwnd = 1.;
        self.rto = (self.rto * 2).min(Duration::from_secs(4));
        self.timer = Some(now + self.rto);
        let hole = self
            .entries
            .front_mut()
            .and_then(Option::as_mut)
            .expect("timer owns a hole");
        if hole.attempts == 6 {
            return Err(timeout());
        }
        hole.attempts += 1;
        Ok(&hole.wire)
    }

    fn sample(&mut self, seconds: f64) {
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

    fn acknowledge(&mut self, seq: u64, base: usize, mask: u16, now: Instant) -> io::Result<()> {
        let sent = self.next();
        if base >= self.count
            || base > sent
            || mask & 1 != 0
            || (u32::from(mask) >> (sent - base).min(WINDOW)) != 0
            || seq != base as u64 + u64::from(mask.count_ones())
            || seq == 0
        {
            return Err(invalid("invalid ACK snapshot or sequence"));
        }
        let known = |index: usize| {
            index < base || (index - base < WINDOW && mask & (1 << (index - base)) != 0)
        };
        if sent == self.count
            && self
                .entries
                .iter()
                .enumerate()
                .all(|(i, e)| e.is_none() || known(self.base + i))
        {
            return Err(invalid("ACK cannot complete a message"));
        }
        let mut sample = None;
        let mut progress = 0;
        for (i, e) in self.entries.iter_mut().enumerate() {
            if known(self.base + i)
                && let Some(chunk) = e.take()
            {
                if chunk.attempts == 1 {
                    sample = Some(now.duration_since(chunk.first).as_secs_f64());
                }
                progress += 1;
            }
        }
        if progress == 0 {
            return Ok(());
        }
        while self.entries.front().is_some_and(Option::is_none) {
            self.entries.pop_front();
            self.base += 1;
        }
        if let Some(rtt) = sample {
            self.sample(rtt);
        }
        if let Some(boundary) = self.recovery {
            if self.base > boundary {
                self.recovery = None;
            }
        } else {
            for _ in 0..progress {
                self.cwnd = (self.cwnd
                    + if self.cwnd < self.threshold {
                        1.
                    } else {
                        1. / self.cwnd
                    })
                .min(WINDOW as f64);
            }
        }
        self.timer = (!self.entries.is_empty()).then_some(now + self.rto);
        Ok(())
    }
}

pub fn send(
    socket: &mut Carrier,
    addr: Address,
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
    addr: Address,
    me: &Identity,
    peer: &Pin,
    message: &[u8],
    service: &str,
    end: Instant,
) -> Result<MessageDigest, SendError> {
    socket.check_peer(addr)?;
    send_on(socket, socket.id(), addr, me, peer, message, service, end)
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
        return Err(invalid("message exceeds 8 MiB").into());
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
            match handshake(socket, carrier, addr, me, peer, &service, &mut budget, end) {
                Err(e)
                    if e.kind() == io::ErrorKind::TimedOut && attempts < 3 && budget.spent < 16 =>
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
struct Recent(VecDeque<Vec<u8>>);
impl Recent {
    fn keep(&mut self, raw: Vec<u8>) {
        if self.0.len() == WINDOW {
            self.0.pop_front();
        }
        self.0.push_back(raw);
    }
    fn contains(&self, raw: &[u8]) -> bool {
        self.0.iter().any(|p| p == raw)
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
    mut session: Session,
    id: &[u8; 16],
    digest: &MessageDigest,
    message: &[u8],
    outcome: &mut SendOutcome,
    end: Instant,
) -> io::Result<()> {
    let mut window = Window::new(chunks(message.len()));
    let total = (message.len() as u32).to_be_bytes();
    let receipt = [&[RECEIPT], id.as_slice(), &total, digest].concat();
    let mut outgoing = Recent::default();
    loop {
        remaining(end)?;
        let now = Instant::now();
        let mut wake = window.timer.unwrap_or(end).min(end);
        let repair = window.timer.is_some_and(|timer| now >= timer);
        if repair || window.can_send() {
            let allowed = window.last_write.map_or(now, |t| t + window.pace());
            if now >= allowed {
                let wire = if repair {
                    window.loss(now)?
                } else {
                    let start = window.next() * wire::PIECE;
                    let part = &message[start..(start + wire::PIECE).min(message.len())];
                    let packet = session.records.seal(
                        &[
                            &[DATA],
                            id.as_slice(),
                            &(start as u32).to_be_bytes(),
                            &total,
                            part,
                        ]
                        .concat(),
                    )?;
                    remaining(end)?;
                    outgoing.keep(packet.clone());
                    window.record_send(packet, Instant::now())
                };
                *outcome = SendOutcome::Unconfirmed;
                socket.send(session.addr, wire, end)?;
                window.last_write = Some(Instant::now());
                continue;
            }
            wake = if repair {
                end.min(allowed)
            } else {
                wake.min(allowed)
            };
        }
        let (addr, raw) = match socket.read_until(wake, end) {
            Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
            result => result?,
        };
        remaining(end)?;
        let Ok((wire::RECORD, sid, _)) = wire::parse(&raw) else {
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
        if crypto::equal(&receipt, &plain) {
            if sequence != window.count as u64 || window.next() != window.count {
                return Err(invalid("premature receipt or invalid receipt sequence"));
            }
            if let Ok(close) = session
                .records
                .seal(&[&[CLOSE], id.as_slice(), digest].concat())
            {
                let _ = socket.send(addr, &close, end);
            }
            return Ok(());
        }
        if plain.len() != 23 || plain[0] != ACK || plain[1..17] != *id {
            return Err(invalid("authenticated invalid acknowledgment"));
        }
        window.acknowledge(
            sequence,
            u32::from_be_bytes(plain[17..21].try_into().unwrap()) as usize,
            u16::from_be_bytes(plain[21..23].try_into().unwrap()),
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

fn next_record(
    socket: &dyn DatagramIo,
    session: &mut Session,
    requests: &Recent,
    echoes: &Recent,
    cached: &mut CachedFlight,
    end: Instant,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    loop {
        remaining(end)?;
        let (addr, raw) = match socket.read(end) {
            Err(e) if asynchronous_route_error(&e) => continue,
            result => result?,
        };
        remaining(end)?;
        let Ok((wire::RECORD, sid, _)) = wire::parse(&raw) else {
            continue;
        };
        if addr != session.addr || sid != session.sid {
            continue;
        }
        if requests.contains(&raw) {
            respond_to_data(socket, cached, addr, end)?;
        } else if !echoes.contains(&raw)
            && let Some(plain) = session.records.try_open(&raw)?
        {
            remaining(end)?;
            return Ok((raw, plain));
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
    if socket.local_addr()?.ip().is_unspecified() {
        return Err(invalid("receiver requires a concrete IPv4 bind address"));
    }
    receive_on(socket, socket.id(), me, peer, deliver, service, end)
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

fn receive_on(
    socket: &dyn DatagramIo,
    carrier: u8,
    me: &Identity,
    peer: &Pin,
    deliver: impl FnOnce(&[u8]) -> io::Result<()>,
    service: &str,
    end: Instant,
) -> io::Result<MessageDigest> {
    crypto::distinct(me, peer)?;
    let service = crypto::service_id(service)?;
    let key = Zeroizing::new(random::<32>()?);
    let selected = crate::admission::admit(socket, carrier, me, peer, key.as_ref(), service, end)?;
    drop(key);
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
                let _ = next_record(socket, &mut session, &requests, &echoes, &mut cached, until)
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
        let (raw, plain) =
            next_record(socket, &mut session, &requests, &echoes, &mut cached, idle)?;
        complete = message.append(authenticated_sequence(&raw), &plain)?;
        request = raw;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::carrier::deadline;
    use ml_dsa::Keypair;
    use std::net::Ipv4Addr;

    #[test]
    fn controller_handles_stale_progress_karn_and_single_hole_recovery() {
        let t = Instant::now();
        let ms = |n| t + Duration::from_millis(n);
        let mut w = Window::new(40);
        assert!(w.can_send());
        w.record_send(vec![0], t);
        assert!(!w.can_send());
        w.acknowledge(1, 1, 0, ms(100)).unwrap();
        assert_eq!(w.rto, Duration::from_millis(300));
        assert_eq!(w.cwnd, 2.);
        assert_eq!(w.pace(), Duration::from_millis(50));
        assert_eq!(w.timer, None);
        w.record_send(vec![1], ms(150));
        w.record_send(vec![2], ms(200));
        assert_eq!(w.timer, Some(ms(450)));
        // Highest newly acknowledged eligible chunk, 2, took 200 ms.
        w.acknowledge(3, 3, 0, ms(400)).unwrap();
        assert!((w.srtt.unwrap() - 0.1125).abs() < 1e-12);
        assert_eq!(w.rto, Duration::from_micros(362500));
        assert_eq!(w.cwnd, 4.);
        for index in 3..7 {
            w.record_send(vec![index], ms(500));
        }
        let due = w.timer.unwrap();
        for attempt in 1..=2 {
            assert_eq!(w.loss(due).unwrap(), [3]);
            assert_eq!(w.threshold, 2.);
            assert_eq!(w.recovery, Some(6));
            assert_eq!(w.cwnd, 1.);
            assert_eq!(w.rto, Duration::from_micros(362500 * (1 << attempt)));
        }
        let srtt = w.srtt;
        w.acknowledge(4, 4, 0, ms(1000)).unwrap();
        assert_eq!(w.srtt, srtt); // retransmitted chunk has no unambiguous RTT.
        assert_eq!(w.recovery, Some(6));
        let timer = w.timer;
        w.acknowledge(3, 3, 0, ms(1100)).unwrap();
        assert_eq!(w.timer, timer);
        w.acknowledge(7, 7, 0, ms(1200)).unwrap();
        assert!(w.recovery.is_none());
        assert_eq!(w.cwnd, 1.);
        assert!(w.timer.is_none());
        w.record_send(vec![7], ms(1300));
        for _ in 1..6 {
            let t = w.timer.unwrap();
            assert_eq!(w.loss(t).unwrap(), [7]);
        }
        assert_eq!(w.rto, Duration::from_secs(4));
        assert_eq!(
            w.loss(w.timer.unwrap()).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn lossless_300ms_window_converges_without_spurious_timeout() {
        let start = Instant::now();
        let rtt = Duration::from_millis(300);
        let mut now = start;
        let mut w = Window::new(96);
        let mut arrivals = VecDeque::new();
        let mut peak = 0;
        loop {
            let write = w
                .can_send()
                .then(|| w.last_write.map_or(now, |t| t + w.pace()).max(now));
            let ack = arrivals.front().copied();
            if let Some(due) = write
                && ack.is_none_or(|(arrival, _)| due < arrival)
            {
                now = due;
                let index = w.next();
                w.record_send(vec![], now);
                w.last_write = Some(now);
                arrivals.push_back((now + rtt, index));
                peak = peak.max(arrivals.len());
            } else {
                let (arrival, index) = arrivals.pop_front().expect("active transfer");
                now = arrival;
                assert!(w.timer.is_some_and(|timer| timer >= now));
                if index + 1 == w.count {
                    break;
                }
                w.acknowledge((index + 1) as u64, index + 1, 0, now)
                    .unwrap();
            }
        }
        assert_eq!(peak, 16);
        assert!((w.srtt.unwrap() - 0.3).abs() < 1e-12);
        assert!(now - start < rtt * 20);
    }

    #[test]
    fn position_span_and_invalid_ack_union_cannot_disarm_the_timer() {
        let t = Instant::now();
        let mut w = Window::new(40);
        w.record_send(vec![0], t);
        w.acknowledge(1, 1, 0, t).unwrap();
        w.cwnd = 16.;
        for index in 1..=16 {
            assert!(w.can_send());
            w.record_send(vec![index], t);
        }
        w.acknowledge(16, 1, 0xfffe, t).unwrap();
        assert!(!w.can_send()); // SACK does not slide past chunk 1
        assert_eq!(w.base, 1);
        let mut w = Window::new(5);
        for index in 0..4 {
            w.record_send(vec![index], t);
        }
        for (seq, base, mask) in [(1, 0, 1), (2, 1, 2 << 2), (3, 1, 2), (6, 6, 0), (0, 0, 0)] {
            assert!(w.acknowledge(seq, base, mask, t).is_err());
        }
        w.record_send(vec![4], t);
        w.acknowledge(2, 1, 8, t).unwrap(); // chunks 0 and 4
        let timer = w.timer;
        assert!(w.acknowledge(4, 4, 0, t).is_err());
        assert_eq!(w.base, 1);
        assert_eq!(w.timer, timer);
        assert_eq!(w.entries.iter().flatten().count(), 3);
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
        let addr = Address::new(Ipv4Addr::LOCALHOST, 17);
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
        let dest = Address::new(Ipv4Addr::LOCALHOST, 1);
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
                addr: Address::new(Ipv4Addr::LOCALHOST, 1),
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
        for (i, expected) in [(0, 0u16), (1, 2u16)] {
            let ack = client.try_open(&replies[i]).unwrap().unwrap();
            assert_eq!(
                ack,
                [
                    &[ACK],
                    id.as_slice(),
                    &1u32.to_be_bytes(),
                    &expected.to_be_bytes()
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
        let local = Address::new(Ipv4Addr::LOCALHOST, 0);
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
    fn cookie_bound_to_source_and_expiry() {
        let addr = Address::new(Ipv4Addr::LOCALHOST, 5000);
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
            Address::new(*addr.ip(), 5001),
            &p,
            20
        ));
    }

    #[test]
    fn deadline_bounds_silent_peer_and_rejects_nonfinite_timeouts() {
        for t in [0., -0.1, f64::NAN, f64::INFINITY] {
            assert!(deadline(t).is_err());
        }
        let mut socket = Carrier::bind(Address::new(Ipv4Addr::LOCALHOST, 0), None).unwrap();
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
        let local = Address::new(Ipv4Addr::LOCALHOST, 0);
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
        let mut wildcard = Carrier::bind(Address::new(Ipv4Addr::UNSPECIFIED, 0), None).unwrap();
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
        let mut local = Carrier::bind(Address::new(Ipv4Addr::LOCALHOST, 0), None).unwrap();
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
        let local = Address::new(Ipv4Addr::LOCALHOST, 0);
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
        let local = Address::new(Ipv4Addr::LOCALHOST, 0);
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

        let local = Address::new(Ipv4Addr::LOCALHOST, 0);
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
        use std::net::{SocketAddr, UdpSocket};

        let local = Address::new(Ipv4Addr::LOCALHOST, 0);
        let mut rx = Carrier::bind(local, None).unwrap();
        let mut tx = Carrier::bind(local, None).unwrap();
        let relay = UdpSocket::bind(local).unwrap();
        let server_addr = SocketAddr::V4(rx.local_addr().unwrap());
        let client_addr = SocketAddr::V4(tx.local_addr().unwrap());
        let SocketAddr::V4(relay_addr) = relay.local_addr().unwrap() else {
            unreachable!()
        };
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
    fn live_udp_delivery_and_empty_message() {
        for payload in [Vec::new(), (0..4097).map(|n| n as u8).collect()] {
            let local = Address::new(Ipv4Addr::LOCALHOST, 0);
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
