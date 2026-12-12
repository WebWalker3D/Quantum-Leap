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

//! QLS6 persistent, multiplexed, mutually authenticated sessions.
//! See docs/SESSION_V6.md for the independently implemented wire contract.

use crate::{
    admission::Listener,
    carrier::{Carrier, DatagramIo, remaining},
    crypto::{self, Identity, Pin, Records},
    invalid, random,
    transport::{self, ProofBudget},
    wire::{self, Sid},
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet, VecDeque},
    io,
    net::SocketAddr,
    time::{Duration, Instant},
};

pub const MAX_DIRECT: usize = 1000;
pub const MAX_STREAMS: usize = 128;
pub const CONNECTION_CREDIT: u64 = 4 * 1024 * 1024;
pub const STREAM_CREDIT: u64 = 256 * 1024;
pub const MAX_QUEUED_BYTES: usize = 8 * 1024 * 1024;
const MAX_ITEMS: usize = 16384;
const WINDOW: u64 = 8192;
const MAX_OFFSET: u64 = i64::MAX as u64;
const SMSS: f64 = 1200.;
const CONTEXT: &[u8] = b"QLS6\x01\x00\x00\x80\x00\x00\x00\x40\x00\x00\x10\x00\x00";
const DIRECT: u8 = 1;
const OPEN: u8 = 2;
const DATA: u8 = 3;
const FIN: u8 = 4;
const RESET: u8 = 5;
const CREDIT: u8 = 6;
const CLOSE: u8 = 7;
const ACK: u8 = 128;
const WEIGHTS: [usize; 13] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2];
// Local policy, not wire format. Absolute CREDIT updates are coalesced until a
// reader consumes this much since its last advertisement (SESSION_V6 permits
// coalescing). A writer always retains at least 7/8 of each fixed window, so a
// drained reader can never deadlock a blocked writer.
const CREDIT_STREAM_STEP: u64 = STREAM_CREDIT / 8;
const CREDIT_CONNECTION_STEP: u64 = CONNECTION_CREDIT / 8;
// Pacer bucket depth: up to PACING_QUANTUM of the current rate, bounded, never
// below the original two segments. Waits are floored at 1 ms below, so a
// two-segment bucket capped an unprompted sender near two records per wake.
const PACING_QUANTUM: f64 = 0.002;
const PACING_BURST_MAX: f64 = 64. * SMSS;
const FLUSH_RECORDS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum Priority {
    Interactive = 0,
    #[default]
    Normal = 1,
    Bulk = 2,
}
impl Priority {
    fn parse(n: u8) -> io::Result<Self> {
        match n {
            0 => Ok(Self::Interactive),
            1 => Ok(Self::Normal),
            2 => Ok(Self::Bulk),
            _ => Err(invalid("invalid session priority")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Direct {
        id: u64,
        data: Vec<u8>,
    },
    StreamOpened {
        stream: u64,
        priority: Priority,
    },
    StreamData {
        stream: u64,
        offset: u64,
        data: Vec<u8>,
    },
    StreamFinished {
        stream: u64,
    },
    StreamReset {
        stream: u64,
        code: u16,
    },
    Closed {
        code: u16,
    },
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Stats {
    pub handshakes: u64,
    pub sent_records: u64,
    pub received_records: u64,
    pub retransmissions: u64,
    pub sent_bytes: u64,
    pub received_bytes: u64,
    pub cwnd_bytes: u64,
    pub ssthresh_bytes: u64,
    pub flight_bytes: u64,
    pub pending_records: usize,
    pub repair_records: usize,
    pub srtt_seconds: Option<f64>,
    pub latest_rtt_seconds: Option<f64>,
    pub min_rtt_seconds: Option<f64>,
    pub rttvar_seconds: f64,
    pub rto_seconds: f64,
    pub recovery_active: bool,
    pub rescue_record: Option<u64>,
    pub fast_loss_records: u64,
    pub fast_retransmissions: u64,
    pub timeout_events: u64,
    pub recovery_events: u64,
}

struct Stream {
    priority: Priority,
    ready: bool,
    tx: VecDeque<Vec<u8>>,
    tx_queued_end: u64,
    tx_sent: u64,
    peer_consumed: u64,
    tx_finish: bool,
    tx_fin_sent: bool,
    tx_reset: Option<u16>,
    rx_next: u64,
    rx_received: u64,
    rx_consumed: u64,
    rx_parts: BTreeMap<u64, Vec<u8>>,
    rx_final: Option<u64>,
    rx_finished: bool,
    rx_reset: bool,
    rx_advertised: u64,
}
impl Stream {
    fn new(priority: Priority, ready: bool) -> Self {
        Self {
            priority,
            ready,
            tx: VecDeque::new(),
            tx_queued_end: 0,
            tx_sent: 0,
            peer_consumed: 0,
            tx_finish: false,
            tx_fin_sent: false,
            tx_reset: None,
            rx_next: 0,
            rx_received: 0,
            rx_consumed: 0,
            rx_parts: BTreeMap::new(),
            rx_final: None,
            rx_finished: false,
            rx_reset: false,
            rx_advertised: 0,
        }
    }
}

struct Direct {
    id: u64,
    data: Vec<u8>,
}
struct Sent {
    wire: Vec<u8>,
    last: Instant,
    due: Instant,
    attempts: u8,
    open: Option<u64>,
    close: Option<u16>,
    charge: usize,
    serial: u64,
    fast_episode: Option<u64>,
    fast_repair: bool,
}

/// One owner and one event pump for all streams and both sending directions.
pub struct Connection<'a> {
    suite: wire::Suite,
    socket: &'a dyn DatagramIo,
    addr: SocketAddr,
    client: bool,
    data: Option<Records>,
    feedback: Option<Records>,
    data_sid: Sid,
    feedback_sid: Sid,
    base_open: Option<Vec<u8>>,
    base_ready: Option<Vec<u8>>,
    base_reply_at: Instant,
    pending: BTreeMap<u64, Sent>,
    rx_base: u64,
    rx_seen: BTreeSet<u64>,
    recent: BTreeMap<u64, Vec<u8>>,
    echoes: HashSet<[u8; 32]>,
    echo_order: VecDeque<[u8; 32]>,
    ack_wire: Option<Vec<u8>>,
    ack_due: bool,
    ack_stale: bool,
    ack_at: Instant,
    streams: BTreeMap<u64, Stream>,
    next_stream: u64,
    next_direct: u64,
    directs: [VecDeque<Direct>; 3],
    controls: VecDeque<Vec<u8>>,
    credits: BTreeMap<u64, (u64, u64)>,
    events: VecDeque<Event>,
    rx_items: usize,
    queued_bytes: usize,
    queued_items: usize,
    tx_app: u64,
    peer_consumed: u64,
    rx_app: u64,
    consumed: u64,
    advertised: u64,
    schedule: usize,
    last_channel: [u64; 3],
    control_burst: usize,
    cwnd: f64,
    threshold: f64,
    flight: usize,
    tokens: f64,
    refilled: Instant,
    srtt: Option<f64>,
    latest_rtt: Option<f64>,
    min_rtt: Option<f64>,
    variation: f64,
    rto: Duration,
    rescue: Option<u64>,
    serial: u64,
    evidence: Vec<u64>,
    recovery: Option<u64>,
    after_timeout: bool,
    close_requested: Option<u16>,
    close_sent: bool,
    application_closed: bool,
    failed: bool,
    flush_more: bool,
    stats: Stats,
}

fn base_frame(kind: u8) -> Vec<u8> {
    [&[kind], CONTEXT].concat()
}
fn u64_at(p: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(p[at..at + 8].try_into().unwrap())
}
fn u16_at(p: &[u8], at: usize) -> u16 {
    u16::from_be_bytes(p[at..at + 2].try_into().unwrap())
}
fn frame(kind: u8, id: u64) -> Vec<u8> {
    [&[kind], id.to_be_bytes().as_slice()].concat()
}
fn input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn blocked(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, message)
}

pub fn connect<'a>(
    socket: &'a mut Carrier,
    addr: impl Into<SocketAddr>,
    me: &Identity,
    peer: &Pin,
    end: Instant,
) -> io::Result<Connection<'a>> {
    let addr = addr.into();
    socket.check_peer(addr)?;
    crypto::distinct(me, peer)?;
    connect_on(socket, socket.id(), addr, me, peer, end)
}

pub(crate) fn connect_on<'a>(
    socket: &'a dyn DatagramIo,
    carrier: u8,
    addr: SocketAddr,
    me: &Identity,
    peer: &Pin,
    end: Instant,
) -> io::Result<Connection<'a>> {
    let service = crypto::service_id(crypto::SESSION_SERVICE)?;
    let mut budget = ProofBudget::default();
    let (sid, mut records) = transport::handshake(
        socket,
        carrier,
        addr,
        me,
        peer,
        &service,
        &mut budget,
        end,
        transport::SESSION_WAITS,
    )?;
    let open = records.seal(&base_frame(0x30))?;
    let ready = base_frame(0x31);
    let mut attempts = 0u8;
    let mut due = Instant::now();
    loop {
        remaining(end)?;
        if Instant::now() >= due {
            if attempts == 6 {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "session READY timeout",
                ));
            }
            socket.send(addr, &open, end)?;
            attempts += 1;
            due = Instant::now() + Duration::from_millis((200u64 << (attempts - 1)).min(4000));
        }
        match socket.read_until(due.min(end), end) {
            Ok((source, raw)) if source == addr => {
                if let Ok((wire::RECORD, packet_sid, _)) =
                    wire::parse_for_suite(&raw, socket.suite())
                    && packet_sid == sid
                    && raw != open
                    && let Some(plain) = records.try_open(&raw)?
                {
                    if transport::authenticated_sequence(&raw) != 1 || plain != ready {
                        return Err(invalid("invalid authenticated session READY"));
                    }
                    let (data, feedback) = records.into_session_lanes(CONTEXT)?;
                    return Ok(Connection::new(
                        socket, addr, true, data, feedback, None, None,
                    ));
                }
            }
            Ok(_) => {}
            Err(e)
                if e.kind() == io::ErrorKind::TimedOut
                    || transport::asynchronous_route_error(&e) => {}
            Err(e) => return Err(e),
        }
    }
}

pub fn accept<'a>(
    socket: &'a mut Carrier,
    me: &Identity,
    peer: &Pin,
    end: Instant,
) -> io::Result<Connection<'a>> {
    accept_shared(socket, me, peer, end)
}

// QLF7 holds an exclusive public Carrier borrow for its complete reader lifetime.
// Its internal shared reborrow permits replacing a drained Connection without
// self-referential storage. It must drop the old owner before calling again.
pub(crate) fn accept_shared<'a>(
    socket: &'a Carrier,
    me: &Identity,
    peer: &Pin,
    end: Instant,
) -> io::Result<Connection<'a>> {
    if socket.local_addr()?.ip().is_unspecified() {
        return Err(input("session receiver requires a concrete bind"));
    }
    accept_on(socket, socket.id(), me, peer, end)
}

// Internal datagram dispatchers must validate their concrete local endpoint and
// keep each authenticated association isolated. Public callers retain the
// exclusive Carrier API above.
pub(crate) fn accept_on<'a>(
    socket: &'a dyn DatagramIo,
    carrier: u8,
    me: &Identity,
    peer: &Pin,
    end: Instant,
) -> io::Result<Connection<'a>> {
    crypto::distinct(me, peer)?;
    let mut listener = Listener::new(
        socket,
        carrier,
        me,
        peer,
        random::<32>()?.to_vec(),
        crypto::service_id(crypto::SESSION_SERVICE)?,
        end,
        0,
    )
    .for_session(base_frame(0x30));
    let (mut session, open) = loop {
        remaining(end)?;
        listener.expire(Instant::now());
        match socket.read_until(listener.next_wake(), end) {
            Ok((addr, raw)) => {
                if let Some((session, open, _, _)) = listener.packet(addr, raw)? {
                    break (session, open);
                }
            }
            Err(e)
                if e.kind() == io::ErrorKind::TimedOut
                    || transport::asynchronous_route_error(&e) => {}
            Err(e) => return Err(e),
        }
    };
    drop(listener);
    let ready = session.records.seal(&base_frame(0x31))?;
    socket.send(session.addr, &ready, end)?;
    let (data, feedback) = session.records.into_session_lanes(CONTEXT)?;
    Ok(Connection::new(
        socket,
        session.addr,
        false,
        data,
        feedback,
        Some(open),
        Some(ready),
    ))
}

impl<'a> Connection<'a> {
    fn new(
        socket: &'a dyn DatagramIo,
        addr: SocketAddr,
        client: bool,
        data: Records,
        feedback: Records,
        base_open: Option<Vec<u8>>,
        base_ready: Option<Vec<u8>>,
    ) -> Self {
        let now = Instant::now();
        Self {
            suite: data.suite(),
            socket,
            addr,
            client,
            data_sid: data.sid(),
            feedback_sid: feedback.sid(),
            data: Some(data),
            feedback: Some(feedback),
            base_open,
            base_ready,
            base_reply_at: now,
            pending: BTreeMap::new(),
            rx_base: 0,
            rx_seen: BTreeSet::new(),
            recent: BTreeMap::new(),
            echoes: HashSet::new(),
            echo_order: VecDeque::new(),
            ack_wire: None,
            ack_due: false,
            ack_stale: false,
            ack_at: now,
            streams: BTreeMap::new(),
            next_stream: if client { 1 } else { 2 },
            next_direct: 1,
            directs: std::array::from_fn(|_| VecDeque::new()),
            controls: VecDeque::new(),
            credits: BTreeMap::new(),
            events: VecDeque::new(),
            rx_items: 0,
            queued_bytes: 0,
            queued_items: 0,
            tx_app: 0,
            peer_consumed: 0,
            rx_app: 0,
            consumed: 0,
            advertised: 0,
            schedule: 0,
            last_channel: [u64::MAX; 3],
            control_burst: 0,
            cwnd: 10. * SMSS,
            threshold: 8. * 1024. * 1024.,
            flight: 0,
            tokens: 2. * SMSS,
            refilled: now,
            srtt: None,
            latest_rtt: None,
            min_rtt: None,
            variation: 0.,
            rto: Duration::from_millis(500),
            rescue: None,
            serial: 0,
            evidence: Vec::with_capacity(3),
            recovery: None,
            after_timeout: false,
            close_requested: None,
            close_sent: false,
            application_closed: false,
            failed: false,
            flush_more: false,
            stats: Stats {
                handshakes: 1,
                ..Stats::default()
            },
        }
    }
    fn usable(&self) -> io::Result<()> {
        if self.failed || self.application_closed {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "session closed"));
        }
        if self.close_requested.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "session is closing",
            ));
        }
        if self.data.as_ref().is_none_or(|r| r.remaining() <= 64)
            || self.feedback.as_ref().is_none_or(|r| r.remaining() <= 64)
        {
            return Err(io::Error::other("session record budget requires reconnect"));
        }
        Ok(())
    }
    fn room(&self, bytes: usize, items: usize) -> io::Result<()> {
        if bytes > MAX_QUEUED_BYTES.saturating_sub(self.queued_bytes)
            || items > MAX_ITEMS.saturating_sub(self.queued_items)
        {
            return Err(blocked("session send queue is full"));
        }
        Ok(())
    }
    pub fn queue_direct(&mut self, bytes: &[u8], priority: Priority) -> io::Result<u64> {
        self.usable()?;
        if bytes.len() > MAX_DIRECT {
            return Err(input("Direct exceeds 1000 bytes"));
        }
        self.room(bytes.len(), 1)?;
        let id = self.next_direct;
        self.next_direct = id
            .checked_add(1)
            .ok_or_else(|| input("Direct ID exhausted"))?;
        self.directs[priority as usize].push_back(Direct {
            id,
            data: bytes.to_vec(),
        });
        self.queued_bytes += bytes.len();
        self.queued_items += 1;
        Ok(id)
    }
    pub fn open_stream(&mut self, priority: Priority) -> io::Result<u64> {
        self.usable()?;
        if self
            .streams
            .keys()
            .filter(|id| **id % 2 == u64::from(self.client))
            .count()
            >= MAX_STREAMS
        {
            return Err(blocked("session initiator stream limit reached"));
        }
        let id = self.next_stream;
        self.next_stream = id
            .checked_add(2)
            .ok_or_else(|| input("stream IDs exhausted"))?;
        self.streams.insert(id, Stream::new(priority, false));
        let mut plain = frame(OPEN, id);
        plain.push(priority as u8);
        self.controls.push_back(plain);
        Ok(id)
    }
    pub fn write_stream(&mut self, id: u64, bytes: &[u8]) -> io::Result<()> {
        self.usable()?;
        self.room(bytes.len(), bytes.len().div_ceil(MAX_DIRECT))?;
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or_else(|| input("unknown stream"))?;
        if stream.tx_finish {
            return Err(input("stream send half is finished"));
        }
        let next = stream
            .tx_queued_end
            .checked_add(bytes.len() as u64)
            .filter(|n| *n <= MAX_OFFSET)
            .ok_or_else(|| input("stream offset limit"))?;
        for part in bytes.chunks(MAX_DIRECT) {
            stream.tx.push_back(part.to_vec());
            self.queued_items += 1;
        }
        stream.tx_queued_end = next;
        self.queued_bytes += bytes.len();
        Ok(())
    }
    pub fn finish_stream(&mut self, id: u64) -> io::Result<()> {
        self.usable()?;
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or_else(|| input("unknown stream"))?;
        if stream.tx_finish {
            return Err(input("stream send half already finished"));
        }
        stream.tx_finish = true;
        Ok(())
    }
    pub fn reset_stream(&mut self, id: u64, code: u16) -> io::Result<()> {
        self.usable()?;
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or_else(|| input("unknown stream"))?;
        if stream.tx_fin_sent {
            return Err(input("stream final frame already dispatched"));
        }
        for part in stream.tx.drain(..) {
            self.queued_bytes -= part.len();
            self.queued_items -= 1;
        }
        stream.tx_queued_end = stream.tx_sent;
        stream.tx_finish = true;
        stream.tx_reset = Some(code);
        Ok(())
    }
    pub fn close(&mut self, code: u16) -> io::Result<()> {
        self.usable()?;
        self.close_requested = Some(code);
        Ok(())
    }
    pub fn suite(&self) -> wire::Suite {
        self.suite
    }

    pub fn stats(&self) -> Stats {
        Stats {
            cwnd_bytes: self.cwnd as u64,
            ssthresh_bytes: self.threshold as u64,
            flight_bytes: self.flight as u64,
            pending_records: self.pending.len(),
            repair_records: self.pending.values().filter(|s| s.charge == 0).count(),
            srtt_seconds: self.srtt,
            latest_rtt_seconds: self.latest_rtt,
            min_rtt_seconds: self.min_rtt,
            rttvar_seconds: self.variation,
            rto_seconds: self.rto.as_secs_f64(),
            recovery_active: self.recovery.is_some(),
            rescue_record: self.rescue,
            ..self.stats
        }
    }
    pub fn is_idle(&self) -> bool {
        if self.application_closed {
            return !self.ack_due;
        }
        self.pending.is_empty()
            && self.queued_items == 0
            && self.controls.is_empty()
            && self.credits.is_empty()
            && !self.ack_due
            && !self.streams.values().any(|s| s.tx_finish && !s.tx_fin_sent)
            && (self.close_requested.is_none() || self.close_sent)
    }
    fn refill(&mut self, now: Instant) {
        let rate = self.cwnd / self.srtt.unwrap_or(0.1).max(0.001);
        let burst = (rate * PACING_QUANTUM).clamp(2. * SMSS, PACING_BURST_MAX);
        self.tokens =
            (self.tokens + now.duration_since(self.refilled).as_secs_f64() * rate).min(burst);
        self.refilled = now;
    }
    fn add_credit(&mut self, id: u64, force: bool) {
        if self.application_closed {
            return;
        }
        let (count, stream_due) = if id == 0 {
            (0, false)
        } else {
            let stream = &self.streams[&id];
            (
                stream.rx_consumed,
                stream.rx_final.is_none()
                    && stream.rx_consumed - stream.rx_advertised >= CREDIT_STREAM_STEP,
            )
        };
        // Coalesce: one CREDIT per CREDIT_*_STEP consumed bytes instead of one
        // per delivered event. A finished stream needs only connection credit.
        if force || stream_due || self.credits.contains_key(&id) {
            self.credits.insert(id, (self.consumed, count));
        } else if self.credits.is_empty()
            && self.consumed - self.advertised >= CREDIT_CONNECTION_STEP
        {
            self.credits.insert(0, (self.consumed, 0));
        }
    }
    fn pop_event(&mut self) -> Option<Event> {
        let event = self.events.pop_front()?;
        match &event {
            Event::Direct { data, .. } => {
                self.rx_items -= 1;
                self.consumed += data.len() as u64;
                self.add_credit(0, false);
            }
            Event::StreamData { stream, data, .. } => {
                self.rx_items -= 1;
                self.consumed += data.len() as u64;
                self.streams.get_mut(stream).unwrap().rx_consumed += data.len() as u64;
                self.add_credit(*stream, false);
            }
            _ => {}
        }
        Some(event)
    }
    fn has_app_work(&self) -> bool {
        self.queued_items > 0 || self.streams.values().any(|s| s.tx_finish && !s.tx_fin_sent)
    }
    fn choose_application(&mut self) -> Option<Vec<u8>> {
        for _ in 0..WEIGHTS.len() {
            let priority = WEIGHTS[self.schedule];
            self.schedule = (self.schedule + 1) % WEIGHTS.len();
            let mut channels = Vec::new();
            if self.directs[priority].front().is_some_and(|d| {
                self.tx_app + d.data.len() as u64 <= self.peer_consumed + CONNECTION_CREDIT
            }) {
                channels.push(0);
            }
            for (&id, stream) in &self.streams {
                if stream.priority as usize != priority || !stream.ready {
                    continue;
                }
                if let Some(part) = stream.tx.front() {
                    let n = part.len() as u64;
                    if stream.tx_sent + n <= stream.peer_consumed + STREAM_CREDIT
                        && self.tx_app + n <= self.peer_consumed + CONNECTION_CREDIT
                    {
                        channels.push(id);
                    }
                }
            }
            if channels.is_empty() {
                continue;
            }
            let id = channels
                .iter()
                .find(|&&id| id > self.last_channel[priority])
                .copied()
                .unwrap_or(channels[0]);
            self.last_channel[priority] = id;
            if id == 0 {
                let direct = self.directs[priority].pop_front().unwrap();
                let mut p = frame(DIRECT, direct.id);
                p.push(priority as u8);
                p.extend_from_slice(&(direct.data.len() as u16).to_be_bytes());
                p.extend_from_slice(&direct.data);
                self.queued_bytes -= direct.data.len();
                self.queued_items -= 1;
                self.tx_app += direct.data.len() as u64;
                return Some(p);
            }
            let stream = self.streams.get_mut(&id).unwrap();
            let part = stream.tx.pop_front().expect("runnable stream has data");
            let mut p = frame(DATA, id);
            p.extend_from_slice(&stream.tx_sent.to_be_bytes());
            p.extend_from_slice(&(part.len() as u16).to_be_bytes());
            p.extend_from_slice(&part);
            stream.tx_sent += part.len() as u64;
            self.tx_app += part.len() as u64;
            self.queued_bytes -= part.len();
            self.queued_items -= 1;
            return Some(p);
        }
        None
    }
    fn choose_lifecycle(&mut self) -> Option<Vec<u8>> {
        let (&id, stream) = self.streams.iter_mut().find(|(_, stream)| {
            stream.ready && stream.tx.is_empty() && stream.tx_finish && !stream.tx_fin_sent
        })?;
        let mut p = frame(
            if stream.tx_reset.is_some() {
                RESET
            } else {
                FIN
            },
            id,
        );
        p.extend_from_slice(&stream.tx_sent.to_be_bytes());
        if let Some(code) = stream.tx_reset {
            p.extend_from_slice(&code.to_be_bytes());
        }
        stream.tx_fin_sent = true;
        Some(p)
    }
    fn choose_frame(&mut self, controls_only: bool) -> Option<Vec<u8>> {
        let has_control = !self.controls.is_empty()
            || !self.credits.is_empty()
            || self.streams.values().any(|stream| {
                stream.ready && stream.tx.is_empty() && stream.tx_finish && !stream.tx_fin_sent
            });
        if !controls_only
            && (!has_control || self.control_burst >= 8)
            && let Some(p) = self.choose_application()
        {
            self.control_burst = 0;
            return Some(p);
        }
        if let Some((&id, &(connection, stream))) = self.credits.first_key_value() {
            self.credits.remove(&id);
            // Absolute values only grow; advertise the newest consumption.
            let connection = connection.max(self.consumed);
            let stream = match self.streams.get_mut(&id) {
                Some(state) if id != 0 => {
                    let stream = stream.max(state.rx_consumed);
                    state.rx_advertised = state.rx_advertised.max(stream);
                    stream
                }
                _ => stream,
            };
            self.advertised = self.advertised.max(connection);
            let mut p = frame(CREDIT, connection);
            p.extend_from_slice(&id.to_be_bytes());
            p.extend_from_slice(&stream.to_be_bytes());
            self.control_burst += 1;
            return Some(p);
        }
        if let Some(p) = self.controls.pop_front() {
            self.control_burst += 1;
            return Some(p);
        }
        if let Some(p) = self.choose_lifecycle() {
            self.control_burst += 1;
            return Some(p);
        }
        if !controls_only && let Some(p) = self.choose_application() {
            self.control_burst = 0;
            return Some(p);
        }
        if let Some(code) = self.close_requested
            && !self.close_sent
            && !self.has_app_work()
            && self.pending.is_empty()
        {
            self.close_sent = true;
            return Some([&[CLOSE], code.to_be_bytes().as_slice()].concat());
        }
        None
    }
    fn timer(&self) -> Option<Instant> {
        self.pending
            .values()
            .filter(|s| s.charge > 0 || s.fast_repair)
            .map(|s| s.due)
            .min()
    }
    fn loss_delay(&self) -> Duration {
        Duration::from_secs_f64(
            self.srtt.unwrap_or(0.1).max(self.latest_rtt.unwrap_or(0.))
                + (self.min_rtt.unwrap_or(0.1) / 4.).max(0.001),
        )
    }
    fn fast_candidate(&self, sent: &Sent, cutoff: u64) -> bool {
        sent.charge > 0
            && sent.serial < cutoff
            && (self.recovery.is_none() || sent.fast_episode != self.recovery)
    }
    fn loss_timer(&self) -> Option<Instant> {
        if self.rescue.is_some() || self.evidence.len() < 3 {
            return None;
        }
        let cutoff = self.evidence[0];
        self.pending
            .values()
            .filter(|s| self.fast_candidate(s, cutoff))
            .map(|s| s.last + self.loss_delay())
            .min()
    }
    fn recovery_timer(&self) -> Option<Instant> {
        self.timer().into_iter().chain(self.loss_timer()).min()
    }
    fn enter_recovery(&mut self) {
        if self.recovery.is_none() {
            self.recovery = Some(self.data.as_ref().unwrap().next_number() - 1);
            self.after_timeout = false;
            self.threshold = (self.cwnd / 2.).max(2. * SMSS);
            self.cwnd = self.cwnd.min(self.threshold);
            self.stats.recovery_events += 1;
        }
    }
    fn fast_loss(&mut self, now: Instant) {
        if self.rescue.is_some() || self.evidence.len() < 3 {
            return;
        }
        let cutoff = self.evidence[0];
        let eligible: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, s)| self.fast_candidate(s, cutoff) && now >= s.last + self.loss_delay())
            .map(|(&n, _)| n)
            .collect();
        for number in eligible {
            self.enter_recovery();
            let sent = self.pending.get_mut(&number).unwrap();
            self.flight -= std::mem::take(&mut sent.charge);
            sent.fast_episode = self.recovery;
            sent.fast_repair = true;
            // Keep the original RTO while a repair waits for congestion space.
            self.stats.fast_loss_records += 1;
        }
    }
    fn on_timeout(&mut self) {
        self.enter_recovery();
        self.cwnd = SMSS;
        self.rto = (self.rto * 2).min(Duration::from_secs(4));
        self.after_timeout = true;
        self.stats.timeout_events += 1;
        for sent in self.pending.values_mut() {
            sent.charge = 0;
            sent.fast_repair = false;
        }
        self.flight = 0;
        self.rescue = self.pending.first_key_value().map(|(&n, _)| n);
    }
    fn sample(&mut self, seconds: f64) {
        let seconds = seconds.max(0.000001);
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
    fn flush(&mut self, end: Instant) -> io::Result<()> {
        let now = Instant::now();
        self.refill(now);
        if self.ack_due && now >= self.ack_at {
            self.seal_ack()?;
            if let Some(wire) = self.ack_wire.clone() {
                self.remember_sent(&wire);
                self.socket.send(self.addr, &wire, end)?;
            }
            self.ack_due = false;
            self.ack_at = now + Duration::from_millis(1);
        }
        if self.application_closed {
            return Ok(());
        }
        if self.data.as_ref().unwrap().remaining() <= 64
            || self.feedback.as_ref().unwrap().remaining() <= 64
        {
            return Err(io::Error::other(
                "session record budget exhausted; reconnect required",
            ));
        }
        if self.timer().is_some_and(|due| due <= now) {
            self.on_timeout();
        } else {
            self.fast_loss(now);
        }
        let repair = self
            .rescue
            .filter(|n| self.pending[n].charge == 0)
            .or_else(|| {
                if self.rescue.is_some() {
                    None
                } else {
                    self.pending
                        .iter()
                        .find(|(_, s)| s.charge == 0)
                        .map(|(&n, _)| n)
                }
            });
        if let Some(number) = repair {
            let sent = self.pending.get_mut(&number).unwrap();
            if sent.attempts >= 8 {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "session reliable retry limit",
                ));
            }
            if self.tokens < sent.wire.len() as f64
                || (self.flight + sent.wire.len()) as f64 > self.cwnd
            {
                return Ok(());
            }
            self.socket.send(self.addr, &sent.wire, end)?;
            if sent.attempts == 0 {
                self.stats.sent_records += 1;
                self.stats.sent_bytes = self.tx_app;
            } else {
                self.stats.retransmissions += 1;
                self.stats.fast_retransmissions += u64::from(sent.fast_repair);
            }
            sent.attempts += 1;
            self.serial += 1;
            sent.serial = self.serial;
            sent.last = now;
            sent.due = now + self.rto;
            sent.charge = sent.wire.len();
            self.flight += sent.charge;
            self.tokens -= sent.wire.len() as f64;
            sent.fast_repair = false;
            let wire = sent.wire.clone();
            self.remember_sent(&wire);
            return Ok(());
        }
        if self.rescue.is_some() {
            return Ok(());
        }
        self.flush_more = false;
        for sent_now in 0..FLUSH_RECORDS {
            if end.saturating_duration_since(Instant::now()) < Duration::from_micros(100) {
                break;
            }
            if self.data.as_ref().unwrap().remaining() <= 64 {
                break;
            }
            let next = self.data.as_ref().unwrap().next_number();
            let oldest = self.pending.first_key_value().map_or(next, |(&n, _)| n);
            let span = next - oldest;
            if span >= WINDOW || self.flight as f64 + SMSS > self.cwnd || self.tokens < SMSS {
                break;
            }
            let Some(plain) = self.choose_frame(span >= WINDOW - 64) else {
                break;
            };
            let open = (plain[0] == OPEN).then(|| u64_at(&plain, 1));
            let close = (plain[0] == CLOSE).then(|| u16_at(&plain, 1));
            let wire = self.data.as_mut().unwrap().seal(&plain)?;
            self.remember_sent(&wire);
            let size = wire.len();
            let now = Instant::now();
            self.pending.insert(
                next,
                Sent {
                    wire,
                    last: now,
                    due: now + self.rto,
                    attempts: 0,
                    open,
                    close,
                    charge: 0,
                    serial: 0,
                    fast_episode: None,
                    fast_repair: false,
                },
            );
            // Retain the sealed image on a soft tick expiration. The repair
            // path sends it on the next tick without consuming a nonce again.
            self.socket
                .send(self.addr, &self.pending[&next].wire, end)?;
            let sent = self.pending.get_mut(&next).unwrap();
            self.serial += 1;
            sent.serial = self.serial;
            sent.attempts = 1;
            sent.charge = size;
            self.tokens -= size as f64;
            self.flight += size;
            self.stats.sent_records += 1;
            self.stats.sent_bytes = self.tx_app;
            // Ending only at the per-flush cap means more may be sendable now;
            // the pump must not sleep out a pacing wake with tokens in hand.
            self.flush_more = sent_now + 1 == FLUSH_RECORDS;
        }
        Ok(())
    }
    fn remember_sent(&mut self, wire: &[u8]) {
        let hash: [u8; 32] = Sha256::digest(wire).into();
        if self.echoes.insert(hash) {
            self.echo_order.push_back(hash);
            if self.echo_order.len() > 32768 {
                self.echoes.remove(&self.echo_order.pop_front().unwrap());
            }
        }
    }
    fn snapshot(&mut self) -> io::Result<()> {
        // Seal lazily when the ACK is transmitted: at most one feedback record
        // per sent ACK, not one per accepted record that is then overwritten.
        self.ack_stale = true;
        self.ack_due = true;
        Ok(())
    }
    fn seal_ack(&mut self) -> io::Result<()> {
        if !self.ack_stale {
            return Ok(());
        }
        let count = self
            .rx_seen
            .last()
            .map_or(0, |n| ((n - self.rx_base) / 8 + 1) as usize);
        let mut plain = frame(ACK, self.rx_base);
        plain.extend_from_slice(&(count as u16).to_be_bytes());
        plain.resize(11 + count, 0);
        for n in &self.rx_seen {
            let bit = (n - self.rx_base) as usize;
            plain[11 + bit / 8] |= 1 << (bit % 8);
        }
        self.ack_wire = Some(self.feedback.as_mut().unwrap().seal(&plain)?);
        self.ack_stale = false;
        Ok(())
    }
    fn acknowledge(&mut self, plain: &[u8]) -> io::Result<()> {
        self.acknowledge_at(plain, Instant::now())
    }
    fn acknowledge_at(&mut self, plain: &[u8], now: Instant) -> io::Result<()> {
        if plain.len() < 11 || plain[0] != ACK {
            return Err(invalid("invalid session ACK"));
        }
        let base = u64_at(plain, 1);
        let len = u16_at(plain, 9) as usize;
        if len > 1024
            || plain.len() != 11 + len
            || (len > 0 && (plain[11] & 1 != 0 || plain.last() == Some(&0)))
        {
            return Err(invalid("noncanonical session ACK"));
        }
        let next = self.data.as_ref().unwrap().next_number();
        if base > next {
            return Err(invalid("ACK names an undispatched record"));
        }
        let mut acked = self
            .pending
            .range(..base)
            .map(|(&n, _)| n)
            .collect::<Vec<_>>();
        for (byte, &mask) in plain[11..].iter().enumerate() {
            for bit in 0..8 {
                if mask & (1 << bit) != 0 {
                    let n = base
                        .checked_add((byte * 8 + bit) as u64)
                        .ok_or_else(|| invalid("ACK number overflow"))?;
                    if n >= next {
                        return Err(invalid("ACK names an undispatched record"));
                    }
                    acked.push(n);
                }
            }
        }
        self.refill(now);
        let recovering = self.recovery.is_some();
        let mut growth = 0;
        let mut sample = None;
        for number in acked {
            if let Some(sent) = self.pending.remove(&number) {
                self.flight -= sent.charge;
                growth += sent.charge;
                if self.rescue == Some(number) {
                    self.rescue = if sent.charge == 0 {
                        self.pending.first_key_value().map(|(&n, _)| n)
                    } else {
                        None
                    };
                }
                if sent.attempts == 1 {
                    sample = Some(sample.map_or(sent.last, |old: Instant| old.max(sent.last)));
                    // An ACK for retransmitted ciphertext cannot identify its
                    // physical attempt, so only first sends are loss witnesses.
                    if !self.evidence.contains(&sent.serial) {
                        self.evidence.push(sent.serial);
                        self.evidence.sort_unstable();
                        if self.evidence.len() > 3 {
                            self.evidence.remove(0);
                        }
                    }
                }
                if let Some(id) = sent.open {
                    self.streams.get_mut(&id).unwrap().ready = true;
                }
                if let Some(code) = sent.close {
                    if !self.application_closed {
                        self.events.push_back(Event::Closed { code });
                    }
                    self.application_closed = true;
                }
            }
        }
        if self.rescue.is_some_and(|n| !self.pending.contains_key(&n)) {
            self.rescue = self.pending.first_key_value().map(|(&n, _)| n);
        }
        if let Some(last) = sample {
            self.sample(now.saturating_duration_since(last).as_secs_f64());
        }
        if self.rescue.is_none() && (!recovering || self.after_timeout) {
            let growth = growth as f64;
            let slow = (self.threshold - self.cwnd).max(0.).min(growth);
            self.cwnd += slow;
            self.cwnd = (self.cwnd + SMSS * (growth - slow) / self.cwnd).min(8. * 1024. * 1024.);
        }
        let oldest = self.pending.first_key_value().map_or(next, |(&n, _)| n);
        if self.recovery.is_some_and(|end| oldest > end) {
            self.recovery = None;
            self.after_timeout = false;
        }
        self.fast_loss(now);
        Ok(())
    }
    fn receive_frame(&mut self, p: &[u8]) -> io::Result<()> {
        let kind = *p.first().ok_or_else(|| invalid("empty session frame"))?;
        match kind {
            DIRECT => {
                if p.len() < 12 {
                    return Err(invalid("truncated Direct"));
                }
                let len = u16_at(p, 10) as usize;
                Priority::parse(p[9])?;
                if u64_at(p, 1) == 0
                    || len > MAX_DIRECT
                    || p.len() != 12 + len
                    || self.rx_app + len as u64 > self.consumed + CONNECTION_CREDIT
                {
                    return Err(invalid("invalid Direct size or credit"));
                }
                self.rx_app += len as u64;
                self.rx_items += 1;
                self.events.push_back(Event::Direct {
                    id: u64_at(p, 1),
                    data: p[12..].to_vec(),
                });
            }
            OPEN => {
                if p.len() != 10 {
                    return Err(invalid("invalid STREAM_OPEN"));
                }
                let id = u64_at(p, 1);
                let priority = Priority::parse(p[9])?;
                if id == 0
                    || id % 2 != u64::from(!self.client)
                    || self.streams.contains_key(&id)
                    || self
                        .streams
                        .keys()
                        .filter(|known| **known % 2 == u64::from(!self.client))
                        .count()
                        >= MAX_STREAMS
                {
                    return Err(invalid("invalid remote stream ID"));
                }
                self.streams.insert(id, Stream::new(priority, true));
                self.events.push_back(Event::StreamOpened {
                    stream: id,
                    priority,
                });
            }
            DATA => {
                if p.len() < 19 {
                    return Err(invalid("truncated STREAM_DATA"));
                }
                let id = u64_at(p, 1);
                let offset = u64_at(p, 9);
                let len = u16_at(p, 17) as usize;
                let end = offset
                    .checked_add(len as u64)
                    .filter(|n| *n <= MAX_OFFSET)
                    .ok_or_else(|| invalid("stream offset overflow"))?;
                if len == 0 || len > MAX_DIRECT || p.len() != 19 + len {
                    return Err(invalid("invalid STREAM_DATA length"));
                }
                let stream = self
                    .streams
                    .get_mut(&id)
                    .ok_or_else(|| invalid("DATA for unknown stream"))?;
                if stream.rx_reset {
                    if end > stream.rx_final.unwrap() {
                        return Err(invalid("DATA exceeds reset final size"));
                    }
                    return Ok(());
                }
                if offset < stream.rx_next
                    || end > stream.rx_consumed + STREAM_CREDIT
                    || stream.rx_final.is_some_and(|n| end > n)
                    || stream
                        .rx_parts
                        .range(..=offset)
                        .next_back()
                        .is_some_and(|(&s, b)| s + b.len() as u64 > offset)
                    || stream
                        .rx_parts
                        .range(offset..)
                        .next()
                        .is_some_and(|(&s, _)| s < end)
                    || self.rx_app + len as u64 > self.consumed + CONNECTION_CREDIT
                {
                    return Err(invalid("invalid stream extent or credit"));
                }
                stream.rx_parts.insert(offset, p[19..].to_vec());
                stream.rx_received += len as u64;
                self.rx_app += len as u64;
                self.rx_items += 1;
                while let Some(data) = stream.rx_parts.remove(&stream.rx_next) {
                    let offset = stream.rx_next;
                    stream.rx_next += data.len() as u64;
                    self.events.push_back(Event::StreamData {
                        stream: id,
                        offset,
                        data,
                    });
                }
                if stream.rx_final == Some(stream.rx_next) && !stream.rx_finished {
                    stream.rx_finished = true;
                    self.events.push_back(Event::StreamFinished { stream: id });
                }
            }
            FIN | RESET => {
                if p.len() != if kind == FIN { 17 } else { 19 } {
                    return Err(invalid("invalid stream final frame"));
                }
                let id = u64_at(p, 1);
                let final_offset = u64_at(p, 9);
                let stream = self
                    .streams
                    .get_mut(&id)
                    .ok_or_else(|| invalid("final frame for unknown stream"))?;
                let high = stream
                    .rx_parts
                    .last_key_value()
                    .map_or(stream.rx_next, |(&s, b)| s + b.len() as u64);
                if final_offset > MAX_OFFSET
                    || final_offset < high
                    || final_offset > stream.rx_consumed + STREAM_CREDIT
                    || stream.rx_final.is_some()
                    || stream.rx_reset
                {
                    return Err(invalid("inconsistent stream final offset"));
                }
                stream.rx_final = Some(final_offset);
                if kind == FIN {
                    if stream.rx_finished {
                        return Err(invalid("duplicate stream final frame"));
                    }
                    if stream.rx_next == final_offset {
                        stream.rx_finished = true;
                        self.events.push_back(Event::StreamFinished { stream: id });
                    }
                } else {
                    let missing = final_offset - stream.rx_received;
                    if self.rx_app + missing > self.consumed + CONNECTION_CREDIT {
                        return Err(invalid("RESET exceeds connection credit"));
                    }
                    self.rx_app += missing;
                    self.consumed += final_offset - stream.rx_consumed;
                    stream.rx_consumed = final_offset;
                    stream.rx_received = final_offset;
                    stream.rx_reset = true;
                    stream.rx_finished = true;
                    self.rx_items -= stream.rx_parts.len();
                    stream.rx_parts.clear();
                    self.events.retain(|e| {
                        let discard = matches!(e, Event::StreamData { stream, .. } | Event::StreamFinished { stream } if *stream == id);
                        if discard && matches!(e, Event::StreamData { .. }) { self.rx_items -= 1; }
                        !discard
                    });
                    self.events.push_back(Event::StreamReset {
                        stream: id,
                        code: u16_at(p, 17),
                    });
                    self.add_credit(id, true);
                }
            }
            CREDIT => {
                if p.len() != 25 {
                    return Err(invalid("invalid CREDIT"));
                }
                let connection = u64_at(p, 1);
                let id = u64_at(p, 9);
                let count = u64_at(p, 17);
                if connection > self.tx_app || count > connection {
                    return Err(invalid(
                        "CREDIT exceeds dispatched bytes or connection consumption",
                    ));
                }
                if id == 0 {
                    if count != 0 {
                        return Err(invalid("invalid connection CREDIT"));
                    }
                } else {
                    let stream = self
                        .streams
                        .get_mut(&id)
                        .ok_or_else(|| invalid("CREDIT for unknown stream"))?;
                    if count > stream.tx_sent {
                        return Err(invalid("stream CREDIT exceeds dispatched bytes"));
                    }
                    stream.peer_consumed = stream.peer_consumed.max(count);
                }
                self.peer_consumed = self.peer_consumed.max(connection);
            }
            CLOSE => {
                if p.len() != 3 {
                    return Err(invalid("invalid CLOSE"));
                }
                if !self.application_closed {
                    self.events.push_back(Event::Closed { code: u16_at(p, 1) });
                }
                self.application_closed = true;
                self.pending.clear();
                self.flight = 0;
                self.rescue = None;
                self.recovery = None;
                self.controls.clear();
                self.credits.clear();
                for direct in &mut self.directs {
                    direct.clear();
                }
                for stream in self.streams.values_mut() {
                    stream.tx.clear();
                    stream.tx_fin_sent = true;
                }
                self.queued_bytes = 0;
                self.queued_items = 0;
            }
            _ => return Err(invalid("unknown session frame")),
        }
        self.stats.received_bytes = self.rx_app;
        Ok(())
    }
    fn packet(&mut self, source: SocketAddr, raw: Vec<u8>, end: Instant) -> io::Result<()> {
        if source != self.addr {
            return Ok(());
        }
        let image: [u8; 32] = Sha256::digest(&raw).into();
        if self.echoes.contains(&image) {
            return Ok(());
        }
        if self.base_open.as_ref().is_some_and(|p| p == &raw) {
            if Instant::now() >= self.base_reply_at {
                self.socket
                    .send(self.addr, self.base_ready.as_ref().unwrap(), end)?;
                self.base_reply_at = Instant::now() + Duration::from_millis(100);
            }
            return Ok(());
        }
        let Ok((wire::RECORD, sid, body)) = wire::parse_for_suite(&raw, self.socket.suite()) else {
            return Ok(());
        };
        if body.len() < 24 {
            return Ok(());
        }
        if sid == self.feedback_sid {
            if self.ack_wire.as_ref().is_some_and(|wire| wire == &raw) {
                return Ok(());
            }
            if let Some(plain) = self.feedback.as_mut().unwrap().try_open(&raw)? {
                self.acknowledge(&plain)?;
            }
            return Ok(());
        }
        if sid != self.data_sid {
            return Ok(());
        }
        let number = transport::authenticated_sequence(&raw);
        if self
            .pending
            .get(&number)
            .is_some_and(|sent| sent.wire == raw)
        {
            return Ok(());
        }
        if self.recent.get(&number).is_some_and(|p| p == &raw) {
            self.ack_due = true;
            return Ok(());
        }
        if self.application_closed {
            return Ok(());
        }
        if number < self.rx_base || number - self.rx_base >= WINDOW {
            return Ok(());
        }
        let room = self.rx_items < MAX_ITEMS;
        let Some(plain) = self.data.as_mut().unwrap().open_if(&raw, |p| {
            room || !matches!(p.first(), Some(&DIRECT) | Some(&DATA))
        })?
        else {
            return Ok(());
        };
        self.receive_frame(&plain)?;
        self.recent.insert(number, raw);
        self.rx_seen.insert(number);
        while self.rx_seen.remove(&self.rx_base) {
            self.rx_base += 1;
        }
        let floor = self.rx_base.saturating_sub(WINDOW);
        while self
            .recent
            .first_key_value()
            .is_some_and(|(&n, _)| n < floor)
        {
            self.recent.pop_first();
        }
        self.stats.received_records += 1;
        self.snapshot()?;
        // The Closed event may cause the caller to release the connection.
        // Its final ACK must therefore be eligible before returning that event.
        if plain[0] == CLOSE {
            self.ack_at = Instant::now();
        }
        Ok(())
    }
    /// Drive traffic in both directions until an application event or the deadline.
    pub fn poll(&mut self, end: Instant) -> io::Result<Option<Event>> {
        if self.failed {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "session failed"));
        }
        let result = match self.poll_inner(end) {
            Err(e) if e.kind() == io::ErrorKind::TimedOut && Instant::now() >= end => {
                Ok(self.pop_event())
            }
            result => result,
        };
        if result.is_err() {
            self.failed = true;
            self.data = None;
            self.feedback = None;
        }
        result
    }
    fn poll_inner(&mut self, end: Instant) -> io::Result<Option<Event>> {
        let mut due_polls = 2;
        loop {
            if Instant::now() >= end {
                return Ok(self.pop_event());
            }
            let due = self
                .recovery_timer()
                .is_some_and(|due| due <= Instant::now());
            if !due {
                due_polls = 2;
            }
            if due && due_polls > 0 {
                due_polls -= 1;
                if let Some((addr, raw)) = self.socket.poll_session(end)? {
                    self.packet(addr, raw, end)?;
                    continue;
                }
                due_polls = 0;
            }
            self.flush(end)?;
            if let Some(event) = self.pop_event() {
                return Ok(Some(event));
            }
            if let Some((addr, raw)) = self.socket.poll_session(end)? {
                self.packet(addr, raw, end)?;
                continue;
            }
            if std::mem::take(&mut self.flush_more) {
                continue;
            }
            let now = Instant::now();
            let mut wake = end;
            if let Some(due) = self.recovery_timer() {
                wake = wake.min(due.max(now + Duration::from_millis(1)));
            }
            if self.ack_due {
                wake = wake.min(self.ack_at);
            }
            let sendable = self.flight as f64 + SMSS <= self.cwnd
                && self.rescue.is_none_or(|n| self.pending[&n].charge == 0);
            if sendable
                && (self.has_app_work()
                    || self.pending.values().any(|s| s.charge == 0)
                    || !self.controls.is_empty()
                    || !self.credits.is_empty()
                    || self.close_requested.is_some() && !self.close_sent)
            {
                let rate = self.cwnd / self.srtt.unwrap_or(0.1).max(0.001);
                let delay = ((SMSS - self.tokens).max(0.) / rate).max(0.001);
                wake = wake.min(now + Duration::from_secs_f64(delay));
            }
            match self.socket.read_session(wake.min(end)) {
                Ok((addr, raw)) => self.packet(addr, raw, end)?,
                Err(e)
                    if e.kind() == io::ErrorKind::TimedOut
                        || transport::asynchronous_route_error(&e) => {}
                Err(e) => return Err(e),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::Keypair;
    use std::cell::{Cell, RefCell};

    #[derive(Default)]
    struct Capture(RefCell<Vec<Vec<u8>>>, Cell<bool>);
    impl DatagramIo for Capture {
        fn send(&self, _: SocketAddr, raw: &[u8], _: Instant) -> io::Result<()> {
            if self.1.replace(false) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "injected write timeout",
                ));
            }
            self.0.borrow_mut().push(raw.to_vec());
            Ok(())
        }
        fn read(&self, _: Instant) -> io::Result<(SocketAddr, Vec<u8>)> {
            Err(io::Error::new(io::ErrorKind::TimedOut, "capture"))
        }
    }
    impl Capture {
        fn take(&self) -> Vec<Vec<u8>> {
            std::mem::take(&mut *self.0.borrow_mut())
        }
    }
    fn owners<'a>(
        left: &'a Capture,
        right: &'a Capture,
    ) -> (Connection<'a>, Connection<'a>, SocketAddr, Instant) {
        let ((cd, cf), (sd, sf)) = Records::session_test_pair();
        let addr = "127.0.0.1:49371".parse().unwrap();
        (
            Connection::new(left, addr, true, cd, cf, None, None),
            Connection::new(right, addr, false, sd, sf, None, None),
            addr,
            Instant::now() + Duration::from_secs(5),
        )
    }
    fn flush_queued(connection: &mut Connection<'_>, end: Instant) {
        for _ in 0..100 {
            connection.tokens = 2400.;
            connection.cwnd = 8. * 1024. * 1024.;
            connection.flush(end).unwrap();
            if connection.queued_items == 0
                && connection.controls.is_empty()
                && !connection
                    .streams
                    .values()
                    .any(|s| s.ready && s.tx_finish && !s.tx_fin_sent)
            {
                return;
            }
        }
        panic!("fixture did not drain");
    }
    fn ack_peer(
        from: &mut Connection<'_>,
        capture: &Capture,
        to: &mut Connection<'_>,
        addr: SocketAddr,
        end: Instant,
    ) {
        from.ack_at = Instant::now();
        from.tokens = 2400.;
        from.flush(end).unwrap();
        for packet in capture.take() {
            to.packet(addr, packet, end).unwrap();
        }
    }
    fn ack_message(base: u64, bits: u8) -> Vec<u8> {
        let mut value = frame(ACK, base);
        value.extend_from_slice(&u16::from(bits != 0).to_be_bytes());
        if bits != 0 {
            value.push(bits);
        }
        value
    }

    #[test]
    fn stream_reordering_does_not_block_other_streams_and_duplicates_reuse_ack() {
        let left = Capture::default();
        let right = Capture::default();
        let (mut a, mut b, addr, end) = owners(&left, &right);
        let x = a.open_stream(Priority::Normal).unwrap();
        let y = a.open_stream(Priority::Normal).unwrap();
        flush_queued(&mut a, end);
        let mut opens = left.take();
        opens.reverse();
        for p in opens {
            b.packet(addr, p, end).unwrap();
        }
        ack_peer(&mut b, &right, &mut a, addr, end);
        while b.pop_event().is_some() {}
        a.write_stream(x, &vec![11; 2500]).unwrap();
        a.finish_stream(x).unwrap();
        a.write_stream(y, b"other stream").unwrap();
        a.finish_stream(y).unwrap();
        flush_queued(&mut a, end);
        let mut packets = left.take();
        let hole = packets.remove(0);
        let duplicate = packets[0].clone();
        packets.reverse();
        for p in packets {
            b.packet(addr, p, end).unwrap();
        }
        let mut early = Vec::new();
        while let Some(e) = b.pop_event() {
            early.push(e);
        }
        assert!(
            early
                .iter()
                .any(|e| matches!(e,Event::StreamFinished{stream} if *stream==y))
        );
        assert!(
            !early
                .iter()
                .any(|e| matches!(e,Event::StreamData{stream,..} if *stream==x))
        );
        let fresh = b.feedback.as_ref().unwrap().next_number();
        b.packet(addr, duplicate, end).unwrap();
        assert_eq!(b.feedback.as_ref().unwrap().next_number(), fresh);
        b.packet(addr, hole, end).unwrap();
        let mut bytes = Vec::new();
        let mut finished = false;
        while let Some(e) = b.pop_event() {
            match e {
                Event::StreamData {
                    stream,
                    offset,
                    data,
                } if stream == x => {
                    assert_eq!(offset as usize, bytes.len());
                    bytes.extend(data);
                }
                Event::StreamFinished { stream } if stream == x => finished = true,
                _ => panic!("unexpected replay or cross-stream event"),
            }
        }
        assert_eq!(bytes, vec![11; 2500]);
        assert!(finished);
        ack_peer(&mut b, &right, &mut a, addr, end);
        assert!(a.pending.is_empty());
    }

    #[test]
    fn reserved_slots_dispatch_ready_fin_reset_and_preserve_control_burst_fairness() {
        let left = Capture::default();
        let right = Capture::default();
        let (mut a, _, _, _) = owners(&left, &right);
        let bulk = a.open_stream(Priority::Bulk).unwrap();
        let finished = a.open_stream(Priority::Bulk).unwrap();
        let reset = a.open_stream(Priority::Bulk).unwrap();
        let waiting = a.open_stream(Priority::Bulk).unwrap();
        a.controls.clear();
        for id in [bulk, finished, reset] {
            a.streams.get_mut(&id).unwrap().ready = true;
        }
        a.write_stream(bulk, b"blocked bulk payload").unwrap();
        a.finish_stream(finished).unwrap();
        a.write_stream(reset, b"discard queued payload").unwrap();
        a.reset_stream(reset, 23).unwrap();
        a.finish_stream(waiting).unwrap();
        a.tx_app = CONNECTION_CREDIT;
        a.control_burst = 7;

        let fin = a.choose_frame(true).unwrap();
        assert_eq!((fin[0], u64_at(&fin, 1)), (FIN, finished));
        assert_eq!(a.control_burst, 8);
        let cancellation = a.choose_frame(true).unwrap();
        assert_eq!((cancellation[0], u64_at(&cancellation, 1)), (RESET, reset));
        assert_eq!(u16_at(&cancellation, 17), 23);
        assert_eq!(a.control_burst, 9);
        assert!(a.choose_frame(true).is_none());
        assert!(!a.streams[&waiting].tx_fin_sent);
        assert_eq!(a.queued_items, 1);
        assert_eq!(a.tx_app, CONNECTION_CREDIT);

        a.streams.get_mut(&waiting).unwrap().ready = true;
        a.tx_app = 0;
        a.queue_direct(b"interactive", Priority::Interactive)
            .unwrap();
        assert_eq!(a.choose_frame(false).unwrap()[0], DIRECT);
        assert_eq!(a.control_burst, 0);
        let fin = a.choose_frame(false).unwrap();
        assert_eq!((fin[0], u64_at(&fin, 1)), (FIN, waiting));
        assert_eq!(a.control_burst, 1);
        assert_eq!(a.queued_items, 1);
    }

    #[test]
    fn reset_accounts_missing_bytes_and_keeps_opposite_stream_direction_usable() {
        let left = Capture::default();
        let right = Capture::default();
        let (mut a, mut b, addr, end) = owners(&left, &right);
        let id = a.open_stream(Priority::Normal).unwrap();
        flush_queued(&mut a, end);
        for p in left.take() {
            b.packet(addr, p, end).unwrap();
        }
        ack_peer(&mut b, &right, &mut a, addr, end);
        b.pop_event();
        a.write_stream(id, &vec![17; 3000]).unwrap();
        flush_queued(&mut a, end);
        let mut payloads = left.take();
        let last = payloads.pop().unwrap();
        b.packet(addr, last, end).unwrap();
        assert_eq!(b.rx_items, 1);
        a.reset_stream(id, 42).unwrap();
        flush_queued(&mut a, end);
        for p in left.take() {
            b.packet(addr, p, end).unwrap();
        }
        assert!(matches!(b.pop_event(),Some(Event::StreamReset{stream,code:42}) if stream==id));
        assert_eq!((b.rx_app, b.consumed, b.rx_items), (3000, 3000, 0));
        for p in payloads {
            b.packet(addr, p, end).unwrap();
        }
        assert!(b.pop_event().is_none());
        assert_eq!(b.rx_app, 3000);
        b.write_stream(id, b"reverse half survives").unwrap();
        b.finish_stream(id).unwrap();
        flush_queued(&mut b, end);
        for p in right.take() {
            a.packet(addr, p, end).unwrap();
        }
        let mut got = Vec::new();
        while let Some(e) = a.pop_event() {
            if let Event::StreamData { data, .. } = e {
                got.extend(data);
            }
        }
        assert_eq!(got, b"reverse half survives");
        assert_eq!(a.peer_consumed, 3000);
    }

    #[test]
    fn malformed_ack_is_atomic_and_record_exhaustion_drops_all_traffic_owners() {
        let left = Capture::default();
        let right = Capture::default();
        let (mut a, mut b, addr, end) = owners(&left, &right);
        a.queue_direct(b"pending", Priority::Normal).unwrap();
        flush_queued(&mut a, end);
        let invalid = [
            &[ACK],
            &1u64.to_be_bytes()[..],
            &1u16.to_be_bytes()[..],
            &[2],
        ]
        .concat();
        let raw = b.feedback.as_mut().unwrap().seal(&invalid).unwrap();
        assert!(a.packet(addr, raw, end).is_err());
        assert_eq!(a.pending.len(), 1);
        a.data.as_mut().unwrap().exhaust_session_test_budget();
        assert!(a.poll(end).is_err());
        assert!(a.failed && a.data.is_none() && a.feedback.is_none());
        assert!(a.queue_direct(b"after failure", Priority::Normal).is_err());
    }

    #[test]
    fn timeout_reuses_ciphertext_and_gates_rescue_without_duplicate_ack_growth() {
        let left = Capture::default();
        let right = Capture::default();
        let (mut a, mut b, addr, end) = owners(&left, &right);
        a.queue_direct(&vec![5; 800], Priority::Normal).unwrap();
        a.queue_direct(&vec![6; 800], Priority::Normal).unwrap();
        a.flush(end).unwrap();
        let originals = left.take();
        assert_eq!(originals.len(), 2);
        for s in a.pending.values_mut() {
            s.due = Instant::now() - Duration::from_millis(1);
        }
        a.tokens = 2400.;
        a.flush(end).unwrap();
        let repair = left.take();
        assert_eq!(repair, vec![originals[0].clone()]);
        assert_eq!(a.cwnd, 1200.);
        assert_eq!(a.rescue, Some(0));
        assert_eq!(a.flight, repair[0].len());
        assert_eq!(a.pending[&1].charge, 0);
        a.flush(end).unwrap();
        assert!(left.take().is_empty());
        let snapshot = [
            &[ACK],
            &0u64.to_be_bytes()[..],
            &1u16.to_be_bytes()[..],
            &[2],
        ]
        .concat();
        let stale = b.feedback.as_mut().unwrap().seal(&snapshot).unwrap();
        a.packet(addr, stale.clone(), end).unwrap();
        assert_eq!(a.cwnd, 1200.);
        assert_eq!(a.pending.len(), 1);
        a.packet(addr, stale, end).unwrap();
        assert_eq!(a.cwnd, 1200.);
        let complete = [&[ACK], &2u64.to_be_bytes()[..], &0u16.to_be_bytes()[..]].concat();
        let raw = b.feedback.as_mut().unwrap().seal(&complete).unwrap();
        a.packet(addr, raw, end).unwrap();
        assert!(a.pending.is_empty());
        assert_eq!(a.flight, 0);
        assert_eq!(a.rescue, None);
        assert_eq!(a.cwnd, 1200. + repair[0].len() as f64);
        assert_eq!(a.stats().timeout_events, 1);
        assert_eq!(a.stats().fast_retransmissions, 0);
        assert!(!a.stats().recovery_active);
    }

    #[test]
    fn fast_loss_uses_three_physical_witnesses_and_repairs_once_per_episode() {
        let left = Capture::default();
        let right = Capture::default();
        let (mut a, _, _, end) = owners(&left, &right);
        for _ in 0..5 {
            a.queue_direct(&[7; 1000], Priority::Normal).unwrap();
        }
        flush_queued(&mut a, end);
        let originals = left.take();
        let start = Instant::now();
        for entry in a.pending.values_mut() {
            entry.last = start;
            entry.due = start + Duration::from_secs(1);
        }
        a.cwnd = 12000.;
        a.sample(0.1);
        let early = start + Duration::from_millis(50);
        a.acknowledge_at(&ack_message(0, 0b11100), early).unwrap();
        assert_eq!(a.evidence.len(), 3);
        assert!(a.loss_timer().unwrap() > early);
        assert_eq!(a.stats().fast_loss_records, 0);
        a.fast_loss(start + Duration::from_millis(200));
        assert_eq!(a.stats().fast_loss_records, 2);
        assert_eq!(a.stats().recovery_events, 1);
        assert_eq!(a.flight, 0);
        assert_eq!(a.pending[&0].due, start + Duration::from_secs(1));
        a.refilled = Instant::now();
        a.tokens = 2400.;
        a.flush(end).unwrap();
        assert_eq!(left.take(), vec![originals[0].clone()]);
        a.tokens = 2400.;
        a.flush(end).unwrap();
        assert_eq!(left.take(), vec![originals[1].clone()]);
        assert_eq!(a.stats().fast_retransmissions, 2);
        assert_eq!(a.stats().timeout_events, 0);
        for _ in 0..3 {
            a.queue_direct(b"fresh", Priority::Normal).unwrap();
            a.tokens = 2400.;
            a.flush(end).unwrap();
        }
        a.acknowledge_at(
            &ack_message(0, 0b11100000),
            start + Duration::from_millis(250),
        )
        .unwrap();
        let cwnd = a.cwnd;
        a.fast_loss(start + Duration::from_millis(500));
        assert_eq!(a.stats().fast_loss_records, 2);
        assert_eq!(a.cwnd, cwnd);
        let sample = a.srtt;
        a.acknowledge_at(&ack_message(8, 0), start + Duration::from_millis(500))
            .unwrap();
        assert!(a.pending.is_empty());
        assert!(!a.stats().recovery_active);
        assert_eq!(a.srtt, sample);
    }

    #[test]
    fn duplicate_ack_and_short_reordering_do_not_declare_loss() {
        let left = Capture::default();
        let right = Capture::default();
        let (mut a, _, _, end) = owners(&left, &right);
        for _ in 0..4 {
            a.queue_direct(b"packet", Priority::Normal).unwrap();
        }
        flush_queued(&mut a, end);
        let start = Instant::now();
        for entry in a.pending.values_mut() {
            entry.last = start;
        }
        a.sample(0.1);
        let early = start + Duration::from_millis(50);
        let snapshot = ack_message(0, 2);
        a.acknowledge_at(&snapshot, early).unwrap();
        let cwnd = a.cwnd;
        for _ in 0..20 {
            a.acknowledge_at(&snapshot, early).unwrap();
        }
        assert_eq!(a.evidence.len(), 1);
        assert_eq!(a.cwnd, cwnd);
        assert!(a.loss_timer().is_none());
        a.acknowledge_at(&ack_message(0, 0b1110), early).unwrap();
        assert!(a.loss_timer().unwrap() > early);
        a.acknowledge_at(&ack_message(4, 0), start + Duration::from_millis(80))
            .unwrap();
        a.fast_loss(start + Duration::from_millis(300));
        assert!(a.loss_timer().is_none());
        assert_eq!(a.stats().fast_loss_records, 0);
        assert_eq!(a.stats().recovery_events, 0);
    }

    #[test]
    fn loss_cannot_raise_a_small_congestion_window() {
        let left = Capture::default();
        let right = Capture::default();
        let (mut a, _, _, end) = owners(&left, &right);
        for _ in 0..4 {
            a.queue_direct(b"tiny", Priority::Normal).unwrap();
        }
        flush_queued(&mut a, end);
        a.cwnd = SMSS;
        let start = Instant::now();
        for entry in a.pending.values_mut() {
            entry.last = start;
        }
        a.acknowledge_at(&ack_message(0, 0b1110), start + Duration::from_millis(50))
            .unwrap();
        let cwnd = a.cwnd;
        a.fast_loss(start + Duration::from_millis(200));
        assert_eq!(a.stats().fast_loss_records, 1);
        assert!(a.cwnd <= cwnd);
        assert_eq!(a.threshold, 2. * SMSS);
    }

    #[test]
    fn tail_rescue_stays_charged_and_ambiguous_ack_has_no_rtt_sample() {
        let left = Capture::default();
        let right = Capture::default();
        let (mut a, _, _, end) = owners(&left, &right);
        a.sample(0.02);
        a.queue_direct(b"tail", Priority::Normal).unwrap();
        a.flush(end).unwrap();
        let original = left.take();
        assert!(a.loss_timer().is_none());
        a.pending.get_mut(&0).unwrap().due = Instant::now() - Duration::from_millis(1);
        a.tokens = 2400.;
        a.flush(end).unwrap();
        assert_eq!(left.take(), original);
        assert_eq!(a.rescue, Some(0));
        assert!(a.flight as f64 <= a.cwnd);
        assert_eq!(a.stats().timeout_events, 1);
        assert_eq!(a.stats().fast_loss_records, 0);
        let sample = a.srtt;
        a.acknowledge(&ack_message(1, 0)).unwrap();
        assert_eq!(a.srtt, sample);
        assert!(a.evidence.is_empty());
        assert!(!a.stats().recovery_active);
    }

    #[test]
    fn fast_repair_keeps_timeout_escape_and_stale_ack_retargets_rescue() {
        let left = Capture::default();
        let right = Capture::default();
        let (mut a, _, _, end) = owners(&left, &right);
        for _ in 0..5 {
            a.queue_direct(b"packet", Priority::Normal).unwrap();
        }
        flush_queued(&mut a, end);
        let start = Instant::now();
        for entry in a.pending.values_mut() {
            entry.last = start;
            entry.due = start + Duration::from_secs(1);
        }
        a.acknowledge_at(&ack_message(0, 0b11100), start + Duration::from_millis(50))
            .unwrap();
        a.fast_loss(start + Duration::from_millis(200));
        assert_eq!(a.stats().repair_records, 2);
        assert_eq!(a.timer(), Some(start + Duration::from_secs(1)));
        a.on_timeout();
        a.acknowledge_at(&ack_message(1, 0), start + Duration::from_millis(1100))
            .unwrap();
        assert_eq!(a.rescue, Some(1));
        assert_eq!(a.cwnd, SMSS);
        a.refilled = Instant::now();
        a.tokens = 2400.;
        a.flush(end).unwrap();
        assert_eq!(a.flight, a.pending[&1].wire.len());
        assert_eq!(a.stats().fast_retransmissions, 0);
    }

    #[test]
    fn receive_metadata_backpressure_does_not_spend_replay_state() {
        let left = Capture::default();
        let right = Capture::default();
        let (mut a, mut b, addr, end) = owners(&left, &right);
        a.queue_direct(b"", Priority::Normal).unwrap();
        a.flush(end).unwrap();
        let raw = left.take().pop().unwrap();
        b.rx_items = MAX_ITEMS;
        b.packet(addr, raw.clone(), end).unwrap();
        assert_eq!(b.rx_base, 0);
        assert_eq!(b.feedback.as_ref().unwrap().next_number(), 0);
        assert!(b.events.is_empty());
        b.rx_items = 0;
        b.packet(addr, raw, end).unwrap();
        assert_eq!(b.rx_base, 1);
        assert!(matches!(b.pop_event(),Some(Event::Direct{data,..}) if data.is_empty()));
        assert_eq!(b.rx_items, 0);
    }

    #[test]
    fn native_same_endpoint_reflections_do_not_spend_either_lane_tag_budget() {
        let left = Capture::default();
        let right = Capture::default();
        let (mut a, mut b, addr, end) = owners(&left, &right);
        a.queue_direct(b"native loopback", Priority::Normal)
            .unwrap();
        a.flush(end).unwrap();
        let data = left.take().pop().unwrap();
        a.echoes.clear();
        a.echo_order.clear();
        for _ in 0..1100 {
            a.packet(addr, data.clone(), end).unwrap();
        }
        a.remember_sent(&data);
        b.packet(addr, data.clone(), end).unwrap();
        b.ack_at = Instant::now();
        b.flush(end).unwrap();
        let feedback = right.take().pop().unwrap();
        a.packet(addr, feedback.clone(), end).unwrap();
        b.echoes.clear();
        b.echo_order.clear();
        assert!(a.pending.is_empty());
        for _ in 0..1100 {
            a.packet(addr, data.clone(), end).unwrap();
            b.packet(addr, feedback.clone(), end).unwrap();
        }
        b.queue_direct(b"still authenticated", Priority::Interactive)
            .unwrap();
        b.tokens = 2400.;
        b.flush(end).unwrap();
        for p in right.take() {
            a.packet(addr, p, end).unwrap();
        }
        assert!(
            matches!(a.pop_event(),Some(Event::Direct{data,..}) if data==b"still authenticated")
        );
    }

    #[test]
    fn terminal_close_ignores_fresh_data_but_replays_its_exact_ack() {
        let left = Capture::default();
        let right = Capture::default();
        let (mut a, mut b, addr, end) = owners(&left, &right);
        a.close(9).unwrap();
        a.flush(end).unwrap();
        let close = left.take().pop().unwrap();
        b.packet(addr, close.clone(), end).unwrap();
        b.flush(end).unwrap();
        let ack = right.take().pop().unwrap();
        assert!(matches!(b.pop_event(), Some(Event::Closed { code: 9 })));

        let mut direct = frame(DIRECT, 1);
        direct.push(Priority::Normal as u8);
        direct.extend_from_slice(&3u16.to_be_bytes());
        direct.extend_from_slice(b"new");
        let mut open = frame(OPEN, 1);
        open.push(Priority::Normal as u8);
        let mut data = frame(DATA, 1);
        data.extend_from_slice(&0u64.to_be_bytes());
        data.extend_from_slice(&3u16.to_be_bytes());
        data.extend_from_slice(b"new");
        for frame in [direct, open, data] {
            let fresh = a.data.as_mut().unwrap().seal(&frame).unwrap();
            b.packet(addr, fresh, end).unwrap();
        }
        assert!(b.pop_event().is_none());
        assert!(b.streams.is_empty());
        assert_eq!((b.rx_app, b.consumed, b.rx_items, b.rx_base), (0, 0, 0, 1));
        assert_eq!(b.stats.received_records, 1);
        assert_eq!(b.feedback.as_ref().unwrap().next_number(), 1);
        assert!(!b.ack_due);

        b.packet(addr, close, end).unwrap();
        assert!(b.ack_due);
        b.ack_at = Instant::now();
        b.flush(end).unwrap();
        assert_eq!(right.take(), vec![ack]);
        assert!(b.pop_event().is_none());
        assert_eq!(b.feedback.as_ref().unwrap().next_number(), 1);
    }

    #[test]
    fn expired_write_retries_sealed_record_without_charging_an_attempt() {
        let left = Capture::default();
        let right = Capture::default();
        let (mut a, _, _, end) = owners(&left, &right);
        a.queue_direct(b"payload", Priority::Interactive).unwrap();
        left.1.set(true);
        assert_eq!(a.flush(end).unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(a.pending[&0].attempts, 0);
        assert_eq!(a.flight, 0);
        assert!(a.timer().is_none());
        let sealed = a.pending[&0].wire.clone();
        a.flush(end).unwrap();
        assert_eq!(left.take(), vec![sealed]);
        assert_eq!(a.pending[&0].attempts, 1);
        assert_eq!(a.stats.retransmissions, 0);
    }

    #[test]
    fn stream_credit_is_coalesced_until_one_step_is_consumed() {
        let left = Capture::default();
        let right = Capture::default();
        let (mut a, mut b, addr, end) = owners(&left, &right);
        let stream = a.open_stream(Priority::Bulk).unwrap();
        flush_queued(&mut a, end);
        for packet in left.take() {
            b.packet(addr, packet, end).unwrap();
        }
        ack_peer(&mut b, &right, &mut a, addr, end);
        assert!(matches!(b.pop_event(), Some(Event::StreamOpened { .. })));
        let step = CREDIT_STREAM_STEP as usize;
        a.write_stream(stream, &vec![3; step]).unwrap();
        flush_queued(&mut a, end);
        for packet in left.take() {
            b.packet(addr, packet, end).unwrap();
        }
        let mut consumed = 0;
        while let Some(Event::StreamData { data, .. }) = b.pop_event() {
            consumed += data.len();
            if consumed < step {
                assert!(b.credits.is_empty(), "credit before one step was consumed");
            }
        }
        assert_eq!(consumed, step);
        assert_eq!(b.credits.get(&stream), Some(&(step as u64, step as u64)));
        let plain = b.choose_frame(true).expect("coalesced CREDIT");
        assert_eq!(plain[0], CREDIT);
        assert_eq!(u64_at(&plain, 1), step as u64);
        assert_eq!(u64_at(&plain, 9), stream);
        assert_eq!(u64_at(&plain, 17), step as u64);
        assert_eq!(b.streams[&stream].rx_advertised, step as u64);
        assert_eq!(b.advertised, step as u64);
        assert!(b.credits.is_empty());
    }

    #[test]
    fn terminal_event_consumption_keeps_accounting_without_issuing_credit() {
        for remote_close in [true, false] {
            let left = Capture::default();
            let right = Capture::default();
            let (mut a, mut b, addr, end) = owners(&left, &right);
            let stream = a.open_stream(Priority::Normal).unwrap();
            flush_queued(&mut a, end);
            for packet in left.take() {
                b.packet(addr, packet, end).unwrap();
            }
            ack_peer(&mut b, &right, &mut a, addr, end);
            assert!(matches!(b.pop_event(), Some(Event::StreamOpened { .. })));
            a.queue_direct(b"direct accepted", Priority::Normal)
                .unwrap();
            a.write_stream(stream, b"stream accepted").unwrap();
            flush_queued(&mut a, end);
            for packet in left.take() {
                b.packet(addr, packet, end).unwrap();
            }
            ack_peer(&mut b, &right, &mut a, addr, end);
            assert_eq!(b.rx_items, 2);
            assert_eq!(b.consumed, 0);

            if remote_close {
                a.close(7).unwrap();
                a.flush(end).unwrap();
                for packet in left.take() {
                    b.packet(addr, packet, end).unwrap();
                }
                b.flush(end).unwrap();
                right.take();
            } else {
                b.close(7).unwrap();
                b.flush(end).unwrap();
                for packet in right.take() {
                    a.packet(addr, packet, end).unwrap();
                }
                a.flush(end).unwrap();
                for packet in left.take() {
                    b.packet(addr, packet, end).unwrap();
                }
            }
            assert!(b.application_closed);
            let outgoing = b.data.as_ref().unwrap().next_number();
            let mut direct = false;
            let mut data = false;
            let mut closed = false;
            while let Some(event) = b.pop_event() {
                match event {
                    Event::Direct { data: bytes, .. } => {
                        assert_eq!(bytes, b"direct accepted");
                        direct = true;
                    }
                    Event::StreamData { data: bytes, .. } => {
                        assert_eq!(bytes, b"stream accepted");
                        data = true;
                    }
                    Event::Closed { code: 7 } => closed = true,
                    _ => panic!("unexpected terminal event"),
                }
            }
            assert!(direct && data && closed);
            assert_eq!((b.rx_items, b.consumed), (0, 30));
            assert_eq!(b.streams[&stream].rx_consumed, 15);
            assert!(b.credits.is_empty());
            b.flush(end).unwrap();
            assert_eq!(b.data.as_ref().unwrap().next_number(), outgoing);
            assert!(right.take().is_empty());
        }
    }

    #[test]
    fn persistent_full_duplex_streams_credit_and_direct_share_one_handshake() {
        let mut server_socket =
            Carrier::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap(), None).unwrap();
        let address = server_socket.local_addr().unwrap();
        let server = crypto::identity(&[103; 32]).unwrap();
        let client = crypto::identity(&[104; 32]).unwrap();
        let server_pin = server.verifying_key();
        let client_pin = client.verifying_key();
        let end = Instant::now() + Duration::from_secs(20);
        let input = (0..700_123).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        std::thread::scope(|scope| {
            let expected = &input;
            let receiver = scope.spawn(move || {
                let mut conn = accept(&mut server_socket, &server, &client_pin, end).unwrap();
                conn.queue_direct(b"server hello", Priority::Interactive)
                    .unwrap();
                let own = conn.open_stream(Priority::Normal).unwrap();
                conn.write_stream(own, &vec![19; 300_111]).unwrap();
                conn.finish_stream(own).unwrap();
                let mut received = Vec::new();
                let mut finished = false;
                let mut direct = 0;
                while !(finished && direct == 2 && conn.is_idle()) {
                    if let Some(event) = conn
                        .poll(end.min(Instant::now() + Duration::from_millis(20)))
                        .unwrap()
                    {
                        match event {
                            Event::Direct { data, .. } => {
                                assert!(data.is_empty() || data == b"client hello");
                                direct += 1;
                            }
                            Event::StreamData {
                                stream,
                                offset,
                                data,
                            } if stream != own => {
                                assert_eq!(offset as usize, received.len());
                                received.extend(data);
                            }
                            Event::StreamFinished { stream } if stream != own => finished = true,
                            _ => {}
                        }
                    }
                    assert!(Instant::now() < end, "server test deadline");
                }
                assert_eq!(received, *expected);
                assert_eq!(conn.stats().handshakes, 1);
                conn.close(7).unwrap();
                while !matches!(conn.poll(end).unwrap(), Some(Event::Closed { code: 7 })) {}
                conn.stats()
            });
            let mut client_socket =
                Carrier::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap(), None).unwrap();
            let mut conn = connect(&mut client_socket, address, &client, &server_pin, end).unwrap();
            conn.queue_direct(b"client hello", Priority::Interactive)
                .unwrap();
            conn.queue_direct(b"", Priority::Normal).unwrap();
            let stream = conn.open_stream(Priority::Bulk).unwrap();
            conn.write_stream(stream, &input).unwrap();
            conn.finish_stream(stream).unwrap();
            let mut received = Vec::new();
            let mut direct = false;
            let mut finished = false;
            loop {
                match conn.poll(end).unwrap() {
                    Some(Event::Direct { data, .. }) => {
                        assert_eq!(data, b"server hello");
                        direct = true;
                    }
                    Some(Event::StreamData { offset, data, .. }) => {
                        assert_eq!(offset as usize, received.len());
                        received.extend(data);
                    }
                    Some(Event::StreamFinished { .. }) => finished = true,
                    Some(Event::Closed { code: 7 }) => break,
                    _ => assert!(Instant::now() < end, "client test deadline"),
                }
            }
            assert!(direct && finished);
            assert_eq!(received, vec![19; 300_111]);
            assert_eq!(conn.stats().handshakes, 1);
            let stats = receiver.join().unwrap();
            assert!(stats.received_records > 700);
        });
    }

    #[test]
    fn wire_context_and_limits_are_exact() {
        assert_eq!(CONTEXT.len(), 17);
        assert_eq!(&CONTEXT[5..9], &32768u32.to_be_bytes());
        assert_eq!(&CONTEXT[9..13], &16384u32.to_be_bytes());
        assert_eq!(&CONTEXT[13..17], &1048576u32.to_be_bytes());
        assert_eq!(base_frame(0x30).len(), 18);
        const {
            assert!(11 + WINDOW as usize / 8 <= wire::MAX - wire::HEADER - 24);
        }
        const {
            assert!(19 + MAX_DIRECT <= wire::MAX - wire::HEADER - 24);
        }
    }
}
