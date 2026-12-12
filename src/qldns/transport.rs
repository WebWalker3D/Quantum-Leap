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
    carrier::{DatagramIo, remaining, usable_ip},
    crypto, invalid, random,
    session::{self, Connection, Event, Priority},
    wire::{self, Suite},
};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, SocketAddr, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub const MAX_REQUEST: usize = 4096;
pub const MAX_RESPONSE: usize = 32768;
const PRELUDE: &[u8; 8] = b"QLDNSP1\0";
const APPLICATION: &[u8; 8] = b"QLDNS/1\0";
const RECEIPT: &[u8] = b"QLDNS/1\0ACK";
const PROBE: u8 = 1;
const COOKIE: u8 = 2;
const KEY: u8 = 3;
const READY: u8 = 4;
const BASE: usize = 57;
const COOKIE_END: usize = BASE + 40;
const PIN_SIZE: usize = 1952;
const PART: usize = 768;
const PARTS: usize = PIN_SIZE.div_ceil(PART);
const PENDING_LIFETIME: Duration = Duration::from_secs(5);
const TICK: Duration = Duration::from_millis(25);
const QUEUE: usize = 64;

/// Bounds cover pending public keys and active sessions together. The timeout is
/// an absolute lifetime starting when a worker is created, including handshake.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_sessions: usize,
    pub per_ip_sessions: usize,
    pub timeout: Duration,
}

fn checked_timeout(value: Duration) -> io::Result<Instant> {
    if value.is_zero() || value > Duration::from_secs(300) {
        return Err(invalid(
            "QLdns timeout must be positive and at most 300 seconds",
        ));
    }
    Instant::now()
        .checked_add(value)
        .ok_or_else(|| invalid("QLdns timeout overflow"))
}

fn timeout() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "QLdns deadline expired")
}

fn usable_endpoint(addr: SocketAddr) -> bool {
    addr.port() != 0
        && usable_ip(addr.ip(), false)
        && !matches!(addr, SocketAddr::V6(v) if v.scope_id() != 0 || v.flowinfo() != 0)
}

fn stamp() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| invalid("system clock before Unix epoch"))
}

fn proof(key: &[u8], addr: SocketAddr, nonce: &[u8; 16], hash: &[u8; 32], issued: u64) -> [u8; 40] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts arbitrary keys");
    mac.update(b"QLdns/public-key-cookie/v1\0");
    match addr.ip() {
        IpAddr::V4(ip) => {
            mac.update(&[4]);
            mac.update(&ip.octets());
        }
        IpAddr::V6(ip) => {
            mac.update(&[6]);
            mac.update(&ip.octets());
        }
    }
    mac.update(&addr.port().to_be_bytes());
    mac.update(nonce);
    mac.update(hash);
    mac.update(&issued.to_be_bytes());
    let mut out = [0u8; 40];
    out[..8].copy_from_slice(&issued.to_be_bytes());
    out[8..].copy_from_slice(&mac.finalize().into_bytes());
    out
}

fn valid_proof(
    key: &[u8],
    addr: SocketAddr,
    nonce: &[u8; 16],
    hash: &[u8; 32],
    cookie: &[u8; 40],
    now: u64,
) -> bool {
    let issued = u64::from_be_bytes(cookie[..8].try_into().unwrap());
    now.checked_sub(issued).is_some_and(|age| age <= 30)
        && crypto::equal(cookie, &proof(key, addr, nonce, hash, issued))
}

fn prelude(kind: u8, nonce: &[u8; 16], hash: &[u8; 32], cookie: &[u8; 40]) -> Vec<u8> {
    let mut out = Vec::with_capacity(COOKIE_END);
    out.extend_from_slice(PRELUDE);
    out.push(kind);
    out.extend_from_slice(nonce);
    out.extend_from_slice(hash);
    out.extend_from_slice(cookie);
    out
}

type PreludeHeader = (u8, [u8; 16], [u8; 32], [u8; 40]);
fn header(raw: &[u8]) -> Option<PreludeHeader> {
    if raw.len() < COOKIE_END || raw.len() > wire::MAX || &raw[..8] != PRELUDE {
        return None;
    }
    Some((
        raw[8],
        raw[9..25].try_into().ok()?,
        raw[25..BASE].try_into().ok()?,
        raw[BASE..COOKIE_END].try_into().ok()?,
    ))
}

#[derive(Clone, Copy)]
struct Bucket {
    at: Instant,
    tokens: f64,
    rate: f64,
    burst: f64,
}
impl Bucket {
    fn new(now: Instant, rate: f64, burst: f64) -> Self {
        Self {
            at: now,
            tokens: burst,
            rate,
            burst,
        }
    }
    fn allow(&mut self, now: Instant) -> bool {
        self.tokens =
            (self.tokens + now.duration_since(self.at).as_secs_f64() * self.rate).min(self.burst);
        self.at = now;
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}
struct Budgets {
    global: Bucket,
    ips: VecDeque<(IpAddr, Bucket)>,
    rate: f64,
    burst: f64,
}
impl Budgets {
    fn new(now: Instant, global: f64, burst: f64, local: f64, local_burst: f64) -> Self {
        Self {
            global: Bucket::new(now, global, burst),
            ips: VecDeque::new(),
            rate: local,
            burst: local_burst,
        }
    }
    fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        if !self.global.allow(now) {
            return false;
        }
        let mut bucket = self
            .ips
            .iter()
            .position(|(p, _)| *p == ip)
            .and_then(|i| self.ips.remove(i))
            .map(|(_, b)| b)
            .unwrap_or_else(|| Bucket::new(now, self.rate, self.burst));
        let allowed = bucket.allow(now);
        if self.ips.len() == 256 {
            self.ips.pop_front();
        }
        self.ips.push_back((ip, bucket));
        allowed
    }
}

struct Pending {
    nonce: [u8; 16],
    hash: [u8; 32],
    cookie: [u8; 40],
    pin: [u8; PIN_SIZE],
    mask: u8,
    expires: Instant,
}
impl Pending {
    fn matches(&self, nonce: &[u8; 16], hash: &[u8; 32], cookie: &[u8; 40]) -> bool {
        self.nonce == *nonce && self.hash == *hash && self.cookie == *cookie
    }
    fn add(&mut self, index: usize, chunk: &[u8]) -> bool {
        let start = index * PART;
        let end = (start + PART).min(PIN_SIZE);
        if self.mask & (1 << index) != 0 && self.pin[start..end] != *chunk {
            return false;
        }
        self.pin[start..end].copy_from_slice(chunk);
        self.mask |= 1 << index;
        true
    }
}

struct Worker {
    nonce: [u8; 16],
    hash: [u8; 32],
    cookie: [u8; 40],
    input: SyncSender<Vec<u8>>,
    task: JoinHandle<()>,
}

struct WorkerIo {
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    input: Receiver<Vec<u8>>,
    stop: Arc<AtomicBool>,
}
impl WorkerIo {
    fn check_stop(&self) -> io::Result<()> {
        if self.stop.load(Ordering::Relaxed) {
            Err(io::Error::new(io::ErrorKind::Interrupted, "QLdns stopped"))
        } else {
            Ok(())
        }
    }
}
impl DatagramIo for WorkerIo {
    fn suite(&self) -> Suite {
        Suite::Hybrid
    }
    fn send(&self, addr: SocketAddr, data: &[u8], end: Instant) -> io::Result<()> {
        self.check_stop()?;
        remaining(end)?;
        if addr != self.peer || data.len() > wire::MAX {
            return Err(invalid("QLdns dispatcher endpoint mismatch"));
        }
        send_datagram(&self.socket, addr, data)
    }
    fn read(&self, end: Instant) -> io::Result<(SocketAddr, Vec<u8>)> {
        loop {
            self.check_stop()?;
            match self.input.recv_timeout(remaining(end)?.min(TICK)) {
                Ok(raw) => return Ok((self.peer, raw)),
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "QLdns dispatcher closed",
                    ));
                }
            }
        }
    }
    fn poll_read(&self, end: Instant) -> io::Result<Option<(SocketAddr, Vec<u8>)>> {
        self.check_stop()?;
        remaining(end)?;
        match self.input.try_recv() {
            Ok(raw) => Ok(Some((self.peer, raw))),
            Err(mpsc::TryRecvError::Empty) => Ok(None),
            Err(mpsc::TryRecvError::Disconnected) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "QLdns dispatcher closed",
            )),
        }
    }
}

fn send_datagram(sock: &UdpSocket, addr: SocketAddr, raw: &[u8]) -> io::Result<()> {
    if sock.send_to(raw, addr)? != raw.len() {
        return Err(io::Error::other("short QLdns datagram write"));
    }
    Ok(())
}

fn configure(sock: &UdpSocket) -> io::Result<()> {
    sock.set_write_timeout(Some(Duration::from_millis(100)))?;
    #[cfg(target_os = "linux")]
    {
        use rustix::net::sockopt::*;
        if sock.local_addr()?.is_ipv6() {
            set_ipv6_mtu_discover(sock, Ipv6PathMtuDiscovery::DO)?;
        } else {
            set_ip_mtu_discover(sock, Ipv4PathMtuDiscovery::DO)?;
        }
    }
    Ok(())
}

/// Serve public read-only requests over unchanged suite-2 QLS6. Clients supply a
/// public key after a source-bound cookie and prove possession during QLS6. This
/// is not permission to update a zone or an alternative server trust mechanism.
pub fn serve(
    socket: UdpSocket,
    seed: [u8; 32],
    limits: Limits,
    stop: Arc<AtomicBool>,
    handler: Arc<dyn Fn(Vec<u8>) -> io::Result<Vec<u8>> + Send + Sync>,
) -> io::Result<()> {
    checked_timeout(limits.timeout)?;
    if !(1..=1024).contains(&limits.max_sessions)
        || !(1..=limits.max_sessions).contains(&limits.per_ip_sessions)
    {
        return Err(invalid("invalid QLdns session limits"));
    }
    let local = socket.local_addr()?;
    if !usable_endpoint(local) {
        return Err(invalid(
            "QLdns server requires a concrete unicast bind address",
        ));
    }
    configure(&socket)?;
    socket.set_read_timeout(Some(TICK))?;
    let socket = Arc::new(socket);
    let seed = Zeroizing::new(seed);
    crypto::identity(seed.as_ref())?;
    let key = Zeroizing::new(random::<32>()?);
    let mut pending: HashMap<SocketAddr, Pending> = HashMap::new();
    let mut workers: HashMap<SocketAddr, Worker> = HashMap::new();
    let mut replies = Budgets::new(Instant::now(), 256.0, 512.0, 32.0, 64.0);
    let mut admissions = Budgets::new(Instant::now(), 16.0, 32.0, 4.0, 8.0);
    let mut buffer = [0u8; wire::MAX + 1];
    let result = (|| {
        while !stop.load(Ordering::Relaxed) {
            let now = Instant::now();
            pending.retain(|_, value| now < value.expires);
            let finished: Vec<_> = workers
                .iter()
                .filter(|(_, w)| w.task.is_finished())
                .map(|(a, _)| *a)
                .collect();
            for addr in finished {
                if let Some(worker) = workers.remove(&addr) {
                    let _ = worker.task.join();
                }
            }
            let (size, addr) = match socket.recv_from(&mut buffer) {
                Ok(value) => value,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(error) if crate::transport::asynchronous_route_error(&error) => continue,
                Err(error) => return Err(error),
            };
            if size > wire::MAX || !usable_endpoint(addr) || addr.is_ipv6() != local.is_ipv6() {
                continue;
            }
            let raw = &buffer[..size];
            if wire::parse_for_suite(raw, Suite::Hybrid).is_ok() {
                if let Some(worker) = workers.get(&addr) {
                    let _ = worker.input.try_send(raw.to_vec());
                }
                continue;
            }
            let Some((kind, nonce, hash, cookie)) = header(raw) else {
                continue;
            };
            let now = Instant::now();
            if kind == PROBE && size == COOKIE_END && cookie == [0u8; 40] {
                if replies.allow(addr.ip(), now) {
                    let value = proof(key.as_ref(), addr, &nonce, &hash, stamp()?);
                    let _ = send_datagram(&socket, addr, &prelude(COOKIE, &nonce, &hash, &value));
                }
                continue;
            }
            if kind != KEY
                || size <= COOKIE_END
                || !valid_proof(key.as_ref(), addr, &nonce, &hash, &cookie, stamp()?)
            {
                continue;
            }
            let index = raw[COOKIE_END] as usize;
            if index >= PARTS || size != COOKIE_END + 1 + (PIN_SIZE - index * PART).min(PART) {
                continue;
            }
            if let Some(worker) = workers.get(&addr) {
                if worker.nonce == nonce
                    && worker.hash == hash
                    && worker.cookie == cookie
                    && replies.allow(addr.ip(), now)
                {
                    let _ = send_datagram(&socket, addr, &prelude(READY, &nonce, &hash, &cookie));
                }
                continue;
            }
            if !pending.contains_key(&addr) {
                let ip_count = pending
                    .keys()
                    .chain(workers.keys())
                    .filter(|a| a.ip() == addr.ip())
                    .count();
                if pending.len() + workers.len() >= limits.max_sessions
                    || ip_count >= limits.per_ip_sessions
                {
                    continue;
                }
                pending.insert(
                    addr,
                    Pending {
                        nonce,
                        hash,
                        cookie,
                        pin: [0u8; PIN_SIZE],
                        mask: 0,
                        expires: now + PENDING_LIFETIME,
                    },
                );
            }
            let entry = pending.get_mut(&addr).unwrap();
            if !entry.matches(&nonce, &hash, &cookie) {
                continue;
            }
            if !entry.add(index, &raw[COOKIE_END + 1..]) {
                pending.remove(&addr);
                continue;
            }
            if entry.mask != (1 << PARTS) - 1 {
                continue;
            }
            let entry = pending.remove(&addr).unwrap();
            if !crypto::equal(&Sha256::digest(entry.pin), &hash)
                || !admissions.allow(addr.ip(), now)
            {
                continue;
            }
            let (input, receive) = mpsc::sync_channel(QUEUE);
            let carrier = if local.is_ipv6() { 4 } else { 1 };
            let worker_io = WorkerIo {
                socket: socket.clone(),
                peer: addr,
                input: receive,
                stop: stop.clone(),
            };
            let worker_seed = Zeroizing::new(*seed);
            let worker_handler = handler.clone();
            let end = now + limits.timeout;
            let task = match thread::Builder::new()
                .name("qldns-session".into())
                .spawn(move || {
                    let _ = run_worker(
                        &worker_io,
                        carrier,
                        worker_seed.as_ref(),
                        &entry.pin,
                        end,
                        worker_handler,
                    );
                }) {
                Ok(task) => task,
                Err(_) => continue,
            };
            workers.insert(
                addr,
                Worker {
                    nonce,
                    hash,
                    cookie,
                    input,
                    task,
                },
            );
            if replies.allow(addr.ip(), now) {
                let _ = send_datagram(&socket, addr, &prelude(READY, &nonce, &hash, &cookie));
            }
        }
        Ok(())
    })();
    // Dropping the channels wakes workers even when the caller's stop flag was
    // not set (for example after a fatal listening socket error).
    for (_, worker) in workers {
        drop(worker.input);
        let _ = worker.task.join();
    }
    result
}

fn encode(body: &[u8], maximum: usize) -> io::Result<Vec<u8>> {
    if body.len() > maximum {
        return Err(invalid("QLdns application message exceeds limit"));
    }
    let mut raw = Vec::with_capacity(12 + body.len());
    raw.extend_from_slice(APPLICATION);
    raw.extend_from_slice(&(body.len() as u32).to_be_bytes());
    raw.extend_from_slice(body);
    Ok(raw)
}

fn append(buffer: &mut Vec<u8>, offset: u64, bytes: &[u8], maximum: usize) -> io::Result<()> {
    if offset != buffer.len() as u64
        || buffer.len() > maximum + 12
        || bytes.len() > maximum + 12 - buffer.len()
    {
        return Err(invalid("oversized or unordered QLdns stream"));
    }
    buffer.extend_from_slice(bytes);
    if buffer.len() >= 8 && &buffer[..8] != APPLICATION {
        return Err(invalid("wrong QLdns application context"));
    }
    if buffer.len() >= 12 {
        let size = u32::from_be_bytes(buffer[8..12].try_into().unwrap()) as usize;
        if size > maximum || buffer.len() > size + 12 {
            return Err(invalid("invalid QLdns frame length"));
        }
    }
    Ok(())
}

fn decode(raw: Vec<u8>, maximum: usize) -> io::Result<Vec<u8>> {
    if raw.len() < 12 || raw.len() > maximum + 12 || &raw[..8] != APPLICATION {
        return Err(invalid("incomplete QLdns application frame"));
    }
    let length = u32::from_be_bytes(raw[8..12].try_into().unwrap()) as usize;
    if length != raw.len() - 12 {
        return Err(invalid("incomplete QLdns application body"));
    }
    Ok(raw[12..].to_vec())
}

fn next(connection: &mut Connection<'_>, end: Instant) -> io::Result<Option<Event>> {
    remaining(end)?;
    connection.poll(end.min(Instant::now() + TICK))
}

fn receipt(body: &[u8]) -> Vec<u8> {
    [RECEIPT, Sha256::digest(body).as_slice()].concat()
}

fn run_worker(
    io: &WorkerIo,
    carrier: u8,
    seed: &[u8],
    pin: &[u8],
    end: Instant,
    handler: Arc<dyn Fn(Vec<u8>) -> io::Result<Vec<u8>> + Send + Sync>,
) -> io::Result<()> {
    let identity = crypto::identity(seed)?;
    let peer = crypto::pin(pin)?;
    let mut connection = session::accept_on(io, carrier, &identity, &peer, end)?;
    let mut stream = None;
    let mut buffer = Vec::new();
    let request = loop {
        match next(&mut connection, end)? {
            Some(Event::StreamOpened { stream: id, .. }) if stream.is_none() => stream = Some(id),
            Some(Event::StreamData {
                stream: id,
                offset,
                data,
            }) if stream == Some(id) => append(&mut buffer, offset, &data, MAX_REQUEST)?,
            Some(Event::StreamFinished { stream: id }) if stream == Some(id) => {
                break decode(buffer, MAX_REQUEST)?;
            }
            None => continue,
            _ => return Err(invalid("unexpected QLdns request event")),
        }
    };
    remaining(end)?;
    let response = handler(request)?;
    remaining(end)?;
    let expected = receipt(&response);
    let response = encode(&response, MAX_RESPONSE)?;
    let stream = stream.unwrap();
    connection.write_stream(stream, &response)?;
    connection.finish_stream(stream)?;
    loop {
        match next(&mut connection, end)? {
            Some(Event::Direct { data, .. }) if data == expected => break,
            None => continue,
            _ => return Err(invalid("unexpected QLdns response receipt")),
        }
    }
    while !connection.is_idle() {
        let _ = next(&mut connection, end)?;
    }
    Ok(())
}

struct ClientIo {
    socket: UdpSocket,
    peer: SocketAddr,
}
impl ClientIo {
    fn receive(
        &self,
        end: Instant,
        poll: bool,
        hard: bool,
    ) -> io::Result<Option<(SocketAddr, Vec<u8>)>> {
        let mut buffer = [0u8; wire::MAX + 1];
        loop {
            let wait = remaining(end)?;
            self.socket.set_nonblocking(poll)?;
            if !poll {
                self.socket.set_read_timeout(Some(wait))?;
            }
            let received = self.socket.recv_from(&mut buffer);
            self.socket.set_nonblocking(false)?;
            match received {
                Ok((size, source)) => {
                    if hard {
                        remaining(end)?;
                    }
                    if source == self.peer
                        && size <= wire::MAX
                        && wire::parse_for_suite(&buffer[..size], Suite::Hybrid).is_ok()
                    {
                        return Ok(Some((source, buffer[..size].to_vec())));
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock && poll => return Ok(None),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(timeout());
                }
                Err(error) => return Err(error),
            }
        }
    }
}
impl DatagramIo for ClientIo {
    fn suite(&self) -> Suite {
        Suite::Hybrid
    }
    fn send(&self, addr: SocketAddr, data: &[u8], end: Instant) -> io::Result<()> {
        if addr != self.peer || data.len() > wire::MAX {
            return Err(invalid("QLdns client endpoint mismatch"));
        }
        self.socket.set_write_timeout(Some(remaining(end)?))?;
        send_datagram(&self.socket, addr, data)
    }
    fn read(&self, end: Instant) -> io::Result<(SocketAddr, Vec<u8>)> {
        self.receive(end, false, true)?.ok_or_else(timeout)
    }
    fn read_until(&self, wake: Instant, hard_end: Instant) -> io::Result<(SocketAddr, Vec<u8>)> {
        // A retransmission wake is not the authentication deadline. Preserve a
        // packet acquired while the wake elapsed, as Carrier does for QLS6.
        let packet = self
            .receive(wake.min(hard_end), false, false)?
            .ok_or_else(timeout)?;
        remaining(hard_end)?;
        Ok(packet)
    }
    fn poll_read(&self, end: Instant) -> io::Result<Option<(SocketAddr, Vec<u8>)>> {
        self.receive(end, true, true)
    }
    fn read_session(&self, end: Instant) -> io::Result<(SocketAddr, Vec<u8>)> {
        self.receive(end, false, false)?.ok_or_else(timeout)
    }
    fn poll_session(&self, end: Instant) -> io::Result<Option<(SocketAddr, Vec<u8>)>> {
        self.receive(end, true, false)
    }
}

#[allow(clippy::too_many_arguments)]
fn exchange_prelude(
    sock: &UdpSocket,
    server: SocketAddr,
    packets: &[Vec<u8>],
    expected: u8,
    nonce: &[u8; 16],
    hash: &[u8; 32],
    cookie: Option<&[u8; 40]>,
    end: Instant,
) -> io::Result<[u8; 40]> {
    let mut due = Instant::now();
    let mut attempts = 0u32;
    let mut buffer = [0u8; wire::MAX + 1];
    loop {
        remaining(end)?;
        if Instant::now() >= due {
            if attempts == 6 {
                return Err(timeout());
            }
            sock.set_write_timeout(Some(remaining(end)?))?;
            for packet in packets {
                send_datagram(sock, server, packet)?;
            }
            due = Instant::now() + Duration::from_millis((150u64 << attempts).min(1000));
            attempts += 1;
        }
        let Some(wait) = due
            .min(end)
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        else {
            continue;
        };
        sock.set_read_timeout(Some(wait))?;
        match sock.recv_from(&mut buffer) {
            Ok((size, addr)) if addr == server && size == COOKIE_END => {
                if let Some((kind, got_nonce, got_hash, got_cookie)) = header(&buffer[..size])
                    && kind == expected
                    && got_nonce == *nonce
                    && got_hash == *hash
                    && cookie.is_none_or(|value| *value == got_cookie)
                {
                    remaining(end)?;
                    return Ok(got_cookie);
                }
            }
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(error),
        }
    }
}

/// Resolve one bounded application message through an externally pinned server.
/// No system DNS lookup, automatic pin acquisition, suite downgrade, or fallback
/// transport is performed. The identity seed belongs to this local client.
pub fn query(
    server: SocketAddr,
    seed: &[u8],
    pin: &[u8],
    body: &[u8],
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    let end = checked_timeout(timeout)?;
    if !usable_endpoint(server) {
        return Err(invalid("QLdns requires a numeric unicast server endpoint"));
    }
    let request = encode(body, MAX_REQUEST)?;
    let identity = crypto::identity(seed)?;
    let peer = crypto::pin(pin)?;
    crypto::distinct(&identity, &peer)?;
    let own_pin = crypto::public_key(&identity);
    let hash: [u8; 32] = Sha256::digest(&own_pin).into();
    let nonce = random::<16>()?;
    let bind = if server.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind)?;
    configure(&socket)?;
    let packet = prelude(PROBE, &nonce, &hash, &[0u8; 40]);
    let cookie = exchange_prelude(&socket, server, &[packet], COOKIE, &nonce, &hash, None, end)?;
    let packets: Vec<_> = own_pin
        .chunks(PART)
        .enumerate()
        .map(|(index, chunk)| {
            let mut raw = prelude(KEY, &nonce, &hash, &cookie);
            raw.push(index as u8);
            raw.extend_from_slice(chunk);
            raw
        })
        .collect();
    exchange_prelude(
        &socket,
        server,
        &packets,
        READY,
        &nonce,
        &hash,
        Some(&cookie),
        end,
    )?;
    let io = ClientIo {
        socket,
        peer: server,
    };
    let carrier = if server.is_ipv6() { 4 } else { 1 };
    let mut connection = session::connect_on(&io, carrier, server, &identity, &peer, end)?;
    let stream = connection.open_stream(Priority::Interactive)?;
    connection.write_stream(stream, &request)?;
    connection.finish_stream(stream)?;
    let mut buffer = Vec::new();
    let body = loop {
        match next(&mut connection, end)? {
            Some(Event::StreamData {
                stream: id,
                offset,
                data,
            }) if id == stream => append(&mut buffer, offset, &data, MAX_RESPONSE)?,
            Some(Event::StreamFinished { stream: id }) if id == stream => {
                break decode(buffer, MAX_RESPONSE)?;
            }
            None => continue,
            _ => return Err(invalid("unexpected QLdns reply event")),
        }
    };
    remaining(end)?;
    // A verified read-only answer is successful even if its final receipt is
    // lost. Bound cleanup by both the caller deadline and a short grace period.
    if connection
        .queue_direct(&receipt(&body), Priority::Interactive)
        .is_ok()
    {
        let grace = end.min(Instant::now() + Duration::from_millis(250));
        while !connection.is_idle() && Instant::now() < grace {
            if next(&mut connection, grace).is_err() {
                break;
            }
        }
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Server {
        addr: SocketAddr,
        pin: Vec<u8>,
        stop: Arc<AtomicBool>,
        task: Option<JoinHandle<io::Result<()>>>,
    }
    impl Server {
        fn start(handler: Arc<dyn Fn(Vec<u8>) -> io::Result<Vec<u8>> + Send + Sync>) -> Self {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = socket.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let worker_stop = stop.clone();
            let seed = [11u8; 32];
            let pin = crypto::public_key(&crypto::identity(&seed).unwrap());
            let task = thread::spawn(move || {
                serve(
                    socket,
                    seed,
                    Limits {
                        max_sessions: 16,
                        per_ip_sessions: 8,
                        timeout: Duration::from_secs(3),
                    },
                    worker_stop,
                    handler,
                )
            });
            Self {
                addr,
                pin,
                stop,
                task: Some(task),
            }
        }
    }
    impl Drop for Server {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            self.task.take().unwrap().join().unwrap().unwrap();
        }
    }

    #[test]
    fn source_bound_cookie_authenticates_nonce_key_hash_and_freshness() {
        let key = [77u8; 32];
        let addr: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let nonce = [1u8; 16];
        let hash = [2u8; 32];
        let cookie = proof(&key, addr, &nonce, &hash, 100);
        assert!(valid_proof(&key, addr, &nonce, &hash, &cookie, 130));
        assert!(!valid_proof(&key, addr, &nonce, &hash, &cookie, 131));
        assert!(!valid_proof(&key, addr, &nonce, &hash, &cookie, 99));
        assert!(!valid_proof(
            &key,
            "127.0.0.1:1235".parse().unwrap(),
            &nonce,
            &hash,
            &cookie,
            100
        ));
        assert!(!valid_proof(
            &key,
            "127.0.0.2:1234".parse().unwrap(),
            &nonce,
            &hash,
            &cookie,
            100
        ));
        assert!(!valid_proof(&key, addr, &[3u8; 16], &hash, &cookie, 100));
        assert!(!valid_proof(&key, addr, &nonce, &[3u8; 32], &cookie, 100));
        let mut altered = cookie;
        altered[39] ^= 1;
        assert!(!valid_proof(&key, addr, &nonce, &hash, &altered, 100));
    }

    #[test]
    fn framing_rejects_truncation_oversize_wrong_context_and_extra_bytes() {
        let body = b"{\"name\":\"example.ql\"}";
        let encoded = encode(body, MAX_REQUEST).unwrap();
        let mut split = Vec::new();
        for piece in encoded.chunks(3) {
            let offset = split.len() as u64;
            append(&mut split, offset, piece, MAX_REQUEST).unwrap();
        }
        assert_eq!(decode(split, MAX_REQUEST).unwrap(), body);
        assert!(encode(&vec![0; MAX_REQUEST + 1], MAX_REQUEST).is_err());
        assert!(decode(encoded[..encoded.len() - 1].to_vec(), MAX_REQUEST).is_err());
        let mut wrong = encoded.clone();
        wrong[0] ^= 1;
        assert!(append(&mut Vec::new(), 0, &wrong, MAX_REQUEST).is_err());
        wrong = encoded.clone();
        wrong[8..12].copy_from_slice(&((MAX_REQUEST + 1) as u32).to_be_bytes());
        assert!(append(&mut Vec::new(), 0, &wrong[..12], MAX_REQUEST).is_err());
        assert!(
            append(
                &mut encoded.clone(),
                encoded.len() as u64,
                b"x",
                MAX_REQUEST
            )
            .is_err()
        );
        assert!(append(&mut Vec::new(), 1, b"x", MAX_REQUEST).is_err());
        assert!(
            append(
                &mut vec![0; MAX_REQUEST + 13],
                (MAX_REQUEST + 13) as u64,
                b"",
                MAX_REQUEST
            )
            .is_err()
        );
    }

    #[test]
    fn real_qls6_query_carries_large_response_and_concurrent_distinct_clients() {
        let server = Server::start(Arc::new(|request| {
            let mut response = request;
            response.resize(12000, b'x');
            Ok(response)
        }));
        let tasks: Vec<_> = (21u8..25)
            .map(|byte| {
                let addr = server.addr;
                let pin = server.pin.clone();
                thread::spawn(move || {
                    let request = format!("client-{byte}");
                    let response = query(
                        addr,
                        &[byte; 32],
                        &pin,
                        request.as_bytes(),
                        Duration::from_secs(3),
                    )
                    .unwrap();
                    assert_eq!(response.len(), 12000);
                    assert!(response.starts_with(request.as_bytes()));
                })
            })
            .collect();
        for task in tasks {
            task.join().unwrap();
        }
    }

    #[test]
    fn wrong_pin_never_reaches_application_and_cannot_kill_server() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = calls.clone();
        let server = Server::start(Arc::new(move |request| {
            count.fetch_add(1, Ordering::Relaxed);
            Ok(request)
        }));
        let wrong = crypto::public_key(&crypto::identity(&[99u8; 32]).unwrap());
        assert!(
            query(
                server.addr,
                &[22u8; 32],
                &wrong,
                b"untrusted",
                Duration::from_millis(400)
            )
            .is_err()
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            query(
                server.addr,
                &[23u8; 32],
                &server.pin,
                b"verified",
                Duration::from_secs(3)
            )
            .unwrap(),
            b"verified"
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn invalid_prelude_and_forged_cookie_do_not_allocate_worker_or_break_listener() {
        let server = Server::start(Arc::new(Ok));
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut bad = prelude(KEY, &[1u8; 16], &[2u8; 32], &[0u8; 40]);
        bad.push(0);
        bad.extend_from_slice(&[0u8; PART]);
        for bytes in [&b"QLDNSP1\0"[..], &bad, &vec![0u8; wire::MAX + 1]] {
            send_datagram(&socket, server.addr, bytes).unwrap();
        }
        let mut received = [0u8; wire::MAX + 1];
        assert!(socket.recv_from(&mut received).is_err());
        assert_eq!(
            query(
                server.addr,
                &[24u8; 32],
                &server.pin,
                b"still alive",
                Duration::from_secs(3)
            )
            .unwrap(),
            b"still alive"
        );
    }

    #[test]
    fn prelude_cookies_cannot_be_reused_from_another_source_port() {
        let server = Server::start(Arc::new(Ok));
        let original = UdpSocket::bind("127.0.0.1:0").unwrap();
        let other = UdpSocket::bind("127.0.0.1:0").unwrap();
        other
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let pin = crypto::public_key(&crypto::identity(&[25u8; 32]).unwrap());
        let hash: [u8; 32] = Sha256::digest(&pin).into();
        let nonce = [7u8; 16];
        let cookie = exchange_prelude(
            &original,
            server.addr,
            &[prelude(PROBE, &nonce, &hash, &[0u8; 40])],
            COOKIE,
            &nonce,
            &hash,
            None,
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        for (index, chunk) in pin.chunks(PART).enumerate() {
            let mut raw = prelude(KEY, &nonce, &hash, &cookie);
            raw.push(index as u8);
            raw.extend_from_slice(chunk);
            send_datagram(&other, server.addr, &raw).unwrap();
        }
        let mut received = [0u8; wire::MAX + 1];
        assert!(other.recv_from(&mut received).is_err());
    }

    #[test]
    fn total_timeout_and_input_limits_apply_before_network_use() {
        let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let pin = crypto::public_key(&crypto::identity(&[11u8; 32]).unwrap());
        let started = Instant::now();
        let error = query(
            sink.local_addr().unwrap(),
            &[22u8; 32],
            &pin,
            b"timeout",
            Duration::from_millis(100),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(
            query(
                sink.local_addr().unwrap(),
                &[22u8; 32],
                &pin,
                &vec![0; MAX_REQUEST + 1],
                Duration::from_secs(1)
            )
            .is_err()
        );
        assert!(
            query(
                sink.local_addr().unwrap(),
                &[22u8; 32],
                &pin,
                b"",
                Duration::ZERO
            )
            .is_err()
        );
    }
}
