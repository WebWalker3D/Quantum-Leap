use crate::{
    carrier::{Carrier, DatagramIo, remaining},
    crypto::{self, Finished, Identity, Pin, Records},
    invalid,
    message::{ACK, CLOSE, DATA, ESTABLISHED, MAX_MESSAGE, Message, RECEIPT},
    random,
    wire::{self, Collector, Sid},
};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::{
    io,
    net::SocketAddrV4,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub type MessageDigest = [u8; 32];
type Address = SocketAddrV4;
const WAITS: [u64; 6] = [250, 500, 1000, 1000, 1000, 1000];
const HORIZON: Duration = Duration::from_millis(5750);

fn timeout() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "peer did not authenticate or acknowledge in time",
    )
}

fn seconds() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| invalid("system clock before Unix epoch"))
}

fn cookie(key: &[u8], sid: &Sid, addr: Address, stamp: u64) -> [u8; 40] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key");
    for part in [
        b"QLP1/cookie\0".as_slice(),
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

fn valid_cookie(key: &[u8], sid: &Sid, addr: Address, proof: &[u8; 40], now: u64) -> bool {
    let issued = u64::from_be_bytes(proof[..8].try_into().unwrap());
    now.checked_sub(issued).is_some_and(|age| age <= 30)
        && crypto::equal(proof, &cookie(key, sid, addr, issued))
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

struct CachedFlight {
    packets: Vec<Vec<u8>>,
    sent: usize,
    eligible: Instant,
}

impl CachedFlight {
    fn new(packets: Vec<Vec<u8>>) -> Self {
        Self {
            packets,
            sent: 0,
            eligible: Instant::now(),
        }
    }
    fn transmit(&mut self, socket: &dyn DatagramIo, addr: Address, end: Instant) -> io::Result<()> {
        let now = Instant::now();
        if self.sent < WAITS.len() && now >= self.eligible {
            send_flight(socket, addr, &self.packets, end)?;
            self.eligible = now + Duration::from_millis(WAITS[self.sent]);
            self.sent += 1;
        }
        Ok(())
    }
}

fn exchange<T>(
    socket: &Carrier,
    addr: Address,
    sid: &Sid,
    outgoing: &[Vec<u8>],
    end: Instant,
    mut accept: impl FnMut(u8, &[u8], &[u8]) -> Option<T>,
) -> io::Result<T> {
    for wait in WAITS {
        send_flight(socket, addr, outgoing, end)?;
        let until = end.min(Instant::now() + Duration::from_millis(wait));
        loop {
            let (source, data) = match socket.read(until) {
                Err(e) if e.kind() == io::ErrorKind::TimedOut => break,
                r => r?,
            };
            let (kind, cid, body) = wire::parse(&data)?;
            if addr == source
                && *sid == cid
                && let Some(result) = accept(kind, body, &data)
            {
                return Ok(result);
            }
        }
    }
    Err(timeout())
}

fn expect(
    socket: &Carrier,
    addr: Address,
    sid: &Sid,
    packet: Vec<u8>,
    end: Instant,
    records: &mut Records,
    expected: &[u8],
) -> io::Result<()> {
    exchange(socket, addr, sid, &[packet], end, |kind, _, raw| {
        (kind == wire::RECORD && records.open(raw).is_ok_and(|p| crypto::equal(&p, expected)))
            .then_some(())
    })
}

pub fn send(
    socket: &Carrier,
    addr: Address,
    me: &Identity,
    peer: &Pin,
    message: &[u8],
    end: Instant,
) -> io::Result<MessageDigest> {
    if message.len() > MAX_MESSAGE {
        return Err(invalid("message exceeds 8 MiB"));
    }
    let sid = random()?;
    let proof: [u8; 40] = exchange(
        socket,
        addr,
        &sid,
        &[wire::packet(wire::PROBE, &sid, &[0; 40])],
        end,
        |kind, body, _| {
            if kind == wire::RETRY {
                body.try_into().ok()
            } else {
                None
            }
        },
    )?;
    let (hello, eph) = crypto::client_hello(me, peer, &sid, &proof)?;
    let offer = wire::flight(wire::CLIENT, &sid, &proof, &hello);
    let mut collector = Collector::new(false);
    let (cf, mut records) = exchange(socket, addr, &sid, &offer, end, |kind, body, _| {
        if kind != wire::SERVER {
            return None;
        }
        match collector.add(body) {
            Ok(None) => return None,
            Ok(Some(response)) => {
                if let Ok(keys) = crypto::client_finish(&eph, peer, &sid, &hello, &response) {
                    return Some(keys);
                }
            }
            Err(_) => {}
        }
        collector = Collector::new(false);
        None
    })?;
    drop(eph);
    expect(
        socket,
        addr,
        &sid,
        wire::packet(wire::FINISH, &sid, &cf),
        end,
        &mut records,
        &[ESTABLISHED],
    )?;
    let id = random::<16>()?;
    let digest: MessageDigest = Sha256::digest(message).into();
    let total = (message.len() as u32).to_be_bytes();
    let mut start = 0usize;
    loop {
        let next = (start + wire::PIECE).min(message.len());
        let plain = [
            &[DATA],
            id.as_slice(),
            &(start as u32).to_be_bytes(),
            &total,
            &message[start..next],
        ]
        .concat();
        let record = records.seal(&plain)?;
        let number = (next as u32).to_be_bytes();
        let done = next == message.len();
        let answer = if done {
            [&[RECEIPT], id.as_slice(), &number, &digest].concat()
        } else {
            [&[ACK], id.as_slice(), &number].concat()
        };
        expect(socket, addr, &sid, record, end, &mut records, &answer)?;
        if done {
            break;
        }
        start = next;
    }
    let close = records.seal(&[&[CLOSE], id.as_slice(), &digest].concat())?;
    let _ = socket.send(addr, &close, end);
    Ok(digest)
}

struct Candidate {
    addr: Address,
    sid: Sid,
    proof: [u8; 40],
    expires: Instant,
    collector: Collector,
}
struct Session {
    addr: Address,
    sid: Sid,
    last_client_fragment: Vec<u8>,
    response: Vec<u8>,
    finished: Finished,
    records: Records,
}

fn asynchronous_route_error(error: &io::Error) -> bool {
    use io::ErrorKind::*;
    matches!(
        error.kind(),
        HostUnreachable | NetworkUnreachable | ConnectionRefused | ConnectionReset
    )
}

fn admit(
    socket: &dyn DatagramIo,
    me: &Identity,
    peer: &Pin,
    key: &[u8],
    end: Instant,
) -> io::Result<Session> {
    let mut active: Option<Candidate> = None;
    loop {
        if active.as_ref().is_some_and(|c| Instant::now() >= c.expires) {
            active = None;
        }
        let until = active.as_ref().map_or(end, |c| c.expires.min(end));
        let (addr, raw) = match socket.read(until) {
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                remaining(end)?;
                active = None;
                continue;
            }
            // Some UDP stacks surface a previous RETRY's route error on receive.
            Err(e) if asynchronous_route_error(&e) => {
                remaining(end)?;
                continue;
            }
            result => result?,
        };
        let (kind, sid, body) = wire::parse(&raw)?;
        if kind == wire::PROBE && body == [0; 40] {
            let reply = wire::packet(wire::RETRY, &sid, &cookie(key, &sid, addr, seconds()?));
            // A RETRY is best effort. The unverified source chooses its destination.
            // The next read still reports local socket failures and observes the deadline.
            if socket.send(addr, &reply, end).is_err() {
                remaining(end)?;
            }
            continue;
        }
        if kind != wire::CLIENT || body.len() < 40 {
            continue;
        }
        let proof: &[u8; 40] = body[..40].try_into().unwrap();
        if !valid_cookie(key, &sid, addr, proof, seconds()?) {
            continue;
        }
        let candidate = active.get_or_insert_with(|| Candidate {
            addr,
            sid,
            proof: *proof,
            expires: Instant::now() + HORIZON,
            collector: Collector::new(true),
        });
        if candidate.addr != addr || candidate.sid != sid || candidate.proof != *proof {
            continue;
        }
        let hello = match candidate.collector.add(&body[40..]) {
            Ok(Some(h)) => h,
            Ok(None) => continue,
            Err(_) => {
                active = None;
                continue;
            }
        };
        active = None;
        if !crypto::equal(&hello[..40], proof) {
            continue;
        }
        match crypto::server_hello(me, peer, &sid, &hello) {
            Ok((response, finished, records)) => {
                let last_index = (hello.len() - 1) / wire::PIECE;
                let last_client_fragment = [
                    proof.as_slice(),
                    &[last_index as u8],
                    &hello[last_index * wire::PIECE..],
                ]
                .concat();
                return Ok(Session {
                    addr,
                    sid,
                    last_client_fragment,
                    response,
                    finished,
                    records,
                });
            }
            Err(e) if e.kind() == io::ErrorKind::InvalidData => continue,
            Err(e) => return Err(e),
        }
    }
}

fn confirm(socket: &dyn DatagramIo, session: &Session, end: Instant) -> io::Result<()> {
    let until = end.min(Instant::now() + HORIZON);
    let mut cached = CachedFlight::new(wire::flight(
        wire::SERVER,
        &session.sid,
        &[],
        &session.response,
    ));
    cached.transmit(socket, session.addr, until)?;
    loop {
        let (addr, raw) = socket.read(until)?;
        let (kind, sid, body) = wire::parse(&raw)?;
        if addr != session.addr || sid != session.sid {
            continue;
        }
        if kind == wire::FINISH && crypto::equal(body, &session.finished) {
            return Ok(());
        }
        if kind == wire::CLIENT && body == session.last_client_fragment {
            cached.transmit(socket, addr, until)?;
        }
    }
}

fn next_record(
    socket: &dyn DatagramIo,
    session: &mut Session,
    previous: &[u8],
    cached: &mut CachedFlight,
    end: Instant,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    loop {
        let (addr, raw) = socket.read(end)?;
        let (kind, sid, _) = wire::parse(&raw)?;
        if addr != session.addr || sid != session.sid {
            continue;
        }
        if raw == previous {
            cached.transmit(socket, addr, end)?;
        } else if kind == wire::RECORD
            && let Ok(plain) = session.records.open(&raw)
        {
            return Ok((raw, plain));
        }
    }
}

pub fn receive(
    socket: &Carrier,
    me: &Identity,
    peer: &Pin,
    deliver: impl FnOnce(&[u8]) -> io::Result<()>,
    end: Instant,
) -> io::Result<MessageDigest> {
    receive_on(socket, me, peer, deliver, end)
}

fn receive_on(
    socket: &dyn DatagramIo,
    me: &Identity,
    peer: &Pin,
    deliver: impl FnOnce(&[u8]) -> io::Result<()>,
    end: Instant,
) -> io::Result<MessageDigest> {
    let key = Zeroizing::new(random::<32>()?);
    let mut session = loop {
        let candidate = admit(socket, me, peer, key.as_ref(), end)?;
        match confirm(socket, &candidate, end) {
            Ok(()) => break candidate,
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                remaining(end)?;
            }
            Err(e) => return Err(e),
        }
    };
    drop(key);
    let mut request = wire::packet(wire::FINISH, &session.sid, &session.finished);
    let mut reply = session.records.seal(&[ESTABLISHED])?;
    let mut message = Message::default();
    loop {
        let mut cached = CachedFlight::new(vec![reply]);
        cached.transmit(socket, session.addr, end)?;
        let complete = loop {
            let (raw, plain) = next_record(socket, &mut session, &request, &mut cached, end)?;
            if let Ok(complete) = message.append(&plain) {
                request = raw;
                break complete;
            }
        };
        let offset = (message.bytes().len() as u32).to_be_bytes();
        if complete {
            let digest: MessageDigest = Sha256::digest(message.bytes()).into();
            deliver(message.bytes())?;
            let receipt = session
                .records
                .seal(&[&[RECEIPT], message.id().as_slice(), &offset, &digest].concat())?;
            let close = [&[CLOSE], message.id().as_slice(), &digest].concat();
            drop(message);
            let until = end.min(Instant::now() + HORIZON);
            let mut cached = CachedFlight::new(vec![receipt]);
            // Acceptance is already committed. Receipt delivery and CLOSE are best effort.
            if cached.transmit(socket, session.addr, until).is_ok() {
                while let Ok((_, plain)) =
                    next_record(socket, &mut session, &request, &mut cached, until)
                {
                    if crypto::equal(&plain, &close) {
                        break;
                    }
                }
            }
            return Ok(digest);
        }
        reply = session
            .records
            .seal(&[&[ACK], message.id().as_slice(), &offset].concat())?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::carrier::deadline;
    use std::net::Ipv4Addr;

    #[test]
    fn cookie_bound_to_source_and_expiry() {
        let addr = Address::new(Ipv4Addr::LOCALHOST, 5000);
        let key = [9; 32];
        let sid = [4; 16];
        let p = cookie(&key, &sid, addr, 20);
        assert!(valid_cookie(&key, &sid, addr, &p, 50));
        assert!(!valid_cookie(&key, &sid, addr, &p, 19));
        assert!(!valid_cookie(&key, &sid, addr, &p, 51));
        assert!(!valid_cookie(&key, &[5; 16], addr, &p, 20));
        assert!(!valid_cookie(
            &key,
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
        let socket = Carrier::bind(Address::new(Ipv4Addr::LOCALHOST, 0), None).unwrap();
        let sk = crypto::identity(&[7; 32]).unwrap();
        let peer = crypto::pin(&crypto::public_key(&sk)).unwrap();
        let start = Instant::now();
        let result = receive(
            &socket,
            &sk,
            &peer,
            |_| panic!("delivery before authentication"),
            deadline(0.025).unwrap(),
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn admission_survives_unreachable_peer_and_resets_only_matching_bad_fragment() {
        use std::{
            cell::{Cell, RefCell},
            collections::VecDeque,
        };

        struct Script {
            reads: RefCell<VecDeque<(Address, Vec<u8>)>>,
            failed_replies: Cell<usize>,
            pending_route_error: Cell<bool>,
        }
        impl DatagramIo for Script {
            fn read(&self, end: Instant) -> io::Result<(Address, Vec<u8>)> {
                remaining(end)?;
                if self.pending_route_error.replace(false) {
                    return Err(io::ErrorKind::ConnectionRefused.into());
                }
                self.reads.borrow_mut().pop_front().ok_or_else(timeout)
            }
            fn send(&self, _: Address, packet: &[u8], _: Instant) -> io::Result<()> {
                assert_eq!(wire::parse(packet).unwrap().0, wire::RETRY);
                self.failed_replies.set(self.failed_replies.get() + 1);
                self.pending_route_error.set(true);
                Err(io::ErrorKind::HostUnreachable.into())
            }
        }
        let key = [3; 32];
        let sid = [8; 16];
        let server = crypto::identity(&[9; 32]).unwrap();
        let client = crypto::identity(&[10; 32]).unwrap();
        let cpin = crypto::pin(&crypto::public_key(&client)).unwrap();
        let spin = crypto::pin(&crypto::public_key(&server)).unwrap();
        let addr = Address::new(Ipv4Addr::LOCALHOST, 43001);
        let proof = cookie(&key, &sid, addr, seconds().unwrap());
        let (hello, _) = crypto::client_hello(&client, &spin, &sid, &proof).unwrap();
        let flight = wire::flight(wire::CLIENT, &sid, &proof, &hello);
        for matches in [true, false] {
            let mut reads = VecDeque::new();
            let other = Address::new(Ipv4Addr::LOCALHOST, 43000);
            reads.push_back((other, wire::packet(wire::PROBE, &[5; 16], &[0; 40])));
            reads.push_back((addr, flight[0].clone()));
            let mut short = proof;
            if !matches {
                short[39] ^= 1;
            }
            reads.push_back((addr, wire::packet(wire::CLIENT, &sid, &short)));
            reads.extend(flight[1..].iter().map(|p| (addr, p.clone())));
            reads.push_back((addr, flight[0].clone()));
            let socket = Script {
                reads: RefCell::new(reads),
                failed_replies: Cell::new(0),
                pending_route_error: Cell::new(false),
            };
            let session = admit(&socket, &server, &cpin, &key, deadline(2.).unwrap()).unwrap();
            assert_eq!(session.addr, addr);
            assert_eq!(socket.failed_replies.get(), 1);
            // Only a matching missing-index fragment forces a fresh first piece.
            assert_eq!(socket.reads.into_inner().len(), usize::from(!matches));
        }
    }

    #[test]
    fn receiver_acceptance_survives_receipt_send_deadline() {
        let local = Address::new(Ipv4Addr::LOCALHOST, 0);
        let rx = Carrier::bind(local, None).unwrap();
        let tx = Carrier::bind(local, None).unwrap();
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
                    &rx,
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
                    &tx,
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
        CloseRead,
        Callback,
    }

    fn exercise_delivery_fault(fault: DeliveryFault) {
        use std::{cell::Cell, sync::mpsc};

        struct Receiver<'a> {
            carrier: &'a Carrier,
            fault: DeliveryFault,
            calls: Cell<usize>,
            receipt_attempts: Cell<usize>,
            peer_verified: mpsc::Receiver<()>,
        }
        impl DatagramIo for Receiver<'_> {
            fn send(&self, addr: Address, data: &[u8], end: Instant) -> io::Result<()> {
                if self.calls.get() != 0 {
                    self.receipt_attempts.set(self.receipt_attempts.get() + 1);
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
        let tx = Carrier::bind(local, None).unwrap();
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
                    peer_verified: signal,
                };
                let accepted = receive_on(
                    &io,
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
                    end,
                );
                (accepted, io.calls.get(), io.receipt_attempts.get())
            });
            let sent = send(&tx, dest, &client, &sp, value, end);
            if fault == DeliveryFault::CloseRead {
                assert_eq!(sent.unwrap(), digest);
                verified.send(()).unwrap();
            } else {
                assert_eq!(sent.unwrap_err().kind(), io::ErrorKind::TimedOut);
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
                assert_eq!(receipts, 1);
            }
        });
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
        let rx = Carrier::bind(local, None).unwrap();
        let tx = Carrier::bind(local, None).unwrap();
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
                    &rx,
                    &server,
                    &cpin,
                    |data| {
                        assert_eq!(data, payload);
                        Ok(())
                    },
                    end,
                )
            });
            let digest = send(&tx, relay_addr, &client, &spin, payload, end).unwrap();
            assert_eq!(digest, receiver.join().unwrap().unwrap());
            proxy.join().unwrap();
        });
    }

    #[test]
    fn live_udp_delivery_and_empty_message() {
        for payload in [Vec::new(), (0..4097).map(|n| n as u8).collect()] {
            let local = Address::new(Ipv4Addr::LOCALHOST, 0);
            let rx = Carrier::bind(local, None).unwrap();
            let tx = Carrier::bind(local, None).unwrap();
            let dest = rx.local_addr().unwrap();
            let client = crypto::identity(&[3; 32]).unwrap();
            let server = crypto::identity(&[4; 32]).unwrap();
            let cpin = crypto::pin(&crypto::public_key(&client)).unwrap();
            let spin = crypto::pin(&crypto::public_key(&server)).unwrap();
            let end = deadline(8.).unwrap();
            std::thread::scope(|s| {
                let receiver = s.spawn(|| {
                    receive(
                        &rx,
                        &server,
                        &cpin,
                        |bytes| {
                            assert_eq!(bytes, payload);
                            Ok(())
                        },
                        end,
                    )
                });
                let digest = send(&tx, dest, &client, &spin, &payload, end).unwrap();
                assert_eq!(receiver.join().unwrap().unwrap(), digest);
                assert_eq!(digest.as_slice(), Sha256::digest(&payload).as_slice());
            });
        }
    }
}
