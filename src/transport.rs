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
    message::{ACK, CLOSE, DATA, MAX_MESSAGE, Message, RECEIPT},
    random,
    wire::{self, Collector, Flight, Sid},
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

pub(crate) fn seconds() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| invalid("system clock before Unix epoch"))
}

pub(crate) fn cookie(key: &[u8], carrier: u8, sid: &Sid, addr: Address, stamp: u64) -> [u8; 40] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key");
    for part in [
        b"QLP2/cookie\0".as_slice(),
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
    sent: usize,
    eligible: Instant,
}

impl CachedFlight {
    pub(crate) fn new(packets: Vec<Vec<u8>>) -> Self {
        Self {
            packets,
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
        if self.sent < WAITS.len() && now >= self.eligible {
            self.eligible = now + Duration::from_millis(WAITS[self.sent]);
            self.sent += 1;
            send_flight(socket, addr, &self.packets, end)?;
        }
        Ok(())
    }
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
        send_flight(socket, addr, outgoing, end)?;
        let until = end.min(Instant::now() + Duration::from_millis(wait));
        loop {
            let now = Instant::now();
            if fragments.as_ref().is_some_and(|(_, expiry)| *expiry <= now) {
                fragments = None;
            }
            let wake = fragments
                .as_ref()
                .map_or(until, |(_, expiry)| until.min(*expiry));
            let (source, data) = match socket.read(wake) {
                Err(e) if e.kind() == io::ErrorKind::TimedOut && wake < until => {
                    // The independent collector timer fired. Keep the current flight's retry schedule.
                    fragments = None;
                    continue;
                }
                Err(e) if e.kind() == io::ErrorKind::TimedOut => break,
                r => r?,
            };
            let (kind, cid, body) = wire::parse(&data)?;
            if addr != source || *sid != cid || kind != expected_kind || outgoing.contains(&data) {
                continue;
            }
            let result = if kind == wire::SERVER {
                if Flight::Server.fragment(body).is_err() {
                    continue;
                }
                let (collector, _) = fragments.get_or_insert_with(|| {
                    (
                        Collector::new(Flight::Server),
                        Instant::now() + Duration::from_secs(2),
                    )
                });
                let Ok(Some(response)) = collector.add(body) else {
                    continue;
                };
                let result = accept(response, &data);
                fragments = None;
                result?
            } else {
                accept(body, &data)?
            };
            if let Some(value) = result {
                return Ok(value);
            }
        }
    }
    Err(timeout())
}

fn expect(
    socket: &dyn DatagramIo,
    addr: Address,
    sid: &Sid,
    packet: Vec<u8>,
    end: Instant,
    records: &mut Records,
    expected: &[u8],
) -> io::Result<()> {
    exchange(
        socket,
        addr,
        sid,
        &[packet],
        end,
        wire::RECORD,
        |_, raw| match records.try_open(raw)? {
            Some(p) if crypto::equal(&p, expected) => Ok(Some(())),
            Some(_) => Err(invalid("authenticated invalid acknowledgment")),
            None => Ok(None),
        },
    )
}

fn handshake(
    socket: &dyn DatagramIo,
    carrier: u8,
    addr: Address,
    me: &Identity,
    peer: &Pin,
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
    let mut owner = crypto::ClientOffer::new(sid, &proof, carrier)?;
    let offer = wire::flight(wire::INIT, &sid, &proof, owner.hello());
    let (auth, mut provisional) = exchange(
        socket,
        addr,
        &sid,
        &offer,
        end,
        wire::SERVER,
        |response, _| {
            let result = owner.authenticate(me, peer, response);
            match result {
                Ok(keys) => Ok(Some(keys)),
                Err(e) if e.kind() == io::ErrorKind::InvalidData => Ok(None),
                Err(e) => Err(e),
            }
        },
    )?;
    let packets = wire::flight(wire::AUTH, &sid, &[], &auth);
    let records = exchange(socket, addr, &sid, &packets, end, wire::RECORD, |_, raw| {
        provisional.confirm(raw)
    })?;
    Ok((sid, records))
}

pub fn send(
    socket: &Carrier,
    addr: Address,
    me: &Identity,
    peer: &Pin,
    message: &[u8],
    end: Instant,
) -> io::Result<MessageDigest> {
    socket.check_peer(addr)?;
    send_on(socket, socket.id(), addr, me, peer, message, end)
}

fn send_on(
    socket: &dyn DatagramIo,
    carrier: u8,
    addr: Address,
    me: &Identity,
    peer: &Pin,
    message: &[u8],
    end: Instant,
) -> io::Result<MessageDigest> {
    if message.len() > MAX_MESSAGE {
        return Err(invalid("message exceeds 8 MiB"));
    }
    crypto::distinct(me, peer)?;
    let mut attempts = 0;
    let (sid, mut records) = loop {
        remaining(end)?;
        attempts += 1;
        match handshake(socket, carrier, addr, me, peer, end) {
            Err(e) if e.kind() == io::ErrorKind::TimedOut && attempts < 3 => continue,
            result => break result?,
        }
    };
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
    if let Ok(close) = records.seal(&[&[CLOSE], id.as_slice(), &digest].concat()) {
        let _ = socket.send(addr, &close, end);
    }
    Ok(digest)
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
    previous: &[u8],
    cached: &mut CachedFlight,
    end: Instant,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    loop {
        remaining(end)?;
        let (addr, raw) = match socket.read(end) {
            Err(e) if asynchronous_route_error(&e) => continue,
            result => result?,
        };
        let (kind, sid, _) = wire::parse(&raw)?;
        if addr != session.addr || sid != session.sid {
            continue;
        }
        if raw == previous {
            respond_to_data(socket, cached, addr, end)?;
        } else if kind == wire::RECORD
            && !cached.contains(&raw)
            && let Some(plain) = session.records.try_open(&raw)?
        {
            return Ok((raw, plain));
        }
    }
}

fn linger(
    socket: &dyn DatagramIo,
    session: &mut Session,
    request: &[u8],
    receipt: Vec<u8>,
    close: &[u8],
    until: Instant,
) -> io::Result<()> {
    let mut cached = CachedFlight::new(vec![receipt]);
    respond_to_data(socket, &mut cached, session.addr, until)?;
    let (_, plain) = next_record(socket, session, request, &mut cached, until)?;
    if !crypto::equal(&plain, close) {
        return Err(invalid("authenticated invalid CLOSE"));
    }
    Ok(())
}

pub fn receive(
    socket: &Carrier,
    me: &Identity,
    peer: &Pin,
    deliver: impl FnOnce(&[u8]) -> io::Result<()>,
    end: Instant,
) -> io::Result<MessageDigest> {
    if socket.local_addr()?.ip().is_unspecified() {
        return Err(invalid("receiver requires a concrete IPv4 bind address"));
    }
    receive_on(socket, socket.id(), me, peer, deliver, end)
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
    end: Instant,
) -> io::Result<MessageDigest> {
    crypto::distinct(me, peer)?;
    let key = Zeroizing::new(random::<32>()?);
    let (mut session, mut request, mut message, mut complete) =
        crate::admission::admit(socket, carrier, me, peer, key.as_ref(), end)?;
    drop(key);
    loop {
        let offset = (message.bytes().len() as u32).to_be_bytes();
        if complete {
            let (digest, receipt, close) =
                accept_message(&message, |payload| session.records.seal(payload), deliver)?;
            drop(message);
            let until = end.min(Instant::now() + HORIZON);
            // Acceptance is committed. Network and peer-close failures during linger
            // cannot reverse the application's successful delivery.
            let _ = linger(socket, &mut session, &request, receipt, &close, until);
            return Ok(digest);
        }
        let reply = session
            .records
            .seal(&[&[ACK], message.id().as_slice(), &offset].concat())?;
        let idle = end.min(Instant::now() + Duration::from_secs(6));
        let mut cached = CachedFlight::new(vec![reply]);
        respond_to_data(socket, &mut cached, session.addr, idle)?;
        let (raw, plain) = next_record(socket, &mut session, &request, &mut cached, idle)?;
        complete = message.append(&plain)?;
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
        let socket = Carrier::bind(Address::new(Ipv4Addr::LOCALHOST, 0), None).unwrap();
        let sk = crypto::identity(&[7; 32]).unwrap();
        let peer = crypto::identity(&[8; 32]).unwrap().verifying_key();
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
    fn receipt_preparation_failure_prevents_delivery() {
        let mut message = Message::default();
        let p = [&[DATA][..], &[8; 16], &[0; 8]].concat();
        assert!(message.append(&p).unwrap());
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
        let rx = Carrier::bind(local, None).unwrap();
        let tx = Carrier::bind(local, None).unwrap();
        let client = crypto::identity(&[8; 32]).unwrap();
        let server = crypto::identity(&[9; 32]).unwrap();
        let sp = server.verifying_key();
        let cp = client.verifying_key();
        let end = deadline(1.5).unwrap();
        std::thread::scope(|s| {
            let listener = s.spawn(|| {
                receive(
                    &rx,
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
                rx.local_addr().unwrap(),
                &client,
                &sp,
                b"once",
                end,
            )
            .unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::TimedOut);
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
        let wildcard = Carrier::bind(Address::new(Ipv4Addr::UNSPECIFIED, 0), None).unwrap();
        assert!(
            receive(&wildcard, &me, &pin, |_| panic!(), deadline(1.).unwrap())
                .unwrap_err()
                .to_string()
                .contains("concrete")
        );
        let local = Carrier::bind(Address::new(Ipv4Addr::LOCALHOST, 0), None).unwrap();
        assert!(
            receive(
                &local,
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
        let tx = Carrier::bind(local, None).unwrap();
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
                    end,
                )
                .unwrap();
                assert!(fake.ack_failed.get() && fake.read_failed.get());
                digest
            });
            assert_eq!(
                send(&tx, dest, &client, &sp, &data, end).unwrap(),
                receiver.join().unwrap()
            );
        });
    }

    #[test]
    fn server_collector_wakes_between_retries_and_drops_stale_piece() {
        use std::cell::{Cell, RefCell};
        use std::collections::VecDeque;
        struct Script {
            peer: Address,
            sent: Cell<usize>,
            first: Cell<Option<Instant>>,
            woke: Cell<bool>,
            replacement: RefCell<VecDeque<Vec<u8>>>,
        }
        impl DatagramIo for Script {
            fn send(&self, _: Address, _: &[u8], _: Instant) -> io::Result<()> {
                self.sent.set(self.sent.get() + 1);
                Ok(())
            }
            fn read(&self, end: Instant) -> io::Result<(Address, Vec<u8>)> {
                if self.first.get().is_none() {
                    self.first.set(Some(Instant::now()));
                    let p = wire::packet(wire::SERVER, &[4; 16], &[0u8; wire::PIECE + 1]);
                    return Ok((self.peer, p));
                }
                if self.woke.get() {
                    assert_eq!(
                        self.sent.get(),
                        4,
                        "collector expiry must not retransmit the offer"
                    );
                    return Ok((
                        self.peer,
                        self.replacement.borrow_mut().pop_front().unwrap(),
                    ));
                }
                if self.sent.get() < 4 {
                    std::thread::sleep(end.saturating_duration_since(Instant::now()));
                } else {
                    let target = self.first.get().unwrap() + Duration::from_secs(2);
                    assert!(end >= target && end < target + Duration::from_millis(200));
                    self.woke.set(true);
                }
                Err(timeout())
            }
        }
        let peer = Address::new(Ipv4Addr::LOCALHOST, 5011);
        let correct = vec![42; wire::SERVER_SIZE];
        let mut pieces = VecDeque::from(wire::flight(wire::SERVER, &[4; 16], &[], &correct));
        pieces.rotate_left(1);
        let io = Script {
            peer,
            sent: Cell::new(0),
            first: Cell::new(None),
            woke: Cell::new(false),
            replacement: RefCell::new(pieces),
        };
        let sh = exchange(
            &io,
            peer,
            &[4; 16],
            &[vec![]],
            deadline(8.).unwrap(),
            wire::SERVER,
            |response, _| Ok(Some(response.to_vec())),
        )
        .unwrap();
        assert_eq!(sh, correct);
        assert!(io.replacement.into_inner().is_empty());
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
                    end,
                );
                (accepted, io.calls.get(), io.receipt_attempts.get())
            });
            let sent = send(&tx, dest, &client, &sp, value, end);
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
