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
    carrier::{DatagramIo, remaining, remaining_at},
    crypto::{self, AuthCheck, AuthProof, Identity, PendingAuth, Pin, Records},
    message::{ESTABLISHED, MAX_MESSAGE, Message},
    transport::{
        CachedFlight, Session, asynchronous_route_error, authenticated_sequence, cookie_for_suite,
        seconds, valid_cookie_for_suite,
    },
    wire::{self, Collector, Flight, Sid},
};
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const PARTIAL: Duration = Duration::from_secs(24);
const PENDING_AUTH: Duration = Duration::from_secs(40);
const PRE_DATA: Duration = Duration::from_secs(24);
const RESPONSE: Duration = Duration::from_millis(25);
const CACHE_IDLE: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    burst: f64,
    rate: f64,
    at: Instant,
}
impl Bucket {
    fn new(burst: u32, rate: u32, at: Instant) -> Self {
        Self {
            tokens: burst.into(),
            burst: burst.into(),
            rate: rate.into(),
            at,
        }
    }
    fn refill(&mut self, now: Instant) {
        self.tokens =
            (self.tokens + self.rate * now.duration_since(self.at).as_secs_f64()).min(self.burst);
        self.at = now;
    }
}
#[derive(Clone, Copy)]
enum Work {
    Retry,
    Offer,
    Verify,
}
struct Budgets {
    global: [Bucket; 3],
    ips: VecDeque<(IpAddr, [Bucket; 3], Instant)>,
}
impl Budgets {
    fn new(now: Instant) -> Self {
        Self {
            global: [
                Bucket::new(32, 20, now),
                Bucket::new(8, 4, now),
                Bucket::new(8, 4, now),
            ],
            ips: VecDeque::new(),
        }
    }
    fn expire(&mut self, now: Instant) {
        self.ips
            .retain(|(_, _, at)| now.duration_since(*at) < CACHE_IDLE);
    }
    fn allow(&mut self, work: Work, ip: IpAddr, now: Instant) -> bool {
        let i = work as usize;
        let local = if let Some(index) = self.ips.iter().position(|(k, _, _)| *k == ip) {
            self.ips.remove(index).unwrap().1
        } else {
            if self.ips.len() == 128 {
                self.ips.pop_front();
            }
            [
                Bucket::new(4, 2, now),
                Bucket::new(2, 1, now),
                Bucket::new(2, 1, now),
            ]
        };
        self.ips.push_back((ip, local, now));
        let (_, local, _) = self.ips.back_mut().unwrap();
        let g = &mut self.global[i];
        let l = &mut local[i];
        g.refill(now);
        l.refill(now);
        if g.tokens < 1. || l.tokens < 1. {
            return false;
        }
        g.tokens -= 1.;
        l.tokens -= 1.;
        true
    }
}

struct Context<'pin> {
    expires: Instant,
    stage: Stage<'pin>,
}
enum Stage<'pin> {
    Init {
        proof: [u8; 40],
        parts: Collector,
    },
    Auth(Box<Auth<'pin>>),
    Confirmed {
        auth: Vec<u8>,
        reply: CachedFlight,
        records: Box<Records>,
    },
}
struct Auth<'pin> {
    hello: Vec<u8>,
    reply: CachedFlight,
    owner: PendingAuth<'pin>,
    parts: Option<(Collector, Instant)>,
    checked: Option<AuthProof>,
}
impl Context<'_> {
    fn expire_partial(&mut self, now: Instant) {
        if let Stage::Auth(a) = &mut self.stage
            && a.parts.as_ref().is_some_and(|(_, end)| now >= *end)
        {
            a.parts = None;
        }
    }
    fn next_expiry(&self) -> Instant {
        match &self.stage {
            Stage::Auth(a) => a
                .parts
                .as_ref()
                .map_or(self.expires, |(_, end)| self.expires.min(*end)),
            _ => self.expires,
        }
    }
}

pub(crate) struct Listener<'a> {
    socket: &'a dyn DatagramIo,
    carrier: u8,
    me: &'a Identity,
    peer: &'a Pin,
    key: Zeroizing<Vec<u8>>,
    maximum: usize,
    initial: Option<Vec<u8>>,
    service: [u8; 32],
    pub(crate) end: Instant,
    contexts: HashMap<(SocketAddr, Sid), Context<'a>>,
    budgets: Budgets,
}
fn admission_write(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(e) if e.kind() == io::ErrorKind::TimedOut || asynchronous_route_error(&e) => Ok(()),
        other => other,
    }
}

pub(crate) type Accepted = (Session, Vec<u8>, Message, bool);
impl<'a> Listener<'a> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        socket: &'a dyn DatagramIo,
        carrier: u8,
        me: &'a Identity,
        peer: &'a Pin,
        key: Vec<u8>,
        service: [u8; 32],
        end: Instant,
        maximum: usize,
    ) -> Self {
        Self {
            socket,
            carrier,
            me,
            peer,
            key: Zeroizing::new(key),
            service,
            end,
            maximum,
            initial: None,
            contexts: HashMap::new(),
            budgets: Budgets::new(Instant::now()),
        }
    }
    pub(crate) fn for_session(mut self, initial: Vec<u8>) -> Self {
        self.initial = Some(initial);
        self
    }
    pub(crate) fn expire(&mut self, now: Instant) {
        self.contexts.retain(|_, c| {
            c.expire_partial(now);
            c.expires > now
        });
        self.budgets.expire(now);
    }
    pub(crate) fn next_wake(&self) -> Instant {
        // The LRU front has the earliest idle expiry, including when no session is pending.
        let idle = self
            .budgets
            .ips
            .front()
            .map(|(_, _, last)| *last + CACHE_IDLE);
        self.contexts
            .values()
            .map(Context::next_expiry)
            .chain(idle)
            .fold(self.end, Instant::min)
    }
    fn response_end(&self) -> Instant {
        self.end.min(Instant::now() + RESPONSE)
    }
    fn ready_for(&self, ip: IpAddr) -> bool {
        self.contexts.len() < 16
            && self
                .contexts
                .keys()
                .filter(|(a, _)| a.ip() == ip)
                .take(2)
                .count()
                < 2
    }
    pub(crate) fn packet(
        &mut self,
        addr: SocketAddr,
        raw: Vec<u8>,
    ) -> io::Result<Option<Accepted>> {
        self.packet_with_clock(addr, raw, Instant::now)
    }
    fn packet_with_clock(
        &mut self,
        addr: SocketAddr,
        raw: Vec<u8>,
        clock: impl Fn() -> Instant,
    ) -> io::Result<Option<Accepted>> {
        let Ok((kind, sid, body)) = wire::parse_for_suite(&raw, self.socket.suite()) else {
            return Ok(None);
        };
        let end = self.end;
        let checked_now = || {
            let now = clock();
            remaining_at(end, now).map(|_| now)
        };
        let now = checked_now()?;
        self.expire(now);
        let ip = addr.ip();
        let id = (addr, sid);
        if kind == wire::PROBE && body == [0; 40] {
            if self.budgets.allow(Work::Retry, ip, now) {
                let tag = cookie_for_suite(
                    &self.key,
                    self.carrier,
                    &sid,
                    addr,
                    seconds()?,
                    self.socket.suite(),
                );
                admission_write(self.socket.send(
                    addr,
                    &wire::packet_for_suite(wire::RETRY, &sid, &tag, self.socket.suite()),
                    self.response_end(),
                ))?;
            }
            return Ok(None);
        }
        if kind == wire::INIT {
            let Some((proof, frag)) = body.split_at_checked(40) else {
                return Ok(None);
            };
            let proof: &[u8; 40] = proof.try_into().unwrap();
            if Flight::Init
                .fragment_for_suite(frag, self.socket.suite())
                .is_err()
                || !valid_cookie_for_suite(
                    &self.key,
                    self.carrier,
                    &sid,
                    addr,
                    proof,
                    seconds()?,
                    self.socket.suite(),
                )
            {
                return Ok(None);
            }
            if !self.contexts.contains_key(&id) && self.ready_for(ip) {
                self.contexts.insert(
                    id,
                    Context {
                        expires: now + PARTIAL,
                        stage: Stage::Init {
                            proof: *proof,
                            parts: Collector::with_suite(Flight::Init, self.socket.suite()),
                        },
                    },
                );
            }
        }
        let Some(mut ctx) = self.contexts.remove(&id) else {
            return Ok(None);
        };
        match (&mut ctx.stage, kind) {
            (Stage::Init { proof, parts }, wire::INIT) if body[..40] == *proof => {
                if let Ok(Some(hello)) = parts.add(&body[40..]) {
                    if hello[..40] != *proof
                        || hello[40] != self.carrier
                        || hello[41..73] != self.service
                        || crypto::check_kem_encoding(&hello[105..1289]).is_err()
                    {
                        return Ok(None);
                    }
                    if !self.budgets.allow(Work::Offer, ip, now) {
                        self.contexts.insert(id, ctx);
                        return Ok(None);
                    }
                    match crypto::server_hello_for_suite(
                        self.me,
                        self.peer,
                        sid,
                        proof,
                        self.carrier,
                        hello,
                        &self.service,
                        self.socket.suite(),
                    ) {
                        Ok((server, owner)) => {
                            let created = checked_now()?;
                            if created >= ctx.expires {
                                return Ok(None);
                            }
                            ctx.expires = created + PENDING_AUTH;
                            let mut reply = CachedFlight::new(wire::flight_for_suite(
                                wire::SERVER,
                                &sid,
                                &[],
                                &server,
                                self.socket.suite(),
                            ));
                            admission_write(reply.transmit(
                                self.socket,
                                addr,
                                self.response_end().min(ctx.expires),
                            ))?;
                            ctx.stage = Stage::Auth(Box::new(Auth {
                                hello: hello.to_vec(),
                                owner,
                                reply,
                                parts: None,
                                checked: None,
                            }));
                        }
                        Err(e) if e.kind() == io::ErrorKind::InvalidData => return Ok(None),
                        Err(e) => return Err(e),
                    }
                }
            }
            (Stage::Auth(a), wire::INIT)
                if a.hello[..40] == body[..40]
                    && Flight::Init.matches_for_suite(
                        &a.hello,
                        &body[40..],
                        self.socket.suite(),
                    ) =>
            {
                admission_write(a.reply.transmit(
                    self.socket,
                    addr,
                    self.response_end().min(ctx.expires),
                ))?;
            }
            (Stage::Auth(a), wire::AUTH)
                if Flight::Auth
                    .fragment_for_suite(body, self.socket.suite())
                    .is_ok() =>
            {
                if let Some(checked) = &a.checked {
                    if !checked.matches(body) {
                        self.contexts.insert(id, ctx);
                        return Ok(None);
                    }
                } else {
                    let (parts, expiry) = a.parts.get_or_insert_with(|| {
                        (
                            Collector::with_suite(Flight::Auth, self.socket.suite()),
                            ctx.expires.min(now + PARTIAL),
                        )
                    });
                    if let Ok(Some(auth)) = parts.add(body) {
                        let assembled = checked_now()?;
                        if assembled >= *expiry {
                            if assembled < ctx.expires {
                                a.parts = None;
                                self.contexts.insert(id, ctx);
                            }
                            return Ok(None);
                        }
                        let verdict = a.owner.check(auth);
                        if checked_now()? >= ctx.expires {
                            return Ok(None);
                        }
                        match verdict {
                            AuthCheck::Retire => return Ok(None),
                            AuthCheck::Retry => a.parts = None,
                            AuthCheck::Proof(p) => {
                                a.parts = None;
                                a.checked = Some(p);
                            }
                        }
                    }
                }
                if a.checked.is_some() && self.budgets.allow(Work::Verify, ip, now) {
                    let Stage::Auth(mut a) = ctx.stage else {
                        unreachable!()
                    };
                    let (mut records, auth) = match a.owner.activate(a.checked.take().unwrap()) {
                        Ok(result) => result,
                        Err(e) if e.kind() == io::ErrorKind::InvalidData => return Ok(None),
                        Err(e) => return Err(e),
                    };
                    let confirmed = checked_now()?;
                    if confirmed >= ctx.expires {
                        return Ok(None);
                    }
                    let mut reply = CachedFlight::new(vec![records.seal(&[ESTABLISHED])?]);
                    if checked_now()? >= ctx.expires {
                        return Ok(None);
                    }
                    ctx.expires = confirmed + PRE_DATA;
                    admission_write(reply.transmit(
                        self.socket,
                        addr,
                        self.response_end().min(ctx.expires),
                    ))?;
                    ctx.stage = Stage::Confirmed {
                        auth,
                        reply,
                        records: Box::new(records),
                    };
                }
            }
            (Stage::Confirmed { auth, reply, .. }, wire::AUTH)
                if Flight::Auth.matches(auth, body) =>
            {
                admission_write(reply.transmit(
                    self.socket,
                    addr,
                    self.response_end().min(ctx.expires),
                ))?;
            }
            (Stage::Confirmed { records, reply, .. }, wire::RECORD) if !reply.contains(&raw) => {
                // Authentication-limit exhaustion closes this candidate. The listener
                // still owns the other candidates until a valid DATA selects a session.
                let Ok(opened) = records.try_open(&raw) else {
                    return Ok(None);
                };
                if let Some(plain) = opened {
                    let mut message = Message::bounded(self.maximum);
                    let done = if let Some(initial) = &self.initial {
                        if authenticated_sequence(&raw) != 0 || &plain != initial {
                            return Ok(None);
                        }
                        false
                    } else {
                        let Ok(done) = message.append(authenticated_sequence(&raw), &plain) else {
                            return Ok(None);
                        };
                        done
                    };
                    if checked_now()? >= ctx.expires {
                        return Ok(None);
                    }
                    let Stage::Confirmed { records, .. } = ctx.stage else {
                        unreachable!()
                    };
                    return Ok(Some((
                        Session {
                            addr,
                            sid,
                            records: *records,
                        },
                        raw,
                        message,
                        done,
                    )));
                }
            }
            _ => {}
        }
        self.contexts.insert(id, ctx);
        Ok(None)
    }
}
pub(crate) fn admit(
    socket: &dyn DatagramIo,
    carrier: u8,
    me: &Identity,
    peer: &Pin,
    key: &[u8],
    service: [u8; 32],
    end: Instant,
) -> io::Result<Accepted> {
    let mut listener = Listener {
        socket,
        carrier,
        me,
        peer,
        key: Zeroizing::new(key.to_vec()),
        maximum: MAX_MESSAGE,
        initial: None,
        service,
        end,
        contexts: HashMap::new(),
        budgets: Budgets::new(Instant::now()),
    };
    loop {
        remaining(end)?;
        listener.expire(Instant::now());
        let until = listener.next_wake();
        match socket.read_until(until, end) {
            Ok((addr, raw)) => {
                if let Some(session) = listener.packet(addr, raw)? {
                    return Ok(session);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::TimedOut || asynchronous_route_error(&e) => {}
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::cookie;
    use ml_dsa::Keypair;
    use std::cell::{Cell, RefCell};
    use std::net::Ipv4Addr;
    struct Capture {
        sent: RefCell<Vec<Vec<u8>>>,
        fail: Cell<bool>,
    }
    impl DatagramIo for Capture {
        fn read(&self, _: Instant) -> io::Result<(SocketAddr, Vec<u8>)> {
            unreachable!()
        }
        fn send(&self, _: SocketAddr, p: &[u8], end: Instant) -> io::Result<()> {
            assert!(end <= Instant::now() + RESPONSE);
            self.sent.borrow_mut().push(p.to_vec());
            if self.fail.get() {
                Err(io::ErrorKind::HostUnreachable.into())
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn short_response_timeout_drops_only_the_opportunity() {
        assert!(admission_write(Err(io::ErrorKind::TimedOut.into())).is_ok());
        for kind in [
            io::ErrorKind::HostUnreachable,
            io::ErrorKind::NetworkUnreachable,
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::ConnectionReset,
        ] {
            assert!(admission_write(Err(kind.into())).is_ok());
        }
        for kind in [io::ErrorKind::NetworkDown, io::ErrorKind::PermissionDenied] {
            assert_eq!(admission_write(Err(kind.into())).unwrap_err().kind(), kind);
        }
        assert_eq!(PARTIAL, Duration::from_secs(24));
        assert_eq!(PENDING_AUTH, Duration::from_secs(40));
        assert_eq!(PRE_DATA, Duration::from_secs(24));
    }
    #[test]
    fn atomic_work_buckets_global_per_ip_lru_and_expiry() {
        let now = Instant::now();
        let ip = Ipv4Addr::LOCALHOST.into();
        let mut b = Budgets::new(now);
        for _ in 0..2 {
            assert!(b.allow(Work::Offer, ip, now));
        }
        assert!(!b.allow(Work::Offer, ip, now));
        assert_eq!(b.global[1].tokens, 6.);
        assert!(b.allow(Work::Verify, ip, now));
        for i in 0..6 {
            assert!(b.allow(Work::Offer, Ipv4Addr::from(i + 1).into(), now));
        }
        for i in 0..180 {
            assert!(!b.allow(Work::Offer, Ipv4Addr::from(i + 1).into(), now));
        }
        assert_eq!(b.ips.len(), 128);
        assert_eq!(b.ips.front().unwrap().0, IpAddr::V4(Ipv4Addr::from(53u32)));
        assert!(!b.allow(Work::Offer, ip, now));
        assert_eq!(b.ips.back().unwrap().1[1].tokens, 2.);
        assert!(b.allow(Work::Offer, ip, now + Duration::from_millis(250)));
        b.expire(now + CACHE_IDLE);
        assert_eq!(b.ips.len(), 1);
        b.expire(now + CACHE_IDLE + Duration::from_secs(1));
        assert!(b.ips.is_empty());
    }

    #[test]
    fn auth_collection_hands_off_to_pending_deadline_for_immediate_and_deferred_proofs() {
        let server = crypto::identity(&[21; 32]).unwrap();
        let client = crypto::identity(&[22; 32]).unwrap();
        let cp = client.verifying_key();
        let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 5011);
        let sid = [11; 16];
        let key = [8; 32];
        for deferred in [false, true] {
            for (end_ms, collection_ms, verified_ms, accepted) in [
                (60_000, 23_990, 24_030, true),
                (60_000, 24_000, 24_030, false),
                (60_000, 23_990, 40_000, false),
                (30_000, 23_990, 30_000, false),
            ] {
                let capture = Capture {
                    sent: Default::default(),
                    fail: Cell::new(false),
                };
                let start = Instant::now();
                let at = |ms| start + Duration::from_millis(ms);
                let mut listener = Listener {
                    socket: &capture,
                    carrier: 1,
                    me: &server,
                    peer: &cp,
                    key: Zeroizing::new(key.to_vec()),
                    maximum: MAX_MESSAGE,
                    initial: None,
                    service: crypto::service_id(crypto::DEFAULT_SERVICE).unwrap(),
                    end: at(end_ms),
                    contexts: HashMap::new(),
                    budgets: Budgets::new(start),
                };
                let proof = cookie(&key, 1, &sid, addr, seconds().unwrap());
                let mut offer = crypto::ClientOffer::new(sid, &proof, 1).unwrap();
                for packet in wire::flight(wire::INIT, &sid, &proof, offer.hello()) {
                    listener.packet_with_clock(addr, packet, || start).unwrap();
                }
                let sh = capture
                    .sent
                    .borrow_mut()
                    .drain(..)
                    .flat_map(|p| wire::parse(&p).unwrap().2[1..].to_vec())
                    .collect::<Vec<_>>();
                let (auth, _) = offer
                    .authenticate(&client, &server.verifying_key(), &sh)
                    .unwrap();
                let mut packets = wire::flight(wire::AUTH, &sid, &[], &auth);
                let last = packets.pop().unwrap();
                let retry = packets[0].clone();
                for packet in packets {
                    listener.packet_with_clock(addr, packet, || start).unwrap();
                }
                if deferred {
                    listener.budgets.global[2].rate = 0.;
                    listener.budgets.global[2].tokens = 0.;
                }
                // First read during this event is just before expiry. Fragment copy can
                // finish on either side. A checked tag can finish after the collector expires.
                let mut steps = vec![at(23_989), at(collection_ms), at(24_010)];
                if !deferred {
                    steps.extend([at(verified_ms), at(verified_ms)]);
                }
                let clock = RefCell::new(steps.into_iter());
                let mut result =
                    listener.packet_with_clock(addr, last, || clock.borrow_mut().next().unwrap());
                if deferred && collection_ms < 24_000 {
                    assert!(result.is_ok() && capture.sent.borrow().is_empty());
                    assert!(
                        matches!(&listener.contexts[&(addr,sid)].stage,Stage::Auth(a) if a.checked.is_some() && a.parts.is_none())
                    );
                    listener.budgets.global[2].tokens = 1.;
                    let retry_times =
                        RefCell::new([at(24_020), at(verified_ms), at(verified_ms)].into_iter());
                    result = listener.packet_with_clock(addr, retry, || {
                        retry_times.borrow_mut().next().unwrap()
                    });
                }
                if verified_ms == end_ms {
                    assert!(result.is_err_and(|e| e.kind() == io::ErrorKind::TimedOut));
                } else {
                    assert!(result.is_ok());
                }
                assert_eq!(capture.sent.borrow().len(), usize::from(accepted));
                assert_eq!(
                    listener
                        .contexts
                        .get(&(addr, sid))
                        .is_some_and(|ctx| matches!(ctx.stage, Stage::Confirmed { .. })),
                    accepted
                );
            }
        }
    }

    #[test]
    fn late_auth_collection_stops_before_checking_the_tag_at_parent_expiry() {
        let capture = Capture {
            sent: Default::default(),
            fail: Cell::new(false),
        };
        let server = crypto::identity(&[21; 32]).unwrap();
        let client = crypto::identity(&[22; 32]).unwrap();
        let peer = client.verifying_key();
        let key = [13; 32];
        let sid = [8; 16];
        let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 5008);
        let start = Instant::now();
        let parent_end = start + PENDING_AUTH;
        let mut listener = Listener {
            socket: &capture,
            carrier: 1,
            me: &server,
            peer: &peer,
            key: Zeroizing::new(key.to_vec()),
            maximum: MAX_MESSAGE,
            initial: None,
            service: crypto::service_id(crypto::DEFAULT_SERVICE).unwrap(),
            end: start + Duration::from_secs(60),
            contexts: HashMap::new(),
            budgets: Budgets::new(start),
        };
        let proof = cookie(&key, 1, &sid, addr, seconds().unwrap());
        let offer = crypto::ClientOffer::new(sid, &proof, 1).unwrap();
        for p in wire::flight(wire::INIT, &sid, &proof, offer.hello()) {
            listener.packet_with_clock(addr, p, || start).unwrap();
        }
        capture.sent.borrow_mut().clear();
        let mut auth = wire::flight(wire::AUTH, &sid, &[], &vec![0; wire::AUTH_SIZE]);
        let last = auth.pop().unwrap();
        for p in auth {
            listener
                .packet_with_clock(addr, p, || start + Duration::from_secs(30))
                .unwrap();
        }
        let Stage::Auth(pending) = &listener.contexts[&(addr, sid)].stage else {
            panic!("expected pending AUTH")
        };
        assert_eq!(pending.parts.as_ref().unwrap().1, parent_end);
        // The clock just after the tag provider is a third checkpoint. Reaching it
        // would mean a tag check was dispatched after the two permitted checkpoints.
        let times = RefCell::new([parent_end - Duration::from_millis(10), parent_end].into_iter());
        listener
            .packet_with_clock(addr, last, || {
                times.borrow_mut().next().expect("tag check after expiry")
            })
            .unwrap();
        assert!(times.borrow_mut().next().is_none());
        assert!(!listener.contexts.contains_key(&(addr, sid)));
        assert!(capture.sent.borrow().is_empty());
    }

    #[test]
    fn throttled_verification_keeps_exact_auth_and_activates_once() {
        let capture = Capture {
            sent: Default::default(),
            fail: Cell::new(false),
        };
        let server = crypto::identity(&[2; 32]).unwrap();
        let client = crypto::identity(&[3; 32]).unwrap();
        let cp = client.verifying_key();
        let key = [8; 32];
        let now = Instant::now();
        let mut listener = Listener {
            socket: &capture,
            carrier: 1,
            me: &server,
            peer: &cp,
            key: Zeroizing::new(key.to_vec()),
            maximum: MAX_MESSAGE,
            initial: None,
            service: crypto::service_id(crypto::DEFAULT_SERVICE).unwrap(),
            end: now + Duration::from_secs(20),
            contexts: HashMap::new(),
            budgets: Budgets::new(now),
        };
        let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 5010);
        let sid = [7; 16];
        let proof = cookie(&key, 1, &sid, addr, seconds().unwrap());
        let mut offer = crypto::ClientOffer::new(sid, &proof, 1).unwrap();
        let init = wire::flight(wire::INIT, &sid, &proof, offer.hello());
        for piece in &init {
            listener.packet(addr, piece.clone()).unwrap();
        }
        let sh = capture
            .sent
            .borrow()
            .iter()
            .flat_map(|p| wire::parse(p).unwrap().2[1..].iter().copied())
            .collect::<Vec<_>>();
        let (auth, mut provisional) = offer
            .authenticate(&client, &server.verifying_key(), &sh)
            .unwrap();
        let auth = wire::flight(wire::AUTH, &sid, &[], &auth);
        capture.sent.borrow_mut().clear();
        // Freeze the aggregate verification budget to exercise the waiting state.
        listener.budgets.global[2].tokens = 0.;
        listener.budgets.global[2].rate = 0.;
        for p in &auth {
            listener.packet(addr, p.clone()).unwrap();
        }
        let ctx = &listener.contexts[&(addr, sid)];
        let pending_end = ctx.expires;
        assert!(matches!(ctx.stage,Stage::Auth(ref a) if a.checked.is_some() && a.parts.is_none()));
        assert!(capture.sent.borrow().is_empty());
        listener.budgets.global[2].tokens = 1.;
        let mut changed = auth[0].clone();
        *changed.last_mut().unwrap() ^= 1;
        listener.packet(addr, changed).unwrap();
        assert_eq!(listener.contexts[&(addr, sid)].expires, pending_end);
        assert_eq!(listener.budgets.global[2].tokens, 1.);
        listener.packet(addr, auth[1].clone()).unwrap();
        let established = capture.sent.borrow()[0].clone();
        let mut records = provisional.confirm(&established).unwrap().unwrap();
        for p in &auth {
            listener.packet(addr, p.clone()).unwrap();
        }
        assert_eq!(capture.sent.borrow().len(), 1);
        let data = [&[crate::message::DATA][..], &[3; 16], &[0; 8]].concat();
        let (_, _, m, done) = listener
            .packet(addr, records.seal(&data).unwrap())
            .unwrap()
            .unwrap();
        assert!(done && m.bytes().is_empty());
        assert_eq!(listener.budgets.global[2].tokens, 0.);
    }

    #[test]
    fn pre_data_tag_limit_retires_only_affected_candidate_and_idle_cache_wakes() {
        let capture = Capture {
            sent: Default::default(),
            fail: Cell::new(false),
        };
        let server = crypto::identity(&[2; 32]).unwrap();
        let client = crypto::identity(&[3; 32]).unwrap();
        let cp = client.verifying_key();
        let key = [7; 32];
        let now = Instant::now();
        let mut listener = Listener {
            socket: &capture,
            carrier: 1,
            me: &server,
            peer: &cp,
            key: Zeroizing::new(key.to_vec()),
            maximum: MAX_MESSAGE,
            initial: None,
            service: crypto::service_id(crypto::DEFAULT_SERVICE).unwrap(),
            end: now + Duration::from_secs(120),
            contexts: HashMap::new(),
            budgets: Budgets::new(now),
        };
        let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 5019);
        let mut confirm = |sid: Sid| {
            capture.sent.borrow_mut().clear();
            let proof = cookie(&key, 1, &sid, addr, seconds().unwrap());
            let mut offer = crypto::ClientOffer::new(sid, &proof, 1).unwrap();
            for p in wire::flight(wire::INIT, &sid, &proof, offer.hello()) {
                listener.packet(addr, p).unwrap();
            }
            let sh = capture
                .sent
                .borrow_mut()
                .drain(..)
                .flat_map(|p| wire::parse(&p).unwrap().2[1..].to_vec())
                .collect::<Vec<_>>();
            let (auth, mut provisional) = offer
                .authenticate(&client, &server.verifying_key(), &sh)
                .unwrap();
            for p in wire::flight(wire::AUTH, &sid, &[], &auth) {
                listener.packet(addr, p).unwrap();
            }
            provisional
                .confirm(&capture.sent.borrow()[0])
                .unwrap()
                .unwrap()
        };
        let mut first = confirm([5; 16]);
        let mut second = confirm([6; 16]);
        let budgets = listener.budgets.global.map(|b| b.tokens);
        let surviving_expiry = listener.contexts[&(addr, [6; 16])].expires;
        let mut bad = first.seal(b"").unwrap();
        *bad.last_mut().unwrap() ^= 1;
        for _ in 0..1023 {
            assert!(listener.packet(addr, bad.clone()).unwrap().is_none());
        }
        assert_eq!(listener.contexts.len(), 2);
        assert!(listener.packet(addr, bad).unwrap().is_none());
        assert_eq!(listener.contexts.len(), 1);
        assert!(!listener.contexts.contains_key(&(addr, [5; 16])));
        assert_eq!(
            listener.contexts[&(addr, [6; 16])].expires,
            surviving_expiry
        );
        assert_eq!(listener.budgets.global.map(|b| b.tokens), budgets);
        let data = [&[crate::message::DATA][..], &[4; 16], &[0; 8]].concat();
        let (session, _, _, done) = listener
            .packet(addr, second.seal(&data).unwrap())
            .unwrap()
            .unwrap();
        assert!(done);
        assert_eq!(session.sid, [6; 16]);
        assert!(listener.contexts.is_empty());
        let idle = listener.budgets.ips.front().unwrap().2 + CACHE_IDLE;
        assert_eq!(listener.next_wake(), idle);
        listener.expire(idle);
        assert!(listener.budgets.ips.is_empty());
        assert_eq!(listener.next_wake(), listener.end);
    }

    #[test]
    fn concurrent_contexts_keep_owners_and_enforce_capacity_deadlines_and_auth_budget() {
        let capture = Capture {
            sent: Default::default(),
            fail: Cell::new(true),
        };
        let server = crypto::identity(&[2; 32]).unwrap();
        let client = crypto::identity(&[3; 32]).unwrap();
        let cp = client.verifying_key();
        let key = [7; 32];
        let now = Instant::now();
        let mut listener = Listener {
            socket: &capture,
            carrier: 1,
            me: &server,
            peer: &cp,
            key: Zeroizing::new(key.to_vec()),
            maximum: MAX_MESSAGE,
            initial: None,
            service: crypto::service_id(crypto::DEFAULT_SERVICE).unwrap(),
            end: now + Duration::from_secs(20),
            contexts: HashMap::new(),
            budgets: Budgets::new(now),
        };
        let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 5000);
        let sid = [1; 16];
        let proof = cookie(&key, 1, &sid, addr, seconds().unwrap());
        let mut offer = crypto::ClientOffer::new(sid, &proof, 1).unwrap();
        let init = wire::flight(wire::INIT, &sid, &proof, offer.hello());
        listener
            .packet(addr, wire::packet(wire::PROBE, &sid, &[0; 40]))
            .unwrap();
        assert_eq!(capture.sent.borrow().len(), 1);
        capture.fail.set(false);
        capture.sent.borrow_mut().clear();
        listener.packet(addr, init[0].clone()).unwrap();
        let init_end = listener.contexts[&(addr, sid)].expires;
        let mut conflict = init[0].clone();
        *conflict.last_mut().unwrap() ^= 1;
        listener.packet(addr, conflict).unwrap();
        assert_eq!(listener.contexts[&(addr, sid)].expires, init_end);
        for i in 1..=18u8 {
            let other = SocketAddr::new(
                if i <= 2 {
                    addr.ip()
                } else {
                    Ipv4Addr::new(127, 0, 0, i).into()
                },
                6000 + u16::from(i),
            );
            let osid = [i + 1; 16];
            let cookie = cookie(&key, 1, &osid, other, seconds().unwrap());
            let body = [cookie.as_slice(), &[0], &[4; wire::PIECE]].concat();
            listener
                .packet(other, wire::packet(wire::INIT, &osid, &body))
                .unwrap();
        }
        assert_eq!(listener.contexts.len(), 16);
        assert_eq!(
            listener
                .contexts
                .keys()
                .filter(|(a, _)| a.ip() == addr.ip())
                .count(),
            2
        );
        for fragment in &init[1..] {
            listener.packet(addr, fragment.clone()).unwrap();
        }
        let sh = capture
            .sent
            .borrow()
            .iter()
            .flat_map(|p| wire::parse(p).unwrap().2[1..].iter().copied())
            .collect::<Vec<_>>();
        let (auth, _) = offer
            .authenticate(&client, &server.verifying_key(), &sh)
            .unwrap();
        let auth = wire::flight(wire::AUTH, &sid, &[], &auth);
        let end = listener.contexts[&(addr, sid)].expires;
        let mut bad = auth[0].clone();
        *bad.last_mut().unwrap() ^= 1;
        listener.packet(addr, bad.clone()).unwrap();
        {
            let ctx = listener.contexts.get_mut(&(addr, sid)).unwrap();
            let partial_end = ctx.next_expiry();
            assert!(partial_end < end);
            ctx.expire_partial(partial_end);
            assert_eq!(ctx.next_expiry(), end);
        }
        for i in 0..4 {
            listener.packet(addr, bad.clone()).unwrap();
            for p in &auth[1..] {
                listener.packet(addr, p.clone()).unwrap();
            }
            if i < 3 {
                assert_eq!(listener.contexts[&(addr, sid)].expires, end);
            }
        }
        assert!(!listener.contexts.contains_key(&(addr, sid)));
        listener.expire(end);
        assert!(listener.contexts.is_empty());
    }
    #[test]
    fn hybrid_rejects_other_suites_before_admission_and_bad_kem_before_work() {
        struct HybridCapture(Capture);
        impl DatagramIo for HybridCapture {
            fn suite(&self) -> wire::Suite {
                wire::Suite::Hybrid
            }
            fn read(&self, end: Instant) -> io::Result<(SocketAddr, Vec<u8>)> {
                self.0.read(end)
            }
            fn send(&self, addr: SocketAddr, data: &[u8], end: Instant) -> io::Result<()> {
                self.0.send(addr, data, end)
            }
        }
        let socket = HybridCapture(Capture {
            sent: RefCell::new(Vec::new()),
            fail: Cell::new(false),
        });
        let client = crypto::identity(&[18; 32]).unwrap();
        let server = crypto::identity(&[19; 32]).unwrap();
        let peer = client.verifying_key();
        let key = [7; 32];
        let service = crypto::service_id(crypto::DEFAULT_SERVICE).unwrap();
        let sid = [8; 16];
        let addr: SocketAddr = "127.0.0.1:4567".parse().unwrap();
        let mut listener = Listener::new(
            &socket,
            1,
            &server,
            &peer,
            key.to_vec(),
            service,
            Instant::now() + Duration::from_secs(10),
            MAX_MESSAGE,
        );
        for _ in 0..100 {
            assert!(
                listener
                    .packet(addr, wire::packet(wire::PROBE, &sid, &[0; 40]))
                    .unwrap()
                    .is_none()
            );
        }
        assert!(listener.contexts.is_empty());
        assert!(listener.budgets.ips.is_empty());
        assert!(socket.0.sent.borrow().is_empty());
        let suite = wire::Suite::Hybrid;
        assert!(
            listener
                .packet(
                    addr,
                    wire::packet_for_suite(wire::PROBE, &sid, &[0; 40], suite)
                )
                .unwrap()
                .is_none()
        );
        let reply = socket.0.sent.borrow()[0].clone();
        assert_eq!(wire::parse_for_suite(&reply, suite).unwrap().0, wire::RETRY);
        assert!(wire::parse(&reply).is_err());
        let cookie = cookie_for_suite(&key, 1, &sid, addr, seconds().unwrap(), suite);
        let offer = crypto::ClientOffer::new_for_suite(sid, &cookie, 1, &service, suite).unwrap();
        let mut bad = offer.hello().to_vec();
        bad[105..108].fill(255);
        for raw in wire::flight_for_suite(wire::INIT, &sid, &cookie, &bad, suite) {
            assert!(listener.packet(addr, raw).unwrap().is_none());
        }
        assert!(listener.contexts.is_empty());
        assert_eq!(listener.budgets.global[Work::Offer as usize].tokens, 8.);
        for raw in wire::flight_for_suite(wire::INIT, &sid, &cookie, offer.hello(), suite) {
            assert!(listener.packet(addr, raw).unwrap().is_none());
        }
        assert_eq!(listener.contexts.len(), 1);
        assert_eq!(listener.budgets.global[Work::Offer as usize].tokens, 7.);
        assert!(
            socket
                .0
                .sent
                .borrow()
                .iter()
                .skip(1)
                .all(|raw| wire::parse_for_suite(raw, suite).unwrap().0 == wire::SERVER)
        );
    }
}
