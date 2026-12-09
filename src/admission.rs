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
    carrier::{DatagramIo, remaining},
    crypto::{self, AuthCheck, AuthProof, Identity, PendingAuth, Pin, Records},
    message::{ESTABLISHED, Message},
    transport::{CachedFlight, Session, asynchronous_route_error, cookie, seconds, valid_cookie},
    wire::{self, Collector, Flight, Sid},
};
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{Ipv4Addr, SocketAddrV4},
    time::{Duration, Instant},
};

const PARTIAL: Duration = Duration::from_secs(2);
const PRE_DATA: Duration = Duration::from_secs(6);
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
    ips: VecDeque<(Ipv4Addr, [Bucket; 3], Instant)>,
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
    fn allow(&mut self, work: Work, ip: Ipv4Addr, now: Instant) -> bool {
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

struct Listener<'a> {
    socket: &'a dyn DatagramIo,
    carrier: u8,
    me: &'a Identity,
    peer: &'a Pin,
    key: &'a [u8],
    end: Instant,
    contexts: HashMap<(SocketAddrV4, Sid), Context<'a>>,
    budgets: Budgets,
}
type Accepted = (Session, Vec<u8>, Message, bool);
impl Listener<'_> {
    fn expire(&mut self, now: Instant) {
        self.contexts.retain(|_, c| {
            c.expire_partial(now);
            c.expires > now
        });
        self.budgets.expire(now);
    }
    fn next_wake(&self) -> Instant {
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
    fn ready_for(&self, ip: Ipv4Addr) -> bool {
        self.contexts.len() < 16
            && self
                .contexts
                .keys()
                .filter(|(a, _)| *a.ip() == ip)
                .take(2)
                .count()
                < 2
    }
    fn packet(&mut self, addr: SocketAddrV4, raw: Vec<u8>) -> io::Result<Option<Accepted>> {
        let Ok((kind, sid, body)) = wire::parse(&raw) else {
            return Ok(None);
        };
        let now = Instant::now();
        self.expire(now);
        let ip = *addr.ip();
        let id = (addr, sid);
        if kind == wire::PROBE && body == [0; 40] {
            if self.budgets.allow(Work::Retry, ip, now) {
                let tag = cookie(self.key, self.carrier, &sid, addr, seconds()?);
                let _ = self.socket.send(
                    addr,
                    &wire::packet(wire::RETRY, &sid, &tag),
                    self.response_end(),
                );
            }
            return Ok(None);
        }
        if kind == wire::INIT {
            let Some((proof, frag)) = body.split_at_checked(40) else {
                return Ok(None);
            };
            let proof: &[u8; 40] = proof.try_into().unwrap();
            if Flight::Init.fragment(frag).is_err()
                || !valid_cookie(self.key, self.carrier, &sid, addr, proof, seconds()?)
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
                            parts: Collector::new(Flight::Init),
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
                if let Ok(Some(hello)) = parts.add(&body[40..])
                    && hello[..40] == *proof
                    && hello[40] == self.carrier
                    && self.budgets.allow(Work::Offer, ip, now)
                {
                    match crypto::server_hello(self.me, self.peer, sid, proof, self.carrier, hello)
                    {
                        Ok((server, owner)) => {
                            ctx.expires = Instant::now() + PRE_DATA;
                            let mut reply =
                                CachedFlight::new(wire::flight(wire::SERVER, &sid, &[], &server));
                            let _ = reply.transmit(self.socket, addr, self.response_end());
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
                if a.hello[..40] == body[..40] && Flight::Init.matches(&a.hello, &body[40..]) =>
            {
                let _ = a.reply.transmit(self.socket, addr, self.response_end());
            }
            (Stage::Auth(a), wire::AUTH) if Flight::Auth.fragment(body).is_ok() => {
                if let Some(checked) = &a.checked {
                    if !checked.matches(body) {
                        self.contexts.insert(id, ctx);
                        return Ok(None);
                    }
                } else {
                    let (parts, _) = a
                        .parts
                        .get_or_insert_with(|| (Collector::new(Flight::Auth), now + PARTIAL));
                    if let Ok(Some(auth)) = parts.add(body) {
                        match a.owner.check(auth) {
                            AuthCheck::Retry => a.parts = None,
                            AuthCheck::Retire => return Ok(None),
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
                    let Ok((mut records, auth)) = a.owner.activate(a.checked.take().unwrap())
                    else {
                        return Ok(None);
                    };
                    let mut reply = CachedFlight::new(vec![records.seal(&[ESTABLISHED])?]);
                    ctx.expires = Instant::now() + PRE_DATA;
                    let _ = reply.transmit(self.socket, addr, self.response_end());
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
                let _ = reply.transmit(self.socket, addr, self.response_end());
            }
            (Stage::Confirmed { records, reply, .. }, wire::RECORD) if !reply.contains(&raw) => {
                // Authentication-limit exhaustion closes this candidate. The listener
                // still owns the other candidates until a valid DATA selects a session.
                let Ok(opened) = records.try_open(&raw) else {
                    return Ok(None);
                };
                if let Some(plain) = opened {
                    let mut message = Message::default();
                    let Ok(done) = message.append(&plain) else {
                        return Ok(None);
                    };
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
    end: Instant,
) -> io::Result<Accepted> {
    let mut listener = Listener {
        socket,
        carrier,
        me,
        peer,
        key,
        end,
        contexts: HashMap::new(),
        budgets: Budgets::new(Instant::now()),
    };
    loop {
        remaining(end)?;
        listener.expire(Instant::now());
        let until = listener.next_wake();
        match socket.read(until) {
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
    use ml_dsa::Keypair;
    use std::cell::{Cell, RefCell};
    struct Capture {
        sent: RefCell<Vec<Vec<u8>>>,
        fail: Cell<bool>,
    }
    impl DatagramIo for Capture {
        fn read(&self, _: Instant) -> io::Result<(SocketAddrV4, Vec<u8>)> {
            unreachable!()
        }
        fn send(&self, _: SocketAddrV4, p: &[u8], end: Instant) -> io::Result<()> {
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
    fn atomic_work_buckets_global_per_ip_lru_and_expiry() {
        let now = Instant::now();
        let ip = Ipv4Addr::LOCALHOST;
        let mut b = Budgets::new(now);
        for _ in 0..2 {
            assert!(b.allow(Work::Offer, ip, now));
        }
        assert!(!b.allow(Work::Offer, ip, now));
        assert_eq!(b.global[1].tokens, 6.);
        assert!(b.allow(Work::Verify, ip, now));
        for i in 0..6 {
            assert!(b.allow(Work::Offer, Ipv4Addr::from(i + 1), now));
        }
        for i in 0..180 {
            assert!(!b.allow(Work::Offer, Ipv4Addr::from(i + 1), now));
        }
        assert_eq!(b.ips.len(), 128);
        assert_eq!(b.ips.front().unwrap().0, Ipv4Addr::from(53u32));
        assert!(!b.allow(Work::Offer, ip, now));
        assert_eq!(b.ips.back().unwrap().1[1].tokens, 2.);
        assert!(b.allow(Work::Offer, ip, now + Duration::from_millis(250)));
        b.expire(now + CACHE_IDLE);
        assert_eq!(b.ips.len(), 1);
        b.expire(now + CACHE_IDLE + Duration::from_secs(1));
        assert!(b.ips.is_empty());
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
            key: &key,
            end: now + Duration::from_secs(20),
            contexts: HashMap::new(),
            budgets: Budgets::new(now),
        };
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5010);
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
            key: &key,
            end: now + Duration::from_secs(120),
            contexts: HashMap::new(),
            budgets: Budgets::new(now),
        };
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5019);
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
            key: &key,
            end: now + Duration::from_secs(20),
            contexts: HashMap::new(),
            budgets: Budgets::new(now),
        };
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5000);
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
            let other = SocketAddrV4::new(
                if i <= 2 {
                    *addr.ip()
                } else {
                    Ipv4Addr::new(127, 0, 0, i)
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
        listener.packet(addr, init[1].clone()).unwrap();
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
}
