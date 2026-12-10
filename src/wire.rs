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

use crate::invalid;
use std::io;

pub const MAX: usize = 1200;
pub const HEADER: usize = 23;
pub const PIECE: usize = 400;
pub const CLIENT_SIZE: usize = 1289;
pub const AUTH_SIZE: usize = 3373;
pub const SERVER_SIZE: usize = 4477;
pub type Sid = [u8; 16];

/// Immutable cryptographic policy for a carrier and all its associations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum Suite {
    #[default]
    Legacy = 1,
    Hybrid = 2,
}
impl TryFrom<u8> for Suite {
    type Error = io::Error;
    fn try_from(value: u8) -> io::Result<Self> {
        match value {
            1 => Ok(Self::Legacy),
            2 => Ok(Self::Hybrid),
            _ => Err(invalid("unknown QLP5 suite")),
        }
    }
}
impl Suite {
    pub(crate) fn prefix(self) -> &'static [u8] {
        match self {
            Self::Legacy => b"QLP5/",
            Self::Hybrid => b"QLP5/suite2/",
        }
    }
    pub(crate) fn domain(self, label: &[u8]) -> Vec<u8> {
        [self.prefix(), label].concat()
    }
    pub(crate) fn tag(self) -> [u8; 6] {
        [b'Q', b'L', b'P', b'5', 5, self as u8]
    }
    pub(crate) fn client_size(self) -> usize {
        CLIENT_SIZE + if self == Self::Hybrid { 32 } else { 0 }
    }
    pub(crate) fn server_core_size(self) -> usize {
        1120 + if self == Self::Hybrid { 32 } else { 0 }
    }
    pub(crate) fn server_size(self) -> usize {
        SERVER_SIZE + if self == Self::Hybrid { 32 } else { 0 }
    }
}

pub const PROBE: u8 = 1;
pub const RETRY: u8 = 2;
pub const INIT: u8 = 3;
pub const SERVER: u8 = 4;
pub const AUTH: u8 = 5;
pub const RECORD: u8 = 6;
pub const BUNDLE: u8 = 7;
pub const MAX_CHILD: usize = HEADER + 8 + 16 + 25 + PIECE;
pub(crate) const BUNDLE_OVERHEAD: usize = HEADER + 1 + 2 + 2;

#[cfg(test)]
pub(crate) fn bundle(sid: &Sid, first: &[u8], second: &[u8]) -> Vec<u8> {
    bundle_for_suite(sid, first, second, Suite::Legacy)
}

pub(crate) fn bundle_for_suite(sid: &Sid, first: &[u8], second: &[u8], suite: Suite) -> Vec<u8> {
    [
        header_for_suite(BUNDLE, sid, suite).as_slice(),
        &[2],
        &(first.len() as u16).to_be_bytes(),
        first,
        &(second.len() as u16).to_be_bytes(),
        second,
    ]
    .concat()
}

/// Validate both complete members before returning either one for authentication.
pub fn bundle_members<'a>(sid: &Sid, body: &'a [u8]) -> io::Result<[&'a [u8]; 2]> {
    bundle_members_for_suite(sid, body, Suite::Legacy)
}

pub fn bundle_members_for_suite<'a>(
    sid: &Sid,
    body: &'a [u8],
    suite: Suite,
) -> io::Result<[&'a [u8]; 2]> {
    let Some((&2, mut rest)) = body.split_first() else {
        return Err(invalid("invalid bundle count"));
    };
    let mut members = [&[][..]; 2];
    let mut last = None;
    for member in &mut members {
        let (prefix, tail) = rest
            .split_at_checked(2)
            .ok_or_else(|| invalid("missing child length"))?;
        let len = u16::from_be_bytes(prefix.try_into().unwrap()) as usize;
        if !(HEADER + 8 + 16..=MAX_CHILD).contains(&len) {
            return Err(invalid("invalid child length"));
        }
        let (child, tail) = tail
            .split_at_checked(len)
            .ok_or_else(|| invalid("truncated child"))?;
        let (kind, child_sid, payload) = parse_for_suite(child, suite)?;
        let seq = u64::from_be_bytes(payload[..8].try_into().unwrap());
        if kind != RECORD || &child_sid != sid || last.is_some_and(|p| seq <= p) {
            return Err(invalid("invalid bundle member"));
        }
        *member = child;
        last = Some(seq);
        rest = tail;
    }
    if !rest.is_empty() {
        return Err(invalid("trailing bundle bytes"));
    }
    Ok(members)
}

#[cfg(test)]
pub(crate) fn header(kind: u8, sid: &Sid) -> [u8; HEADER] {
    header_for_suite(kind, sid, Suite::Legacy)
}

pub(crate) fn header_for_suite(kind: u8, sid: &Sid, suite: Suite) -> [u8; HEADER] {
    let mut h = [0; HEADER];
    h[..6].copy_from_slice(&suite.tag());
    h[6] = kind;
    h[7..].copy_from_slice(sid);
    h
}

#[cfg(test)]
pub(crate) fn packet(kind: u8, sid: &Sid, body: &[u8]) -> Vec<u8> {
    packet_for_suite(kind, sid, body, Suite::Legacy)
}

pub(crate) fn packet_for_suite(kind: u8, sid: &Sid, body: &[u8], suite: Suite) -> Vec<u8> {
    [header_for_suite(kind, sid, suite).as_slice(), body].concat()
}

pub fn parse(data: &[u8]) -> io::Result<(u8, Sid, &[u8])> {
    parse_for_suite(data, Suite::Legacy)
}

pub fn parse_for_suite(data: &[u8], suite: Suite) -> io::Result<(u8, Sid, &[u8])> {
    if !(HEADER..=MAX).contains(&data.len())
        || data[..6] != suite.tag()
        || !(PROBE..=BUNDLE).contains(&data[6])
    {
        return Err(invalid("unknown or oversized QLP5 packet"));
    }
    Ok((
        data[6],
        data[7..HEADER].try_into().unwrap(),
        &data[HEADER..],
    ))
}

#[cfg(test)]
pub(crate) fn flight(kind: u8, sid: &Sid, prefix: &[u8], hello: &[u8]) -> Vec<Vec<u8>> {
    flight_for_suite(kind, sid, prefix, hello, Suite::Legacy)
}

pub(crate) fn flight_for_suite(
    kind: u8,
    sid: &Sid,
    prefix: &[u8],
    hello: &[u8],
    suite: Suite,
) -> Vec<Vec<u8>> {
    hello
        .chunks(PIECE)
        .enumerate()
        .map(|(i, part)| packet_for_suite(kind, sid, &[prefix, &[i as u8], part].concat(), suite))
        .collect()
}

#[derive(Copy, Clone)]
pub enum Flight {
    Init,
    Server,
    Auth,
}

impl Flight {
    pub fn size(self) -> usize {
        self.size_for_suite(Suite::Legacy)
    }
    pub fn size_for_suite(self, suite: Suite) -> usize {
        match self {
            Self::Init => suite.client_size(),
            Self::Server => suite.server_size(),
            Self::Auth => AUTH_SIZE,
        }
    }
    pub fn fragment(self, fragment: &[u8]) -> io::Result<(usize, &[u8])> {
        self.fragment_for_suite(fragment, Suite::Legacy)
    }
    pub fn fragment_for_suite(self, fragment: &[u8], suite: Suite) -> io::Result<(usize, &[u8])> {
        let (&index, part) = fragment
            .split_first()
            .ok_or_else(|| invalid("missing fragment index"))?;
        let start = usize::from(index) * PIECE;
        if start >= self.size_for_suite(suite)
            || part.len() != PIECE.min(self.size_for_suite(suite) - start)
        {
            return Err(invalid("noncanonical fragment"));
        }
        Ok((start, part))
    }
    pub(crate) fn matches(self, flight: &[u8], fragment: &[u8]) -> bool {
        self.matches_for_suite(flight, fragment, Suite::Legacy)
    }
    pub(crate) fn matches_for_suite(self, flight: &[u8], fragment: &[u8], suite: Suite) -> bool {
        self.fragment_for_suite(fragment, suite)
            .is_ok_and(|(start, part)| flight.get(start..start + part.len()) == Some(part))
    }
}

pub struct Collector {
    flight: Flight,
    suite: Suite,
    buffer: Vec<u8>,
    mask: u16,
}

impl Collector {
    pub fn new(flight: Flight) -> Self {
        Self::with_suite(flight, Suite::Legacy)
    }

    pub fn with_suite(flight: Flight, suite: Suite) -> Self {
        Self {
            flight,
            suite,
            buffer: vec![0; flight.size_for_suite(suite)],
            mask: 0,
        }
    }

    pub fn add(&mut self, fragment: &[u8]) -> io::Result<Option<&[u8]>> {
        let (start, part) = self.flight.fragment_for_suite(fragment, self.suite)?;
        let slot = &mut self.buffer[start..start + part.len()];
        let bit = 1 << (start / PIECE);
        if self.mask & bit != 0 && slot != part {
            return Err(invalid("conflicting fragment"));
        }
        slot.copy_from_slice(part);
        self.mask |= bit;
        let complete = (1 << self.buffer.len().div_ceil(PIECE)) - 1;
        Ok((self.mask == complete).then_some(self.buffer.as_slice()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::carrier::decode_ipv4;
    #[test]
    fn canonical_fragments_reordered_and_conflicts_preserve_state() {
        for shape in [Flight::Init, Flight::Server, Flight::Auth] {
            let data: Vec<u8> = (0..shape.size()).map(|n| n as u8).collect();
            let mut packets = flight(INIT, &[0; 16], &[], &data);
            packets.reverse();
            let mut c = Collector::new(shape);
            for (i, p) in packets.iter().enumerate() {
                let frag = parse(p).unwrap().2;
                assert!(c.add(&frag[1..]).is_err());
                assert_eq!(
                    c.add(frag).unwrap(),
                    (i + 1 == packets.len()).then_some(data.as_slice())
                );
                let mut bad = frag.to_vec();
                bad[1] ^= 1;
                assert!(c.add(&bad).is_err());
            }
            assert!(c.add(&[255]).is_err());
        }
        assert!(parse(&packet(RECORD, &[0; 16], &[0; MAX])).is_err());
    }

    #[test]
    fn exact_bundle_framing_precedes_member_processing() {
        let sid = [9; 16];
        let record = |n: u64| {
            packet(
                RECORD,
                &sid,
                &[n.to_be_bytes().as_slice(), &[0; 441]].concat(),
            )
        };
        let first = record(51);
        let second = record(52);
        let good = bundle(&sid, &first, &second);
        assert_eq!(good.len(), 972);
        assert_eq!(
            bundle_members(&sid, parse(&good).unwrap().2).unwrap(),
            [first.as_slice(), second.as_slice()]
        );
        for pos in [
            HEADER,
            HEADER + 1,
            HEADER + 2,
            HEADER + 3 + 6,
            HEADER + 3 + 7,
            HEADER + 3 + 472,
            HEADER + 3 + 472 + 1,
        ] {
            let mut bad = good.clone();
            bad[pos] ^= 1;
            assert!(bundle_members(&sid, parse(&bad).unwrap().2).is_err());
        }
        for bad in [
            bundle(&sid, &second, &first),
            bundle(&sid, &first, &first),
            bundle(&sid, &good, &second),
            good[..good.len() - 1].to_vec(),
            [good.as_slice(), &[0]].concat(),
        ] {
            assert!(bundle_members(&sid, &bad[HEADER..]).is_err());
        }
        assert!(parse(b"QLP3\x03\x01\x01old-profile-header").is_err());
    }

    #[test]
    fn bounded_malformed_parser_corpus() {
        let mut state = 93751u32;
        for n in 0..=1300 {
            let mut data = vec![0u8; n];
            for b in &mut data {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                *b = (state >> 24) as u8;
            }
            let _ = parse(&data);
            let _ = decode_ipv4(&data, 253);
            let _ = Collector::new(Flight::Init).add(&data);
            if n >= HEADER {
                data[..HEADER].copy_from_slice(&header(RECORD, &[0; 16]));
                assert_eq!(parse(&data).is_ok(), n <= MAX);
            }
        }
    }

    #[test]
    fn valid_ipv4_options_then_invalid_lengths_and_flags() {
        let body = packet(PROBE, &[3; 16], &[0; 40]);
        let mut data = vec![0; 24];
        data[0] = 0x46;
        data[2..4].copy_from_slice(&((24 + body.len()) as u16).to_be_bytes());
        data[9] = 253;
        data[12..16].copy_from_slice(&[127, 0, 0, 1]);
        data.extend_from_slice(&body);
        let (addr, parsed) = decode_ipv4(&data, 253).unwrap();
        assert_eq!(addr.port(), 0);
        assert_eq!(parsed, body);
        assert!(decode_ipv4(&data, 254).is_err());
        data[6] = 0x20;
        assert!(decode_ipv4(&data, 253).is_err());
        data[6] = 0x40;
        assert!(decode_ipv4(&data, 253).is_ok());
        data.pop();
        assert!(decode_ipv4(&data, 253).is_err());
    }
    #[test]
    fn hybrid_exact_sizes_fragments_and_mixed_bundle_rejection() {
        let suite = Suite::Hybrid;
        for (shape, size, tail) in [
            (Flight::Init, 1321, 121),
            (Flight::Server, 4509, 109),
            (Flight::Auth, 3373, 173),
        ] {
            assert_eq!(shape.size_for_suite(suite), size);
            let value = vec![17; size];
            let packets = flight_for_suite(INIT, &[2; 16], &[], &value, suite);
            assert_eq!(packets.last().unwrap().len(), HEADER + 1 + tail);
            let mut collector = Collector::with_suite(shape, suite);
            for packet in &packets {
                assert!(parse(packet).is_err());
                let fragment = parse_for_suite(packet, suite).unwrap().2;
                let _ = collector.add(fragment).unwrap();
                let mut bad = fragment.to_vec();
                bad.push(0);
                assert!(collector.add(&bad).is_err());
            }
            assert_eq!(collector.buffer, value);
        }
        let sid = [3; 16];
        let first = packet_for_suite(
            RECORD,
            &sid,
            &[&0u64.to_be_bytes()[..], &[0; 16]].concat(),
            suite,
        );
        let second = packet_for_suite(
            RECORD,
            &sid,
            &[&1u64.to_be_bytes()[..], &[0; 16]].concat(),
            suite,
        );
        let bundled = bundle_for_suite(&sid, &first, &second, suite);
        assert!(
            bundle_members_for_suite(&sid, parse_for_suite(&bundled, suite).unwrap().2, suite)
                .is_ok()
        );
        let mut legacy = second.clone();
        legacy[5] = 1;
        let mixed = bundle_for_suite(&sid, &first, &legacy, suite);
        assert!(bundle_members_for_suite(&sid, &mixed[HEADER..], suite).is_err());
    }
}
