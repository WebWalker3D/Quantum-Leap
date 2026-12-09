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
pub const PIECE: usize = 1100;
pub const CLIENT_SIZE: usize = 1257;
pub const AUTH_SIZE: usize = 3373;
pub const SERVER_SIZE: usize = 4477;
pub type Sid = [u8; 16];
pub const PROBE: u8 = 1;
pub const RETRY: u8 = 2;
pub const INIT: u8 = 3;
pub const SERVER: u8 = 4;
pub const AUTH: u8 = 5;
pub const RECORD: u8 = 6;

pub(crate) fn header(kind: u8, sid: &Sid) -> [u8; HEADER] {
    let mut h = [0; HEADER];
    h[..6].copy_from_slice(b"QLP2\x02\x01");
    h[6] = kind;
    h[7..].copy_from_slice(sid);
    h
}

pub(crate) fn packet(kind: u8, sid: &Sid, body: &[u8]) -> Vec<u8> {
    [header(kind, sid).as_slice(), body].concat()
}

pub fn parse(data: &[u8]) -> io::Result<(u8, Sid, &[u8])> {
    if !(HEADER..=MAX).contains(&data.len())
        || &data[..6] != b"QLP2\x02\x01"
        || !(PROBE..=RECORD).contains(&data[6])
    {
        return Err(invalid("unknown or oversized QLP2 packet"));
    }
    Ok((
        data[6],
        data[7..HEADER].try_into().unwrap(),
        &data[HEADER..],
    ))
}

pub(crate) fn flight(kind: u8, sid: &Sid, prefix: &[u8], hello: &[u8]) -> Vec<Vec<u8>> {
    hello
        .chunks(PIECE)
        .enumerate()
        .map(|(i, part)| packet(kind, sid, &[prefix, &[i as u8], part].concat()))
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
        match self {
            Self::Init => CLIENT_SIZE,
            Self::Server => SERVER_SIZE,
            Self::Auth => AUTH_SIZE,
        }
    }
    pub fn fragment(self, fragment: &[u8]) -> io::Result<(usize, &[u8])> {
        let (&index, part) = fragment
            .split_first()
            .ok_or_else(|| invalid("missing fragment index"))?;
        let start = usize::from(index) * PIECE;
        if start >= self.size() || part.len() != PIECE.min(self.size() - start) {
            return Err(invalid("noncanonical fragment"));
        }
        Ok((start, part))
    }
    pub(crate) fn matches(self, flight: &[u8], fragment: &[u8]) -> bool {
        self.fragment(fragment)
            .is_ok_and(|(start, part)| flight.get(start..start + part.len()) == Some(part))
    }
}

pub struct Collector {
    flight: Flight,
    buffer: Vec<u8>,
    mask: u8,
}

impl Collector {
    pub fn new(flight: Flight) -> Self {
        Self {
            flight,
            buffer: vec![0; flight.size()],
            mask: 0,
        }
    }

    pub fn add(&mut self, fragment: &[u8]) -> io::Result<Option<&[u8]>> {
        let (start, part) = self.flight.fragment(fragment)?;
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
    use crate::{carrier::decode_ipv4, message::Message};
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
            let _ = Message::default().append(&data);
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
}
