use crate::invalid;
use std::io;

pub const MAX: usize = 1200;
pub const HEADER: usize = 23;
pub const PIECE: usize = 1100;
pub const CLIENT_SIZE: usize = 4661;
pub const SERVER_SIZE: usize = 4477;
pub type Sid = [u8; 16];
pub const PROBE: u8 = 1;
pub const RETRY: u8 = 2;
pub const CLIENT: u8 = 3;
pub const SERVER: u8 = 4;
pub const FINISH: u8 = 5;
pub const RECORD: u8 = 6;

pub(crate) fn header(kind: u8, sid: &Sid) -> [u8; HEADER] {
    let mut h = [0; HEADER];
    h[..6].copy_from_slice(b"QLP1\x01\x01");
    h[6] = kind;
    h[7..].copy_from_slice(sid);
    h
}

pub(crate) fn packet(kind: u8, sid: &Sid, body: &[u8]) -> Vec<u8> {
    [header(kind, sid).as_slice(), body].concat()
}

pub fn parse(data: &[u8]) -> io::Result<(u8, Sid, &[u8])> {
    if !(HEADER..=MAX).contains(&data.len())
        || &data[..6] != b"QLP1\x01\x01"
        || !(PROBE..=RECORD).contains(&data[6])
    {
        return Err(invalid("unknown or oversized QLP1 packet"));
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

pub struct Collector {
    size: usize,
    pieces: [Option<Vec<u8>>; 5],
}

impl Collector {
    pub fn new(client: bool) -> Self {
        Self {
            size: if client { CLIENT_SIZE } else { SERVER_SIZE },
            pieces: Default::default(),
        }
    }

    pub fn add(&mut self, fragment: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let (&index, part) = fragment
            .split_first()
            .ok_or_else(|| invalid("missing index"))?;
        let index = usize::from(index);
        let slot = self
            .pieces
            .get_mut(index)
            .ok_or_else(|| invalid("bad fragment index"))?;
        if part.len() != PIECE.min(self.size - index * PIECE) {
            return Err(invalid("bad fragment length"));
        }
        if let Some(previous) = slot {
            if previous != part {
                return Err(invalid("conflicting fragments"));
            }
        } else {
            *slot = Some(part.to_owned());
        }
        if self.pieces.iter().all(Option::is_some) {
            return Ok(Some(
                self.pieces.iter().flatten().flatten().copied().collect(),
            ));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{carrier::decode_ipv4, message::Message};
    #[test]
    fn fragments_exact_lengths_reordered_and_conflicting() {
        let sid = [0; 16];
        let data = vec![5; CLIENT_SIZE];
        let mut packets = flight(CLIENT, &sid, &[], &data);
        assert_eq!(packets.len(), 5);
        packets.reverse();
        let mut c = Collector::new(true);
        for (i, packet) in packets.iter().enumerate() {
            let (kind, cid, body) = parse(packet).unwrap();
            assert_eq!((kind, cid), (CLIENT, sid));
            let result = c.add(body).unwrap();
            if i == 4 {
                assert_eq!(result.unwrap(), data);
            } else {
                assert!(result.is_none());
            }
        }
        let mut fragment = packets[0][HEADER..].to_vec();
        fragment[1] ^= 1;
        assert!(c.add(&fragment).is_err());
        assert!(c.add(&fragment[..2]).is_err());
        assert!(c.add(&[255]).is_err());
        assert!(parse(&packet(RECORD, &sid, &[0; MAX])).is_err());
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
            let _ = Collector::new(true).add(&data);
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
