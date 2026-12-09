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

use crate::{invalid, wire::PIECE};
use std::io;

pub const MAX_MESSAGE: usize = 65 * 1024 * 1024;
pub const ESTABLISHED: u8 = 1;
pub const DATA: u8 = 2;
pub const ACK: u8 = 3;
pub const RECEIPT: u8 = 4;
pub const CLOSE: u8 = 5;
pub const FILE_RECEIPT: u8 = 6;
pub const FILE_CLOSE: u8 = 7;
pub const MAX_FILE_REQUEST: usize = 8_393_096;
pub const MAX_FILE_RESPONSE: usize = 256;

pub(crate) const WINDOW: usize = 2048;

pub(crate) fn chunks(total: usize) -> usize {
    total.div_ceil(PIECE).max(1)
}

struct Extent {
    id: [u8; 16],
    start: usize,
    total: usize,
}

pub struct Message {
    id: Option<[u8; 16]>,
    bytes: Vec<u8>,
    base: usize,
    present: [u64; WINDOW / 64],
    credit: usize,
    maximum: usize,
    last_present: usize,
}

impl Default for Message {
    fn default() -> Self {
        Self {
            id: None,
            bytes: Vec::new(),
            base: 0,
            present: [0; WINDOW / 64],
            credit: WINDOW,
            maximum: MAX_MESSAGE,
            last_present: 0,
        }
    }
}

impl Message {
    pub(crate) fn bounded(maximum: usize) -> Self {
        Self {
            maximum,
            ..Self::default()
        }
    }
    pub(crate) fn set_credit(&mut self, credit: usize) -> io::Result<()> {
        if !(1..=WINDOW).contains(&credit) {
            return Err(invalid("receiver credit outside 1..2048"));
        }
        self.credit = credit;
        Ok(())
    }
    fn has(&self, index: usize) -> bool {
        self.present[index % WINDOW / 64] & (1 << (index % 64)) != 0
    }
    fn extent(&self, sequence: u64, plain: &[u8]) -> io::Result<Extent> {
        if plain.len() < 25 || plain[0] != DATA {
            return Err(invalid("invalid DATA"));
        }
        let id: [u8; 16] = plain[1..17].try_into().unwrap();
        let start = u32::from_be_bytes(plain[17..21].try_into().unwrap()) as usize;
        let total = u32::from_be_bytes(plain[21..25].try_into().unwrap()) as usize;
        let part = &plain[25..];
        let index = start / PIECE;
        if total > self.maximum
            || !start.is_multiple_of(PIECE)
            || index >= chunks(total)
            || sequence != index as u64
            || part.len() != PIECE.min(total - start)
            || index < self.base
            || index >= self.base + self.credit
            || self.has(index)
            || self
                .id
                .map_or(index != 0, |known| known != id || self.bytes.len() != total)
        {
            return Err(invalid("invalid DATA extent, sequence, window or identity"));
        }
        Ok(Extent { id, start, total })
    }
    pub(crate) fn accepts(&self, sequence: u64, plain: &[u8]) -> bool {
        self.extent(sequence, plain).is_ok()
    }
    /// Save one authenticated DATA record. The first valid record selects chunk zero.
    pub fn append(&mut self, sequence: u64, plain: &[u8]) -> io::Result<bool> {
        let Extent { id, start, total } = self.extent(sequence, plain)?;
        let index = start / PIECE;
        let part = &plain[25..];
        if self.id.is_none() {
            self.id = Some(id);
            self.bytes.resize(total, 0);
        }
        self.bytes[start..start + part.len()].copy_from_slice(part);
        self.present[index % WINDOW / 64] |= 1 << (index % 64);
        self.last_present = self.last_present.max(index);
        while self.has(self.base) {
            self.present[self.base % WINDOW / 64] &= !(1 << (self.base % 64));
            self.base += 1;
        }
        Ok(self.base == chunks(total))
    }

    pub(crate) fn id(&self) -> &[u8; 16] {
        self.id.as_ref().expect("message selected")
    }
    pub(crate) fn ack(&self) -> Vec<u8> {
        let limit = chunks(self.bytes.len()).min(self.base + self.credit);
        let mut ack = [
            &[ACK],
            self.id().as_slice(),
            &(self.base as u32).to_be_bytes(),
            &(limit as u32).to_be_bytes(),
        ]
        .concat();
        if self.last_present >= self.base {
            // Rotate the circular bitmap a byte at a time from the first missing cell.
            for i in (self.base..=self.last_present).step_by(8) {
                let word = i % WINDOW / 64;
                let shift = i % 64;
                let mut byte = (self.present[word] >> shift) as u8;
                if shift > 56 {
                    byte |= (self.present[(word + 1) % self.present.len()] << (64 - shift)) as u8;
                }
                ack.push(byte);
            }
        }
        ack
    }
    /// Returns the contiguous authenticated prefix.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..(self.base * PIECE).min(self.bytes.len())]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn file_request_limit_precedes_allocation() {
        let mut m = Message::bounded(MAX_FILE_REQUEST);
        let plain = [
            &[DATA],
            [0; 16].as_slice(),
            &0u32.to_be_bytes(),
            &((MAX_FILE_REQUEST + 1) as u32).to_be_bytes(),
            &[0; PIECE],
        ]
        .concat();
        assert!(m.append(0, &plain).is_err());
        assert!(m.bytes.is_empty());
        assert!(m.id.is_none());
    }

    #[test]
    fn first_chunk_and_position_span_bound_reordering_at_maximum_size() {
        let data = |index: usize| {
            let offset = index * PIECE;
            [
                &[DATA],
                [9; 16].as_slice(),
                &(offset as u32).to_be_bytes(),
                &(MAX_MESSAGE as u32).to_be_bytes(),
                &vec![index as u8; PIECE.min(MAX_MESSAGE - offset)],
            ]
            .concat()
        };
        let mut m = Message::default();
        assert_eq!(chunks(MAX_MESSAGE), 170394);
        assert_eq!(data(170393).len(), 25 + 240);
        assert!(m.append(1, &data(1)).is_err());
        assert!(m.append(1, &data(0)).is_err());
        assert!(m.bytes().is_empty());
        assert!(!m.append(0, &data(0)).unwrap());
        assert!(m.append(2049, &data(2049)).is_err());
        assert!(!m.append(2048, &data(2048)).unwrap());
        assert_eq!(m.ack()[25 + 255], 0x80);
        for i in (1..2048).rev() {
            assert!(!m.append(i as u64, &data(i)).unwrap());
        }
        assert_eq!(m.base, 2049);
        assert_eq!(m.ack().len(), 25);
        for (i, chunk) in m.bytes().chunks(PIECE).enumerate() {
            assert!(chunk.iter().all(|b| *b == i as u8));
        }
    }

    #[test]
    fn inconsistent_data_never_advances_delivery() {
        let mut m = Message::default();
        let data = |id: u8, offset: u32, total: u32, count: usize| {
            [
                &[DATA],
                [id; 16].as_slice(),
                &offset.to_be_bytes(),
                &total.to_be_bytes(),
                &vec![3; count],
            ]
            .concat()
        };
        assert!(m.append(0, &data(1, 0, 401, 400)).is_ok_and(|done| !done));
        assert!(m.append(1, &data(2, 400, 401, 1)).is_err());
        assert!(m.append(1, &data(1, 400, u32::MAX, 1)).is_err());
        assert!(m.append(1, &data(1, 400, 401, 0)).is_err());
        assert!(m.append(1, &data(1, 399, 401, 2)).is_err());
        assert!(m.append(1, &[ESTABLISHED]).is_err());
        assert!(m.append(1, &data(1, 400, 401, 1)).unwrap());
        assert_eq!(m.bytes().len(), 401);
        assert!(m.append(1, &data(1, 401, 401, 0)).is_err());
    }
}
