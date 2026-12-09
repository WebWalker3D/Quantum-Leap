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

pub const MAX_MESSAGE: usize = 8 * 1024 * 1024;
pub const ESTABLISHED: u8 = 1;
pub const DATA: u8 = 2;
pub const ACK: u8 = 3;
pub const RECEIPT: u8 = 4;
pub const CLOSE: u8 = 5;

pub(crate) const WINDOW: usize = u16::BITS as usize;

pub(crate) fn chunks(total: usize) -> usize {
    total.div_ceil(PIECE).max(1)
}

#[derive(Default)]
pub struct Message {
    id: Option<[u8; 16]>,
    bytes: Vec<u8>,
    base: usize,
    mask: u16,
}

impl Message {
    /// Save one authenticated DATA record. The first valid record selects chunk zero.
    pub fn append(&mut self, sequence: u64, plain: &[u8]) -> io::Result<bool> {
        if plain.len() < 25 || plain[0] != DATA {
            return Err(invalid("invalid DATA"));
        }
        let id: [u8; 16] = plain[1..17].try_into().unwrap();
        let start = u32::from_be_bytes(plain[17..21].try_into().unwrap()) as usize;
        let total = u32::from_be_bytes(plain[21..25].try_into().unwrap()) as usize;
        let part = &plain[25..];
        let index = start / PIECE;
        if total > MAX_MESSAGE
            || !start.is_multiple_of(PIECE)
            || index >= chunks(total)
            || sequence != index as u64
            || part.len() != PIECE.min(total - start)
            || index < self.base
            || index >= self.base + WINDOW
            || self.mask & (1 << (index - self.base)) != 0
            || self
                .id
                .map_or(index != 0, |known| known != id || self.bytes.len() != total)
        {
            return Err(invalid("invalid DATA extent, sequence, window or identity"));
        }
        if self.id.is_none() {
            self.id = Some(id);
            self.bytes.resize(total, 0);
        }
        self.bytes[start..start + part.len()].copy_from_slice(part);
        self.mask |= 1 << (index - self.base);
        while self.mask & 1 != 0 {
            self.base += 1;
            self.mask >>= 1;
        }
        Ok(self.base == chunks(total))
    }

    pub(crate) fn id(&self) -> &[u8; 16] {
        self.id.as_ref().expect("message selected")
    }
    pub(crate) fn ack(&self) -> Vec<u8> {
        [
            &[ACK],
            self.id().as_slice(),
            &(self.base as u32).to_be_bytes(),
            &self.mask.to_be_bytes(),
        ]
        .concat()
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
        assert_eq!(chunks(MAX_MESSAGE), 7627);
        assert_eq!(data(7626).len(), 25 + 8);
        assert!(m.append(1, &data(1)).is_err());
        assert!(m.append(1, &data(0)).is_err());
        assert!(m.bytes().is_empty());
        assert!(!m.append(0, &data(0)).unwrap());
        assert!(m.append(17, &data(17)).is_err());
        assert!(!m.append(16, &data(16)).unwrap());
        assert_eq!(m.mask, 0x8000);
        for i in (1..16).rev() {
            assert!(!m.append(i as u64, &data(i)).unwrap());
        }
        assert_eq!(m.base, 17);
        assert_eq!(m.mask, 0);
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
        assert!(m.append(0, &data(1, 0, 1101, 1100)).is_ok_and(|done| !done));
        assert!(m.append(1, &data(2, 1100, 1101, 1)).is_err());
        assert!(m.append(1, &data(1, 1100, u32::MAX, 1)).is_err());
        assert!(m.append(1, &data(1, 1100, 1101, 0)).is_err());
        assert!(m.append(1, &data(1, 1099, 1101, 2)).is_err());
        assert!(m.append(1, &[ESTABLISHED]).is_err());
        assert!(m.append(1, &data(1, 1100, 1101, 1)).unwrap());
        assert_eq!(m.bytes().len(), 1101);
        assert!(m.append(1, &data(1, 1101, 1101, 0)).is_err());
    }
}
