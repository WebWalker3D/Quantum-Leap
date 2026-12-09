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

#[derive(Default)]
pub struct Message {
    id: Option<[u8; 16]>,
    total: usize,
    bytes: Vec<u8>,
}

impl Message {
    pub fn append(&mut self, plain: &[u8]) -> io::Result<bool> {
        if plain.len() < 25 || plain[0] != DATA {
            return Err(invalid("invalid DATA"));
        }
        let id: [u8; 16] = plain[1..17].try_into().unwrap();
        let start = u32::from_be_bytes(plain[17..21].try_into().unwrap()) as usize;
        let total = u32::from_be_bytes(plain[21..25].try_into().unwrap()) as usize;
        let part = &plain[25..];
        if total > MAX_MESSAGE
            || start != self.bytes.len()
            || start > total
            || part.len() != PIECE.min(total - start)
            || (total > 0 && start == total)
            || self
                .id
                .is_some_and(|previous| previous != id || self.total != total || start == total)
        {
            return Err(invalid("invalid DATA extent or message identity"));
        }
        self.id = Some(id);
        self.total = total;
        self.bytes.extend_from_slice(part);
        Ok(self.bytes.len() == total)
    }

    pub(crate) fn id(&self) -> &[u8; 16] {
        self.id.as_ref().expect("message accepted")
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        assert!(m.append(&data(1, 0, 1101, 1100)).is_ok_and(|done| !done));
        assert!(m.append(&data(2, 1100, 1101, 1)).is_err());
        assert!(m.append(&data(1, 1100, u32::MAX, 1)).is_err());
        assert!(m.append(&data(1, 1100, 1101, 0)).is_err());
        assert!(m.append(&data(1, 1099, 1101, 2)).is_err());
        assert!(m.append(&[ESTABLISHED]).is_err());
        assert!(m.append(&data(1, 1100, 1101, 1)).unwrap());
        assert_eq!(m.bytes().len(), 1101);
        assert!(m.append(&data(1, 1101, 1101, 0)).is_err());
    }
}
