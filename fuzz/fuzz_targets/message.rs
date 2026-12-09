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

#![no_main]
use libfuzzer_sys::fuzz_target;
use quantum_leap::{
    message::{DATA, MAX_MESSAGE, Message},
    wire::PIECE,
};
use std::collections::BTreeMap;

fuzz_target!(|data: &[u8]| {
    // Exercise both canonical one-chunk forms even when the arbitrary frames below
    // contain no valid records.
    let nonempty = if data.is_empty() {
        &[1][..]
    } else {
        &data[..data.len().min(PIECE)]
    };
    for payload in [&[][..], nonempty] {
        let mut expected = Message::default();
        let size = (payload.len() as u32).to_be_bytes();
        let frame = [&[DATA][..], &[3; 16], &[0; 4], &size, payload].concat();
        assert!(expected.append(0, &frame).expect("valid one-chunk DATA"));
        assert_eq!(expected.bytes(), payload);
    }
    let mut input = data;
    let mut message = Message::default();
    let mut saved = BTreeMap::new();
    let mut done = false;
    for _ in 0..32 {
        let Some((header, rest)) = input.split_at_checked(10) else {
            break;
        };
        let seq = u64::from_be_bytes(header[..8].try_into().unwrap());
        let length = u16::from_be_bytes(header[8..].try_into().unwrap()) as usize;
        let (plain, tail) = rest.split_at(length.min(rest.len()));
        input = tail;
        let before = message.bytes().to_vec();
        match message.append(seq, plain) {
            Ok(end) => {
                assert!(!done);
                let offset = u32::from_be_bytes(plain[17..21].try_into().unwrap()) as usize;
                let total = u32::from_be_bytes(plain[21..25].try_into().unwrap()) as usize;
                assert_eq!(offset as u64, seq * PIECE as u64);
                assert!(total <= MAX_MESSAGE);
                assert!(saved.insert(seq, &plain[25..]).is_none());
                let prefix: Vec<u8> = (0..)
                    .map_while(|i| saved.get(&i))
                    .flat_map(|p| p.iter().copied())
                    .collect();
                assert_eq!(message.bytes(), prefix);
                assert_eq!(end, prefix.len() == total);
                assert!(message.append(seq, plain).is_err());
                done = end;
            }
            Err(_) => assert_eq!(message.bytes(), before),
        }
    }
});
