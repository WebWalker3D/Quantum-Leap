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
use quantum_leap::wire::{
    BUNDLE, Collector, Flight, HEADER, MAX, MAX_CHILD, PIECE, RECORD, bundle_members, parse,
};

fuzz_target!(|data: &[u8]| {
    if let Ok((kind, sid, body)) = parse(data) {
        assert!((HEADER..=MAX).contains(&data.len()));
        assert_eq!(&data[..6], b"QLP5\x05\x01");
        assert_eq!(data[6], kind);
        assert_eq!(data[7..HEADER], sid);
        assert_eq!(body, &data[HEADER..]);
        if kind == BUNDLE
            && let Ok([a, b]) = bundle_members(&sid, body)
        {
            assert_eq!(a.len() + b.len() + HEADER + 5, data.len());
            for child in [a, b] {
                assert!(child.len() <= MAX_CHILD);
                let (kind, child_sid, _) = parse(child).unwrap();
                assert_eq!((kind, child_sid), (RECORD, sid));
            }
            assert!(a[HEADER..HEADER + 8] < b[HEADER..HEADER + 8]);
        }
    }
    for shape in [Flight::Init, Flight::Server, Flight::Auth] {
        let mut collector = Collector::new(shape);
        let mut model = vec![None; shape.size().div_ceil(PIECE)];
        // Length-prefixed operations allow short final pieces anywhere in the stream.
        let mut rest = data;
        while let Some((size, after)) = rest.split_at_checked(2) {
            let n = u16::from_be_bytes(size.try_into().unwrap()) as usize;
            let Some((frag, tail)) = after.split_at_checked(n) else {
                break;
            };
            rest = tail;
            let result = collector.add(frag);
            let Some((&idx, piece)) = frag.split_first() else {
                assert!(result.is_err());
                continue;
            };
            let index = usize::from(idx);
            let Some(slot) = model.get_mut(index) else {
                assert!(result.is_err());
                continue;
            };
            if piece.len() != PIECE.min(shape.size() - index * PIECE)
                || slot.is_some_and(|p| p != piece)
            {
                assert!(result.is_err());
                continue;
            }
            *slot = Some(piece);
            match result.unwrap() {
                Some(bytes) => {
                    assert!(model.iter().all(Option::is_some));
                    assert_eq!(bytes.len(), shape.size());
                    for (i, p) in bytes.chunks(PIECE).enumerate() {
                        assert_eq!(Some(p), model[i]);
                    }
                }
                None => assert!(model.iter().any(Option::is_none)),
            }
        }
    }
});
