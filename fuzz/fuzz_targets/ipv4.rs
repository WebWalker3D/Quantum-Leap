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
use quantum_leap::{carrier::decode_ipv4, wire::parse};
fuzz_target!(|data: &[u8]| {
    for proto in [253, 254] {
        // A positive witness prevents an always-reject parser from vacuously
        // satisfying only the conditional mutation checks below.
        let mut payload = b"QLP4\x04\x01\x01".to_vec();
        payload.extend_from_slice(&[0; 56]); // SID[16] and PROBE body[40].
        let mut witness = vec![0u8; 24];
        witness[0] = 0x46; // IPv4 with four bytes of options.
        witness[9] = proto;
        witness[6] = 0x40; // DF is allowed.
        witness[12..16].copy_from_slice(&[127, 0, 0, 2]);
        witness[16..20].copy_from_slice(&[127, 0, 0, 1]);
        witness.extend_from_slice(&payload);
        let total = (witness.len() as u16).to_be_bytes();
        witness[2..4].copy_from_slice(&total);
        let (source, body) = decode_ipv4(&witness, proto).expect("positive IPv4 witness");
        assert_eq!(source.ip().octets(), [127, 0, 0, 2]);
        assert_eq!(body, payload);
        if let Ok((src, body)) = decode_ipv4(data, proto) {
            assert_eq!(src.port(), 0);
            assert_eq!(data[9], proto);
            assert_eq!(
                usize::from(u16::from_be_bytes([data[2], data[3]])),
                data.len()
            );
            assert_eq!(&data[12..16], &src.ip().octets());
            assert_eq!(body, &data[usize::from(data[0] & 15) * 4..]);
            assert!(parse(body).is_ok());
            assert!(decode_ipv4(data, proto ^ 3).is_err());
        }
    }
});
