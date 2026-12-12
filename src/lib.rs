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

#![forbid(unsafe_code)]

mod admission;
pub mod carrier;
pub mod crypto;
pub mod file_transfer;
pub mod file_v6;
pub mod file_v7;
pub mod files;
pub mod message;
pub mod object;
pub mod qldns;
pub mod session;
pub mod shard;
pub mod transfer_policy;
pub mod transport;
pub mod wire;

use std::io;

pub(crate) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(crate) fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut value = [0u8; N];
    getrandom::fill(&mut value).map_err(io::Error::other)?;
    Ok(value)
}
