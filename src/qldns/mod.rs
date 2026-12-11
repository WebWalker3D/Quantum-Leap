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

//! QLdns/1 native authoritative resolution and local application IPC.

pub mod protocol;
pub mod transport;

use std::{io, path::Path};

pub const VERSION: &str = "0.1.0";

pub fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

pub fn read_json<T: serde::de::DeserializeOwned>(path: &Path, max: usize) -> io::Result<T> {
    let bytes = crate::files::read_pin(path, max)?;
    serde_json::from_slice(&bytes).map_err(|e| invalid(format!("{}: {e}", path.display())))
}

pub fn keygen(secret: &Path, public: &Path) -> io::Result<()> {
    // Preflight both names before creating either file. write_new is no-replace.
    crate::files::preflight_output(secret)?;
    crate::files::preflight_output(public)?;
    if secret.exists() || public.exists() || secret == public {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "key output already exists or names overlap",
        ));
    }
    let seed = crate::crypto::generate_seed()?;
    let identity = crate::crypto::identity(seed.as_slice())?;
    crate::files::write_new(secret, seed.as_slice(), 0o600)?;
    crate::files::write_new(public, &crate::crypto::public_key(&identity), 0o644)
}

pub fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> io::Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(io::Error::other)?;
    bytes.push(b'\n');
    crate::files::write_new(path, &bytes, 0o644)
}

pub fn relative_to(config: &Path, value: &Path) -> std::path::PathBuf {
    if value.is_absolute() {
        value.to_owned()
    } else {
        config.parent().unwrap_or(Path::new(".")).join(value)
    }
}
