#![forbid(unsafe_code)]

mod admission;
pub mod carrier;
pub mod crypto;
pub mod files;
pub mod message;
pub mod transport;
pub mod wire;

use std::io;

pub(crate) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(crate) fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut value = [0u8; N];
    getrandom::fill(&mut value).map_err(|_| io::Error::other("OS entropy unavailable"))?;
    Ok(value)
}
