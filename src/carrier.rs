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

use crate::{invalid, wire};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    time::{Duration, Instant},
};

fn usable(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && ip.octets()[0] < 224
}

pub fn decode_ipv4(packet: &[u8], protocol: u8) -> io::Result<(SocketAddrV4, &[u8])> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return Err(invalid("invalid IPv4 header"));
    }
    let header = usize::from(packet[0] & 15) * 4;
    let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let flags = u16::from_be_bytes([packet[6], packet[7]]);
    if header < 20
        || header > total
        || total != packet.len()
        || packet[9] != protocol
        || flags & 0xbfff != 0
    {
        return Err(invalid("invalid IPv4 length, protocol or fragmentation"));
    }
    let body = &packet[header..];
    wire::parse(body)?;
    let ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    if !usable(ip) {
        return Err(invalid("unusable IPv4 source"));
    }
    Ok((SocketAddrV4::new(ip, 0), body))
}

pub(crate) trait DatagramIo {
    fn send(&self, addr: SocketAddrV4, data: &[u8], end: Instant) -> io::Result<()>;
    fn read(&self, end: Instant) -> io::Result<(SocketAddrV4, Vec<u8>)>;
}

fn socket_timeout(e: io::Error) -> io::Error {
    if e.kind() == io::ErrorKind::WouldBlock {
        io::Error::new(io::ErrorKind::TimedOut, "socket operation timed out")
    } else {
        e
    }
}

fn check_write(result: io::Result<usize>, expected: usize) -> io::Result<()> {
    if result.map_err(socket_timeout)? != expected {
        return Err(io::Error::other("short datagram send"));
    }
    Ok(())
}

fn udp_source(addr: SocketAddr) -> Option<SocketAddrV4> {
    match addr {
        SocketAddr::V4(v4) if v4.port() != 0 && usable(*v4.ip()) => Some(v4),
        _ => None,
    }
}

pub struct Carrier {
    socket: UdpSocket,
    protocol: Option<u8>,
}

pub(crate) fn remaining(end: Instant) -> io::Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "Quantum Leap deadline expired"))
}

pub fn deadline(seconds: f64) -> io::Result<Instant> {
    let d = Duration::try_from_secs_f64(seconds)
        .map_err(|_| invalid("timeout must be positive and finite"))?;
    if d.is_zero() {
        return Err(invalid("timeout must be positive and finite"));
    }
    Instant::now()
        .checked_add(d)
        .ok_or_else(|| invalid("timeout exceeds supported range"))
}

impl Carrier {
    pub fn bind(address: SocketAddrV4, protocol: Option<u8>) -> io::Result<Self> {
        if !address.ip().is_unspecified() && !usable(*address.ip()) {
            return Err(invalid("unusable local IPv4 address"));
        }
        let socket = match protocol {
            None => UdpSocket::bind(address)?,
            Some(p @ (253 | 254)) if address.port() == 0 => {
                let s = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(i32::from(p))))
                    .map_err(|e| {
                        if e.kind() == io::ErrorKind::PermissionDenied {
                            io::Error::new(
                                e.kind(),
                                "raw IPv4 requires CAP_NET_RAW or equivalent privileges",
                            )
                        } else {
                            e
                        }
                    })?;
                s.bind(&SocketAddr::V4(address).into())?;
                UdpSocket::from(s)
            }
            _ => {
                return Err(invalid(
                    "raw IPv4 requires protocol 253 or 254 and port zero",
                ));
            }
        };
        Ok(Self { socket, protocol })
    }

    pub(crate) fn id(&self) -> u8 {
        match self.protocol {
            None => 1,
            Some(253) => 2,
            Some(254) => 3,
            _ => unreachable!(),
        }
    }
    pub(crate) fn check_peer(&self, addr: SocketAddrV4) -> io::Result<()> {
        if !usable(*addr.ip()) || (addr.port() == 0) != self.protocol.is_some() {
            return Err(invalid("unusable peer endpoint"));
        }
        Ok(())
    }
    pub fn local_addr(&self) -> io::Result<SocketAddrV4> {
        match self.socket.local_addr()? {
            SocketAddr::V4(mut addr) => {
                if self.protocol.is_some() {
                    addr.set_port(0);
                }
                Ok(addr)
            }
            _ => Err(invalid("expected IPv4 socket")),
        }
    }
}

impl DatagramIo for Carrier {
    fn send(&self, addr: SocketAddrV4, data: &[u8], end: Instant) -> io::Result<()> {
        self.check_peer(addr)?;
        if data.len() > wire::MAX {
            return Err(invalid("invalid datagram or endpoint"));
        }
        std::thread::sleep(Duration::from_millis(1).min(remaining(end)?));
        self.socket.set_write_timeout(Some(remaining(end)?))?;
        check_write(self.socket.send_to(data, addr), data.len())
    }

    fn read(&self, end: Instant) -> io::Result<(SocketAddrV4, Vec<u8>)> {
        // An extra byte rejects kernel-truncated oversized datagrams.
        let mut buf = [0u8; wire::MAX + 60 + 1];
        loop {
            self.socket.set_read_timeout(Some(remaining(end)?))?;
            let (n, addr) = match self.socket.recv_from(&mut buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                result => result.map_err(socket_timeout)?,
            };
            remaining(end)?;
            let data = &buf[..n];
            if let Some(p) = self.protocol {
                if let Ok((addr, body)) = decode_ipv4(data, p) {
                    return Ok((addr, body.to_owned()));
                }
            } else if let Some(v4) = udp_source(addr)
                && wire::parse(data).is_ok()
            {
                return Ok((v4, data.to_owned()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unusable_udp_source_and_os_write_timeout() {
        let zero = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        assert_eq!(udp_source(zero.into()), None);
        let routable = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 44000);
        assert_eq!(udp_source(routable.into()), Some(routable));
        assert_eq!(
            check_write(Err(io::ErrorKind::WouldBlock.into()), 63)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            check_write(Err(io::ErrorKind::HostUnreachable.into()), 63)
                .unwrap_err()
                .kind(),
            io::ErrorKind::HostUnreachable
        );
        assert!(check_write(Ok(62), 63).is_err());
    }
}
