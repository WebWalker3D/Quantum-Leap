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
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    time::{Duration, Instant},
};

fn usable(ip: Ipv4Addr) -> bool {
    (1..224).contains(&ip.octets()[0])
}

pub fn decode_ipv4(packet: &[u8], protocol: u8) -> io::Result<(SocketAddrV4, &[u8])> {
    decode_ipv4_for_suite(packet, protocol, wire::Suite::Legacy)
}

fn decode_ipv4_for_suite(
    packet: &[u8],
    protocol: u8,
    suite: wire::Suite,
) -> io::Result<(SocketAddrV4, &[u8])> {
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
    wire::parse_for_suite(body, suite)?;
    let ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    if !usable(ip) {
        return Err(invalid("unusable IPv4 source"));
    }
    Ok((SocketAddrV4::new(ip, 0), body))
}

pub(crate) trait DatagramIo {
    fn suite(&self) -> wire::Suite {
        wire::Suite::Legacy
    }
    fn send(&self, addr: SocketAddr, data: &[u8], end: Instant) -> io::Result<()>;
    fn read(&self, end: Instant) -> io::Result<(SocketAddr, Vec<u8>)>;
    fn poll_read(&self, _hard_end: Instant) -> io::Result<Option<(SocketAddr, Vec<u8>)>> {
        Ok(None)
    }
    fn read_until(&self, wake: Instant, hard_end: Instant) -> io::Result<(SocketAddr, Vec<u8>)> {
        let datagram = self.read(wake.min(hard_end))?;
        remaining(hard_end)?;
        Ok(datagram)
    }
    /// A persistent owner's application tick is a wake, not session expiry.
    /// Once read, a datagram remains owned even if the tick has just elapsed.
    fn read_session(&self, wake: Instant) -> io::Result<(SocketAddr, Vec<u8>)> {
        self.read(wake)
    }
    fn poll_session(&self, wake: Instant) -> io::Result<Option<(SocketAddr, Vec<u8>)>> {
        self.poll_read(wake)
    }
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

/// QLP endpoints use unicast, unscoped addresses in a single IP family.
pub fn usable_ip(ip: IpAddr, allow_unspecified: bool) -> bool {
    if ip.is_unspecified() {
        return allow_unspecified;
    }
    match ip {
        IpAddr::V4(v4) => usable(v4),
        IpAddr::V6(v6) => {
            !v6.is_multicast() && !v6.is_unicast_link_local() && v6.to_ipv4_mapped().is_none()
        }
    }
}

fn usable_address(addr: SocketAddr, allow_unspecified: bool) -> bool {
    !matches!(addr, SocketAddr::V6(v6) if v6.flowinfo() != 0 || v6.scope_id() != 0)
        && usable_ip(addr.ip(), allow_unspecified)
}

#[cfg(test)]
fn decode_datagram(
    data: &[u8],
    addr: SocketAddr,
    ipv6: bool,
    protocol: Option<u8>,
) -> Option<(SocketAddr, Vec<u8>)> {
    decode_datagram_for_suite(data, addr, ipv6, protocol, wire::Suite::Legacy)
}
fn decode_datagram_for_suite(
    data: &[u8],
    addr: SocketAddr,
    ipv6: bool,
    protocol: Option<u8>,
    suite: wire::Suite,
) -> Option<(SocketAddr, Vec<u8>)> {
    if addr.is_ipv6() != ipv6 {
        return None;
    }
    if let (false, Some(p)) = (ipv6, protocol) {
        return decode_ipv4_for_suite(data, p, suite)
            .ok()
            .map(|(source, payload)| (source.into(), payload.to_vec()));
    }
    if !usable_address(addr, false) || (addr.port() == 0) != protocol.is_some() {
        return None;
    }
    wire::parse_for_suite(data, suite).ok()?;
    Some((addr, data.to_vec()))
}

pub struct Carrier {
    socket: UdpSocket,
    suite: wire::Suite,
    protocol: Option<u8>,
    ipv6: bool,
}

pub(crate) fn remaining(end: Instant) -> io::Result<Duration> {
    remaining_at(end, Instant::now())
}

pub(crate) fn remaining_at(end: Instant, now: Instant) -> io::Result<Duration> {
    end.checked_duration_since(now)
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

/// Requested kernel datagram queue depth per direction. One 1 KB record costs
/// about 2.3 KB of socket accounting, so the common 208 KiB default holds fewer
/// records than one 256 KiB stream window and bursts become false loss. The
/// kernel caps this at net.core.{r,w}mem_max; raise those for full effect.
pub const SOCKET_BUFFER: usize = 4 << 20;

/// Best effort: grow, never shrink, and never fail the bind over buffer policy.
fn grow_buffers(socket: &Socket) {
    if socket
        .recv_buffer_size()
        .is_ok_and(|size| size < SOCKET_BUFFER)
    {
        let _ = socket.set_recv_buffer_size(SOCKET_BUFFER);
    }
    if socket
        .send_buffer_size()
        .is_ok_and(|size| size < SOCKET_BUFFER)
    {
        let _ = socket.set_send_buffer_size(SOCKET_BUFFER);
    }
}

impl Carrier {
    pub fn bind(address: impl Into<SocketAddr>, protocol: Option<u8>) -> io::Result<Self> {
        Self::bind_with_suite(address, protocol, wire::Suite::Legacy)
    }

    /// Bind one complete suite before network use. No network packet can change it.
    pub fn bind_with_suite(
        address: impl Into<SocketAddr>,
        protocol: Option<u8>,
        suite: wire::Suite,
    ) -> io::Result<Self> {
        let address = address.into();
        if !usable_address(address, true) {
            return Err(invalid("unusable local IP address"));
        }
        let ipv6 = address.is_ipv6();
        let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
        let socket = match protocol {
            None => Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?,
            Some(p @ (253 | 254)) if address.port() == 0 => {
                if !cfg!(target_os = "linux") {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "raw IP requires Linux",
                    ));
                }
                Socket::new(domain, Type::RAW, Some(Protocol::from(i32::from(p)))).map_err(|e| {
                    if e.kind() == io::ErrorKind::PermissionDenied {
                        io::Error::new(
                            e.kind(),
                            "raw IP requires CAP_NET_RAW or equivalent privileges",
                        )
                    } else {
                        e
                    }
                })?
            }
            _ => return Err(invalid("raw IP requires protocol 253 or 254 and port zero")),
        };
        // Linux RAWv6 is intrinsically IPv6-only and has its protocol bound
        // at creation. IPV6_V6ONLY is the pre-bind control for UDP6 sockets.
        if ipv6 && protocol.is_none() {
            socket.set_only_v6(true)?;
        }
        #[cfg(target_os = "linux")]
        {
            use rustix::net::sockopt::*;
            if ipv6 {
                set_ipv6_mtu_discover(&socket, Ipv6PathMtuDiscovery::DO)?;
            } else {
                set_ip_mtu_discover(&socket, Ipv4PathMtuDiscovery::DO)?;
            }
        }
        grow_buffers(&socket);
        socket.bind(&address.into())?;
        Ok(Self {
            socket: socket.into(),
            suite,
            protocol,
            ipv6,
        })
    }

    pub fn suite(&self) -> wire::Suite {
        self.suite
    }

    pub(crate) fn id(&self) -> u8 {
        let v4_id = match self.protocol {
            None => 1,
            Some(253) => 2,
            Some(254) => 3,
            _ => unreachable!(),
        };
        v4_id + if self.ipv6 { 3 } else { 0 }
    }
    pub(crate) fn check_peer(&self, addr: SocketAddr) -> io::Result<()> {
        if addr.is_ipv6() != self.ipv6
            || !usable_address(addr, false)
            || (addr.port() == 0) != self.protocol.is_some()
        {
            return Err(invalid("unusable peer endpoint"));
        }
        Ok(())
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        let mut addr = self.socket.local_addr()?;
        if self.protocol.is_some() {
            addr.set_port(0);
        }
        Ok(addr)
    }
    fn read_now(&self, wake: Instant, hard: bool) -> io::Result<Option<(SocketAddr, Vec<u8>)>> {
        remaining(wake)?;
        let mut buf = [0u8; wire::MAX + 60 + 1];
        self.socket.set_nonblocking(true)?;
        let received = self.socket.recv_from(&mut buf);
        self.socket.set_nonblocking(false)?;
        if hard {
            remaining(wake)?;
        }
        match received {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
            Ok((n, addr)) => Ok(decode_datagram_for_suite(
                &buf[..n],
                addr,
                self.ipv6,
                self.protocol,
                self.suite,
            )),
        }
    }
}

impl DatagramIo for Carrier {
    fn suite(&self) -> wire::Suite {
        self.suite
    }
    fn send(&self, addr: SocketAddr, data: &[u8], end: Instant) -> io::Result<()> {
        self.check_peer(addr)?;
        if data.len() > wire::MAX {
            return Err(invalid("invalid datagram or endpoint"));
        }
        self.socket.set_write_timeout(Some(remaining(end)?))?;
        check_write(self.socket.send_to(data, addr), data.len())
    }

    fn read(&self, end: Instant) -> io::Result<(SocketAddr, Vec<u8>)> {
        self.read_until(end, end)
    }

    fn poll_read(&self, hard_end: Instant) -> io::Result<Option<(SocketAddr, Vec<u8>)>> {
        self.read_now(hard_end, true)
    }
    fn poll_session(&self, wake: Instant) -> io::Result<Option<(SocketAddr, Vec<u8>)>> {
        self.read_now(wake, false)
    }
    fn read_session(&self, wake: Instant) -> io::Result<(SocketAddr, Vec<u8>)> {
        read_datagram_mode_for_suite(
            self.ipv6,
            self.protocol,
            self.suite,
            wake,
            None,
            Instant::now,
            |buf, wait| {
                self.socket.set_read_timeout(Some(wait))?;
                self.socket.recv_from(buf)
            },
        )
    }

    fn read_until(&self, wake: Instant, hard_end: Instant) -> io::Result<(SocketAddr, Vec<u8>)> {
        read_datagram_mode_for_suite(
            self.ipv6,
            self.protocol,
            self.suite,
            wake,
            Some(hard_end),
            Instant::now,
            |buf, wait| {
                self.socket.set_read_timeout(Some(wait))?;
                self.socket.recv_from(buf)
            },
        )
    }
}

#[cfg(test)]
fn read_datagram(
    ipv6: bool,
    protocol: Option<u8>,
    wake: Instant,
    hard_end: Instant,
    clock: impl Fn() -> Instant,
    recv: impl FnMut(&mut [u8], Duration) -> io::Result<(usize, SocketAddr)>,
) -> io::Result<(SocketAddr, Vec<u8>)> {
    read_datagram_mode(ipv6, protocol, wake, Some(hard_end), clock, recv)
}
#[cfg(test)]
fn read_datagram_mode(
    ipv6: bool,
    protocol: Option<u8>,
    wake: Instant,
    hard_end: Option<Instant>,
    clock: impl Fn() -> Instant,
    recv: impl FnMut(&mut [u8], Duration) -> io::Result<(usize, SocketAddr)>,
) -> io::Result<(SocketAddr, Vec<u8>)> {
    read_datagram_mode_for_suite(
        ipv6,
        protocol,
        wire::Suite::Legacy,
        wake,
        hard_end,
        clock,
        recv,
    )
}
fn read_datagram_mode_for_suite(
    ipv6: bool,
    protocol: Option<u8>,
    suite: wire::Suite,
    wake: Instant,
    hard_end: Option<Instant>,
    clock: impl Fn() -> Instant,
    mut recv: impl FnMut(&mut [u8], Duration) -> io::Result<(usize, SocketAddr)>,
) -> io::Result<(SocketAddr, Vec<u8>)> {
    // An extra byte rejects kernel-truncated oversized datagrams.
    let mut buf = [0u8; wire::MAX + 60 + 1];
    loop {
        let (n, addr) = match recv(
            &mut buf,
            remaining_at(hard_end.map_or(wake, |hard| wake.min(hard)), clock())?,
        ) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => result.map_err(socket_timeout)?,
        };
        if let Some(hard_end) = hard_end {
            remaining_at(hard_end, clock())?;
        }
        if let Some(packet) = decode_datagram_for_suite(&buf[..n], addr, ipv6, protocol, suite) {
            return Ok(packet);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn persistent_poll_keeps_a_packet_acquired_across_its_soft_tick() {
        use std::cell::Cell;
        let start = Instant::now();
        let wake = start + Duration::from_millis(1);
        let address = "127.0.0.1:3456".parse().unwrap();
        let packet = wire::packet(wire::RECORD, &[3; 16], &[0; 24]);
        for hard in [None, Some(wake)] {
            for valid in [true, false] {
                let now = Cell::new(start);
                let calls = Cell::new(0);
                let result = read_datagram_mode(
                    false,
                    None,
                    wake,
                    hard,
                    || now.get(),
                    |buffer, _| {
                        calls.set(calls.get() + 1);
                        buffer[..packet.len()].copy_from_slice(&packet);
                        if !valid {
                            buffer[0] ^= 1;
                        }
                        now.set(wake + Duration::from_millis(1));
                        Ok((packet.len(), address))
                    },
                );
                assert_eq!(calls.get(), 1);
                if hard.is_none() && valid {
                    assert_eq!(result.unwrap(), (address, packet.clone()));
                } else {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
                }
            }
        }
    }
    #[test]
    fn ipv6_endpoint_and_payload_validation() {
        use std::net::{Ipv6Addr, SocketAddrV6};
        let carrier = Carrier::bind("[::1]:0".parse::<SocketAddr>().unwrap(), None).unwrap();
        assert_eq!(carrier.id(), 4);
        let source = "[::1]:9".parse::<SocketAddr>().unwrap();
        assert!(carrier.check_peer(source).is_ok());
        for bad in [
            "[::ffff:127.0.0.1]:9",
            "[ff02::1]:9",
            "[fe80::1]:9",
            "[::]:9",
            "127.0.0.1:9",
            "[::1]:0",
        ] {
            assert!(carrier.check_peer(bad.parse().unwrap()).is_err());
        }
        for (flow, scope) in [(3, 0), (0, 3)] {
            let bad = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 9, flow, scope);
            assert!(carrier.check_peer(bad.into()).is_err());
            assert!(Carrier::bind(bad, None).is_err());
        }
        let body = wire::packet(wire::PROBE, &[1; 16], &[0; 40]);
        let raw: SocketAddr = "[::1]:0".parse().unwrap();
        assert_eq!(
            decode_datagram(&body, raw, true, Some(253)),
            Some((raw, body.clone()))
        );
        assert!(decode_datagram(&body, source, true, Some(253)).is_none());
        assert!(decode_datagram(&body, raw, true, None).is_none());
    }

    #[cfg(target_os = "linux")]
    fn check_df(protocol: Option<u8>) {
        use rustix::net::sockopt::*;
        for local in ["127.0.0.1:0", "[::1]:0"] {
            let carrier = Carrier::bind(local.parse::<SocketAddr>().unwrap(), protocol).unwrap();
            if carrier.ipv6 {
                assert_eq!(
                    ipv6_mtu_discover(&carrier.socket).unwrap(),
                    Ipv6PathMtuDiscovery::DO
                );
                if protocol.is_none() {
                    assert!(socket2::SockRef::from(&carrier.socket).only_v6().unwrap());
                }
            } else {
                assert_eq!(
                    ip_mtu_discover(&carrier.socket).unwrap(),
                    Ipv4PathMtuDiscovery::DO
                );
            }
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn udp_fragmentation_policy() {
        check_df(None);
    }

    #[test]
    #[cfg(target_os = "linux")]
    #[ignore = "requires CAP_NET_RAW"]
    fn raw_fragmentation_policy() {
        for protocol in [253, 254] {
            check_df(Some(protocol));
        }
    }

    #[test]
    fn canonical_ipv6_cookie() {
        let address = "[2001:db8::21]:49999".parse().unwrap();
        let key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let sid = std::array::from_fn(|i| i as u8);
        let proof = crate::transport::cookie(&key, 4, &sid, address, 1800000000);
        assert_eq!(
            &proof[8..],
            &[
                0x20, 0x45, 0x45, 0xc3, 0xfb, 0x7d, 0xab, 0xef, 0x8b, 0xb3, 0x87, 0xfb, 0x64, 0x23,
                0x34, 0xe7, 0xf3, 0x9a, 0x6b, 0x0e, 0x8a, 0x34, 0xe1, 0x87, 0x60, 0xdb, 0x4a, 0xee,
                0x3d, 0x96, 0x2b, 0xc3
            ]
        );
    }

    #[test]
    fn already_read_datagrams_survive_soft_wakes_but_not_hard_expiry() {
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3456);
        let frame = wire::packet(wire::RECORD, &[3; 16], &[0; 24]);
        for raw in [false, true] {
            for (valid, expired) in [(true, false), (false, false), (true, true)] {
                let mut payload = frame.clone();
                if !valid {
                    payload[0] ^= 1;
                }
                if raw {
                    let mut header = vec![0; 20];
                    header[0] = 0x45;
                    header[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
                    header[9] = 253;
                    header[12..16].copy_from_slice(&addr.ip().octets());
                    header.extend_from_slice(&payload);
                    payload = header;
                }
                let now = std::cell::Cell::new(Instant::now());
                let wake = now.get() + Duration::from_millis(8);
                let end = if expired {
                    wake
                } else {
                    wake + Duration::from_secs(4)
                };
                let mut calls = 0;
                let result = read_datagram(
                    false,
                    raw.then_some(253),
                    wake,
                    end,
                    || now.get(),
                    |buf, _| {
                        calls += 1;
                        now.set(wake + Duration::from_micros(100));
                        buf[..payload.len()].copy_from_slice(&payload);
                        Ok((payload.len(), addr.into()))
                    },
                );
                assert_eq!(calls, 1);
                if valid && !expired {
                    assert_eq!(result.unwrap().1, frame);
                } else {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
                }
            }
        }
    }

    #[test]
    fn unusable_udp_source_and_os_write_timeout() {
        let frame = wire::packet(wire::PROBE, &[3; 16], &[0; 40]);
        for ip in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::new(0, 1, 2, 3),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::BROADCAST,
        ] {
            assert!(!usable(ip));
            assert_eq!(
                decode_datagram(&frame, SocketAddrV4::new(ip, 1234).into(), false, None),
                None
            );
        }
        for ip in [
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(10, 1, 2, 3),
            Ipv4Addr::new(192, 0, 2, 1),
        ] {
            assert!(usable(ip));
        }
        let zero = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        assert_eq!(decode_datagram(&frame, zero.into(), false, None), None);
        let routable = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 44000);
        assert_eq!(
            decode_datagram(&frame, routable.into(), false, None),
            Some((routable.into(), frame))
        );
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
