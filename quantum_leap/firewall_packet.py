# SPDX-License-Identifier: CPAL-1.0
# Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.
# Original Code: Quantum Leap. Original Developer: Blaine Bouvier.
# Licensed under the Common Public Attribution License Version 1.0.

"""Bounded IP metadata decoder used by Quantum Leap's firewall engine.

This decoder deliberately does not reassemble IP fragments, interpret IPv4
options or walk IPv6 extension chains. Those packets fail closed. Checksums
are verified before any connection state can advance. Only trusted kernel
CSUMNOTREADY metadata may waive transport checksums that hardware will finish;
that exemption never waives the IPv4 header checksum or structural checks.
"""
from dataclasses import asdict, dataclass
import ipaddress
import struct


@dataclass(frozen=True, slots=True)
class Packet:
    version: int
    protocol: str
    source: str
    destination: str
    length: int
    payload_length: int
    source_port: int | None = None
    destination_port: int | None = None
    tcp_flags: int = 0
    tcp_sequence: int = 0
    tcp_acknowledgment: int = 0
    icmp_type: int | None = None
    icmp_code: int | None = None

    def as_dict(self):
        return asdict(self)


def _checksum_valid(data):
    if len(data) & 1:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total == 0xFFFF


def _transport_checksum(raw, offset, protocol, version, offload):
    if offload:
        return
    payload = raw[offset:]
    if protocol == 17 and payload[6:8] == b"\0\0":
        if version == 4:
            return  # IPv4 UDP explicitly permits no checksum.
        raise ValueError("IPv6 UDP requires a checksum")
    if protocol == 1:
        pseudo = b""
    elif version == 4:
        pseudo = raw[12:20] + struct.pack("!BBH", 0, protocol, len(payload))
    else:
        pseudo = raw[8:40] + struct.pack("!I3xB", len(payload), protocol)
    if not _checksum_valid(pseudo + payload):
        raise ValueError("invalid transport checksum")


def parse_packet(raw, *, checksum_offload=False):
    """Parse one complete immutable IP datagram, or raise ValueError.

    Packet bytes never establish a native Quantum Leap identity, including a
    UDP payload containing a QLP5 header. Native identity is supplied only by
    the authenticated QLS6 admission path.
    """
    if type(checksum_offload) is not bool:
        raise ValueError("checksum offload must come from trusted kernel metadata")
    if type(raw) is not bytes or not 20 <= len(raw) <= 65575:
        raise ValueError("invalid IP datagram type or size")
    version = raw[0] >> 4
    if version == 4:
        ihl = (raw[0] & 15) * 4
        total = int.from_bytes(raw[2:4], "big")
        if ihl != 20:
            raise ValueError("IPv4 options and invalid header lengths are unsupported")
        if total != len(raw) or total < ihl:
            raise ValueError("IPv4 total length mismatch")
        if not _checksum_valid(raw[:20]):
            raise ValueError("invalid IPv4 header checksum")
        fragment = int.from_bytes(raw[6:8], "big")
        if fragment & 0xBFFF:
            raise ValueError("IPv4 fragments and reserved flags are unsupported")
        if not raw[8]:
            raise ValueError("expired IPv4 TTL")
        source = str(ipaddress.IPv4Address(raw[12:16]))
        destination = str(ipaddress.IPv4Address(raw[16:20]))
        protocol, offset = raw[9], 20
    elif version == 6:
        if len(raw) < 40:
            raise ValueError("truncated IPv6 header")
        payload = int.from_bytes(raw[4:6], "big")
        if not payload or payload + 40 != len(raw):
            raise ValueError("IPv6 payload length mismatch or unsupported jumbogram")
        if not raw[7]:
            raise ValueError("expired IPv6 hop limit")
        source = str(ipaddress.IPv6Address(raw[8:24]))
        destination = str(ipaddress.IPv6Address(raw[24:40]))
        protocol, offset = raw[6], 40
        if protocol in (0, 43, 44, 50, 51, 60, 135):
            raise ValueError("IPv6 extension headers and fragments are unsupported")
    else:
        raise ValueError("unsupported IP version")

    length = len(raw) - offset
    common = dict(version=version, source=source, destination=destination, length=len(raw))
    if protocol == 6:
        if length < 20:
            raise ValueError("truncated TCP header")
        sport, dport, sequence, acknowledgment, encoded_offset, flags = struct.unpack_from(
            "!HHIIBB", raw, offset)
        header = (encoded_offset >> 4) * 4
        if not 20 <= header <= length or encoded_offset & 0x0E:
            raise ValueError("invalid TCP data offset or reserved bits")
        _transport_checksum(raw, offset, protocol, version, checksum_offload)
        return Packet(protocol="tcp", source_port=sport, destination_port=dport,
                      tcp_sequence=sequence, tcp_acknowledgment=acknowledgment,
                      tcp_flags=flags | ((encoded_offset & 1) << 8),
                      payload_length=length - header, **common)
    if protocol == 17:
        if length < 8:
            raise ValueError("truncated UDP header")
        sport, dport, udp_length = struct.unpack_from("!HHH", raw, offset)
        if udp_length < 8 or udp_length != length:
            raise ValueError("UDP length mismatch")
        _transport_checksum(raw, offset, protocol, version, checksum_offload)
        return Packet(protocol="udp", source_port=sport, destination_port=dport,
                      payload_length=length - 8, **common)
    if (version, protocol) in ((4, 1), (6, 58)):
        if length < 8:
            raise ValueError("truncated ICMP header")
        _transport_checksum(raw, offset, protocol, version, checksum_offload)
        return Packet(protocol="icmp" if version == 4 else "icmpv6",
                      icmp_type=raw[offset], icmp_code=raw[offset + 1],
                      payload_length=length - 8, **common)
    raise ValueError("unsupported IP transport protocol")
