# SPDX-License-Identifier: CPAL-1.0
#
# The contents of this file are subject to the Common Public Attribution License Version 1.0
# (the “License”); you may not use this file except in compliance with the License. You may
# obtain a copy of the License at https://opensource.org/license/CPAL-1.0. The License is
# based on the Mozilla Public License Version 1.1 but Sections 14 and 15 have been added to
# cover use of software over a computer network and provide for limited attribution for the
# Original Developer. In addition, Exhibit A has been modified to be consistent with Exhibit
# B.
# Software distributed under the License is distributed on an “AS IS” basis, WITHOUT WARRANTY
# OF ANY KIND, either express or implied. See the License for the specific language governing
# rights and limitations under the License.
# The Original Code is Quantum Leap.
# The Original Developer is the Initial Developer.
# The Initial Developer of the Original Code is Blaine Bouvier. All portions of the code
# written by Blaine Bouvier are Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.
# Contributor: none designated in this notice.

"""IPv4 and IPv6 carriers for QLP5."""
import errno
import ipaddress
import socket
import time
import sys

from . import wire

RAW_IP_PROTOCOLS = (253, 254)
MIN_IP_HEADER = 20
MAX_IP_HEADER = 60


def _check_family(family):
    if family not in (socket.AF_INET, socket.AF_INET6):
        raise ValueError("expected an IPv4 or IPv6 family")


def family_for(host):
    if type(host) is not str:
        raise ValueError("expected a numeric IP address")
    return socket.AF_INET6 if ":" in host else socket.AF_INET


def ip_address(host, family, *, wildcard=False):
    _check_family(family)
    try:
        packed = socket.inet_pton(family, host)
    except (TypeError, OSError) as exc:
        raise ValueError("expected a numeric address in the selected IP family") from exc
    if family == socket.AF_INET:
        usable = 1 <= packed[0] < 224
    else:
        ip = ipaddress.IPv6Address(packed)
        usable = not (ip.is_multicast or ip.is_link_local or ip.ipv4_mapped is not None or ip.is_unspecified)
    if not usable and not (wildcard and not any(packed)):
        raise ValueError("unusable IP address")
    return socket.inet_ntop(family, packed)


def endpoint(address, family, *, raw=False, bind=False):
    if not isinstance(address, tuple) or len(address) not in (2, 4):
        raise ValueError("expected IP endpoint tuple")
    if len(address) == 4 and (family != socket.AF_INET6 or
                              any(type(v) is not int or v != 0 for v in address[2:])):
        raise ValueError("flow information and scope are unsupported")
    host, port = address[:2]
    if type(port) is not int or not (0 <= port <= 65535):
        raise ValueError("invalid endpoint port")
    if raw and port != 0:
        raise ValueError("raw IP addresses must use port zero")
    if not raw and not bind and port == 0:
        raise ValueError("UDP peers require a positive port")
    return ip_address(host, family, wildcard=bind), port


def _df_option(family):
    # Linux UAPI values; Python versions differ in which names they expose.
    if family == socket.AF_INET6:
        return socket.IPPROTO_IPV6, getattr(socket, "IPV6_MTU_DISCOVER", 23)
    return socket.IPPROTO_IP, getattr(socket, "IP_MTU_DISCOVER", 10)


def _open(family, kind, protocol):
    _check_family(family)
    sock = socket.socket(family, kind, protocol)
    try:
        # Linux RAWv6 already handles IPv6 exclusively. The kernel has bound
        # its protocol at creation, so the UDP6 pre-bind control does not apply.
        if family == socket.AF_INET6 and kind == socket.SOCK_DGRAM:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        if sys.platform.startswith("linux"):
            sock.setsockopt(*_df_option(family), 2)  # IP[V6]_PMTUDISC_DO
        return sock
    except BaseException:
        sock.close()
        raise


def udp(family=socket.AF_INET):
    return _open(family, socket.SOCK_DGRAM, socket.IPPROTO_UDP)


def raw_ip(protocol, family=socket.AF_INET, *, suite=1):
    return RawIPSocket(protocol, family, suite=suite)


def _raw_address(address, *, bind=False, family=socket.AF_INET):
    return endpoint(address, family, raw=True, bind=bind)


def _decode_ipv4(packet, protocol, suite=1):
    if len(packet) < MIN_IP_HEADER or packet[0] >> 4 != 4:
        raise ValueError("invalid IPv4 header")
    header_length = (packet[0] & 0x0F) * 4
    total_length = int.from_bytes(packet[2:4], "big")
    if not MIN_IP_HEADER <= header_length <= total_length or total_length != len(packet):
        raise ValueError("invalid IPv4 length")
    # Only the Don't Fragment flag may be set.
    if packet[9] != protocol or int.from_bytes(packet[6:8], "big") & 0xBFFF:
        raise ValueError("unexpected IPv4 protocol or fragmentation")
    payload = packet[header_length:]
    wire.parse(payload, suite)
    if not 1 <= packet[12] < 224:
        raise ValueError("unusable IPv4 source")
    return payload, (socket.inet_ntoa(packet[12:16]), 0)


class RawIPSocket:
    """Linux IPv4 or IPv6 raw socket with QLP5 payloads and port-zero endpoint tuples."""

    type = socket.SOCK_RAW

    @property
    def carrier_id(self):
        return self._protocol - 251 + (3 if self.family == socket.AF_INET6 else 0)

    def __init__(self, protocol, family=socket.AF_INET, *, suite=1):
        self.__suite = wire.validate_suite(suite)
        if not isinstance(protocol, int) or protocol not in RAW_IP_PROTOCOLS:
            raise ValueError("raw IP protocol must be 253 or 254")
        if not sys.platform.startswith("linux"):
            raise OSError("raw IP requires Linux")
        self._protocol = protocol
        self.family = family
        try:
            self._socket = _open(family, socket.SOCK_RAW, protocol)
        except PermissionError as exc:
            raise PermissionError(
                exc.errno, "raw IP requires CAP_NET_RAW or equivalent raw socket privileges"
            ) from exc

    @property
    def suite(self):
        return self.__suite

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        self._socket.close()

    def bind(self, address):
        self._socket.bind(_raw_address(address, bind=True, family=self.family))

    def getsockname(self):
        address = self._socket.getsockname()
        return _raw_address((address[0], 0, *address[2:]), bind=True, family=self.family)

    def settimeout(self, timeout):
        self._socket.settimeout(timeout)

    def gettimeout(self):
        return self._socket.gettimeout()

    def sendto(self, data, address):
        return self._socket.sendto(data, _raw_address(address, family=self.family))

    def recvfrom(self, size):
        if size < 0:
            raise ValueError("negative receive buffer size")
        timeout = self.gettimeout()
        end = time.monotonic() + timeout if timeout else None
        try:
            while True:
                if end is not None:
                    left = end - time.monotonic()
                    if left <= 0:
                        raise TimeoutError("raw IP receive timed out")
                    self.settimeout(left)
                # An extra byte lets length validation detect oversized packets.
                raw, source = self._socket.recvfrom(MAX_IP_HEADER + wire.MAX_UDP + 1)
                try:
                    if self.family == socket.AF_INET6:
                        wire.parse(raw, self.suite)
                        address = _raw_address(source, family=self.family)
                        payload = raw
                    else:
                        payload, address = _decode_ipv4(raw, self._protocol, self.suite)
                except ValueError:
                    if timeout == 0:
                        raise BlockingIOError(errno.EAGAIN, "no QLP5 packet available") from None
                    continue
                return payload[:size], address
        finally:
            if end is not None:
                self.settimeout(timeout)
