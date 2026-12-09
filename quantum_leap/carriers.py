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

"""Socket-like IPv4 carriers for the QLP3 transport."""
import errno
import socket
import time
import sys

from . import wire

RAW_IP_PROTOCOLS = (253, 254)
MIN_IP_HEADER = 20
MAX_IP_HEADER = 60


def udp():
    return socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)


def raw_ip(protocol):
    return RawIPSocket(protocol)


def _raw_address(address, *, bind=False):
    host, port = address
    if port != 0:
        raise ValueError("raw IPv4 addresses must use port zero")
    packed = socket.inet_pton(socket.AF_INET, host)
    if not 1 <= packed[0] < 224 and not (bind and packed == bytes(4)):
        raise ValueError("unusable IPv4 address")
    return host, 0


def _decode_ipv4(packet, protocol):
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
    wire.parse(payload)
    if not 1 <= packet[12] < 224:
        raise ValueError("unusable IPv4 source")
    return payload, (socket.inet_ntoa(packet[12:16]), 0)


class RawIPSocket:
    """Linux IPv4 raw socket with QLP3 payloads and port-zero endpoint tuples."""

    type = socket.SOCK_RAW

    @property
    def carrier_id(self):
        return self._protocol - 251

    def __init__(self, protocol):
        if not isinstance(protocol, int) or protocol not in RAW_IP_PROTOCOLS:
            raise ValueError("raw IPv4 protocol must be 253 or 254")
        if not sys.platform.startswith("linux"):
            raise OSError("raw IPv4 requires Linux")
        self._protocol = protocol
        try:
            self._socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, protocol)
        except PermissionError as exc:
            raise PermissionError(
                exc.errno, "raw IPv4 requires CAP_NET_RAW or equivalent raw socket privileges"
            ) from exc

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        self._socket.close()

    def bind(self, address):
        self._socket.bind(_raw_address(address, bind=True))

    def getsockname(self):
        return self._socket.getsockname()[0], 0

    def settimeout(self, timeout):
        self._socket.settimeout(timeout)

    def gettimeout(self):
        return self._socket.gettimeout()

    def sendto(self, data, address):
        return self._socket.sendto(data, _raw_address(address))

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
                        raise TimeoutError("raw IPv4 receive timed out")
                    self.settimeout(left)
                # An extra byte lets length validation detect oversized packets.
                raw, _ = self._socket.recvfrom(MAX_IP_HEADER + wire.MAX_UDP + 1)
                try:
                    payload, address = _decode_ipv4(raw, self._protocol)
                except ValueError:
                    if timeout == 0:
                        raise BlockingIOError(errno.EAGAIN, "no QLP3 packet available") from None
                    continue
                return payload[:size], address
        finally:
            if end is not None:
                self.settimeout(timeout)
