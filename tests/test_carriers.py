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

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
import errno
import hashlib
import io
import os
from pathlib import Path
import socket
import struct
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, call, patch

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from quantum_leap import carriers, cli, transport, wire


SOURCE = "192.0.2.40"
PAYLOAD = wire.packet(wire.PROBE, bytes(16), bytes(40))


def ipv4(payload, protocol=253, options=b"", flags_and_offset=0):
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45 + len(options) // 4, 0, 20 + len(options) + len(payload), 0,
        flags_and_offset, 64, protocol, 0, socket.inet_aton(SOURCE),
        socket.inet_aton("192.0.2.41"),
    ) + options
    return header + payload


class CarrierValidationTests(unittest.TestCase):
    def test_zero_network_addresses_cannot_identify_peers(self):
        for host in ("0.0.0.0", "0.1.2.3", "0.255.255.255", "224.0.0.1", "255.255.255.255"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                transport.concrete_ipv4(host)
            with self.assertRaises(ValueError):
                carriers._raw_address((host, 0))
        self.assertEqual(carriers._raw_address(("0.0.0.0", 0), bind=True), ("0.0.0.0", 0))
        for host in ("127.0.0.1", "10.1.2.3", "192.0.2.1"):
            self.assertEqual(transport.concrete_ipv4(host), host)
        raw = bytearray(ipv4(PAYLOAD))
        raw[12:16] = socket.inet_aton("0.1.2.3")
        with self.assertRaises(ValueError):
            carriers._decode_ipv4(bytes(raw), 253)

    def test_direct_demo_rejects_invalid_carrier_without_opening_socket(self):
        with (patch.object(carriers.socket, "socket") as create_socket,
              redirect_stdout(io.StringIO()) as output):
            for carrier, protocol in (("raw_ipv4", 253), ("udp", 253), ("raw-ip", None),
                                      ("raw-ip", 253.0), ("raw-ip", 17)):
                with self.subTest(carrier=carrier, protocol=protocol), self.assertRaises(ValueError):
                    cli.demo(carrier, protocol)
            create_socket.assert_not_called()
            self.assertEqual(output.getvalue(), "")

    def test_socket_like_raw_adapters_preserve_protocol_family_binding(self):
        class Adapter:
            type = socket.SOCK_RAW
            carrier_id = 3

        adapter = Adapter()
        self.assertEqual(transport._profile(adapter), 3)
        adapter.family = socket.AF_INET6
        with self.assertRaises(ValueError):
            transport._profile(adapter)
        adapter.carrier_id = 6
        self.assertEqual(transport._profile(adapter), 6)

    def test_udp_profile_verifies_family_and_kernel_protocol(self):
        with carriers.udp() as udp:
            self.assertEqual(transport._profile(udp), 1)
        wrong_family = Mock(type=socket.SOCK_DGRAM, family=socket.AF_UNIX)
        with self.assertRaisesRegex(ValueError, "IPv4"):
            transport._profile(wrong_family)
        wrong_family.getsockopt.assert_not_called()
        if not hasattr(socket, 'SO_PROTOCOL') or not hasattr(socket, 'IPPROTO_UDPLITE'):
            return
        try:
            lite = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDPLITE)
        except OSError as exc:
            if exc.errno == errno.EPROTONOSUPPORT:
                return
            raise
        with lite:
            with self.assertRaisesRegex(ValueError, 'IPPROTO_UDP'):
                transport._profile(lite)
            # socket(fileno=...) allows declared metadata that differs from the fd.
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP,
                               fileno=os.dup(lite.fileno())) as mislabeled:
                self.assertEqual(mislabeled.proto, socket.IPPROTO_UDP)
                with self.assertRaisesRegex(ValueError, 'IPPROTO_UDP'):
                    transport._profile(mislabeled)

    def test_without_kernel_protocol_query_require_explicit_udp(self):
        with (carriers.udp() as actual, patch.object(socket, "SO_PROTOCOL", None, create=True)):
            adapter = Mock(wraps=actual)
            adapter.family, adapter.type, adapter.proto = actual.family, actual.type, actual.proto
            self.assertEqual(transport._profile(adapter), 1)
            for unknown in (None, 0, 136):
                adapter.proto = unknown
                with self.assertRaisesRegex(ValueError, 'IPPROTO_UDP'):
                    transport._profile(adapter)

    def test_ipv6_endpoints_family_cookie_and_lease(self):
        family = socket.AF_INET6
        expanded = "2001:0db8:0000:0000:0000:0000:0000:0021"
        canonical = ("2001:db8::21", 49999)
        self.assertEqual(carriers.endpoint((expanded, 49999, 0, 0), family), canonical)
        for address in (("::", 1), ("::ffff:127.0.0.1", 1), ("fe80::1", 1), ("ff02::1", 1),
                        ("::1%1", 1), ("::1", 1, 0, 3), ("::1", 1, 1, 0), ("127.0.0.1", 1)):
            with self.subTest(address=address), self.assertRaises(ValueError):
                carriers.endpoint(address, family)
        self.assertEqual(carriers.endpoint(("::", 0, 0, 0), family, bind=True), ("::", 0))
        with self.assertRaises(ValueError):
            carriers.endpoint(("127.0.0.1", 5, 0, 0), socket.AF_INET)
        key, sid = bytes(range(32)), bytes(range(16))
        proof = transport.cookie(key, sid, canonical, 1800000000, 4)
        self.assertEqual(proof[8:].hex(), "204545c3fb7dabef8bb387fb642334e7f39a6b0e8a34e18760db4aee3d962bc3")
        self.assertEqual(transport.cookie(key, sid, (expanded, 49999), 1800000000, 4), proof)
        self.assertNotEqual(transport.cookie(key, sid, canonical, 1800000000, 5), proof)
        me, peer = MLDSA65PrivateKey.generate(), MLDSA65PrivateKey.generate().public_key()
        with carriers.udp(family) as sock, patch.object(transport, "_handshake") as start:
            sock.settimeout(0.7)
            for addr in (("127.0.0.1", 17), ("::1", 17, 1, 0), ("::1", 17, 0, 1)):
                with self.assertRaises(ValueError):
                    transport.send(sock, addr, me, peer, b"")
                self.assertEqual(sock.gettimeout(), 0.7)
            start.assert_not_called()
            sock.bind(("::", 0))
            with patch.object(transport, "_admit") as admit, self.assertRaises(ValueError):
                transport.receive(sock, me, peer, self.fail)
            admit.assert_not_called()
        with carriers.udp() as sock, patch.object(transport, "_handshake") as start, self.assertRaises(ValueError):
            transport.send(sock, ("::1", 9), me, peer, b"")
        start.assert_not_called()

    def test_borrowed_udp6_requires_v6only_and_kernel_domain(self):
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as dual:
            dual.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            with self.assertRaisesRegex(ValueError, "IPV6_V6ONLY"):
                transport._profile(dual)
        with carriers.udp(socket.AF_INET6) as actual:
            self.assertEqual(transport._profile(actual), 4)
            if hasattr(socket, "SO_DOMAIN"):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP,
                                   fileno=os.dup(actual.fileno())) as misleading:
                    with self.assertRaisesRegex(ValueError, "domain"):
                        transport._profile(misleading)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux path MTU policy")
    def test_udp_df_policy_and_borrowed_option_restoration(self):
        for family, option in ((socket.AF_INET, (socket.IPPROTO_IP, 10)),
                               (socket.AF_INET6, (socket.IPPROTO_IPV6, 23))):
            with self.subTest(family=family), carriers.udp(family) as sock:
                self.assertEqual(sock.getsockopt(*option), 2)
                sock.setsockopt(*option, 0)
                with transport._lease(sock, lambda: None):
                    self.assertEqual(sock.getsockopt(*option), 2)
                self.assertEqual(sock.getsockopt(*option), 0)

    def test_udp6_poll_reads_one_packet_and_restores_previous_mode(self):
        with carriers.udp(socket.AF_INET6) as receiver, carriers.udp(socket.AF_INET6) as sender:
            receiver.bind(("::1", 0))
            for original in (None, 0., 0.42):
                receiver.settimeout(original)
                sender.sendto(b"noise", receiver.getsockname())
                sender.sendto(PAYLOAD, receiver.getsockname())
                wrapped = Mock(wraps=receiver, type=receiver.type, family=receiver.family)
                with self.assertRaises(TimeoutError):
                    transport.read_packet(wrapped, transport.deadline(1), poll=True)
                wrapped.recvfrom.assert_called_once()
                self.assertEqual(receiver.gettimeout(), original)
                src, *_, data = transport.read_packet(wrapped, transport.deadline(1), poll=True)
                self.assertEqual(src, ("::1", sender.getsockname()[1]))
                self.assertEqual(data, PAYLOAD)
                self.assertEqual(receiver.gettimeout(), original)
                with self.assertRaises(TimeoutError):
                    transport.read_packet(wrapped, transport.deadline(1), poll=True)
                self.assertEqual(receiver.gettimeout(), original)

    def test_zero_port_belongs_to_the_native_carrier(self):
        endpoints = [(SOURCE, 0), (SOURCE, 2048)]
        for medium, expected in ((socket.SOCK_DGRAM, endpoints[1]), (socket.SOCK_RAW, endpoints[0])):
            with self.subTest(medium=medium), patch.object(carriers.socket, "socket") as factory:
                sock = factory.return_value
                sock.type, sock.family, sock.suite = medium, socket.AF_INET, 1
                sock.recvfrom.side_effect = [(PAYLOAD, addr) for addr in endpoints]
                addr, *_ = transport.read_packet(sock, transport.deadline(1))
                self.assertEqual(addr, expected)


class RawIPUnitTests(unittest.TestCase):
    def setUp(self):
        self.create_socket = self.enterContext(patch.object(carriers.socket, "socket"))
        self.kernel = self.create_socket.return_value
        self.kernel.gettimeout.return_value = None

    def test_protocol_and_direct_payload(self):
        self.kernel.sendto.return_value = len(PAYLOAD)
        self.kernel.getsockname.return_value = ("127.0.0.1", 254)
        with carriers.raw_ip(254) as raw:
            raw.bind(("127.0.0.1", 0))
            self.assertEqual(raw.getsockname(), ("127.0.0.1", 0))
            self.assertEqual(raw.sendto(PAYLOAD, (SOURCE, 0)), len(PAYLOAD))
        self.create_socket.assert_called_once_with(socket.AF_INET, socket.SOCK_RAW, 254)
        self.kernel.bind.assert_called_once_with(("127.0.0.1", 0))
        self.kernel.sendto.assert_called_once_with(PAYLOAD, (SOURCE, 0))
        self.kernel.setsockopt.assert_called_once_with(socket.IPPROTO_IP, 10, 2)
        self.kernel.close.assert_called_once_with()

    def test_raw6_receives_payload_and_validates_kernel_source_scope(self):
        self.kernel.recvfrom.side_effect = [(PAYLOAD, ("::1", 0, 0, 1)),
                                          (ipv4(PAYLOAD), ("::1", 0, 0, 0)),
                                          (PAYLOAD, ("::1", 0, 0, 0))]
        with carriers.raw_ip(253, socket.AF_INET6) as sock:
            self.assertEqual(transport._profile(sock), 5)
            self.assertEqual(sock.recvfrom(1201), (PAYLOAD, ("::1", 0)))
            self.assertEqual(self.kernel.recvfrom.call_count, 3)
            self.kernel.setsockopt.assert_called_once_with(socket.IPPROTO_IPV6, 23, 2)

    def test_invalid_protocol_rejected_before_socket_creation(self):
        for protocol in (None, 6, 17, 255, 253.0, "253"):
            with self.subTest(protocol=protocol), self.assertRaisesRegex(ValueError, "253 or 254"):
                carriers.raw_ip(protocol)
        self.create_socket.assert_not_called()

    def test_port_rejected_and_socket_closed_on_bind_error(self):
        with self.assertRaisesRegex(ValueError, "port zero"), carriers.raw_ip(253) as raw:
            raw.bind(("127.0.0.1", 1))
        self.kernel.bind.assert_not_called()
        self.kernel.close.assert_called_once_with()
        with carriers.raw_ip(253) as raw:
            with self.assertRaisesRegex(ValueError, "port zero"):
                raw.sendto(PAYLOAD, (SOURCE, 1))
        self.kernel.sendto.assert_not_called()

    def test_permission_error_identifies_raw_privilege(self):
        self.create_socket.side_effect = PermissionError(errno.EPERM, "Operation not permitted")
        with self.assertRaisesRegex(PermissionError, "CAP_NET_RAW"):
            carriers.raw_ip(253)
        self.create_socket.assert_called_once_with(socket.AF_INET, socket.SOCK_RAW, 253)

    def test_ipv4_options_and_dont_fragment_with_maximum_payload(self):
        payload = wire.packet(wire.RECORD, bytes(16), bytes(wire.MAX_UDP - wire.HEADER.size))
        packet = ipv4(payload, protocol=254, options=b"\x01" * 40, flags_and_offset=0x4000)
        self.kernel.recvfrom.return_value = (packet, (SOURCE, 254))
        with carriers.raw_ip(254) as raw:
            self.assertEqual(raw.recvfrom(65535), (payload, (SOURCE, 0)))
        self.kernel.recvfrom.assert_called_once_with(1261)

    def test_bad_packets_are_filtered(self):
        valid = ipv4(PAYLOAD)
        malformed = {
            "truncated IPv4 header": valid[:19],
            "truncated payload": valid[:-1],
            "IPv4 length smaller than actual": valid + b"x",
            "IPv4 version": b"\x65" + valid[1:],
            "IHL below minimum": b"\x44" + valid[1:],
            "IHL above total length": b"\x4f" + ipv4(b"")[1:],
            "wrong protocol": ipv4(PAYLOAD, protocol=254),
            "more fragments flag": ipv4(PAYLOAD, flags_and_offset=0x2000),
            "fragment offset": ipv4(PAYLOAD, flags_and_offset=1),
            "reserved flag": ipv4(PAYLOAD, flags_and_offset=0x8000),
            "oversized payload": ipv4(PAYLOAD.ljust(wire.MAX_UDP + 1, b"\0")),
            "wrong magic": ipv4(b"NOPE" + PAYLOAD[4:]),
            "wrong QLP2 version": ipv4(PAYLOAD[:4] + b"\x01" + PAYLOAD[5:]),
            "truncated QLP2 header": ipv4(b"QLP2"),
        }
        for label, junk in malformed.items():
            with self.subTest(label=label), carriers.raw_ip(253) as raw:
                self.kernel.recvfrom.reset_mock()
                self.kernel.recvfrom.side_effect = [(junk, (SOURCE, 0)), (valid, (SOURCE, 0))]
                self.assertEqual(raw.recvfrom(65535), (PAYLOAD, (SOURCE, 0)))
                self.assertEqual(self.kernel.recvfrom.call_count, 2)

    def test_raw_dequeued_datagram_survives_soft_wake_until_hard_end(self):
        for hard, accepted in ((102., True), (101., False)):
            with self.subTest(hard=hard):
                now = [100.]
                self.kernel.gettimeout.return_value = 1.
                def receive(_):
                    now[0] = 101.1
                    return ipv4(PAYLOAD), (SOURCE, 0)
                self.kernel.recvfrom.side_effect = receive
                with (patch.object(carriers.time, "monotonic", lambda: now[0]),
                      carriers.raw_ip(253) as raw):
                    if accepted:
                        self.assertEqual(transport.read_packet(raw, 101., hard_end=hard)[-1], PAYLOAD)
                    else:
                        with self.assertRaises(TimeoutError):
                            transport.read_packet(raw, 101., hard_end=hard)

    def test_timeout_spans_entire_filtering_loop(self):
        now = 100.
        junk = ipv4(b"junk")
        self.kernel.gettimeout.return_value = 1.

        def receive(_size):
            nonlocal now
            now += .25
            return junk, (SOURCE, 0)

        self.kernel.recvfrom.side_effect = receive
        with patch.object(carriers.time, "monotonic", lambda: now), carriers.raw_ip(253) as raw:
            with self.assertRaises(TimeoutError):
                raw.recvfrom(65535)
        self.assertEqual(self.kernel.recvfrom.call_count, 4)
        self.assertEqual(self.kernel.settimeout.call_args_list,
                         [call(1.), call(.75), call(.5), call(.25), call(1.)])

    def test_nonblocking_junk_does_not_keep_reading(self):
        self.kernel.gettimeout.return_value = 0.
        self.kernel.recvfrom.return_value = (ipv4(b"junk"), (SOURCE, 0))
        with carriers.raw_ip(253) as raw, self.assertRaises(BlockingIOError):
            raw.recvfrom(65535)
        self.assertEqual(self.kernel.recvfrom.call_count, 1)
        self.kernel.settimeout.assert_not_called()


class CarrierLoopbackTests(unittest.TestCase):
    def transfer(self, receiver, sender):
        client, server = MLDSA65PrivateKey.generate(), MLDSA65PrivateKey.generate()
        payload = b"loopback through the selected carrier" * 90
        delivered = []
        receiver.bind(("::1" if receiver.family == socket.AF_INET6 else "127.0.0.1", 0))
        with ThreadPoolExecutor(max_workers=1) as pool:
            accepting = pool.submit(
                transport.receive, receiver, server, client.public_key(), delivered.append, 5
            )
            digest = transport.send(sender, receiver.getsockname(), client, server.public_key(),
                                    payload, 5)
            self.assertEqual(accepting.result(), digest)
        self.assertEqual(delivered, [payload])
        self.assertEqual(digest, hashlib.sha256(payload).digest())

    def test_udp_loopback(self):
        with carriers.udp() as receiver, carriers.udp() as sender:
            self.transfer(receiver, sender)

    def test_udp6_loopback(self):
        with carriers.udp(socket.AF_INET6) as receiver, carriers.udp(socket.AF_INET6) as sender:
            self.transfer(receiver, sender)

    def test_raw6_loopback(self):
        for protocol in (253, 254):
            with self.subTest(protocol=protocol):
                try:
                    receiver = self.enterContext(carriers.raw_ip(protocol, socket.AF_INET6))
                    sender = self.enterContext(carriers.raw_ip(protocol, socket.AF_INET6))
                except PermissionError as exc:
                    self.skipTest(f"raw IPv6 loopback requires CAP_NET_RAW ({exc})")
                self.assertEqual(sender._socket.getsockopt(socket.IPPROTO_IPV6, 23), 2)
                self.assertEqual(transport._profile(sender), 5 if protocol == 253 else 6)
                sender.bind(("::1", 0))
                self.transfer(receiver, sender)

    def test_raw_ip_loopback(self):
        for protocol in (253, 254):
            try:
                receiver = self.enterContext(carriers.raw_ip(protocol))
                sender = self.enterContext(carriers.raw_ip(protocol))
            except PermissionError as exc:
                self.skipTest(f"raw loopback requires CAP_NET_RAW or equivalent privileges ({exc})")
            with self.subTest(protocol=protocol):
                self.assertEqual(sender._socket.getsockopt(socket.IPPROTO_IP, 10), 2)
                sender.bind(("127.0.0.2", 0))
                self.transfer(receiver, sender)


class CarrierCLITests(unittest.TestCase):
    def test_invalid_carrier_options(self):
        send = ["send", "--host", "127.0.0.1", "--input", "payload",
                "--identity", "sender.key", "--peer", "receiver.pub"]
        receive = ["receive", "--output", "payload", "--identity", "receiver.key",
                   "--peer", "sender.pub"]
        raw = ["--carrier", "raw-ip", "--ip-protocol", "253"]
        cases = [
            (["demo", "--carrier", "raw-ip"], "--ip-protocol is required"),
            (["demo", "--ip-protocol", "254"], "--ip-protocol requires --carrier raw-ip"),
            (["demo", "--carrier", "raw-ip", "--ip-protocol", "17"], "invalid choice"),
            (send, "--port is required"),
            (receive, "--port is required"),
            (send + raw + ["--port", "0"], "--port cannot be used"),
            (receive + raw + ["--port", "0"], "--port cannot be used"),
            (send + ["--port", "53", "--local-ip", "127.0.0.1"], "--local-ip requires"),
        ]
        for args, message in cases:
            stderr = io.StringIO()
            with self.subTest(args=args), redirect_stderr(stderr), self.assertRaises(SystemExit) as exc:
                cli.main(args)
            self.assertEqual(exc.exception.code, 2)
            self.assertIn(message, stderr.getvalue())

    def test_raw_send_and_receive_use_port_zero(self):
        local = "127.0.0.1"
        payload = b"raw CLI carrier"
        digest = hashlib.sha256(payload).digest()
        identity, peer = MLDSA65PrivateKey.generate(), MLDSA65PrivateKey.generate().public_key()
        options = ["--carrier", "raw-ip", "--ip-protocol", "254",
                   "--identity", "identity.key", "--peer", "peer.pub"]

        def receive(_sock, _identity, _peer, deliver, _timeout, *, service, credit, suite=1):
            self.assertEqual(suite, 1)
            self.assertEqual(credit, transport.WINDOW)
            self.assertEqual(service, cli.crypto.DEFAULT_SERVICE)
            deliver(payload)
            return digest

        with (
            TemporaryDirectory() as directory,
            patch.object(carriers, "raw_ip") as raw_ip,
            patch.object(cli, "read_regular") as read_limit,
            patch.object(cli, "read_pin", return_value=peer.public_bytes_raw()),
            patch.object(transport, "send", return_value=digest) as send,
            patch.object(transport, "receive", side_effect=receive) as accept,
            redirect_stdout(io.StringIO()) as stdout,
        ):
            sock = raw_ip.return_value
            output = Path(directory, "output")
            read_limit.side_effect = [
                identity.private_bytes_raw(), payload, identity.private_bytes_raw(),
            ]
            self.assertEqual(cli.main(["send", "--host", local, "--local-ip", local,
                                       "--input", "input"] + options), 0)
            self.assertEqual(cli.main(["receive", "--bind", local, "--output", str(output)]
                                      + options), 0)
            self.assertEqual(output.read_bytes(), payload)
        self.assertEqual(raw_ip.call_args_list, [call(254, socket.AF_INET, suite=1), call(254, socket.AF_INET, suite=1)])
        self.assertEqual(sock.bind.call_args_list, [call((local, 0)), call((local, 0))])
        self.assertEqual(send.call_args.args[:2], (sock, (local, 0)))
        self.assertEqual(send.call_args.args[4], payload)
        self.assertIs(accept.call_args.args[0], sock)
        self.assertIn("Listening on 127.0.0.1 (raw IPv4 protocol 254)", stdout.getvalue())

    def test_raw_denial_is_reported_without_udp_fallback(self):
        with (
            patch.object(carriers.socket, "socket") as create_socket,
            patch.object(carriers, "udp") as udp,
            redirect_stderr(io.StringIO()) as stderr,
        ):
            create_socket.side_effect = PermissionError(errno.EPERM, "Operation not permitted")
            result = cli.main(["demo", "--carrier", "raw-ip", "--ip-protocol", "254"])
        self.assertEqual(result, 1)
        self.assertIn("CAP_NET_RAW", stderr.getvalue())
        create_socket.assert_called_once_with(socket.AF_INET, socket.SOCK_RAW, 254)
        udp.assert_not_called()
