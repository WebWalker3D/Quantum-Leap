# SPDX-License-Identifier: CPAL-1.0
# Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.

"""Reproducible, unprivileged proof of QL's two firewall inputs."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import socket
import struct
import time


def _checksum(data):
    if len(data) % 2:
        data += b'\0'
    total = sum(struct.unpack('!' + 'H' * (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def _packet(protocol, source, target, source_port, target_port, *, flags=2,
            sequence=100, acknowledgment=0, body=b'', fragmented=False):
    src, dst = socket.inet_aton(source), socket.inet_aton(target)
    if protocol == 6:
        transport = struct.pack('!HHIIBBHHH', source_port, target_port, sequence,
            acknowledgment, 0x50, flags, 32768, 0, 0) + body
        offset = 16
    else:
        transport = struct.pack('!HHHH', source_port, target_port, len(body) + 8, 0) + body
        offset = 6
    pseudo = src + dst + struct.pack('!BBH', 0, protocol, len(transport))
    checksum = _checksum(pseudo + transport) or 65535
    transport = transport[:offset] + struct.pack('!H', checksum) + transport[offset + 2:]
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(transport), 1,
                         0x2000 if fragmented else 0, 64, protocol, 0, src, dst)
    header = header[:10] + struct.pack('!H', _checksum(header)) + header[12:]
    return header + transport


def _native_demo():
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
    from . import carriers, session
    from .firewall import Firewall, FirewallDenied, Policy
    client, server = MLDSA65PrivateKey.generate(), MLDSA65PrivateKey.generate()
    fingerprint = hashlib.sha256(client.public_key().public_bytes_raw()).hexdigest()
    engine = Firewall(Policy.from_dict({'version': 1, 'default': 'drop', 'rules': [],
        'ql': {'default': 'drop', 'peers': [{'name': 'demo-client',
            'fingerprint': fingerprint, 'directions': ['inbound'], 'suites': [2],
            'modes': ['direct'], 'networks': ['127.0.0.0/8'],
            'max_session_bytes': 4096, 'max_streams': 4}]}}))
    text = b'Quantum Leap owns the firewall decision.'
    with carriers.udp() as listener, carriers.udp() as sender:
        listener.bind(('127.0.0.1', 0))
        sender.bind(('127.0.0.1', 0))
        endpoint = listener.getsockname()

        def serve():
            received = False
            with session.accept(listener, server, client.public_key(), 5,
                                suite=2, firewall=engine) as connection:
                end = time.monotonic() + 6
                while time.monotonic() < end:
                    try:
                        event = connection.poll(min(end, time.monotonic() + .02))
                    except FirewallDenied:
                        return received
                    if event is not None and event.kind == 'Direct':
                        received = event.data == text
                        connection.queue_direct(event.data)
                    elif event is not None and event.kind == 'StreamOpened':
                        raise RuntimeError('forbidden stream reached the application')
            raise TimeoutError('native firewall demo did not reject forbidden stream')

        with ThreadPoolExecutor(max_workers=1) as workers:
            future = workers.submit(serve)
            with session.connect(sender, endpoint, client, server.public_key(), 5,
                                 suite=2) as connection:
                connection.queue_direct(text)
                echoed = False
                end = time.monotonic() + 6
                while time.monotonic() < end:
                    event = connection.poll(min(end, time.monotonic() + .02))
                    if event is not None and event.kind == 'Direct':
                        echoed = event.data == text
                        break
                if not echoed:
                    raise RuntimeError('native QL firewall echo did not complete')
                connection.open_stream()
                while not future.done() and time.monotonic() < end:
                    connection.poll(min(end, time.monotonic() + .02))
                denied = future.result(timeout=1)
    return {'suite': 2, 'authenticated_direct_roundtrip': echoed,
            'forbidden_stream_blocked_before_delivery': denied,
            'stats': engine.snapshot()}


def run_demo():
    from .firewall import Firewall, Policy
    engine = Firewall(Policy.from_dict({'version': 1, 'default': 'drop', 'rules': [
        {'name': 'https', 'action': 'accept', 'protocol': 'tcp', 'destination_ports': [443]},
        {'name': 'dns', 'action': 'accept', 'protocol': 'udp', 'destination_ports': [53]}]}))
    source, target = '192.0.2.10', '198.51.100.20'
    checks = {}

    def check(name, raw, expected):
        decision = engine.evaluate_ip(raw, hook='forward')
        checks[name] = decision.accepted == expected
        if not checks[name]:
            raise RuntimeError(f'{name}: unexpected decision {decision.as_dict()}')

    check('tcp_syn_allowed', _packet(6, source, target, 49000, 443), True)
    check('tcp_syn_ack_tracked', _packet(6, target, source, 443, 49000,
        flags=0x12, sequence=200, acknowledgment=101), True)
    check('tcp_handshake_completed', _packet(6, source, target, 49000, 443,
        flags=0x10, sequence=101, acknowledgment=201), True)
    check('tcp_reply_tracked', _packet(6, target, source, 443, 49000,
        flags=0x18, sequence=201, acknowledgment=101, body=b'ok'), True)
    check('unsolicited_ack_dropped', _packet(6, source, target, 49001, 443,
        flags=0x10, acknowledgment=201), False)
    check('unpermitted_tcp_port_dropped', _packet(6, source, target, 49001, 22), False)
    check('udp_request_allowed', _packet(17, source, target, 53000, 53, body=b'dns'), True)
    check('udp_reply_tracked', _packet(17, target, source, 53, 53000, body=b'reply'), True)
    check('unpermitted_udp_port_dropped', _packet(17, source, target, 53001, 54), False)
    check('ql_looking_udp_not_authenticated', _packet(17, source, target, 53001, 49400,
        body=b'QLP5' + bytes(64)), False)
    check('fragment_dropped', _packet(17, source, target, 53001, 53, fragmented=True), False)
    check('truncated_packet_dropped', b'\x45\0', False)
    native = _native_demo()
    if not native['authenticated_direct_roundtrip'] or not native['forbidden_stream_blocked_before_delivery']:
        raise RuntimeError('native QL firewall checks failed')
    return {'ok': True, 'engine': 'Quantum Leap', 'network_hooks_installed': False,
            'ordinary_ip_checks': checks, 'ordinary_ip_stats': engine.snapshot(), 'native_ql': native}
