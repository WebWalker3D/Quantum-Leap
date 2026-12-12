# SPDX-License-Identifier: CPAL-1.0
# Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.
# Original Code: Quantum Leap. Original Developer: Blaine Bouvier.
# Licensed under the Common Public Attribution License Version 1.0.

"""Packet, conntrack, strict policy and authenticated-peer firewall regressions."""
import copy
import ipaddress
import json
from pathlib import Path
import struct
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from quantum_leap.firewall import Firewall, FirewallDenied, Policy
from quantum_leap.firewall_packet import parse_packet


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def ipv4(payload, protocol, source="192.0.2.10", destination="198.51.100.20", *, fragment=0):
    source_bytes, destination_bytes = ipaddress.ip_address(source).packed, ipaddress.ip_address(destination).packed
    check_offset = {6: 16, 17: 6, 1: 2}.get(protocol)
    if check_offset is not None and len(payload) >= check_offset + 2:
        pseudo = source_bytes + destination_bytes + struct.pack("!BBH", 0, protocol, len(payload)) if protocol != 1 else b""
        prepared = bytearray(payload)
        prepared[check_offset:check_offset + 2] = bytes(2)
        value = checksum(pseudo + bytes(prepared))
        prepared[check_offset:check_offset + 2] = struct.pack("!H", value or 65535)
        payload = bytes(prepared)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1,
                         fragment, 64, protocol, 0, source_bytes, destination_bytes)
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header + payload


def ipv6(payload, protocol, source="2001:db8:1::10", destination="2001:db8:2::20"):
    source_bytes, destination_bytes = ipaddress.ip_address(source).packed, ipaddress.ip_address(destination).packed
    check_offset = {6: 16, 17: 6, 58: 2}.get(protocol)
    if check_offset is not None and len(payload) >= check_offset + 2:
        pseudo = source_bytes + destination_bytes + struct.pack("!I3xB", len(payload), protocol)
        prepared = bytearray(payload)
        prepared[check_offset:check_offset + 2] = bytes(2)
        prepared[check_offset:check_offset + 2] = struct.pack("!H", checksum(pseudo + bytes(prepared)) or 65535)
        payload = bytes(prepared)
    return struct.pack("!IHBB16s16s", 6 << 28, len(payload), protocol, 64,
                       source_bytes, destination_bytes) + payload


def tcp(*, flags=2, seq=100, ack=0, sport=45000, dport=443,
        reverse=False, data=b"", version=4):
    source, destination = (("192.0.2.10", "198.51.100.20") if version == 4 else
                           ("2001:db8:1::10", "2001:db8:2::20"))
    if reverse:
        source, destination, sport, dport = destination, source, dport, sport
    payload = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4,
                          flags, 65535, 0, 0) + data
    return (ipv4 if version == 4 else ipv6)(payload, 6, source, destination)


def udp(*, sport=45000, dport=53, reverse=False, data=b"query", version=4):
    source, destination = (("192.0.2.10", "198.51.100.20") if version == 4 else
                           ("2001:db8:1::10", "2001:db8:2::20"))
    if reverse:
        source, destination, sport, dport = destination, source, dport, sport
    payload = struct.pack("!HHHH", sport, dport, len(data) + 8, 0) + data
    return (ipv4 if version == 4 else ipv6)(payload, 17, source, destination)


def policy(*, rules=None, limits=None, ql=None):
    doc = {"version": 1, "default": "drop", "rules": rules if rules is not None else [
        {"name": "web", "action": "accept", "protocol": "tcp", "destination_ports": [443]},
        {"name": "dns", "action": "accept", "protocol": "udp", "destination_ports": [53]},
    ]}
    if limits is not None:
        doc["limits"] = limits
    if ql is not None:
        doc["ql"] = ql
    return Policy.from_dict(doc)


class Packets(unittest.TestCase):
    def test_tcp_and_udp_both_ip_families(self):
        for version in (4, 6):
            with self.subTest(version=version):
                item = parse_packet(tcp(version=version, seq=123))
                self.assertEqual((item.version, item.protocol, item.source_port,
                                  item.destination_port, item.tcp_flags, item.tcp_sequence),
                                 (version, "tcp", 45000, 443, 2, 123))
                item = parse_packet(udp(version=version, data=b"abc"))
                self.assertEqual((item.protocol, item.payload_length), ("udp", 3))

    def test_every_truncated_prefix_is_rejected(self):
        for packet in (tcp(), udp(), tcp(version=6), udp(version=6)):
            for stop in range(len(packet)):
                with self.subTest(length=len(packet), stop=stop):
                    with self.assertRaises(ValueError):
                        parse_packet(packet[:stop])

    def test_ipv4_fragments_options_bad_lengths_and_reserved_flag(self):
        base = udp()
        for offset, replacement in ((6, b"\x20\x00"), (6, b"\x00\x01"),
                                    (6, b"\x80\x00"), (0, b"\x46"),
                                    (2, b"\x00\x14"), (8, b"\x00")):
            raw = bytearray(base)
            raw[offset:offset + len(replacement)] = replacement
            with self.subTest(offset=offset, replacement=replacement):
                with self.assertRaises(ValueError):
                    parse_packet(bytes(raw))
        with self.assertRaises(ValueError):
            parse_packet(base + b"trailing")

    def test_ipv6_extensions_fragments_and_jumbograms_fail_closed(self):
        for next_header in (0, 43, 44, 50, 51, 60, 135):
            with self.subTest(next_header=next_header):
                with self.assertRaises(ValueError):
                    parse_packet(ipv6(b"\x11\x00" + bytes(14), next_header))
        raw = bytearray(udp(version=6))
        raw[4:6] = bytes(2)
        with self.assertRaises(ValueError):
            parse_packet(bytes(raw))

    def test_transport_lengths_and_unsupported_protocol(self):
        for raw in (ipv4(bytes(19), 6), ipv4(bytes(7), 17), ipv4(bytes(7), 1),
                    ipv4(bytes(8), 99), ipv6(bytes(7), 58)):
            with self.assertRaises(ValueError):
                parse_packet(raw)
        malformed = bytearray(tcp())
        malformed[32] = 4 << 4
        with self.assertRaises(ValueError):
            parse_packet(bytes(malformed))
        malformed = bytearray(udp())
        malformed[24:26] = b"\x00\x08"
        with self.assertRaises(ValueError):
            parse_packet(bytes(malformed))


class Checksums(unittest.TestCase):
    def test_bad_transport_checksum_cannot_create_or_advance_tcp_state(self):
        fw = Firewall(policy())
        bad_syn = bytearray(tcp())
        bad_syn[36] ^= 1
        self.assertFalse(fw.evaluate_ip(bytes(bad_syn)).accepted)
        self.assertEqual(fw.snapshot()["flows"], 0)
        self.assertTrue(fw.evaluate_ip(tcp()).accepted)
        bad_synack = bytearray(tcp(flags=18, seq=500, ack=101, reverse=True))
        bad_synack[36] ^= 1
        self.assertFalse(fw.evaluate_ip(bytes(bad_synack)).accepted)
        self.assertFalse(fw.evaluate_ip(tcp(flags=16, seq=101, ack=501)).accepted)

    def test_bad_udp_checksum_cannot_refresh_state(self):
        clock = [100.0]
        fw = Firewall(policy(), clock=lambda: clock[0])
        self.assertTrue(fw.evaluate_ip(udp()).accepted)
        clock[0] += 20
        bad_reply = bytearray(udp(reverse=True))
        bad_reply[-1] ^= 1
        self.assertFalse(fw.evaluate_ip(bytes(bad_reply)).accepted)
        clock[0] += 11
        self.assertFalse(fw.evaluate_ip(udp(reverse=True)).accepted)

    def test_ipv4_udp_zero_checksum_valid_ipv6_zero_invalid(self):
        for version in (4, 6):
            raw = bytearray(udp(version=version))
            offset = 20 if version == 4 else 40
            raw[offset + 6:offset + 8] = bytes(2)
            with self.subTest(version=version):
                self.assertEqual(Firewall(policy()).evaluate_ip(bytes(raw)).accepted, version == 4)

    def test_trusted_offload_can_skip_transport_but_not_ipv4_header_checksum(self):
        raw = bytearray(tcp())
        raw[36] ^= 1
        self.assertFalse(Firewall(policy()).evaluate_ip(bytes(raw)).accepted)
        self.assertTrue(Firewall(policy()).evaluate_ip(bytes(raw), checksum_offload=True).accepted)
        raw[10] ^= 1
        self.assertFalse(Firewall(policy()).evaluate_ip(bytes(raw), checksum_offload=True).accepted)
        self.assertFalse(Firewall(policy()).evaluate_ip(tcp(), checksum_offload=1).accepted)

    def test_all_supported_checksums_cover_odd_payload_and_icmp(self):
        for version in (4, 6):
            build = ipv4 if version == 4 else ipv6
            for raw in (tcp(version=version, data=b"odd"), udp(version=version, data=b"odd"),
                        build(bytes([8 if version == 4 else 128, 0, 0, 0, 1, 2, 3, 4, 5]),
                              1 if version == 4 else 58)):
                parse_packet(raw)
                corrupted = raw[:-1] + bytes([raw[-1] ^ 1])
                with self.assertRaises(ValueError):
                    parse_packet(corrupted)


class Policies(unittest.TestCase):
    def test_strict_policy_keys_types_and_bounds(self):
        docs = [
            {"version": True, "default": "drop", "rules": []},
            {"version": 1, "default": "accept", "rules": []},
            {"version": 1, "default": "drop", "rules": [], "shell": "echo bad"},
            {"version": 1, "default": "drop", "rules": [], "limits": {"max_flows": True}},
            {"version": 1, "default": "drop", "rules": [], "limits": {"udp_idle_seconds": float("nan")}},
        ]
        for doc in docs:
            with self.subTest(doc=doc):
                with self.assertRaises(ValueError):
                    Policy.from_dict(doc)
        base = {"name": "x", "protocol": "tcp", "action": "accept"}
        for extra in ({"destination_ports": [True]}, {"destination_ports": [0]},
                      {"destination_ports": [65536]}, {"source": "hostname.example"},
                      {"source": "192.0.2.1/24"}, {"hook": "prerouting"},
                      {"in_interface": 'eth0; accept'}, {"unknown": 1},
                      {"source": None}, {"destination_ports": None}):
            with self.subTest(extra=extra):
                with self.assertRaises(ValueError):
                    policy(rules=[dict(base, **extra)])
        with self.assertRaises(ValueError):
            policy(rules=[base, base])
        with self.assertRaises(ValueError):
            policy(rules=[dict(base, protocol="icmp", destination_ports=[443])])

    def test_input_mutation_cannot_change_frozen_policy(self):
        doc = {"version": 1, "default": "drop", "rules": [
            {"name": "web", "protocol": "tcp", "action": "accept", "destination_ports": [443]}]}
        compiled = Policy.from_dict(doc)
        doc["rules"][0]["destination_ports"].append(22)
        fw = Firewall(compiled)
        self.assertFalse(fw.evaluate_ip(tcp(dport=22)).accepted)

    def test_load_duplicate_keys_nonfinite_and_size_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            for raw in ('{"version":1,"version":1,"default":"drop","rules":[]}',
                        '{"version":1,"default":"drop","rules":[],"limits":{"udp_idle_seconds":NaN}}',
                        " " * (1024 * 1024 + 1)):
                path.write_text(raw)
                with self.assertRaises(ValueError):
                    Policy.load(path)
            path.write_text('{"version":1,"default":"drop","rules":[]}')
            self.assertFalse(Firewall(Policy.load(path)).evaluate_ip(udp()).accepted)


class StatefulFirewall(unittest.TestCase):
    def setUp(self):
        self.time = 100.0
        self.fw = Firewall(policy(), clock=lambda: self.time)

    def establish(self, fw=None, hook="forward", version=4, **metadata):
        fw = fw or self.fw
        reverse_hook = {"input": "output", "output": "input", "forward": "forward"}[hook]
        reverse_metadata = {"in_interface": metadata.get("out_interface"),
                            "out_interface": metadata.get("in_interface")}
        self.assertTrue(fw.evaluate_ip(tcp(version=version), hook=hook, **metadata).accepted)
        self.assertTrue(fw.evaluate_ip(tcp(flags=18, seq=500, ack=101, reverse=True,
                                          version=version), hook=reverse_hook,
                                       **reverse_metadata).accepted)
        self.assertTrue(fw.evaluate_ip(tcp(flags=16, seq=101, ack=501, version=version),
                                       hook=hook, **metadata).accepted)

    def test_default_denial_and_malformed_packet_never_create_state(self):
        for packet in (tcp(dport=22), udp(dport=22), b"garbage"):
            self.assertFalse(self.fw.evaluate_ip(packet).accepted)
        self.assertEqual(self.fw.snapshot()["flows"], 0)

    def test_ack_without_observed_handshake_is_not_established(self):
        for packet in (tcp(flags=16, seq=101, ack=501),
                       tcp(flags=18, seq=500, ack=101, reverse=True),
                       tcp(flags=0), tcp(flags=3), tcp(flags=6)):
            with self.subTest(flags=packet[33]):
                self.assertFalse(self.fw.evaluate_ip(packet).accepted)
        self.assertEqual(self.fw.snapshot()["flows"], 0)

    def test_wrong_synack_and_final_ack_are_denied(self):
        self.assertTrue(self.fw.evaluate_ip(tcp()).accepted)
        self.assertFalse(self.fw.evaluate_ip(tcp(flags=18, seq=500, ack=999,
                                               reverse=True)).accepted)
        self.assertTrue(self.fw.evaluate_ip(tcp(flags=18, seq=500, ack=101,
                                              reverse=True)).accepted)
        self.assertFalse(self.fw.evaluate_ip(tcp(flags=16, seq=101, ack=999)).accepted)
        self.assertFalse(self.fw.evaluate_ip(tcp(flags=16, seq=999, ack=501)).accepted)
        self.assertTrue(self.fw.evaluate_ip(tcp(flags=16, seq=101, ack=501)).accepted)

    def test_tcp_data_and_return_traffic_require_accepted_handshake(self):
        for version in (4, 6):
            self.establish(version=version)
            decision = self.fw.evaluate_ip(tcp(flags=24, seq=101, ack=501,
                                                data=b"HTTPS bytes", version=version))
            self.assertTrue(decision.accepted)
            self.assertEqual(decision.rule, "web")
            self.assertTrue(self.fw.evaluate_ip(tcp(flags=24, seq=501, ack=112,
                                                    reverse=True, data=b"response",
                                                    version=version)).accepted)

    def test_tcp_retransmits_and_reset_close_state(self):
        self.assertTrue(self.fw.evaluate_ip(tcp()).accepted)
        self.assertTrue(self.fw.evaluate_ip(tcp()).accepted)
        synack = tcp(flags=18, seq=500, ack=101, reverse=True)
        self.assertTrue(self.fw.evaluate_ip(synack).accepted)
        self.assertTrue(self.fw.evaluate_ip(synack).accepted)
        self.assertTrue(self.fw.evaluate_ip(tcp(flags=16, seq=101, ack=501)).accepted)
        self.assertTrue(self.fw.evaluate_ip(tcp(flags=20, seq=501, ack=101, reverse=True)).accepted)
        self.assertEqual(self.fw.snapshot()["flows"], 0)
        self.assertFalse(self.fw.evaluate_ip(tcp(flags=16, seq=101, ack=501)).accepted)

    def test_synack_retransmission_after_final_ack_loss_is_allowed(self):
        self.establish()
        # QL observed and accepted the last ACK, but it could be lost before
        # the server sees it. The server may retransmit its exact SYN+ACK.
        self.assertTrue(self.fw.evaluate_ip(tcp(flags=18, seq=500, ack=101,
                                               reverse=True)).accepted)
        self.assertFalse(self.fw.evaluate_ip(tcp(flags=18, seq=999, ack=101,
                                                reverse=True)).accepted)

    def test_udp_reply_tuple_and_interface_scope(self):
        self.assertFalse(self.fw.evaluate_ip(udp(reverse=True)).accepted)
        self.assertTrue(self.fw.evaluate_ip(udp(), in_interface="lan0", out_interface="wan0").accepted)
        self.assertFalse(self.fw.evaluate_ip(udp(reverse=True), in_interface="other0", out_interface="lan0").accepted)
        self.assertTrue(self.fw.evaluate_ip(udp(reverse=True), in_interface="wan0", out_interface="lan0").accepted)
        self.assertFalse(self.fw.evaluate_ip(udp(reverse=True, sport=45001),
                                             in_interface="wan0", out_interface="lan0").accepted)

    def test_host_input_output_and_forward_states_are_separate(self):
        self.establish(hook="output", out_interface="eth0")
        reply = tcp(flags=24, seq=501, ack=101, reverse=True, data=b"response")
        self.assertTrue(self.fw.evaluate_ip(reply, hook="input", in_interface="eth0").accepted)
        self.assertFalse(self.fw.evaluate_ip(reply, hook="forward", in_interface="eth0").accepted)
        self.assertFalse(self.fw.evaluate_ip(reply, hook="output", out_interface="eth0").accepted)

    def test_deny_rule_precedes_allow_and_established_state(self):
        rules = [
            {"name": "allow", "protocol": "udp", "action": "accept"},
            {"name": "block-replies", "protocol": "udp", "action": "drop", "source_ports": [53]},
        ]
        fw = Firewall(policy(rules=rules))
        self.assertTrue(fw.evaluate_ip(udp()).accepted)
        denied = fw.evaluate_ip(udp(reverse=True))
        self.assertFalse(denied.accepted)
        self.assertEqual(denied.rule, "block-replies")

    def test_address_and_hook_rules(self):
        fw = Firewall(policy(rules=[{"name": "dns", "protocol": "udp", "action": "accept",
                                    "source": "192.0.2.0/24", "destination": ["198.51.100.20/32"],
                                    "hook": "output", "out_interface": "eth0",
                                    "destination_ports": [53]}]))
        self.assertFalse(fw.evaluate_ip(udp()).accepted)
        self.assertFalse(fw.evaluate_ip(udp(), hook="output", out_interface="eth1").accepted)
        self.assertTrue(fw.evaluate_ip(udp(), hook="output", out_interface="eth0").accepted)
        self.assertFalse(fw.evaluate_ip(udp(version=6), hook="output", out_interface="eth0").accepted)

    def test_udp_expiry_denied_traffic_does_not_refresh(self):
        self.assertTrue(self.fw.evaluate_ip(udp()).accepted)
        self.time += 20
        self.assertFalse(self.fw.evaluate_ip(udp(reverse=True, sport=45001)).accepted)
        self.time += 11
        self.assertFalse(self.fw.evaluate_ip(udp(reverse=True)).accepted)
        self.assertEqual(self.fw.snapshot()["flows"], 0)

    def test_capacity_does_not_evict_live_flow_to_admit_attacker(self):
        fw = Firewall(policy(limits={"max_flows": 1}), clock=lambda: self.time)
        self.assertTrue(fw.evaluate_ip(udp()).accepted)
        self.assertFalse(fw.evaluate_ip(udp(sport=45001)).accepted)
        self.assertTrue(fw.evaluate_ip(udp(reverse=True)).accepted)
        self.assertEqual(fw.snapshot()["flows"], 1)

    def test_rate_budget_applies_before_state_creation(self):
        fw = Firewall(policy(limits={"packets_per_second": 1, "burst_packets": 1}),
                      clock=lambda: self.time)
        self.assertTrue(fw.evaluate_ip(udp()).accepted)
        self.assertFalse(fw.evaluate_ip(udp(sport=45001)).accepted)
        self.time += 1
        self.assertTrue(fw.evaluate_ip(udp(sport=45001)).accepted)

    def test_policy_replacement_clears_tracked_permissions(self):
        self.assertTrue(self.fw.evaluate_ip(udp()).accepted)
        self.fw.replace_policy(policy(rules=[]))
        self.assertFalse(self.fw.evaluate_ip(udp(reverse=True)).accepted)
        self.assertEqual(self.fw.snapshot()["flows"], 0)

    def test_ql_looking_udp_has_no_authenticated_privilege(self):
        fw = Firewall(policy(rules=[]))
        self.assertFalse(fw.evaluate_ip(udp(data=b"QLP5" + bytes(100), dport=49400)).accepted)
        self.assertEqual(fw.snapshot()["ql_sessions"], 0)


class NativePolicy(unittest.TestCase):
    fingerprint = "12" * 32

    def firewall(self, **peer_changes):
        peer = {"name": "peer", "fingerprint": self.fingerprint,
                "networks": "192.0.2.0/24", "directions": ["inbound"],
                "modes": ["direct", "stream"], "max_session_bytes": 12,
                "max_streams": 2}
        peer.update(peer_changes)
        return Firewall(policy(ql={"default": "drop", "peers": [peer]}))

    def open(self, fw):
        return fw.open_session(self.fingerprint, ("192.0.2.10", 49400), "inbound", 2)

    def test_native_default_deny_identity_direction_network_and_suite(self):
        fw = self.firewall()
        for args in (("34" * 32, ("192.0.2.10", 49400), "inbound", 2),
                     (self.fingerprint, ("198.51.100.10", 49400), "inbound", 2),
                     (self.fingerprint, ("192.0.2.10", 49400), "outbound", 2),
                     (self.fingerprint, ("192.0.2.10", 49400), "inbound", 1)):
            with self.subTest(args=args):
                with self.assertRaises(FirewallDenied):
                    fw.open_session(*args)
        with self.assertRaises(FirewallDenied):
            self.open(Firewall(policy()))
        self.assertEqual(fw.snapshot()["ql_sessions"], 0)

    def test_bytes_aggregate_both_directions_and_violation_closes_guard(self):
        fw = self.firewall()
        guard = self.open(fw)
        guard.check_frame("direct", 5)
        guard.check_frame("stream_data", 7, outbound=True)
        with self.assertRaises(FirewallDenied):
            guard.check_frame("direct", 1)
        self.assertEqual(fw.snapshot()["ql_sessions"], 0)
        with self.assertRaises(FirewallDenied):
            guard.check_active()
        guard.close()

    def test_mode_and_stream_limits(self):
        fw = self.firewall(modes=["stream"])
        guard = self.open(fw)
        with self.assertRaises(FirewallDenied):
            guard.check_frame("direct", 1)
        guard = self.open(fw)
        guard.check_frame("stream_open")
        guard.check_frame("stream_open", outbound=True)
        with self.assertRaises(FirewallDenied):
            guard.check_frame("stream_open")

    def test_replacement_revokes_existing_guards_immediately(self):
        fw = self.firewall()
        guard = self.open(fw)
        fw.replace_policy(policy())
        with self.assertRaises(FirewallDenied):
            guard.check_active()
        self.assertEqual(fw.snapshot()["ql_sessions"], 0)

    def test_guard_release_is_idempotent(self):
        fw = self.firewall()
        guard = self.open(fw)
        self.assertEqual(fw.snapshot()["ql_sessions"], 1)
        guard.close()
        guard.close()
        self.assertEqual(fw.snapshot()["ql_sessions"], 0)

    def test_active_native_sessions_are_bounded(self):
        fw = self.firewall()
        document = fw.policy.as_dict()
        document["limits"]["max_sessions"] = 1
        fw.replace_policy(Policy.from_dict(document))
        first = self.open(fw)
        with self.assertRaises(FirewallDenied):
            self.open(fw)
        first.close()
        self.open(fw).close()

    def test_concurrent_owners_cannot_exceed_session_capacity(self):
        fw = self.firewall()
        document = fw.policy.as_dict()
        document["limits"]["max_sessions"] = 3
        fw.replace_policy(Policy.from_dict(document))
        peaks = []
        barrier = threading.Barrier(12, action=lambda: peaks.append(fw.snapshot()["ql_sessions"]))
        def owner(_):
            try:
                guard = self.open(fw)
            except FirewallDenied:
                guard = None
            barrier.wait(timeout=5)
            if guard is not None:
                guard.check_frame("direct", 1)
                guard.close()
            return guard is not None
        with ThreadPoolExecutor(max_workers=12) as pool:
            admitted = list(pool.map(owner, range(12)))
        self.assertEqual((sum(admitted), peaks, fw.snapshot()["ql_sessions"]), (3, [3], 0))

    def test_native_decision_boundary_serializes_policy_replacement(self):
        fw = self.firewall()
        guard = self.open(fw)
        attempted, replaced = threading.Event(), threading.Event()
        def replace():
            attempted.set()
            fw.replace_policy(policy())
            replaced.set()
        with ThreadPoolExecutor(max_workers=1) as pool:
            with guard.decision_boundary():
                worker = pool.submit(replace)
                self.assertTrue(attempted.wait(5))
                self.assertFalse(replaced.wait(.1))
                # Operations in this boundary finish under the old policy;
                # a replacement cannot slip between approval and delivery.
                guard.check_frame("direct", 1)
            worker.result(timeout=5)
        self.assertTrue(replaced.is_set())
        reached = False
        with self.assertRaises(FirewallDenied):
            with guard.decision_boundary():
                reached = True
        self.assertFalse(reached)

    def test_native_decision_boundary_releases_lock_after_operation_error(self):
        fw = self.firewall()
        guard = self.open(fw)
        with self.assertRaisesRegex(RuntimeError, "send failed"):
            with guard.decision_boundary():
                raise RuntimeError("send failed")
        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(fw.replace_policy, policy()).result(timeout=5)
        with self.assertRaises(FirewallDenied):
            guard.check_active()

    def test_invalid_peer_schema_cannot_weaken_authentication(self):
        for changes in ({"fingerprint": "AA" * 32}, {"suites": [1]},
                        {"modes": ["shell"]}, {"max_streams": True},
                        {"directions": ["forward"]}, {"surprise": True}):
            with self.subTest(changes=changes):
                with self.assertRaises(ValueError):
                    self.firewall(**changes)


if __name__ == "__main__":
    unittest.main()
