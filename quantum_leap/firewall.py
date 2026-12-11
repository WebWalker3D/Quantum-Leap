# SPDX-License-Identifier: CPAL-1.0
# Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.
# Original Code: Quantum Leap. Original Developer: Blaine Bouvier.
# Licensed under the Common Public Attribution License Version 1.0.

"""Quantum Leap's default-deny packet and authenticated-session firewall.

IP rules, TCP/UDP connection state, resource budgets and native QLS6 peer rules
are owned here. A queue backend merely supplies packets and applies decisions.
TCP state verifies the observed three-way handshake; it is not a complete TCP
sequence-window implementation. Ordinary IP traffic has no cryptographic peer
identity. Only the QLS6 endpoint invokes open_session after proving its peer.
"""
from collections import Counter
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import hashlib
import ipaddress
import json
import math
import re
import threading
import time

from .firewall_packet import parse_packet

MAX_POLICY_BYTES = 1024 * 1024
MAX_RULES = 1024
MAX_PEERS = 256
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
_INTERFACE = re.compile(r"[A-Za-z0-9_.:-]{1,15}\Z")
_FINGERPRINT = re.compile(r"[0-9a-f]{64}\Z")
_HOOKS = ("input", "output", "forward")
_REVERSE_HOOK = {"input": "output", "output": "input", "forward": "forward"}


class FirewallDenied(PermissionError):
    """A proven QL peer or authenticated application operation was denied."""


def _mapping(value, allowed, required, label):
    if (type(value) is not dict or set(value) - set(allowed) or set(required) - set(value)
            or any(item is None for item in value.values())):
        raise ValueError(f"invalid {label} fields")
    return value


def _integer(value, minimum, maximum, label):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"invalid {label}")
    return value


def _seconds(value, label):
    if type(value) not in (int, float) or not 1 <= value <= 86400 or not math.isfinite(value):
        raise ValueError(f"invalid {label}")
    return float(value)


def _choice(value, choices, label):
    if type(value) is not str or value not in choices:
        raise ValueError(f"invalid {label}")
    return value


def _name(value, label="rule name"):
    if type(value) is not str or _NAME.fullmatch(value) is None:
        raise ValueError(f"invalid {label}")
    return value


def _networks(value):
    if value is None:
        return ()
    if type(value) is str:
        value = [value]
    if type(value) is not list or not 1 <= len(value) <= 64:
        raise ValueError("networks must be one CIDR or a bounded nonempty list")
    networks = []
    for item in value:
        if type(item) is not str or len(item) > 64 or "%" in item:
            raise ValueError("invalid CIDR")
        networks.append(ipaddress.ip_network(item, strict=True))
    if len(set(networks)) != len(networks):
        raise ValueError("duplicate network")
    return tuple(networks)


def _numbers(value, minimum, maximum, label):
    if value is None:
        return ()
    if type(value) is not list or not 1 <= len(value) <= 128:
        raise ValueError(f"invalid {label} list")
    result = tuple(_integer(v, minimum, maximum, label) for v in value)
    if len(set(result)) != len(result):
        raise ValueError(f"duplicate {label}")
    return result


def _choices(value, choices, label):
    if type(value) is not list or not 1 <= len(value) <= len(choices):
        raise ValueError(f"invalid {label} list")
    result = tuple(_choice(v, choices, label) for v in value)
    if len(set(result)) != len(result):
        raise ValueError(f"duplicate {label}")
    return result


def _interface(value):
    if value is not None and (type(value) is not str or _INTERFACE.fullmatch(value) is None):
        raise ValueError("invalid network interface name")
    return value


@dataclass(frozen=True, slots=True)
class Limits:
    max_flows: int = 4096
    tcp_idle_seconds: float = 300.0
    tcp_handshake_seconds: float = 15.0
    tcp_close_seconds: float = 15.0
    udp_idle_seconds: float = 30.0
    packets_per_second: int = 20000
    burst_packets: int = 40000
    max_sessions: int = 128


@dataclass(frozen=True, slots=True)
class Rule:
    name: str
    action: str
    protocol: str
    hook: str = "any"
    source: tuple = ()
    destination: tuple = ()
    source_ports: tuple = ()
    destination_ports: tuple = ()
    in_interface: str | None = None
    out_interface: str | None = None
    icmp_types: tuple = ()

    def matches(self, packet, hook, incoming, outgoing):
        if self.hook not in ("any", hook) or self.protocol not in ("any", packet.protocol):
            return False
        if self.in_interface is not None and self.in_interface != incoming:
            return False
        if self.out_interface is not None and self.out_interface != outgoing:
            return False
        if self.source and not _in_networks(packet.source, self.source):
            return False
        if self.destination and not _in_networks(packet.destination, self.destination):
            return False
        if self.source_ports and packet.source_port not in self.source_ports:
            return False
        if self.destination_ports and packet.destination_port not in self.destination_ports:
            return False
        return not self.icmp_types or packet.icmp_type in self.icmp_types

    def as_dict(self):
        result = {"name": self.name, "action": self.action, "protocol": self.protocol,
                  "hook": self.hook}
        for field in ("source", "destination"):
            if getattr(self, field):
                result[field] = [str(v) for v in getattr(self, field)]
        for field in ("source_ports", "destination_ports", "icmp_types"):
            if getattr(self, field):
                result[field] = list(getattr(self, field))
        for field in ("in_interface", "out_interface"):
            if getattr(self, field) is not None:
                result[field] = getattr(self, field)
        return result


def _in_networks(address, networks):
    parsed = ipaddress.ip_address(address)
    return any(parsed.version == network.version and parsed in network for network in networks)


@dataclass(frozen=True, slots=True)
class PeerRule:
    name: str
    fingerprint: str
    directions: tuple
    suites: tuple
    modes: tuple
    networks: tuple
    max_session_bytes: int
    max_streams: int

    def as_dict(self):
        result = {"name": self.name, "fingerprint": self.fingerprint,
                  "directions": list(self.directions), "suites": list(self.suites),
                  "modes": list(self.modes), "max_session_bytes": self.max_session_bytes,
                  "max_streams": self.max_streams}
        if self.networks:
            result["networks"] = [str(v) for v in self.networks]
        return result


@dataclass(frozen=True, slots=True)
class Policy:
    rules: tuple
    limits: Limits
    ql_peers: tuple

    @classmethod
    def from_dict(cls, document):
        _mapping(document, ("version", "default", "rules", "limits", "ql"),
                 ("version", "default", "rules"), "policy")
        _integer(document["version"], 1, 1, "policy version")
        _choice(document["default"], ("drop",), "default verdict")
        entries = document["rules"]
        if type(entries) is not list or len(entries) > MAX_RULES:
            raise ValueError("invalid rule list")
        rules = []
        for entry in entries:
            _mapping(entry, tuple(Rule.__dataclass_fields__), ("name", "action", "protocol"), "rule")
            protocol = _choice(entry["protocol"], ("any", "tcp", "udp", "icmp", "icmpv6"), "protocol")
            hook = _choice(entry.get("hook", "any"), (*_HOOKS, "any"), "hook")
            source_ports = _numbers(entry.get("source_ports"), 1, 65535, "source port")
            destination_ports = _numbers(entry.get("destination_ports"), 1, 65535, "destination port")
            icmp_types = _numbers(entry.get("icmp_types"), 0, 255, "ICMP type")
            if (source_ports or destination_ports) and protocol not in ("tcp", "udp"):
                raise ValueError("port rules require TCP or UDP")
            if icmp_types and protocol not in ("icmp", "icmpv6"):
                raise ValueError("ICMP types require ICMP or ICMPv6")
            incoming, outgoing = _interface(entry.get("in_interface")), _interface(entry.get("out_interface"))
            if (hook == "input" and outgoing is not None) or (hook == "output" and incoming is not None):
                raise ValueError("interface constraint conflicts with hook")
            rules.append(Rule(_name(entry["name"]), _choice(entry["action"], ("accept", "drop"), "action"),
                              protocol, hook, _networks(entry.get("source")),
                              _networks(entry.get("destination")), source_ports, destination_ports,
                              incoming, outgoing, icmp_types))
        if len({r.name for r in rules}) != len(rules):
            raise ValueError("duplicate rule name")
        raw_limits = document.get("limits", {})
        _mapping(raw_limits, tuple(Limits.__dataclass_fields__), (), "limits")
        values = asdict(Limits())
        for key, value in raw_limits.items():
            if key.endswith("_seconds"):
                values[key] = _seconds(value, key)
            else:
                maximum = 65536 if key == "max_flows" else 4096 if key == "max_sessions" else 1000000
                values[key] = _integer(value, 1, maximum, key)
        ql = document.get("ql", {"default": "drop", "peers": []})
        _mapping(ql, ("default", "peers"), ("default", "peers"), "native QL policy")
        _choice(ql["default"], ("drop",), "native QL default")
        if type(ql["peers"]) is not list or len(ql["peers"]) > MAX_PEERS:
            raise ValueError("invalid native peer list")
        peers = []
        for entry in ql["peers"]:
            _mapping(entry, tuple(PeerRule.__dataclass_fields__), ("name", "fingerprint"), "native peer")
            fingerprint = entry["fingerprint"]
            if type(fingerprint) is not str or _FINGERPRINT.fullmatch(fingerprint) is None:
                raise ValueError("peer fingerprint must be lowercase SHA-256 hex")
            suites = entry.get("suites", [2])
            if type(suites) is not list or len(suites) != 1 or type(suites[0]) is not int or suites[0] != 2:
                raise ValueError("native firewall peers require suite 2")
            peers.append(PeerRule(_name(entry["name"], "peer name"), fingerprint,
                                  _choices(entry.get("directions", ["inbound", "outbound"]),
                                           ("inbound", "outbound"), "direction"), (2,),
                                  _choices(entry.get("modes", ["direct", "stream"]),
                                           ("direct", "stream"), "native mode"),
                                  _networks(entry.get("networks")),
                                  _integer(entry.get("max_session_bytes", 64 * 1024 * 1024),
                                           1, 1 << 40, "session byte limit"),
                                  _integer(entry.get("max_streams", 128), 0, 256, "session stream limit")))
        if len({p.name for p in peers}) != len(peers) or len({p.fingerprint for p in peers}) != len(peers):
            raise ValueError("duplicate native peer name or fingerprint")
        return cls(tuple(rules), Limits(**values), tuple(peers))

    @classmethod
    def load(cls, path):
        from .files import read_regular
        raw = read_regular(path, MAX_POLICY_BYTES)
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("duplicate JSON key")
                result[key] = value
            return result
        def invalid_constant(_):
            raise ValueError("nonfinite JSON number")
        try:
            document = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                                  parse_constant=invalid_constant)
        except (UnicodeError, RecursionError) as exc:
            raise ValueError("invalid policy JSON") from exc
        return cls.from_dict(document)

    def as_dict(self):
        return {"version": 1, "default": "drop", "rules": [r.as_dict() for r in self.rules],
                "limits": asdict(self.limits),
                "ql": {"default": "drop", "peers": [p.as_dict() for p in self.ql_peers]}}

    @property
    def digest(self):
        return hashlib.sha256(json.dumps(self.as_dict(), sort_keys=True,
                                        separators=(",", ":")).encode("ascii")).hexdigest()


@dataclass(frozen=True, slots=True)
class Decision:
    accepted: bool
    reason: str
    rule: str | None = None
    protocol: str | None = None
    state: str | None = None

    @property
    def action(self):
        return "accept" if self.accepted else "drop"

    def as_dict(self):
        return {**asdict(self), "action": self.action}


@dataclass(slots=True)
class _Flow:
    key: tuple
    reverse_key: tuple
    rule: str
    protocol: str
    state: str
    deadline: float
    initial_sequence: int = 0
    remote_sequence: int | None = None


class Firewall:
    """Serialized default-deny engine. Safe to share with native QL threads."""

    def __init__(self, policy, *, clock=time.monotonic):
        if not isinstance(policy, Policy):
            raise TypeError("expected a validated Policy")
        self.policy = policy
        self._clock = clock
        self._lock = threading.RLock()
        self._generation = 1
        self._flows, self._reverse, self._guards = {}, {}, {}
        self._next_guard = 0
        self._counts, self._reasons, self._rules = Counter(), Counter(), Counter()
        self._last_time = 0.0
        self._bucket_time = self._now()
        self._tokens = float(policy.limits.burst_packets)
        self._next_expiry = math.inf

    def _now(self):
        value = self._clock()
        if type(value) not in (int, float) or not math.isfinite(value):
            raise ValueError("invalid monotonic clock")
        value = max(float(value), self._last_time)
        self._last_time = value
        return value

    def _expire(self, now):
        if now < self._next_expiry:
            return
        for key, flow in tuple(self._flows.items()):
            if now >= flow.deadline:
                self._remove(flow)
        self._next_expiry = min((flow.deadline for flow in self._flows.values()), default=math.inf)

    def _remove(self, flow):
        self._flows.pop(flow.key, None)
        self._reverse.pop(flow.reverse_key, None)

    def _touch(self, flow, now):
        limits = self.policy.limits
        if flow.protocol == "udp":
            timeout = limits.udp_idle_seconds
        elif flow.state in ("syn_sent", "syn_received"):
            timeout = limits.tcp_handshake_seconds
        elif flow.state == "closing":
            timeout = limits.tcp_close_seconds
        else:
            timeout = limits.tcp_idle_seconds
        flow.deadline = now + timeout
        self._next_expiry = min(self._next_expiry, flow.deadline)

    def _decision(self, accepted, reason, rule=None, packet=None, state=None):
        self._counts["accepted" if accepted else "dropped"] += 1
        self._reasons[reason] += 1
        if rule is not None:
            self._rules[rule] += 1
        return Decision(accepted, reason, rule, packet.protocol if packet is not None else None, state)

    @staticmethod
    def _key(packet, hook, incoming, outgoing, *, reverse=False):
        if reverse:
            return (_REVERSE_HOOK[hook], packet.version, packet.protocol, packet.destination,
                    packet.destination_port, packet.source, packet.source_port, outgoing, incoming)
        return (hook, packet.version, packet.protocol, packet.source, packet.source_port,
                packet.destination, packet.destination_port, incoming, outgoing)

    def evaluate_ip(self, raw, *, hook="forward", in_interface=None, out_interface=None,
                    checksum_offload=False):
        with self._lock:
            try:
                _choice(hook, _HOOKS, "packet hook")
                _interface(in_interface)
                _interface(out_interface)
                if type(checksum_offload) is not bool:
                    raise ValueError("invalid checksum offload context")
                now = self._now()
            except ValueError:
                return self._decision(False, "invalid_context")
            self._tokens = min(float(self.policy.limits.burst_packets), self._tokens
                               + (now - self._bucket_time) * self.policy.limits.packets_per_second)
            self._bucket_time = now
            if self._tokens < 1:
                return self._decision(False, "rate_limit")
            self._tokens -= 1
            self._expire(now)
            try:
                packet = parse_packet(raw, checksum_offload=checksum_offload)
            except ValueError:
                return self._decision(False, "malformed_packet")
            matching = [rule for rule in self.policy.rules
                        if rule.matches(packet, hook, in_interface, out_interface)]
            for rule in matching:
                if rule.action == "drop":
                    return self._decision(False, "rule_drop", rule.name, packet)
            if packet.protocol == "tcp" and not self._valid_tcp_flags(packet.tcp_flags):
                return self._decision(False, "invalid_tcp_flags", packet=packet)
            key = self._key(packet, hook, in_interface, out_interface)
            flow = self._flows.get(key)
            reverse = False
            if flow is None:
                original = self._reverse.get(key)
                if original is not None:
                    flow, reverse = self._flows.get(original), True
            if flow is not None:
                if packet.protocol == "tcp":
                    accepted, reason, remove = self._tcp_step(flow, packet, reverse)
                    if not accepted:
                        return self._decision(False, reason, flow.rule, packet, flow.state)
                else:
                    remove = False
                if remove:
                    self._remove(flow)
                else:
                    self._touch(flow, now)
                return self._decision(True, "tracked", flow.rule, packet, flow.state)
            rule = next((rule for rule in matching if rule.action == "accept"), None)
            if rule is None:
                return self._decision(False, "default_drop", packet=packet)
            if packet.protocol == "tcp" and (not self._initial_syn(packet) or packet.payload_length):
                return self._decision(False, "tcp_handshake_required", rule.name, packet)
            if packet.protocol in ("tcp", "udp"):
                if len(self._flows) >= self.policy.limits.max_flows:
                    return self._decision(False, "flow_limit", rule.name, packet)
                reverse_key = self._key(packet, hook, in_interface, out_interface, reverse=True)
                # Never overwrite another path's reverse ownership.
                if reverse_key in self._reverse or reverse_key in self._flows:
                    return self._decision(False, "flow_collision", rule.name, packet)
                flow = _Flow(key, reverse_key, rule.name, packet.protocol,
                             "syn_sent" if packet.protocol == "tcp" else "udp", now,
                             packet.tcp_sequence)
                self._flows[key] = flow
                self._reverse[reverse_key] = key
                self._touch(flow, now)
            return self._decision(True, "rule_accept", rule.name, packet,
                                  flow.state if flow is not None else "stateless")

    @staticmethod
    def _valid_tcp_flags(flags):
        return bool(flags & (2 | 4 | 16)) and not (flags & 2 and flags & (1 | 4)) and not (flags & 1 and flags & 4)

    @staticmethod
    def _initial_syn(packet):
        return packet.tcp_flags & 0x3F == 2

    @staticmethod
    def _synack(packet):
        return packet.tcp_flags & 0x3F == 18 and not packet.payload_length

    def _tcp_step(self, flow, packet, reverse):
        flags = packet.tcp_flags
        first = (flow.initial_sequence + 1) & 0xFFFFFFFF
        second = None if flow.remote_sequence is None else (flow.remote_sequence + 1) & 0xFFFFFFFF
        if flow.state in ("syn_sent", "syn_received"):
            if flags & 4:
                valid = ((reverse and flags & 16 and packet.tcp_acknowledgment == first)
                         or (not reverse and packet.tcp_sequence == first))
                return valid, "invalid_tcp_reset", valid
            if not reverse and self._initial_syn(packet) and not packet.payload_length:
                return packet.tcp_sequence == flow.initial_sequence, "invalid_tcp_retransmit", False
            if reverse and self._synack(packet) and packet.tcp_acknowledgment == first:
                if flow.remote_sequence is not None and packet.tcp_sequence != flow.remote_sequence:
                    return False, "invalid_tcp_synack", False
                flow.remote_sequence = packet.tcp_sequence
                flow.state = "syn_received"
                return True, "tracked", False
            if (flow.state == "syn_received" and not reverse and flags & 16
                    and not flags & (2 | 4) and packet.tcp_sequence == first
                    and packet.tcp_acknowledgment == second):
                flow.state = "closing" if flags & 1 else "established"
                return True, "tracked", False
            return False, "tcp_handshake_required", False
        if (reverse and self._synack(packet) and packet.tcp_sequence == flow.remote_sequence
                and packet.tcp_acknowledgment == first):
            return True, "tracked", False
        if flags & 2 or not flags & (16 | 4):
            return False, "invalid_tcp_state", False
        if flags & 4:
            return True, "tracked", True
        if flags & 1:
            flow.state = "closing"
        return True, "tracked", False

    def open_session(self, fingerprint, address, direction, suite):
        """Called ONLY by QLS6 after it has cryptographically proven its peer.

        This is an in-process trust boundary, not a network RPC. Passing a
        claimed fingerprint from an unauthenticated packet here is incorrect.
        """
        with self._lock:
            valid = (type(fingerprint) is str and _FINGERPRINT.fullmatch(fingerprint) is not None
                     and type(address) is tuple and len(address) in (2, 4)
                     and type(address[0]) is str and type(address[1]) is int and 0 <= address[1] <= 65535
                     and direction in ("inbound", "outbound") and type(suite) is int and suite == 2)
            try:
                host = str(ipaddress.ip_address(address[0])) if valid else None
                if host is not None and "%" in host:
                    valid = False
                if len(address) == 4 and (address[2] != 0 or address[3] != 0):
                    valid = False
            except (ValueError, TypeError, IndexError):
                valid = False
                host = None
            peer = next((entry for entry in self.policy.ql_peers
                         if valid and entry.fingerprint == fingerprint and direction in entry.directions
                         and suite in entry.suites and (not entry.networks or _in_networks(host, entry.networks))), None)
            if peer is None or len(self._guards) >= self.policy.limits.max_sessions:
                self._counts["ql_denied"] += 1
                raise FirewallDenied("native QL peer denied by firewall policy or session capacity")
            self._next_guard += 1
            guard = SessionGuard(self, self._next_guard, peer, self._generation)
            self._guards[guard._token] = guard
            self._counts["ql_admitted"] += 1
            return guard

    def replace_policy(self, policy):
        if not isinstance(policy, Policy):
            raise TypeError("expected a validated Policy")
        with self._lock:
            self.policy = policy
            self._generation += 1
            self._flows.clear()
            self._reverse.clear()
            self._next_expiry = math.inf
            for guard in tuple(self._guards.values()):
                guard._closed = True
                guard._reason = "firewall policy was replaced"
            self._guards.clear()
            self._tokens = float(policy.limits.burst_packets)
            self._bucket_time = self._now()
            # Keep counters bounded by the current policy's finite name set.
            self._rules.clear()

    def snapshot(self):
        with self._lock:
            self._expire(self._now())
            return {"generation": self._generation, "policy_sha256": self.policy.digest,
                    "flows": len(self._flows), "ql_sessions": len(self._guards),
                    "accepted": self._counts["accepted"], "dropped": self._counts["dropped"],
                    "ql_admitted": self._counts["ql_admitted"], "ql_denied": self._counts["ql_denied"],
                    "ql_bytes": self._counts["ql_bytes"], "reasons": dict(self._reasons),
                    "rules": dict(self._rules)}


class SessionGuard:
    """Bounded application access for one cryptographically proven QLS6 peer."""

    def __init__(self, engine, token, rule, generation):
        self._engine, self._token, self._rule, self._generation = engine, token, rule, generation
        self._closed, self._reason, self._bytes, self._streams = False, "session guard is closed", 0, 0

    def _deny(self, reason):
        self._closed, self._reason = True, reason
        self._engine._guards.pop(self._token, None)
        self._engine._counts["ql_denied"] += 1
        raise FirewallDenied(reason)

    def _check_active(self):
        if self._closed:
            raise FirewallDenied(self._reason)
        if self._generation != self._engine._generation:
            self._deny("firewall policy was replaced")

    def check_active(self):
        with self._engine._lock:
            self._check_active()

    @contextmanager
    def decision_boundary(self):
        """Linearize one send or application delivery against policy changes.

        Native QL callers hold this only across the bounded irreversible
        operation, never while waiting for a network read. The engine's RLock
        allows frame accounting inside the same boundary.
        """
        with self._engine._lock:
            self._check_active()
            yield

    def check_frame(self, kind, size=0, *, outbound=False):
        with self._engine._lock:
            self._check_active()
            if kind not in ("direct", "stream_open", "stream_data") or type(size) is not int or size < 0 or type(outbound) is not bool:
                self._deny("invalid native firewall frame context")
            mode = "direct" if kind == "direct" else "stream"
            if mode not in self._rule.modes:
                self._deny("native QL mode denied")
            if kind == "stream_open":
                if size or self._streams >= self._rule.max_streams:
                    self._deny("native QL stream limit reached")
                self._streams += 1
            elif size > self._rule.max_session_bytes - self._bytes:
                self._deny("native QL byte limit reached")
            self._bytes += size
            self._engine._counts["ql_bytes"] += size

    def close(self):
        with self._engine._lock:
            self._closed = True
            self._engine._guards.pop(self._token, None)
