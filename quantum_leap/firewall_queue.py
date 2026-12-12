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

"""Deliver Linux IP packets to Quantum Leap and apply its verdicts.

The standard-library Netlink adapter implements the Linux NFQUEUE UAPI. It does
not use kernel conntrack state or compile firewall policy into nftables rules.
The small nft program only attaches packet-delivery hooks. Missing listeners,
queue overflow, invalid metadata and engine errors fail closed.

Linux UAPI references: linux/netfilter/nfnetlink_queue.h, nfnetlink.h and
linux/netlink.h. No libnetfilter_queue or Python extension is required.
"""
import errno
import json
import re
import socket
import struct
import subprocess
import sys
import time

OWNER_COMMENT = "Quantum Leap firewall packet delivery v1"
TABLE = "qlfw"
HOOKS = {1: "input", 2: "forward", 3: "output"}
NETLINK_NETFILTER = 12
NL_HEADER = struct.Struct("=IHHII")
ATTRIBUTE = struct.Struct("=HH")
NFGEN = struct.Struct("!BBH")
NFQ_PACKET, NFQ_VERDICT, NFQ_CONFIG = (3 << 8), (3 << 8) | 1, (3 << 8) | 2
REQUEST, ACK = 1, 4
NL_ERROR, NL_OVERRUN = 2, 4
RECV_SIZE = 131072


def _integer(value, minimum, maximum, name):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer between {minimum} and {maximum}")
    return value


def _hook_options(queue, hooks, interfaces):
    _integer(queue, 0, 65535, "queue")
    if (not isinstance(hooks, (tuple, list)) or not hooks or len(hooks) > 3
            or any(type(hook) is not str or hook not in HOOKS.values() for hook in hooks)
            or len(set(hooks)) != len(hooks)):
        raise ValueError("hooks must be a nonempty, unique list of input, output and forward")
    if (not isinstance(interfaces, (tuple, list)) or len(interfaces) > 32
            or any(type(name) is not str or not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}", name)
                   for name in interfaces) or len(set(interfaces)) != len(interfaces)):
        raise ValueError("interfaces must contain unique literal Linux interface names")


def render_hooks(queue=4040, hooks=("input", "output", "forward"), interfaces=()):
    """Render one atomic CREATE transaction; any existing qlfw table is an error.

    With interfaces, input uses iifname, output uses oifname, and forward queues
    packets arriving or departing on a selected interface. NF_ACCEPT resumes at
    the next base chain, so the same hook does not enqueue a packet twice.
    """
    _hook_options(queue, hooks, interfaces)
    lines = [f'create table inet {TABLE} {{ comment "{OWNER_COMMENT}"; }}']
    names = "{ " + ", ".join(json.dumps(name) for name in interfaces) + " }"
    for hook in hooks:
        lines.append(f"add chain inet {TABLE} {hook} {{ type filter hook {hook} priority -10; policy accept; }}")
        if not interfaces:
            selectors = ("",)
        elif hook == "forward":
            selectors = (f"iifname {names} ", f"oifname {names} ")
        else:
            selectors = (f"{'iifname' if hook == 'input' else 'oifname'} {names} ",)
        for selector in selectors:
            lines.append(f"add rule inet {TABLE} {hook} {selector}queue num {queue}")
    return "\n".join(lines) + "\n"


def _nft(argv, *, program=None):
    result = subprocess.run(argv, input=program, text=True, capture_output=True, timeout=10)
    if result.returncode:
        detail = result.stderr.strip()[:2048]
        raise OSError(f"nft failed: {detail or 'no diagnostic'}")
    return result.stdout


def install_hooks(queue=4040, hooks=("input", "output", "forward"), interfaces=(), *, nft="nft"):
    """Explicitly attach queues; never replace an existing table or flush rules."""
    program = render_hooks(queue, hooks, interfaces)
    _nft([nft, "--check", "-f", "-"], program=program)
    _nft([nft, "-f", "-"], program=program)


def remove_hooks(*, nft="nft"):
    """Explicitly detach only a qlfw table bearing this adapter's owner marker."""
    value = json.loads(_nft([nft, "-j", "list", "table", "inet", TABLE]))
    if not isinstance(value, dict) or not isinstance(value.get("nftables"), list):
        raise ValueError("unexpected nft table description")
    tables = [item["table"] for item in value["nftables"] if isinstance(item, dict) and "table" in item]
    if (len(tables) != 1 or not isinstance(tables[0], dict)
            or tables[0].get("family") != "inet" or tables[0].get("name") != TABLE
            or tables[0].get("comment") != OWNER_COMMENT):
        raise PermissionError("refusing to remove a table without the Quantum Leap owner marker")
    _nft([nft, "delete", "table", "inet", TABLE])


def _attribute(kind, value):
    length = ATTRIBUTE.size + len(value)
    return ATTRIBUTE.pack(length, kind) + value + b"\0" * (-length % 4)


def _attributes(raw):
    """Parse bounded UAPI TLVs; duplicate or incomplete attributes are invalid."""
    attributes = {}
    offset = 0
    while offset < len(raw):
        if len(raw) - offset < ATTRIBUTE.size:
            raise ValueError("truncated Netlink attribute")
        length, kind = ATTRIBUTE.unpack_from(raw, offset)
        if length < ATTRIBUTE.size or length > len(raw) - offset:
            raise ValueError("invalid Netlink attribute length")
        kind &= 0x3FFF  # NLA_F_NESTED and NLA_F_NET_BYTEORDER are flags.
        if kind in attributes:
            raise ValueError("duplicate Netlink attribute")
        attributes[kind] = raw[offset + ATTRIBUTE.size:offset + length]
        # Linux nfqnl_build_packet_message appends NFQA_PAYLOAD using
        # skb_zerocopy: the final attribute need not have trailing padding.
        if offset + length == len(raw):
            break
        offset += (length + 3) & ~3
        if offset > len(raw):
            raise ValueError("missing Netlink attribute padding")
    return attributes


def _messages(raw):
    offset = 0
    while offset < len(raw):
        if len(raw) - offset < NL_HEADER.size:
            raise ValueError("truncated Netlink header")
        length, kind, flags, sequence, port = NL_HEADER.unpack_from(raw, offset)
        if length < NL_HEADER.size or length > len(raw) - offset:
            raise ValueError("invalid Netlink message length")
        yield kind, flags, sequence, raw[offset + NL_HEADER.size:offset + length]
        # Alignment separates messages; it is not required after the last
        # message. NFQUEUE can end both the payload and message unaligned.
        if offset + length == len(raw):
            break
        offset += (length + 3) & ~3
        if offset > len(raw):
            raise ValueError("missing Netlink message padding")


class NFQueue:
    """One bounded Linux packet queue, driven in the owning foreground thread.

    Opening binds only this queue and never changes firewall hooks. run() closes
    the queue on exit; installed hooks remain, and no-listener traffic drops.
    The optional report callback receives decision and metadata dictionaries,
    never packet payloads. Callback failures cannot alter a verdict.
    """

    def __init__(self, engine, queue=4040, *, max_length=1024, on_verdict=None):
        self.engine = engine
        self.queue = _integer(queue, 0, 65535, "queue")
        self.max_length = _integer(max_length, 1, 65535, "queue length")
        if not callable(getattr(engine, "evaluate_ip", None)):
            raise TypeError("engine must implement evaluate_ip")
        if on_verdict is not None and not callable(on_verdict):
            raise TypeError("on_verdict must be callable")
        self.on_verdict = on_verdict
        self.sock = None
        self._sequence = 0
        self._ready = False
        self._counts = {"packets": 0, "accepted": 0, "dropped": 0, "adapter_errors": 0,
                        "report_errors": 0}

    def snapshot(self):
        return {"queue": self.queue, "bound": self.sock is not None,
                "queue_max_length": self.max_length, **self._counts}

    def _send(self, kind, attributes, *, acknowledge=False):
        if self.sock is None:
            raise RuntimeError("queue is not open")
        self._sequence = (self._sequence % 0xFFFFFFFF) + 1
        body = NFGEN.pack(socket.AF_UNSPEC, 0, self.queue) + attributes
        raw = NL_HEADER.pack(NL_HEADER.size + len(body), kind,
                             REQUEST | (ACK if acknowledge else 0), self._sequence, 0) + body
        if self.sock.sendto(raw, (0, 0)) != len(raw):
            raise OSError("short Netlink send")
        return self._sequence

    def _receive(self):
        raw, ancillary, flags, sender = self.sock.recvmsg(RECV_SIZE)
        if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
            raise OSError("truncated Netlink datagram; closing the queue")
        if sender != (0, 0):
            raise PermissionError("packet queue messages must originate in the kernel")
        if not raw:
            raise OSError("packet queue socket closed")
        return tuple(_messages(raw))

    @staticmethod
    def _error(payload):
        if len(payload) < 4:
            raise ValueError("truncated Netlink acknowledgment")
        error = struct.unpack_from("=i", payload)[0]
        if error > 0:
            raise ValueError("invalid Netlink error code")
        if error:
            code = -error
            raise OSError(code, f"NFQUEUE: {errno.errorcode.get(code, str(code))}")

    def _configure(self, attributes):
        sequence = self._send(NFQ_CONFIG, attributes, acknowledge=True)
        end = time.monotonic() + 3.
        while time.monotonic() < end:
            self.sock.settimeout(max(.001, end - time.monotonic()))
            messages = self._receive()
            completed = False
            for kind, flags, observed_sequence, payload in messages:
                if kind == NL_ERROR:
                    self._error(payload)
                    if observed_sequence == sequence:
                        completed = True
                elif kind == NFQ_PACKET:
                    # A pre-existing delivery hook can race startup. Drop until
                    # every copy/bound/overflow setting is confirmed.
                    self._packet(payload)
                else:
                    raise OSError("unexpected Netlink message while configuring queue")
            if completed:
                return
        raise TimeoutError("NFQUEUE configuration acknowledgment timed out")

    def open(self):
        if self.sock is not None:
            raise RuntimeError("queue is already open")
        if not sys.platform.startswith("linux"):
            raise OSError("NFQUEUE requires Linux")
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
        try:
            self.sock.bind((0, 0))
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            self._configure(_attribute(1, struct.pack("!BBH", 1, 0, socket.AF_UNSPEC)))
            options = _attribute(2, struct.pack("!IB", 65535, 2))
            options += _attribute(3, struct.pack("!I", self.max_length))
            # Explicitly disable FAIL_OPEN and GSO: kernel segments GSO before
            # delivery, and overload must drop rather than accept unexamined IP.
            options += _attribute(4, struct.pack("!I", 1 | 4))
            options += _attribute(5, struct.pack("!I", 0))
            self._configure(options)
            self.sock.settimeout(.25)
            self._ready = True
            return self
        except BaseException:
            self.close()
            raise

    def _verdict(self, packet_id, accepted):
        self._send(NFQ_VERDICT, _attribute(2, struct.pack("!II", 1 if accepted else 0, packet_id)))

    @staticmethod
    def _u32(attributes, number, default=0):
        if number not in attributes:
            return default
        if len(attributes[number]) != 4:
            raise ValueError("invalid queue metadata integer")
        return struct.unpack("!I", attributes[number])[0]

    def _packet(self, payload):
        if len(payload) < NFGEN.size:
            raise ValueError("missing queue packet envelope")
        family, version, queue = NFGEN.unpack_from(payload)
        if queue != self.queue or version != 0:
            raise ValueError("unexpected queue or NFNETLINK version")
        attributes = _attributes(payload[NFGEN.size:])
        header = attributes.get(1, b"")
        if len(header) != 7:
            # No trustworthy packet id: close the socket to drop pending packets.
            raise ValueError("missing or invalid packet queue header")
        packet_id, ether_type, hook_number = struct.unpack("!IHB", header)
        raw = attributes.get(10, b"")
        metadata = {"packet_id": packet_id, "bytes": len(raw), "hook": HOOKS.get(hook_number),
                    "in_interface": None, "out_interface": None}
        decision = {"accepted": False, "reason": "adapter-invalid-packet", "rule": None}
        try:
            if not self._ready:
                raise ValueError("queue configuration is incomplete")
            if hook_number not in HOOKS:
                raise ValueError("unsupported IP hook")
            expected = {socket.AF_INET: (4, 0x0800), socket.AF_INET6: (6, 0x86DD)}.get(family)
            if not raw or expected != (raw[0] >> 4, ether_type):
                raise ValueError("IP family mismatch")
            if not 20 <= len(raw) <= 65535 or self._u32(attributes, 13, len(raw)) != len(raw):
                raise ValueError("truncated packet copy")
            skb_flags = self._u32(attributes, 14)
            if skb_flags & 2:
                raise ValueError("unexpected unsegmented GSO packet")
            for number, field in ((5, "in_interface"), (6, "out_interface")):
                index = self._u32(attributes, number)
                metadata[field] = socket.if_indextoname(index) if index else None
            value = self.engine.evaluate_ip(raw, hook=metadata["hook"],
                                            in_interface=metadata["in_interface"],
                                            out_interface=metadata["out_interface"],
                                            checksum_offload=bool(skb_flags & 1))
            if type(value.accepted) is not bool:
                raise ValueError("engine verdict must be boolean")
            decision = {"accepted": value.accepted, "reason": str(value.reason)[:160],
                        "rule": value.rule}
        except Exception:
            self._counts["adapter_errors"] += 1
        # The exception path still produces an explicit DROP for this id.
        self._verdict(packet_id, decision["accepted"])
        self._counts["packets"] += 1
        self._counts["accepted" if decision["accepted"] else "dropped"] += 1
        if self.on_verdict is not None:
            try:
                self.on_verdict(decision, metadata)
            except Exception:
                self._counts["report_errors"] += 1

    def run(self, stop=None):
        """Pump packets until stop() is true; any fatal I/O error closes the queue."""
        if self.sock is None or not self._ready:
            raise RuntimeError("open the queue before running it")
        if stop is not None and not callable(stop):
            raise TypeError("stop must be callable")
        try:
            while stop is None or not stop():
                try:
                    messages = self._receive()
                except socket.timeout:
                    continue
                for kind, flags, sequence, payload in messages:
                    if kind == NFQ_PACKET:
                        self._packet(payload)
                    elif kind == NL_ERROR:
                        self._error(payload)
                    elif kind == NL_OVERRUN:
                        raise OSError("NFQUEUE netlink overrun")
                    else:
                        raise OSError("unexpected NFQUEUE Netlink message")
        finally:
            self.close()

    def close(self):
        self._ready = False
        if self.sock is not None:
            sock, self.sock = self.sock, None
            sock.close()  # Kernel drops queued packets when their listener leaves.

    def __enter__(self):
        return self.open()

    def __exit__(self, *_):
        self.close()
        return False
