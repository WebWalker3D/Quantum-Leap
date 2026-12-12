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

"""One pinned peer, one message, and bounded selective acknowledgement."""
from collections import OrderedDict, deque
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from functools import partial
import errno
import hashlib
import hmac
import inspect
import math
import os
import socket
import struct
import sys
import threading
import time

from cryptography.exceptions import InvalidSignature, InvalidTag

from . import carriers, crypto, wire as w

MAX_MESSAGE = 65 * 1024 * 1024
MAX_FILE_REQUEST = 8_393_096
MAX_FILE_RESPONSE = 256
CHUNK = w.PIECE
DATA_FIELDS = struct.Struct("!16sII")
ACK_FIELDS = struct.Struct("!16sII")
WINDOW = 2048
SMSS = 1200
MAX_CWND = 1 << 20
CELL_OVERHEAD = w.HEADER.size + 8 + 16 + 1 + DATA_FIELDS.size
WAITS = (1., 2., 4., 4., 4., 4.)
SESSION_WAITS = (.4, .8, 1.6, 3.2, 4., 4.)
HANDSHAKE_SPACING = .001
RESPACING = .1
HORIZON = 26.
COOKIE_AGE = 30
ESTABLISHED, DATA, ACK, RECEIPT, CLOSE, FILE_RECEIPT, FILE_CLOSE = [bytes([i]) for i in range(1, 8)]
INVALID = (ValueError, InvalidSignature, InvalidTag)
ASYNC_ROUTE_ERRORS = {errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ECONNREFUSED, errno.ECONNRESET}


def udp(family=socket.AF_INET):
    return carriers.udp(family)


def deadline(timeout):
    if timeout > threading.TIMEOUT_MAX:
        raise ValueError("timeout exceeds supported range")
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be positive and finite")
    return time.monotonic() + timeout


def remaining(end):
    interval = end - time.monotonic()
    if interval <= 0:
        raise TimeoutError("Quantum Leap deadline expired")
    return interval


def concrete_ipv4(host):
    return carriers.ip_address(host, socket.AF_INET)


def _socket_family(sock):
    # Legacy socket-like raw IPv4 adapters predate the family attribute.
    return getattr(sock, "family", socket.AF_INET if sock.type == socket.SOCK_RAW else None)


def _profile(sock):
    if sock.type == socket.SOCK_DGRAM:
        family = _socket_family(sock)
        carriers._check_family(family)
        query = getattr(sock, "getsockopt", None)
        if not callable(query) or query(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_DGRAM:
            raise ValueError("UDP carrier requires a datagram socket")
        # A caller wrapping an existing descriptor can specify misleading Python
        # metadata. Prefer the kernel's domain and protocol wherever available.
        domain_option = getattr(socket, "SO_DOMAIN", None)
        if domain_option is not None and query(socket.SOL_SOCKET, domain_option) != family:
            raise ValueError("socket domain does not match the carrier family")
        protocol_option = getattr(socket, "SO_PROTOCOL", None)
        if protocol_option is None:
            protocol = getattr(sock, "proto", None)
        else:
            protocol = query(socket.SOL_SOCKET, protocol_option)
        if protocol != socket.IPPROTO_UDP:
            raise ValueError("UDP carrier requires IPPROTO_UDP")
        if family == socket.AF_INET6 and query(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY) != 1:
            raise ValueError("UDP6 requires IPV6_V6ONLY")
        return 4 if family == socket.AF_INET6 else 1
    if sock.type == socket.SOCK_RAW:
        family = _socket_family(sock)
        carriers._check_family(family)
        carrier_id = getattr(sock, "carrier_id", None)
        expected = (5, 6) if family == socket.AF_INET6 else (2, 3)
        if type(carrier_id) is int and carrier_id in expected:
            return carrier_id
    raise ValueError("unknown IP carrier")


def _check_suite(sock, suite):
    w.validate_suite(suite)
    if (getattr(sock, "type", None) == socket.SOCK_RAW
            and getattr(sock, "suite", 1) != suite):
        raise ValueError("raw carrier suite differs from the operation policy")


def cookie(key, sid, addr, now, carrier, suite=1):
    w.validate_suite(suite)
    stamp = int(now).to_bytes(8, "big")
    family = socket.AF_INET6 if carrier >= 4 else socket.AF_INET
    path = bytes([carrier]) + socket.inet_pton(family, addr[0]) + struct.pack("!H", addr[1])
    transcript = (b"QLP5/cookie\0" + path + sid + stamp if suite == 1 else
                  b"QLP5/suite2/cookie\0" + w.header(w.PROBE, sid, suite) + path + stamp)
    mac = hmac.digest(key, transcript, "sha256")
    return stamp + mac


def valid_cookie(key, sid, addr, value, now, carrier, suite=1):
    w.validate_suite(suite)
    if len(value) != 40:
        return False
    issued = int.from_bytes(value[:8], "big")
    return 0 <= int(now) - issued <= COOKIE_AGE and hmac.compare_digest(
        value, cookie(key, sid, addr, issued, carrier, suite))


def read_packet(sock, end, *, hard_end=None, poll=False, soft=False, suite=1):
    _check_suite(sock, suite)
    # QLS6's caller tick is a scheduling wake, not session expiry. Its owner
    # must keep an acquired datagram even if recv crosses that wake. Legacy
    # exchanges retain their explicit post-receive hard-deadline check.
    hard_end = end if hard_end is None else hard_end
    wake = min(end, hard_end)
    while True:
        if poll:
            remaining(hard_end)
            previous = sock.gettimeout()
        sock.settimeout(0. if poll else remaining(wake))
        try:
            data, addr = sock.recvfrom(w.MAX_UDP + 1)
        except BlockingIOError as exc:
            if poll and exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                raise TimeoutError("no packet available") from None
            raise
        finally:
            if poll:
                sock.settimeout(previous)
        if not soft:
            remaining(hard_end)
        try:
            addr = carriers.endpoint(addr, _socket_family(sock), raw=sock.type == socket.SOCK_RAW)
            kind, sid, body = w.parse(data, suite)
        except ValueError:
            if poll:
                raise TimeoutError("no valid packet available") from None
            continue
        return addr, kind, sid, body, data


def _write(sock, addr, data, end):
    sock.settimeout(remaining(end))
    if sock.sendto(data, addr) != len(data):
        raise OSError("short datagram send")


def _space_handshake_fragments(end):
    time.sleep(min(HANDSHAKE_SPACING, remaining(end)))


def flight(sock, addr, packets, end):
    for index, data in enumerate(packets):
        if index:
            _space_handshake_fragments(end)
        _write(sock, addr, data, end)


class CachedFlight:
    """A failed or partial send still spends its transmission opportunity."""

    def __init__(self, packets, *, established=False):
        self.packets = tuple(packets)
        self.established = established
        self.cursor = 0
        self.sent = 0
        self.next_send = -math.inf

    def transmit(self, sock, addr, end):
        now = time.monotonic()
        if self.sent == 6 or now < self.next_send:
            return
        self.next_send = now + RESPACING
        self.sent += 1
        for index in range(len(self.packets)):
            if index and not self.established:
                _space_handshake_fragments(end)
            _write(sock, addr, self.packets[self.cursor], end)
            self.cursor = (self.cursor + 1) % len(self.packets)


class _FlightTimeout(TimeoutError):
    pass


def exchange(sock, addr, sid, outgoing, accept, end, collector=None, *, suite=1, waits=None):
    w.validate_suite(suite)
    for wait in WAITS if waits is None else waits:
        try:
            flight(sock, addr, outgoing, end)
        except TimeoutError as exc:
            raise _FlightTimeout("handshake write timed out") from exc
        until = min(end, time.monotonic() + wait)
        while True:
            try:
                wake = min(until, collector.expires) if collector is not None else until
                src, kind, cid, body, raw = read_packet(sock, wake, hard_end=end, suite=suite)
            except TimeoutError:
                if collector is not None and wake < until:
                    collector.clear()
                    continue
                break
            if (src, cid) != (addr, sid) or raw in outgoing:
                continue
            try:
                result = accept(kind, body, raw)
            except INVALID:
                continue
            if result is not None:
                remaining(end)
                return result
    raise _FlightTimeout("peer did not authenticate or acknowledge the flight in time")


class _TimedCollector:
    def __init__(self, size):
        self.size = size
        self.clear()

    def clear(self):
        self.collector = None
        self.expires = math.inf

    def add(self, fragment, now):
        if now >= self.expires:
            self.clear()
        if self.collector is not None:
            return self.collector.add(fragment)
        candidate = w.Collector(self.size)
        result = candidate.add(fragment)
        self.collector, self.expires = candidate, now + 24.
        return result


class _ProofBudget:
    def __init__(self):
        self.used = 0
        self.rejected = set()

    def charge(self):
        if self.used >= 16:
            raise crypto.SecurityLimitError("SERVER proof verification limit reached")
        self.used += 1

    def authenticate(self, pending, assembled):
        fingerprint = hashlib.sha384(assembled).digest()
        if fingerprint in self.rejected:
            return None
        try:
            return pending.authenticate(assembled, before_verify=self.charge)
        except crypto.InvalidContribution as exc:
            self.rejected.add(fingerprint)
            raise _FlightTimeout("unusable authenticated peer key contribution") from exc
        except INVALID as exc:
            self.rejected.add(fingerprint)
            if self.used >= 16:
                raise crypto.SecurityLimitError("SERVER proof verification limit reached") from exc
            return None


def _handshake(sock, addr, identity, peer, carrier, service, budget, end, *, suite=1, waits=None):
    _check_suite(sock, suite)
    sid = os.urandom(16)
    probe = w.packet(w.PROBE, sid, bytes(40), suite)

    def retry(kind, body, _raw):
        if kind == w.RETRY and len(body) == 40:
            return body

    cookie_value = exchange(sock, addr, sid, [probe], retry, end, suite=suite, waits=waits)
    pending = crypto._ClientOffer(identity, peer, sid, cookie_value, carrier, service, suite=suite)
    offer = [w.packet(w.INIT, sid, cookie_value + f, suite) for f in w.fragments(pending.hello)]
    collector = _TimedCollector(w.server_size(suite))

    def response(kind, body, _raw):
        if kind == w.SERVER:
            assembled = collector.add(body, time.monotonic())
            if assembled is not None:
                expires = collector.expires
                collector.clear()
                result = budget.authenticate(pending, assembled)
                if result is not None and time.monotonic() >= expires:
                    raise _FlightTimeout("SERVER collector expired during verification")
                return result

    auth, provisional = exchange(sock, addr, sid, offer, response, end, collector, suite=suite, waits=waits)
    packets = [w.packet(w.AUTH, sid, f, suite) for f in w.fragments(auth)]

    def established(kind, _body, raw):
        if kind == w.RECORD:
            return provisional.confirm(raw)

    return sid, exchange(sock, addr, sid, packets, established, end, suite=suite, waits=waits)


def _sequence(raw):
    return int.from_bytes(raw[w.HEADER.size:w.HEADER.size + 8], "big")


def _chunks(size):
    return max(1, (size + CHUNK - 1) // CHUNK)


_leases = set()
_lease_lock = threading.Lock()


@contextmanager
def _lease(sock, validate):
    key = id(sock)
    with _lease_lock:
        if key in _leases:
            raise RuntimeError("carrier is already in use")
        _leases.add(key)
    try:
        validate()
        original = sock.gettimeout()
        carrier = _profile(sock)
        policy = None
        if carrier in (1, 4) and sys.platform.startswith("linux"):
            option = carriers._df_option(sock.family)
            old = sock.getsockopt(*option)
            if old != 2:
                sock.setsockopt(*option, 2)
                policy = option, old
        try:
            yield carrier
        finally:
            if policy is not None:
                try:
                    sock.setsockopt(*policy[0], policy[1])
                except Exception:
                    pass
            try:
                sock.settimeout(original)
            except Exception:
                # Teardown cannot reverse success or replace an earlier failure.
                pass
    finally:
        with _lease_lock:
            _leases.remove(key)


class SendError(OSError):
    """Operational failure with conservative delivery status for reconciliation."""

    def __init__(self, outcome, message_id, digest, cause):
        self.operation_id: bytes | None = None
        self.outcome, self.message_id, self.digest, self.cause = outcome, message_id, digest, cause
        super().__init__(f"{outcome}: {cause}")


class _Images:
    """FIFO of exact wire images with indexed, collision-checked membership."""

    def __init__(self):
        self.entries = OrderedDict()

    def append(self, image):
        if image not in self.entries:
            if len(self.entries) == WINDOW:
                self.entries.popitem(last=False)
            self.entries[image] = None

    def extend(self, images):
        for image in images:
            self.append(image)

    def __contains__(self, image):
        return image in self.entries


@dataclass
class _Chunk:
    record: bytes
    attempts: int = 0
    last_sent: float = 0.
    deadline: float = math.inf
    transmission: int = 0
    charge: int = 0
    bundled: bool = False
    fast_episode: int | None = None


class _Window:
    def __init__(self, count):
        self.count = count
        self.sent = self.base = 0
        self.limit = 1
        self.pending = {}
        self.bundling = True
        self.cwnd = SMSS
        self.ssthresh = MAX_CWND
        self.flight = 0
        self.recover_through = -1
        self.after_timeout = False
        self.highest_saved = -1
        self.check_losses = False
        self.srtt = None
        self.latest_rtt = None
        self.min_rtt = None
        self.rttvar = 0.
        self.rto = 1.
        self.tokens = float(SMSS)
        self.updated = time.monotonic()
        self.serial = 0
        self.evidence = []  # Three highest unambiguous physical transmission IDs.
        self.repairs = OrderedDict()
        self.rescue = None

    def refresh(self, now):
        self.tokens = min(2 * SMSS, self.tokens + (now - self.updated) * self.rate)
        self.updated = now

    @property
    def rate(self):
        return self.cwnd / max(.001, .1 if self.srtt is None else self.srtt)

    @property
    def timer(self):
        chunk = self.pending.get(self.base)
        return chunk.deadline if chunk is not None else math.inf

    def sample(self, rtt):
        self.latest_rtt = rtt
        self.min_rtt = rtt if self.min_rtt is None else min(self.min_rtt, rtt)
        if self.srtt is None:
            self.srtt, self.rttvar = rtt, rtt / 2
        else:
            self.rttvar = .75 * self.rttvar + .25 * abs(self.srtt - rtt)
            self.srtt = .875 * self.srtt + .125 * rtt
        self.rto = max(.2, min(4., self.srtt + max(.001, 4 * self.rttvar)))

    def release(self, chunk):
        self.flight -= chunk.charge
        chunk.charge = 0

    def enter_recovery(self):
        if self.recover_through < self.base:
            self.after_timeout = False
            self.ssthresh = max(2 * SMSS, self.cwnd / 2)
            self.cwnd = self.ssthresh
            self.recover_through = self.sent - 1

    def timeout(self):
        self.enter_recovery()
        self.cwnd = SMSS
        self.rto = min(4., self.rto * 2)
        if self.pending[self.base].bundled:
            self.bundling = False
        # Keep the exact ciphertext and attempt history of every stalled cell.
        self.repairs.clear()
        for index, chunk in self.pending.items():
            self.release(chunk)
            chunk.deadline = math.inf
            self.repairs[index] = None
        self.rescue = self.base
        self.after_timeout = True

    @property
    def loss_delay(self):
        return max(self.srtt or .1, self.latest_rtt or 0.) + max(.001, (self.min_rtt or .1) / 4)

    @property
    def loss_timer(self):
        if self.rescue is not None or self.base >= self.highest_saved or len(self.evidence) < 3:
            return math.inf
        return min((chunk.last_sent + self.loss_delay for index, chunk in self.pending.items()
                    if index < self.highest_saved and chunk.charge and chunk.transmission < self.evidence[0]
                    and not (self.base <= self.recover_through and chunk.fast_episode == self.recover_through)),
                   default=math.inf)

    @property
    def recovery_timer(self):
        return min(self.timer, self.loss_timer)

    def fast_loss(self, now=None):
        if now is None:
            now = time.monotonic()
        if self.rescue is not None:
            return
        self.check_losses = False
        if self.base >= self.highest_saved or len(self.evidence) < 3:
            return
        # Single-attempt witnesses were first dispatched in index order.
        # Three larger serials therefore also identify three later datagrams.
        threshold = self.evidence[0]
        added = False
        for index, chunk in self.pending.items():
            if index >= self.highest_saved:
                break
            if (not chunk.charge or chunk.transmission >= threshold
                    or now < chunk.last_sent + self.loss_delay):
                continue
            if self.base <= self.recover_through and chunk.fast_episode == self.recover_through:
                continue
            self.enter_recovery()
            self.release(chunk)
            chunk.fast_episode = self.recover_through
            self.repairs[index] = None
            added = True
        if added:
            self.repairs = OrderedDict.fromkeys(sorted(self.repairs))

    def acknowledge(self, seq, base, limit, mask, now):
        if (base >= self.count or base > self.sent or mask & 1
                or not base <= limit <= min(self.count, base + WINDOW)
                or base + mask.bit_length() > min(self.sent, limit)
                or not 1 <= seq < self.count or seq != base + mask.bit_count()):
            raise crypto.ProtocolError("invalid authenticated ACK snapshot")
        newly = [i for i in range(self.base, base) if i in self.pending]
        while mask:
            bit = mask & -mask
            index = base + bit.bit_length() - 1
            if index in self.pending:
                newly.append(index)
            mask ^= bit
        if self.sent == self.count and len(newly) == len(self.pending):
            raise crypto.ProtocolError("ACK would complete transfer without RECEIPT")
        self.limit = max(self.limit, limit)
        if not newly:
            return
        self.refresh(now)
        first_proof = self.base == 0 and 0 in newly
        self.highest_saved = max(self.highest_saved, max(newly))
        self.check_losses = True
        sample_time = None
        growth = 0
        recovering = self.base <= self.recover_through
        retarget_rescue = False
        for index in newly:
            chunk = self.pending.pop(index)
            self.repairs.pop(index, None)
            if self.rescue == index:
                retarget_rescue = chunk.charge == 0
                self.rescue = None
            growth += chunk.charge
            self.release(chunk)
            if chunk.attempts == 1:
                sample_time = max(chunk.last_sent, sample_time) if sample_time is not None else chunk.last_sent
                if chunk.transmission not in self.evidence:
                    self.evidence.append(chunk.transmission)
                    self.evidence = sorted(self.evidence)[-3:]
        while self.base < self.sent and self.base not in self.pending:
            self.base += 1
        if retarget_rescue and self.base in self.pending:
            self.rescue = self.base
        if sample_time is not None:
            self.sample(now - sample_time)
        if first_proof and not self.after_timeout:
            self.cwnd = 10 * SMSS
            self.ssthresh = MAX_CWND
        elif growth and self.rescue is None and (not recovering or self.after_timeout):
            # Timeout cleared every old charge. Only a physical dispatch after
            # it can contribute bytes here, including the acknowledged rescue.
            slow_start = min(growth, max(0., self.ssthresh - self.cwnd))
            self.cwnd += slow_start
            self.cwnd = min(MAX_CWND, self.cwnd + SMSS * (growth - slow_start) / self.cwnd)

    def dispatch(self, indices, now):
        self.serial += 1
        bundled = len(indices) == 2
        for index in indices:
            chunk = self.pending[index]
            chunk.attempts += 1
            chunk.last_sent = now
            chunk.deadline = now + self.rto
            chunk.bundled = bundled
            chunk.transmission = self.serial
            chunk.charge = len(chunk.record) + (w.BUNDLE_OVERHEAD // 2 if bundled else 0)
            self.flight += chunk.charge
            self.tokens -= chunk.charge
            self.repairs.pop(index, None)

    def choose(self, size, now):
        """Select a paced physical write, or the absolute next wake time."""
        self.refresh(now)
        if now >= self.timer:
            self.timeout()
        else:
            self.fast_loss(now)
        if self.repairs:
            index = next(iter(self.repairs))
            if self.rescue is not None and index != self.rescue:
                return (), self.recovery_timer
            chunk = self.pending[index]
            if chunk.attempts >= 6:
                raise TimeoutError("DATA transmission attempts exhausted")
            indices = (index,)
            cost = len(chunk.record)
        else:
            if self.rescue is not None:
                return (), self.recovery_timer
            available = min(self.count, self.limit, self.base + WINDOW) - self.sent
            if available <= 0:
                return (), self.recovery_timer
            index = self.sent
            cost = CELL_OVERHEAD + min(CHUNK, size - index * CHUNK)
            indices = (index,)
            if self.bundling and available >= 2:
                pair = cost + CELL_OVERHEAD + min(CHUNK, size - (index + 1) * CHUNK) + w.BUNDLE_OVERHEAD
                if pair <= min(self.cwnd - self.flight, self.tokens):
                    cost = pair
                    indices = (index, index + 1)
        if cost > self.cwnd - self.flight:
            return (), self.recovery_timer
        if cost > self.tokens:
            return (), min(self.recovery_timer, now + (cost - self.tokens) / self.rate)
        return indices, now


def _send_message(sock, addr, sid, records, message, mid, digest, end, mark_dispatched, *, file_response=False):
    size = len(message)
    state = _Window(_chunks(size))
    receipt = RECEIPT + mid + size.to_bytes(4, "big") + digest
    file_prefix = FILE_RECEIPT + mid + size.to_bytes(4, "big") + digest
    echoes = _Images()
    writes, due_polls = 0, 2
    passive = False
    while True:
        remaining(end)
        now = time.monotonic()
        packet = None
        due = not passive and now >= state.recovery_timer
        if not due:
            due_polls = 2
        if due and due_polls:
            due_polls -= 1
            try:
                packet = read_packet(sock, end, hard_end=end, poll=True, suite=records.suite)
            except TimeoutError:
                due_polls = 0
        if packet is None:
            if passive:
                indices, wake = (), end
            else:
                try:
                    indices, wake = state.choose(size, now)
                except TimeoutError:
                    if not file_response or state.sent != state.count:
                        raise
                    # A bounded file callback may still be verifying durable data.
                    # No additional DATA is dispatched after its six-attempt cap.
                    passive = True
                    indices, wake = (), end
            poll = bool(indices) and writes >= 2
            if indices and not poll:
                for index in indices:
                    if index == state.sent:
                        start = index * CHUNK
                        plain = DATA + DATA_FIELDS.pack(mid, start, size) + message[start:start + CHUNK]
                        state.pending[index] = _Chunk(records.seal(plain))
                        state.sent += 1
                cells = [state.pending[i].record for i in indices]
                raw = w.bundle(sid, *cells, suite=records.suite) if len(cells) == 2 else cells[0]
                sock.settimeout(remaining(end))
                write = sock.sendto
                state.dispatch(indices, time.monotonic())
                mark_dispatched()
                try:
                    if write(raw, addr) != len(raw):
                        raise OSError("short datagram send")
                except OSError as exc:
                    if exc.errno != errno.EMSGSIZE or len(cells) != 2:
                        raise
                    state.bundling = False
                    for index in indices:
                        chunk = state.pending[index]
                        state.release(chunk)
                        chunk.deadline = math.inf
                        state.repairs[index] = None
                echoes.extend(cells)
                writes += 1
                continue
            writes = 0
            try:
                packet = read_packet(sock, min(end, wake), hard_end=end, poll=poll, suite=records.suite)
            except TimeoutError:
                continue
        src, kind, cid, _, raw = packet
        if (src, cid, kind) != (addr, sid, w.RECORD) or raw in echoes:
            continue
        try:
            clear = records.open(raw)
        except INVALID:
            continue
        remaining(end)
        seq = _sequence(raw)
        if file_response and clear[:1] == FILE_RECEIPT:
            if (len(clear) < 55 or clear[:53] != file_prefix
                    or len(clear) != 55 + int.from_bytes(clear[53:55], "big")
                    or len(clear) > 55 + MAX_FILE_RESPONSE):
                raise crypto.ProtocolError("invalid FILE_RECEIPT binding or length")
            if seq != state.count or state.sent != state.count:
                raise crypto.ProtocolError("premature or missequenced FILE_RECEIPT")
            return clear[55:]
        if not file_response and clear == receipt:
            if seq != state.count or state.sent != state.count:
                raise crypto.ProtocolError("premature or missequenced RECEIPT")
            return None
        base, limit, mask = _decode_ack(clear, mid)
        state.acknowledge(seq, base, limit, mask, time.monotonic())


def _decode_ack(clear, mid):
    mask_start = 1 + ACK_FIELDS.size
    if not mask_start <= len(clear) <= mask_start + WINDOW // 8 or clear[:1] != ACK:
        raise crypto.ProtocolError("unexpected authenticated acknowledgement")
    ack_mid, base, limit = ACK_FIELDS.unpack_from(clear, 1)
    if ack_mid != mid or (len(clear) > mask_start and clear[-1] == 0):
        raise crypto.ProtocolError("invalid authenticated ACK encoding")
    mask = int.from_bytes(clear[mask_start:], "little")
    return base, limit, mask


def _ordinary_service(service):
    if type(service) is str and service in (crypto.OBJECT_SERVICE, crypto.FILE_SERVICE, crypto.SESSION_SERVICE):
        raise ValueError("reserved object, large-file or session service")
    return service


def send(sock, addr, identity, peer, message, timeout=600, *, service=crypto.DEFAULT_SERVICE, suite=1):
    return _send(sock, addr, identity, peer, message, timeout, _ordinary_service(service), suite=suite)


def _send_object_payload(sock, addr, identity, peer, message, end, *, suite=1):
    return _send(sock, addr, identity, peer, message, None, crypto.OBJECT_SERVICE, end=end, suite=suite)


def _send(sock, addr, identity, peer, message, timeout, service, *, end=None, suite=1):
    w.validate_suite(suite)
    if type(message) is not bytes:
        raise TypeError("message must be immutable bytes")
    if len(message) > MAX_MESSAGE:
        raise ValueError("message exceeds 65 MiB")
    if end is None:
        end = deadline(timeout)
    service = crypto.service_id(service)
    outcome, mid, digest = "not-sent", None, None

    def mark_dispatched():
        nonlocal outcome
        outcome = "unconfirmed"

    with ExitStack() as leases:
        try:
            remaining(end)
            _check_suite(sock, suite)
            carrier = leases.enter_context(_lease(sock, lambda: crypto.distinct_pins(identity, peer)))
            raw = carrier not in (1, 4)
            addr = carriers.endpoint(addr, _socket_family(sock), raw=raw)
            carriers.endpoint(sock.getsockname(), _socket_family(sock), raw=raw, bind=True)
        except (ValueError, TypeError):
            raise
        except Exception as exc:
            raise SendError(outcome, mid, digest, exc) from exc
        try:
            mid = os.urandom(16)
            digest = hashlib.sha256(message).digest()
            budget = _ProofBudget()
            for attempt in range(3):
                try:
                    remaining(end)
                    sid, records = _handshake(sock, addr, identity, peer, carrier, service, budget, end, suite=suite)
                    break
                except _FlightTimeout:
                    if attempt == 2 or budget.used >= 16 or time.monotonic() >= end:
                        raise
            _send_message(sock, addr, sid, records, message, mid, digest, end, mark_dispatched)
            try:
                _write(sock, addr, records.seal(CLOSE + mid + digest), end)
            except Exception:
                pass
            return digest
        except Exception as exc:
            raise SendError(outcome, mid, digest, exc) from exc


class _Bucket:
    def __init__(self, burst, rate, now):
        self.burst, self.rate, self.last = burst, rate, now
        self.tokens = float(burst)

    def available(self, now):
        self.tokens = min(self.burst, self.tokens + (now - self.last) * self.rate)
        self.last = now
        return self.tokens >= 1


class _Budgets:
    """Shared across every admission stage in a receive invocation."""
    def __init__(self, now):
        self.global_buckets = [_Bucket(32, 20, now), _Bucket(8, 4, now), _Bucket(8, 4, now)]
        self.sources = OrderedDict()

    def expire(self, now):
        while self.sources:
            _, (last, _) = next(iter(self.sources.items()))
            if now < last + 60.:
                break
            self.sources.popitem(last=False)

    def spend(self, category, host, now):
        self.expire(now)
        entry = self.sources.pop(host, None)
        if entry is None:
            if len(self.sources) == 128:
                self.sources.popitem(last=False)
            buckets = [_Bucket(4, 2, now), _Bucket(2, 1, now), _Bucket(2, 1, now)]
        else:
            _, buckets = entry
        self.sources[host] = now, buckets
        local, overall = buckets[category], self.global_buckets[category]
        if not local.available(now) or not overall.available(now):
            return False
        local.tokens -= 1
        overall.tokens -= 1
        return True


class _Context:
    def __init__(self, cookie_value, now, suite=1):
        self.cookie = cookie_value
        self.expires = now + 24.
        self.offer = w.Collector(w.init_size(suite))
        self.pending = None
        self.response = None
        self.auth = _TimedCollector(w.AUTH_SIZE)
        self.checked_auth = None
        self.records = None
        self.established = None


def _reply(cached, sock, addr, end):
    try:
        cached.transmit(sock, addr, min(end, time.monotonic() + .025))
    except TimeoutError:
        pass
    except OSError as exc:
        if exc.errno not in ASYNC_ROUTE_ERRORS:
            raise


class _Admission:
    def __init__(self, identity, peer, cookie_key, carrier, now, service=None, maximum=MAX_MESSAGE, *, suite=1):
        self.__suite = w.validate_suite(suite)
        self.service = crypto.service_id(crypto.DEFAULT_SERVICE) if service is None else service
        self.identity, self.peer, self.key, self.carrier = identity, peer, cookie_key, carrier
        self.contexts = {}
        self.maximum = maximum
        self.budgets = _Budgets(now)

    @property
    def suite(self):
        return self.__suite

    def expire(self, now, end):
        self.budgets.expire(now)
        next_event = end
        for key, ctx in list(self.contexts.items()):
            if now >= ctx.expires:
                del self.contexts[key]
                continue
            if now >= ctx.auth.expires:
                ctx.auth.clear()
            next_event = min(next_event, ctx.expires, ctx.auth.expires)
        if self.budgets.sources:
            last, _ = next(iter(self.budgets.sources.values()))
            next_event = min(next_event, last + 60.)
        return next_event

    def init(self, sock, addr, sid, body, now, end):
        proof, fragment = body[:40], body[40:]
        if not valid_cookie(self.key, sid, addr, proof, time.time(), self.carrier, self.suite):
            return
        key = addr, sid
        ctx = self.contexts.get(key)
        if ctx is None:
            if len(self.contexts) >= 16 or sum(a[0] == addr[0] for a, _ in self.contexts) >= 2:
                return
            ctx = _Context(proof, now, self.suite)
        if not hmac.compare_digest(ctx.cookie, proof):
            return
        try:
            hello = ctx.offer.add(fragment)
        except ValueError:
            return
        self.contexts[key] = ctx
        if ctx.records is not None:
            return
        if ctx.response is not None:
            _reply(ctx.response, sock, addr, min(end, ctx.expires))
            return
        if hello is None:
            return
        if hello[:40] != proof or hello[40] != self.carrier or hello[41:73] != self.service:
            del self.contexts[key]
            return
        try:
            crypto._check_kem_encoding(hello[105:1289])
        except ValueError:
            del self.contexts[key]
            return
        if not self.budgets.spend(1, addr[0], now):
            return
        try:
            ctx.pending = crypto._PendingAuth(self.identity, self.peer, sid, hello, proof, self.carrier, self.service, suite=self.suite)
        except ValueError:
            del self.contexts[key]
            return
        if time.monotonic() >= min(end, ctx.expires):
            del self.contexts[key]
            return
        ctx.response = CachedFlight([w.packet(w.SERVER, sid, f, self.suite) for f in w.fragments(ctx.pending.response)])
        ctx.expires = time.monotonic() + 40.
        _reply(ctx.response, sock, addr, min(end, ctx.expires))

    def auth(self, sock, addr, sid, fragment, ctx, now, end):
        if ctx.records is not None:
            if fragment in ctx.checked_auth:
                _reply(ctx.established, sock, addr, min(end, ctx.expires))
            return
        if ctx.pending is None:
            return
        if ctx.checked_auth is None:
            try:
                auth = ctx.auth.add(fragment, now)
            except ValueError:
                return
            if auth is None:
                return
            assembled_in_time = time.monotonic() < ctx.auth.expires
            ctx.auth.clear()
            if not assembled_in_time:
                return
        else:
            if fragment not in ctx.checked_auth:
                return
            auth = b"".join(f[1:] for f in ctx.checked_auth)
        hard_end = min(ctx.expires, end)
        if time.monotonic() >= hard_end:
            del self.contexts[addr, sid]
            return

        def allow_verification():
            now = time.monotonic()
            return now < hard_end and self.budgets.spend(2, addr[0], now)

        try:
            records = ctx.pending.activate(auth, allow_verification)
        except InvalidTag:
            return
        except (crypto.SecurityLimitError, crypto.ProtocolError, InvalidSignature):
            del self.contexts[addr, sid]
            return
        activated = time.monotonic()
        if activated >= hard_end:
            del self.contexts[addr, sid]
            return
        ctx.checked_auth = w.fragments(auth)
        if records is None:
            return
        ctx.pending, ctx.response, ctx.records = None, None, records
        ctx.established = CachedFlight([records.seal(ESTABLISHED)])
        ctx.expires = activated + 24.
        if time.monotonic() >= min(ctx.expires, hard_end):
            del self.contexts[addr, sid]
            return
        _reply(ctx.established, sock, addr, min(end, ctx.expires))

    def packet(self, sock, packet, now, end):
        addr, kind, sid, body, raw = packet
        try:
            w.parse(raw, self.suite)
        except ValueError:
            return None
        if kind == w.PROBE and body == bytes(40):
            if self.budgets.spend(0, addr[0], now):
                proof = cookie(self.key, sid, addr, time.time(), self.carrier, self.suite)
                _reply(CachedFlight([w.packet(w.RETRY, sid, proof, self.suite)]), sock, addr, end)
        elif kind == w.INIT:
            self.init(sock, addr, sid, body, now, end)
        else:
            ctx = self.contexts.get((addr, sid))
            if ctx is None:
                return
            if kind == w.AUTH:
                self.auth(sock, addr, sid, body, ctx, now, end)
            elif kind == w.RECORD and ctx.records is not None and raw not in ctx.established.packets:
                try:
                    plaintext = ctx.records.open(raw)
                except crypto.SecurityLimitError:
                    del self.contexts[addr, sid]
                    return
                except (InvalidTag, ValueError):
                    return
                message = Message(maximum=self.maximum)
                try:
                    complete = message.append(plaintext, _sequence(raw))
                except ValueError:
                    del self.contexts[addr, sid]
                    return
                if time.monotonic() >= min(ctx.expires, end):
                    del self.contexts[addr, sid]
                    return
                message.echoes.extend(ctx.established.packets)
                del self.contexts[addr, sid]
                return addr, sid, ctx.records, raw, message, complete


def _admit(sock, identity, peer, carrier, service, end, *, suite=1):
    table = _Admission(identity, peer, os.urandom(32), carrier, time.monotonic(), service, suite=suite)
    while True:
        until = table.expire(time.monotonic(), end)
        try:
            packet = read_packet(sock, until, hard_end=end, suite=suite)
        except TimeoutError:
            remaining(end)
            continue
        except OSError as exc:
            if exc.errno not in ASYNC_ROUTE_ERRORS:
                raise
            remaining(end)
            continue
        now = time.monotonic()
        if now >= end:
            raise TimeoutError("Quantum Leap deadline expired")
        table.expire(now, end)
        selected = table.packet(sock, packet, now, end)
        if selected is not None:
            return selected


class Message:
    """Contiguous message prefix plus at most one window of out-of-order chunks."""

    def __init__(self, credit=WINDOW, maximum=MAX_MESSAGE):
        self.credit = credit
        self.maximum = maximum
        self.mask = 0
        self.mid = self.total = None
        self.payload = bytearray()
        self.saved = {}
        self.base = 0
        self.complete = False
        self.echoes = _Images()

    def validate(self, plaintext, seq):
        if self.complete or len(plaintext) < 1 + DATA_FIELDS.size or plaintext[:1] != DATA:
            raise ValueError("unexpected DATA")
        mid, start, total = DATA_FIELDS.unpack_from(plaintext, 1)
        if total > self.maximum or seq >= _chunks(total) or start != seq * CHUNK:
            raise ValueError("invalid DATA extent or sequence")
        if len(plaintext) != 1 + DATA_FIELDS.size + min(CHUNK, total - start):
            raise ValueError("invalid DATA chunk length")
        if self.mid is None:
            if seq != 0:
                raise ValueError("expected chunk zero")
        elif (mid, total) != (self.mid, self.total):
            raise ValueError("message changed")
        if not self.base <= seq < self.base + self.credit or seq in self.saved:
            raise ValueError("invalid DATA window position")

    def append(self, plaintext, seq):
        self.validate(plaintext, seq)
        return self._save(plaintext, seq)

    def _save(self, plaintext, seq):
        if self.mid is None:
            self.mid, _, self.total = DATA_FIELDS.unpack_from(plaintext, 1)
        self.saved[seq] = plaintext[1 + DATA_FIELDS.size:]
        self.mask |= 1 << (seq - self.base)
        previous = self.base
        while self.base in self.saved:
            self.payload.extend(self.saved.pop(self.base))
            self.base += 1
        self.mask >>= self.base - previous
        self.complete = self.base == _chunks(self.total)
        return self.complete

    def ack(self):
        limit = min(_chunks(self.total), self.base + self.credit)
        bitmap = self.mask.to_bytes((self.mask.bit_length() + 7) // 8, "little")
        return ACK + ACK_FIELDS.pack(self.mid, self.base, limit) + bitmap


def incoming_record(sock, addr, sid, records, requests, reply, echoes, end, *, siblings=None, message=None):
    """Send the latest snapshot; exact recent duplicates may request it again."""
    cached = CachedFlight([reply], established=True)
    echoes.append(reply)
    reply_due = True
    while True:
        try:
            if reply_due:
                reply_due = False
                cached.transmit(sock, addr, end)
            remaining(end)
            if siblings:
                raw = siblings.popleft()
                bundled = True
            else:
                src, kind, cid, body, raw = read_packet(sock, end, suite=records.suite)
                if (src, cid) != (addr, sid):
                    continue
                bundled = kind == w.BUNDLE
                if bundled:
                    if siblings is None:
                        continue
                    try:
                        children = w.bundle_members(sid, body, records.suite)
                    except ValueError:
                        continue
                    raw, other = children
                    siblings.append(other)
                elif kind != w.RECORD:
                    continue
        except OSError as exc:
            if exc.errno not in ASYNC_ROUTE_ERRORS:
                raise
            remaining(end)
            continue
        if raw in requests:
            reply_due = True
            continue
        if raw in echoes or (bundled and message is None):
            continue
        try:
            clear = records.open(raw, validate=message.validate) if bundled else records.open(raw)
        except INVALID:
            continue
        remaining(end)
        if bundled:
            message._save(clear, _sequence(raw))
        elif message is not None:
            message.append(clear, _sequence(raw))
        return raw, clear


def _check_callback(deliver):
    if not callable(deliver):
        raise TypeError("delivery callback must be callable")
    # inspect recognizes partials of functions. Also inspect callable instances,
    # including partials bound to those instances.
    candidate = deliver
    while isinstance(candidate, partial):
        candidate = candidate.func
    for method in (deliver, candidate, getattr(candidate, "__call__", None)):
        if (inspect.iscoroutinefunction(method) or inspect.isasyncgenfunction(method)
                or inspect.isgeneratorfunction(method)):
            raise TypeError("delivery callback must be synchronous")


def receive(sock, identity, peer, deliver, timeout=600, *, service=crypto.DEFAULT_SERVICE, credit=WINDOW, suite=1):
    return _receive(sock, identity, peer, deliver, timeout, _ordinary_service(service), credit, suite=suite)


def _receive_object_payload(sock, identity, peer, deliver, timeout=600, *, credit=WINDOW, suite=1):
    return _receive(sock, identity, peer, deliver, timeout, crypto.OBJECT_SERVICE, credit, suite=suite)


def _receive(sock, identity, peer, deliver, timeout, service, credit, *, suite=1):
    w.validate_suite(suite)
    if type(credit) is not int or not 1 <= credit <= WINDOW:
        raise ValueError("receiver credit must be an integer in 1..2048")
    end = deadline(timeout)
    _check_callback(deliver)
    service = crypto.service_id(service)
    _check_suite(sock, suite)
    with _lease(sock, lambda: crypto.distinct_pins(identity, peer)) as carrier:
        carriers.endpoint(sock.getsockname(), _socket_family(sock), raw=carrier not in (1, 4))
        addr, sid, records, raw, message, complete = _admit(sock, identity, peer, carrier, service, end, suite=suite)
        message.credit = credit
        requests = _Images()
        requests.append(raw)
        siblings = deque()
        while not message.complete:
            idle = min(end, time.monotonic() + 32.)
            reply = records.seal(message.ack())
            raw, _ = incoming_record(sock, addr, sid, records, requests, reply, message.echoes, idle,
                                     siblings=siblings, message=message)
            requests.append(raw)

        value = bytes(message.payload)
        message.payload.clear()
        digest = hashlib.sha256(value).digest()
        receipt = records.seal(RECEIPT + message.mid + len(value).to_bytes(4, "big") + digest)
        remaining(end)
        result = deliver(value)
        if result is not None:
            if inspect.iscoroutine(result) or inspect.isgenerator(result):
                result.close()
            raise TypeError("delivery callback must return None")
        try:
            until = min(end, time.monotonic() + HORIZON)
            raw, clear = incoming_record(sock, addr, sid, records, requests, receipt, message.echoes, until,
                                         siblings=siblings)
            if _sequence(raw) != _chunks(len(value)) or not hmac.compare_digest(clear, CLOSE + message.mid + digest):
                raise crypto.ProtocolError("unexpected authenticated CLOSE")
        except Exception:
            # The successful callback committed acceptance before any receipt write.
            pass
        return digest


@dataclass(frozen=True, slots=True)
class PreparedReply:
    """A bounded authenticated reply and its one synchronous durability action."""
    response: bytes
    commit: object


class FileSender(crypto._Owned):
    """One owner leases the carrier for an entire multi-request file transfer."""

    def __init__(self, sock, identity, peer, *, suite=1):
        super().__init__()
        self.__suite = w.validate_suite(suite)
        self.sock, self.identity, self.peer = sock, identity, peer
        self._stack = None
        self.carrier = None

    @property
    def suite(self):
        return self.__suite

    @crypto._exclusive
    def __enter__(self):
        if self._stack is not None:
            raise RuntimeError("file sender is already entered")
        stack = ExitStack()
        try:
            _check_suite(self.sock, self.suite)
            self.carrier = stack.enter_context(_lease(self.sock, lambda: crypto.distinct_pins(self.identity, self.peer)))
            carriers.endpoint(self.sock.getsockname(), _socket_family(self.sock), raw=self.carrier not in (1, 4), bind=True)
        except Exception:
            stack.close()
            raise
        self._stack = stack
        return self

    @crypto._exclusive
    def __exit__(self, *args):
        if self._stack is not None:
            stack, self._stack = self._stack, None
            stack.close()
        return False

    @crypto._exclusive
    def send_request(self, addr, message, *, end):
        if self._stack is None:
            raise RuntimeError("file sender must be entered")
        if type(message) is not bytes or len(message) > MAX_FILE_REQUEST:
            raise ValueError("file request exceeds bounded immutable envelope")
        addr = carriers.endpoint(addr, _socket_family(self.sock), raw=self.carrier not in (1, 4))
        outcome, mid, digest = "not-sent", None, None
        def dispatched():
            nonlocal outcome
            outcome = "unconfirmed"
        try:
            remaining(end)
            mid, digest = os.urandom(16), hashlib.sha256(message).digest()
            budget = _ProofBudget()
            service = crypto.service_id(crypto.FILE_SERVICE)
            for attempt in range(3):
                try:
                    sid, records = _handshake(self.sock, addr, self.identity, self.peer, self.carrier, service, budget, end, suite=self.suite)
                    break
                except _FlightTimeout:
                    if attempt == 2 or budget.used >= 16 or time.monotonic() >= end:
                        raise
            response = _send_message(self.sock, addr, sid, records, message, mid, digest, end, dispatched, file_response=True)
            try:
                close = FILE_CLOSE + mid + digest + hashlib.sha256(response).digest()
                _write(self.sock, addr, records.seal(close), end)
            except Exception:
                pass
            return response
        except Exception as exc:
            raise SendError(outcome, mid, digest, exc) from exc


def send_file_request(sock, addr, identity, peer, message, *, end, suite=1):
    with FileSender(sock, identity, peer, suite=suite) as sender:
        return sender.send_request(addr, message, end=end)


class _FileRetired:
    def __init__(self, addr, sid, records, requests, receipt, close, count, end):
        self.addr, self.sid, self.records = addr, sid, records
        self.requests, self.close, self.count = requests, close, count
        self.cached = CachedFlight([receipt], established=True)
        self.end = min(end, time.monotonic() + HORIZON)
        self.next_retry = time.monotonic()

    def send(self, sock, hard_end):
        if time.monotonic() >= self.end:
            return
        try:
            _reply(self.cached, sock, self.addr, min(self.end, hard_end))
        finally:
            if self.cached.sent < 6:
                self.next_retry = time.monotonic() + WAITS[max(0, self.cached.sent - 1)]
            else:
                self.next_retry = math.inf

    def packet(self, sock, packet, end):
        addr, kind, sid, _, raw = packet
        if (addr, sid) != (self.addr, self.sid):
            return False, False
        if kind != w.RECORD:
            return True, False
        if raw in self.requests:
            self.send(sock, end)
            return True, False
        if raw in self.cached.packets:
            return True, False
        try:
            clear = self.records.open(raw)
        except INVALID:
            return True, False
        except crypto.SecurityLimitError:
            return True, True
        return True, _sequence(raw) == self.count and hmac.compare_digest(clear, self.close)


class FileReceiver(crypto._Owned):
    """Persistent admission state, one live request, and one bounded receipt cache."""

    def __init__(self, sock, identity, peer, credit=WINDOW, *, suite=1):
        super().__init__()
        self.__suite = w.validate_suite(suite)
        if type(credit) is not int or not 1 <= credit <= WINDOW:
            raise ValueError("receiver credit must be an integer in 1..2048")
        self.sock, self.identity, self.peer, self.credit = sock, identity, peer, credit
        self._stack = None
        self.table = self.retired = None

    @property
    def suite(self):
        return self.__suite

    @crypto._exclusive
    def __enter__(self):
        if self._stack is not None:
            raise RuntimeError("file receiver is already entered")
        stack = ExitStack()
        try:
            _check_suite(self.sock, self.suite)
            carrier = stack.enter_context(_lease(self.sock, lambda: crypto.distinct_pins(self.identity, self.peer)))
            carriers.endpoint(self.sock.getsockname(), _socket_family(self.sock), raw=carrier not in (1, 4))
            self.table = _Admission(self.identity, self.peer, os.urandom(32), carrier, time.monotonic(),
                                    crypto.service_id(crypto.FILE_SERVICE), maximum=MAX_FILE_REQUEST, suite=self.suite)
        except Exception:
            stack.close()
            raise
        self._stack = stack
        return self

    @crypto._exclusive
    def __exit__(self, *args):
        self.table = self.retired = None
        if self._stack is not None:
            stack, self._stack = self._stack, None
            stack.close()
        return False

    @crypto._exclusive
    def receive_request(self, prepare, timeout=600, *, admission_end=None, end=None, stop_on_close=False):
        if self._stack is None:
            raise RuntimeError("file receiver must be entered")
        _check_callback(prepare)
        default_end = deadline(timeout)
        hard_end = math.inf if end is None else end
        admission_end = min(default_end if admission_end is None else admission_end, hard_end)
        while True:
            now = time.monotonic()
            if self.retired is not None and now >= self.retired.end:
                self.retired = None
                if stop_on_close:
                    return None
            if now >= admission_end:
                if stop_on_close:
                    return None
                raise TimeoutError("file admission deadline expired")
            if self.retired is not None and now >= self.retired.next_retry:
                try:
                    self.retired.send(self.sock, admission_end)
                except OSError as exc:
                    if exc.errno not in ASYNC_ROUTE_ERRORS:
                        raise
            wake = self.table.expire(now, admission_end)
            if self.retired is not None:
                wake = min(wake, self.retired.end, self.retired.next_retry)
            try:
                packet = read_packet(self.sock, wake, hard_end=admission_end, suite=self.suite)
            except TimeoutError:
                continue
            except OSError as exc:
                if exc.errno not in ASYNC_ROUTE_ERRORS:
                    raise
                continue
            if self.retired is not None:
                matched, closed = self.retired.packet(self.sock, packet, admission_end)
                if closed:
                    self.retired = None
                    if stop_on_close:
                        return None
                if matched:
                    continue
            now = time.monotonic()
            remaining(admission_end)
            selected = self.table.packet(self.sock, packet, now, admission_end)
            if selected is not None:
                # Only authenticated, valid DATA0 can retire the old receipt.
                self.retired = None
                break
        selected_end = min(deadline(timeout), hard_end)
        addr, sid, records, raw, message, complete = selected
        message.credit = self.credit
        requests, siblings = _Images(), deque()
        requests.append(raw)
        while not message.complete:
            idle = min(selected_end, time.monotonic() + 32.)
            reply = records.seal(message.ack())
            raw, _ = incoming_record(self.sock, addr, sid, records, requests, reply, message.echoes, idle,
                                     siblings=siblings, message=message)
            requests.append(raw)
        value = bytes(message.payload)
        message.payload.clear()
        digest = hashlib.sha256(value).digest()
        plan = prepare(value)
        if type(plan) is not PreparedReply or type(plan.response) is not bytes or len(plan.response) > MAX_FILE_RESPONSE:
            raise TypeError("file preparation must return a bounded PreparedReply")
        _check_callback(plan.commit)
        remaining(selected_end)
        plain = FILE_RECEIPT + message.mid + len(value).to_bytes(4, "big") + digest + len(plan.response).to_bytes(2, "big") + plan.response
        receipt = records.seal(plain)
        remaining(selected_end)
        result = plan.commit()
        if result is not None:
            if inspect.iscoroutine(result) or inspect.isgenerator(result):
                result.close()
            raise TypeError("file commit must return None")
        close = FILE_CLOSE + message.mid + digest + hashlib.sha256(plan.response).digest()
        # Acceptance is durable before any reply write. Preserve that fact even
        # when the first write fails; the next call services the cached receipt.
        self.retired = _FileRetired(addr, sid, records, requests, receipt, close, _chunks(len(value)), hard_end)
        try:
            self.retired.send(self.sock, min(selected_end, hard_end))
        except Exception:
            pass
        return digest
