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

"""QLS6: one authenticated owner, persistent Direct and bidirectional Streams.

The caller owns the socket's lifetime. A Connection leases it until release();
poll() is the sole network/event pump and takes an absolute monotonic deadline.
Transport acknowledgment means bounded admission, not durable application work.
After Closed, polling the unreleased owner can answer exact CLOSE retries from
its cached ACK. Releasing the carrier ends that recovery opportunity.
"""
from collections import OrderedDict, deque
from contextlib import ExitStack, contextmanager, nullcontext
from heapq import heapify, heappop, heappush
from dataclasses import dataclass, field
from enum import IntEnum
import hashlib
import hmac
import math
import os
import socket
import struct
import sys
import time

from cryptography.exceptions import InvalidTag

from . import carriers, crypto, transport as t, wire as w

SERVICE = crypto.SESSION_SERVICE
CONTEXT = crypto.SESSION_CONTEXT
OPEN = b"\x30" + CONTEXT
READY = b"\x31" + CONTEXT
MAX_PAYLOAD = 1000
SPAN = 8192
CONTROL_SLOTS = 64
CONNECTION_CREDIT = 4 * 1024 * 1024
STREAM_CREDIT = 256 * 1024
MAX_QUEUED_BYTES = 8 * 1024 * 1024
MAX_ITEMS = 16384
MAX_STREAMS = 128
MAX_OFFSET = (1 << 63) - 1
RECORD_LIMIT = 1 << 20
CLOSE_RESERVE = 64
MAX_ATTEMPTS = 6
SMSS = 1200
MAX_CWND = 1 << 20
FEEDBACK_INTERVAL = .001
CREDIT_STREAM_STEP = STREAM_CREDIT // 8
CREDIT_CONNECTION_STEP = CONNECTION_CREDIT // 8
RTO_CLOCK_GRANULARITY = .010
_WEIGHTS = (0,) * 8 + (1,) * 4 + (2,)
DIRECT, STREAM_OPEN, STREAM_DATA, STREAM_FIN, STREAM_RESET, CREDIT, CLOSE = range(1, 8)
ACK = 0x80


class Priority(IntEnum):
    INTERACTIVE = 0
    NORMAL = 1
    BULK = 2


@dataclass(frozen=True)
class Event:
    kind: str
    stream: int = 0
    data: bytes = b""
    id: int = 0
    code: int = 0
    offset: int = 0
    priority: Priority = Priority.NORMAL


@dataclass
class _Stream:
    priority: int
    local: bool
    open_acked: bool = False
    open_sent: bool = False
    queue: deque = field(default_factory=deque)
    tx_dispatched: int = 0
    tx_consumed: int = 0
    tx_finish: bool = False
    tx_reset: object = None
    tx_terminal_sent: bool = False
    rx_parts: dict = field(default_factory=dict)
    rx_prefix: int = 0
    rx_received: int = 0
    rx_consumed: int = 0
    rx_maximum: int = 0
    rx_final: object = None
    rx_reset: object = None
    rx_finished: bool = False
    rx_advertised: int = 0


@dataclass
class _Sent:
    raw: bytes
    kind: int
    stream: int = 0
    attempts: int = 0
    last_sent: float = 0.
    deadline: float = math.inf
    charge: int = 0
    transmission: int = 0
    fast_episode: object = None
    fast_repair: bool = False


class _Backpressure(Exception):
    """Defer admission without committing the record replay bit."""


def _priority(value):
    if isinstance(value, Priority):
        return int(value)
    if type(value) is not int or value not in (0, 1, 2):
        raise ValueError("priority must be INTERACTIVE, NORMAL or BULK")
    return value


def _code(value):
    if type(value) is not int or not 0 <= value <= 65535:
        raise ValueError("close/reset code must fit an unsigned 16-bit integer")
    return value


def _lane_sid(base_sid, label, suite=1):
    w.validate_suite(suite)
    binding = (w.suite_tag(suite) if suite == 2 else b"") + base_sid + CONTEXT
    return hashlib.sha256(b"QLS6/lane sid\0" + binding + label).digest()[:16]


def _decode(plain):
    """Parse the complete frame before any state is changed."""
    if not plain:
        raise crypto.ProtocolError("empty session frame")
    kind = plain[0]
    if kind == DIRECT:
        if len(plain) < 12:
            raise crypto.ProtocolError("truncated Direct frame")
        identifier, priority, length = struct.unpack_from("!QBH", plain, 1)
        if identifier == 0 or priority > 2 or length > MAX_PAYLOAD or len(plain) != 12 + length:
            raise crypto.ProtocolError("invalid Direct frame")
        return kind, identifier, priority, plain[12:]
    if kind == STREAM_OPEN:
        if len(plain) != 10:
            raise crypto.ProtocolError("invalid stream OPEN size")
        stream, priority = struct.unpack_from("!QB", plain, 1)
        if not stream or priority > 2:
            raise crypto.ProtocolError("invalid stream OPEN")
        return kind, stream, priority
    if kind == STREAM_DATA:
        if len(plain) < 19:
            raise crypto.ProtocolError("truncated stream DATA")
        stream, offset, length = struct.unpack_from("!QQH", plain, 1)
        if (not stream or not 1 <= length <= MAX_PAYLOAD or len(plain) != 19 + length
                or offset > MAX_OFFSET - length):
            raise crypto.ProtocolError("invalid stream DATA")
        return kind, stream, offset, plain[19:]
    if kind in (STREAM_FIN, STREAM_RESET):
        if len(plain) != (17 if kind == STREAM_FIN else 19):
            raise crypto.ProtocolError("invalid stream terminal frame")
        stream, final = struct.unpack_from("!QQ", plain, 1)
        if not stream or final > MAX_OFFSET:
            raise crypto.ProtocolError("invalid final stream extent")
        return (kind, stream, final) if kind == STREAM_FIN else (kind, stream, final, int.from_bytes(plain[17:], "big"))
    if kind == CREDIT:
        if len(plain) != 25:
            raise crypto.ProtocolError("invalid CREDIT size")
        connection, stream, consumed = struct.unpack_from("!QQQ", plain, 1)
        if connection > MAX_OFFSET or consumed > MAX_OFFSET or (stream == 0 and consumed):
            raise crypto.ProtocolError("invalid CREDIT values")
        return kind, connection, stream, consumed
    if kind == CLOSE:
        if len(plain) != 3:
            raise crypto.ProtocolError("invalid CLOSE size")
        return kind, int.from_bytes(plain[1:], "big")
    raise crypto.ProtocolError("unknown reliable session frame")


def _decode_ack(plain, dispatched):
    if len(plain) < 11 or plain[0] != ACK:
        raise crypto.ProtocolError("feedback lane must contain an ACK")
    base, length = struct.unpack_from("!QH", plain, 1)
    if (length > SPAN // 8 or len(plain) != 11 + length or base > dispatched
            or (length and (plain[11] & 1 or not plain[-1]))):
        raise crypto.ProtocolError("invalid ACK snapshot")
    mask = int.from_bytes(plain[11:], "little")
    if base + mask.bit_length() > dispatched:
        raise crypto.ProtocolError("ACK acknowledges an undispatched record")
    return base, mask


class Connection(crypto._Owned):
    """Single-thread/process owner of a persistent authenticated connection."""

    def __init__(self, sock, addr, base_sid, lanes, stack=None, *, server=False, opening=None,
                 guard=None):
        super().__init__()
        self.sock, self.addr, self._base_sid = sock, addr, base_sid
        self._data, self._feedback = lanes
        self.__suite = w.validate_suite(self._data.suite)
        if self._feedback.suite != self.__suite:
            raise ValueError("mixed cryptographic suites in session lanes")
        self._data_sid = _lane_sid(base_sid, b"QLS6/data", self.__suite)
        self._feedback_sid = _lane_sid(base_sid, b"QLS6/feedback", self.__suite)
        self._stack, self._released, self._failure = stack, False, None
        self._guard = guard
        self._server, self._opening = bool(server), opening
        self._ready_next = 0.
        self._streams = {}
        self._next_stream = 2 if server else 1
        self._next_direct = 1
        self._direct = [deque(), deque(), deque()]
        self._opens, self._credits = deque(), OrderedDict()
        self._queued_bytes = self._queued_items = 0
        self._events = deque()
        self._rx_items = 0
        self._sent_bytes = self._peer_consumed = 0
        self._received_bytes = self._consumed = self._advertised = 0
        self._tx_next, self._rx_base = 0, 0
        self._pending, self._repairs = OrderedDict(), OrderedDict()
        self._deadlines = []
        self._charged = OrderedDict()
        self._rescue = None
        self._serial, self._evidence = 0, []
        self._oldest_loss_candidate = None
        self._recover_through, self._after_timeout = None, False
        self._fast_loss_records = self._fast_retransmissions = 0
        self._timeout_events = self._recovery_events = 0
        self._rx_seen = set()
        self._received_images, self._echoes = OrderedDict(), OrderedDict()
        self._ack_plain = self._ack_image = None
        self._ack_due = self._ack_stale = False
        self._feedback_next = 0
        self._feedback_at = 0.
        self._schedule_slot = 0
        self._schedule_channel = [-1, -1, -1]
        self._control_burst = 0
        self._cwnd, self._ssthresh, self._flight = float(SMSS), float(MAX_CWND), 0
        self._tokens, self._token_time = float(SMSS), time.monotonic()
        self._srtt, self._rttvar, self._rto = None, 0., 1.
        self._latest_rtt = self._min_rtt = None
        self._closing, self._close_sent, self._close_acked = False, False, False
        self._close_code, self._remote_closed = 0, False
        self._remote_close_sequence = None
        self._received_records = self._retransmissions = 0

    def _check_live(self):
        self._check_owner()
        if self._released:
            raise RuntimeError("session carrier lease is released")
        if self._failure is not None:
            raise RuntimeError("session is closed after failure") from self._failure
        if self._guard is not None:
            try:
                self._guard.check_active()
            except Exception as exc:
                self._abort(exc)
                raise

    def _firewall_frame(self, kind, size=0, *, outbound=False):
        """A policy denial is terminal; silently dropping stream bytes is unsafe."""
        if self._guard is not None:
            try:
                self._guard.check_frame(kind, size, outbound=outbound)
            except Exception as exc:
                self._abort(exc)
                raise

    @contextmanager
    def _firewall_boundary(self):
        """Commit one send/delivery atomically with firewall policy replacement."""
        with ExitStack() as stack:
            if self._guard is not None:
                try:
                    stack.enter_context(self._guard.decision_boundary())
                except Exception as exc:
                    self._abort(exc)
                    raise
            yield

    def _release_guard(self):
        if self._guard is not None:
            guard, self._guard = self._guard, None
            guard.close()

    def _check_application(self):
        self._check_live()
        if self._tx_next >= RECORD_LIMIT - CLOSE_RESERVE or self._feedback_next >= RECORD_LIMIT - CLOSE_RESERVE:
            error = crypto.SecurityLimitError("session record budget requires a new connection")
            self._abort(error)
            raise error
        if self._closing or self._remote_closed or self._close_acked:
            raise RuntimeError("session is closing")

    def _abort(self, error):
        self._failure = error
        self._pending.clear()
        self._charged.clear()
        self._oldest_loss_candidate = None
        self._deadlines.clear()
        self._repairs.clear()
        self._rescue = self._recover_through = None
        self._opens.clear()
        self._credits.clear()
        self._events.clear()
        for queue in self._direct:
            queue.clear()
        for stream in self._streams.values():
            stream.queue.clear()
            stream.rx_parts.clear()
        self._queued_bytes = self._queued_items = self._rx_items = self._flight = 0
        self._ack_due = False
        self._data = self._feedback = None
        self._release()

    def _release(self):
        self._release_guard()
        if not self._released:
            self._released = True
            if self._stack is not None:
                stack, self._stack = self._stack, None
                stack.close()

    @crypto._exclusive
    def release(self):
        """Release the carrier lease; it does not close the caller's socket."""
        self._release()
        self._data = self._feedback = None

    @crypto._exclusive
    def __enter__(self):
        self._check_live()
        return self

    @crypto._exclusive
    def __exit__(self, *_):
        self._release()
        self._data = self._feedback = None
        return False

    @property
    def closed(self):
        self._check_owner()
        return self._released or self._failure is not None or self._remote_closed or self._close_acked

    @property
    def pending(self):
        self._check_owner()
        if self._released or self._failure is not None:
            return False
        if self._remote_closed or self._close_acked:
            return self._ack_due
        return bool(self._pending or self._opens or self._credits or self._queued_items or self._ack_due
                    or (self._closing and not self._close_sent)
                    or any((s.tx_finish or s.tx_reset is not None) and not s.tx_terminal_sent
                           for s in self._streams.values()))

    def is_idle(self):
        self._check_owner()
        return not self.pending

    @property
    def suite(self):
        return self.__suite

    @property
    def stats(self):
        self._check_owner()
        return dict(suite=self.suite, sent_records=self._tx_next, received_records=self._received_records,
                    retransmissions=self._retransmissions, sent_bytes=self._sent_bytes,
                    received_bytes=self._received_bytes, handshakes=1,
                    tx_records=self._tx_next, rx_records=self._received_records,
                    tx_bytes=self._sent_bytes, rx_bytes=self._received_bytes,
                    queued_bytes=self._queued_bytes, queued_items=self._queued_items,
                    received_items=self._rx_items, flight_bytes=self._flight,
                    cwnd=int(self._cwnd), cwnd_bytes=int(self._cwnd),
                    ssthresh_bytes=int(self._ssthresh), streams=len(self._streams),
                    pending_records=len(self._pending), repair_records=len(self._repairs),
                    srtt_seconds=self._srtt, latest_rtt_seconds=self._latest_rtt,
                    min_rtt_seconds=self._min_rtt, rttvar_seconds=self._rttvar,
                    rto_seconds=self._rto, recovery_active=self._recover_through is not None,
                    rescue_record=self._rescue, fast_loss_records=self._fast_loss_records,
                    fast_retransmissions=self._fast_retransmissions,
                    timeout_events=self._timeout_events, recovery_events=self._recovery_events)

    def _reserve(self, size, count):
        if (self._queued_bytes + size > MAX_QUEUED_BYTES or self._queued_items + count > MAX_ITEMS):
            raise BufferError("session application send queue is full")

    @crypto._exclusive
    def queue_direct(self, data, priority=Priority.NORMAL):
        self._check_application()
        priority = _priority(priority)
        if type(data) is not bytes or len(data) > MAX_PAYLOAD:
            raise ValueError("Direct data must be immutable bytes of length 0..1000")
        self._reserve(len(data), 1)
        if self._next_direct > MAX_OFFSET:
            raise crypto.SecurityLimitError("Direct ID space exhausted")
        self._firewall_frame("direct", len(data), outbound=True)
        identifier = self._next_direct
        self._next_direct += 1
        self._direct[priority].append((identifier, data))
        self._queued_bytes += len(data)
        self._queued_items += 1
        return identifier

    @crypto._exclusive
    def open_stream(self, priority=Priority.NORMAL):
        self._check_application()
        priority = _priority(priority)
        if sum(state.local for state in self._streams.values()) >= MAX_STREAMS:
            raise BufferError("session lifetime stream limit reached")
        self._firewall_frame("stream_open", outbound=True)
        identifier = self._next_stream
        self._next_stream += 2
        self._streams[identifier] = _Stream(priority, True)
        self._opens.append(identifier)
        return identifier

    def _stream(self, stream):
        if type(stream) is not int or stream not in self._streams:
            raise ValueError("unknown stream")
        return self._streams[stream]

    @crypto._exclusive
    def write_stream(self, stream, data):
        self._check_application()
        state = self._stream(stream)
        if state.tx_finish or state.tx_reset is not None:
            raise ValueError("stream sending half is finished or reset")
        if type(data) is not bytes:
            raise TypeError("stream data must be immutable bytes")
        count = (len(data) + MAX_PAYLOAD - 1) // MAX_PAYLOAD
        self._reserve(len(data), count)
        queued = sum(map(len, state.queue))
        if len(data) > MAX_OFFSET - state.tx_dispatched - queued:
            raise ValueError("stream offset limit exceeded")
        self._firewall_frame("stream_data", len(data), outbound=True)
        state.queue.extend(data[start:start + MAX_PAYLOAD] for start in range(0, len(data), MAX_PAYLOAD))
        self._queued_bytes += len(data)
        self._queued_items += count

    @crypto._exclusive
    def finish_stream(self, stream):
        self._check_application()
        state = self._stream(stream)
        if state.tx_finish or state.tx_reset is not None:
            raise ValueError("stream sending half is already finished or reset")
        state.tx_finish = True

    @crypto._exclusive
    def reset_stream(self, stream, code=0):
        self._check_application()
        state = self._stream(stream)
        code = _code(code)
        if state.tx_terminal_sent or state.tx_reset is not None:
            raise ValueError("stream sending half is already finished or reset")
        self._queued_bytes -= sum(map(len, state.queue))
        self._queued_items -= len(state.queue)
        state.queue.clear()
        state.tx_finish, state.tx_reset = False, code

    def _start_close(self, code):
        if self._closing:
            return
        self._closing, self._close_code = True, code

    @crypto._exclusive
    def close(self, code=0):
        """Drain queued work before CLOSE; its acknowledgment emits Closed once."""
        self._check_live()
        self._start_close(_code(code))

    def _next_frame(self):
        if self._close_sent:
            return None
        if self._remote_closed:
            return None
        if self._tx_next >= RECORD_LIMIT - CLOSE_RESERVE or self._feedback_next >= RECORD_LIMIT - CLOSE_RESERVE:
            raise crypto.SecurityLimitError("session record budget requires a new connection")
        control = None
        if self._opens:
            identifier = self._opens[0]
            state = self._streams[identifier]
            control = bytes([STREAM_OPEN]) + struct.pack("!QB", identifier, state.priority), ("open", identifier)
        elif self._credits:
            stream = next(iter(self._credits))
            consumed = self._streams[stream].rx_consumed if stream else 0
            control = (bytes([CREDIT]) + struct.pack("!QQQ", self._consumed, stream, consumed),
                       ("credit", stream, self._consumed, consumed))
        else:
            for identifier, state in self._streams.items():
                if state.tx_terminal_sent or (state.local and not state.open_acked):
                    continue
                if state.tx_reset is not None:
                    control = (bytes([STREAM_RESET]) + struct.pack("!QQH", identifier, state.tx_dispatched, state.tx_reset),
                               ("reset", identifier))
                    break
                if state.tx_finish and not state.queue:
                    control = bytes([STREAM_FIN]) + struct.pack("!QQ", identifier, state.tx_dispatched), ("fin", identifier)
                    break
        if control is not None and self._control_burst < 8:
            return control
        application_room = not self._pending or self._tx_next < next(iter(self._pending)) + SPAN - CONTROL_SLOTS
        runnable = ([], [], [])
        if application_room and self._queued_items:
            available = CONNECTION_CREDIT + self._peer_consumed - self._sent_bytes
            for priority, queue in enumerate(self._direct):
                if queue and len(queue[0][1]) <= available:
                    runnable[priority].append(0)
            for identifier, state in self._streams.items():
                if (state.queue and (not state.local or state.open_acked)
                        and len(state.queue[0]) <= min(available, STREAM_CREDIT + state.tx_consumed - state.tx_dispatched)):
                    runnable[state.priority].append(identifier)
        for advance in range(len(_WEIGHTS)) if any(runnable) else ():
            slot = (self._schedule_slot + advance) % len(_WEIGHTS)
            priority = _WEIGHTS[slot]
            channels = runnable[priority]
            if not channels:
                continue
            after = [identifier for identifier in channels if identifier > self._schedule_channel[priority]]
            channel = min(after or channels)
            schedule = (slot + 1) % len(_WEIGHTS), priority, channel
            if channel == 0:
                identifier, data = self._direct[priority][0]
                return bytes([DIRECT]) + struct.pack("!QBH", identifier, priority, len(data)) + data, ("direct", *schedule)
            state = self._streams[channel]
            data = state.queue[0]
            return bytes([STREAM_DATA]) + struct.pack("!QQH", channel, state.tx_dispatched, len(data)) + data, ("data", *schedule)
        if control is not None:
            return control
        if (self._closing and not self._pending and not self._queued_items
                and not any((state.tx_finish or state.tx_reset is not None) and not state.tx_terminal_sent
                            for state in self._streams.values())):
            return bytes([CLOSE]) + self._close_code.to_bytes(2, "big"), ("close",)
        return None

    def _commit_frame(self, action):
        kind = action[0]
        self._control_burst = 0 if kind in ("direct", "data") else min(8, self._control_burst + 1)
        if kind == "close":
            self._close_sent = True
            return CLOSE, 0
        if kind == "open":
            identifier = self._opens.popleft()
            self._streams[identifier].open_sent = True
            return STREAM_OPEN, identifier
        if kind == "credit":
            _, stream, self._advertised, consumed = action
            del self._credits[stream]
            if stream:
                self._streams[stream].rx_advertised = consumed
            return CREDIT, 0
        if kind in ("fin", "reset"):
            self._streams[action[1]].tx_terminal_sent = True
            return (STREAM_FIN if kind == "fin" else STREAM_RESET), action[1]
        _, slot, priority, channel = action
        self._schedule_slot, self._schedule_channel[priority] = slot, channel
        if kind == "direct":
            _, data = self._direct[priority].popleft()
            frame_kind = DIRECT
        else:
            state = self._streams[channel]
            data = state.queue.popleft()
            state.tx_dispatched += len(data)
            frame_kind = STREAM_DATA
        self._queued_items -= 1
        self._queued_bytes -= len(data)
        self._sent_bytes += len(data)
        return frame_kind, channel

    @property
    def _rate(self):
        return self._cwnd / max(.001, self._srtt if self._srtt is not None else .1)

    def _refresh(self, now):
        rate = self._rate
        capacity = max(2 * SMSS, min(64 * SMSS, rate * .002))
        self._tokens = min(capacity, self._tokens + max(0., now - self._token_time) * rate)
        self._token_time = now

    def _sample(self, rtt):
        rtt = max(.000001, rtt)
        self._latest_rtt = rtt
        self._min_rtt = rtt if self._min_rtt is None else min(self._min_rtt, rtt)
        if self._srtt is None:
            self._srtt, self._rttvar = rtt, rtt / 2
        else:
            self._rttvar = .75 * self._rttvar + .25 * abs(self._srtt - rtt)
            self._srtt = .875 * self._srtt + .125 * rtt
        self._rto = max(.2, min(4., self._srtt + max(RTO_CLOCK_GRANULARITY, 4 * self._rttvar)))

    def _timer(self):
        while self._deadlines:
            deadline, sequence = self._deadlines[0]
            entry = self._pending.get(sequence)
            if entry is not None and entry.deadline == deadline:
                return deadline
            heappop(self._deadlines)
        return math.inf

    def _schedule_deadline(self, sequence, deadline):
        self._pending[sequence].deadline = deadline
        heappush(self._deadlines, (deadline, sequence))
        # ACKs and fast repairs can leave stale entries behind a live minimum.
        # Compact periodically to keep the index bounded by the pending window.
        if len(self._deadlines) > 2 * len(self._pending) + 64:
            self._deadlines = [(entry.deadline, number) for number, entry in self._pending.items()
                               if entry.deadline != math.inf]
            heapify(self._deadlines)

    def _enter_recovery(self):
        if self._recover_through is None:
            self._recover_through = self._tx_next - 1
            self._after_timeout = False
            self._ssthresh = max(2 * SMSS, self._cwnd / 2)
            self._cwnd = min(self._cwnd, self._ssthresh)
            self._recovery_events += 1

    def _loss_delay(self):
        return max(self._srtt or .1, self._latest_rtt or 0.) + max(.001, (self._min_rtt or .1) / 4)

    def _loss_candidates(self):
        if self._rescue is not None or len(self._evidence) < 3:
            return ()
        cutoff = self._evidence[0]
        return self._charged_before(cutoff)

    def _charged_before(self, cutoff):
        for number in self._charged:
            entry = self._pending[number]
            if entry.transmission >= cutoff:
                break
            if self._recover_through is None or entry.fast_episode != self._recover_through:
                yield number, entry

    def _loss_timer(self):
        oldest = self._oldest_loss_candidate
        if oldest is None:
            oldest = min((entry.last_sent for _, entry in self._loss_candidates()), default=math.inf)
            self._oldest_loss_candidate = oldest
        return oldest + self._loss_delay() if oldest != math.inf else math.inf

    def _recovery_timer(self):
        return min(self._timer(), self._loss_timer())

    def _fast_loss(self, now):
        if now < self._loss_timer():
            return
        delay = self._loss_delay()
        eligible = [(number, entry) for number, entry in self._loss_candidates()
                    if now >= entry.last_sent + delay]
        for number, entry in eligible:
            self._enter_recovery()
            self._flight -= entry.charge
            entry.charge = 0
            del self._charged[number]
            entry.fast_episode, entry.fast_repair = self._recover_through, True
            # Keep the original deadline while a repair waits for congestion
            # space. RTO remains the bounded escape from a stalled flight.
            self._repairs[number] = None
            self._fast_loss_records += 1
        if eligible:
            self._oldest_loss_candidate = None
            self._repairs = OrderedDict.fromkeys(sorted(self._repairs))

    def _timeout(self):
        self._oldest_loss_candidate = None
        self._enter_recovery()
        self._cwnd = float(SMSS)
        self._rto = min(4., self._rto * 2)
        self._after_timeout = True
        self._timeout_events += 1
        self._flight = 0
        self._deadlines.clear()
        self._charged.clear()
        self._repairs = OrderedDict.fromkeys(self._pending)
        self._rescue = next(iter(self._pending), None)
        for entry in self._pending.values():
            entry.charge, entry.deadline = 0, math.inf
            entry.fast_repair = False

    def _remember_echo(self, raw):
        self._echoes[hashlib.sha256(raw).digest()] = None
        while len(self._echoes) > 2 * crypto.SESSION_REPLAY:
            self._echoes.popitem(last=False)

    def _send_one(self, end):
        now = time.monotonic()
        if self._tx_next >= RECORD_LIMIT - CLOSE_RESERVE or self._feedback_next >= RECORD_LIMIT - CLOSE_RESERVE:
            raise crypto.SecurityLimitError("session record budget requires a new connection")
        self._refresh(now)
        if now >= self._timer():
            self._timeout()
        else:
            self._fast_loss(now)
        if self._repairs:
            sequence = next(iter(self._repairs))
            if self._rescue is not None and sequence != self._rescue:
                return self._recovery_timer(), False
            entry = self._pending[sequence]
            if entry.attempts >= MAX_ATTEMPTS:
                raise TimeoutError("session retransmission attempts exhausted")
            raw, action = entry.raw, None
            cost = len(raw)
        else:
            if (self._close_acked or self._rescue is not None
                    or (self._pending and self._tx_next >= next(iter(self._pending)) + SPAN)):
                return self._recovery_timer(), False
            frame = self._next_frame()
            if frame is None:
                return self._recovery_timer(), False
            plain, action = frame
            cost = w.HEADER.size + 24 + len(plain)
        if cost > self._cwnd - self._flight:
            return self._recovery_timer(), False
        if cost > self._tokens:
            return min(self._recovery_timer(), now + (cost - self._tokens) / self._rate), False
        t.remaining(end)
        if action is not None:
            if self._tx_next >= RECORD_LIMIT:
                raise crypto.SecurityLimitError("session data record budget exhausted")
            raw = self._data.seal(plain)
            if t._sequence(raw) != self._tx_next:
                raise crypto.ProtocolError("reliable lane counter diverged")
            kind, stream = self._commit_frame(action)
            sequence = self._tx_next
            self._tx_next += 1
            entry = _Sent(raw, kind, stream)
            self._pending[sequence] = entry
            self._remember_echo(raw)
        try:
            with self._firewall_boundary():
                t._write(self.sock, self.addr, raw, end)
        except TimeoutError:
            # Poll ticks are soft. Keep the exact sealed record scheduled for
            # the next tick, without charging flight or a physical attempt.
            self._repairs[sequence] = None
            self._repairs.move_to_end(sequence, last=False)
            raise
        except OSError as exc:
            if exc.errno not in t.ASYNC_ROUTE_ERRORS:
                raise
        if entry.attempts:
            self._retransmissions += 1
            self._fast_retransmissions += int(entry.fast_repair)
        self._repairs.pop(sequence, None)
        self._serial += 1
        entry.transmission, entry.fast_repair = self._serial, False
        entry.attempts += 1
        entry.last_sent, entry.charge = now, cost
        self._schedule_deadline(sequence, now + self._rto)
        self._charged[sequence] = None
        self._flight += cost
        self._tokens -= cost
        return now, True

    def _acknowledge(self, plain):
        base, mask = _decode_ack(plain, self._tx_next)
        now = time.monotonic()
        newly = []
        limit = base + mask.bit_length()
        for sequence in self._pending:
            if sequence >= limit:
                break
            if sequence < base or (mask >> (sequence - base)) & 1:
                newly.append(sequence)
        if not newly:
            return
        # A new ACK can remove a candidate or move the evidence cutoff.
        # Fresh sends and repairs have serials newer than all witnesses.
        self._oldest_loss_candidate = None
        self._refresh(now)
        growth, sample = 0, None
        recovering = self._recover_through is not None
        retarget_rescue = False
        for sequence in newly:
            entry = self._pending.pop(sequence)
            self._charged.pop(sequence, None)
            self._repairs.pop(sequence, None)
            if sequence == self._rescue:
                retarget_rescue = entry.charge == 0
                self._rescue = None
            growth += entry.charge
            self._flight -= entry.charge
            if entry.attempts == 1:
                sample = max(sample or entry.last_sent, entry.last_sent)
                # One record per physical datagram. Repeated snapshots and
                # ambiguous retransmitted records never create new witnesses.
                if entry.transmission not in self._evidence:
                    self._evidence = sorted((*self._evidence, entry.transmission))[-3:]
            if entry.kind == STREAM_OPEN:
                self._streams[entry.stream].open_acked = True
            elif entry.kind == CLOSE:
                if not self._close_acked and not self._remote_closed:
                    self._events.append(Event("Closed", code=self._close_code))
                self._close_acked = True
        if retarget_rescue:
            self._rescue = next(iter(self._pending), None)
        if sample is not None:
            self._sample(now - sample)
        if growth and self._rescue is None and (not recovering or self._after_timeout):
            slow = min(growth, max(0., self._ssthresh - self._cwnd))
            self._cwnd += slow
            self._cwnd = min(MAX_CWND, self._cwnd + SMSS * (growth - slow) / self._cwnd)
        oldest = next(iter(self._pending), self._tx_next)
        if self._recover_through is not None and oldest > self._recover_through:
            self._recover_through, self._after_timeout = None, False
        self._fast_loss(now)
        if self._close_acked:
            self._pending.clear()
            self._charged.clear()
            self._oldest_loss_candidate = None
            self._deadlines.clear()
            self._repairs.clear()
            self._rescue = None
            self._recover_through = None
            self._flight = 0

    def _validate_frame(self, frame):
        kind = frame[0]
        if kind == DIRECT:
            size = len(frame[3])
            if self._rx_items >= MAX_ITEMS:
                raise _Backpressure
            if self._received_bytes + size > CONNECTION_CREDIT + self._consumed:
                raise crypto.ProtocolError("Direct exceeded connection byte credit")
            return
        if kind == STREAM_OPEN:
            _, identifier, _ = frame
            expected = 1 if self._server else 0
            if (identifier % 2 != expected or identifier in self._streams
                    or sum(not state.local for state in self._streams.values()) >= MAX_STREAMS):
                raise crypto.ProtocolError("invalid/reused stream ID or stream limit")
            return
        if kind == CREDIT:
            _, connection, identifier, consumed = frame
            if connection > self._sent_bytes or consumed > connection:
                raise crypto.ProtocolError("CREDIT consumes undispatched bytes")
            if identifier:
                state = self._streams.get(identifier)
                if (state is None or (state.local and not state.open_sent) or consumed > state.tx_dispatched):
                    raise crypto.ProtocolError("CREDIT references an unknown extent")
            return
        if kind == CLOSE:
            return
        state = self._streams.get(frame[1])
        if state is None:
            raise crypto.ProtocolError("frame references an unopened stream")
        if kind == STREAM_DATA:
            _, _, offset, data = frame
            stop = offset + len(data)
            if state.rx_reset is not None:
                if stop > state.rx_final:
                    raise crypto.ProtocolError("DATA exceeds reset extent")
                return
            if self._rx_items >= MAX_ITEMS:
                raise _Backpressure
            if ((state.rx_final is not None and stop > state.rx_final) or offset < state.rx_prefix
                    or any(offset < start + len(part) and start < stop for start, part in state.rx_parts.items())):
                raise crypto.ProtocolError("conflicting or overlapping stream DATA")
            if (state.rx_received + len(data) > STREAM_CREDIT + state.rx_consumed
                    or self._received_bytes + len(data) > CONNECTION_CREDIT + self._consumed
                    or stop > STREAM_CREDIT + state.rx_consumed):
                raise crypto.ProtocolError("stream DATA exceeded byte credit")
            return
        final = frame[2]
        if (state.rx_final is not None or final < state.rx_maximum
                or final > STREAM_CREDIT + state.rx_consumed):
            raise crypto.ProtocolError("duplicate or inconsistent stream terminal frame")
        if kind == STREAM_RESET:
            missing = final - state.rx_received
            if missing < 0 or self._received_bytes + missing > CONNECTION_CREDIT + self._consumed:
                raise crypto.ProtocolError("RESET exceeds connection credit")

    def _credit(self, identifier, *, force=False):
        if self._close_sent or self._close_acked or self._remote_closed:
            return
        state = self._streams[identifier] if identifier else None
        if force or (state is not None and state.rx_final is None
                     and state.rx_consumed - state.rx_advertised >= CREDIT_STREAM_STEP):
            self._credits[identifier] = None
        elif not self._credits and self._consumed - self._advertised >= CREDIT_CONNECTION_STEP:
            self._credits[0] = None

    def _finish_receive(self, identifier, state):
        if (state.rx_final is not None and state.rx_prefix == state.rx_final
                and not state.rx_finished and state.rx_reset is None):
            state.rx_finished = True
            self._events.append(Event("StreamFinished", stream=identifier, offset=state.rx_final))

    def _apply_frame(self, frame, sequence):
        kind = frame[0]
        if kind == DIRECT:
            _, identifier, priority, data = frame
            self._received_bytes += len(data)
            self._rx_items += 1
            self._events.append(Event("Direct", data=data, id=identifier, priority=Priority(priority)))
        elif kind == STREAM_OPEN:
            _, identifier, priority = frame
            self._streams[identifier] = _Stream(priority, False, open_acked=True, open_sent=True)
            self._events.append(Event("StreamOpened", stream=identifier, priority=Priority(priority)))
        elif kind == STREAM_DATA:
            _, identifier, offset, data = frame
            state = self._streams[identifier]
            if state.rx_reset is not None:
                return
            state.rx_received += len(data)
            state.rx_maximum = max(state.rx_maximum, offset + len(data))
            self._received_bytes += len(data)
            self._rx_items += 1
            state.rx_parts[offset] = data
            while state.rx_prefix in state.rx_parts:
                start = state.rx_prefix
                part = state.rx_parts.pop(start)
                state.rx_prefix += len(part)
                self._events.append(Event("StreamData", stream=identifier, data=part, offset=start))
            self._finish_receive(identifier, state)
        elif kind == STREAM_FIN:
            _, identifier, final = frame
            state = self._streams[identifier]
            state.rx_final = final
            self._finish_receive(identifier, state)
        elif kind == STREAM_RESET:
            _, identifier, final, code = frame
            state = self._streams[identifier]
            if state.rx_reset is not None:
                return
            self._received_bytes += final - state.rx_received
            self._consumed += final - state.rx_consumed
            self._rx_items -= len(state.rx_parts)
            state.rx_parts.clear()
            kept = deque()
            for event in self._events:
                if event.stream == identifier and event.kind in ("StreamData", "StreamFinished"):
                    if event.kind == "StreamData":
                        self._rx_items -= 1
                else:
                    kept.append(event)
            self._events = kept
            state.rx_received = state.rx_consumed = state.rx_prefix = state.rx_maximum = final
            state.rx_final, state.rx_reset, state.rx_finished = final, code, True
            self._credit(identifier, force=True)
            self._events.append(Event("StreamReset", stream=identifier, code=code, offset=final))
        elif kind == CREDIT:
            _, connection, identifier, consumed = frame
            self._peer_consumed = max(self._peer_consumed, connection)
            if identifier:
                state = self._streams[identifier]
                state.tx_consumed = max(state.tx_consumed, consumed)
        elif kind == CLOSE:
            if not self._remote_closed:
                self._remote_closed = True
                self._remote_close_sequence = sequence
                # The terminal event lets an application stop polling. Its ACK
                # must leave before that event even inside the response interval.
                self._feedback_at = 0.
                self._pending.clear()
                self._charged.clear()
                self._oldest_loss_candidate = None
                self._deadlines.clear()
                self._repairs.clear()
                self._rescue = self._recover_through = None
                self._flight = 0
                self._opens.clear()
                self._credits.clear()
                for queue in self._direct:
                    queue.clear()
                for state in self._streams.values():
                    state.queue.clear()
                    state.tx_terminal_sent = True
                self._queued_bytes = self._queued_items = 0
                self._events.append(Event("Closed", code=frame[1]))

    def _snapshot(self):
        mask = 0
        for sequence in self._rx_seen:
            mask |= 1 << (sequence - self._rx_base)
        bitmap = mask.to_bytes((mask.bit_length() + 7) // 8, "little")
        return bytes([ACK]) + struct.pack("!QH", self._rx_base, len(bitmap)) + bitmap

    def _schedule_ack(self, *, fresh):
        if fresh:
            self._ack_stale = True
        elif not self._ack_stale and self._snapshot() != self._ack_plain:
            raise crypto.ProtocolError("duplicate changed the ACK state")
        self._ack_due = True

    def _seal_ack(self):
        if not self._ack_stale:
            return
        plain = self._snapshot()
        if plain != self._ack_plain:
            if self._feedback_next >= RECORD_LIMIT - CLOSE_RESERVE:
                raise crypto.SecurityLimitError("session feedback record budget exhausted")
            image = self._feedback.seal(plain)
            if t._sequence(image) != self._feedback_next:
                raise crypto.ProtocolError("feedback lane counter diverged")
            self._feedback_next += 1
            self._ack_image, self._ack_plain = image, plain
            self._remember_echo(image)
        self._ack_stale = False

    def _send_ack(self, end):
        now = time.monotonic()
        if self._ack_due and now >= self._feedback_at:
            self._seal_ack()
            try:
                with self._firewall_boundary():
                    t._write(self.sock, self.addr, self._ack_image, end)
            except OSError as exc:
                if exc.errno not in t.ASYNC_ROUTE_ERRORS:
                    raise
            # A scheduling tick can expire inside the write. Leave the
            # authenticated ACK pending for the next pump in that case.
            self._feedback_at = now + FEEDBACK_INTERVAL
            self._ack_due = False
        return self._feedback_at if self._ack_due else math.inf

    def _receive(self, packet, end):
        addr, kind, sid, _, raw = packet
        if addr != self.addr or kind != w.RECORD:
            return
        if self._opening is not None and sid == self._base_sid:
            opened, ready = self._opening
            if hmac.compare_digest(raw, opened) and time.monotonic() >= self._ready_next:
                self._ready_next = time.monotonic() + t.RESPACING
                with self._firewall_boundary():
                    t._write(self.sock, self.addr, ready, end)
            return
        if sid not in (self._data_sid, self._feedback_sid):
            return
        sequence = t._sequence(raw)
        outstanding = self._pending.get(sequence) if sid == self._data_sid else None
        if outstanding is not None and hmac.compare_digest(raw, outstanding.raw):
            return
        if hashlib.sha256(raw).digest() in self._echoes:
            return
        if sid == self._feedback_sid:
            try:
                plain = self._feedback.open(raw, validate=lambda clear, _: _decode_ack(clear, self._tx_next))
            except (ValueError, InvalidTag):
                return
            self._acknowledge(plain)
            return
        previous = self._received_images.get(sequence)
        if previous is not None:
            if hmac.compare_digest(raw, previous):
                self._schedule_ack(fresh=False)
            return
        if self._remote_closed or self._close_acked:
            return
        if sequence < self._rx_base or sequence >= self._rx_base + SPAN:
            return
        frame = None
        def validate(clear, _):
            nonlocal frame
            frame = _decode(clear)
            self._validate_frame(frame)
            if frame[0] == DIRECT:
                self._firewall_frame("direct", len(frame[3]))
            elif frame[0] == STREAM_OPEN:
                self._firewall_frame("stream_open")
            elif frame[0] == STREAM_DATA:
                self._firewall_frame("stream_data", len(frame[3]))
        try:
            self._data.open(raw, validate=validate)
        except (ValueError, InvalidTag, _Backpressure):
            return
        self._apply_frame(frame, sequence)
        self._received_records += 1
        self._received_images[sequence] = raw
        while len(self._received_images) > crypto.SESSION_REPLAY:
            self._received_images.popitem(last=False)
        self._rx_seen.add(sequence)
        while self._rx_base in self._rx_seen:
            self._rx_seen.remove(self._rx_base)
            self._rx_base += 1
        self._schedule_ack(fresh=True)

    def _event(self):
        with self._firewall_boundary():
            event = self._events.popleft()
            if event.kind in ("Direct", "StreamData"):
                self._rx_items -= 1
                self._consumed += len(event.data)
                if event.kind == "StreamData":
                    self._streams[event.stream].rx_consumed += len(event.data)
                self._credit(event.stream)
            elif event.kind == "Closed":
                # Keep revocation effective while earlier admitted application
                # events await delivery. The ACK cache can outlive the guard.
                self._release_guard()
            return event

    @crypto._exclusive
    def poll(self, deadline):
        """Drive both directions until an event or an absolute deadline tick.

        Closed leaves the ACK cache usable until release. Applications may keep
        polling for a bounded linger to answer a peer's final-record retries.
        """
        return self._poll(deadline, stop_when_flushed=False)

    @crypto._exclusive
    def poll_until_flushed(self, deadline):
        """Drive until an event, flushed transport work or the deadline.

        A flush indicates transport progress only. It does not confirm an
        application result or imply that a peer dispatched a request.
        """
        return self._poll(deadline, stop_when_flushed=True)

    def _poll(self, deadline, *, stop_when_flushed):
        self._check_live()
        if type(deadline) not in (float, int) or not math.isfinite(deadline):
            raise ValueError("poll requires a finite absolute monotonic deadline")
        if deadline <= time.monotonic():
            return None
        try:
            due_polls = 2
            while time.monotonic() < deadline:
                # A policy replacement also stops already queued output during
                # a long pump call, before another physical dispatch.
                self._check_live()
                due = time.monotonic() >= self._recovery_timer()
                if not due:
                    due_polls = 2
                if due and due_polls:
                    due_polls -= 1
                    try:
                        packet = t.read_packet(self.sock, deadline, poll=True, soft=True, suite=self.suite)
                    except TimeoutError:
                        due_polls = 0
                    except OSError as exc:
                        if exc.errno not in t.ASYNC_ROUTE_ERRORS:
                            raise
                    else:
                        self._receive(packet, deadline)
                        continue
                feedback_wake = self._send_ack(deadline)
                send_wake, sent = self._send_one(deadline)
                # Delivering an event consumes bytes, and queues credit for the
                # next poll. Existing events never depend on receiving more IO.
                if self._events:
                    return self._event()
                if stop_when_flushed and not self.pending:
                    return None
                now = time.monotonic()
                if now >= deadline:
                    return None
                wake = min(deadline, feedback_wake, send_wake)
                try:
                    if sent or wake <= now:
                        packet = t.read_packet(self.sock, deadline, poll=True, soft=True, suite=self.suite)
                    else:
                        packet = t.read_packet(self.sock, wake, soft=True, suite=self.suite)
                except TimeoutError:
                    continue
                except OSError as exc:
                    if exc.errno not in t.ASYNC_ROUTE_ERRORS:
                        raise
                    continue
                self._receive(packet, deadline)
            return None
        except TimeoutError as exc:
            # Only exhaustion is terminal; a caller's tick may expire during IO.
            if time.monotonic() >= deadline:
                return None
            self._abort(exc)
            raise
        except BaseException as exc:
            self._abort(exc)
            raise


class _SessionAdmission(t._Admission):
    """Reuse bounded V5 authentication, selecting only authenticated V6 OPEN."""

    def __init__(self, *args, firewall=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.firewall = firewall
        self._selected_guard = None

    def take_guard(self):
        """Transfer the selected session's guard to its Connection owner."""
        guard, self._selected_guard = self._selected_guard, None
        return guard

    def close(self):
        guard = self.take_guard()
        if guard is not None:
            guard.close()

    def packet(self, sock, packet, now, end):
        addr, kind, sid, _, raw = packet
        try:
            w.parse(raw, self.suite)
        except ValueError:
            return None
        if kind != w.RECORD:
            return super().packet(sock, packet, now, end)
        ctx = self.contexts.get((addr, sid))
        if ctx is None or ctx.records is None or raw in ctx.established.packets:
            return None
        def validate(clear, sequence):
            if clear != OPEN or sequence != 0:
                raise crypto.ProtocolError("invalid authenticated session OPEN")
        try:
            ctx.records.open(raw, validate=validate)
        except (ValueError, InvalidTag):
            return None
        except (crypto.ProtocolError, crypto.SecurityLimitError):
            del self.contexts[addr, sid]
            return None
        guard = None
        try:
            t.remaining(end)
            if self.firewall is not None:
                # This pin is proven by AUTH and OPEN; wire headers never supply
                # a trusted peer identity to the firewall.
                fingerprint = hashlib.sha256(self.peer.public_bytes_raw()).hexdigest()
                try:
                    guard = self.firewall.open_session(fingerprint, addr, "inbound", self.suite)
                except PermissionError:
                    del self.contexts[addr, sid]
                    return None
            with ExitStack() as boundary:
                if guard is not None:
                    try:
                        boundary.enter_context(guard.decision_boundary())
                    except PermissionError:
                        del self.contexts[addr, sid]
                        return None
                ready = ctx.records.seal(READY)
                lanes = ctx.records.export_session()
                del self.contexts[addr, sid]
                t._write(sock, addr, ready, end)
                if self._selected_guard is not None:
                    raise RuntimeError("selected firewall guard was not transferred")
                self._selected_guard, guard = guard, None
                return addr, sid, lanes, (raw, ready)
        finally:
            if guard is not None:
                guard.close()


def _restore_buffer(sock, option, original):
    try:
        sock.setsockopt(socket.SOL_SOCKET, option, original)
    except OSError:
        pass


def _grow_buffers(sock, stack):
    """Request larger per-socket UDP buffers and restore the caller's settings."""
    request = 4 << 20
    scale = 2 if sys.platform.startswith("linux") else 1
    for option in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        try:
            before = sock.getsockopt(socket.SOL_SOCKET, option)
            if type(before) is not int or before >= scale * request:
                continue
            sock.setsockopt(socket.SOL_SOCKET, option, request)
        except OSError:
            continue
        stack.callback(_restore_buffer, sock, option, before // scale)


def _lease(sock, identity, peer, *, listening):
    stack = ExitStack()
    try:
        carrier = stack.enter_context(t._lease(sock, lambda: crypto.distinct_pins(identity, peer)))
        carriers.endpoint(sock.getsockname(), t._socket_family(sock), raw=carrier not in (1, 4), bind=not listening)
        if carrier in (1, 4):
            _grow_buffers(sock, stack)
        return stack, carrier
    except BaseException:
        stack.close()
        raise


def connect(sock, addr, identity, peer, timeout=30, *, suite=1, firewall=None):
    """Authenticate one pinned peer and return a leased persistent Connection."""
    t._check_suite(sock, suite)
    end = t.deadline(timeout)
    stack, carrier = _lease(sock, identity, peer, listening=False)
    guard = None
    try:
        addr = carriers.endpoint(addr, t._socket_family(sock), raw=carrier not in (1, 4))
        budget = t._ProofBudget()
        for attempt in range(3):
            try:
                sid, records = t._handshake(sock, addr, identity, peer, carrier,
                                          crypto.service_id(SERVICE), budget, end, suite=suite, waits=t.SESSION_WAITS)
                break
            except t._FlightTimeout:
                if attempt == 2 or budget.used >= 16 or time.monotonic() >= end:
                    raise
        opened = records.seal(OPEN)
        def ready(kind, _body, raw):
            if kind != w.RECORD:
                return None
            def validate(clear, sequence):
                if clear != READY or sequence != 1:
                    raise crypto.ProtocolError("invalid authenticated session READY")
            records.open(raw, validate=validate)
            return True
        t.exchange(sock, addr, sid, [opened], ready, end, suite=suite, waits=t.SESSION_WAITS)
        if firewall is not None:
            fingerprint = hashlib.sha256(peer.public_bytes_raw()).hexdigest()
            guard = firewall.open_session(fingerprint, addr, "outbound", suite)
        with guard.decision_boundary() if guard is not None else nullcontext():
            return Connection(sock, addr, sid, records.export_session(), stack, guard=guard)
    except BaseException:
        if guard is not None:
            guard.close()
        stack.close()
        raise


def accept(sock, identity, peer, timeout=30, *, suite=1, firewall=None):
    """Accept one authenticated OPEN using bounded cookie and proof admission."""
    t._check_suite(sock, suite)
    end = t.deadline(timeout)
    stack, carrier = _lease(sock, identity, peer, listening=True)
    table, guard = None, None
    try:
        table = _SessionAdmission(identity, peer, os.urandom(32), carrier, time.monotonic(),
                                  crypto.service_id(SERVICE), suite=suite, firewall=firewall)
        while True:
            wake = table.expire(time.monotonic(), end)
            try:
                packet = t.read_packet(sock, wake, hard_end=end, suite=suite)
            except TimeoutError:
                t.remaining(end)
                continue
            except OSError as exc:
                if exc.errno not in t.ASYNC_ROUTE_ERRORS:
                    raise
                t.remaining(end)
                continue
            now = time.monotonic()
            t.remaining(end)
            table.expire(now, end)
            selected = table.packet(sock, packet, now, end)
            if selected is not None:
                addr, sid, lanes, opening = selected
                guard = table.take_guard()
                return Connection(sock, addr, sid, lanes, stack, server=True, opening=opening, guard=guard)
    except BaseException:
        if guard is not None:
            guard.close()
        stack.close()
        raise
    finally:
        if table is not None:
            table.close()
