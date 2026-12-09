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

"""One pinned IPv4 peer, one message, and bounded selective acknowledgement."""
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
import threading
import time

from cryptography.exceptions import InvalidSignature, InvalidTag

from . import carriers, crypto, wire as w

MAX_MESSAGE = 8 * 1024 * 1024
CHUNK = 1100
DATA_FIELDS = struct.Struct("!16sII")
ACK_FIELDS = struct.Struct("!16sIH")
WINDOW = 16
WAITS = (1., 2., 4., 4., 4., 4.)
RESPACING = .1
HORIZON = 26.
PACE = .001
COOKIE_AGE = 30
ESTABLISHED, DATA, ACK, RECEIPT, CLOSE = [bytes([i]) for i in range(1, 6)]
INVALID = (ValueError, InvalidSignature, InvalidTag)
ASYNC_ROUTE_ERRORS = {errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ECONNREFUSED, errno.ECONNRESET}


def udp():
    return carriers.udp()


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
    try:
        packed = socket.inet_pton(socket.AF_INET, host)
    except (TypeError, OSError) as exc:
        raise ValueError("expected a concrete IPv4 address") from exc
    if not 1 <= packed[0] < 224:
        raise ValueError("expected a unicast IPv4 address")
    return socket.inet_ntop(socket.AF_INET, packed)


def _profile(sock):
    if sock.type == socket.SOCK_DGRAM:
        if getattr(sock, "family", None) != socket.AF_INET:
            raise ValueError("UDP carrier requires an IPv4 socket")
        query = getattr(sock, "getsockopt", None)
        if not callable(query) or query(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_DGRAM:
            raise ValueError("UDP carrier requires a datagram socket")
        # A caller wrapping an existing descriptor can specify misleading Python
        # metadata. Prefer the kernel's domain and protocol wherever available.
        domain_option = getattr(socket, "SO_DOMAIN", None)
        if domain_option is not None and query(socket.SOL_SOCKET, domain_option) != socket.AF_INET:
            raise ValueError("UDP carrier requires an IPv4 socket")
        protocol_option = getattr(socket, "SO_PROTOCOL", None)
        if protocol_option is None:
            protocol = getattr(sock, "proto", None)
        else:
            protocol = query(socket.SOL_SOCKET, protocol_option)
        if protocol != socket.IPPROTO_UDP:
            raise ValueError("UDP carrier requires IPPROTO_UDP")
        return 1
    if sock.type == socket.SOCK_RAW and sock.carrier_id in (2, 3):
        return sock.carrier_id
    raise ValueError("unknown IPv4 carrier")


def _endpoint(addr, raw):
    host, port = addr
    if type(port) is not int or not (port == 0 if raw else 1 <= port <= 65535):
        raise ValueError("invalid endpoint port")
    return concrete_ipv4(host), port


def cookie(key, sid, addr, now, carrier):
    stamp = int(now).to_bytes(8, "big")
    path = bytes([carrier]) + socket.inet_aton(addr[0]) + struct.pack("!H", addr[1])
    mac = hmac.digest(key, b"QLP3/cookie\0" + path + sid + stamp, "sha256")
    return stamp + mac


def valid_cookie(key, sid, addr, value, now, carrier):
    if len(value) != 40:
        return False
    issued = int.from_bytes(value[:8], "big")
    return 0 <= int(now) - issued <= COOKIE_AGE and hmac.compare_digest(
        value, cookie(key, sid, addr, issued, carrier))


def read_packet(sock, end, *, hard_end=None):
    hard_end = end if hard_end is None else hard_end
    wake = min(end, hard_end)
    while True:
        sock.settimeout(remaining(wake))
        data, addr = sock.recvfrom(w.MAX_UDP + 1)
        remaining(hard_end)
        try:
            addr = _endpoint(addr, sock.type == socket.SOCK_RAW)
            kind, sid, body = w.parse(data)
        except ValueError:
            continue
        return addr, kind, sid, body, data


def flight(sock, addr, packets, end):
    for data in packets:
        time.sleep(min(PACE, remaining(end)))
        sock.settimeout(remaining(end))
        if sock.sendto(data, addr) != len(data):
            raise OSError("short datagram send")


class CachedFlight:
    """A failed or partial send still spends its transmission opportunity."""

    def __init__(self, packets):
        self.packets = tuple(packets)
        self.cursor = 0
        self.sent = 0
        self.next_send = -math.inf

    def transmit(self, sock, addr, end):
        now = time.monotonic()
        if self.sent == 6 or now < self.next_send:
            return
        self.next_send = now + RESPACING
        self.sent += 1
        for _ in self.packets:
            flight(sock, addr, (self.packets[self.cursor],), end)
            self.cursor = (self.cursor + 1) % len(self.packets)


class _FlightTimeout(TimeoutError):
    pass


def exchange(sock, addr, sid, outgoing, accept, end, collector=None):
    for wait in WAITS:
        try:
            flight(sock, addr, outgoing, end)
        except TimeoutError as exc:
            raise _FlightTimeout("handshake write timed out") from exc
        until = min(end, time.monotonic() + wait)
        while True:
            try:
                wake = min(until, collector.expires) if collector is not None else until
                src, kind, cid, body, raw = read_packet(sock, wake, hard_end=end)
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
        except INVALID as exc:
            self.rejected.add(fingerprint)
            if self.used >= 16:
                raise crypto.SecurityLimitError("SERVER proof verification limit reached") from exc
            return None


def _handshake(sock, addr, identity, peer, carrier, service, budget, end):
    sid = os.urandom(16)
    probe = w.packet(w.PROBE, sid, bytes(40))

    def retry(kind, body, _raw):
        if kind == w.RETRY and len(body) == 40:
            return body

    cookie_value = exchange(sock, addr, sid, [probe], retry, end)
    pending = crypto._ClientOffer(identity, peer, sid, cookie_value, carrier, service)
    offer = [w.packet(w.INIT, sid, cookie_value + f) for f in w.fragments(pending.hello)]
    collector = _TimedCollector(w.SERVER_SIZE)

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

    auth, provisional = exchange(sock, addr, sid, offer, response, end, collector)
    packets = [w.packet(w.AUTH, sid, f) for f in w.fragments(auth)]

    def established(kind, _body, raw):
        if kind == w.RECORD:
            return provisional.confirm(raw)

    return sid, exchange(sock, addr, sid, packets, established, end)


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
        try:
            yield
        finally:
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
        self.outcome, self.message_id, self.digest, self.cause = outcome, message_id, digest, cause
        super().__init__(f"{outcome}: {cause}")


@dataclass
class _Chunk:
    record: bytes
    attempts: int = 0
    first_sent: float = 0.


class _Window:
    def __init__(self, count):
        self.count = count
        self.sent = 0
        self.pending = {}
        self.cwnd = 1.
        self.ssthresh = float(WINDOW)
        self.recover_through = None
        self.srtt = None
        self.rttvar = 0.
        self.rto = 1.
        self.timer = math.inf
        self.last_write = time.monotonic()

    @property
    def base(self):
        return min(self.pending, default=self.sent)

    def may_send(self):
        return (self.sent < min(self.count, self.base + WINDOW)
                and len(self.pending) < int(self.cwnd)
                and (self.base > 0 or self.sent == 0))

    def next_write(self):
        return self.last_write + max(PACE, (self.srtt or 0.) / self.cwnd)

    def loss(self):
        if self.recover_through is None:
            self.ssthresh = max(2., self.cwnd / 2.)
            self.recover_through = self.sent - 1
        self.cwnd = 1.
        self.rto = min(4., self.rto * 2)

    def sample(self, rtt):
        if self.srtt is None:
            self.srtt, self.rttvar = rtt, rtt / 2
        else:
            self.rttvar = .75 * self.rttvar + .25 * abs(self.srtt - rtt)
            self.srtt = .875 * self.srtt + .125 * rtt
        self.rto = max(.2, min(4., self.srtt + max(PACE, 4 * self.rttvar)))

    def acknowledge(self, seq, base, mask, now):
        if (base >= self.count or base > self.sent or mask & 1
                or base + mask.bit_length() > self.sent or seq != base + mask.bit_count()):
            raise crypto.ProtocolError("invalid authenticated ACK snapshot")
        if not 1 <= seq < self.count:
            raise crypto.ProtocolError("invalid authenticated ACK sequence")
        newly = [i for i in self.pending if i < base or (i < base + WINDOW and mask & (1 << (i - base)))]
        if not newly:
            return
        if self.sent == self.count and len(newly) == len(self.pending):
            raise crypto.ProtocolError("ACK would complete transfer without RECEIPT")
        eligible = [i for i in newly if self.pending[i].attempts == 1]
        if eligible:
            self.sample(now - self.pending[max(eligible)].first_sent)
        for i in newly:
            del self.pending[i]
        if self.recover_through is None:
            for _ in newly:
                self.cwnd = min(WINDOW, self.cwnd + (1. if self.cwnd < self.ssthresh else 1. / self.cwnd))
        elif self.base > self.recover_through:
            self.recover_through = None
        self.timer = now + self.rto if self.pending else math.inf


def _send_message(sock, addr, sid, records, message, mid, digest, end, mark_dispatched):
    size = len(message)
    state = _Window(_chunks(size))
    receipt = RECEIPT + mid + size.to_bytes(4, "big") + digest
    echoes = deque(maxlen=WINDOW)
    while True:
        remaining(end)
        now = time.monotonic()
        repair = now >= state.timer
        if repair or state.may_send():
            due = state.next_write()
            if now >= due:
                if repair:
                    chunk = state.pending[state.base]
                    if chunk.attempts >= 6:
                        raise TimeoutError("DATA transmission attempts exhausted")
                    state.loss()
                else:
                    index = state.sent
                    start = index * CHUNK
                    plain = DATA + DATA_FIELDS.pack(mid, start, size) + message[start:start + CHUNK]
                    chunk = _Chunk(records.seal(plain))
                    state.pending[index] = chunk
                    state.sent += 1
                sock.settimeout(remaining(end))
                write = sock.sendto
                now = time.monotonic()
                if not chunk.attempts:
                    chunk.first_sent = now
                chunk.attempts += 1
                if repair or state.timer == math.inf:
                    state.timer = now + state.rto
                mark_dispatched()
                if write(chunk.record, addr) != len(chunk.record):
                    raise OSError("short datagram send")
                echoes.append(chunk.record)
                state.last_write = time.monotonic()
                continue
            wake = min(end, due) if repair else min(end, due, state.timer)
        else:
            wake = min(end, state.timer)
        try:
            src, kind, cid, _, raw = read_packet(sock, wake, hard_end=end)
        except TimeoutError:
            continue
        if (src, cid, kind) != (addr, sid, w.RECORD) or raw in echoes:
            continue
        try:
            clear = records.open(raw)
        except INVALID:
            continue
        remaining(end)
        seq = _sequence(raw)
        if clear == receipt:
            if seq != state.count or state.sent != state.count:
                raise crypto.ProtocolError("premature or missequenced RECEIPT")
            return
        if len(clear) != 1 + ACK_FIELDS.size or clear[:1] != ACK:
            raise crypto.ProtocolError("unexpected authenticated acknowledgement")
        ack_mid, base, mask = ACK_FIELDS.unpack_from(clear, 1)
        if ack_mid != mid:
            raise crypto.ProtocolError("ACK for wrong message")
        state.acknowledge(seq, base, mask, time.monotonic())


def send(sock, addr, identity, peer, message, timeout=600, *, service=crypto.DEFAULT_SERVICE):
    if type(message) is not bytes:
        raise TypeError("message must be immutable bytes")
    if len(message) > MAX_MESSAGE:
        raise ValueError("message exceeds 8 MiB")
    end = deadline(timeout)
    service = crypto.service_id(service)
    outcome, mid, digest = "not-sent", None, None

    def mark_dispatched():
        nonlocal outcome
        outcome = "unconfirmed"

    with ExitStack() as leases:
        try:
            leases.enter_context(_lease(sock, lambda: crypto.distinct_pins(identity, peer)))
            carrier = _profile(sock)
            addr = _endpoint(addr, carrier != 1)
            local_host, _ = sock.getsockname()
            if local_host != "0.0.0.0":
                concrete_ipv4(local_host)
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
                    sid, records = _handshake(sock, addr, identity, peer, carrier, service, budget, end)
                    break
                except _FlightTimeout:
                    if attempt == 2 or budget.used >= 16 or time.monotonic() >= end:
                        raise
            _send_message(sock, addr, sid, records, message, mid, digest, end, mark_dispatched)
            try:
                flight(sock, addr, [records.seal(CLOSE + mid + digest)], end)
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
    def __init__(self, cookie_value, now):
        self.cookie = cookie_value
        self.expires = now + 24.
        self.offer = w.Collector(w.INIT_SIZE)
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
    def __init__(self, identity, peer, cookie_key, carrier, now, service=None):
        self.service = crypto.service_id(crypto.DEFAULT_SERVICE) if service is None else service
        self.identity, self.peer, self.key, self.carrier = identity, peer, cookie_key, carrier
        self.contexts = {}
        self.budgets = _Budgets(now)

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
        if not valid_cookie(self.key, sid, addr, proof, time.time(), self.carrier):
            return
        key = addr, sid
        ctx = self.contexts.get(key)
        if ctx is None:
            if len(self.contexts) >= 16 or sum(a[0] == addr[0] for a, _ in self.contexts) >= 2:
                return
            ctx = _Context(proof, now)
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
        if not self.budgets.spend(1, addr[0], now):
            return
        try:
            ctx.pending = crypto._PendingAuth(self.identity, self.peer, sid, hello, proof, self.carrier, self.service)
        except ValueError:
            del self.contexts[key]
            return
        if time.monotonic() >= min(end, ctx.expires):
            del self.contexts[key]
            return
        ctx.response = CachedFlight([w.packet(w.SERVER, sid, f) for f in w.fragments(ctx.pending.response)])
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
        if kind == w.PROBE and body == bytes(40):
            if self.budgets.spend(0, addr[0], now):
                proof = cookie(self.key, sid, addr, time.time(), self.carrier)
                _reply(CachedFlight([w.packet(w.RETRY, sid, proof)]), sock, addr, end)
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
                message = Message()
                try:
                    complete = message.append(plaintext, _sequence(raw))
                except ValueError:
                    del self.contexts[addr, sid]
                    return
                if time.monotonic() >= min(ctx.expires, end):
                    del self.contexts[addr, sid]
                    return
                message.echoes.extend(ctx.established.packets)
                return addr, sid, ctx.records, raw, message, complete


def _admit(sock, identity, peer, carrier, service, end):
    table = _Admission(identity, peer, os.urandom(32), carrier, time.monotonic(), service)
    while True:
        until = table.expire(time.monotonic(), end)
        try:
            packet = read_packet(sock, until, hard_end=end)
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

    def __init__(self):
        self.mid = self.total = None
        self.payload = bytearray()
        self.saved = {}
        self.base = 0
        self.complete = False
        self.echoes = deque(maxlen=WINDOW)

    def append(self, plaintext, seq):
        if self.complete or len(plaintext) < 1 + DATA_FIELDS.size or plaintext[:1] != DATA:
            raise ValueError("unexpected DATA")
        mid, start, total = DATA_FIELDS.unpack_from(plaintext, 1)
        part = plaintext[1 + DATA_FIELDS.size:]
        if total > MAX_MESSAGE or seq >= _chunks(total) or start != seq * CHUNK:
            raise ValueError("invalid DATA extent or sequence")
        if len(part) != min(CHUNK, total - start):
            raise ValueError("invalid DATA chunk length")
        if self.mid is None:
            if seq != 0:
                raise ValueError("expected chunk zero")
        elif (mid, total) != (self.mid, self.total):
            raise ValueError("message changed")
        if not self.base <= seq < self.base + WINDOW or seq in self.saved:
            raise ValueError("invalid DATA window position")
        self.mid, self.total = mid, total
        self.saved[seq] = part
        while self.base in self.saved:
            self.payload.extend(self.saved.pop(self.base))
            self.base += 1
        self.complete = self.base == _chunks(total)
        return self.complete

    def ack(self):
        mask = sum(1 << (i - self.base) for i in self.saved)
        return ACK + ACK_FIELDS.pack(self.mid, self.base, mask)


def incoming_record(sock, addr, sid, records, requests, reply, echoes, end):
    cached = CachedFlight([reply])
    echoes.append(reply)
    reply_due = True
    while True:
        try:
            if reply_due:
                reply_due = False
                cached.transmit(sock, addr, end)
            src, kind, cid, _, raw = read_packet(sock, end)
        except OSError as exc:
            if exc.errno not in ASYNC_ROUTE_ERRORS:
                raise
            remaining(end)
            continue
        if (src, cid, kind) != (addr, sid, w.RECORD):
            continue
        if raw in requests:
            reply_due = True
        elif raw not in echoes:
            try:
                clear = records.open(raw)
            except INVALID:
                continue
            remaining(end)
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


def receive(sock, identity, peer, deliver, timeout=600, *, service=crypto.DEFAULT_SERVICE):
    end = deadline(timeout)
    service = crypto.service_id(service)
    _check_callback(deliver)
    with _lease(sock, lambda: crypto.distinct_pins(identity, peer)):
        carrier = _profile(sock)
        _endpoint(sock.getsockname(), carrier != 1)
        addr, sid, records, raw, message, complete = _admit(sock, identity, peer, carrier, service, end)
        requests = deque([raw], maxlen=WINDOW)
        while not complete:
            idle = min(end, time.monotonic() + 32.)
            reply = records.seal(message.ack())
            raw, clear = incoming_record(sock, addr, sid, records, requests, reply, message.echoes, idle)
            complete = message.append(clear, _sequence(raw))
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
            raw, clear = incoming_record(sock, addr, sid, records, requests, receipt, message.echoes, until)
            if _sequence(raw) != _chunks(len(value)) or not hmac.compare_digest(clear, CLOSE + message.mid + digest):
                raise crypto.ProtocolError("unexpected authenticated CLOSE")
        except Exception:
            # The successful callback committed acceptance before any receipt write.
            pass
        return digest
