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

"""One pinned IPv4 peer, one message, and paced stop-and-wait delivery."""
from collections import OrderedDict
import errno
import hashlib
import hmac
import math
import os
import socket
import struct
import time

from cryptography.exceptions import InvalidSignature, InvalidTag

from . import carriers, crypto, wire as w

MAX_MESSAGE = 8 * 1024 * 1024
CHUNK = 1100
DATA_FIELDS = struct.Struct("!16sII")
WAITS = (.25, .5, 1., 1., 1., 1.)
HORIZON = 5.75
PACE = .001
COOKIE_AGE = 30
ESTABLISHED, DATA, ACK, RECEIPT, CLOSE = [bytes([i]) for i in range(1, 6)]
INVALID = (ValueError, InvalidSignature, InvalidTag)
ASYNC_ROUTE_ERRORS = {errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ECONNREFUSED, errno.ECONNRESET}


def udp():
    return carriers.udp()


def deadline(timeout):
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
    if packed == bytes(4) or packed[0] >= 224:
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
    mac = hmac.digest(key, b"QLP2/cookie\0" + path + sid + stamp, "sha256")
    return stamp + mac


def valid_cookie(key, sid, addr, value, now, carrier):
    if len(value) != 40:
        return False
    issued = int.from_bytes(value[:8], "big")
    return 0 <= int(now) - issued <= COOKIE_AGE and hmac.compare_digest(
        value, cookie(key, sid, addr, issued, carrier))


def read_packet(sock, end):
    while True:
        sock.settimeout(remaining(end))
        data, addr = sock.recvfrom(w.MAX_UDP + 1)
        remaining(end)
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
        self.packets = packets
        self.sent = 0
        self.next_send = -math.inf

    def transmit(self, sock, addr, end):
        now = time.monotonic()
        if self.sent == len(WAITS) or now < self.next_send:
            return
        self.next_send = now + WAITS[self.sent]
        self.sent += 1
        flight(sock, addr, self.packets, end)


class _FlightTimeout(TimeoutError):
    pass


def exchange(sock, addr, sid, outgoing, accept, end, collector=None):
    for wait in WAITS:
        flight(sock, addr, outgoing, end)
        until = min(end, time.monotonic() + wait)
        while True:
            try:
                wake = min(until, collector.expires) if collector is not None else until
                src, kind, cid, body, raw = read_packet(sock, wake)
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
        self.collector, self.expires = candidate, now + 2.
        return result


def _handshake(sock, addr, identity, peer, carrier, end):
    sid = os.urandom(16)
    probe = w.packet(w.PROBE, sid, bytes(40))

    def retry(kind, body, _raw):
        if kind == w.RETRY and len(body) == 40:
            return body

    cookie_value = exchange(sock, addr, sid, [probe], retry, end)
    pending = crypto._ClientOffer(identity, peer, sid, cookie_value, carrier)
    offer = [w.packet(w.INIT, sid, cookie_value + f) for f in w.fragments(pending.hello)]
    collector = _TimedCollector(w.SERVER_SIZE)

    def response(kind, body, _raw):
        if kind == w.SERVER:
            assembled = collector.add(body, time.monotonic())
            if assembled is not None:
                collector.clear()
                return pending.authenticate(assembled)

    auth, provisional = exchange(sock, addr, sid, offer, response, end, collector)
    packets = [w.packet(w.AUTH, sid, f) for f in w.fragments(auth)]

    def established(kind, _body, raw):
        if kind == w.RECORD:
            return provisional.confirm(raw)

    return sid, exchange(sock, addr, sid, packets, established, end)


def send(sock, addr, identity, peer, message, timeout=600):
    if type(message) is not bytes:
        raise TypeError("message must be immutable bytes")
    if len(message) > MAX_MESSAGE:
        raise ValueError("message exceeds 8 MiB")
    end = deadline(timeout)
    crypto.distinct_pins(identity, peer)
    carrier = _profile(sock)
    addr = _endpoint(addr, carrier != 1)
    for attempt in range(3):
        try:
            sid, records = _handshake(sock, addr, identity, peer, carrier, end)
            break
        except _FlightTimeout:
            if attempt == 2:
                raise
            remaining(end)

    mid, size = os.urandom(16), len(message)
    digest = hashlib.sha256(message).digest()
    for start in range(0, max(1, size), CHUNK):
        part = message[start:start + CHUNK]
        record = records.seal(DATA + DATA_FIELDS.pack(mid, start, size) + part)
        offset = (start + len(part)).to_bytes(4, "big")
        answer = RECEIPT + mid + offset + digest if start + len(part) == size else ACK + mid + offset

        def acknowledge(kind, _body, raw):
            if kind == w.RECORD:
                if not hmac.compare_digest(records.open(raw), answer):
                    raise crypto.ProtocolError("unexpected authenticated acknowledgement")
                return True

        exchange(sock, addr, sid, [record], acknowledge, end)

    try:
        flight(sock, addr, [records.seal(CLOSE + mid + digest)], end)
    except Exception:
        # The verified receipt already committed sender success.
        pass
    return digest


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
        self.expires = now + 2.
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
    except OSError:
        pass


class _Admission:
    def __init__(self, identity, peer, cookie_key, carrier, now):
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
        if hello[:40] != proof or hello[40] != self.carrier:
            del self.contexts[key]
            return
        if not self.budgets.spend(1, addr[0], now):
            return
        try:
            ctx.pending = crypto._PendingAuth(self.identity, self.peer, sid, hello, proof, self.carrier)
        except ValueError:
            del self.contexts[key]
            return
        ctx.response = CachedFlight([w.packet(w.SERVER, sid, f) for f in w.fragments(ctx.pending.response)])
        ctx.expires = time.monotonic() + 6.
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
        else:
            if fragment not in ctx.checked_auth:
                return
            auth = b"".join(f[1:] for f in ctx.checked_auth)
        try:
            records = ctx.pending.activate(auth, lambda: self.budgets.spend(2, addr[0], time.monotonic()))
        except InvalidTag:
            ctx.auth.clear()
            return
        except (crypto.SecurityLimitError, crypto.ProtocolError, InvalidSignature):
            del self.contexts[addr, sid]
            return
        ctx.checked_auth = w.fragments(auth)
        ctx.auth.clear()
        if records is None:
            return
        ctx.pending, ctx.response, ctx.records = None, None, records
        ctx.established = CachedFlight([records.seal(ESTABLISHED)])
        ctx.expires = time.monotonic() + 6.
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
                    complete = message.append(plaintext)
                except ValueError:
                    del self.contexts[addr, sid]
                    return
                return addr, sid, ctx.records, raw, message, complete


def _admit(sock, identity, peer, carrier, end):
    table = _Admission(identity, peer, os.urandom(32), carrier, time.monotonic())
    while True:
        until = table.expire(time.monotonic(), end)
        try:
            packet = read_packet(sock, until)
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
    """In-order authenticated DATA only, without speculative allocation."""
    def __init__(self):
        self.mid = self.total = None
        self.payload = bytearray()
        self.complete = False

    def append(self, plaintext):
        if self.complete or len(plaintext) < 1 + DATA_FIELDS.size or plaintext[:1] != DATA:
            raise ValueError("unexpected DATA")
        mid, start, total = DATA_FIELDS.unpack_from(plaintext, 1)
        part = plaintext[1 + DATA_FIELDS.size:]
        if total > MAX_MESSAGE or start != len(self.payload) or start > total:
            raise ValueError("invalid DATA extent")
        if len(part) != min(CHUNK, total - start) or (total and start == total):
            raise ValueError("invalid DATA chunk length")
        if self.mid is not None and (mid, total) != (self.mid, self.total):
            raise ValueError("message changed")
        self.mid, self.total = mid, total
        self.payload.extend(part)
        self.complete = len(self.payload) == total
        return self.complete


def incoming_record(sock, addr, sid, records, request, reply, end):
    cached = CachedFlight([reply])
    reply_due = True
    while True:
        try:
            if reply_due:
                reply_due = False
                cached.transmit(sock, addr, end)
            src, kind, cid, _, raw = read_packet(sock, end)
        except OSError as exc:
            # An unconnected listener can still receive a route notification
            # from an admission response sent to a different endpoint.
            if exc.errno not in ASYNC_ROUTE_ERRORS:
                raise
            remaining(end)
            continue
        if (src, cid) != (addr, sid):
            continue
        if raw == request:
            reply_due = True
        elif kind == w.RECORD and raw != reply:
            try:
                return raw, records.open(raw)
            except INVALID:
                continue


def receive(sock, identity, peer, deliver, timeout=600):
    end = deadline(timeout)
    crypto.distinct_pins(identity, peer)
    carrier = _profile(sock)
    _endpoint(sock.getsockname(), carrier != 1)
    addr, sid, records, request, message, complete = _admit(sock, identity, peer, carrier, end)
    while not complete:
        idle = min(end, time.monotonic() + 6.)
        position = message.mid + len(message.payload).to_bytes(4, "big")
        reply = records.seal(ACK + position)
        request, plaintext = incoming_record(sock, addr, sid, records, request, reply, idle)
        complete = message.append(plaintext)

    value = bytes(message.payload)
    message.payload.clear()
    digest = hashlib.sha256(value).digest()
    receipt = records.seal(RECEIPT + message.mid + len(value).to_bytes(4, "big") + digest)
    deliver(value)
    try:
        until = min(end, time.monotonic() + HORIZON)
        _, clear = incoming_record(sock, addr, sid, records, request, receipt, until)
        if not hmac.compare_digest(clear, CLOSE + message.mid + digest):
            raise crypto.ProtocolError("unexpected authenticated CLOSE")
    except Exception:
        # Local acceptance committed when the callback returned.
        pass
    return digest
