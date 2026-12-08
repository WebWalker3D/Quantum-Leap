"""One pinned IPv4 peer, one message, and paced stop-and-wait delivery."""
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
HORIZON = sum(WAITS) + 1.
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


def cookie(key, sid, addr, now):
    stamp = int(now).to_bytes(8, "big")
    path = socket.inet_aton(addr[0]) + struct.pack("!H", addr[1])
    mac = hmac.digest(key, b"QLP1/cookie\0" + path + sid + stamp, "sha256")
    return stamp + mac


def valid_cookie(key, sid, addr, value, now):
    if len(value) != 40:
        return False
    issued = int.from_bytes(value[:8], "big")
    return 0 <= int(now) - issued <= COOKIE_AGE and hmac.compare_digest(value, cookie(key, sid, addr, issued))


def read_packet(sock, end):
    while True:
        sock.settimeout(remaining(end))
        data, addr = sock.recvfrom(65535)
        remaining(end)
        if addr[1] == 0 and getattr(sock, "type", socket.SOCK_DGRAM) != socket.SOCK_RAW:
            continue
        try:
            kind, sid, body = w.parse(data)
        except ValueError:
            continue
        return addr, kind, sid, body, data


def flight(sock, addr, packets, end):
    for data in packets:
        time.sleep(min(PACE, remaining(end)))
        sock.settimeout(remaining(end))
        sock.sendto(data, addr)


class CachedFlight:
    """Limit replies to duplicate requests, retaining unused retry opportunities."""

    def __init__(self, packets):
        self.packets = packets
        self.sent = 0
        self.next_send = -math.inf

    def transmit(self, sock, addr, end):
        now = time.monotonic()
        if self.sent == len(WAITS) or now < self.next_send:
            return
        flight(sock, addr, self.packets, end)
        self.next_send = now + WAITS[self.sent]
        self.sent += 1


def exchange(sock, addr, sid, outgoing, accept, end):
    for wait in WAITS:
        flight(sock, addr, outgoing, end)
        until = min(end, time.monotonic() + wait)
        while True:
            try:
                src, kind, cid, body, raw = read_packet(sock, until)
            except TimeoutError:
                break
            if (src, cid) != (addr, sid):
                continue
            try:
                result = accept(kind, body, raw)
            except INVALID:
                continue
            if result is not None:
                return result
    raise TimeoutError("peer did not authenticate or acknowledge the flight in time")


def send(sock, addr, identity, peer, message, timeout=60):
    end = deadline(timeout)
    if len(message) > MAX_MESSAGE:
        raise ValueError("message exceeds 8 MiB")
    addr = (socket.inet_ntoa(socket.inet_aton(addr[0])), addr[1])
    sid = os.urandom(16)
    probe = w.packet(w.PROBE, sid, bytes(40))

    def retry(kind, body, _raw):
        if kind == w.RETRY and len(body) == 40:
            return body

    proof = exchange(sock, addr, sid, [probe], retry, end)
    hello, eph = crypto.client_hello(identity, peer, sid, proof)
    offer = [w.packet(w.CLIENT, sid, proof + f) for f in w.fragments(hello)]
    collector = w.Collector(w.SERVER_SIZE)

    def response(kind, body, _raw):
        nonlocal collector
        if kind == w.SERVER:
            try:
                assembled = collector.add(body)
                if assembled is not None:
                    return crypto.client_finish(eph, peer, sid, hello, assembled)
            except INVALID:
                collector = w.Collector(w.SERVER_SIZE)
                raise

    finished, records = exchange(sock, addr, sid, offer, response, end)
    del eph

    def expect(expected):
        def accept(kind, _body, raw):
            if kind == w.RECORD and hmac.compare_digest(records.open(raw), expected):
                return True
        return accept

    exchange(sock, addr, sid, [w.packet(w.FINISH, sid, finished)], expect(ESTABLISHED), end)
    mid, size = os.urandom(16), len(message)
    digest = hashlib.sha256(message).digest()
    for start in range(0, max(1, size), CHUNK):
        part = message[start:start + CHUNK]
        record = records.seal(DATA + DATA_FIELDS.pack(mid, start, size) + part)
        offset = (start + len(part)).to_bytes(4, "big")
        answer = RECEIPT + mid + offset + digest if start + len(part) == size else ACK + mid + offset
        exchange(sock, addr, sid, [record], expect(answer), end)
    # Receipt already proves acceptance. CLOSE only releases receiver linger early.
    try:
        flight(sock, addr, [records.seal(CLOSE + mid + digest)], end)
    except (TimeoutError, OSError):
        pass
    return digest


def admit(sock, identity, peer, key, end):
    active = None
    while True:
        now = time.monotonic()
        if active is not None and now >= expires:
            active = None
        try:
            addr, kind, sid, body, _raw = read_packet(sock, min(end, expires) if active else end)
        except TimeoutError:
            remaining(end)
            active = None
            continue
        except OSError as exc:
            # The OS may report a previous RETRY's route error on the next read.
            if exc.errno not in ASYNC_ROUTE_ERRORS:
                raise
            remaining(end)
            continue
        if kind == w.PROBE and body == bytes(40):
            proof = cookie(key, sid, addr, time.time())
            try:
                flight(sock, addr, [w.packet(w.RETRY, sid, proof)], end)
            except OSError:
                # The unverified source chooses this best-effort reply's destination.
                remaining(end)
            continue
        if kind != w.CLIENT:
            continue
        proof = body[:40]
        if not valid_cookie(key, sid, addr, proof, time.time()):
            continue
        candidate = (addr, sid, proof)
        if active is not None and active != candidate:
            continue
        if active is None:
            active = candidate
            expires = time.monotonic() + HORIZON
            collector = w.Collector(w.CLIENT_SIZE)
        try:
            hello = collector.add(body[40:])
            if hello is None:
                continue
            if not hmac.compare_digest(hello[:40], proof):
                raise ValueError("signed cookie differs from admission cookie")
            response, finished, records = crypto.server_hello(identity, peer, sid, hello)
        except INVALID:
            active = None
            continue
        return addr, sid, proof + w.fragments(hello)[-1], response, finished, records


def confirm(sock, addr, sid, last_part, response, finished, end):
    packets = [w.packet(w.SERVER, sid, f) for f in w.fragments(response)]
    until = min(end, time.monotonic() + HORIZON)
    cached = CachedFlight(packets)
    cached.transmit(sock, addr, until)
    while True:
        src, kind, cid, body, _raw = read_packet(sock, until)
        if (src, cid) != (addr, sid):
            continue
        if kind == w.FINISH and hmac.compare_digest(body, finished):
            return
        if kind == w.CLIENT and body == last_part:
            cached.transmit(sock, addr, until)


class Message:
    """In-order authenticated DATA only, without speculative allocation."""
    def __init__(self):
        self.mid = self.total = None
        self.payload = bytearray()

    def append(self, plaintext):
        if len(plaintext) < 1 + DATA_FIELDS.size or plaintext[:1] != DATA:
            raise ValueError("invalid DATA")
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
        return len(self.payload) == total


def incoming_records(sock, addr, sid, records, request, reply, end):
    """Answer this request and yield fresh authenticated records from its peer."""
    cached = CachedFlight([reply])
    cached.transmit(sock, addr, end)
    while True:
        src, kind, cid, _, raw = read_packet(sock, end)
        if (src, cid) != (addr, sid):
            continue
        if raw == request:
            # Exact copy of the previously authenticated request; never redeliver it.
            cached.transmit(sock, addr, end)
        elif kind == w.RECORD:
            try:
                plaintext = records.open(raw)
            except INVALID:
                continue
            yield raw, plaintext


def receive(sock, identity, peer, deliver, timeout=60):
    end, key = deadline(timeout), os.urandom(32)
    while True:
        addr, sid, last, response, finished, records = admit(sock, identity, peer, key, end)
        try:
            confirm(sock, addr, sid, last, response, finished, end)
            break
        except TimeoutError:
            remaining(end)
    request, reply = w.packet(w.FINISH, sid, finished), records.seal(ESTABLISHED)
    message = Message()
    while True:
        for raw, plaintext in incoming_records(sock, addr, sid, records, request, reply, end):
            try:
                complete = message.append(plaintext)
            except ValueError:
                continue
            request = raw
            break
        position = message.mid + len(message.payload).to_bytes(4, "big")
        if complete:
            break
        reply = records.seal(ACK + position)

    value = bytes(message.payload)
    message.payload.clear()
    digest = hashlib.sha256(value).digest()
    deliver(value)
    del value
    receipt = records.seal(RECEIPT + position + digest)
    until = min(end, time.monotonic() + HORIZON)
    try:
        for _, plaintext in incoming_records(sock, addr, sid, records, request, receipt, until):
            if hmac.compare_digest(plaintext, CLOSE + message.mid + digest):
                break
    except OSError:
        # A carrier failure after the callback cannot reverse local acceptance.
        pass
    return digest
