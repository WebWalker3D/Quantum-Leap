"""Fixed QLP2 encodings. Integers are unsigned and in network byte order."""
import struct

MAX_UDP = 1200
HEADER = struct.Struct("!4sBBB16s")
PROBE, RETRY, INIT, SERVER, AUTH, RECORD = range(1, 7)
INIT_SIZE = 40 + 1 + 32 + 1184
AUTH_SIZE = 3309 + 48 + 16
SERVER_SIZE = 32 + 1088 + 3309 + 48
PIECE = 1100


def header(kind, sid):
    if not PROBE <= kind <= RECORD or type(sid) is not bytes or len(sid) != 16:
        raise ValueError("invalid packet type or session ID")
    return HEADER.pack(b"QLP2", 2, 1, kind, sid)


def packet(kind, sid, body):
    if HEADER.size + len(body) > MAX_UDP:
        raise ValueError("oversized packet")
    return header(kind, sid) + body


def parse(data):
    if not HEADER.size <= len(data) <= MAX_UDP:
        raise ValueError("invalid datagram length")
    magic, version, suite, kind, sid = HEADER.unpack_from(data)
    if (magic, version, suite) != (b"QLP2", 2, 1) or not PROBE <= kind <= RECORD:
        raise ValueError("unknown wire format")
    return kind, sid, data[HEADER.size:]


def fragments(body):
    return [bytes([start // PIECE]) + body[start:start + PIECE]
            for start in range(0, len(body), PIECE)]


class Collector:
    """One fixed-size handshake flight. The first valid piece wins."""
    def __init__(self, size):
        if size not in (INIT_SIZE, SERVER_SIZE, AUTH_SIZE):
            raise ValueError("unrecognized handshake size")
        self.size = size
        self.parts = {}

    def add(self, fragment):
        if not fragment:
            raise ValueError("missing fragment index")
        index, part = fragment[0], fragment[1:]
        expected = min(PIECE, self.size - index * PIECE)
        if expected <= 0 or len(part) != expected:
            raise ValueError("invalid fragment length")
        if index in self.parts and self.parts[index] != part:
            raise ValueError("conflicting handshake fragment")
        self.parts[index] = part
        count = (self.size + PIECE - 1) // PIECE
        if len(self.parts) == count:
            return b"".join(self.parts[i] for i in range(count))
        return None
