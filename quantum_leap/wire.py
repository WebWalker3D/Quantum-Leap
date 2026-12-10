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

"""Fixed QLP5 encodings. Integers are unsigned and in network byte order."""
import struct

MAX_UDP = 1200
HEADER = struct.Struct("!4sBBB16s")
PROBE, RETRY, INIT, SERVER, AUTH, RECORD, BUNDLE = range(1, 8)
INIT_SIZE = 40 + 1 + 32 + 32 + 1184
AUTH_SIZE = 3309 + 48 + 16
SERVER_SIZE = 32 + 1088 + 3309 + 48
PIECE = 400
MAX_CELL = 472
BUNDLE_OVERHEAD = HEADER.size + 5
LEGACY_SUITE, HYBRID_SUITE = 1, 2


def validate_suite(suite):
    if type(suite) is not int or suite not in (LEGACY_SUITE, HYBRID_SUITE):
        raise ValueError("unsupported cryptographic suite")
    return suite


def suite_tag(suite):
    return b"QLP5\x05" + bytes([validate_suite(suite)])


def init_size(suite=LEGACY_SUITE):
    return INIT_SIZE + (32 if validate_suite(suite) == HYBRID_SUITE else 0)


def server_size(suite=LEGACY_SUITE):
    return SERVER_SIZE + (32 if validate_suite(suite) == HYBRID_SUITE else 0)


def header(kind, sid, suite=LEGACY_SUITE):
    if not PROBE <= kind <= BUNDLE or type(sid) is not bytes or len(sid) != 16:
        raise ValueError("invalid packet type or session ID")
    return HEADER.pack(b"QLP5", 5, validate_suite(suite), kind, sid)


def packet(kind, sid, body, suite=LEGACY_SUITE):
    if HEADER.size + len(body) > MAX_UDP:
        raise ValueError("oversized packet")
    return header(kind, sid, suite) + body


def parse(data, suite=LEGACY_SUITE):
    expected_suite = validate_suite(suite)
    if not HEADER.size <= len(data) <= MAX_UDP:
        raise ValueError("invalid datagram length")
    magic, version, suite, kind, sid = HEADER.unpack_from(data)
    if (magic, version, suite) != (b"QLP5", 5, expected_suite) or not PROBE <= kind <= BUNDLE:
        raise ValueError("unknown wire format")
    return kind, sid, data[HEADER.size:]


def _member_sequence(sid, child, suite=LEGACY_SUITE):
    if not HEADER.size + 24 <= len(child) <= MAX_CELL:
        raise ValueError("invalid bundle member length")
    kind, child_sid, record = parse(child, suite)
    if kind != RECORD or child_sid != sid:
        raise ValueError("invalid bundle member")
    return int.from_bytes(record[:8], "big")


def bundle(sid, first, second, suite=LEGACY_SUITE):
    if _member_sequence(sid, first, suite) >= _member_sequence(sid, second, suite):
        raise ValueError("unordered bundle members")
    return b"".join((header(BUNDLE, sid, suite), b"\x02", struct.pack("!H", len(first)), first,
                     struct.pack("!H", len(second)), second))


def bundle_members(sid, body, suite=LEGACY_SUITE):
    validate_suite(suite)
    if not body or body[0] != 2:
        raise ValueError("invalid bundle count")
    offset = 1
    children = []
    previous = -1
    for _ in range(2):
        if offset + 2 > len(body):
            raise ValueError("missing bundle length")
        length = int.from_bytes(body[offset:offset + 2], "big")
        offset += 2
        if not HEADER.size + 24 <= length <= MAX_CELL or offset + length > len(body):
            raise ValueError("invalid bundle member length")
        child = body[offset:offset + length]
        seq = _member_sequence(sid, child, suite)
        if seq <= previous:
            raise ValueError("invalid bundle member")
        children.append(child)
        previous = seq
        offset += length
    if offset != len(body):
        raise ValueError("trailing bundle bytes")
    return tuple(children)


def fragments(body):
    return [bytes([start // PIECE]) + body[start:start + PIECE]
            for start in range(0, len(body), PIECE)]


class Collector:
    """One fixed-size handshake flight. The first valid piece wins."""
    def __init__(self, size):
        if size not in (INIT_SIZE, SERVER_SIZE, AUTH_SIZE, init_size(2), server_size(2)):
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
