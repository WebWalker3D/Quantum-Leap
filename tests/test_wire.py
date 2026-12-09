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

import unittest

from quantum_leap import wire as w


class WireTests(unittest.TestCase):
    def test_header_and_bounds(self):
        sid = bytes(range(16))
        packet = w.packet(w.PROBE, sid, bytes(40))
        self.assertEqual(packet[:7], b"QLP4\x04\x01\x01")
        self.assertEqual(w.parse(packet), (w.PROBE, sid, bytes(40)))
        for bad in (packet[:22], b"QLP3\x03" + packet[5:], b"QLP1" + packet[4:], b"QLP2\x02" + packet[5:], packet[:4] + b"\x01" + packet[5:],
                    packet[:5] + b"\x02" + packet[6:], packet[:6] + b"\xff" + packet[7:],
                    packet + bytes(1200)):
            with self.subTest(length=len(bad)), self.assertRaises(ValueError):
                w.parse(bad)

    def test_handshake_reassembly(self):
        body = bytes((i % 251 for i in range(w.INIT_SIZE)))
        parts = w.fragments(body)
        acc = w.Collector(w.INIT_SIZE)
        for part in reversed(parts[1:]):
            self.assertIsNone(acc.add(part))
            self.assertIsNone(acc.add(part))
        self.assertEqual(acc.add(parts[0]), body)
        with self.assertRaises(ValueError):
            acc.add(parts[0][:-1] + bytes([parts[0][-1] ^ 1]))
        for bad in (b'', b'\xff', parts[0][:-1], parts[-1] + b'!'):
            with self.assertRaises(ValueError):
                w.Collector(w.INIT_SIZE).add(bad)

    def test_exact_bundle_structure(self):
        sid = bytes(16)
        def child(seq, size=w.MAX_CELL, kind=w.RECORD, inner_sid=sid):
            return w.packet(kind, inner_sid, seq.to_bytes(8, "big") + bytes(size - 31))
        def pair(a, b):
            return b"\x02" + len(a).to_bytes(2, "big") + a + len(b).to_bytes(2, "big") + b
        a, b = child(1), child(2)
        full = w.bundle(sid, a, b)
        self.assertEqual(len(full), 972)
        kind, outer, body = w.parse(full)
        self.assertEqual((kind, outer), (w.BUNDLE, sid))
        self.assertEqual(w.bundle_members(sid, body), (a, b))
        for bad in (body + b"x", body[:-1], b"\x03" + body[1:], pair(b, a), pair(a, a),
                    pair(a, child(2, 46)), pair(a, child(2, 473)), pair(a, child(2, kind=w.BUNDLE)),
                    pair(a, child(2, inner_sid=bytes(range(16)))), b"\x02\xff\xff"):
            with self.subTest(length=len(bad)), self.assertRaises(ValueError):
                w.bundle_members(sid, bad)

    def test_full_fragment_geometry(self):
        for kind, size, count, overhead, largest in (
                (w.INIT, w.INIT_SIZE, 4, bytes(40), 464),
                (w.SERVER, w.SERVER_SIZE, 12, b"", 424), (w.AUTH, w.AUTH_SIZE, 9, b"", 424)):
            parts = w.fragments(bytes(size))
            self.assertEqual(len(parts), count)
            self.assertEqual(max(len(w.packet(kind, bytes(16), overhead + p)) for p in parts), largest)
