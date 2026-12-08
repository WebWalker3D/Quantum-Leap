import unittest

from quantum_leap import wire as w


class WireTests(unittest.TestCase):
    def test_header_and_bounds(self):
        sid = bytes(range(16))
        packet = w.packet(w.PROBE, sid, bytes(40))
        self.assertEqual(packet[:7], b"QLP1\x01\x01\x01")
        self.assertEqual(w.parse(packet), (w.PROBE, sid, bytes(40)))
        for bad in (packet[:22], b"QLP2" + packet[4:], packet[:4] + b"\x02" + packet[5:],
                    packet[:5] + b"\x02" + packet[6:], packet[:6] + b"\xff" + packet[7:],
                    packet + bytes(1200)):
            with self.subTest(length=len(bad)), self.assertRaises(ValueError):
                w.parse(bad)

    def test_handshake_reassembly(self):
        body = bytes((i % 251 for i in range(w.CLIENT_SIZE)))
        parts = w.fragments(body)
        acc = w.Collector(w.CLIENT_SIZE)
        for part in reversed(parts[1:]):
            self.assertIsNone(acc.add(part))
            self.assertIsNone(acc.add(part))
        self.assertEqual(acc.add(parts[0]), body)
        with self.assertRaises(ValueError):
            acc.add(parts[0][:-1] + bytes([parts[0][-1] ^ 1]))
        for bad in (b'', b'\xff', parts[0][:-1], parts[-1] + b'!'):
            with self.assertRaises(ValueError):
                w.Collector(w.CLIENT_SIZE).add(bad)
