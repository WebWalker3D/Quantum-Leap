# SPDX-License-Identifier: CPAL-1.0
#
# Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.
# Original Code: Quantum Leap. Original Developer: Blaine Bouvier.
# Licensed under the Common Public Attribution License Version 1.0.

"""Shared QSH6 vectors, reconstruction properties and adversarial bounds."""

from hashlib import sha256
import json
from pathlib import Path
import random
import struct
from unittest import TestCase

from quantum_leap import shards as s


VECTORS = json.loads(Path(__file__).with_name("shard_vectors.json").read_text())
CONTEXT = bytes.fromhex(VECTORS["context_hex"])
OP = bytes.fromhex(VECTORS["operation_id_hex"])


def materialize(recipe):
    if recipe is None:
        return None
    if "counter_blocks" in recipe:
        data = b"".join(sha256(i.to_bytes(4, "big")).digest()
                        for i in range(recipe["counter_blocks"]))
    else:
        data = b"".join(bytes.fromhex(part["hex"]) * part["repeat"]
                        for part in recipe["segments"])
    if "insert_hex" in recipe:
        position = recipe["insert_at"]
        data = data[:position] + bytes.fromhex(recipe["insert_hex"]) + data[position:]
    return data


def descriptors(pack):
    """Inspect a valid fixture's recipe kinds, extents and payload positions."""
    result = []
    cursor = s.HEADER_SIZE
    for _ in range(int.from_bytes(pack[64:68], "big")):
        kind, length = struct.unpack_from(">BI", pack, cursor)
        payload = cursor + s.DESCRIPTOR_SIZE
        extra = length if kind == 0 else 4 if kind in (2, 3) else 0
        if kind == 4:
            extra = 4 + int.from_bytes(pack[payload:payload + 4], "big")
        result.append((kind, length, cursor, payload))
        cursor = payload + extra
    if cursor != len(pack):
        raise AssertionError("invalid fixture framing")
    return result


def replace(pack, start, value):
    return pack[:start] + value + pack[start + len(value):]


def custom_pack(data, body, count=1, flags=0, basis=None, profile=1):
    return struct.pack(
        ">4sBBBB32s16sQII32sQ32s", b"QSH6", 1, flags, profile, 0, CONTEXT, OP,
        len(data), count, len(body), sha256(data).digest(),
        len(basis) if flags & 1 else 0,
        sha256(basis).digest() if flags & 1 else bytes(32),
    ) + body


class ShardPacks(TestCase):
    def test_shared_exact_vectors(self):
        for vector in VECTORS["vectors"]:
            with self.subTest(name=vector["name"]):
                data = materialize(vector["data"])
                basis = materialize(vector["basis"])
                expected = bytes.fromhex(vector["pack_hex"])
                self.assertEqual(sha256(data).hexdigest(), vector["logical_sha256"])
                self.assertEqual(sha256(expected).hexdigest(), vector["encoded_sha256"])
                self.assertEqual(s.encode(data, CONTEXT, OP, basis,
                                          literal=vector["literal"], compress=vector["compress"]), expected)
                self.assertEqual(s.decode(expected, CONTEXT, basis), data)

    def test_boundary_algorithm_is_fixed_and_bounded(self):
        self.assertEqual(s._GEAR[:4], (0x4A6221476AA0186A, 0x16C75AC37B1F3016,
                                      0x2354E25411392C92, 0xE508172BB982E9EB))
        data = materialize(VECTORS["cdc_reference"])
        ranges = list(s._chunks(data))
        self.assertEqual([end for _, end in ranges], VECTORS["cdc_reference"]["cuts"])
        self.assertEqual(ranges[0][0], 0)
        self.assertEqual(ranges[-1][1], len(data))
        for position, (start, end) in enumerate(ranges):
            self.assertLessEqual(end - start, s.MAX_CHUNK)
            self.assertGreaterEqual(end - start, 1 if position + 1 == len(ranges) else s.MIN_CHUNK)
            if position:
                self.assertEqual(start, ranges[position - 1][1])

    def test_shifted_and_edited_snapshots_save_bytes(self):
        basis = materialize({"counter_blocks": 32768})
        variants = (
            basis[:137] + b"new state prefix" * 3 + basis[137:],
            basis[:911] + basis[948:],
            basis[:200000] + bytes(91) + basis[200091:],
        )
        for data in variants:
            with self.subTest(length=len(data)):
                pack = s.encode(data, CONTEXT, OP, basis)
                self.assertLess(len(pack), len(data) // 3)
                self.assertEqual(s.decode(pack, CONTEXT, basis), data)
                self.assertTrue(pack[5] & 1)

    def test_all_recipe_priority_and_earliest_offsets(self):
        vector = next(v for v in VECTORS["vectors"] if v["name"] == "five_kinds")
        pack = bytes.fromhex(vector["pack_hex"])
        decoded = descriptors(pack)
        self.assertEqual([item[0] for item in decoded], [4, 3, 2, 1, 0])
        self.assertEqual(int.from_bytes(pack[decoded[1][3]:decoded[1][3] + 4], "big"), 0)
        self.assertEqual(int.from_bytes(pack[decoded[2][3]:decoded[2][3] + 4], "big"), s.MAX_CHUNK)
        data = b"A" * (3 * s.MAX_CHUNK) + bytes(s.MAX_CHUNK)
        basis = b"A" * (2 * s.MAX_CHUNK) + bytes(s.MAX_CHUNK)
        pack = s.encode(data, CONTEXT, OP, basis, compress=True)
        decoded = descriptors(pack)
        self.assertEqual([item[0] for item in decoded], [2, 2, 2, 1])
        for _, _, _, payload in decoded[:3]:
            self.assertEqual(pack[payload:payload + 4], bytes(4))
        self.assertEqual(s.decode(pack, CONTEXT, basis), data)

    def test_empty_small_and_final_chunk_round_trips(self):
        rng = random.Random(602)
        for length in (0, 1, 4095, 4096, 4097, 65535, 65536, 65537, 131079):
            for data in (bytes(length), b"A" * length, rng.randbytes(length)):
                with self.subTest(length=length, prefix=data[:1]):
                    pack = s.encode(data, CONTEXT, OP, compress=True)
                    self.assertEqual(s.decode(pack, CONTEXT), data)
                    self.assertLessEqual(len(pack), s.MAX_PACK)
        self.assertEqual(len(s.encode(b"", CONTEXT, OP)), s.HEADER_SIZE)

    def test_literal_is_fixed_raw_and_content_independent_length(self):
        length = 2 * s.MAX_CHUNK + 7
        rng = random.Random(605)
        for data in (bytes(length), b"A" * length, rng.randbytes(length)):
            pack = s.encode(data, CONTEXT, OP, data, literal=True, compress=True)
            self.assertEqual(pack[5:8], bytes(3))
            self.assertEqual(pack[104:144], bytes(40))
            self.assertEqual(len(pack), s.HEADER_SIZE + length + 3 * s.DESCRIPTOR_SIZE)
            self.assertEqual([(kind, size) for kind, size, _, _ in descriptors(pack)],
                             [(0, s.MAX_CHUNK), (0, s.MAX_CHUNK), (0, 7)])
            self.assertEqual(s.decode(pack, CONTEXT), data)

    def test_stale_complete_basis_and_cross_context_rejected(self):
        basis = b"Z" * s.MAX_CHUNK + b"A" * s.MAX_CHUNK + b"!"
        pack = s.encode(b"A" * s.MAX_CHUNK, CONTEXT, OP, basis)
        for wrong in (None, b"", basis[:-1], basis[:-1] + b"?"):
            with self.subTest(length=None if wrong is None else len(wrong)):
                with self.assertRaisesRegex(ValueError, "basis"):
                    s.decode(pack, CONTEXT, wrong)
        with self.assertRaisesRegex(ValueError, "context"):
            s.decode(pack, bytes(32), basis)
        raw = s.encode(b"independent", CONTEXT, OP, basis, literal=True)
        self.assertEqual(s.decode(raw, CONTEXT, b"unrelated"), b"independent")

    def test_header_truncation_corruption_and_extra_input(self):
        vector = next(v for v in VECTORS["vectors"] if v["name"] == "five_kinds")
        pack = bytes.fromhex(vector["pack_hex"])
        basis = materialize(vector["basis"])
        for cut in range(len(pack)):
            with self.subTest(cut=cut), self.assertRaises(ValueError):
                s.decode(pack[:cut], CONTEXT, basis)
        for position in (0, 4, 5, 6, 7, 8, 56, 64, 68, 72, 104, 112, 144, 145, 149, len(pack) - 1):
            bad = replace(pack, position, bytes((pack[position] ^ 0x80,)))
            with self.subTest(position=position), self.assertRaises(ValueError):
                s.decode(bad, CONTEXT, basis)
        with self.assertRaises(ValueError):
            s.decode(pack + b"extra", CONTEXT, basis)
        bad = replace(pack + b"extra", 68, (len(pack) + 5 - s.HEADER_SIZE).to_bytes(4, "big"))
        with self.assertRaises(ValueError):
            s.decode(bad, CONTEXT, basis)

    def test_reference_and_flag_failures(self):
        vector = next(v for v in VECTORS["vectors"] if v["name"] == "five_kinds")
        pack = bytes.fromhex(vector["pack_hex"])
        basis = materialize(vector["basis"])
        decoded = descriptors(pack)
        repeat_offset = decoded[1][3]
        basis_offset = decoded[2][3]
        for prior in (1, 2, 0xFFFFFFFF):
            with self.assertRaisesRegex(ValueError, "earlier"):
                s.decode(replace(pack, repeat_offset, prior.to_bytes(4, "big")), CONTEXT, basis)
        for offset in (len(basis), 0xFFFFFFFF):
            with self.assertRaisesRegex(ValueError, "basis reference"):
                s.decode(replace(pack, basis_offset, offset.to_bytes(4, "big")), CONTEXT, basis)
        bad = replace(pack, decoded[1][2] + 1, (s.MAX_CHUNK - 1).to_bytes(4, "big"))
        with self.assertRaisesRegex(ValueError, "earlier"):
            s.decode(bad, CONTEXT, basis)
        for flag in (0, 1, 2, 4, 255):
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                s.decode(replace(pack, 5, bytes((flag,))), CONTEXT, basis)
        raw = s.encode(b"abc", CONTEXT, OP)
        with self.assertRaisesRegex(ValueError, "flags"):
            s.decode(replace(raw, 5, b"\x02"), CONTEXT)
        with self.assertRaisesRegex(ValueError, "unused"):
            s.decode(replace(raw, 112, b"\x01"), CONTEXT)

    def test_rle_token_boundaries_and_malformed_expansion(self):
        for raw, encoded in ((b"AAA", b"\x80A"), (b"A" * 130, b"\xffA"),
                             (bytes(range(128)), b"\x7f" + bytes(range(128))),
                             (b"abcccd", b"\x01ab\x80c\x00d")):
            self.assertEqual(s._encode_rle(raw), encoded)
            self.assertEqual(s._decode_rle(encoded, len(raw)), raw)
        data = b"A" * 4096
        bad_payloads = (b"", b"\xffA" * 32, b"\xffA" * 31, b"\xffA" * 31 + b"\xbf",
                        b"\x7fabc", b"\xffA" * 31 + b"\x7f" + b"A" * 66)
        for encoded in bad_payloads:
            body = struct.pack(">BI32sI", 4, len(data), sha256(data).digest(), len(encoded)) + encoded
            pack = custom_pack(data, body, flags=2)
            with self.subTest(payload_length=len(encoded)), self.assertRaises(ValueError):
                s.decode(pack, CONTEXT)
        pack = s.encode(data, CONTEXT, OP, compress=True)
        self.assertEqual(s.decode(pack, CONTEXT), data)
        position = descriptors(pack)[0][3]
        for stored in (0, len(data), 0xFFFFFFFF):
            with self.assertRaises(ValueError):
                s.decode(replace(pack, position, stored.to_bytes(4, "big")), CONTEXT)

    def test_maximum_descriptor_count_and_expansion_are_bounded(self):
        data = bytes(s.MAX_OBJECT)
        chunk = bytes(s.MIN_CHUNK)
        descriptor = struct.pack(">BI32s", 1, len(chunk), sha256(chunk).digest())
        pack = custom_pack(data, descriptor * s.MAX_CHUNKS, count=s.MAX_CHUNKS)
        self.assertLessEqual(len(pack), s.MAX_PACK)
        self.assertEqual(s.decode(pack, CONTEXT), data)
        for size in (s.MAX_OBJECT + 1, 2**64 - 1):
            with self.assertRaises(ValueError):
                s.decode(replace(pack, 56, size.to_bytes(8, "big")), CONTEXT)
        for count in (s.MAX_CHUNKS + 1, 0xFFFFFFFF):
            with self.assertRaises(ValueError):
                s.decode(replace(pack, 64, count.to_bytes(4, "big")), CONTEXT)
        too_large = bytes(s.MAX_OBJECT + 1)
        for call in (lambda: s.encode(too_large, CONTEXT, OP),
                     lambda: s.encode(b"", CONTEXT, OP, too_large, literal=True),
                     lambda: s.decode(pack, CONTEXT, too_large),
                     lambda: s.decode(bytes(s.MAX_PACK + 1), CONTEXT)):
            with self.assertRaises(ValueError):
                call()

    def test_bounded_malformed_input_regression(self):
        rng = random.Random(606)
        raw = s.encode(rng.randbytes(8192), CONTEXT, OP, literal=True)
        for _ in range(800):
            candidate = bytearray(raw)
            for _ in range(rng.randrange(1, 5)):
                position = rng.randrange(len(candidate))
                candidate[position] ^= 1 << rng.randrange(8)
            try:
                decoded = s.decode(bytes(candidate), CONTEXT)
            except ValueError:
                pass
            else:
                self.assertEqual(decoded, raw[-8192:])
        for length in range(0, 1024, 7):
            with self.assertRaises(ValueError):
                s.decode(rng.randbytes(length), CONTEXT)

    def test_strict_immutable_inputs(self):
        pack = s.encode(b"abc", CONTEXT, OP)
        for value in (None, True, "", bytearray(), memoryview(b""), 0):
            with self.subTest(value=type(value).__name__):
                for call in (lambda: s.encode(value, CONTEXT, OP),
                             lambda: s.decode(value, CONTEXT),
                             lambda: s.encode(b"", value, OP),
                             lambda: s.encode(b"", CONTEXT, value)):
                    with self.assertRaises(TypeError):
                        call()
                if value is not None:
                    with self.assertRaises(TypeError):
                        s.decode(pack, CONTEXT, value)
        for value in (0, 1, None, "", b""):
            with self.assertRaises(TypeError):
                s.encode(b"", CONTEXT, OP, literal=value)
            with self.assertRaises(TypeError):
                s.encode(b"", CONTEXT, OP, compress=value)
        for context in (b"", bytes(31), bytes(33)):
            with self.assertRaises(ValueError):
                s.decode(pack, context)
        for operation in (b"", bytes(15), bytes(17)):
            with self.assertRaises(ValueError):
                s.encode(b"", CONTEXT, operation)
