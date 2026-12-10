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
"""Independent QLF7 vector compatibility and interoperability-oracle checks."""
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

from quantum_leap import file_v7


_ROOT = Path(__file__).resolve().parents[1]
_TOOLS = _ROOT / "tools"


class _HelperSearchPath(list):
    def insert(self, index, path):
        # Stand-alone harnesses normally add their source root. Never let that
        # shadow the installed package during the out-of-tree distribution gate.
        if Path(path).resolve() != _ROOT:
            super().insert(index, path)


def _load_helper(name):
    spec = importlib.util.spec_from_file_location("qlf7_test_" + name, _TOOLS / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# The sdist includes these helpers but deliberately does not install a generic
# top-level `tools` package. Load the exact shipped files, preserving sys.path.
with patch.object(sys, "path", _HelperSearchPath([str(_TOOLS), *sys.path])):
    oracle = _load_helper("check_file7_vectors")
    interop = _load_helper("file_v7_interop")


class ReferenceOracleTests(unittest.TestCase):
    def test_pinned_upstream_answers_and_checked_in_vector_inventory(self):
        self.assertEqual(oracle.check(), 69)
        values = oracle.load_vectors()
        self.assertEqual(values["chunk_abc"].hex(), oracle.KNOWN_ABC)
        self.assertEqual(values["upstream_odd_seal"].hex(), oracle.KNOWN_UPSTREAM_ODD)
        self.assertEqual(set(json.loads(values["manifest_json"])),
                         {"operation_id", "generation", "size", "block_size", "count"})
        self.assertEqual((len(values["manifest"]), len(values["marker"]), len(values["hint_4"]),
                          len(values["seal_committed"])), (72, 512, 64, 160))

    def test_streamed_reference_matches_empty_and_multilevel_odd_tree_vectors(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input"
            for data, key in ((b"", "empty_seal"), (b"".join(oracle.fixture_blocks()), "merkle_seal")):
                with self.subTest(size=len(data)):
                    path.write_bytes(data)
                    result = interop.reference_file(path)
                    self.assertEqual(result["merkle_root"], oracle.load_vectors()[key].hex())
                    self.assertEqual(result["sha256"], sha256(data).hexdigest())

    def test_independent_geometry_and_tail_never_claim_a_prefix(self):
        for size, expected in ((0, 65536), (1 << 36, 65536), ((1 << 36) + 1, 131072),
                               (1 << 46, 67108864)):
            self.assertEqual(interop.block_size_for(size), expected)
        for size in (-1, (1 << 46) + 1):
            with self.assertRaises(ValueError):
                interop.block_size_for(size)
        for size in (2 * 65536 + 1, 4 * 65536 + 17, 8 * 65536):
            reference = {"size": size, "block_size": 65536, "count": (size + 65535) // 65536}
            offset, length = interop.tail_range(reference)
            self.assertGreaterEqual(offset, 65536)
            self.assertLessEqual(offset + length, size)
            self.assertGreaterEqual((offset + length - 1) // 65536, reference["count"] - 1)

    def test_vector_checker_rejects_drift_duplicate_keys_and_noncanonical_hex(self):
        original = oracle.VECTOR.read_text(encoding="ascii")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.txt"
            for text in (original.replace("chunk_abc=e9", "chunk_abc=00"),
                         original + "chunk_abc=00\n", original.replace("chunk_abc=e9", "chunk_abc=E9")):
                path.write_text(text, encoding="ascii")
                with self.assertRaises(ValueError):
                    oracle.check(path)


class PythonSharedVectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f = file_v7
        cls.vectors = oracle.load_vectors()

    def number(self, key):
        return int.from_bytes(self.vectors[key], "big")

    def manifest(self):
        return self.f.Manifest.decode(self.vectors["manifest"])

    def test_exact_srp4_chunk_leaf_empty_and_multilevel_odd_seals(self):
        f, values = self.f, self.vectors
        self.assertEqual(f.chunk_hash(b"abc"), values["chunk_abc"])
        self.assertEqual(f.chunk_hash(b""), values["chunk_empty"])
        digests = []
        for index, data in enumerate(oracle.fixture_blocks()):
            digest = f.chunk_hash(data)
            self.assertEqual(digest, values[f"block_{index}_chunk"])
            self.assertEqual(f.leaf_hash(index, index * 65536, len(data), digest), values[f"block_{index}_leaf"])
            digests.append(digest)
        self.assertEqual(f.merkle_seal(self.number("size"), 65536, digests), values["merkle_seal"])
        self.assertEqual(f.merkle_seal(0, 65536, []), values["empty_seal"])
        self.assertEqual(f.merkle_seal(8195, 4096, [values[f"upstream_odd_chunk_{i}"] for i in range(3)]),
                         values["upstream_odd_seal"])

    def test_exact_generation_operation_and_canonical_manifest(self):
        f, v = self.f, self.vectors
        self.assertEqual(f.generation_hash(v["sender_pin_sha256"], self.number("source_device"),
                                          self.number("source_inode"), self.number("size"),
                                          self.number("mtime_seconds"), self.number("mtime_nanos"),
                                          self.number("ctime_seconds"), self.number("ctime_nanos"), 65536), v["generation"])
        self.assertEqual(f.operation_id(v["sender_pin_sha256"], v["receiver_pin_sha256"], v["generation"],
                                       self.number("size"), 65536), v["derived_operation_id"])
        manifest = self.manifest()
        self.assertEqual(manifest.encode(), v["manifest"])
        self.assertEqual(manifest.count, self.number("count"))
        self.assertEqual(f.Manifest(v["operation_id"], self.number("size"), v["generation"]).encode(), v["manifest"])
        self.assertEqual(f.Manifest.decode(v["empty_manifest"]).count, 0)
        for offset in (4, 5, 6, 7, 32, 36, 39):
            bad = bytearray(v["manifest"])
            bad[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                f.Manifest.decode(bytes(bad))
        # Geometry may be valid for the hash helper yet must be rejected by the transport.
        bad = bytearray(v["manifest"])
        struct.pack_into(">II", bad, 32, 4096, (self.number("size") + 4095) // 4096)
        with self.assertRaises(ValueError):
            f.Manifest.decode(bytes(bad))

    def test_exact_marker_hints_and_seal_checkpoints(self):
        f, v, m = self.f, self.vectors, self.manifest()
        encoded = f.encode_marker(m, v["sender_pin_sha256"], v["receiver_pin_sha256"],
                                  self.number("parent_device"), self.number("parent_inode"),
                                  self.number("stage_device"), self.number("stage_inode"), v["output_leaf"])
        self.assertEqual(encoded, v["marker"])
        f.decode_marker(encoded)
        for index in (0, 3, 4):
            self.assertEqual(f.encode_hint(m, index, v[f"block_{index}_chunk"]), v[f"hint_{index}"])
            self.assertEqual(f.decode_hint(m, index, v[f"hint_{index}"]), v[f"block_{index}_chunk"])
            self.assertIsNone(f.decode_hint(m, index, v[f"hint_{index}"][:-1]))
        self.assertIsNone(f.decode_hint(m, 0, v["hint_3"]))
        for phase, name in ((1, "seal_sealed"), (2, "seal_committed")):
            self.assertEqual(f.encode_seal(m, v["file_sha256"], v["merkle_seal"], phase=phase), v[name])
            decoded = f.decode_seal(v[name])
            self.assertEqual((decoded.phase, decoded.operation_id, decoded.generation, decoded.digest,
                              decoded.merkle_root, decoded.size),
                             (phase, m.operation_id, m.generation, v["file_sha256"], v["merkle_seal"], m.size))

    def test_reserved_metadata_bytes_fail_even_with_recomputed_checksums(self):
        for offset in (5, 6, 7, 178 + len(self.vectors["output_leaf"]), 433, 479):
            bad = bytearray(self.vectors["marker"])
            bad[offset] = 1
            bad[480:] = sha256(bad[:480]).digest()
            with self.subTest(marker_offset=offset), self.assertRaises(ValueError):
                self.f.decode_marker(bytes(bad))
        for offset in (5, 6, 7):
            bad = bytearray(self.vectors["seal_sealed"])
            bad[offset] = 3
            bad[128:] = sha256(bad[:128]).digest()
            with self.subTest(seal_offset=offset), self.assertRaises(ValueError):
                self.f.decode_seal(bytes(bad))

    def test_every_independent_wire_frame_survives_fragmented_framing(self):
        for name, raw in self.vectors.items():
            if not name.startswith("frame_"):
                continue
            with self.subTest(frame=name):
                self.assertEqual(self.f._frame(raw[4], raw[5:]), raw)
                framer = self.f._Framer(67108864 + 65 if raw[4] == 3 else 1024)
                received = []
                for start in range(0, len(raw), 7):
                    received.extend(framer.feed(raw[start:start + 7]))
                self.assertEqual(received, [(raw[4], raw[5:])])
        for length in (0, 1025, 2**32 - 1):
            framer = self.f._Framer(1024)
            with self.subTest(length=length), self.assertRaises(ValueError):
                framer.feed(struct.pack(">I", length))
            self.assertEqual(len(framer.buffer), 0)


if __name__ == "__main__":
    unittest.main()
