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
"""Independent QLF7/SRP4 wire, hash and durable-state vectors.

This oracle imports only Python's standard library. The synthetic stat and
identity bindings are public TEST ONLY values, never filesystem claims.
The five-block fixture duplicates odd children at more than one tree level.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import struct

VECTOR = Path(__file__).resolve().parents[1] / "docs/vectors/file7.txt"
MIN_BLOCK = 65536
KNOWN_ABC = "e9174d6e752b30201e6794b99a35f640aae3adf4f90e5375c34b06f5af4cb5c6"
KNOWN_UPSTREAM_ODD = "1d786d16b798f6a21866d26e88a11b6efcb3fb0d896a8329eaf92c17ef8ea737"
NOTICE = """# QLF7 / SRP4 public TEST ONLY regression vectors.
# Independently encoded with Python stdlib struct/hashlib; no production imports.
# Pinned SRP4 reference: Shard-Rush d23a33863cab588e499d55cd8fd9652321daba4f.
# QLF7 fixture: four full 65536-byte blocks; block i repeats byte(i), then 00..10.
# Five leaves require odd-child duplication at two levels. Empty uses count zero.
# Synthetic source stats and identity pins do not describe a real file or key.
# All values are lowercase hex bytes; integers are unsigned big endian.
# Upstream odd-tree fixture: a*4096, b*4096, ccc; 4096 is hash-only geometry.
# encoded_size counts accepted literal BLOCK bytes, excluding descriptors/framing.
"""


def chunk(data):
    return sha256(b"SRP/4 chunk\0" + struct.pack(">Q", len(data)) + data).digest()


def leaf(index, offset, length, digest):
    return sha256(b"SRP/4 leaf\0" + struct.pack(">QQQ", index, offset, length) + digest).digest()


def tree_root(leaves):
    level = list(leaves)
    if not level:
        return sha256(b"SRP/4 empty\0").digest()
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [sha256(b"SRP/4 node\0" + level[i] + level[i + 1]).digest()
                 for i in range(0, len(level), 2)]
    return level[0]


def seal(size, block_size, leaves):
    count = (size + block_size - 1) // block_size
    return sha256(b"SRP/4 merkle seal\0" + struct.pack(">QQQ", size, block_size, count)
                  + tree_root(leaves)).digest()


def frame(kind, payload=b""):
    return struct.pack(">IB", len(payload) + 1, kind) + payload


def fixture_blocks():
    for index in range(4):
        yield bytes([index]) * MIN_BLOCK
    yield bytes(range(17))


def derive():
    op, sender, receiver = bytes(range(16)), bytes(range(32)), bytes(range(32, 64))
    blocks = list(fixture_blocks())
    size, count = sum(map(len, blocks)), len(blocks)
    digests = [chunk(data) for data in blocks]
    leaves = [leaf(index, index * MIN_BLOCK, len(data), digests[index])
              for index, data in enumerate(blocks)]
    whole = sha256(b"".join(blocks)).digest()
    merkle = seal(size, MIN_BLOCK, leaves)
    stat_fields = (0x4142434445464748, 0x5152535455565758, size,
                   1700000000, 123456789, 1700000001, 987654321, MIN_BLOCK)
    generation_preimage = b"QLF7/generation\0" + sender + struct.pack(">8Q", *stat_fields)
    generation = sha256(generation_preimage).digest()
    derived_op = sha256(b"QLF7/operation\0" + sender + receiver + generation
                        + struct.pack(">QQ", size, MIN_BLOCK)).digest()[:16]
    manifest = struct.pack(">4sBBH16sQII32s", b"QLF7", 1, 0, 0, op,
                           size, MIN_BLOCK, count, generation)
    empty_manifest = struct.pack(">4sBBH16sQII32s", b"QLF7", 1, 0, 0, op,
                                 0, MIN_BLOCK, 0, generation)
    result = {
        "size": struct.pack(">Q", size), "block_size": struct.pack(">I", MIN_BLOCK),
        "count": struct.pack(">I", count), "operation_id": op,
        "sender_pin_sha256": sender, "receiver_pin_sha256": receiver,
        "source_device": struct.pack(">Q", stat_fields[0]),
        "source_inode": struct.pack(">Q", stat_fields[1]),
        "mtime_seconds": struct.pack(">Q", stat_fields[3]),
        "mtime_nanos": struct.pack(">Q", stat_fields[4]),
        "ctime_seconds": struct.pack(">Q", stat_fields[5]),
        "ctime_nanos": struct.pack(">Q", stat_fields[6]),
        "generation_preimage": generation_preimage, "generation": generation,
        "derived_operation_id": derived_op,
        "chunk_abc": chunk(b"abc"), "chunk_empty": chunk(b""),
        "empty_tree": tree_root([]), "empty_seal": seal(0, MIN_BLOCK, []),
        "file_sha256": whole, "tree_root": tree_root(leaves), "merkle_seal": merkle,
        "manifest": manifest, "empty_manifest": empty_manifest,
        "manifest_json": json.dumps({"operation_id": op.hex(), "generation": generation.hex(),
                                     "size": size, "block_size": MIN_BLOCK, "count": count},
                                    separators=(",", ":")).encode("ascii"),
        "tail_bytes": blocks[-1],
    }
    if result["chunk_abc"].hex() != KNOWN_ABC:
        raise ValueError("independent SRP/4 chunk(abc) differs from pinned upstream answer")
    upstream = (b"a" * 4096, b"b" * 4096, b"ccc")
    upstream_leaves = [leaf(i, i * 4096, len(data), chunk(data)) for i, data in enumerate(upstream)]
    result["upstream_odd_size"] = struct.pack(">Q", 8195)
    result["upstream_odd_block_size"] = struct.pack(">Q", 4096)
    result["upstream_odd_tree"] = tree_root(upstream_leaves)
    result["upstream_odd_seal"] = seal(8195, 4096, upstream_leaves)
    result["upstream_odd_sha256"] = sha256(b"".join(upstream)).digest()
    if result["upstream_odd_seal"].hex() != KNOWN_UPSTREAM_ODD:
        raise ValueError("independent SRP/4 odd-tree seal differs from pinned upstream answer")
    for index, data in enumerate(upstream):
        result[f"upstream_odd_chunk_{index}"] = chunk(data)
    for index in range(count):
        result[f"block_{index}_chunk"] = digests[index]
        result[f"block_{index}_leaf"] = leaves[index]

    parent_dev, parent_ino = 0x0102030405060708, 0x1112131415161718
    stage_dev, stage_ino = 0x2122232425262728, 0x3132333435363738
    output_leaf = b"archive.bin"
    marker_body = (b"QFC7\x01" + bytes(3) + manifest + sender + receiver
                   + struct.pack(">QQQQH", parent_dev, parent_ino, stage_dev, stage_ino, len(output_leaf))
                   + output_leaf.ljust(255, b"\0") + bytes(47))
    assert len(marker_body) == 480
    result.update(parent_device=struct.pack(">Q", parent_dev), parent_inode=struct.pack(">Q", parent_ino),
                  stage_device=struct.pack(">Q", stage_dev), stage_inode=struct.pack(">Q", stage_ino),
                  output_leaf=output_leaf, marker=marker_body + sha256(marker_body).digest())
    for phase, name in ((1, "seal_sealed"), (2, "seal_committed")):
        checkpoint = b"QFS7" + bytes((1, phase)) + bytes(2) + op + generation + whole + merkle + struct.pack(">Q", size)
        assert len(checkpoint) == 128
        result[name] = checkpoint + sha256(checkpoint).digest()
    for index in (0, 3, 4):
        digest = digests[index]
        result[f"hint_{index}"] = digest + sha256(b"QLF7/hint\0" + manifest
                                                  + struct.pack(">Q", index) + digest).digest()

    result["frame_offer"] = frame(1, manifest)
    result["frame_demand_absent"] = frame(2, struct.pack(">QQB7x32s", 1, 4, 0, bytes(32)))
    result["frame_demand_present"] = frame(2, struct.pack(">QQB7x32s", 2, 3, 1, digests[3]))
    result["frame_block_literal"] = frame(3, struct.pack(">QQQIB3x32s", 1, 4, 4 * MIN_BLOCK,
                                                         len(blocks[4]), 0, digests[4]) + blocks[4])
    result["frame_block_reused"] = frame(3, struct.pack(">QQQIB3x32s", 2, 3, 3 * MIN_BLOCK,
                                                        MIN_BLOCK, 1, digests[3]))
    result["frame_verified"] = frame(4, struct.pack(">QQ", 1, 4))
    result["frame_seal_request"] = frame(5)
    result["frame_seal"] = frame(6, whole + merkle)
    result["frame_receipt"] = frame(7, op + whole + merkle + struct.pack(">QQQQ", size, count,
                                                                          MIN_BLOCK, size - MIN_BLOCK))
    for kind, name in ((8, "rotate"), (9, "rotate_ack"), (10, "close_reader"), (11, "close_ack")):
        result["frame_" + name] = frame(kind)
    result["frame_error"] = frame(12, struct.pack(">H", 7) + b"vector")
    return result


def load_vectors(path=VECTOR):
    actual = {}
    for number, line in enumerate(path.read_text(encoding="ascii").splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError(f"invalid vector line {number}")
        key, value = line.split("=", 1)
        if key in actual or not re.fullmatch(r"[a-z][a-z0-9_]*", key):
            raise ValueError(f"duplicate or invalid vector key at line {number}")
        if not re.fullmatch(r"(?:[0-9a-f]{2})*", value):
            raise ValueError(f"noncanonical vector hex at line {number}")
        actual[key] = bytes.fromhex(value)
    return actual


def check(path=VECTOR):
    expected, actual = derive(), load_vectors(path)
    if set(actual) != set(expected):
        raise ValueError(f"QLF7 vector inventory mismatch: missing={sorted(set(expected) - set(actual))}, "
                         f"unexpected={sorted(set(actual) - set(expected))}")
    for key, value in expected.items():
        if actual[key] != value:
            raise ValueError(f"QLF7 vector mismatch: {key}")
    return len(expected)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--create", action="store_true", help="explicitly regenerate checked-in vectors")
    parser.add_argument("--vectors", type=Path, default=VECTOR)
    args = parser.parse_args(argv)
    if args.create:
        args.vectors.write_text(NOTICE + "".join(f"{key}={value.hex()}\n" for key, value in derive().items()),
                                encoding="ascii")
    print(f"QLF7/SRP4: {check(args.vectors)} independent vectors verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
