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

"""Independent QLF5/QLR5/QLC5 regression vectors, without project imports.

The >4 GiB manifest is synthetic: it tests integer/framing boundaries, not
transmission of a >4 GiB file. All keys and hashes here are public TEST ONLY.
"""
import argparse
import hashlib
from pathlib import Path
import struct

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

VECTOR = Path(__file__).resolve().parents[1] / "docs/vectors/file5.txt"
HEADER = struct.Struct(">4sBBH16sQIQI32sQ32s32s")
OBJECT = struct.Struct(">4sBBH16sQII32sQ32s")
SEGMENT = 8388608
EMPTY = hashlib.sha256(b"").digest()


def derive():
    op = bytes(range(16))
    tail = b"large-file-tail!!"
    total, offset = (1 << 32) + len(tail), 1 << 32
    digest = hashlib.sha256(b"synthetic whole-file digest above 4 GiB").digest()
    prefix = hashlib.sha256(b"synthetic prefix digest at 4 GiB").digest()
    basis_size = total + 65553
    basis_hash = hashlib.sha256(b"synthetic whole-basis digest").digest()
    result = {"operation_id": op, "tail": tail, "whole_digest": digest,
              "prefix_digest": prefix, "empty_digest": EMPTY}
    def header(magic, kind, flags=0, start=0, length=0, payload=EMPTY):
        return HEADER.pack(magic, 1, kind, flags, op, total, SEGMENT, start,
                           length, digest, basis_size if flags else 0,
                           basis_hash if flags else bytes(32), payload)
    raw = (OBJECT.pack(b"QLO5", 1, 0, 0, op, len(tail), 65536, 1,
                       hashlib.sha256(tail).digest(), 0, bytes(32))
           + b"\x00" + hashlib.sha256(tail).digest() + tail)
    result["tail_pack"] = raw
    for flags, suffix in ((0, "plain"), (1, "basis")):
        result["status_" + suffix] = header(b"QLF5", 0, flags)
        result["begin_" + suffix] = header(b"QLF5", 1, flags)
        result["data_" + suffix] = header(b"QLF5", 2, flags, offset, len(tail), hashlib.sha256(raw).digest()) + raw
        result["commit_" + suffix] = header(b"QLF5", 3, flags, total)
        for state, name, start, check in ((0, "absent", 0, EMPTY),
                (1, "receiving", offset, prefix), (2, "committed", total, digest),
                (3, "conflict", 0, EMPTY), (4, "rejected", 0, EMPTY)):
            result[name + "_" + suffix] = header(b"QLR5", state, flags, start, 0, check)
    def pin(seed):
        return hashlib.sha256(MLDSA65PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()).digest()
    sender = pin(bytes(range(32)))
    receiver = pin(bytes(range(32, 64)))
    service = hashlib.sha256(b"QLP5/service\0quantum-leap/large-file/v5").digest()
    result.update(sender_pin=sender, receiver_pin=receiver, service_id=service)
    for phase, name, durable, check in ((0, "preparing", 0, EMPTY),
            (1, "receiving", offset, prefix), (2, "committed", total, digest)):
        record = bytearray(768)
        record[:6] = b"QLC5" + bytes((1, phase))
        record[8:160] = result["status_plain"]
        record[160:192], record[192:224], record[224:256] = sender, receiver, service
        struct.pack_into(">QQQQQ", record, 256, 17, 23, 0 if phase == 0 else 17,
                         0 if phase == 0 else 29, durable)
        record[296:328] = check
        leaf = b"model.bin"
        struct.pack_into(">H", record, 328, len(leaf))
        record[336:336 + len(leaf)] = leaf
        record[592:629] = b"part-" + b"0" * 32
        record[736:] = hashlib.sha256(record[:736]).digest()
        result["checkpoint_" + name] = bytes(record)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--create", action="store_true")
    args = parser.parse_args()
    expected = derive()
    if args.create:
        VECTOR.write_text("# QLF5 / QLR5 / QLC5 TEST ONLY regression vectors.\n"
                          + "".join(f"{key}={value.hex()}\n" for key, value in expected.items()))
    actual = dict(line.split("=", 1) for line in VECTOR.read_text().splitlines()
                  if line and not line.startswith("#"))
    if set(actual) != set(expected):
        raise ValueError("file vector inventory mismatch")
    for key, value in expected.items():
        if bytes.fromhex(actual[key]) != value:
            raise ValueError(f"file vector mismatch: {key}")
    print(f"QLF5/QLR5/QLC5: {len(expected)} independent vectors verified")


if __name__ == "__main__":
    main()
