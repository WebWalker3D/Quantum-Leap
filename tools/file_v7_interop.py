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
"""Actual Python/Rust QLF7 socket transfers and progressive sparse recovery.

Both CLI directions run by default. --resume first serves a random tail range
to the other language, then switches both implementations for the full copy.
--corrupt damages one retained block; the other must still be rehashed/reused.
Reference hashes and checkpoint decoding do not import the QLF7 implementation.
These are local correctness experiments, not WAN throughput measurements.
"""
import argparse
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import random
import re
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

if __package__:
    from .check_file7_vectors import chunk, leaf
    from .file_interop import fixture, ready
    from .file_v6_interop import MAX_OBSERVED_ASSOCIATIONS, Relay
    from .network_benchmark import Endpoint, checkpoint, file_digest, provenance
else:
    from check_file7_vectors import chunk, leaf
    from file_interop import fixture, ready
    from file_v6_interop import MAX_OBSERVED_ASSOCIATIONS, Relay
    from network_benchmark import Endpoint, checkpoint, file_digest, provenance

MIN_BLOCK = 65536
MAX_BLOCK = 67108864
MAX_BLOCKS = 1048576
MAX_FILE_SIZE = MAX_BLOCK * MAX_BLOCKS


def block_size_for(size):
    if not 0 <= size <= MAX_FILE_SIZE:
        raise ValueError("reference size outside QLF7 geometry")
    block_size = MIN_BLOCK
    while (size + block_size - 1) // block_size > MAX_BLOCKS:
        block_size *= 2
    return block_size


def reference_file(path):
    """Stream bytes; keep only the bounded packed leaf catalog (at most 32 MiB)."""
    size = path.stat().st_size
    block_size = block_size_for(size)
    whole, leaves, count = sha256(), bytearray(), 0
    with path.open("rb") as source:
        while data := source.read(block_size):
            whole.update(data)
            leaves.extend(leaf(count, count * block_size, len(data), chunk(data)))
            count += 1
    if count != (size + block_size - 1) // block_size:
        raise ValueError("reference source changed while hashing")
    while len(leaves) > 32:
        if len(leaves) % 64:
            leaves.extend(leaves[-32:])
        next_level = bytearray()
        for start in range(0, len(leaves), 64):
            next_level.extend(sha256(b"SRP/4 node\0" + leaves[start:start + 64]).digest())
        leaves = next_level
    root = bytes(leaves) if leaves else sha256(b"SRP/4 empty\0").digest()
    seal = sha256(b"SRP/4 merkle seal\0" + struct.pack(">QQQ", size, block_size, count) + root).hexdigest()
    return {"size": size, "block_size": block_size, "count": count,
            "sha256": whole.hexdigest(), "merkle_root": seal}


def reference_manifest(source, sender_public, receiver_public):
    status = source.stat()
    block_size = block_size_for(status.st_size)
    mtime_seconds, mtime_nanos = divmod(status.st_mtime_ns, 1_000_000_000)
    ctime_seconds, ctime_nanos = divmod(status.st_ctime_ns, 1_000_000_000)
    sender_pin, receiver_pin = sha256(sender_public.read_bytes()).digest(), sha256(receiver_public.read_bytes()).digest()
    generation = sha256(b"QLF7/generation\0" + sender_pin + struct.pack(">8Q", status.st_dev,
                        status.st_ino, status.st_size, mtime_seconds, mtime_nanos,
                        ctime_seconds, ctime_nanos, block_size)).digest()
    operation = sha256(b"QLF7/operation\0" + sender_pin + receiver_pin + generation
                       + struct.pack(">QQ", status.st_size, block_size)).digest()[:16]
    return struct.pack(">4sBBH16sQII32s", b"QLF7", 1, 0, 0, operation, status.st_size,
                       block_size, (status.st_size + block_size - 1) // block_size, generation)


def decode_marker(state, output, manifest, sender_public, receiver_public):
    raw = (state / "qlf7.marker").read_bytes()
    if len(raw) != 512 or raw[:8] != b"QFC7\x01\0\0\0" or sha256(raw[:480]).digest() != raw[480:]:
        raise ValueError("invalid independent QLF7 marker checksum/header")
    if raw[8:80] != manifest:
        raise ValueError("marker manifest differs from independently derived source generation/operation")
    if raw[80:112] != sha256(sender_public.read_bytes()).digest() or raw[112:144] != sha256(receiver_public.read_bytes()).digest():
        raise ValueError("marker peer pin mismatch")
    parent, stage = output.parent.stat(), (state / "qlf7.stage").stat()
    if struct.unpack_from(">4Q", raw, 144) != (parent.st_dev, parent.st_ino, stage.st_dev, stage.st_ino):
        raise ValueError("marker inode bindings differ from actual parent/stage")
    length = struct.unpack_from(">H", raw, 176)[0]
    if not 1 <= length <= 255 or raw[178:178 + length] != os.fsencode(output.name) or any(raw[178 + length:480]):
        raise ValueError("marker leaf/reserved bytes are noncanonical")
    return {"operation_id": manifest[8:24].hex(), "generation": manifest[40:72].hex(),
            "parent_device": parent.st_dev, "parent_inode": parent.st_ino,
            "stage_device": stage.st_dev, "stage_inode": stage.st_ino}


def decode_seal(state, manifest, reference, phase=2):
    raw = (state / "qlf7.seal").read_bytes()
    if (len(raw) != 160 or raw[:8] != b"QFS7" + bytes((1, phase, 0, 0))
            or sha256(raw[:128]).digest() != raw[128:]):
        raise ValueError("invalid independent QLF7 seal checkpoint")
    if (raw[8:24] != manifest[8:24] or raw[24:56] != manifest[40:72]
            or raw[56:88].hex() != reference["sha256"] or raw[88:120].hex() != reference["merkle_root"]
            or int.from_bytes(raw[120:128], "big") != reference["size"]):
        raise ValueError("seal checkpoint differs from independent source commitments")
    return {"phase": phase, "operation_id": raw[8:24].hex(), "generation": raw[24:56].hex(),
            "sha256": raw[56:88].hex(), "merkle_root": raw[88:120].hex(), "size": reference["size"]}


def hint_inventory(state, source, manifest, reference):
    """Check sparse hints independently without treating them as authority."""
    present = []
    hints = state / "qlf7.hints"
    if hints.stat().st_size > 64 * reference["count"]:
        raise ValueError("hint file exceeds bounded catalog size")
    with hints.open("rb") as records, source.open("rb") as original:
        for index in range(reference["count"]):
            raw = records.read(64)
            if not raw or not any(raw):
                continue
            if len(raw) != 64 or raw[32:] != sha256(b"QLF7/hint\0" + manifest + struct.pack(">Q", index) + raw[:32]).digest():
                raise ValueError("partial reader left an invalid hint record")
            original.seek(index * reference["block_size"])
            data = original.read(min(reference["block_size"], reference["size"] - index * reference["block_size"]))
            if raw[:32] != chunk(data):
                raise ValueError("partial reader hint differs from independent source block")
            present.append(index)
    return present


def _number(text, label):
    match = re.search(re.escape(label) + r" (\d+)(?:\.|\s|$)", text)
    if match is None:
        raise ValueError(f"missing receipt field {label}")
    return int(match[1])


def receipt(text):
    fields = {}
    for key, label, width in (("operation_id", "Operation ID", 32), ("sha256", "SHA-256", 64),
                              ("merkle_root", "Merkle", 64)):
        match = re.search(re.escape(label) + rf" ([0-9a-f]{{{width}}})(?:\.|\s|$)", text)
        if match is None:
            raise ValueError(f"missing canonical QLF7 receipt {label}")
        fields[key] = match[1]
    if "Profile QLF7" not in text:
        raise ValueError("missing QLF7 receipt profile")
    for key, label in (("size", "Logical bytes"), ("offset", "Durable bytes"),
                       ("resumed_from", "Resumed from"), ("encoded_size", "Encoded bytes"),
                       ("verified_shards", "Verified shards"), ("resumed_bytes", "Reused verified bytes")):
        fields[key] = _number(text, label)
    return fields


def tail_range(reference):
    if reference["count"] < 3:
        raise ValueError("tail-first sparse restart requires at least three blocks")
    jitter = random.Random(0x514C4637 + reference["size"]).randint(1, 2048)
    offset = (reference["count"] - 1) * reference["block_size"] - jitter
    return offset, min(4093, reference["size"] - offset)


def run_trial(args, direction):
    rust, python = [str(args.binary.resolve())], [sys.executable, "-m", "quantum_leap"]
    rx_command, tx_command = (rust, python) if direction == "python-to-rust" else (python, rust)
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    report = {"direction": direction, "profile": "qlf7", "passed": False, "size": args.size,
              "ipv6": args.ipv6, "ip_protocol": args.ip_protocol, "resume": args.resume,
              "corrupt": args.corrupt, "bulk_partial_close": args.bulk_close,
              "complete_reader": args.complete_reader, "drop_every": args.drop_every,
              "literal": args.literal,
              "delay_ms": args.delay_ms, "expected_associations": args.expect_associations,
              "errors": [], "attempts": []}
    active, relay = [], None
    with tempfile.TemporaryDirectory(prefix="qlf7-interop-") as temporary:
        directory = Path(temporary)
        source, output, state = directory / "input", directory / "output", directory / "state"
        try:
            report["fixture"] = fixture(source, args.size, args.mode)
            reference = reference_file(source)
            report["reference"] = reference
            if reference["sha256"] != report["fixture"]["sha256"]:
                raise ValueError("independent fixture hashes disagree")
            keys = []
            for name, command in (("receiver", rx_command), ("sender", tx_command)):
                seed, public = directory / (name + ".seed"), directory / (name + ".pub")
                keygen = Endpoint([*command, "keygen", "--private", str(seed), "--public", str(public)],
                                  ROOT, env, directory / (name + ".keygen.usage"), 15)
                active.append(keygen)
                result = keygen.finish()
                if result["exit"] != 0:
                    raise RuntimeError(f"key generation failed: {result}")
                keys.append((seed, public))
            receiver_keys, sender_keys = keys
            manifest = reference_manifest(source, sender_keys[1], receiver_keys[1])
            report["manifest"] = {"wire_hex": manifest.hex(), "operation_id": manifest[8:24].hex(),
                                  "generation": manifest[40:72].hex()}
            host = "::1" if args.ipv6 else "127.0.0.1"
            medium = ["--carrier", "raw-ip", "--ip-protocol", str(args.ip_protocol)] if args.ip_protocol else []
            common = ["--timeout", str(args.timeout), "--transfer-timeout", str(args.timeout),
                      "--suite", str(getattr(args, "suite", 1)), *medium]

            def start_pair(receiver_command, sender_command, number, *, read=None):
                nonlocal relay
                rx_args = (["read-file", "--offset", str(read[0]), "--length", str(read[1]),
                            "--range-output", str(directory / "range.bin"),
                            *(["--complete"] if args.complete_reader else [])] if read else
                           ["receive-file", "--protocol", "7"])
                receiver = Endpoint([*receiver_command, *rx_args, "--bind", host,
                                     "--identity", str(receiver_keys[0]), "--peer", str(sender_keys[1]),
                                     "--output", str(output), "--state-dir", str(state),
                                     "--max-file-size", str(args.size), *common,
                                     *([] if args.ip_protocol else ["--port", "0"])],
                                    ROOT, env, directory / f"receiver-{number}.usage", args.timeout + 10)
                active.append(receiver)
                greeting = ready(receiver)
                port = []
                if not args.ip_protocol:
                    value = int(greeting.rsplit(":", 1)[1])
                    if args.drop_every or args.delay_ms or (read is None and args.expect_associations is not None):
                        relay = Relay((host, value), args.ipv6, args.drop_every, args.delay_ms, getattr(args, "suite", 1))
                        value = relay.port
                    port = ["--port", str(value)]
                sender = Endpoint([*sender_command, "send-file", "--protocol", "7", "--host", host,
                                   "--identity", str(sender_keys[0]), "--peer", str(receiver_keys[1]),
                                   "--input", str(source), *common, *port,
                                   *(["--literal"] if args.literal else []),
                                   *(["--reader"] if read is not None and not args.bulk_close else []),
                                   *(["--local-ip", "::1" if args.ipv6 else "127.0.0.2"] if args.ip_protocol else [])],
                                  ROOT, env, directory / f"sender-{number}.usage", args.timeout + 10)
                active.append(sender)
                tx, rx = sender.finish(), receiver.finish()
                result = {"kind": "progressive-reader" if read else "bulk-copy", "sender": tx, "receiver": rx}
                if relay is not None:
                    relay.close()
                    result["relay"] = relay.report()
                    relay = None
                    if args.drop_every and result["relay"].get("intentional_drops", 0) == 0:
                        raise ValueError("requested packet loss was not exercised")
                report["attempts"].append(result)
                return result

            expected_reused, expected_prefix = 0, 0
            if args.resume:
                offset, length = tail_range(reference)
                with source.open("rb") as original:
                    original.seek(offset)
                    selected = original.read(length)
                partial = start_pair(tx_command, rx_command, 0, read=(offset, length))
                tx, rx = partial["sender"], partial["receiver"]
                if rx["exit"] != 0 or (tx["exit"] == 0 if args.bulk_close else tx["exit"] != 0):
                    raise RuntimeError(f"partial reader/source outcome failed: sender={tx}; receiver={rx}")
                if args.bulk_close and ("file receipt" in tx["stdout"].lower() or "Logical bytes" in tx["stdout"]):
                    raise ValueError("bulk source reported completion for a partial reader")
                if (_number(rx["stdout"], "Read offset") != offset or _number(rx["stdout"], "Read bytes") != length
                        or f"Range SHA-256 {sha256(selected).hexdigest()}" not in rx["stdout"]
                        or "Profile QLF7" not in rx["stdout"]
                        or f"Complete {'yes' if args.complete_reader else 'no'}" not in rx["stdout"]):
                    raise ValueError("partial reader stdout differs from the independently selected range")
                if (directory / "range.bin").read_bytes() != selected:
                    raise ValueError("actual read_at bytes differ from the source range")
                if output.exists():
                    raise ValueError("progressive reader unexpectedly published the whole-file pathname")
                partial["marker"] = decode_marker(state, output, manifest, sender_keys[1], receiver_keys[1])
                indices = hint_inventory(state, source, manifest, reference)
                wanted = (list(range(reference["count"])) if args.complete_reader else
                          list(range(offset // reference["block_size"], (offset + length - 1) // reference["block_size"] + 1)))
                if indices != wanted:
                    raise ValueError(f"reader fetched unexpected blocks: expected={wanted}, actual={indices}")
                if args.complete_reader:
                    partial["checkpoint"] = decode_seal(state, manifest, reference, phase=1)
                elif (state / "qlf7.seal").exists() or 0 in indices:
                    raise ValueError("tail-first reader unexpectedly fetched a prefix or sealed the whole file")
                partial["range"] = {"offset": offset, "length": length, "sha256": sha256(selected).hexdigest(),
                                    "hint_indices": list(indices), "whole_output_absent": True,
                                    "first_block_absent": 0 not in indices, "switched_languages_on_restart": True}
                if args.corrupt:
                    damaged = indices[-1]
                    with (state / "qlf7.stage").open("r+b", buffering=0) as stage:
                        stage.seek(damaged * reference["block_size"])
                        previous = stage.read(1)
                        if len(previous) != 1:
                            raise ValueError("corruption fixture did not locate retained bytes")
                        stage.seek(damaged * reference["block_size"])
                        stage.write(bytes([previous[0] ^ 0x80]))
                        os.fsync(stage.fileno())
                    indices.remove(damaged)
                    partial["range"]["corrupted_block"] = damaged
                if args.literal:
                    indices = []
                partial["range"]["expected_reusable_indices"] = list(indices)
                expected_reused = sum(min(reference["block_size"], reference["size"] - i * reference["block_size"])
                                      for i in indices)
                reused_set = set(indices)
                for i in range(reference["count"]):
                    if i not in reused_set:
                        break
                    expected_prefix += min(reference["block_size"], reference["size"] - i * reference["block_size"])

            final = start_pair(rx_command, tx_command, 1)
            tx, rx = final["sender"], final["receiver"]
            if tx["exit"] != 0 or rx["exit"] != 0:
                raise RuntimeError(f"endpoint failure: sender={tx}; receiver={rx}")
            receipts = [receipt(text) for text in (tx["stdout"], rx["stdout"])]
            expected = {"operation_id": manifest[8:24].hex(), "size": args.size, "offset": args.size,
                        "sha256": reference["sha256"], "merkle_root": reference["merkle_root"],
                        "verified_shards": reference["count"], "resumed_from": expected_prefix,
                        "resumed_bytes": expected_reused, "encoded_size": args.size - expected_reused}
            if receipts[0] != expected or receipts[1] != expected:
                raise ValueError(f"endpoint receipts differ from independent expected {expected}: {receipts}")
            if not output.is_file() or output.stat().st_size != args.size or file_digest(output) != reference["sha256"]:
                raise ValueError("published output differs from the streamed fixture")
            marker = decode_marker(state, output, manifest, sender_keys[1], receiver_keys[1])
            status = output.stat()
            if (status.st_dev, status.st_ino) != (marker["stage_device"], marker["stage_inode"]):
                raise ValueError("published output is not the exact marker-bound stage inode")
            report["receipt"], report["marker"] = receipts[0], marker
            report["checkpoint"] = decode_seal(state, manifest, reference)
            if args.expect_associations is not None:
                observed = final.get("relay", {}).get("init_associations", 0)
                if observed != args.expect_associations:
                    raise ValueError(f"expected {args.expect_associations} distinct INIT associations, observed {observed}")
            report["passed"] = True
        except Exception as exc:
            report["errors"].append(f"{type(exc).__name__}: {exc}")
        finally:
            if relay is not None:
                try:
                    relay.close()
                except Exception as exc:
                    report["errors"].append(f"relay cleanup: {exc}")
                report["cleanup_relay"] = relay.report()
            for endpoint in active:
                if endpoint.result is None:
                    endpoint.stop("QLF7 interoperability cleanup")
                    result = endpoint.finish()
                    report.setdefault("cleanup_endpoints", []).append(result)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/debug/quantum-leap"))
    parser.add_argument("--size", type=int, default=4 * MIN_BLOCK + 17)
    parser.add_argument("--mode", choices=("mixed", "fresh"), default="fresh")
    parser.add_argument("--ipv6", action="store_true")
    parser.add_argument("--literal", action="store_true", help="force BLOCK data even when a rehashed cache hint matches")
    parser.add_argument("--resume", action="store_true", help="read tail first, close, switch languages, then copy")
    parser.add_argument("--corrupt", action="store_true", help="damage one tail cache block before the cross-language restart")
    parser.add_argument("--bulk-close", action="store_true", help="require bulk source failure for the partial reader close")
    parser.add_argument("--complete-reader", action="store_true", help="complete and seal the reader without publishing, then restart")
    parser.add_argument("--drop-every", type=int, default=0)
    parser.add_argument("--delay-ms", type=float, default=0.)
    parser.add_argument("--expect-associations", type=int, help="require this many public INIT session IDs during the final copy")
    parser.add_argument("--ip-protocol", type=int, choices=(253, 254))
    parser.add_argument("--suite", type=int, choices=(1, 2), default=1)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--directions", nargs="+", choices=("python-to-rust", "rust-to-python"),
                        default=["python-to-rust", "rust-to-python"])
    parser.add_argument("--json", type=Path)
    args = parser.parse_args(argv)
    if (not 0 <= args.size <= 1 << 40 or not 1 <= args.timeout <= 3600 or args.drop_every < 0
            or not math.isfinite(args.delay_ms) or not 0 <= args.delay_ms <= 5000):
        parser.error("invalid size, timeout or bounded fault parameters")
    if args.corrupt or args.bulk_close or args.complete_reader:
        args.resume = True
    if args.resume and (args.size + block_size_for(args.size) - 1) // block_size_for(args.size) < 3:
        parser.error("tail-first sparse restart requires at least three blocks")
    if args.complete_reader and (args.corrupt or args.bulk_close):
        parser.error("complete-reader cannot combine with corruption or bulk partial-close proof")
    if args.ip_protocol and (args.drop_every or args.delay_ms or args.expect_associations is not None):
        parser.error("UDP relay observation/faults cannot combine with native raw IP")
    if args.expect_associations is not None and not 1 <= args.expect_associations <= MAX_OBSERVED_ASSOCIATIONS:
        parser.error(f"expected associations must be in 1..{MAX_OBSERVED_ASSOCIATIONS}")
    report = {"schema_version": 1, "scope": "local QLF7 correctness; no WAN performance claim",
              "provenance": provenance(ROOT, args.binary), "trials": []}
    for direction in args.directions:
        result = run_trial(args, direction)
        report["trials"].append(result)
        if args.json:
            checkpoint(args.json, report)
        print(json.dumps(result, sort_keys=True), flush=True)
    return 0 if all(result["passed"] for result in report["trials"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
