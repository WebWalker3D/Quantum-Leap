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

"""Bounded-memory large-file CLI interoperability and restart verification.

Tests actual subprocesses, streamed fixture hashes and durable checkpoints.
Mixed fixtures exercise RAW/ZERO/REPEAT/BASIS; they are correctness tests, not
fresh-data throughput measurements. No router or firewall changes are made.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import selectors
import struct
import sys
import tempfile
import time

if __package__:
    from .network_benchmark import Endpoint, checkpoint, file_digest, provenance
else:
    from network_benchmark import Endpoint, checkpoint, file_digest, provenance

SEGMENT = 8 * 1024 * 1024
SHARD = 65536
ROOT = Path(__file__).resolve().parents[1]


def fixture(path, size, mode="mixed", basis=None):
    counts = {"raw": 0, "zero": 0, "repeat": 0, "basis": 0}
    whole = hashlib.sha256()
    with path.open("wb") as out:
        local = None if basis is None else basis.open("wb")
        try:
            for start in range(0, size, SHARD):
                length = min(SHARD, size - start)
                segment, slot = divmod(start // SHARD, SEGMENT // SHARD)
                unique = hashlib.shake_256(b"QLF5 public fixture" + segment.to_bytes(8, "big")
                                          + slot.to_bytes(4, "big")).digest(length)
                if mode == "fresh" or slot in (0, 3):
                    data, kind = unique, "raw"
                    if basis is not None and slot == 3:
                        kind = "basis"
                elif slot == 2 and length == SHARD:
                    data = hashlib.shake_256(b"QLF5 public fixture" + segment.to_bytes(8, "big")
                                            + bytes(4)).digest(length)
                    kind = "repeat"
                else:
                    data, kind = bytes(length), "zero"
                out.write(data)
                whole.update(data)
                counts[kind] += length
                if local is not None:
                    local.write(data if slot == 3 else bytes(length))
            if local is not None:
                # The last segment's basis can be longer than its logical source.
                local.write(bytes(65553))
        finally:
            if local is not None:
                local.close()
    return {"size": size, "sha256": whole.hexdigest(), "logical_bytes_by_recipe": counts}


def ready(endpoint, timeout=15):
    end = time.monotonic() + timeout
    with selectors.DefaultSelector() as selector:
        selector.register(endpoint.proc.stdout, selectors.EVENT_READ)
        line = bytearray()
        while time.monotonic() < end:
            if not selector.select(max(0, end - time.monotonic())):
                break
            data = os.read(endpoint.proc.stdout.fileno(), 1)
            if not data:
                break
            line.extend(data)
            if data == b"\n":
                endpoint.prefix.extend(line)
                value = line.decode().strip()
                if value.startswith("Listening on "):
                    return value
                raise RuntimeError(f"receiver failed before readiness: {value}")
    raise RuntimeError("receiver did not report readiness")


def saved(path):
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return None
    if (len(data) != 768 or data[:5] != b"QLC5\x01"
            or hashlib.sha256(data[:736]).digest() != data[736:]):
        return None
    return {"phase": data[5], "offset": struct.unpack_from(">Q", data, 288)[0],
            "operation_id": data[16:32].hex(), "sha256": data[56:88].hex()}


def run_trial(args, direction):
    rust, python = [str(args.binary.resolve())], [sys.executable, "-m", "quantum_leap"]
    rx_command, tx_command = (rust, python) if direction == "python-to-rust" else (python, rust)
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    report = {"direction": direction, "passed": False, "mode": args.mode,
              "size": args.size, "ipv6": args.ipv6, "ip_protocol": args.ip_protocol,
              "literal": args.literal,
              "basis": args.basis, "attempts": [], "errors": []}
    active = []
    with tempfile.TemporaryDirectory(prefix="ql-file-interop-") as tmp:
        directory = Path(tmp)
        source, basis = directory / "input", directory / "basis" if args.basis else None
        output, state = directory / "output", directory / "state"
        try:
            report["fixture"] = fixture(source, args.size, args.mode, basis)
            keys = []
            for name, command in (("server", rx_command), ("client", tx_command)):
                seed, public = directory / (name + ".seed"), directory / (name + ".pub")
                gen = Endpoint([*command, "keygen", "--private", str(seed), "--public", str(public)],
                               ROOT, env, directory / (name + ".usage"), 15)
                result = gen.finish()
                if result["exit"] != 0:
                    raise RuntimeError(f"keygen failed: {result}")
                keys.append((seed, public))
            server, client = keys
            protocol = args.ip_protocol
            medium = ["--carrier", "raw-ip", "--ip-protocol", str(protocol)] if protocol else []
            host = "::1" if args.ipv6 else "127.0.0.1"
            shared = ["--timeout", str(args.timeout), "--transfer-timeout", str(args.timeout), *medium]
            local_basis = [] if basis is None else ["--basis", str(basis)]
            attempts = 2 if args.resume_after_segments else 1
            resumed = 0
            for attempt in range(attempts):
                receiver = Endpoint([*rx_command, "receive-file", "--bind", host,
                    "--identity", str(server[0]), "--peer", str(client[1]), "--output", str(output),
                    "--state-dir", str(state), "--max-file-size", str(args.size),
                    *shared, *local_basis, *([] if protocol else ["--port", "0"])],
                    ROOT, env, directory / f"rx-{attempt}.usage", args.timeout + 10)
                active.append(receiver)
                greeting = ready(receiver)
                port = [] if protocol else ["--port", greeting.rsplit(":", 1)[1]]
                sender = Endpoint([*tx_command, "send-file", "--host", host,
                    "--identity", str(client[0]), "--peer", str(server[1]), "--input", str(source),
                    *shared, *local_basis, *port,
                    *(["--local-ip", "::1" if args.ipv6 else "127.0.0.2"] if protocol else []),
                    *(["--literal"] if args.literal else [])],
                    ROOT, env, directory / f"tx-{attempt}.usage", args.timeout + 10)
                active.append(sender)
                if attempt == 0 and args.resume_after_segments:
                    target = args.resume_after_segments * SEGMENT
                    until = time.monotonic() + args.timeout
                    record = None
                    while time.monotonic() < until:
                        record = saved(state / "checkpoint")
                        if record and record["phase"] == 1 and target <= record["offset"] < args.size:
                            break
                        if sender.proc.poll() is not None or receiver.proc.poll() is not None:
                            raise RuntimeError("endpoint exited before interruption checkpoint")
                        time.sleep(.01)
                    else:
                        raise TimeoutError("no durable interruption checkpoint")
                    sender.stop("intentional restart witness")
                    receiver.stop("intentional restart witness")
                    report["attempts"].append({"interrupted": True, "sender": sender.finish(),
                                               "receiver": receiver.finish()})
                    record = saved(state / "checkpoint")
                    if record is None or record["phase"] != 1 or output.exists():
                        raise RuntimeError("interrupted state is not a private receiving checkpoint")
                    resumed = record["offset"]
                    report["interrupted_checkpoint"] = record
                    if args.switch_languages:
                        rx_command, tx_command = tx_command, rx_command
                    continue
                tx, rx = sender.finish(), receiver.finish()
                report["attempts"].append({"interrupted": False, "sender": tx, "receiver": rx})
                expected = report["fixture"]["sha256"]
                if (tx["exit"] != 0 or rx["exit"] != 0 or not output.is_file()
                        or output.stat().st_size != args.size or file_digest(output) != expected):
                    raise RuntimeError(f"transfer or final file verification failed: tx={tx}, rx={rx}")
                for text in (tx["stdout"], rx["stdout"]):
                    if expected not in text or f"Logical bytes {args.size}." not in text:
                        raise RuntimeError("missing exact logical size or hash in receipt")
                if f"Resumed from {resumed}." not in tx["stdout"]:
                    raise RuntimeError(f"sender did not report verified resume offset {resumed}")
                record = saved(state / "checkpoint")
                if not record or record["phase"] != 2 or record["offset"] != args.size:
                    raise RuntimeError("final checkpoint is not durably committed")
                report["final_checkpoint"] = record
            report["passed"] = True
        except Exception as exc:
            report["errors"].append(f"{type(exc).__name__}: {exc}")
        finally:
            for endpoint in active:
                if endpoint.result is None:
                    endpoint.stop("file interoperability cleanup")
                    endpoint.finish()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/debug/quantum-leap"))
    parser.add_argument("--size", type=int, default=2 * SEGMENT + 17)
    parser.add_argument("--mode", choices=("mixed", "fresh"), default="mixed")
    parser.add_argument("--basis", action="store_true")
    parser.add_argument("--literal", action="store_true")
    parser.add_argument("--resume-after-segments", type=int, default=0)
    parser.add_argument("--switch-languages", action="store_true")
    parser.add_argument("--ipv6", action="store_true")
    parser.add_argument("--ip-protocol", type=int, choices=(253, 254))
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--directions", nargs="+", choices=("python-to-rust", "rust-to-python"),
                        default=["python-to-rust", "rust-to-python"])
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    if not 0 <= args.size <= (1 << 40) or not 1 <= args.timeout <= 3600:
        parser.error("size must be 0..1 TiB and timeout 1..3600 seconds")
    if (args.resume_after_segments < 0 or args.resume_after_segments * SEGMENT >= args.size
            and args.resume_after_segments):
        parser.error("interruption must be after a positive nonfinal segment")
    if args.switch_languages and not args.resume_after_segments:
        parser.error("--switch-languages requires --resume-after-segments")
    report = {"schema_version": 1, "scope": "local correctness and resource observations; no WAN speed claim",
              "provenance": provenance(ROOT, args.binary), "trials": []}
    for direction in args.directions:
        result = run_trial(args, direction)
        report["trials"].append(result)
        if args.json:
            checkpoint(args.json, report)
        print(json.dumps(result, sort_keys=True), flush=True)
    return 0 if all(trial["passed"] for trial in report["trials"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
