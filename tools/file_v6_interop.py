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
"""Local QLF6 interoperability, verified-window resume and bounded UDP faults.

Both directions run by default. Fixture generation and hashing are streamed.
These are correctness experiments, not WAN throughput or protocol speed claims.
"""
import argparse
from collections import Counter
from hashlib import sha256
import heapq
import json
import math
import os
from pathlib import Path
import re
import select
import socket
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

if __package__:
    from .file_interop import fixture, ready, saved
    from .network_benchmark import Endpoint, checkpoint, file_digest, provenance
else:
    from file_interop import fixture, ready, saved
    from network_benchmark import Endpoint, checkpoint, file_digest, provenance

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from quantum_leap import file_v6 as f

MAX_OBSERVED_ASSOCIATIONS = 4096


class Relay:
    """One bounded local UDP relay; faults never read traffic keys."""
    def __init__(self, destination, ipv6, drop_every, delay_ms, suite=1):
        self.destination = destination
        self.suite = suite
        self.drop_every, self.delay = drop_every, delay_ms / 1000
        self.sock = socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_DGRAM)
        if ipv6:
            self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        self.sock.bind((destination[0], 0))
        self.client = None
        self.queue = []
        self.serial = 0
        self.stats = Counter()
        self.association_ids = set()
        self.stop = threading.Event()
        self.error = None
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    @property
    def port(self):
        return self.sock.getsockname()[1]

    def run(self):
        try:
            while not self.stop.is_set():
                now = time.monotonic()
                while self.queue and self.queue[0][0] <= now:
                    _, _, packet, address = heapq.heappop(self.queue)
                    self.sock.sendto(packet, address)
                    self.stats["forwarded"] += 1
                if not select.select([self.sock], [], [], .002)[0]:
                    continue
                packet, origin = self.sock.recvfrom(65536)
                reverse = origin[:2] == self.destination[:2]
                if reverse:
                    if self.client is None:
                        continue
                    address = self.client
                else:
                    if self.client is None:
                        self.client = origin
                    if origin != self.client:
                        continue
                    address = self.destination
                self.stats["received"] += 1
                self.stats["qlp_bytes"] += len(packet)
                self.stats["reverse_packets" if reverse else "forward_packets"] += 1
                if len(packet) > 1200:
                    raise ValueError("QLS6 datagram exceeds1200bytes")
                # Public QLP5 INIT: header[23], cookie[40], fragment index,
                # then one canonical piece of the suite-selected offer.
                # Count each SID once, regardless of fragments or retries.
                if not reverse and len(packet) >= 64 and packet[:7] == b"QLP5\x05" + bytes((self.suite, 3)):
                    index = packet[63]
                    size = 1321 if self.suite == 2 else 1289
                    if index < 4 and len(packet) == 64 + min(400, size - index * 400):
                        sid = packet[7:23]
                        if sid not in self.association_ids and len(self.association_ids) >= MAX_OBSERVED_ASSOCIATIONS:
                            raise ValueError("association observer bound exceeded")
                        self.association_ids.add(sid)
                        self.stats["init_associations"] = len(self.association_ids)
                        self.stats["init_fragments"] += 1
                if self.drop_every and self.stats["received"] % self.drop_every == 0:
                    self.stats["intentional_drops"] += 1
                    continue
                if len(self.queue) >= 8192:
                    raise ValueError("fault relay queue bound exceeded")
                self.serial += 1
                heapq.heappush(self.queue, (time.monotonic() + self.delay, self.serial, packet, address))
                self.stats["peak_queued_packets"] = max(self.stats["peak_queued_packets"], len(self.queue))
        except BaseException as exc:
            self.error = exc

    def close(self):
        self.stop.set()
        self.thread.join(2)
        self.sock.close()
        if self.thread.is_alive():
            raise RuntimeError("relay did not stop")
        if self.error is not None:
            raise self.error

    def report(self):
        return {**dict(self.stats), "public_init_session_ids": sorted(sid.hex() for sid in self.association_ids)}


def _receipt(text):
    def number(label):
        found = re.search(re.escape(label) + r" (\d+)", text)
        if found is None:
            raise ValueError(f"missing receipt field {label}")
        return int(found[1])
    merkle = re.search(r"Merkle ([0-9a-f]{64})", text)
    digest = re.search(r"SHA-256 ([0-9a-f]{64})", text)
    if "Profile QLF6" not in text or merkle is None or digest is None:
        raise ValueError("missing QLF6 final commitment")
    return {"size": number("Logical bytes"), "resumed_from": number("Resumed from"),
            "resumed_bytes": number("Reused verified bytes"), "encoded_size": number("Encoded bytes"),
            "verified_shards": number("Verified shards"), "reassigned_shards": number("Reassigned shards"),
            "recovered_lanes": number("Recovered lanes"), "merkle_root": merkle[1], "sha256": digest[1]}


def _seed_resume(source, output, state, sender, receiver):
    indices = [i for i in (1, 3, 7) if i < min(f.MAX_SHARDS, f._count(source.manifest.size))]
    # Leave at least one missing shard, even for tiny fixtures.
    if len(indices) >= f._count(source.manifest.size):
        indices = indices[:-1]
    with f.Store(output, state, receiver, sender.public_key(), expected_manifest=source.manifest) as store:
        store.bind(source.manifest)
        for index in indices:
            data = source.shard(0, index)
            store.accept_shard(index, data, sha256(data).digest(), 0)
    return {"kind": "closed durable store with out-of-order verified shards", "indices": indices,
            "resumed_from": 0,
            "resumed_bytes": sum(f._length(source.manifest, 0, index) for index in indices)}


def _seed_committed(source, output, state, sender, receiver):
    with f.Store(output, state, receiver, sender.public_key(), expected_manifest=source.manifest) as store:
        store.bind(source.manifest)
        while store.offset < source.manifest.size:
            for index in range(f._count(f._window_size(source.manifest, store.offset))):
                data = source.shard(store.offset, index)
                store.accept_shard(index, data, sha256(data).digest(), 0)
            store.advance()
        store.commit()
    return {"kind": "closed durably committed store", "resumed_from": source.manifest.size,
            "resumed_bytes": source.manifest.size}


def run_trial(args, direction):
    rust, python = [str(args.binary.resolve())], [sys.executable, "-m", "quantum_leap"]
    receiver_command, sender_command = (rust, python) if direction == "python-to-rust" else (python, rust)
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(ROOT) + os.pathsep + environment.get("PYTHONPATH", "")
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    report = {"direction": direction, "profile": "qlf6", "passed": False, "size": args.size,
              "ipv6": args.ipv6, "ip_protocol": args.ip_protocol, "errors": [], "resume": args.resume,
              "reaffirm": args.reaffirm, "drop_every": args.drop_every, "delay_ms": args.delay_ms,
              "literal": args.literal, "expected_associations": args.expect_associations}
    endpoints, relay = [], None
    with tempfile.TemporaryDirectory(prefix="qlf6-interop-") as temporary:
        directory = Path(temporary)
        source, output, state = directory / "input", directory / "output", directory / "state"
        try:
            report["fixture"] = fixture(source, args.size, args.mode)
            keys = []
            for name, command in (("receiver", receiver_command), ("sender", sender_command)):
                seed, public = directory / (name + ".seed"), directory / (name + ".pub")
                keygen = Endpoint([*command, "keygen", "--private", str(seed), "--public", str(public)],
                                  ROOT, environment, directory / (name + ".keygen.usage"), 15)
                endpoints.append(keygen)
                result = keygen.finish()
                if result["exit"] != 0:
                    raise RuntimeError(f"key generation failed: {result}")
                keys.append((seed, public))
            receiver_keys, sender_keys = keys
            receiver_identity = MLDSA65PrivateKey.from_seed_bytes(receiver_keys[0].read_bytes())
            sender_identity = MLDSA65PrivateKey.from_seed_bytes(sender_keys[0].read_bytes())
            with f.prepare_source(source, sender_identity, receiver_identity.public_key(), timeout=args.timeout) as prepared:
                report["merkle_root"] = prepared.manifest.merkle_root.hex()
                seed = _seed_committed if args.reaffirm else _seed_resume if args.resume else None
                report["resume_fixture"] = (seed(prepared, output, state, sender_identity, receiver_identity)
                                            if seed else {"resumed_from": 0, "resumed_bytes": 0})
            host = "::1" if args.ipv6 else "127.0.0.1"
            medium = ["--carrier", "raw-ip", "--ip-protocol", str(args.ip_protocol)] if args.ip_protocol else []
            shared = ["--protocol", "6", "--timeout", str(args.timeout),
                      "--transfer-timeout", str(args.timeout), "--suite", str(getattr(args, "suite", 1)), *medium]
            receiver = Endpoint([*receiver_command, "receive-file", "--bind", host,
                                 "--identity", str(receiver_keys[0]), "--peer", str(sender_keys[1]),
                                 "--output", str(output), "--state-dir", str(state),
                                 "--max-file-size", str(args.size), *shared,
                                 *([] if args.ip_protocol else ["--port", "0"])],
                                ROOT, environment, directory / "receiver.usage", args.timeout + 10)
            endpoints.append(receiver)
            greeting = ready(receiver)
            port = []
            if not args.ip_protocol:
                number = int(greeting.rsplit(":", 1)[1])
                if args.drop_every or args.delay_ms or args.expect_associations is not None:
                    relay = Relay((host, number), args.ipv6, args.drop_every, args.delay_ms, getattr(args, "suite", 1))
                    number = relay.port
                port = ["--port", str(number)]
            sender = Endpoint([*sender_command, "send-file", "--host", host,
                               "--identity", str(sender_keys[0]), "--peer", str(receiver_keys[1]),
                               "--input", str(source), *shared, *port,
                               *(["--literal"] if args.literal else []),
                               *(["--local-ip", "::1" if args.ipv6 else "127.0.0.2"] if args.ip_protocol else [])],
                              ROOT, environment, directory / "sender.usage", args.timeout + 10)
            endpoints.append(sender)
            tx, rx = sender.finish(), receiver.finish()
            report["sender"], report["receiver"] = tx, rx
            if tx["exit"] != 0 or rx["exit"] != 0:
                raise RuntimeError(f"endpoint failure: sender={tx['stderr']}; receiver={rx['stderr']}")
            reports = [_receipt(text) for text in (tx["stdout"], rx["stdout"])]
            for receipt in reports:
                if (receipt["size"] != args.size or receipt["sha256"] != report["fixture"]["sha256"]
                        or receipt["merkle_root"] != report["merkle_root"]
                        or receipt["verified_shards"] != f._count(args.size)
                        or receipt["resumed_from"] != report["resume_fixture"]["resumed_from"]
                        or receipt["resumed_bytes"] != report["resume_fixture"]["resumed_bytes"]):
                    raise ValueError(f"receipt does not match independent fixture/resume: {receipt}")
            if reports[0] != reports[1]:
                raise ValueError("endpoint receipts disagree")
            if args.reaffirm and reports[0]["encoded_size"] != 0:
                raise ValueError("committed reaffirmation transmitted new data")
            if not output.is_file() or output.stat().st_size != args.size or file_digest(output) != report["fixture"]["sha256"]:
                raise ValueError("published output does not match the streamed fixture")
            cp = saved(state / "checkpoint")
            if cp is None or cp["phase"] != 2 or cp["offset"] != args.size:
                raise ValueError("missing durable final publication checkpoint")
            report["receipt"], report["checkpoint"] = reports[0], cp
            if relay is not None:
                relay.close()
                report["relay"] = relay.report()
                relay = None
                if args.drop_every and report["relay"].get("intentional_drops", 0) == 0:
                    raise ValueError("requested packet loss was not exercised")
                if (args.expect_associations is not None
                        and report["relay"].get("init_associations", 0) != args.expect_associations):
                    raise ValueError(f"expected {args.expect_associations} distinct INIT associations, "
                                     f"observed {report['relay'].get('init_associations', 0)}")
            report["passed"] = True
        except Exception as exc:
            report["errors"].append(f"{type(exc).__name__}: {exc}")
        finally:
            if relay is not None:
                try:
                    relay.close()
                except Exception as exc:
                    report["errors"].append(f"relay cleanup: {exc}")
                    report["passed"] = False
                report["relay"] = relay.report()
            for endpoint in endpoints:
                if endpoint.result is None:
                    endpoint.stop("QLF6 interoperability cleanup")
                    endpoint.finish()
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/debug/quantum-leap"))
    parser.add_argument("--size", type=int, default=f.BLOCK_SIZE + 17)
    parser.add_argument("--mode", choices=("mixed", "fresh"), default="mixed")
    parser.add_argument("--literal", action="store_true")
    parser.add_argument("--ipv6", action="store_true")
    restart = parser.add_mutually_exclusive_group()
    restart.add_argument("--resume", action="store_true")
    restart.add_argument("--reaffirm", action="store_true")
    parser.add_argument("--drop-every", type=int, default=0)
    parser.add_argument("--delay-ms", type=float, default=0.)
    parser.add_argument("--expect-associations", type=int,
                        help="require this number of distinct public INIT session IDs observed by the UDP relay")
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
    if args.ip_protocol and (args.drop_every or args.delay_ms):
        parser.error("UDP relay faults cannot be combined with native raw IP")
    if args.expect_associations is not None:
        if not 1 <= args.expect_associations <= MAX_OBSERVED_ASSOCIATIONS:
            parser.error(f"expected associations must be in 1..{MAX_OBSERVED_ASSOCIATIONS}")
        if args.ip_protocol:
            parser.error("association observation is supported only by the UDP relay, not native raw IP")
    report = {"schema_version": 1, "scope": "local QLF6 correctness; no WAN performance claim",
              "provenance": provenance(ROOT, args.binary), "trials": []}
    for direction in args.directions:
        trial = run_trial(args, direction)
        report["trials"].append(trial)
        if args.json:
            checkpoint(args.json, report)
        print(json.dumps(trial, sort_keys=True), flush=True)
    return 0 if all(trial["passed"] for trial in report["trials"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
