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

"""Verify QLS6 Rust/Python requests, one-handshake reuse and injected UDP faults.

All traffic is local. Measured elapsed times are harness results, not WAN or
performance comparisons. --faults drops READY and data, corrupts ciphertext,
duplicates records and reorders packets without knowing traffic keys.
"""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import select
import selectors
import socket
import subprocess
import sys
import tempfile
import threading
import time


class Proxy:
    def __init__(self, server, ipv6, suite=1, *, drop_init_twice=False, record_faults=True):
        self.server = server
        self.suite = suite
        self.sock = socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((server[0], 0))
        self.client = None
        self.stop = threading.Event()
        self.counts = defaultdict(int)
        self.actions = defaultdict(int)
        self.held = []
        self.base = None
        self.drop_init_twice = drop_init_twice
        self.record_faults = record_faults
        self.init_fragment = None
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
                remaining = []
                for due, packet, destination in self.held:
                    if due <= now:
                        self.sock.sendto(packet, destination)
                    else:
                        remaining.append((due, packet, destination))
                self.held = remaining
                if not select.select([self.sock], [], [], 0.005)[0]:
                    continue
                packet, origin = self.sock.recvfrom(65536)
                from_server = origin[:2] == self.server[:2]
                if from_server:
                    if self.client is None:
                        raise RuntimeError("proxy received unsolicited server traffic")
                    destination = self.client
                else:
                    if self.client is None:
                        self.client = origin
                    if origin != self.client:
                        continue
                    destination = self.server
                if len(packet) > 1200:
                    raise RuntimeError("datagram ceiling exceeded")
                if (self.drop_init_twice and not from_server
                        and packet[:7] == b"QLP5\x05" + bytes((self.suite, 3))):
                    if self.init_fragment is None:
                        self.init_fragment = packet
                    if packet == self.init_fragment and self.actions["dropped_init_fragment"] < 2:
                        self.actions["dropped_init_fragment"] += 1
                        continue
                if (self.record_faults and len(packet) >= 47
                        and packet[:7] == b"QLP5\x05" + bytes((self.suite, 6))):
                    sid = packet[7:23]
                    sequence = int.from_bytes(packet[23:31], "big")
                    key = (from_server, sid, sequence)
                    self.counts[key] += 1
                    if from_server and self.base is None:
                        self.base = sid
                    if from_server and sid == self.base and sequence == 1 and self.counts[key] == 1:
                        self.actions["dropped_ready"] += 1
                        continue
                    if sid != self.base and self.counts[key] == 1:
                        if sequence == 2:
                            self.actions["dropped_record"] += 1
                            continue
                        if sequence == 3:
                            self.actions["duplicated_record"] += 1
                            self.sock.sendto(packet, destination)
                        if sequence == 4:
                            self.actions["delayed_record"] += 1
                            self.held.append((time.monotonic() + 0.03, packet, destination))
                            continue
                        if sequence == 6:
                            self.actions["corrupted_record"] += 1
                            altered = packet[:-1] + bytes([packet[-1] ^ 1])
                            self.sock.sendto(altered, destination)
                            continue
                self.sock.sendto(packet, destination)
        except BaseException as exc:
            self.error = exc

    def close(self):
        self.stop.set()
        self.thread.join(2)
        self.sock.close()
        if self.thread.is_alive():
            raise RuntimeError("proxy failed to stop")
        if self.error is not None:
            raise self.error


def exchange(receiver, sender, keys, directory, mode, data, basis, args, label):
    server, client = keys
    medium = ["--carrier", "raw-ip", "--ip-protocol", str(args.ip_protocol)] if args.ip_protocol else []
    medium += ["--suite", str(getattr(args, "suite", 1))]
    host = "::1" if args.ipv6 else "127.0.0.1"
    (directory / "input").write_bytes(data)
    rx_options, tx_options = [], []
    if mode == "shard":
        (directory / "basis").write_bytes(basis)
        wrong = bytearray(basis)
        if wrong:
            wrong[-1] ^= 1
        (directory / "wrong-basis").write_bytes(wrong)
        rx_options = ["--basis", str(directory / ("wrong-basis" if args.wrong_basis else "basis"))]
        tx_options = ["--basis", str(directory / "basis")]
        if args.literal:
            tx_options.append("--literal")
        if args.compress:
            tx_options.append("--compress")
    if args.wrong_context:
        tx_options.extend(["--service", "example/different-app/v6"])
    timeout = args.timeout
    with subprocess.Popen(
        [*receiver, "session", "serve", "--bind", host, "--identity", str(server[0]),
         "--peer", str(client[1]), "--timeout", str(timeout), *rx_options, *medium,
         *([] if args.ip_protocol else ["--port", "0"])],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ) as proc:
        proxy = None
        try:
            with selectors.DefaultSelector() as ready:
                ready.register(proc.stdout, selectors.EVENT_READ)
                if not ready.select(timeout=15):
                    raise TimeoutError("session server did not report readiness")
                line = proc.stdout.readline().strip()
            if not line.startswith("Listening on "):
                raise RuntimeError(f"unexpected server greeting {line!r}; {proc.stderr.read()}")
            port = []
            if not args.ip_protocol:
                match = re.search(r"(?:, |:)(\d+)\)?$", line)
                if match is None:
                    raise RuntimeError(f"cannot parse listener endpoint: {line}")
                number = int(match[1])
                drop_init_twice = getattr(args, "drop_init_twice", False)
                if args.faults or drop_init_twice:
                    proxy = Proxy((host, number), args.ipv6, getattr(args, "suite", 1),
                                  drop_init_twice=drop_init_twice, record_faults=args.faults)
                    number = proxy.port
                port = ["--port", str(number)]
            started = time.monotonic()
            result = subprocess.run(
                [*sender, "session", "request", "--mode", mode, "--host", host,
                 "--identity", str(client[0]), "--peer", str(server[1]), "--input", str(directory / "input"),
                 "--repeat", str(args.repeat), "--timeout", str(timeout), *tx_options, *medium, *port,
                 *(["--local-ip", "::1" if args.ipv6 else "127.0.0.2"] if args.ip_protocol else [])],
                timeout=timeout + 5, capture_output=True, text=True)
            rest, error = proc.communicate(timeout=timeout + 5)
            elapsed = time.monotonic() - started
            if args.wrong_basis or args.wrong_context:
                expected = "basis" if args.wrong_basis else "context"
                if result.returncode != 3 or proc.returncode != 1 or expected not in error.lower() or result.stdout or rest:
                    raise RuntimeError(f"bad negative outcome {label}: client={result.returncode} {result.stdout!r} {result.stderr!r}; server={proc.returncode} {rest!r} {error!r}")
                return {"case": label, "rejected": expected, "sender": "unconfirmed", "accepted_receipts": 0}
            if result.returncode or proc.returncode:
                raise RuntimeError(f"{label}: client={result.returncode} {result.stderr!r}; server={proc.returncode} {error!r}")
            tx, rx = json.loads(result.stdout), json.loads(rest)
            if tx["verified"] != args.repeat or rx["accepted"] != args.repeat:
                raise RuntimeError(f"{label}: receipt count mismatch {tx!r} {rx!r}")
            if tx["logical_bytes"] != len(data) * args.repeat or rx["logical_bytes"] != len(data) * args.repeat:
                raise RuntimeError(f"{label}: logical byte mismatch")
            if tx["stats"]["handshakes"] != 1 or rx["stats"]["handshakes"] != 1:
                raise RuntimeError(f"{label}: persistent connection performed multiple handshakes")
            if mode == "shard" and not args.literal and tx["encoded_bytes"] >= len(data)*args.repeat:
                raise RuntimeError("shifted-content fixture did not save representation bytes")
            observed = dict(proxy.actions) if proxy else {}
            if args.faults and observed.get("dropped_ready") != 1:
                raise RuntimeError("bootstrap loss injection was not exercised")
            if getattr(args, "drop_init_twice", False) and observed.get("dropped_init_fragment") != 2:
                raise RuntimeError("both INIT fragment drops must be exercised")
            return {"case": label, "logical_bytes": tx["logical_bytes"], "encoded_bytes": tx["encoded_bytes"],
                    "verified": tx["verified"], "handshakes": 1, "elapsed_seconds": round(elapsed, 4),
                    "client_stats": tx["stats"], "server_stats": rx["stats"], "faults": observed}
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            if proxy is not None:
                proxy.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/debug/quantum-leap"))
    parser.add_argument("--suite", type=int, choices=(1, 2), default=1)
    parser.add_argument("--mode", choices=("direct", "stream", "shard", "all"), default="all")
    parser.add_argument("--size", type=int, default=1048576)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--timeout", type=float, default=60)
    parser.add_argument("--ipv6", action="store_true")
    parser.add_argument("--ip-protocol", type=int, choices=(253, 254))
    parser.add_argument("--faults", action="store_true")
    parser.add_argument("--drop-init-twice", action="store_true",
                        help="drop the same INIT fragment twice")
    parser.add_argument("--wrong-basis", action="store_true")
    parser.add_argument("--wrong-context", action="store_true")
    parser.add_argument("--literal", action="store_true")
    parser.add_argument("--compress", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.repeat <= 128 or not 65536 <= args.size <= 64*1024*1024-64 or not 0 < args.timeout <= 3600:
        parser.error("repeat 1..128, size 65536..67108800, timeout 0..3600 are required")
    if (args.faults or args.drop_init_twice) and args.ip_protocol:
        parser.error("fault proxy requires UDP")
    if args.wrong_basis and (args.mode != "shard" or args.literal or args.wrong_context):
        parser.error("wrong-basis requires Shard mode without literal or wrong-context")
    rust, python = [str(args.binary.resolve())], [sys.executable, "-m", "quantum_leap"]
    modes = ("direct", "stream", "shard") if args.mode == "all" else (args.mode,)
    with tempfile.TemporaryDirectory(prefix="qls6-interop-") as tmp:
        directory = Path(tmp)
        keys = []
        for name, command in (("rust", rust), ("python", python)):
            private, public = directory / (name + ".seed"), directory / (name + ".pub")
            subprocess.run([*command, "keygen", "--private", str(private), "--public", str(public)], check=True, timeout=15)
            keys.append((private, public))
        basis = hashlib.shake_256(b"QLS6 public interop basis v1").digest(args.size)
        for mode in modes:
            data = {"direct": b'{"method":"status","params":{}}', "stream": basis,
                    "shard": b"inserted protocol state\0" + basis}[mode]
            for rx, tx, direction in ((rust, python, "python-to-rust"), (python, rust, "rust-to-python")):
                outcome = exchange(rx, tx, keys, directory, mode, data, basis, args, f"{direction}/{mode}")
                print(json.dumps(outcome, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
