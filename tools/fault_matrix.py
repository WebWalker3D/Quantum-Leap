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

"""Local cross-language QLP5 tests under controlled UDP delay and packet faults.

No external hosts, firewall changes or elevated privileges are used. Checks use
explicit exceptions so Python -O cannot remove evidence. This is a test relay,
not an application proxy or a claim about wide-area network performance.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import heapq
import json
import math
from pathlib import Path
import selectors
import socket
import subprocess
import sys
import tempfile
import threading
import time


if __package__:
    from .network_benchmark import kernel_ingress
else:
    from network_benchmark import kernel_ingress


# Keep the controlled latency witness within a modest endpoint receive queue.
LATENCY_CREDIT = 96


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


# The fixed wire geometry lets the relay observe complete forwarded flights
# without keys. RECORD plaintext is opaque; endpoints independently check it.
FLIGHTS = {
    1: ("c2s", 0, (40,)), 2: ("s2c", 0, (40,)),
    3: ("c2s", 40, (400, 400, 400, 89)), 4: ("s2c", 0, (400,) * 11 + (77,)),
    5: ("c2s", 0, (400,) * 8 + (173,)),
}


class Relay:
    def __init__(self, destination, chunks, scenario, latency_rtt=.100):
        self.latency_rtt = latency_rtt
        self.destination, self.chunks, self.scenario = destination, chunks, scenario
        self.client_side = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.server_side = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for sock in (self.client_side, self.server_side):
            sock.bind(("127.0.0.1", 0))
            sock.setblocking(False)
        self.address = self.client_side.getsockname()
        self.client = None
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.error = None
        self.events = []
        self.serial = 0
        self.counts = Counter()
        self.observed = Counter()
        self.data_transmissions = Counter()
        self.forwarded_pieces = defaultdict(set)
        self.forwarded_control = Counter()
        self.data_order = []
        self.acked_count = 0
        self.max_flight = 0
        self.relay_ingress = []
        self.max_forward_lateness = 0.

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join(timeout=2)
        if self.scenario == "latency":
            self.relay_ingress = kernel_ingress([(0, "c2s", self.client_side), (0, "s2c", self.server_side)])
        self.client_side.close()
        self.server_side.close()
        require(not self.thread.is_alive(), "relay thread did not stop")
        if self.error is not None:
            raise RuntimeError("relay failed") from self.error

    @staticmethod
    def envelope(raw):
        if len(raw) < 23 or raw[:6] != b"QLP5\x05\x01":
            return None, None
        kind = raw[6]
        sequence = int.from_bytes(raw[23:31], "big") if kind == 6 and len(raw) >= 47 else None
        return kind, sequence

    def bundle_members(self, raw):
        require(len(raw) >= 24 and raw[23] == 2, "invalid bundle count")
        members, cursor = [], 24
        for _ in range(2):
            require(cursor + 2 <= len(raw), "short bundle length")
            size = int.from_bytes(raw[cursor:cursor + 2], "big")
            cursor += 2
            require(47 <= size <= 472 and cursor + size <= len(raw), "invalid bundle extent")
            child = raw[cursor:cursor + size]
            require(self.envelope(child)[0] == 6 and child[7:23] == raw[7:23], "invalid bundle member")
            members.append(child)
            cursor += size
        require(cursor == len(raw) and self.envelope(members[0])[1] < self.envelope(members[1])[1],
                "invalid bundle ordering or tail")
        return members

    def observe(self, direction, kind, sequence):
        key = direction, kind, sequence
        self.observed[key] += 1
        self.counts[f"{direction}-kind-{kind}"] += 1
        is_data = direction == "c2s" and sequence is not None and sequence < self.chunks
        if is_data:
            self.data_transmissions[sequence] += 1
            self.max_flight = max(self.max_flight, len(self.data_transmissions) - self.acked_count)
        return self.observed[key], is_data

    def queue(self, direction, raw):
        kind, sequence = self.envelope(raw)
        if kind == 7:
            members = self.bundle_members(raw)
            self.counts["outer-bundle-datagrams"] += 1
            if self.scenario == "latency":
                # Delay the original datagram. Splitting it would also change the ACK workload.
                for child in members:
                    self.observe(direction, *self.envelope(child))
                self.schedule(direction, raw, self.latency_rtt / 2)
            else:
                for child in members:
                    self.queue(direction, child)
            return
        nth, is_data = self.observe(direction, kind, sequence)
        is_receipt = direction == "s2c" and kind == 6 and sequence == self.chunks
        if (self.scenario == "receipt-loss" and is_receipt
                or self.scenario == "first-data-loss" and is_data and sequence == 0):
            self.counts["intentionally-dropped"] += 1
            self.counts["dropped-receipts" if is_receipt else "dropped-first-data"] += 1
            return
        rtt = self.latency_rtt if self.scenario == "latency" else (.040 if self.scenario == "faults" else 0.)
        extra = 0.
        if self.scenario == "faults":
            if nth == 1 and (is_data and sequence == 7 or direction == "s2c" and kind == 6 and sequence == 9 or is_receipt):
                self.counts["intentionally-dropped"] += 1
                return
            if is_data and sequence == 4095 and nth == 1:
                extra = .12
            # Deterministic per-datagram jitter; an explicit sequence4095 hold
            # forces the key-boundary reordering independent of scheduler jitter.
            extra += ((self.serial % 7) - 3) * .001
        delay = max(0., rtt / 2 + extra)
        self.schedule(direction, raw, delay)
        if self.scenario == "faults" and is_data and nth == 1:
            if sequence == 14:
                corrupted = raw[:-1] + bytes([raw[-1] ^ 1])
                self.schedule(direction, corrupted, max(0., delay - .002), corrupted=True)
                self.counts["injected-invalid-tag"] += 1
            if sequence == 21:
                self.schedule(direction, raw, delay + .003)
                self.counts["injected-exact-duplicate"] += 1

    def schedule(self, direction, raw, delay, corrupted=False):
        self.serial += 1
        heapq.heappush(self.events, (time.monotonic() + delay, self.serial, direction, raw, corrupted))

    def record_forwarded(self, direction, raw, corrupted):
        kind, sequence = self.envelope(raw)
        if kind == 7:
            self.counts["forwarded-outer-bundle-datagrams"] += 1
            for child in self.bundle_members(raw):
                self.record_forwarded(direction, child, corrupted)
        elif kind in FLIGHTS:
            expected_direction, prefix, lengths = FLIGHTS[kind]
            body = raw[23:]
            if direction != expected_direction or len(body) <= prefix:
                return
            if kind <= 2:
                if len(body) == lengths[0] and (kind == 2 or body == bytes(40)):
                    self.forwarded_pieces[raw[7:23]].add((kind, 0))
            else:
                index = body[prefix]
                if index < len(lengths) and len(body) == prefix + 1 + lengths[index]:
                    self.forwarded_pieces[raw[7:23]].add((kind, index))
        elif sequence is not None:
            if direction == "c2s" and sequence < self.chunks and not corrupted:
                self.data_order.append(sequence)
            elif direction == "s2c":
                self.forwarded_control[sequence] += 1
                self.acked_count = max(self.acked_count, min(sequence, self.chunks))

    def run(self):
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(self.client_side, selectors.EVENT_READ, "c2s")
                selector.register(self.server_side, selectors.EVENT_READ, "s2c")
                while not self.stop.is_set():
                    now = time.monotonic()
                    while self.events and self.events[0][0] <= now:
                        due, _, direction, raw, corrupted = heapq.heappop(self.events)
                        target, sock = ((self.destination, self.server_side) if direction == "c2s"
                                        else (self.client, self.client_side))
                        if target is None:
                            continue
                        try:
                            count = sock.sendto(raw, target)
                            require(count == len(raw), "short relay write")
                        except (ConnectionRefusedError, ConnectionResetError):
                            continue  # Expected after a rejecting receiver exits.
                        if self.scenario == "latency":
                            self.max_forward_lateness = max(self.max_forward_lateness, time.monotonic() - due)
                        self.record_forwarded(direction, raw, corrupted)
                    delay = min(.02, max(0., self.events[0][0] - time.monotonic())) if self.events else .02
                    for key, _ in selector.select(delay):
                        try:
                            raw, source = key.fileobj.recvfrom(2048)
                        except (BlockingIOError, ConnectionRefusedError, ConnectionResetError):
                            continue
                        if key.data == "c2s":
                            if self.client is None:
                                self.client = source
                            if source != self.client:
                                continue
                        elif source != self.destination:
                            continue
                        self.queue(key.data, raw)
        except BaseException as exc:
            self.error = exc
            self.stop.set()

    def summary(self):
        total = self.data_transmissions.total()
        return {"wire_counts": dict(self.counts), "unique_data_chunks": len(self.data_transmissions),
                "data_transmissions": total, "data_retransmissions": total - len(self.data_transmissions),
                "chunks_by_transmission_count": dict(Counter(self.data_transmissions.values())),
                "forwarded_receipts": self.forwarded_control[self.chunks],
                "forwarded_unique_data_chunks": len(set(self.data_order)),
                "forwarded_data_transmissions": len(self.data_order),
                "max_relay_flight_estimate": self.max_flight}


def check_wire_evidence(relay, scenario, details, rx_stderr):
    last_flight = {"wrong-service": 3, "wrong-server-pin": 4, "wrong-client-pin": 5}.get(scenario, 5)
    required = {(kind, index) for kind in range(1, last_flight + 1)
                for index in range(len(FLIGHTS[kind][2]))}
    require(any(required <= pieces for pieces in relay.forwarded_pieces.values()),
            details + f" incomplete forwarded handshake through flight {last_flight}")
    if scenario.startswith("wrong-"):
        for kind in range(last_flight + 1, 6):
            direction = FLIGHTS[kind][0]
            require(not relay.counts[f"{direction}-kind-{kind}"], details + " unexpected later flight")
        require(not relay.counts["c2s-kind-6"] and not relay.counts["s2c-kind-6"],
                details + " unexpected traffic records before authentication")
        return

    require(relay.forwarded_control[0] > 0, details + " missing forwarded ESTABLISHED")
    if scenario == "first-data-loss":
        require(set(relay.data_transmissions) == {0} and not relay.data_order
                and relay.counts["dropped-first-data"] == relay.data_transmissions[0]
                and set(relay.forwarded_control) == {0}
                and not relay.observed["s2c", 6, relay.chunks], details + " failed first-DATA suppression")
        return
    if scenario == "latency":
        expected = Counter(range(relay.chunks))
        forwarded = Counter(relay.data_order)
        require(all(row["kernel_drop_packets"] in (None, 0) and row["unread_queue_memory_bytes"] in (None, 0)
                    for row in relay.relay_ingress),
                f"{details} lossless relay socket dropped or retained datagrams: {relay.relay_ingress}")
        if relay.data_transmissions != expected or forwarded != expected:
            examples = []
            for seq in range(relay.chunks):
                seen, sent = relay.data_transmissions[seq], forwarded[seq]
                if (seen, sent) != (1, 1):
                    examples.append((seq, seen, sent))
                    if len(examples) == 8:
                        break
            raise RuntimeError(
                f"{details} lossless path did not transmit and forward each DATA exactly once; "
                f"expected={relay.chunks}, observed={relay.data_transmissions.total()} "
                f"({len(relay.data_transmissions)} unique), forwarded={forwarded.total()} "
                f"({len(forwarded)} unique), (sequence, observed, forwarded) examples={examples}, "
                f"max_forward_lateness_ms={relay.max_forward_lateness * 1000:.2f}, "
                f"relay_ingress={relay.relay_ingress}"
            )
    else:
        require(set(relay.data_order) == set(range(relay.chunks)), details + " incomplete forwarded DATA")
    receipts = relay.observed["s2c", 6, relay.chunks]
    if scenario == "receipt-loss":
        require(receipts > 0 and relay.counts["dropped-receipts"] == receipts
                and relay.forwarded_control[relay.chunks] == 0, details + " failed receipt suppression")
    elif scenario == "publication-conflict":
        require("output publication conflict:" in rx_stderr and receipts == 0,
                details + " missing publication conflict or unexpected receipt")
    else:
        require(relay.forwarded_control[relay.chunks] > 0, details + " missing forwarded receipt")


def ready_line(proc):
    with selectors.DefaultSelector() as ready:
        ready.register(proc.stdout, selectors.EVENT_READ)
        if not ready.select(15):
            raise TimeoutError("receiver readiness timeout")
        line = proc.stdout.readline().strip()
    require(line.startswith("Listening on "), f"receiver failed before readiness: {line!r}")
    return int(line.rsplit(":", 1)[1])


def run_case(receiver, sender, keys, directory, label, scenario, *,
             latency_bytes=400 * 64, latency_rtt_ms=100., latency_timeout=10., latency_credit=LATENCY_CREDIT):
    server, client, stranger = keys
    size = (400 * 4098 + 17 if scenario == "faults" else
            latency_bytes if scenario == "latency" else 4097)
    payload = bytes(range(256)) * (size // 256) + bytes(range(size % 256))
    source, output = directory / f"{label}.in", directory / f"{label}.out"
    source.write_bytes(payload)
    timeout = 30. if scenario == "faults" else latency_timeout if scenario == "latency" else 2.25
    service = "quantum-leap/test/v5"
    receiver_pin = stranger[1] if scenario == "wrong-client-pin" else client[1]
    sender_pin = stranger[1] if scenario == "wrong-server-pin" else server[1]
    sender_service = "quantum-leap/different/v5" if scenario == "wrong-service" else service
    rx_cmd = [*receiver, "receive", "--port", "0", "--identity", str(server[0]),
              "--peer", str(receiver_pin), "--output", str(output), "--timeout", str(timeout), "--service", service]
    if scenario == "latency":
        rx_cmd.extend(["--credit", str(latency_credit)])
    start = time.monotonic()
    with subprocess.Popen(rx_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
        try:
            destination = ("127.0.0.1", ready_line(proc))
            if scenario == "publication-conflict":
                # Receiver preflight has already succeeded: this is a failed
                # application commit after DATA, not an absent receiver test.
                output.write_bytes(b"competing publication preserved")
            chunks = max(1, (size + 399) // 400)
            with Relay(destination, chunks, scenario, latency_rtt_ms / 1000) as relay:
                tx = subprocess.run([*sender, "send", "--host", relay.address[0], "--port", str(relay.address[1]),
                    "--identity", str(client[0]), "--peer", str(sender_pin), "--input", str(source),
                    "--timeout", str(timeout), "--service", sender_service],
                    capture_output=True, text=True, timeout=timeout + 5)
                rx_stdout, rx_stderr = proc.communicate(timeout=timeout + 5)
            details = f"{label}: tx={tx.returncode} rx={proc.returncode}; {tx.stderr!r}; {rx_stderr!r}"
            expected = ((0, 0) if scenario in ("faults", "latency") else
                        (3, 0) if scenario == "receipt-loss" else
                        (3, 1) if scenario in ("publication-conflict", "first-data-loss") else (1, 1))
            require((tx.returncode, proc.returncode) == expected, details)
            digest = hashlib.sha256(payload).hexdigest()
            if expected[1] == 0:
                require(output.read_bytes() == payload, details + " output bytes mismatch")
                require(rx_stdout.count("Accepted message.") == 1 and digest in rx_stdout, details + " receiver receipt log")
            elif scenario == "publication-conflict":
                require(output.read_bytes() == b"competing publication preserved", details + " replaced sentinel")
            else:
                require(not output.exists(), details + " unexpected application output")
            if tx.returncode == 0:
                require(digest in tx.stdout and "Received authenticated receipt" in tx.stdout, details + " sender receipt")
            if expected[1] != 0:
                require("Accepted message." not in rx_stdout, details + " unexpected acceptance")
            check_wire_evidence(relay, scenario, details, rx_stderr)
            if scenario == "faults":
                require(relay.counts["intentionally-dropped"] == 3, details + " fault schedule missed")
                require(relay.counts["injected-invalid-tag"] == 1 and relay.counts["injected-exact-duplicate"] == 1,
                        details + " mutation schedule missed")
                require(relay.data_order.index(4096) < relay.data_order.index(4095), details + " no epoch-boundary reorder")
            if scenario in ("faults", "latency"):
                # Forwarded ACKs may still be in the sender's socket queue. This
                # estimate cannot measure the sender's positional window.
                minimum = 2 if chunks >= 3 and (scenario == "faults" or latency_rtt_ms >= 40) else 1
                credit = latency_credit if scenario == "latency" else 2048
                require(min(minimum, credit) <= relay.max_flight <= credit,
                        details + f" invalid flight estimate {relay.max_flight} with credit {credit}")
            return {"case": label, "scenario": scenario, "bytes": size, "sha256": digest,
                    **({"configured_rtt_ms": latency_rtt_ms, "operation_timeout_seconds": timeout,
                        "receiver_credit_cells": latency_credit, "relay_kernel_ingress": relay.relay_ingress,
                        "max_forward_lateness_ms": round(relay.max_forward_lateness * 1000, 3)}
                       if scenario == "latency" else {}),
                    "sender_exit": tx.returncode, "receiver_exit": proc.returncode,
                    "elapsed_seconds": round(time.monotonic() - start, 3), **relay.summary()}
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/debug/quantum-leap"))
    parser.add_argument("--json", type=Path)
    parser.add_argument("--case", choices=("faults", "latency", "wrong-service", "wrong-client-pin",
                        "wrong-server-pin", "publication-conflict", "receipt-loss", "first-data-loss"))
    parser.add_argument("--latency-credit", type=int, default=LATENCY_CREDIT,
                        help=f"receiver credit for the lossless latency case, 1 through 2048 cells (default {LATENCY_CREDIT})")
    parser.add_argument("--latency-bytes", type=int, default=400 * 64, help="lossless latency payload in bytes")
    parser.add_argument("--latency-rtt-ms", type=float, default=100., help="round-trip relay delay in milliseconds")
    parser.add_argument("--latency-timeout", type=float, default=10., help="latency-case operation timeout in seconds (1 ns through 3600 seconds)")
    args = parser.parse_args()
    if not 1 <= args.latency_credit <= 2048:
        parser.error("--latency-credit must be between 1 and 2048 cells")
    if not 0 <= args.latency_bytes <= 8 * 1024 * 1024:
        parser.error("--latency-bytes must be between zero and 8 MiB")
    if not math.isfinite(args.latency_rtt_ms) or args.latency_rtt_ms < 0:
        parser.error("--latency-rtt-ms requires a finite nonnegative value")
    if not 1e-9 <= args.latency_timeout <= 3600:
        parser.error("--latency-timeout must be between 1 ns and 3600 seconds")
    rust, python = [str(args.binary.resolve())], [sys.executable, "-m", "quantum_leap"]
    scenarios = [args.case] if args.case else ["faults", "latency", "wrong-service", "wrong-client-pin",
                 "wrong-server-pin", "publication-conflict", "receipt-loss", "first-data-loss"]
    results = []
    with tempfile.TemporaryDirectory(prefix="qlp4-faults-") as tmp:
        directory = Path(tmp)
        keys = []
        for name, command in (("rust", rust), ("python", python), ("stranger", python)):
            private, public = directory / f"{name}.seed", directory / f"{name}.pub"
            subprocess.run([*command, "keygen", "--private", str(private), "--public", str(public)],
                           check=True, timeout=15, capture_output=True, text=True)
            keys.append((private, public))
        for receiver, sender, direction in ((rust, python, "python-to-rust"), (python, rust, "rust-to-python")):
            # Both implementations import the other's identity seed as well as pin.
            for scenario in scenarios:
                result = run_case(receiver, sender, [keys[1], keys[0], keys[2]],
                                  directory, f"{direction}-{scenario}", scenario,
                                  latency_bytes=args.latency_bytes, latency_rtt_ms=args.latency_rtt_ms,
                                  latency_timeout=args.latency_timeout, latency_credit=args.latency_credit)
                results.append(result)
                print(json.dumps(result, sort_keys=True), flush=True)
    if args.json:
        args.json.write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
