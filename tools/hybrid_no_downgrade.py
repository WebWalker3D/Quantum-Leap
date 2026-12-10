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

"""Observe CLI suite mismatch in both Rust/Python directions over local UDP.

The relay observes only public packet headers. Each sender must retry its exact
configured suite, each mismatched listener must remain silent, both operations
must fail, and no receiver output may be published. No cryptographic secret is
recorded. This is a bounded implementation regression, not a security proof.
"""
import argparse
from collections import Counter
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


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


class Observer:
    def __init__(self, destination, client_suite, server_suite, ipv6):
        self.destination = destination
        self.suites = {"client": client_suite, "server": server_suite}
        self.socket = socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind((destination[0], 0))
        self.client = None
        self.counts = {"client": Counter(), "server": Counter()}
        self.sids = set()
        self.error = None
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    @property
    def port(self):
        return self.socket.getsockname()[1]

    def run(self):
        try:
            while not self.stop.is_set():
                if not select.select([self.socket], [], [], 0.01)[0]:
                    continue
                packet, source = self.socket.recvfrom(65536)
                role = "server" if source[:2] == self.destination[:2] else "client"
                if role == "client":
                    if self.client is None:
                        self.client = source
                    require(source == self.client, "unexpected second client")
                    destination = self.destination
                else:
                    require(self.client is not None, "unsolicited server packet")
                    destination = self.client
                require(23 <= len(packet) <= 1200 and packet[:5] == b"QLP5\x05",
                        "endpoint emitted an invalid QLP5 envelope")
                require(packet[5] == self.suites[role],
                        f"{role} switched from configured suite {self.suites[role]} to {packet[5]}")
                self.counts[role][packet[6]] += 1
                if role == "client":
                    self.sids.add(packet[7:23])
                self.socket.sendto(packet, destination)
        except BaseException as error:
            self.error = error

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join(2)
        self.socket.close()
        require(not self.thread.is_alive(), "observer thread failed to stop")
        if self.error is not None:
            raise RuntimeError("suite observer failed") from self.error


def check(receiver, sender, keys, directory, label, client_suite, server_suite, timeout, ipv6):
    server, client = keys
    host = "::1" if ipv6 else "127.0.0.1"
    output = directory / (label + ".out")
    require(not output.exists(), "receiver destination already exists")
    with subprocess.Popen(
        [*receiver, "receive", "--bind", host, "--port", "0", "--suite", str(server_suite),
         "--identity", str(server[0]), "--peer", str(client[1]), "--output", str(output),
         "--timeout", str(timeout + 1)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ) as process:
        try:
            with selectors.DefaultSelector() as ready:
                ready.register(process.stdout, selectors.EVENT_READ)
                require(bool(ready.select(timeout=15)), "receiver did not report readiness")
                greeting = process.stdout.readline().strip()
            require(greeting.startswith("Listening on "), f"unexpected listener greeting: {greeting!r}")
            endpoint = re.search(r"(?:, |:)(\d+)\)?$", greeting)
            require(endpoint is not None, f"cannot parse listener endpoint: {greeting!r}")
            with Observer((host, int(endpoint[1])), client_suite, server_suite, ipv6) as observer:
                result = subprocess.run(
                    [*sender, "send", "--host", host, "--port", str(observer.port),
                     "--suite", str(client_suite), "--identity", str(client[0]),
                     "--peer", str(server[1]), "--input", str(directory / "input"),
                     "--timeout", str(timeout)],
                    capture_output=True, text=True, timeout=timeout + 5,
                )
                remaining, error = process.communicate(timeout=timeout + 6)
            require(result.returncode == 1 and process.returncode == 1,
                    f"wrong mismatch outcomes: sender={result.returncode} {result.stderr!r}, receiver={process.returncode} {error!r}")
            require(not output.exists(), "suite mismatch published receiver output")
            require(not result.stdout and not remaining, "suite mismatch reported a successful receipt")
            require(bool(result.stderr) and bool(error), "missing failure diagnostics")
            require(observer.counts["client"][1] >= 2, "sender retries were not exercised")
            require(set(observer.counts["client"]) == {1}, "mismatched sender advanced beyond PROBE")
            require(not observer.counts["server"], "mismatched listener answered before matching its suite")
            return {"case": label, "ipv6": ipv6, "client_suite": client_suite, "server_suite": server_suite,
                    "client_probes": observer.counts["client"][1], "fresh_attempts": len(observer.sids),
                    "server_packets": sum(observer.counts["server"].values()),
                    "sender_exit": result.returncode, "receiver_exit": process.returncode,
                    "published": False, "fallback": False}
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/debug/quantum-leap"))
    parser.add_argument("--timeout", type=float, default=3.25)
    parser.add_argument("--ipv6", action="store_true")
    args = parser.parse_args()
    if not 2 <= args.timeout <= 30:
        parser.error("--timeout must be between 2 and 30 seconds to exercise retries")
    rust, python = [str(args.binary.resolve())], [sys.executable, "-m", "quantum_leap"]
    with tempfile.TemporaryDirectory(prefix="ql-suite-mismatch-") as temporary:
        directory = Path(temporary)
        keys = []
        for name, command in (("server", rust), ("client", python)):
            private, public = directory / (name + ".seed"), directory / (name + ".pub")
            subprocess.run([*command, "keygen", "--private", str(private), "--public", str(public)], check=True, timeout=15)
            keys.append((private, public))
        (directory / "input").write_bytes(b"suite mismatch must not publish this message")
        for receiver, sender, direction in ((rust, python, "python-to-rust"), (python, rust, "rust-to-python")):
            for client_suite, server_suite in ((1, 2), (2, 1)):
                label = f"{direction}/{client_suite}-to-{server_suite}"
                # Keep the label descriptive while the output filename stays flat.
                result = check(receiver, sender, keys, directory, label.replace("/", "-"), client_suite, server_suite,
                               args.timeout, args.ipv6)
                print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
