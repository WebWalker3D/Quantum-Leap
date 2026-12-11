# SPDX-License-Identifier: CPAL-1.0
"""Paired hybrid QLS6 timing using the existing verified session CLI workload."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
from types import SimpleNamespace

from session_interop import exchange


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--python-source", type=Path, required=True)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--size", type=int, default=2**20)
    parser.add_argument("--network", action="store_true")
    args = parser.parse_args()
    if args.trials < 1 or not 1 <= args.size <= 8 * 2**20:
        parser.error("invalid trial count or byte size")
    if os.environ.get("QCS_BENCH_NETNS") != os.readlink("/proc/self/ns/net"):
        parser.error("run inside the isolated namespace using the QCS benchmark ns-run.sh")
    implementations = {
        "python": ["env", f"PYTHONPATH={args.python_source.resolve()}", sys.executable, "-m", "quantum_leap"],
        "rust": [str(args.binary.resolve())],
    }
    if args.candidate:
        implementations["candidate"] = [
            "env", f"PYTHONPATH={args.candidate.resolve()}", sys.executable, "-m", "quantum_leap"]
    profiles = [(0, 0, 0)] + ([(10, 0, 0), (25, .1, 50), (50, 1, 0), (100, 3, 10), (200, 0, 100)] if args.network else [])
    matrix = [(name, name) for name in implementations] + ([("rust", "python"), ("python", "rust")] if not args.candidate else [])
    rng = random.Random(46321)
    with tempfile.TemporaryDirectory(prefix="qls6-perf-") as tmp:
        # -m must resolve each selected checkout rather than the caller's checkout.
        os.chdir(tmp)
        directory = Path(tmp)
        keys = []
        for role in ("server", "client"):
            key, pin = directory / f"{role}.seed", directory / f"{role}.pub"
            subprocess.run([*implementations["python"], "keygen", "--private", str(key), "--public", str(pin)],
                           check=True, capture_output=True)
            keys.append((key, pin))
        for rtt, loss, rate in profiles:
            for trial in range(args.trials + 1):
                rng.shuffle(matrix)
                for receiver, sender in matrix:
                    if rtt:
                        netem = ["sudo", "-n", "tc", "qdisc", "replace", "dev", "lo", "root",
                                 "netem", "limit", "10000", "delay", f"{rtt / 2}ms", "loss", f"{loss}%",
                                 "seed", str(46321 + trial)]
                        if rate:
                            netem.extend(["rate", f"{rate}mbit"])
                        subprocess.run(netem, check=True)
                    for mode, data, repeat in (
                        ("direct", b'{"method":"status","params":{}}', 32),
                        ("stream", hashlib.shake_256(b"QLS6 performance v1").digest(args.size), 2),
                    ):
                        options = SimpleNamespace(ip_protocol=None, suite=2, ipv6=False, literal=False,
                                                  compress=False, faults=False, wrong_context=False,
                                                  wrong_basis=False, timeout=75, repeat=repeat)
                        case = f"{sender}-to-{receiver}/{mode}"
                        context = dict(case=case, trial=trial, warmup=trial == 0, rtt_ms=rtt,
                                       configured_loss_percent=loss, rate_mbit=rate,
                                       fixture_sha256=hashlib.sha256(data).hexdigest(), suite=2)
                        try:
                            result = exchange(implementations[receiver], implementations[sender], keys, directory,
                                              mode, data, b"", options, case)
                        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                            result = dict(error=str(error))
                        print(json.dumps(context | result, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
