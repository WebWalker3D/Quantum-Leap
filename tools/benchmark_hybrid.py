# SPDX-License-Identifier: CPAL-1.0
# Copyright (c) 2026 Blaine Bouvier. See LICENSE and NOTICE.
"""Measure local QLP5 handshake CPU cost with the actual Python provider.

This is an in-process cryptographic microbenchmark, not a transport, throughput,
WAN, timing-side-channel, or whole-process native-memory qualification.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import time
import tracemalloc

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import cryptography
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from quantum_leap import crypto, transport, wire


def distribution(values):
    ordered = sorted(values)
    return dict(median=round(statistics.median(ordered), 6),
                p95=round(ordered[math.ceil(.95 * len(ordered)) - 1], 6),
                minimum=round(ordered[0], 6), maximum=round(ordered[-1], 6))


def trial(suite, client, server, client_pin, server_pin):
    # Pin provisioning and return-path cookie generation precede the measured
    # cryptographic owners. Values are fresh but never returned or serialized.
    sid, cookie = os.urandom(16), os.urandom(40)
    wall_start, cpu_start = time.perf_counter_ns(), time.process_time_ns()
    offer = crypto._ClientOffer(client, server_pin, sid, cookie, 1, suite=suite)
    server_start = time.process_time_ns()
    pending = crypto._PendingAuth(server, client_pin, sid, offer.hello, cookie, 1, suite=suite)
    server_cpu = time.process_time_ns() - server_start
    auth, waiting = offer.authenticate(pending.response)
    receiving = pending.activate(auth, lambda: True)
    sending = waiting.confirm(receiving.seal(transport.ESTABLISHED))
    cpu, wall = time.process_time_ns() - cpu_start, time.perf_counter_ns() - wall_start
    if sending.suite != suite or receiving.suite != suite:
        raise RuntimeError("benchmark established the wrong suite")
    return cpu / 1e6, wall / 1e6, server_cpu / 1e6


def measure(samples=50, warmup=5, memory_samples=20):
    client, server = MLDSA65PrivateKey.generate(), MLDSA65PrivateKey.generate()
    pins = client.public_key(), server.public_key()
    for _ in range(warmup):
        for suite in (1, 2):
            trial(suite, client, server, *pins)
    rows = {1: [], 2: []}
    for index in range(samples):
        # Alternate pair order to reduce drift from CPU frequency and host load.
        for suite in ((1, 2) if index % 2 == 0 else (2, 1)):
            rows[suite].append(trial(suite, client, server, *pins))
    results = []
    for suite in (1, 2):
        samples_out = rows[suite]
        result = dict(suite=suite,
                      name="ML-KEM-768" if suite == 1 else "ML-KEM-768 + X25519",
                      full_handshake_cpu_ms=distribution([row[0] for row in samples_out]),
                      full_handshake_wall_ms=distribution([row[1] for row in samples_out]),
                      server_admission_construction_cpu_ms=distribution([row[2] for row in samples_out]),
                      flight_sizes=dict(client_init=wire.init_size(suite),
                                        server_hello=wire.server_size(suite), auth=wire.AUTH_SIZE))
        # Run separately so tracing overhead cannot affect the CPU samples.
        tracemalloc.start()
        try:
            for _ in range(memory_samples):
                trial(suite, client, server, *pins)
            current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        result["python_allocations"] = dict(samples=memory_samples, retained_bytes=current,
                                           peak_bytes=peak, includes_native_allocations=False)
        results.append(result)
    try:
        base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        dirty = bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True).strip())
    except (OSError, subprocess.CalledProcessError):
        base, dirty = None, None
    files = ("quantum_leap/crypto.py", "quantum_leap/wire.py", "tools/benchmark_hybrid.py")
    return dict(
        benchmark="QLP5 cryptographic handshake cost", schema=1,
        recorded_at_utc=datetime.now(timezone.utc).isoformat(),
        parameters=dict(samples_per_suite=samples, warmup_per_suite=warmup,
                        memory_samples_per_suite=memory_samples,
                        order="alternating [1,2] and [2,1] pairs", percentile="nearest-rank 95th percentile"),
        platform=dict(system=platform.system(), release=platform.release(),
                      architecture=platform.machine(), python=platform.python_version(),
                      cryptography=cryptography.__version__, openssl=backend.openssl_version_text()),
        source=dict(base_commit=base, working_tree_modified=dirty,
                    sha256={name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in files}),
        scope=dict(
            full_handshake="ClientOffer, PendingAuth, server proof verification, client AUTH, server client proof verification, ESTABLISHED confirmation",
            server_admission="PendingAuth construction after admission token; includes canonical-key check, encapsulation, optional X25519, server signing and Finished",
            excluded=["long-term identity generation", "return-path cookie exchange", "network I/O",
                      "fragment scheduling and retransmissions", "QLS6 OPEN/READY", "application transfer"],
            limitations=["Local development-container measurements are not WAN or end-to-end performance claims",
                         "Wall time is affected by shared host load and scheduler activity",
                         "tracemalloc measures Python allocations only and excludes native OpenSSL allocations",
                         "Timing distributions do not establish constant-time or side-channel safety"]),
        results=results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=50)
    parser.add_argument("--warmup", type=int, default=5)
    parser.add_argument("--memory-samples", type=int, default=20)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not (1 <= args.samples <= 100000 and 0 <= args.warmup <= 10000
            and 1 <= args.memory_samples <= 10000):
        parser.error("invalid benchmark sample count")
    result = measure(args.samples, args.warmup, args.memory_samples)
    encoded = json.dumps(result, indent=2) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded)
    print(encoded, end="")


if __name__ == "__main__":
    main()
