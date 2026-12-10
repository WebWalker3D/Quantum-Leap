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

"""Exercise both implementations, key-file formats and the first key rotation."""
import argparse
import hashlib
from pathlib import Path
import selectors
import subprocess
import sys
import tempfile


SHARD = 65536
OPERATION = "00112233445566778899aabbccddeeff"


def fixture(size, object_mode):
    pattern = bytes(range(256))
    data = (pattern * ((size + 255) // 256))[:size]
    if not object_mode:
        return data, None
    # RAW, ZERO, REPEAT of the first shard, same-offset BASIS, then pattern.
    changed = bytearray(data)
    changed[SHARD:min(2 * SHARD, size)] = bytes(max(0, min(SHARD, size - SHARD)))
    end = min(4 * SHARD, size)
    if end > 3 * SHARD:
        changed[3 * SHARD:end] = bytes([0xA5]) * (end - 3 * SHARD)
    basis = bytes(min(3 * SHARD, size)) + bytes(changed[3 * SHARD:end])
    return bytes(changed), basis


def transfer(receiver, sender, keys, directory, label, payload, protocol, timeout, *,
             ipv6=False, object_mode=False, literal=False, wrong_basis=False, suite=1):
    server, client = keys
    output = directory / (label + ".out")
    medium = (["--carrier", "raw-ip", "--ip-protocol", str(protocol)]
              if protocol else [])
    medium += ["--suite", str(suite)]
    host = "::1" if ipv6 else "127.0.0.1"
    suffix = "-object" if object_mode else ""
    rx_options = []
    tx_options = []
    if object_mode:
        rx_options = ["--basis", str(directory / ("wrong-basis" if wrong_basis else "basis")), "--credit", "17"]
        tx_options = ["--basis", str(directory / "basis"), "--operation-id", OPERATION]
        if literal:
            tx_options.append("--literal")
    with subprocess.Popen(
        [*receiver, "receive" + suffix, "--bind", host, *rx_options, "--identity", str(server[0]), "--peer", str(client[1]),
         "--output", str(output), "--timeout", str(timeout), *medium,
         *([] if protocol else ["--port", "0"])],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ) as proc:
        try:
            with selectors.DefaultSelector() as ready:
                ready.register(proc.stdout, selectors.EVENT_READ)
                if not ready.select(timeout=15):
                    raise TimeoutError("receiver did not report readiness")
                line = proc.stdout.readline().strip()
            if not line.startswith("Listening on "):
                raise RuntimeError(f"unexpected receiver greeting {line!r}, exit {proc.poll()}")
            port = [] if protocol else ["--port", line.rsplit(":", 1)[1]]
            result = subprocess.run(
                [*sender, "send" + suffix, "--host", host, *tx_options, "--identity", str(client[0]),
                 "--peer", str(server[1]), "--input", str(directory / "input"),
                 "--timeout", str(timeout), *medium, *port,
                 *(["--local-ip", "::1" if ipv6 else "127.0.0.2"] if protocol else [])], timeout=timeout + 5,
                capture_output=True, text=True,
            )
            rest, receiver_error = proc.communicate(timeout=timeout + 5)
            if wrong_basis:
                if (proc.returncode != 1 or result.returncode != 3 or output.exists()
                        or "basis" not in receiver_error.lower() or OPERATION not in result.stderr
                        or result.stdout or "Accepted" in rest):
                    raise RuntimeError(f"{label} wrong basis failure: {proc.returncode} {receiver_error!r}, "
                                       f"{result.returncode} {result.stderr!r}, published={output.exists()}")
                print(f"{label} wrong basis rejected, no output or authenticated receipt")
                return
            if result.returncode:
                raise RuntimeError(f"{label} send failed ({result.returncode}): {result.stderr}")
            if object_mode:
                for info in (rest, result.stdout):
                    if OPERATION not in info or f"Logical bytes {len(payload)}." not in info or "Encoded bytes " not in info:
                        raise RuntimeError(f"{label} missing object metadata: {info}")
                sizes = [int(info.split("Encoded bytes ", 1)[1].split(".", 1)[0]) for info in (rest, result.stdout)]
                if sizes[0] != sizes[1] or (literal and sizes[0] != 112 + len(payload) + 33 * ((len(payload) + SHARD - 1) // SHARD)):
                    raise RuntimeError(f"{label} encoded size mismatch: {sizes}")
            digest = hashlib.sha256(payload).hexdigest()
            if proc.returncode or digest not in rest or digest not in result.stdout or output.read_bytes() != payload:
                raise RuntimeError(f"{label} receipt or output mismatch")
            print(f"{label} verified {len(payload)} bytes, SHA-256 {digest}")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/debug/quantum-leap"))
    parser.add_argument("--suite", type=int, choices=(1, 2), default=1)
    parser.add_argument("--ip-protocol", type=int, choices=(253, 254))
    parser.add_argument("--ipv6", action="store_true", help="use IPv6 loopback")
    parser.add_argument("--object", action="store_true", help="exercise the object CLI and local basis")
    parser.add_argument("--literal", action="store_true", help="send literal object shards")
    parser.add_argument("--wrong-basis", action="store_true", help="expect an object verification failure")
    parser.add_argument("--size", type=int, default=1740800,
                        help="payload bytes, from zero through 65 MiB (64 MiB for --object)")
    parser.add_argument("--timeout", type=int, default=40,
                        help="per-transfer network deadline, 1 through 3600 seconds (5 more seconds of subprocess grace)")
    args = parser.parse_args(argv)
    limit = (64 if args.object else 65) * 1024 * 1024
    if not 0 <= args.size <= limit:
        parser.error(f"--size must be between 0 and {limit} bytes")
    if not 1 <= args.timeout <= 3600:
        parser.error("--timeout must be between 1 and 3600 seconds")
    if (args.literal or args.wrong_basis) and not args.object:
        parser.error("--literal and --wrong-basis require --object")
    if args.wrong_basis and (args.literal or args.size <= 3 * SHARD):
        parser.error("--wrong-basis requires a basis shard and cannot use --literal")
    return args


def main():
    args = parse_args()
    rust, python = [str(args.binary.resolve())], [sys.executable, "-m", "quantum_leap"]
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        keys = []
        for name, command in (("rust", rust), ("python", python)):
            private, public = directory / (name + ".seed"), directory / (name + ".pub")
            subprocess.run([*command, "keygen", "--private", str(private),
                            "--public", str(public)], check=True, timeout=15)
            keys.append((private, public))
        payload, basis = fixture(args.size, args.object)
        (directory / "input").write_bytes(payload)
        if basis is not None:
            (directory / "basis").write_bytes(basis)
            if args.wrong_basis:
                (directory / "wrong-basis").write_bytes(basis[:-1] + b"!")
        # First import the other implementation's seed. Then use native seeds
        # with public pins generated by the other implementation.
        for receiver, sender, label in ((rust, python, "python-to-rust"), (python, rust, "rust-to-python")):
            transfer(receiver, sender, keys[::-1], directory, label, payload, args.ip_protocol, args.timeout,
                     ipv6=args.ipv6, object_mode=args.object, literal=args.literal,
                     wrong_basis=args.wrong_basis, suite=args.suite)


if __name__ == "__main__":
    main()
