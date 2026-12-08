"""Command-line interface for the experimental IPv4 one-message profile."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
from pathlib import Path
import socket
import sys

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

from . import carriers, transport as t


def write_new(path, value, mode=0o600):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), mode)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(value)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        path.unlink()
        raise


def keygen(private, public):
    key = MLDSA65PrivateKey.generate()
    write_new(private, key.private_bytes_raw())
    try:
        write_new(public, key.public_key().public_bytes_raw(), 0o644)
    except BaseException:
        private.unlink()
        raise


def read_limit(path, maximum):
    with path.open("rb") as handle:
        data = handle.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError(f"{path} exceeds the {maximum}-byte limit")
    return data


def open_carrier(carrier, protocol):
    if carrier == "udp" and protocol is None:
        return carriers.udp()
    if carrier == "raw-ip":
        return carriers.raw_ip(protocol)
    raise ValueError("expected udp without a protocol, or raw-ip with protocol 253 or 254")


def demo(carrier="udp", protocol=None):
    client, server = MLDSA65PrivateKey.generate(), MLDSA65PrivateKey.generate()
    payload = os.urandom(4097)
    received = []
    with (
        open_carrier(carrier, protocol) as rx,
        open_carrier(carrier, protocol) as tx,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        rx.bind(("127.0.0.1", 0))
        listening = pool.submit(t.receive, rx, server, client.public_key(), received.append, 5)
        digest = t.send(tx, rx.getsockname(), client, server.public_key(), payload, 5)
        other = listening.result()
    if received != [payload] or other != digest or digest != hashlib.sha256(payload).digest():
        raise RuntimeError("loopback verification failed")
    medium = "UDP" if carrier == "udp" else f"raw IPv4 protocol {protocol}"
    print(f"Verified {len(payload)} bytes over {medium} loopback. SHA-256 {digest.hex()}")


def add_carrier_options(command):
    command.add_argument("--carrier", choices=("udp", "raw-ip"), default="udp",
                         help="IPv4 carrier (default udp)")
    command.add_argument("--ip-protocol", type=int, choices=carriers.RAW_IP_PROTOCOLS,
                         help="experimental IPv4 protocol number required for raw-ip")


def validate_carrier_options(parser, args):
    raw = args.carrier == "raw-ip"
    if raw and args.ip_protocol is None:
        parser.error("--ip-protocol is required with --carrier raw-ip")
    if not raw and args.ip_protocol is not None:
        parser.error("--ip-protocol requires --carrier raw-ip")
    if args.command in ("send", "receive"):
        if raw and args.port is not None:
            parser.error("--port cannot be used with --carrier raw-ip")
        if not raw and args.port is None:
            parser.error("--port is required with --carrier udp")
    if args.command == "send" and not raw and args.local_ip is not None:
        parser.error("--local-ip requires --carrier raw-ip")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="quantum-leap")
    commands = parser.add_subparsers(dest="command", required=True)
    gen = commands.add_parser("keygen", help="create a private identity and public pin")
    gen.add_argument("--private", type=Path, required=True)
    gen.add_argument("--public", type=Path, required=True)
    check = commands.add_parser("demo", help="verify a live IPv4 loopback transfer")
    tx = commands.add_parser("send", help="send one file and wait for its receipt")
    tx.add_argument("--host", required=True, help="destination IPv4 address")
    tx.add_argument("--local-ip", help="local IPv4 address to bind in raw-ip mode")
    tx.add_argument("--input", type=Path, required=True)
    rx = commands.add_parser("receive", help="accept one message into a new file")
    rx.add_argument("--bind", default="127.0.0.1", help="local IPv4 address (default 127.0.0.1)")
    rx.add_argument("--output", type=Path, required=True)
    for command in (tx, rx):
        command.add_argument("--port", type=int, help="UDP port (required for udp)")
        command.add_argument("--identity", type=Path, required=True)
        command.add_argument("--peer", type=Path, required=True)
        command.add_argument("--timeout", type=float, default=60)
    for command in (check, tx, rx):
        add_carrier_options(command)
    args = parser.parse_args(argv)
    if args.command != "keygen":
        validate_carrier_options(parser, args)
    try:
        if args.command == "keygen":
            keygen(args.private, args.public)
        elif args.command == "demo":
            demo(args.carrier, args.ip_protocol)
        else:
            t.deadline(args.timeout)
            port = 0
            if args.carrier == "udp":
                port = args.port
                if not (0 if args.command == "receive" else 1) <= port <= 65535:
                    raise ValueError("invalid UDP port")
            key = MLDSA65PrivateKey.from_seed_bytes(read_limit(args.identity, 32))
            peer = MLDSA65PublicKey.from_public_bytes(read_limit(args.peer, 1952))
            with open_carrier(args.carrier, args.ip_protocol) as sock:
                if args.command == "send":
                    socket.inet_pton(socket.AF_INET, args.host)
                    if args.local_ip is not None:
                        socket.inet_pton(socket.AF_INET, args.local_ip)
                        sock.bind((args.local_ip, 0))
                    payload = read_limit(args.input, t.MAX_MESSAGE)
                    digest = t.send(sock, (args.host, port), key, peer, payload, args.timeout)
                    print(f"Received authenticated receipt. SHA-256 {digest.hex()}")
                else:
                    socket.inet_pton(socket.AF_INET, args.bind)
                    if os.path.lexists(args.output):
                        raise FileExistsError(f"output exists: {args.output}")
                    sock.bind((args.bind, port))
                    endpoint = (f"{args.bind}:{sock.getsockname()[1]}" if args.carrier == "udp"
                                else f"{args.bind} (raw IPv4 protocol {args.ip_protocol})")
                    print(f"Listening on {endpoint}", flush=True)
                    digest = t.receive(sock, key, peer, lambda data: write_new(args.output, data),
                                       args.timeout)
                    print(f"Accepted message. SHA-256 {digest.hex()}")
    except (OSError, ValueError, OverflowError) as exc:
        print(f"quantum-leap: {exc}", file=sys.stderr)
        return 1
    return 0
