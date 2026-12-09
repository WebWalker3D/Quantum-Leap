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

"""Command-line interface for the experimental IPv4 one-message profile."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
import re
import sys

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

from . import carriers, crypto, transport as t
from .files import read_pin, read_regular, validate_output_path, write_new


def keygen(private, public):
    validate_output_path(private)
    validate_output_path(public)
    key = MLDSA65PrivateKey.generate()
    write_new(private, key.private_bytes_raw())
    try:
        write_new(public, key.public_key().public_bytes_raw(), 0o644)
    except Exception as exc:
        raise OSError(f"private seed published at {private}, public pin publication failed: {exc}. "
                      "Use export-public with this seed and an unused public path.") from exc


def export_public(private, public):
    validate_output_path(public)
    key = MLDSA65PrivateKey.from_seed_bytes(read_regular(private, 32, secret=True))
    write_new(public, key.public_key().public_bytes_raw(), 0o644)


def open_carrier(carrier, protocol):
    if carrier == "udp" and protocol is None:
        return carriers.udp()
    if carrier == "raw-ip":
        return carriers.raw_ip(protocol)
    raise ValueError("expected udp without a protocol, or raw-ip with protocol 253 or 254")


def demo(carrier="udp", protocol=None, service=crypto.DEFAULT_SERVICE):
    crypto.service_id(service)
    client, server = MLDSA65PrivateKey.generate(), MLDSA65PrivateKey.generate()
    payload = os.urandom(4097)
    received = []
    with (
        open_carrier(carrier, protocol) as rx,
        open_carrier(carrier, protocol) as tx,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        rx.bind(("127.0.0.1", 0))
        if carrier == "raw-ip":
            tx.bind(("127.0.0.2", 0))
        listening = pool.submit(t.receive, rx, server, client.public_key(), received.append, 5,
                                service=service)
        digest = t.send(tx, rx.getsockname(), client, server.public_key(), payload, 5,
                        service=service)
        other = listening.result()
    if received != [payload] or other != digest or digest != hashlib.sha256(payload).digest():
        raise RuntimeError("loopback verification failed")
    medium = "UDP" if carrier == "udp" else f"raw IPv4 protocol {protocol}"
    _report_success(f"Verified {len(payload)} bytes over {medium} loopback. SHA-256 {digest.hex()}")


def _write_output(text, stream, *, readiness=False):
    try:
        stream.write(text)
        stream.flush()
    except Exception as exc:
        # CPython flushes its standard streams again on exit. Redirect a failed
        # original descriptor before returning or propagating the readiness error.
        if stream is not None and (stream is sys.__stdout__ or stream is sys.__stderr__):
            try:
                with open(os.devnull, "wb", buffering=0) as sink:
                    os.dup2(sink.fileno(), stream.fileno())
            except Exception:
                # Even if a sink descriptor cannot be allocated, finalization
                # must not retry a known-failed stream and replace the exit code.
                if stream is sys.stdout:
                    sys.stdout = None
                if stream is sys.stderr:
                    sys.stderr = None
        if readiness:
            raise OSError(f"could not report receiver readiness: {exc}") from exc


class _ArgumentParser(argparse.ArgumentParser):
    def _print_message(self, message, file=None):
        # argparse uses this hook for usage, errors, help and version. Its
        # subparsers inherit this parser class.
        if message:
            _write_output(message, sys.stderr if file is None else file)


def _report_success(text):
    _write_output(text + "\n", sys.stdout)


def _publish_received(output, data):
    try:
        write_new(output, data)
    except FileExistsError as exc:
        raise FileExistsError(f"output publication conflict: {output}: {exc}") from exc


def _transfer(args, key, peer, port):
    crypto.distinct_pins(key, peer)
    service = getattr(args, "service", crypto.DEFAULT_SERVICE)
    if args.command == "send":
        host = t.concrete_ipv4(args.host)
        payload = read_regular(args.input, t.MAX_MESSAGE)
    else:
        t.concrete_ipv4(args.bind)
        validate_output_path(args.output)
        if os.path.lexists(args.output):
            raise FileExistsError(f"output exists: {args.output}")
    sock = open_carrier(args.carrier, args.ip_protocol)
    try:
        if args.command == "send":
            if args.local_ip is not None:
                sock.bind((args.local_ip, 0))
            digest = t.send(sock, (host, port), key, peer, payload, args.timeout,
                            service=service)
        else:
            sock.bind((args.bind, port))
            endpoint = (f"{args.bind}:{sock.getsockname()[1]}" if args.carrier == "udp"
                        else f"{args.bind} (raw IPv4 protocol {args.ip_protocol})")
            _write_output(f"Listening on {endpoint}\n", sys.stdout, readiness=True)
            digest = t.receive(sock, key, peer, lambda data: _publish_received(args.output, data),
                               args.timeout, service=service)
    finally:
        # Closing can change neither a verified receipt nor the original transfer error.
        try:
            sock.close()
        except Exception:
            pass
    status = "Received authenticated receipt" if args.command == "send" else "Accepted message"
    _report_success(f"{status}. SHA-256 {digest.hex()}")


def _unsigned_decimal(value):
    if not re.fullmatch(r"\+?[0-9]+", value):
        raise argparse.ArgumentTypeError("expected an unsigned decimal integer")
    return int(value)


def _seconds(value):
    if not value.isascii() or value != value.strip() or "_" in value:
        raise argparse.ArgumentTypeError("expected seconds as a decimal number")
    return float(value)


def add_carrier_options(command):
    command.add_argument("--carrier", choices=("udp", "raw-ip"), default="udp",
                         help="IPv4 carrier (default udp)")
    command.add_argument("--ip-protocol", type=_unsigned_decimal, choices=carriers.RAW_IP_PROTOCOLS,
                         help="experimental IPv4 protocol number required for raw-ip")


def validate_options(parser, args):
    try:
        crypto.service_id(args.service)
    except ValueError as exc:
        parser.error(str(exc))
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
        if args.port is not None and not (0 if args.command == "receive" else 1) <= args.port <= 65535:
            parser.error("invalid UDP port")
        if not 1e-9 <= args.timeout <= 9_223_372_036:
            parser.error("timeout must be between 1 ns and 9223372036 seconds")
        if args.command == "send" and not raw and args.local_ip is not None:
            parser.error("--local-ip requires --carrier raw-ip")
        try:
            t.concrete_ipv4(args.host if args.command == "send" else args.bind)
            if args.command == "send" and args.local_ip not in (None, "0.0.0.0"):
                t.concrete_ipv4(args.local_ip)
        except ValueError as exc:
            parser.error(str(exc))


def main(argv=None):
    parser = _ArgumentParser(prog="quantum-leap")
    parser.add_argument("--version", action="version", version="%(prog)s 0.3.0")
    commands = parser.add_subparsers(dest="command", required=True)
    gen = commands.add_parser("keygen", help="create a private identity and public pin")
    gen.add_argument("--private", required=True)
    gen.add_argument("--public", required=True)
    export = commands.add_parser("export-public", help="publish the public pin of an existing private seed")
    export.add_argument("--identity", "--private", dest="private", required=True)
    export.add_argument("--public", required=True)
    check = commands.add_parser("demo", help="verify a live IPv4 loopback transfer")
    tx = commands.add_parser("send", help="send one file and wait for its receipt")
    tx.add_argument("--host", required=True, help="destination IPv4 address")
    tx.add_argument("--local-ip", help="local IPv4 address to bind in raw-ip mode")
    tx.add_argument("--input", required=True)
    rx = commands.add_parser("receive", help="accept one message into a new file")
    rx.add_argument("--bind", default="127.0.0.1", help="local IPv4 address (default 127.0.0.1)")
    rx.add_argument("--output", required=True)
    for command in (tx, rx):
        command.add_argument("--port", type=_unsigned_decimal, help="UDP port (required for udp)")
        command.add_argument("--identity", required=True)
        command.add_argument("--peer", required=True)
        command.add_argument("--timeout", type=_seconds, default=600)
    for command in (check, tx, rx):
        add_carrier_options(command)
        command.add_argument("--service", default=crypto.DEFAULT_SERVICE,
                             help="authenticated service label (same at both endpoints)")
    args = parser.parse_args(argv)
    if args.command in ("demo", "send", "receive"):
        validate_options(parser, args)
    try:
        if args.command == "keygen":
            keygen(args.private, args.public)
        elif args.command == "export-public":
            export_public(args.private, args.public)
        elif args.command == "demo":
            demo(args.carrier, args.ip_protocol, args.service)
        else:
            key = MLDSA65PrivateKey.from_seed_bytes(read_regular(args.identity, 32, secret=True))
            peer = MLDSA65PublicKey.from_public_bytes(read_pin(args.peer))
            _transfer(args, key, peer, args.port or 0)
    except t.SendError as exc:
        _write_output(f"quantum-leap: {exc}\n", sys.stderr)
        return 3 if exc.outcome == "unconfirmed" else 1
    except (OSError, ValueError, OverflowError, UnsupportedAlgorithm,
            crypto.SecurityLimitError, crypto.ProtocolError, crypto.ProviderError) as exc:
        _write_output(f"quantum-leap: {exc}\n", sys.stderr)
        return 1
    return 0
