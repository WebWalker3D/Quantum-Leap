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

"""Command-line interface for the experimental QLP4 file and object profiles."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
import re
import socket
import sys

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

from . import carriers, crypto, objects, transport as t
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


def open_carrier(carrier, protocol, family=socket.AF_INET):
    if carrier == "udp" and protocol is None:
        return carriers.udp(family)
    if carrier == "raw-ip":
        return carriers.raw_ip(protocol, family)
    raise ValueError("expected udp without a protocol, or raw-ip with protocol 253 or 254")


def demo(carrier="udp", protocol=None, service=crypto.DEFAULT_SERVICE, ipv6=False):
    crypto.service_id(t._ordinary_service(service))
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    client, server = MLDSA65PrivateKey.generate(), MLDSA65PrivateKey.generate()
    payload = os.urandom(4097)
    received = []
    with (
        open_carrier(carrier, protocol, family) as rx,
        open_carrier(carrier, protocol, family) as tx,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        rx.bind(("::1" if ipv6 else "127.0.0.1", 0))
        if carrier == "raw-ip":
            tx.bind(("::1" if ipv6 else "127.0.0.2", 0))
        listening = pool.submit(t.receive, rx, server, client.public_key(), received.append, 5,
                                service=service)
        digest = t.send(tx, rx.getsockname(), client, server.public_key(), payload, 5,
                        service=service)
        other = listening.result()
    if received != [payload] or other != digest or digest != hashlib.sha256(payload).digest():
        raise RuntimeError("loopback verification failed")
    version = "IPv6" if ipv6 else "IPv4"
    medium = f"UDP/{version}" if carrier == "udp" else f"raw {version} protocol {protocol}"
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
    sending = args.command.startswith("send")
    object_mode = args.command.endswith("-object")
    host = args.host if sending else args.bind
    family = carriers.family_for(host)
    basis = read_regular(args.basis, objects.MAX_OBJECT) if object_mode and args.basis is not None else None
    if sending:
        payload = read_regular(args.input, objects.MAX_OBJECT if object_mode else t.MAX_MESSAGE)
    else:
        validate_output_path(args.output)
        if os.path.lexists(args.output):
            raise FileExistsError(f"output exists: {args.output}")
    sock = open_carrier(args.carrier, args.ip_protocol, family)
    try:
        if sending:
            if args.local_ip is not None:
                sock.bind((args.local_ip, 0))
            if object_mode:
                receipt = objects.send_object_with_receipt(
                    sock, (host, port), key, peer, payload, args.timeout, basis=basis,
                    operation_id=args.operation_id, literal_only=args.literal)
                digest = receipt.digest
                details = receipt.operation_id, len(payload), receipt.encoded_size
            else:
                digest = t.send(sock, (host, port), key, peer, payload, args.timeout,
                                service=args.service)
        else:
            sock.bind((host, port))
            display_host = f"[{host}]" if family == socket.AF_INET6 else host
            version = "IPv6" if family == socket.AF_INET6 else "IPv4"
            endpoint = (f"{display_host}:{sock.getsockname()[1]}" if args.carrier == "udp"
                        else f"{host} (raw {version} protocol {args.ip_protocol})")
            _write_output(f"Listening on {endpoint}\n", sys.stdout, readiness=True)
            if object_mode:
                def publish(obj):
                    nonlocal details
                    _publish_received(args.output, obj.data)
                    details = obj.operation_id, len(obj.data), obj.encoded_size
                digest = objects.receive_object(sock, key, peer, publish, args.timeout,
                                                basis=basis, credit=args.credit)
            else:
                digest = t.receive(sock, key, peer, lambda data: _publish_received(args.output, data),
                                   args.timeout, service=args.service, credit=args.credit)
    finally:
        # Closing can change neither a verified receipt nor the original transfer error.
        try:
            sock.close()
        except Exception:
            pass
    if sending:
        status = "Received authenticated receipt"
    else:
        status = "Accepted object" if object_mode else "Accepted message"
    if object_mode:
        op, logical, encoded = details
        status += f". Operation ID {op.hex()}. Logical bytes {logical}. Encoded bytes {encoded}"
    _report_success(f"{status}. SHA-256 {digest.hex()}")


def _unsigned_decimal(value):
    if not re.fullmatch(r"\+?[0-9]+", value):
        raise argparse.ArgumentTypeError("expected an unsigned decimal integer")
    return int(value)


def _seconds(value):
    if not value.isascii() or value != value.strip() or "_" in value:
        raise argparse.ArgumentTypeError("expected seconds as a decimal number")
    return float(value)


def _operation_id(value):
    if not re.fullmatch(r"[0-9a-fA-F]{32}", value):
        raise argparse.ArgumentTypeError("operation ID must be exactly 32 hexadecimal digits")
    return bytes.fromhex(value)


def add_carrier_options(command):
    command.add_argument("--carrier", choices=("udp", "raw-ip"), default="udp",
                         help="IP carrier (default udp)")
    command.add_argument("--ip-protocol", type=_unsigned_decimal, choices=carriers.RAW_IP_PROTOCOLS,
                         help="experimental IP protocol number required for raw-ip")


def validate_options(parser, args):
    if hasattr(args, "service"):
        try:
            crypto.service_id(t._ordinary_service(args.service))
        except ValueError as exc:
            parser.error(str(exc))
    raw = args.carrier == "raw-ip"
    if raw and args.ip_protocol is None:
        parser.error("--ip-protocol is required with --carrier raw-ip")
    if not raw and args.ip_protocol is not None:
        parser.error("--ip-protocol requires --carrier raw-ip")
    if args.command != "demo":
        sending = args.command.startswith("send")
        if not sending and not 1 <= args.credit <= t.WINDOW:
            parser.error("credit must be between 1 and 2048")
        if raw and args.port is not None:
            parser.error("--port cannot be used with --carrier raw-ip")
        if not raw and args.port is None:
            parser.error("--port is required with --carrier udp")
        if args.port is not None and not (1 if sending else 0) <= args.port <= 65535:
            parser.error("invalid UDP port")
        if not 1e-9 <= args.timeout <= 9_223_372_036:
            parser.error("timeout must be between 1 ns and 9223372036 seconds")
        if sending and not raw and args.local_ip is not None:
            parser.error("--local-ip requires --carrier raw-ip")
        try:
            host = args.host if sending else args.bind
            family = carriers.family_for(host)
            carriers.ip_address(host, family)
            if sending and args.local_ip is not None:
                carriers.ip_address(args.local_ip, family, wildcard=True)
        except ValueError as exc:
            parser.error(str(exc))


def main(argv=None):
    parser = _ArgumentParser(prog="quantum-leap")
    parser.add_argument("--version", action="version", version="%(prog)s 0.4.0")
    commands = parser.add_subparsers(dest="command", required=True)
    gen = commands.add_parser("keygen", help="create a private identity and public pin")
    gen.add_argument("--private", required=True)
    gen.add_argument("--public", required=True)
    export = commands.add_parser("export-public", help="publish the public pin of an existing private seed")
    export.add_argument("--identity", "--private", dest="private", required=True)
    export.add_argument("--public", required=True)
    check = commands.add_parser("demo", help="verify a live loopback transfer")
    check.add_argument("--ipv6", action="store_true", help="use IPv6 loopback")
    tx = commands.add_parser("send", help="send one file and wait for its receipt")
    rx = commands.add_parser("receive", help="accept one message into a new file")
    tx_obj = commands.add_parser("send-object", help="send a verified shard pack")
    rx_obj = commands.add_parser("receive-object", help="reconstruct and publish a verified object")
    for command in (tx, tx_obj):
        command.add_argument("--host", required=True, help="destination IP address")
        command.add_argument("--local-ip", help="local IP address to bind in raw-ip mode")
        command.add_argument("--input", required=True)
    for command in (rx, rx_obj):
        command.add_argument("--bind", default="127.0.0.1", help="local IP address (default 127.0.0.1)")
        command.add_argument("--output", required=True)
        command.add_argument("--credit", type=_unsigned_decimal, default=t.WINDOW,
                             help="receiver credit in cells (1 through 2048)")
    for command in (tx_obj, rx_obj):
        command.add_argument("--basis", help="local basis snapshot")
    tx_obj.add_argument("--literal", action="store_true", help="encode every shard literally")
    tx_obj.add_argument("--operation-id", type=_operation_id, help="32 hexadecimal digits (random by default)")
    for command in (tx, rx, tx_obj, rx_obj):
        command.add_argument("--port", type=_unsigned_decimal, help="UDP port (required for udp)")
        command.add_argument("--identity", required=True)
        command.add_argument("--peer", required=True)
        command.add_argument("--timeout", type=_seconds, default=600)
    for command in (check, tx, rx, tx_obj, rx_obj):
        add_carrier_options(command)
    for command in (check, tx, rx):
        command.add_argument("--service", default=crypto.DEFAULT_SERVICE,
                             help="authenticated service label (same at both endpoints)")
    args = parser.parse_args(argv)
    if args.command not in ("keygen", "export-public"):
        validate_options(parser, args)
    operation = ""
    try:
        if args.command == "send-object":
            if args.operation_id is None:
                args.operation_id = os.urandom(16)
            operation = f"operation ID {args.operation_id.hex()}. "
        if args.command == "keygen":
            keygen(args.private, args.public)
        elif args.command == "export-public":
            export_public(args.private, args.public)
        elif args.command == "demo":
            demo(args.carrier, args.ip_protocol, args.service, args.ipv6)
        else:
            key = MLDSA65PrivateKey.from_seed_bytes(read_regular(args.identity, 32, secret=True))
            peer = MLDSA65PublicKey.from_public_bytes(read_pin(args.peer))
            _transfer(args, key, peer, args.port or 0)
    except t.SendError as exc:
        _write_output(f"quantum-leap: {operation}{exc}\n", sys.stderr)
        return 3 if exc.outcome == "unconfirmed" else 1
    except (OSError, ValueError, OverflowError, UnsupportedAlgorithm,
            crypto.SecurityLimitError, crypto.ProtocolError, crypto.ProviderError) as exc:
        _write_output(f"quantum-leap: {operation}{exc}\n", sys.stderr)
        return 1
    return 0
