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

"""Command-line interface for QLS6 communication and QLP5 transfer profiles."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import os
import re
import socket
import sys

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

from . import __version__, carriers, crypto, file_transfer as ft, objects, transport as t
from .files import output_parent, preflight_output, read_pin, read_regular, validate_output_path, write_new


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


def fingerprint(public):
    raw = read_pin(public)
    MLDSA65PublicKey.from_public_bytes(raw)
    _report_success(f"SHA-256 {hashlib.sha256(raw).hexdigest()}")


def open_carrier(carrier, protocol, family=socket.AF_INET, *, suite=1):
    if carrier == "udp" and protocol is None:
        return carriers.udp(family)
    if carrier == "raw-ip":
        return carriers.raw_ip(protocol, family, suite=suite)
    raise ValueError("expected udp without a protocol, or raw-ip with protocol 253 or 254")


def demo(carrier="udp", protocol=None, service=crypto.DEFAULT_SERVICE, ipv6=False, *, suite=1):
    crypto.service_id(t._ordinary_service(service))
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    client, server = MLDSA65PrivateKey.generate(), MLDSA65PrivateKey.generate()
    payload = os.urandom(4097)
    received = []
    with (
        open_carrier(carrier, protocol, family, suite=suite) as rx,
        open_carrier(carrier, protocol, family, suite=suite) as tx,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        rx.bind(("::1" if ipv6 else "127.0.0.1", 0))
        if carrier == "raw-ip":
            tx.bind(("::1" if ipv6 else "127.0.0.2", 0))
        listening = pool.submit(t.receive, rx, server, client.public_key(), received.append, 5,
                                service=service, suite=suite)
        digest = t.send(tx, rx.getsockname(), client, server.public_key(), payload, 5,
                        service=service, suite=suite)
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
        preflight_output(args.output)
        if os.path.lexists(args.output):
            raise FileExistsError(f"output exists: {args.output}")
    sock = open_carrier(args.carrier, args.ip_protocol, family, suite=args.suite)
    try:
        if sending:
            if args.local_ip is not None:
                sock.bind((args.local_ip, 0))
            if object_mode:
                receipt = objects.send_object_with_receipt(
                    sock, (host, port), key, peer, payload, args.timeout, basis=basis,
                    operation_id=args.operation_id, literal_only=args.literal, suite=args.suite)
                digest = receipt.digest
                details = receipt.operation_id, len(payload), receipt.encoded_size
            else:
                digest = t.send(sock, (host, port), key, peer, payload, args.timeout,
                                service=args.service, suite=args.suite)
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
                                                basis=basis, credit=args.credit, suite=args.suite)
            else:
                digest = t.receive(sock, key, peer, lambda data: _publish_received(args.output, data),
                                   args.timeout, service=args.service, credit=args.credit, suite=args.suite)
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


@contextmanager
def _transfer_resource(resource):
    # File acceptance has already passed its fsync barriers before a receipt.
    # Closing descriptors can change neither that outcome nor an original error.
    try:
        yield resource.__enter__()
    finally:
        try:
            resource.close()
        except OSError:
            pass


def _large_transfer(args, key, peer, port):
    crypto.distinct_pins(key, peer)
    module = ft
    reader_mode = getattr(args, "reader", False)
    if reader_mode and args.protocol != "7":
        raise ValueError("--reader requires the progressive --protocol 7 profile")
    if args.protocol in ("6", "7"):
        if args.basis is not None:
            raise ValueError(f"QLF{args.protocol} does not accept an external basis; use --protocol 5 for explicit QLF5 basis reuse")
        if args.command == "receive-file" and args.credit != t.WINDOW:
            raise ValueError(f"QLF{args.protocol} uses fixed QLS6 credits; a custom --credit requires --protocol 5")
        if args.protocol == "7":
            from . import file_v7 as module
        else:
            from . import file_v6 as module
    sending = args.command == "send-file"
    host = args.host if sending else args.bind
    family = carriers.family_for(host)
    if sending:
        with _transfer_resource(module.prepare_source(
                args.input, key, peer, timeout=args.timeout, basis=args.basis,
                operation_id=args.operation_id, literal_only=args.literal,
                transfer_timeout=args.transfer_timeout)) as prepared:
            with _transfer_resource(open_carrier(args.carrier, args.ip_protocol, family, suite=args.suite)) as sock:
                if args.local_ip is not None:
                    sock.bind((args.local_ip, 0))
                serve = module.serve_source_on if reader_mode else module.send_file_on
                receipt = serve(sock, (host, port), key, peer, prepared, suite=args.suite)
        if reader_mode and isinstance(receipt, module.PartialOutcome):
            _report_success(f"Verified reader closed. Operation ID {receipt.operation_id.hex()}. "
                            f"Logical bytes {receipt.size}. Profile QLF7. Publication none.")
            return
        status = "Received authenticated file receipt"
    else:
        with _transfer_resource(module.Store(
                args.output, args.state_dir, key, peer, basis=args.basis,
                maximum=args.max_file_size, timeout=args.timeout,
                transfer_timeout=args.transfer_timeout)) as store:
            with _transfer_resource(open_carrier(args.carrier, args.ip_protocol, family, suite=args.suite)) as sock:
                sock.bind((host, port))
                display_host = f"[{host}]" if family == socket.AF_INET6 else host
                version = "IPv6" if family == socket.AF_INET6 else "IPv4"
                endpoint = (f"{display_host}:{sock.getsockname()[1]}" if args.carrier == "udp"
                            else f"{host} (raw {version} protocol {args.ip_protocol})")
                _write_output(f"Listening on {endpoint}\n", sys.stdout, readiness=True)
                if args.protocol in ("6", "7"):
                    receipt = module.receive_file_on(sock, key, peer, store, suite=args.suite)
                else:
                    receipt = ft.receive_file_on(sock, key, peer, store, args.timeout,
                                                credit=args.credit, suite=args.suite)
        status = "Accepted file"
    _report_success(f"{status}. Operation ID {receipt.operation_id.hex()}. "
                    f"Logical bytes {receipt.size}. Durable bytes {receipt.size}. "
                    f"Resumed from {receipt.resumed_from}. Encoded bytes {receipt.encoded_size}. "
                    f"SHA-256 {receipt.digest.hex()}" +
                    (f". Profile QLF{args.protocol}. Merkle {receipt.merkle_root.hex()}. "
                     f"Verified shards {receipt.verified_shards}. Reused verified bytes {receipt.resumed_bytes}"
                     + (f". Reassigned shards {receipt.reassigned_shards}. Recovered lanes {receipt.recovered_lanes}"
                        if args.protocol == "6" else "")
                     if args.protocol in ("6", "7") else ""))


def _read_range(args, key, peer, port):
    """Read authenticated bytes while retaining an unpublished sparse cache."""
    from . import file_v7
    crypto.distinct_pins(key, peer)
    if args.length > 8 * 1024 * 1024:
        raise ValueError("a read-file result is limited to 8 MiB")
    if args.credit != t.WINDOW:
        raise ValueError("read-file uses fixed QLS6 credits")
    if args.range_output is not None:
        preflight_output(args.range_output)
        with output_parent(args.output) as (parent, leaf), output_parent(args.range_output) as (other, other_leaf):
            one, two = os.fstat(parent), os.fstat(other)
            if (one.st_dev, one.st_ino, leaf) == (two.st_dev, two.st_ino, other_leaf):
                raise ValueError("--range-output must differ from the whole-object --output target")
    family = carriers.family_for(args.bind)
    with _transfer_resource(file_v7.Store(
            args.output, args.state_dir, key, peer, maximum=args.max_file_size,
            timeout=args.timeout, transfer_timeout=args.transfer_timeout)) as store:
        with _transfer_resource(open_carrier(args.carrier, args.ip_protocol, family, suite=args.suite)) as sock:
            sock.bind((args.bind, port))
            host = f"[{args.bind}]" if family == socket.AF_INET6 else args.bind
            endpoint = (f"{host}:{sock.getsockname()[1]}" if args.carrier == "udp"
                        else f"{host} (raw protocol {args.ip_protocol})")
            _write_output(f"Listening on {endpoint}\n", sys.stdout, readiness=True)
            with file_v7.VerifiedReader(sock, key, peer, store, args.timeout, suite=args.suite) as reader:
                data = reader.read_at(args.offset, args.length)
                if args.complete:
                    reader.complete()
    if args.range_output is not None:
        write_new(args.range_output, data)
    _report_success(f"Read offset {args.offset}. Read bytes {len(data)}. "
                    f"Range SHA-256 {hashlib.sha256(data).hexdigest()}. Profile QLF7. "
                    f"Complete {'yes' if args.complete else 'no'}.")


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
    command.add_argument("--suite", type=int, choices=(1, 2), default=1,
                         help="pinned cryptographic suite: 1 ML-KEM, 2 X25519+ML-KEM (no fallback)")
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
        if (getattr(args, "transfer_timeout", None) is not None
                and not 1e-9 <= args.transfer_timeout <= 9_223_372_036):
            parser.error("transfer-timeout must be between 1 ns and 9223372036 seconds")
        if hasattr(args, "max_file_size") and not 0 <= args.max_file_size <= (1 << 63) - 1:
            parser.error("max-file-size must be between 0 and 9223372036854775807 bytes")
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
    actual = sys.argv[1:] if argv is None else list(argv)
    if actual and actual[0] == "firewall":
        from .firewall_cli import main as firewall_main
        return firewall_main(actual[1:])
    if actual and actual[0] == "tools":
        from .ql_cli import main as tools_main
        return tools_main(actual[1:], prog="quantum-leap tools")
    if actual and actual[0] == "session":
        from .session_cli import main as session_main
        return session_main(actual[1:])
    parser = _ArgumentParser(prog="quantum-leap")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("firewall", help="Quantum Leap packet and authenticated-session firewall (Python)")
    commands.add_parser("tools", help="QL6.2 pinned hosts, connections, status and resumable copies (Python tools)")
    commands.add_parser("session", help="V6 persistent communication, streams and Shard modes")
    gen = commands.add_parser("keygen", help="create a private identity and public pin")
    gen.add_argument("--private", required=True)
    gen.add_argument("--public", required=True)
    export = commands.add_parser("export-public", help="publish the public pin of an existing private seed")
    export.add_argument("--identity", "--private", dest="private", required=True)
    export.add_argument("--public", required=True)
    finger = commands.add_parser("fingerprint", help="display a public pin's SHA-256 fingerprint")
    finger.add_argument("--public", required=True)
    check = commands.add_parser("demo", help="verify a live loopback transfer")
    check.add_argument("--ipv6", action="store_true", help="use IPv6 loopback")
    tx = commands.add_parser("send", help="send one file and wait for its receipt")
    rx = commands.add_parser("receive", help="accept one message into a new file")
    tx_obj = commands.add_parser("send-object", help="send a verified shard pack")
    rx_obj = commands.add_parser("receive-object", help="reconstruct and publish a verified object")
    tx_file = commands.add_parser("send-file", help="send a large file with verified durable resume")
    rx_file = commands.add_parser("receive-file", help="receive a large file into a durable checkpoint")
    rx_range = commands.add_parser("read-file", help="read a verified remote range through SRP/4 without publishing the object")
    for command in (tx, tx_obj, tx_file):
        command.add_argument("--host", required=True, help="destination IP address")
        command.add_argument("--local-ip", help="local IP address to bind in raw-ip mode")
        command.add_argument("--input", required=True)
    for command in (rx, rx_obj, rx_file, rx_range):
        command.add_argument("--bind", default="127.0.0.1", help="local IP address (default 127.0.0.1)")
        command.add_argument("--output", required=True)
        command.add_argument("--credit", type=_unsigned_decimal, default=t.WINDOW,
                             help="receiver credit in cells (1 through 2048)")
    for command in (tx_obj, rx_obj, tx_file, rx_file):
        command.add_argument("--basis", help="local basis snapshot")
    tx_obj.add_argument("--literal", action="store_true", help="encode every shard literally")
    tx_obj.add_argument("--operation-id", type=_operation_id, help="32 hexadecimal digits (random by default)")
    tx_file.add_argument("--literal", action="store_true", help="encode every shard literally")
    tx_file.add_argument("--reader", action="store_true", help="allow a partial verified reader instead of a full receipt (protocol 7 only)")
    tx_file.add_argument("--operation-id", type=_operation_id,
                         help="32 hexadecimal digits (manifest and peer derived by default)")
    for command in (rx_file, rx_range):
        command.add_argument("--state-dir", required=True, help="private durable checkpoint directory")
        command.add_argument("--max-file-size", type=_unsigned_decimal,
                             default=ft.DEFAULT_MAX_FILE_SIZE, help="receiver quota in bytes (default 1 TiB)")
    rx_range.add_argument("--offset", required=True, type=_unsigned_decimal)
    rx_range.add_argument("--length", required=True, type=_unsigned_decimal)
    rx_range.add_argument("--range-output", help="write selected bytes to a separate new file")
    rx_range.add_argument("--complete", action="store_true", help="verify all remaining content without publishing the object")
    rx_range.add_argument("--transfer-timeout", type=_seconds, help="optional overall deadline")
    for command in (tx_file, rx_file):
        command.add_argument("--protocol", choices=("5", "6", "7"), default="5",
                             help="explicit large-file profile (default 5 for legacy compatibility)")
        command.add_argument("--transfer-timeout", type=_seconds,
                             help="optional overall deadline, including local file hashing")
    for command in (tx, rx, tx_obj, rx_obj, tx_file, rx_file, rx_range):
        command.add_argument("--port", type=_unsigned_decimal, help="UDP port (required for udp)")
        command.add_argument("--identity", required=True)
        command.add_argument("--peer", required=True)
        command.add_argument("--timeout", type=_seconds, default=600)
    for command in (check, tx, rx, tx_obj, rx_obj, tx_file, rx_file, rx_range):
        add_carrier_options(command)
    for command in (check, tx, rx):
        command.add_argument("--service", default=crypto.DEFAULT_SERVICE,
                             help="authenticated service label (same at both endpoints)")
    args = parser.parse_args(argv)
    if args.command not in ("keygen", "export-public", "fingerprint"):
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
        elif args.command == "fingerprint":
            fingerprint(args.public)
        elif args.command == "demo":
            demo(args.carrier, args.ip_protocol, args.service, args.ipv6, suite=args.suite)
        else:
            key = MLDSA65PrivateKey.from_seed_bytes(read_regular(args.identity, 32, secret=True))
            peer = MLDSA65PublicKey.from_public_bytes(read_pin(args.peer))
            if args.command == "read-file":
                _read_range(args, key, peer, args.port or 0)
            elif args.command in ("send-file", "receive-file"):
                _large_transfer(args, key, peer, args.port or 0)
            else:
                _transfer(args, key, peer, args.port or 0)
    except (t.SendError, ft.FileTransferError) as exc:
        _write_output(f"quantum-leap: {operation}{exc}\n", sys.stderr)
        return 3 if exc.outcome == "unconfirmed" else 1
    except (OSError, ValueError, OverflowError, UnsupportedAlgorithm,
            crypto.SecurityLimitError, crypto.ProtocolError, crypto.ProviderError) as exc:
        _write_output(f"quantum-leap: {operation}{exc}\n", sys.stderr)
        return 1
    return 0
