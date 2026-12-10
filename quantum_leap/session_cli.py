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

"""QLS6 communication examples and a bounded, verified request/receipt service.

This application deliberately performs no commands and publishes no files. Its
receipts mean the configured peer reconstructed and hashed an in-memory request.
The generic session API is in quantum_leap.session; QSH6 is in shards.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import socket
import struct
import sys
import time

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

from . import carriers, crypto, session, shards
from .files import preflight_output, read_pin, read_regular, write_new

SERVICE = "quantum-leap/echo/v6"
MAGIC = b"QLE6"
PREFIX = 53
HEADER = 101
DIRECT_MAX = 1000 - PREFIX
BUFFER_LIMIT = 80 * 1024 * 1024


class UnconfirmedError(OSError):
    """The peer may have accepted a request for which no receipt was obtained."""


def context_for(service):
    crypto.service_id(service)
    return hashlib.sha256(b"QLE6/application\0" + service.encode("ascii")).digest()


def shard_context(context):
    return hashlib.sha256(b"QLE6/shard\0" + context).digest()


def _prefix(kind, context, op):
    return MAGIC + bytes([kind]) + context + op


def _check_prefix(data, context):
    if len(data) < PREFIX or data[:4] != MAGIC or data[5:37] != context:
        raise ValueError("request application context or envelope mismatch")
    return data[4], bytes(data[37:53])


def _receipt(context, op, data):
    return _prefix(3, context, op) + struct.pack(">Q", len(data)) + hashlib.sha256(data).digest()


def _check_time(end):
    if time.monotonic() >= end:
        raise TimeoutError("session application deadline expired")


def _tick(connection, end):
    _check_time(end)
    return connection.poll(min(end, time.monotonic() + 0.01))


def _drain(connection, end):
    while connection.pending:
        event = _tick(connection, end)
        if event is not None and event.kind == "Closed":
            break


def finish_session(connection, end):
    """Cleanup cannot undo a verified application receipt."""
    try:
        connection.close()
        _drain(connection, end)
        return True
    except (OSError, ValueError, BufferError, RuntimeError):
        return False


def _linger(connection, end):
    # A peer may retry CLOSE if the final ACK was lost. Keep its exact cached
    # reply available briefly; this does not alter application acceptance.
    until = min(end, time.monotonic() + 0.5)
    try:
        while time.monotonic() < until:
            connection.poll(until)
    except (OSError, ValueError, RuntimeError):
        pass


def _report(result):
    from .cli import _write_output
    _write_output(json.dumps(result, sort_keys=True) + "\n", sys.stdout)


def serve(connection, context, basis, end, max_requests=1024):
    """Verify multiple requests on one authenticated connection; return counts."""
    if type(context) is not bytes or len(context) != 32:
        raise ValueError("application context must be exactly 32 immutable bytes")
    if type(max_requests) is not int or not 1 <= max_requests <= 1024:
        raise ValueError("max-requests must be between 1 and 1024")
    _check_time(end)
    buffers = {}
    buffered = 0
    accepted = {}
    logical = 0

    def accept(op, mode, data):
        nonlocal logical
        _check_time(end)
        receipt = _receipt(context, op, data)
        _check_time(end)
        signature = (mode, receipt)
        old = accepted.get(op)
        if old is not None and old != signature:
            raise ValueError("conflicting operation ID")
        if old is None:
            if len(accepted) >= max_requests:
                raise ValueError("request lifetime limit reached")
            accepted[op] = signature
            logical += len(data)
        connection.queue_direct(receipt, session.Priority.INTERACTIVE)

    while True:
        event = _tick(connection, end)
        if event is None:
            continue
        if event.kind == "Closed":
            if buffers:
                raise ValueError("peer closed with incomplete requests")
            break
        if event.kind == "Direct":
            mode, op = _check_prefix(event.data, context)
            if mode != 0:
                raise ValueError("unexpected direct request kind")
            accept(op, mode, event.data[PREFIX:])
        elif event.kind == "StreamOpened":
            if event.stream in buffers or len(buffers) >= 128:
                raise ValueError("invalid request stream")
            buffers[event.stream] = bytearray()
        elif event.kind == "StreamData":
            buf = buffers.get(event.stream)
            if buf is None or event.offset != len(buf):
                raise ValueError("unexpected request stream offset")
            if len(buf) + len(event.data) > HEADER + shards.MAX_PACK or buffered + len(event.data) > BUFFER_LIMIT:
                raise ValueError("request buffering limit reached")
            buf.extend(event.data)
            buffered += len(event.data)
            if len(buf) >= HEADER:
                mode, _ = _check_prefix(buf, context)
                wire_len, logical_len = struct.unpack_from(">QQ", buf, PREFIX)
                if mode not in (1, 2) or wire_len > shards.MAX_PACK or logical_len > shards.MAX_OBJECT:
                    raise ValueError("invalid request stream declaration")
                if mode == 1 and wire_len != logical_len:
                    raise ValueError("raw stream length mismatch")
                if len(buf) > HEADER + wire_len:
                    raise ValueError("request exceeds declared length")
        elif event.kind == "StreamFinished":
            buf = buffers.pop(event.stream, None)
            if buf is None or len(buf) < HEADER:
                raise ValueError("truncated request stream")
            buffered -= len(buf)
            mode, op = _check_prefix(buf, context)
            wire_len, logical_len = struct.unpack_from(">QQ", buf, PREFIX)
            if len(buf) != HEADER + wire_len:
                raise ValueError("truncated request body")
            packed = bytes(buf[HEADER:])
            data = packed if mode == 1 else shards.decode(packed, shard_context(context), basis)
            _check_time(end)
            if mode == 2 and packed[40:56] != op:
                raise ValueError("shard operation ID mismatch")
            if len(data) != logical_len or hashlib.sha256(data).digest() != buf[69:101]:
                raise ValueError("request logical digest mismatch")
            accept(op, mode, data)
            connection.finish_stream(event.stream)
        elif event.kind == "StreamReset":
            removed = buffers.pop(event.stream, None)
            if removed is not None:
                buffered -= len(removed)
    return {"accepted": len(accepted), "logical_bytes": logical}


def request_batch(connection, context, requests, basis, end, *, literal=False, compress=False):
    """Pipeline (mode, bytes) requests on one session; verify every receipt.

    Data is supplied in memory, with no file semantics. Caller-provided IDs or
    durable transactions belong in an application protocol above this example.
    """
    _check_time(end)
    if type(context) is not bytes or len(context) != 32:
        raise ValueError("application context must be exactly 32 immutable bytes")
    if not isinstance(requests, (list, tuple)) or not 1 <= len(requests) <= 1024:
        raise ValueError("request batch must contain between 1 and 1024 requests")
    stream_count = 0
    batch_bound = 0
    for mode, data in requests:
        if mode not in ("direct", "stream", "shard") or type(data) is not bytes or len(data) > shards.MAX_OBJECT:
            raise ValueError("invalid request mode or immutable input bound")
        if mode == "direct" and len(data) > DIRECT_MAX:
            raise ValueError(f"direct request exceeds {DIRECT_MAX} bytes")
        stream_count += mode != "direct"
        batch_bound += len(data) + HEADER + 144 + ((len(data) + 4095) // 4096) * 41
        if stream_count > 128 or batch_bound > BUFFER_LIMIT:
            raise ValueError("request batch stream or aggregate preparation limit reached")
    pending = {}
    streams = []
    encoded_bytes = 0
    started = False
    try:
        for mode, data in requests:
            if type(data) is not bytes or len(data) > shards.MAX_OBJECT:
                raise ValueError("request input must be immutable bytes, at most 64 MiB")
            if mode not in ("direct", "stream", "shard"):
                raise ValueError("unknown communication mode")
            _check_time(end)
            op = os.urandom(16)
            if op in pending:
                raise ValueError("duplicate operation ID from randomness provider")
            pending[op] = _receipt(context, op, data)
            if mode == "direct":
                if len(data) > DIRECT_MAX:
                    raise ValueError(f"direct request exceeds {DIRECT_MAX} bytes")
                connection.queue_direct(_prefix(0, context, op) + data, session.Priority.INTERACTIVE)
                encoded_bytes += len(data)
            else:
                kind = 1 if mode == "stream" else 2
                body = data if mode == "stream" else shards.encode(
                    data, shard_context(context), op, basis, literal=literal, compress=compress)
                header = _prefix(kind, context, op) + struct.pack(">QQ", len(body), len(data)) + hashlib.sha256(data).digest()
                _check_time(end)
                stream = connection.open_stream(session.Priority.NORMAL if mode == "stream" else session.Priority.BULK)
                streams.append([stream, header + body, 0])
                encoded_bytes += len(body)
            started = True
        total = len(pending)
        completed_order = []
        while pending:
            for item in streams:
                stream, body, offset = item
                if offset < len(body):
                    piece = body[offset:offset + 32000]
                    try:
                        connection.write_stream(stream, piece)
                    except (BlockingIOError, BufferError):
                        continue
                    item[2] += len(piece)
                    if item[2] == len(body):
                        connection.finish_stream(stream)
            event = _tick(connection, end)
            if event is None:
                continue
            if event.kind == "Direct":
                mode, op = _check_prefix(event.data, context)
                if mode != 3 or op not in pending or event.data != pending[op]:
                    raise ValueError("unexpected or incorrect application receipt")
                del pending[op]
                completed_order.append(op.hex())
            elif event.kind in ("Closed", "StreamReset"):
                raise OSError("peer closed or reset before every verified receipt")
            elif event.kind != "StreamFinished":
                raise ValueError("unexpected response event")
        return {"verified": total, "encoded_bytes": encoded_bytes, "completion_order": completed_order}
    except (OSError, ValueError, BufferError, RuntimeError) as exc:
        if started:
            raise UnconfirmedError(f"unconfirmed: {exc}; {len(pending)} request(s) still lack verified receipts; "
                                   f"operation IDs {','.join(op.hex() for op in list(pending)[:16])}; "
                                   "no automatic replay was attempted") from exc
        raise


def _carrier(args, host, bind):
    from .cli import open_carrier
    family = carriers.family_for(host)
    carriers.ip_address(host, family)
    raw = args.carrier == "raw-ip"
    if raw != (args.ip_protocol in (253, 254)) or (raw and args.port is not None):
        raise ValueError("raw-ip requires protocol 253/254 and no port; UDP requires no IP protocol")
    if not raw and (args.ip_protocol is not None or args.port is None or not (0 if bind else 1) <= args.port <= 65535):
        raise ValueError("UDP requires a valid port")
    sock = open_carrier(args.carrier, args.ip_protocol, family, suite=args.suite)
    try:
        if bind:
            sock.bind((host, args.port or 0))
        elif args.local_ip is not None:
            carriers.ip_address(args.local_ip, family, wildcard=True)
            sock.bind((args.local_ip, 0))
        return sock
    except BaseException:
        sock.close()
        raise


def _basis(path):
    return None if path is None else read_regular(path, shards.MAX_BASIS)


def _demo(args):
    from .cli import open_carrier
    family = socket.AF_INET6 if args.ipv6 else socket.AF_INET
    host = "::1" if args.ipv6 else "127.0.0.1"
    local = host if args.ipv6 or args.carrier == "udp" else "127.0.0.2"
    left, right = MLDSA65PrivateKey.generate(), MLDSA65PrivateKey.generate()
    context = context_for(SERVICE)
    basis = hashlib.shake_256(b"Quantum Leap V6 public session demo").digest(262144)
    changed = b"new state prefix" + basis
    requests = [("stream", basis), ("shard", changed), ("direct", b"status:ready"),
                ("stream", b"duplex channels\0" * 4096), ("direct", b"ping")]
    with open_carrier(args.carrier, args.ip_protocol, family, suite=args.suite) as rx, open_carrier(args.carrier, args.ip_protocol, family, suite=args.suite) as tx:
        rx.bind((host, 0))
        tx.bind((local, 0))
        end = time.monotonic() + args.timeout
        def server():
            with session.accept(rx, right, left.public_key(), max(0.001, end-time.monotonic()), suite=args.suite) as connection:
                result = serve(connection, context, basis, end)
                _linger(connection, end)
                return result
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(server)
            with session.connect(tx, rx.getsockname(), left, right.public_key(), max(0.001, end-time.monotonic()), suite=args.suite) as connection:
                result = request_batch(connection, context, requests, basis, end, compress=True)
                result["close_confirmed"] = finish_session(connection, end)
                result.update(future.result())
                result["stats"] = connection.stats
                result["modes"] = ["direct", "stream", "shard"]
                return result


def main(argv=None):
    parser = argparse.ArgumentParser(prog="quantum-leap session", description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    demo = commands.add_parser("demo", help="verify multiplexed direct, stream and Shard requests on one connection")
    demo.add_argument("--ipv6", action="store_true")
    serve_cmd = commands.add_parser("serve", help="accept and hash requests; performs no commands or file writes")
    serve_cmd.add_argument("--bind", default="127.0.0.1")
    serve_cmd.add_argument("--max-requests", type=int, default=1024)
    request = commands.add_parser("request", help="verify repeated arbitrary-byte requests over one persistent connection")
    request.add_argument("--host", required=True)
    request.add_argument("--local-ip")
    request.add_argument("--mode", choices=("direct", "stream", "shard"), default="direct")
    source = request.add_mutually_exclusive_group(required=True)
    source.add_argument("--text")
    source.add_argument("--input")
    request.add_argument("--repeat", type=int, default=1)
    request.add_argument("--literal", action="store_true")
    request.add_argument("--compress", action="store_true")
    for cmd in (serve_cmd, request):
        cmd.add_argument("--identity", required=True)
        cmd.add_argument("--peer", required=True)
        cmd.add_argument("--port", type=int)
        cmd.add_argument("--basis")
        cmd.add_argument("--service", default=SERVICE)
    for cmd in (demo, serve_cmd, request):
        cmd.add_argument("--suite", type=int, choices=(1, 2), default=1,
                         help="pinned suite: 1 ML-KEM, 2 X25519+ML-KEM; never falls back")
        cmd.add_argument("--carrier", choices=("udp", "raw-ip"), default="udp")
        cmd.add_argument("--ip-protocol", type=int, choices=(253, 254))
        cmd.add_argument("--timeout", type=float, default=60)
    encode = commands.add_parser("shard-encode", help="encode arbitrary bytes as a deterministic QSH6 pack")
    decode = commands.add_parser("shard-decode", help="verify and decode QSH6 into a new output file")
    for cmd in (encode, decode):
        cmd.add_argument("--input", required=True)
        cmd.add_argument("--output", required=True)
        cmd.add_argument("--basis")
        cmd.add_argument("--context", required=True, help="64 hexadecimal digits")
    encode.add_argument("--operation-id", help="32 hexadecimal digits; random by default")
    encode.add_argument("--literal", action="store_true")
    encode.add_argument("--compress", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.action.startswith("shard-"):
            context = bytes.fromhex(args.context)
            if len(args.context) != 64 or len(context) != 32:
                raise ValueError("context must be exactly 64 hexadecimal digits")
            basis = _basis(args.basis)
            preflight_output(args.output)
            if args.action == "shard-encode":
                op = os.urandom(16) if args.operation_id is None else bytes.fromhex(args.operation_id)
                if args.operation_id is not None and len(args.operation_id) != 32:
                    raise ValueError("operation ID must be exactly 32 hexadecimal digits")
                result = shards.encode(read_regular(args.input, shards.MAX_OBJECT), context, op, basis,
                                       literal=args.literal, compress=args.compress)
            else:
                result = shards.decode(read_regular(args.input, shards.MAX_PACK), context, basis)
            write_new(args.output, result)
            _report({"bytes": len(result), "sha256": hashlib.sha256(result).hexdigest()})
            return 0
        if not 0 < args.timeout <= 86400:
            raise ValueError("timeout must be finite, positive and at most 86400 seconds")
        if args.action == "demo":
            result = _demo(args)
        else:
            context = context_for(args.service)
            basis = _basis(args.basis)
            key = MLDSA65PrivateKey.from_seed_bytes(read_regular(args.identity, 32, secret=True))
            peer = MLDSA65PublicKey.from_public_bytes(read_pin(args.peer))
            crypto.distinct_pins(key, peer)
            end = time.monotonic() + args.timeout
            if args.action == "serve":
                if not 1 <= args.max_requests <= 1024:
                    raise ValueError("max-requests must be between 1 and 1024")
                with _carrier(args, args.bind, True) as sock:
                    address = sock.getsockname()
                    host = f"[{address[0]}]" if ":" in address[0] else address[0]
                    print(f"Listening on {host}:{address[1]}", flush=True)
                    with session.accept(sock, key, peer, max(0.001, end-time.monotonic()), suite=args.suite) as connection:
                        result = serve(connection, context, basis, end, args.max_requests)
                        _linger(connection, end)
                        result["stats"] = connection.stats
            else:
                if not 1 <= args.repeat <= (1024 if args.mode == "direct" else 128):
                    raise ValueError("repeat exceeds the configured request/stream lifetime limit")
                if args.mode != "shard" and (args.basis or args.literal or args.compress):
                    raise ValueError("basis, literal and compression options require Shard mode")
                data = args.text.encode() if args.text is not None else read_regular(args.input, shards.MAX_OBJECT)
                if args.mode == "direct" and len(data) > DIRECT_MAX:
                    raise ValueError(f"direct request exceeds {DIRECT_MAX} bytes")
                with _carrier(args, args.host, False) as sock:
                    with session.connect(sock, (args.host, args.port or 0), key, peer, max(0.001, end-time.monotonic()), suite=args.suite) as connection:
                        result = {"verified": 0, "logical_bytes": len(data) * args.repeat, "encoded_bytes": 0, "mode": args.mode}
                        for _ in range(args.repeat):
                            batch = request_batch(connection, context, [(args.mode, data)], basis, end,
                                                  literal=args.literal, compress=args.compress)
                            result["verified"] += batch["verified"]
                            result["encoded_bytes"] += batch["encoded_bytes"]
                        result["close_confirmed"] = finish_session(connection, end)
                        result["stats"] = connection.stats
        _report(result)
        return 0
    except UnconfirmedError as exc:
        from .cli import _write_output
        _write_output(f"quantum-leap session: {exc}\n", sys.stderr)
        return 3
    except (OSError, ValueError, OverflowError, BufferError, UnsupportedAlgorithm, RuntimeError) as exc:
        from .cli import _write_output
        _write_output(f"quantum-leap session: {exc}\n", sys.stderr)
        return 1
