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

"""Operator commands for pinned hosts, persistent sessions and resumable copies."""
import argparse
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import socket
import sys
import time

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

from . import __version__
from .cli import _ArgumentParser, _write_output
from .files import read_pin, write_new
from .ql_config import Home, validate_alias


def _seconds(raw):
    try:
        value = float(raw)
    except ValueError:
        raise argparse.ArgumentTypeError("expected a duration in seconds") from None
    if not math.isfinite(value) or not 0.1 <= value <= 604800:
        raise argparse.ArgumentTypeError("duration must be between 0.1 and 604800 seconds")
    return value


def _port(raw):
    try:
        value = int(raw)
    except ValueError:
        raise argparse.ArgumentTypeError("expected a UDP port") from None
    if not 0 <= value <= 65535:
        raise argparse.ArgumentTypeError("UDP port must be between 0 and 65535")
    return value


def _size(raw):
    try:
        value = int(raw)
    except ValueError:
        raise argparse.ArgumentTypeError("expected a byte count") from None
    if not 0 <= value <= 2**63 - 1:
        raise argparse.ArgumentTypeError("file size must be between 0 and 9223372036854775807 bytes")
    return value


def _common(parser, *, root=False):
    default = None if root else argparse.SUPPRESS
    parser.add_argument("--home", default=default, help="private QL configuration directory (default QL_HOME or ~/.config/quantum-leap)")
    parser.add_argument("--json", action="store_true", default=False if root else argparse.SUPPRESS,
                        help="machine-readable output")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")


def parser(prog="ql"):
    root = _ArgumentParser(prog=prog, description="Quantum Leap known-host tools: persistent connections and resumable copying")
    _common(root, root=True)
    commands = root.add_subparsers(dest="command", required=True)
    commands.add_parser("firewall", help="run Quantum Leap's packet and session firewall")

    def add(name, help):
        options = {"prog": prog} if prog.lower() == "ql" + name else {}
        command = commands.add_parser(name, help=help, **options)
        _common(command)
        return command

    keygen = add("keygen", "create the local identity, or reuse it without rotation")
    keygen.add_argument("--export-public", metavar="FILE", help="also publish the public pin to a new file")
    trust = add("trust", "manage explicitly pinned remote hosts")
    actions = trust.add_subparsers(dest="action", required=True)
    for name in ("add", "list", "show", "remove"):
        action = actions.add_parser(name)
        _common(action)
        if name != "list":
            action.add_argument("host", help="local host alias")
        if name == "add":
            action.add_argument("--address", required=True, help="literal remote IPv4 or IPv6 address")
            action.add_argument("--port", type=_port, default=49400, help="remote UDP control port (default49400)")
            action.add_argument("--public", required=True, metavar="FILE", help="remote ML-DSA-65 public pin obtained through a trusted channel")
            action.add_argument("--fingerprint", help="expected SHA-256 fingerprint, if independently recorded")
            action.add_argument("--suite", type=int, choices=(1, 2), default=2,
                                help="pin cryptographic suite (default 2: X25519+ML-KEM; 1 is explicit legacy)")
    connect = add("connect", "establish and retain a pinned QLS6 connection")
    connect.add_argument("host")
    connect.add_argument("--timeout", type=_seconds, default=30.0)
    disconnect = add("disconnect", "close live connections while retaining host trust")
    disconnect.add_argument("host", nargs="?")
    disconnect.add_argument("--all", action="store_true", help="disconnect every configured host")
    disconnect.add_argument("--timeout", type=_seconds, default=10.0)
    status = add("status", "show known hosts, listeners and live connections")
    status.add_argument("host", nargs="?")
    status.add_argument("--timeout", type=_seconds, default=2.0, help="local agent query deadline per host")
    ping = add("ping", "measure an authenticated peer round trip")
    ping.add_argument("host")
    ping.add_argument("--timeout", type=_seconds, default=10.0)
    ping.add_argument("--incoming", action="store_true", help="ping through this machine's server-side session")
    serve = add("serve", "serve a pinned peer and an explicit directory")
    serve.add_argument("--peer", required=True, help="trusted client alias")
    serve.add_argument("--bind", default="127.0.0.1", help="local IP address (default loopback; choose LAN/WAN IP explicitly)")
    serve.add_argument("--port", type=_port, default=49400, help="UDP control port; 0 chooses an ephemeral test port")
    serve.add_argument("--data-port", type=_port, default=0, help="UDP bulk port; 0 chooses a per-transfer ephemeral port")
    serve.add_argument("--root", required=True, help="directory this peer may read; remote paths stay beneath it")
    serve.add_argument("--allow-write", action="store_true", help="also allow new files within the export root")
    serve.add_argument("--max-file-size", type=_size, default=1 << 40, help="per-file quota in bytes (default1TiB)")
    serve.add_argument("--timeout", type=_seconds, default=600.0, help="file phase timeout in seconds")
    serve.add_argument("--transfer-timeout", type=_seconds, help="server-side cap for one complete file transfer")
    serve.add_argument("--firewall-policy", help="QL firewall policy for authenticated control-session admission and frames")
    cp = add("cp", "copy local-file host:path or host:path local-file using QL")
    cp.add_argument("source")
    cp.add_argument("destination")
    cp.add_argument("--timeout", type=_seconds, default=600.0, help="per-phase timeout including hashing")
    cp.add_argument("--transfer-timeout", type=_seconds, help="cap the complete transfer including preparation")
    cp.add_argument("--state-dir", help="private checkpoint directory for a pull, on the destination filesystem")
    cp.add_argument("--literal", action="store_true", help="disable shard recipe savings for this copy")
    cp.add_argument("--protocol", choices=("auto", "5", "6", "7"), default="auto",
                    help="auto prefers SRP/4 QLF7; 5/6 select compatibility profiles; 7 requires QLF7")
    cp.add_argument("--no-connect", action="store_true", help="require an already connected local agent")
    add("doctor", "check local provider, identity, permissions and host configuration")
    return root


def _remote(value):
    if "\0" in value:
        raise ValueError("file path contains NUL")
    if value.startswith(("/", "./", "../")) or ":" not in value:
        return None
    alias, path = value.split(":", 1)
    validate_alias(alias)
    if not path:
        raise ValueError("remote path is empty; use host:relative/path")
    return alias, path


def _disconnected(error):
    return getattr(error, "code", None) in ("disconnected", "not_connected", "not-connected", "unavailable", "not_running") or isinstance(error, (FileNotFoundError, ConnectionRefusedError))


def _statuses(home, hosts, timeout):
    from .ql_control import ToolError, require_suite, rpc
    rows = []
    for host in hosts:
        row = {**host.public_dict(), "state": "disconnected", "connections": []}
        for role in ("client", "server"):
            try:
                result = rpc(home, host.alias, "status", timeout=timeout, role=role)
                result = {**result, "role": "outbound" if role == "client" else "inbound"}
                if result.get("connected") is True:
                    try:
                        require_suite(result, host)
                    except ToolError as exc:
                        result.update(state="suite_mismatch", connected=False, error=str(exc))
                if result.get("state") == "connected" and result.get("connected") is not True:
                    result["state"] = "unresponsive"
                row["connections"].append(result)
            except (OSError, ValueError, RuntimeError) as exc:
                if not _disconnected(exc):
                    row["connections"].append({"role": "outbound" if role == "client" else "inbound", "state": "unresponsive", "error": str(exc)})
        states = [entry.get("state") for entry in row["connections"]]
        if "connected" in states:
            row["state"] = "connected"
        elif "suite_mismatch" in states:
            row["state"] = "suite_mismatch"
        elif "listening" in states:
            row["state"] = "listening"
        elif "unresponsive" in states:
            row["state"] = "unresponsive"
        rows.append(row)
    return rows


def _disconnect(home, alias, timeout):
    from .ql_control import rpc
    results = []
    for role in ("client", "server"):
        try:
            result = rpc(home, alias, "disconnect", timeout=timeout, role=role)
            results.append({"role": role, **result})
        except (OSError, ValueError, RuntimeError) as exc:
            if not _disconnected(exc):
                raise
    return {"host": alias, "state": "disconnected", "connections": results, "trust_retained": True}


def _doctor(home):
    import cryptography
    from cryptography.hazmat.backends.openssl.backend import backend
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
    checks = []

    def check(name, function):
        try:
            detail = function()
            checks.append({"name": name, "ok": True, "detail": detail})
        except (OSError, ValueError, TypeError, RuntimeError, UnsupportedAlgorithm) as exc:
            checks.append({"name": name, "ok": False, "detail": str(exc)})

    def provider():
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        key = MLKEM768PrivateKey.generate()
        # Provider self-test uses ephemeral local material, never host identity.
        shared, ciphertext = key.public_key().encapsulate()
        if key.decapsulate(ciphertext) != shared:
            raise RuntimeError("ML-KEM provider self-test failed")
        left, right = X25519PrivateKey.generate(), X25519PrivateKey.generate()
        if left.exchange(right.public_key()) != right.exchange(left.public_key()):
            raise RuntimeError("X25519 provider self-test failed")
        return {"cryptography": cryptography.__version__, "provider": backend.openssl_version_text(),
                "supported_suites": [1, 2]}

    check("platform", lambda: "POSIX local sockets and descriptor-relative files" if os.name == "posix" and hasattr(socket, "AF_UNIX") else (_ for _ in ()).throw(OSError("QL tools require POSIX and Unix sockets")))
    check("provider", provider)
    check("permissions", lambda: "private home and runtime verified" if home.validate() else "invalid")
    check("identity", lambda: {"algorithm": "ML-DSA-65", "fingerprint": hashlib.sha256(home.identity().public_key().public_bytes_raw()).hexdigest()})
    check("trusted_hosts", lambda: {"count": len(home.hosts())})
    check("ipc_paths", lambda: [home.socket_path(host.alias, role) for host in home.hosts() for role in ("client", "server")])
    return {"healthy": all(entry["ok"] for entry in checks), "home": str(home.path), "checks": checks,
            "network_checked": False, "version": __version__}


def _settle_job(home, alias, token, *, cancel=False):
    """Bounded cleanup for our exact job; callers preserve the copy's outcome."""
    from .ql_control import rpc
    until = time.monotonic() + 2
    if cancel:
        reply = rpc(home, alias, "cancel", {"token": token}, timeout=2)
        if reply.get("state") == "complete":
            return
    while time.monotonic() < until:
        reply = rpc(home, alias, "finish", {"token": token}, timeout=max(.01, until - time.monotonic()))
        if reply.get("state") == "complete":
            return
        time.sleep(.02)


def _copy(args, home):
    from . import ql_copy
    from .ql_control import connect_daemon, rpc, select_bulk_profile
    left, right = _remote(args.source), _remote(args.destination)
    if (left is None) == (right is None):
        raise ValueError("QLCP requires exactly one remote endpoint: local-file host:path or host:path local-file")
    direction = "pull" if left else "push"
    alias, path = left or right
    local = args.destination if left else args.source
    overall_end = time.monotonic() + args.transfer_timeout if args.transfer_timeout is not None else None

    def remaining():
        if overall_end is None:
            return None
        value = overall_end - time.monotonic()
        if value <= 0:
            raise TimeoutError("QLCP overall transfer deadline expired")
        return value
    if direction == "push" and args.state_dir:
        raise ValueError("--state-dir applies to local pull destinations; the server manages push checkpoints")
    if direction == "push" and path.endswith("/"):
        path += os.path.basename(local)
    if direction == "pull" and os.path.isdir(local):
        local = str(Path(local) / path.rsplit("/", 1)[-1])
    peer = home.peer(alias)
    key = home.identity()
    public = MLDSA65PublicKey.from_public_bytes(peer.pin)
    if not args.no_connect:
        state = connect_daemon(home, alias, timeout=min(30.0, args.timeout, remaining() or args.timeout))
    else:
        from .ql_control import ToolError
        state = rpc(home, alias, "status", timeout=min(2.0, args.timeout, remaining() or args.timeout))
        if state.get("connected") is not True:
            raise ToolError("not_connected", "--no-connect requires an authenticated responsive connection")
    from .ql_control import require_suite
    require_suite(state, peer)
    profile = select_bulk_profile(state.get("peer_bulk_profiles", ["qlf5"]), args.protocol)
    ready = None
    last_report = 0.0

    def report_metrics(values):
        nonlocal last_report
        now = time.monotonic()
        if ready is None or now - last_report < .5:
            return
        last_report = now
        try:
            wait = min(.2, remaining() or .2)
            rpc(home, alias, "progress", {"token": ready["token"], "metrics": values}, timeout=wait)
        except (OSError, ValueError, RuntimeError, KeyError):
            # Observability must never turn a verified copy into a failed one.
            pass
    try:
        if direction == "push":
            with ql_copy.prepare_push(local, key, public, path, timeout=args.timeout,
                                      transfer_timeout=remaining(), literal=args.literal, profile=profile) as prepared:
                prepared.request["transfer_timeout"] = remaining()
                ready = rpc(home, alias, "prepare", prepared.request, timeout=min(args.timeout, remaining() or args.timeout))
                receipt = ql_copy.run_transfer(direction, local, ready, key, public, peer.address,
                                                source=prepared.source, timeout=args.timeout,
                                                transfer_timeout=remaining(), expected_profile=profile,
                                                metrics=report_metrics, suite=peer.suite)
        else:
            request = {"direction": "pull", "path": path, "literal": args.literal,
                       "timeout": args.timeout, "transfer_timeout": remaining()}
            if profile != "qlf5":
                request["profile"] = profile
            ready = rpc(home, alias, "prepare", request, timeout=min(args.timeout, remaining() or args.timeout))
            receipt = ql_copy.run_transfer(direction, local, ready, key, public, peer.address,
                                            timeout=args.timeout, transfer_timeout=remaining(),
                                            state_dir=args.state_dir, expected_profile=profile,
                                            metrics=report_metrics, suite=peer.suite)
    except BaseException:
        if ready is not None:
            try:
                _settle_job(home, alias, ready["token"], cancel=True)
            except (OSError, ValueError, RuntimeError, KeyError):
                pass
        raise
    # The receipt is authoritative even if a separate control connection failed.
    try:
        _settle_job(home, alias, ready["token"])
    except (OSError, ValueError, RuntimeError):
        pass
    details = ql_copy.receipt_details(receipt)
    return {"host": alias, "direction": direction, "source": args.source, "destination": args.destination,
            "state": "committed", "operation_id": receipt.operation_id.hex(), "bytes": receipt.size,
            "resumed_from": receipt.resumed_from, "encoded_bytes": receipt.encoded_size,
            "sha256": receipt.digest.hex(), "established_suite": peer.suite, **details}


def _execute(args, home):
    if args.command == "keygen":
        result = home.keygen()
        if args.export_public:
            write_new(args.export_public, home.identity().public_key().public_bytes_raw(), 0o644)
            result["exported_public_key"] = os.path.abspath(args.export_public)
        return result
    if args.command == "trust":
        if args.action == "add":
            return home.trust(args.host, args.address, args.port, read_pin(args.public),
                              fingerprint=args.fingerprint, suite=args.suite).public_dict()
        if args.action == "list":
            return {"hosts": [host.public_dict() for host in home.hosts()]}
        if args.action == "show":
            return home.peer(args.host).public_dict()
        _disconnect(home, args.host, 5)
        removed = home.remove(args.host)
        return {"host": removed.alias, "trusted": False, "state": "removed"}
    if args.command == "connect":
        from .ql_control import connect_daemon
        return connect_daemon(home, args.host, timeout=args.timeout)
    if args.command == "disconnect":
        if bool(args.host) == bool(args.all):
            raise ValueError("choose a host or --all")
        hosts = home.hosts() if args.all else [home.peer(args.host)]
        return {"hosts": [_disconnect(home, host.alias, args.timeout) for host in hosts]}
    if args.command == "status":
        if not home.path.exists():
            return {"hosts": [], "state": "uninitialized", "home": str(home.path)}
        hosts = [home.peer(args.host)] if args.host else home.hosts()
        return {"hosts": _statuses(home, hosts, args.timeout), "home": str(home.path)}
    if args.command == "ping":
        from .ql_control import require_suite, rpc
        host = home.peer(args.host)
        role = "server" if args.incoming else "client"
        state = rpc(home, args.host, "status", timeout=args.timeout, role=role)
        require_suite(state, host)
        return rpc(home, args.host, "ping", timeout=args.timeout, role=role)
    if args.command == "serve":
        from .ql_agent import serve
        bind = str(ipaddress.ip_address(args.bind))
        if ("%" in args.bind or ipaddress.ip_address(bind).is_multicast
                or ipaddress.ip_address(bind).is_unspecified):
            raise ValueError("QLServe requires a concrete local unicast IPv4/IPv6 address; wildcard binds are not supported")
        home.validate()
        serve(home, args.peer, bind=bind, port=args.port, root=args.root, allow_write=args.allow_write,
              maximum=args.max_file_size, timeout=args.timeout, transfer_timeout=args.transfer_timeout,
              data_port=args.data_port, firewall_policy=args.firewall_policy)
        return None
    if args.command == "cp":
        return _copy(args, home)
    if args.command == "doctor":
        return _doctor(home)
    raise ValueError("unknown QL tool")


def _human(result, command):
    if command in ("status", "trust") and "hosts" in result:
        rows = result["hosts"]
        if not rows:
            return "No trusted hosts configured. Run qlkeygen, then qltrust add."
        lines = [f"{'HOST':<18} {'STATE':<14} {'ENDPOINT':<30} IDENTITY SHA-256"]
        for row in rows:
            address = row.get("address", "")
            if ":" in address:
                address = f"[{address}]"
            endpoint = f"{address}:{row['port']}" if "port" in row else ""
            lines.append(f"{row.get('alias', row.get('host', '')):<18} {row.get('state', 'trusted'):<14} {endpoint:<30} {row.get('fingerprint', '')}")
            if "suite" in row:
                lines.append(f"  Configured suite: {row['suite']} ({'X25519 + ML-KEM-768' if row['suite'] == 2 else 'ML-KEM-768'})")
            for connection in row.get("connections", []):
                lines.append(f"  {connection.get('role', '')}: {connection.get('state', 'unknown')}" + (f" — {connection['error']}" if connection.get("error") else ""))
                if connection.get("established_suite") is not None:
                    lines.append(f"    Authenticated suite: {connection['established_suite']}")
                profiles = connection.get("peer_bulk_profiles")
                if profiles:
                    lines.append("    Peer copy profiles: " + ", ".join(profiles))
                bulk = connection.get("bulk")
                if isinstance(bulk, dict):
                    label = bulk.get("profile", "qlf5").upper()
                    progress = bulk.get("durable_prefix", bulk.get("offset", 0))
                    lines.append(f"    {label}: {bulk.get('state', 'active')}; durable prefix {progress} bytes")
                    if "verified_shards" in bulk:
                        detail = f"    Verified shards {bulk['verified_shards']}"
                        if bulk.get("profile", "qlf5") == "qlf6":
                            detail += (f"; reassignments {bulk.get('reassigned_shards', 0)}; "
                                       f"recovered lanes {bulk.get('recovered_lanes', 0)}")
                        lines.append(detail)
                stats = connection.get("stats", {})
                rtt = stats.get("srtt_seconds")
                if isinstance(rtt, (int, float)):
                    lines.append(f"    RTT {rtt * 1000:.1f} ms; "
                                 f"fast repairs {stats.get('fast_retransmissions', 0)}; "
                                 f"timeouts {stats.get('timeout_events', 0)}")
        return "\n".join(lines)
    if command == "cp":
        return (f"Committed {result['bytes']} bytes ({result['direction']} {result['host']}). "
                f"Profile {result['profile'].upper()}. Resumed from {result['resumed_from']}.\n"
                f"SHA-256 {result['sha256']}\nOperation {result['operation_id']}" +
                (f"\nReused verified bytes {result['resumed_bytes']}\nMerkle {result['merkle_root']}\nVerified shards {result['verified_shards']}; "
                 + (f"reassignments {result['reassigned_shards']}; recovered lanes {result['recovered_lanes']}"
                    if result['profile'] == 'qlf6' else "progressive SRP/4 verification")
                 if result['profile'] in ('qlf6', 'qlf7') else ""))
    if command == "keygen":
        return (f"{'Created' if result['created'] else 'Reused existing'} ML-DSA-65 identity.\n"
                f"Public pin: {result.get('exported_public_key', result['public_key'])}\nSHA-256 {result['fingerprint']}")
    if command == "doctor":
        return "\n".join(f"{'OK' if item['ok'] else 'FAIL'} {item['name']}: " + (item["detail"] if isinstance(item["detail"], str) else json.dumps(item["detail"], sort_keys=True)) for item in result["checks"])
    return json.dumps(result, sort_keys=True, indent=2)


def main(argv=None, *, prog="ql"):
    actual = sys.argv[1:] if argv is None else list(argv)
    if actual and actual[0] == "firewall":
        from .firewall_cli import main as firewall_main
        return firewall_main(actual[1:])
    args = parser(prog).parse_args(argv)
    try:
        create = args.command == "keygen"
        home = Home(args.home, create=create)
        result = _execute(args, home)
        if result is not None:
            healthy = result.get("healthy", True) if args.command == "doctor" else True
            _write_output((json.dumps({"ok": healthy, **result}, sort_keys=True) if args.json else _human(result, args.command)) + "\n", sys.stdout)
        return 1 if args.command == "doctor" and result is not None and not result["healthy"] else 0
    except KeyboardInterrupt:
        _write_output("QL operation interrupted; unfinished file checkpoints are retained.\n", sys.stderr)
        return 130
    except (OSError, ValueError, TypeError, RuntimeError, UnsupportedAlgorithm) as exc:
        error = {"ok": False, "code": getattr(exc, "code", "error"), "error": str(exc)}
        if hasattr(exc, "outcome"):
            error["outcome"] = exc.outcome
        if hasattr(exc, "operation_id") and exc.operation_id is not None:
            error["operation_id"] = exc.operation_id.hex()
        if hasattr(exc, "offset"):
            error["confirmed_offset"] = exc.offset
        _write_output((json.dumps(error, sort_keys=True) if args.json else f"{prog}: {exc}") + "\n", sys.stderr)
        return 1


def _entry(command):
    return main([command, *sys.argv[1:]], prog=Path(sys.argv[0]).name)


def cp_main():
    return _entry("cp")


def status_main():
    return _entry("status")


def connect_main():
    return _entry("connect")


def disconnect_main():
    return _entry("disconnect")


def keygen_main():
    return _entry("keygen")


def trust_main():
    return _entry("trust")


def serve_main():
    return _entry("serve")


def ping_main():
    return _entry("ping")


def doctor_main():
    return _entry("doctor")


if __name__ == "__main__":
    raise SystemExit(main())
