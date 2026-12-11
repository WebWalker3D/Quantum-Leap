#!/usr/bin/env python3
# SPDX-License-Identifier: CPAL-1.0
"""Exercise QL's real Linux firewall inside disposable network namespaces.

Run from the repository with Python 3.11+, iproute2, util-linux and nftables:
    sudo python tools/firewall_netns_test.py

The outer process NEVER installs hooks or changes interfaces. It re-executes in
a newly created network namespace, then creates a second namespace for a normal
TCP/UDP peer. Missing kernel privileges/features exit 77, not a passing result.
CI must treat every nonzero exit status, including 77, as a failed required gate.
"""
import argparse
import json
import os
from pathlib import Path
import select
import shutil
import socket
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

HOST4, PEER4 = "198.18.0.1", "198.18.0.2"
HOST6, PEER6 = "2001:db8:51::1", "2001:db8:51::2"
TCP_ALLOW, TCP_DENY, UDP_ALLOW, UDP_DENY = 30443, 30444, 30553, 30554


def command(*arguments):
    result = subprocess.run(arguments, text=True, capture_output=True, timeout=10)
    if result.returncode:
        raise OSError(f"{' '.join(arguments[:3])}: {result.stderr.strip()[:1000]}")
    return result.stdout


def write_json(value):
    print(json.dumps(value, sort_keys=True), flush=True)


def read_json(stream, timeout=5):
    if not select.select([stream], [], [], timeout)[0]:
        raise TimeoutError("peer helper did not respond")
    line = stream.readline()
    if not line:
        raise OSError("peer helper exited unexpectedly")
    return json.loads(line)


def configure_interface(name, ipv4, ipv6):
    command("ip", "link", "set", "lo", "up")
    command("ip", "addr", "add", ipv4 + "/30", "dev", name)
    command("ip", "-6", "addr", "add", ipv6 + "/64", "dev", name, "nodad")
    command("ip", "link", "set", name, "up")


def peer_worker(parent_namespace):
    if str(os.stat("/proc/self/ns/net").st_ino) == parent_namespace:
        raise RuntimeError("peer did not enter a fresh network namespace")
    write_json({"ready": True, "pid": os.getpid()})
    for line in sys.stdin:
        request = json.loads(line)
        if request["operation"] == "configure":
            configure_interface("qlfw_peer", PEER4, PEER6)
            write_json({"configured": True})
            continue
        if request["operation"] == "stop":
            return 0
        family = socket.AF_INET6 if request["family"] == 6 else socket.AF_INET
        kind = socket.SOCK_STREAM if request["protocol"] == "tcp" else socket.SOCK_DGRAM
        address = HOST6 if family == socket.AF_INET6 else HOST4
        body = b"Quantum Leap owns this packet verdict"
        with socket.socket(family, kind) as sock:
            sock.settimeout(.7)
            try:
                sock.connect((address, request["port"]))
                sock.sendall(body)
                echoed = sock.recv(len(body) + 1)
                write_json({"connected": True, "echo": echoed == body})
            except OSError as exc:
                write_json({"connected": False, "echo": False, "error": type(exc).__name__})
    return 0


class EchoService:
    def __init__(self, family, protocol, port):
        self.family, self.protocol, self.port = family, protocol, port
        kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
        self.sock = socket.socket(family, kind)
        self.sock.settimeout(.2)
        self.sock.bind((HOST6 if family == socket.AF_INET6 else HOST4, port))
        if kind == socket.SOCK_STREAM:
            self.sock.listen(4)
        self.stop = threading.Event()
        self.received = 0
        self.errors = []
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        while not self.stop.is_set():
            try:
                if self.protocol == "tcp":
                    conn, _ = self.sock.accept()
                    with conn:
                        conn.settimeout(.5)
                        payload = conn.recv(256)
                        self.received += 1
                        conn.sendall(payload)
                else:
                    payload, address = self.sock.recvfrom(256)
                    self.received += 1
                    self.sock.sendto(payload, address)
            except socket.timeout:
                continue
            except OSError as exc:
                if not self.stop.is_set():
                    self.errors.append(str(exc))
                return

    def close(self):
        self.stop.set()
        self.sock.close()
        self.thread.join(1)


def namespace_worker(parent_namespace, nft):
    if str(os.stat("/proc/self/ns/net").st_ino) == parent_namespace:
        raise RuntimeError("refusing to test outside a fresh network namespace")
    from quantum_leap.firewall import Firewall, Policy
    from quantum_leap.firewall_queue import NFQueue, install_hooks, remove_hooks

    # Probe before changing even this disposable namespace. Some execution
    # hosts permit unshare but prohibit NETLINK_NETFILTER sockets entirely.
    probe = NFQueue(Firewall(Policy.from_dict({"version": 1, "default": "drop", "rules": []})))
    try:
        probe.open()
        if [name for _, name in socket.if_nameindex()] != ["lo"]:
            raise RuntimeError("test namespace is not empty; refusing network changes")
    except OSError as exc:
        write_json({"ok": False, "unavailable": "Linux NFQUEUE", "error": str(exc)})
        return 77
    finally:
        probe.close()

    peer = subprocess.Popen(["unshare", "--net", sys.executable, str(Path(__file__).resolve()),
                             "--_peer", str(os.stat("/proc/self/ns/net").st_ino)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, bufsize=1)
    services, queue_thread = [], None
    stop = threading.Event()
    failures = []
    hooked = False
    checks = []
    try:
        peer_info = read_json(peer.stdout)
        command("ip", "link", "add", "qlfw_host", "type", "veth", "peer", "name", "qlfw_peer")
        command("ip", "link", "set", "qlfw_peer", "netns", str(peer_info["pid"]))
        configure_interface("qlfw_host", HOST4, HOST6)
        peer.stdin.write(json.dumps({"operation": "configure"}) + "\n")
        peer.stdin.flush()
        if read_json(peer.stdout) != {"configured": True}:
            raise AssertionError("peer setup failed")

        # Both blocked ports have real bound services, so a timeout cannot be
        # mistaken for proof of filtering an otherwise unreachable endpoint.
        for family in (socket.AF_INET, socket.AF_INET6):
            for protocol, port in (("tcp", TCP_ALLOW), ("tcp", TCP_DENY),
                                   ("udp", UDP_ALLOW), ("udp", UDP_DENY)):
                services.append(EchoService(family, protocol, port))
        policy = Policy.from_dict({"version": 1, "default": "drop", "rules": [
            {"name": "tcp-service", "action": "accept", "protocol": "tcp", "hook": "input",
             "destination_ports": [TCP_ALLOW]},
            {"name": "udp-service", "action": "accept", "protocol": "udp", "hook": "input",
             "destination_ports": [UDP_ALLOW]},
            {"name": "ipv6-neighbor-discovery", "action": "accept", "protocol": "icmpv6",
             "hook": "any", "icmp_types": [135, 136]}
        ]})
        engine = Firewall(policy)
        queue = NFQueue(engine)
        ready = threading.Event()

        def pump():
            try:
                with queue:
                    ready.set()
                    queue.run(stop=stop.is_set)
            except BaseException as exc:
                failures.append(str(exc))
                ready.set()

        queue_thread = threading.Thread(target=pump, daemon=True)
        queue_thread.start()
        if not ready.wait(5) or failures:
            raise RuntimeError("packet queue failed to start: " + repr(failures))
        command(nft, "create", "table", "inet", "qlfw_test_sentinel")
        install_hooks(hooks=("input", "output"), nft=nft)
        hooked = True

        try:
            install_hooks(hooks=("input", "output"), nft=nft)
        except OSError:
            checks.append("existing-table-install-refused")
        else:
            raise AssertionError("install overwrote an existing qlfw table")

        def test_request(family, protocol, port, allowed, label):
            peer.stdin.write(json.dumps({"operation": "send", "family": family,
                                         "protocol": protocol, "port": port}) + "\n")
            peer.stdin.flush()
            result = read_json(peer.stdout)
            if result.get("echo") is not allowed:
                raise AssertionError(f"{label}: {result}; queue errors: {failures}")
            checks.append(label)

        for family in (4, 6):
            test_request(family, "tcp", TCP_ALLOW, True, f"ipv{family}-tcp-accepted-and-replied")
            test_request(family, "udp", UDP_ALLOW, True, f"ipv{family}-udp-accepted-and-replied")
            test_request(family, "tcp", TCP_DENY, False, f"ipv{family}-tcp-default-denied")
            test_request(family, "udp", UDP_DENY, False, f"ipv{family}-udp-default-denied")
        if failures:
            raise AssertionError(f"queue thread failed: {failures}")
        if any(service.received for service in services if service.port in (TCP_DENY, UDP_DENY)):
            raise AssertionError("a forbidden packet reached its listening service")
        if any(service.errors for service in services):
            raise AssertionError("an echo service failed: " + repr([s.errors for s in services]))
        before_stop = sum(service.received for service in services)
        stop.set()
        queue_thread.join(3)
        if queue_thread.is_alive() or failures:
            raise AssertionError("queue did not stop cleanly")
        test_request(4, "tcp", TCP_ALLOW, False, "listener-loss-tcp-fail-closed")
        test_request(4, "udp", UDP_ALLOW, False, "listener-loss-udp-fail-closed")
        if sum(service.received for service in services) != before_stop:
            raise AssertionError("traffic passed after the QL firewall stopped")

        remove_hooks(nft=nft)
        hooked = False
        command(nft, "list", "table", "inet", "qlfw_test_sentinel")
        checks.append("unrelated-table-preserved")
        write_json({"ok": True, "checks": checks, "engine": engine.snapshot(),
                    "adapter": queue.snapshot(), "kernel": os.uname().release,
                    "isolation": "fresh firewall and peer network namespaces"})
        return 0
    finally:
        stop.set()
        if queue_thread is not None:
            queue_thread.join(3)
        for service in services:
            service.close()
        if peer.poll() is None:
            peer.terminate()
        try:
            peer.wait(timeout=3)
        except subprocess.TimeoutExpired:
            peer.kill()
            peer.wait(timeout=3)
        # Even on test failure, any remaining hooks vanish with this namespace.
        # Never move them or run a cleanup command in the caller's namespace.


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nft", default="nft", help="nft executable (default PATH)")
    parser.add_argument("--_worker", help=argparse.SUPPRESS)
    parser.add_argument("--_peer", help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        if args._peer:
            return peer_worker(args._peer)
        if args._worker:
            return namespace_worker(args._worker, args.nft)
        for executable in ("unshare", "ip", args.nft):
            if shutil.which(executable) is None:
                write_json({"ok": False, "unavailable": executable})
                return 77
        arguments = ["unshare"]
        if os.geteuid() != 0:
            arguments.extend(["--user", "--map-root-user"])
        arguments.extend(["--net", sys.executable, str(Path(__file__).resolve()), "--_worker",
                          str(os.stat("/proc/self/ns/net").st_ino), "--nft", args.nft])
        result = subprocess.run(arguments, timeout=60)
        if result.returncode:
            print("QL firewall kernel verification did not pass.", file=sys.stderr)
        return result.returncode
    except (OSError, ValueError, RuntimeError, AssertionError, TimeoutError, subprocess.TimeoutExpired) as exc:
        write_json({"ok": False, "error": str(exc)})
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
