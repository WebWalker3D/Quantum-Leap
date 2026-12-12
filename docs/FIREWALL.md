# Quantum Leap Firewall (QLFW)

**Quantum Leap is the firewall engine.** It parses ordinary IP packets, owns
TCP/UDP connection state, evaluates access policy and returns accept/drop
decisions. Its existing authenticated QLS6 session engine also enforces peer
identity and application-traffic policy. Both inputs use `quantum_leap.firewall`.

This is an initial, experimental Python/Linux implementation included in the
6.2.5 source tree. It is not included in the 6.2.4 or earlier release artifacts.

## Where enforcement happens

```mermaid
flowchart TD
    IP["Ordinary IPv4 / IPv6"] --> Q["Linux packet queue"]
    Q --> F["Quantum Leap firewall engine"]
    N["Native QL session"] --> A["QL verifies peer and decrypts records"]
    A --> F
    F --> P["Permit packet or application frame"]
    F --> D["Drop packet or terminate denied QL session"]
```

The Linux adapter uses the NFQUEUE Netlink interface directly from Python's
standard library. The small nft attachment program routes selected packets to
QL and applies its verdict; it contains no application allow/deny policy or
connection-tracking rules. No libnetfilter_queue extension is needed.

Ordinary traffic remains ordinary TCP/UDP. Native QL traffic gains the existing
suite-2 authentication and encryption. A UDP payload with a QLP5 prefix cannot
claim an authenticated peer identity. The native identity gate executes inside
QL after cryptographic verification.

## What this implementation provides

| Area | Behavior |
|---|---|
| IP filtering | IPv4/IPv6; TCP, UDP, ICMP/ICMPv6; addresses/CIDRs, ports, hook, interface and ICMP type rules |
| Default policy | Drop; unknown fields, duplicate keys and invalid values are rejected |
| TCP state | Observed SYN, SYN/ACK and final ACK with matching initial sequence/acknowledgment values; replies require tracked state |
| UDP state | Return traffic bound to a previously permitted tuple and its hook/interface path |
| Deny precedence | Every matching explicit deny is checked before tracked-state allowances |
| Resource limits | Bounded flows and sessions, monotonic timeouts, aggregate packet-rate budget, QL application-byte and stream limits |
| Native QL | Verified ML-DSA-65 peer fingerprints; suite 2; source-network and connection-direction restrictions; Direct/Stream permissions |
| Reload | A complete validated replacement clears ordinary state and revokes existing native guards |
| Observability | JSON verdicts, bounded reason/rule counters, policy digest, optional dropped-packet metadata |
| Failure behavior | No queue bypass or fail-open; missing daemon and queue overflow do not grant permission |

TCP tracking is not a complete TCP sequence-window implementation. Fragmented
IP, IPv4 options and IPv6 extension headers are rejected in this first version.
Checksums are validated before state changes, with a narrowly scoped transport
checksum exception for kernel-reported checksum offload. Ordinary packets do not
become cryptographically authenticated by passing a rule.

## Install and verify without changing networking

Use the firewall branch, then install the Python implementation:

```bash
git clone --branch feat/quantum-leap-firewall https://github.com/WebWalker3D/Quantum-Leap.git
cd Quantum-Leap
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/qlfw validate --policy examples/firewall/gateway.json
.venv/bin/qlfw demo
```

`QLFirewall`, `ql firewall`, and `python -m quantum_leap firewall` also invoke
these commands. `demo` tests ordinary packet decisions and a real suite-2 QL
loopback session. It never installs packet-delivery hooks. Its ordinary packet
checks call the real parser and policy engine, but do not claim kernel interception.

Linux deployments additionally need `nft` (the `nftables` package), a kernel with
NFQUEUE support, and CAP_NET_ADMIN for packet delivery. Python 3.11+ and QL's
existing cryptography dependency are required. No extra Python dependency is added.

## A packet policy

This example permits forwarded HTTPS connections originating on one LAN. Return
traffic is admitted through QL's state table. Other new traffic is denied.

```json
{
  "version": 1,
  "default": "drop",
  "rules": [
    {
      "name": "lan-https",
      "action": "accept",
      "protocol": "tcp",
      "hook": "forward",
      "source": "192.168.10.0/24",
      "in_interface": "lan0",
      "destination_ports": [443]
    }
  ]
}
```

Rule fields are `name`, `action`, `protocol`, optional `hook`, `source`,
`destination`, `source_ports`, `destination_ports`, `in_interface`,
`out_interface`, and `icmp_types`. `name`, `action`, and `protocol` are required.
Actions are `accept` or `drop`; protocols are `tcp`, `udp`, `icmp`, `icmpv6`, or
`any`. `any` covers the supported decoded transports; unknown IP protocols still
fail closed. Hooks are `input`, `output`, `forward`, or `any`.

Address constraints accept a CIDR or nonempty list of CIDRs, including mixed
IPv4/IPv6 lists. Networks must have their host bits cleared. Port/type constraints
are lists of integers; port ranges and hostname resolution are deliberately not
interpreted. A port constraint requires TCP/UDP; an ICMP-type constraint requires
ICMP/ICMPv6. Interface names are exact names, not patterns.

All matching drop rules take precedence. If none match, an existing valid flow
can pass. A new flow needs a matching accept rule; the first matching accept rule
owns its counters. Only permitted packets refresh state. State includes interface
direction, preventing the same address/port tuple on another path from inheriting
permission. Asymmetric routing therefore requires deliberate deployment design.

There are examples for a [host](../examples/firewall/host.json), a
[gateway](../examples/firewall/gateway.json), and
[native QL](../examples/firewall/native-ql.json). Edit their addresses and
interfaces for the actual network. The host example allows local loopback,
outbound web/DNS/time, and selected ICMP control messages. It does not grant SSH
or DHCP access; add the rules needed for your host before attaching input/output.

## Apply QL's packet engine

First review the exact interception hooks without applying them:

```bash
.venv/bin/qlfw hooks show --queue 4040 --hook forward --interface lan0
```

Start QL and explicitly attach the selected hooks:

```bash
sudo .venv/bin/qlfw run \
  --policy examples/firewall/gateway.json \
  --queue 4040 --hook forward --interface lan0 --install-hooks
```

`forward` is the CLI default, appropriate to a routed gateway. Add explicit
`--hook input --hook output` for traffic to/from the host itself. Select both
directions of a connection: permitting only one queue path does not give QL the
complete TCP handshake needed for state tracking. On a forwarding gateway,
selecting its LAN interface captures packets entering or leaving that interface.

The queue is bound before the hooks are installed. Installation atomically
creates its own `inet qlfw` table and refuses to replace an existing table. It
never flushes the host ruleset. It does not configure IP forwarding, routes, NAT,
DNS, interface addresses or a tunnel; use the network's existing routing.

**Use console access for the first installation on a remote host.** Incorrect
input/output policy can deny your own connection. This command is an actual
firewall deployment, unlike validation, inspection and the demo.

### Stop, restart, reload and remove

Stopping the process leaves its interception hooks installed. With no listener,
selected traffic remains blocked. Restart on the existing hooks **without**
`--install-hooks`:

```bash
sudo .venv/bin/qlfw run --policy examples/firewall/gateway.json --queue 4040
```

Send SIGHUP to the PID reported in the `ready` JSON event to load a replacement
policy. The full file is validated first. An invalid file leaves the current
policy active. A successful reload clears connection state, so TCP connections
must reconnect. SIGHUP applies to `qlfw run`; QLServe's opt-in policy is loaded at
startup and requires a process restart to reload.

To deliberately detach interception:

```bash
sudo .venv/bin/qlfw hooks remove
```

Removal verifies QL's ownership marker and deletes only `inet qlfw`. Other
firewall tables remain. Stopping a daemon is not equivalent to removing its hooks.

## Native Quantum Leap enforcement

Native rules live in the same policy document's `ql` section. Each peer has a
name and lowercase SHA-256 fingerprint of its ML-DSA-65 public pin. The supplied
native example contains a zero fingerprint that must be replaced; it trusts no
real peer out of the box.

```json
"ql": {
  "default": "drop",
  "peers": [{
    "name": "workstation",
    "fingerprint": "REPLACE_WITH_64_LOWERCASE_HEX_DIGITS",
    "directions": ["inbound"],
    "suites": [2],
    "networks": ["192.0.2.10/32"],
    "modes": ["direct", "stream"],
    "max_session_bytes": 16777216,
    "max_streams": 16
  }]
}
```

Use `python -m quantum_leap fingerprint --public peer.pub` to print the pin's
fingerprint. Pin exchange still follows QL's existing trusted provisioning
procedure. Native firewall peers require suite 2 explicitly; suite 1 is not
silently upgraded or accepted.

Applications pass the engine directly to the session API:

```python
from quantum_leap import session
from quantum_leap.firewall import Firewall, Policy

firewall = Firewall(Policy.load("firewall.json"))
with session.accept(sock, local_identity, pinned_peer, suite=2,
                    firewall=firewall) as connection:
    # Normal QLS6 poll / Direct / Stream APIs are guarded before delivery.
    ...
```

`session.connect(..., suite=2, firewall=firewall)` protects outbound sessions too.
The firewall gate receives the fingerprint derived from the verified configured
pin, never a claimed fingerprint from application data. A denied incoming peer
gets no READY. A denied Direct/Stream operation terminates its connection before
the denied data is delivered. ACK/CREDIT/CLOSE continue to serve their transport
purpose; they cannot grant application permission.

Native sends and application-event delivery commit under the same lock as policy
replacement. A completed replacement prevents every later decision boundary;
an action committed before replacement can still be in flight. No engine lock
is held while waiting for a socket read. Limits belong to each engine instance;
separate QL processes do not share a host-wide quota automatically.

`max_session_bytes` charges admitted application bytes across both directions,
including queued outbound bytes, not ciphertext/header overhead. Retransmitted
wire records are not charged again. `max_streams` is the session-lifetime count
of locally and remotely opened streams, not merely concurrent open streams.

QLServe's persistent **control session** can use the policy:

```bash
.venv/bin/ql serve --peer workstation --bind 192.0.2.1 --port 49400 \
  --root ./export --firewall-policy ./firewall.json
```

QLServe bulk file workers use separate associations. This first native gate does
not impose its byte/stream quotas on those workers. Ordinary QL packet rules may
still filter their carrier traffic. Retained V5 APIs and the independent Rust
implementation likewise do not inherit Python native frame gates. Existing
applications must opt into the new session parameter; merely installing this
branch does not retrofit every QL process on the host.

QL over UDP is supported through the ordinary packet adapter. The initial IP
parser rejects raw experimental IP protocols 253/254, so those carriers require
a separate interception scope and are not supported by this adapter's policy.

## Limits and operation

The optional `limits` object accepts:

| Field | Default |
|---|---:|
| `max_flows` | 4096 |
| `tcp_handshake_seconds` | 15 |
| `tcp_idle_seconds` | 300 |
| `tcp_close_seconds` | 15 |
| `udp_idle_seconds` | 30 |
| `packets_per_second` | 20000 |
| `burst_packets` | 40000 |
| `max_sessions` | 128 |

The packet-rate limit is aggregate, not a per-source DDoS defense. The capacity
and timeouts bound engine memory; reaching them denies new work. A flow-table
capacity limit does not evict an existing valid flow to admit an attacker.

`qlfw inspect --policy firewall.json --packet packet.bin --hook forward`
evaluates one raw IP packet, not an Ethernet frame or pcap file. It creates a
fresh engine each invocation, so use the library or demo to exercise a sequence
of stateful packets. `--hex` accepts equivalent hexadecimal bytes.

`--log-drops` emits metadata and reasons without payload content. Verdict and
session counters describe QL's decisions; another firewall chain can still drop
a packet QL permits. Hardware/kernel flow offload that bypasses these hooks must
be disabled for traffic intended to cross this boundary. The implementation is
Python, and no throughput or production-hardening claim is made.

## Reproduce verification

```bash
python -m unittest discover -s tests -p 'test_firewall*.py' -v
python -O -m unittest discover -s tests -p 'test_firewall*.py' -v
python -m quantum_leap firewall demo
sudo "$(command -v python)" tools/firewall_netns_test.py
```

The last command always creates isolated network namespaces and veth interfaces.
It runs real IPv4/IPv6 TCP/UDP services, checks permitted traffic and denied ports,
checks fail-closed daemon loss, and preserves an unrelated table. It never
attaches hooks to the caller's network namespace. Exit 77 means the environment
does not support the required kernel facilities; it is not a successful kernel
test. The dedicated Linux CI job treats that result as a failure.

Primary interface references:
[Linux NFQUEUE UAPI](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/uapi/linux/netfilter/nfnetlink_queue.h),
[Netfilter queue documentation](https://www.netfilter.org/projects/libnetfilter_queue/doxygen/html/),
[nft queue statements](https://netfilter.org/projects/nftables/manpage.html), and
[atomic nft transactions](https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement).
