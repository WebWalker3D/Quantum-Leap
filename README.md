# Quantum Leap v2

**An experimental post-quantum message transport that can run directly over IPv4, without TCP or UDP.**

Quantum Leap gives participating applications mutually authenticated identities,
encrypted messages, automatic traffic-key updates and authenticated delivery
receipts. Native Linux mode uses IP protocol 253 or 254. An explicit UDP mode
supports paths that permit UDP. Neither mode requires changes to router firmware;
the selected traffic must still be allowed by the network's NAT/firewall policy.

**Current profile: wire version 2 (`QLP2`), software 0.2.0, Rust with an independent
Python reference implementation.** This is experimental software and a new,
internally reviewed cryptographic composition. It has not had an independent
external security audit. Standardized primitives do not establish the security
of the complete protocol.

IP remains the routing layer on the existing Internet. Quantum Leap replaces
transport and authentication functions for integrated applications. Applications
exchange complete bounded messages; the network still carries packets. The
outer IP header, carrier metadata, QLP2 header, sizes and timing remain visible.
Every application byte is encrypted and authenticated.

## What changed in v2

The [v1 audit and disposition report](docs/audits/V2_REMEDIATION.md) records the
findings, their reachability and the changes they require. The most consequential
changes are:

- **Server authentication before client identity disclosure.** An unsigned fresh
  KEM offer carries no stable client pin hash. The client verifies its pinned
  server before sending its own signature inside an encrypted AUTH flight.
- **Single-use cryptographic state.** Pending handshake owners activate once;
  retries reuse cached ciphertext. Internal Python state rejects ordinary
  copying, serialization, use after fork and use from another thread.
- **Bounded concurrent admission.** Sixteen pre-DATA contexts, two per source IP,
  hard expirations, and separate global/per-IP budgets for replies, server key
  exchange/signing and client-signature verification replace the sole v1 slot.
- **Separate update roots and record keys.** Traffic keys rotate every 1024 fresh
  records. A lifetime failed-tag budget closes the session after 1024 failed
  record verifications; successful packets do not reset it.
- **Explicit commit semantics.** A final receipt is prepared before application
  acceptance and transmitted afterward. Later cleanup errors preserve the known
  outcome. Output files appear complete through atomic no-replace publication.
- **A fresh incompatible wire version.** Carrier selection is authenticated;
  v1, mixed carriers and weaker suites are rejected without fallback.

These changes address specific weaknesses. They do not make endpoints
unhackable, guarantee availability under DDoS, or establish superiority over
mature encrypted transports. See [the threat model](SECURITY.md).

## Implemented profile

| Area | QLP2 behavior |
|---|---|
| Identity | Explicitly pinned, distinct ML-DSA-65 public keys |
| Key establishment | Fresh ephemeral ML-KEM-768 per handshake attempt |
| Record protection | AES-256-GCM, 128-bit tags, HKDF/HMAC-SHA384 |
| Native carrier | Linux raw IPv4 protocol 253 or 254; no TCP/UDP header |
| Compatibility carrier | Explicit UDP/IPv4; default for unprivileged examples |
| Message | One binary message/file, up to 8 MiB, per session |
| Reliability | Paced stop-and-wait; six cached transmissions per flight |
| Key schedule | Separate directional roots; 1024-record epochs; monotonic counters |
| Admission | Cookie, bounded contexts, work budgets and absolute deadlines |
| Completion | Receipt after callback acceptance; bounded receipt linger |
| CLI files | Regular-file inputs, restricted seeds, atomic no-replace outputs |
| Tools | `keygen`, `export-public`, `send`, `receive`, `demo` |

The byte-exact [QLP2 specification](docs/PROTOCOL_V2.md) is the source of truth.
The [validation record](docs/VALIDATION.md) distinguishes completed checks from
outstanding evidence. Historical [v1 wire rules](docs/archive/PROTOCOL_V1.md) and
[v1 validation](docs/archive/VALIDATION_V1.md) are retained for comparison.

Library callers must give each whole-transfer call exclusive access to its
socket/descriptor until it returns. Do not run another reader or transfer on the
same underlying descriptor; use separate carriers for concurrent operations.

## Build and run

The primary application uses Rust and forbids unsafe application code. The
repository pins the tested Rust toolchain in `rust-toolchain.toml`; Cargo locks
the dependency graph. This does not certify dependency internals.

```bash
git clone https://github.com/WebWalker3D/Quantum-Leap.git
cd Quantum-Leap
cargo build --locked
cargo test --locked --all-targets
./target/debug/quantum-leap demo
```

The Python reference requires Python 3.11 or newer and a provider implementing
ML-KEM and ML-DSA. Its dependency range is `cryptography>=51.0.1,<52.0.0`. Missing
provider support is an error; there is no RSA or mock-cryptography substitution.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests -v
python tools/check_vectors.py
python -m quantum_leap demo
python tools/interop.py
```

The independent fixture checker verifies fixed public test keys/signatures,
KEM agreement, transcript hashes, client AUTH and the first three traffic epochs.
The live interoperation tool transfers 1,310,976 bytes in each direction across
key rotation. These are correctness checks, not WAN benchmarks.

## Two processes

Create distinct local identities in a directory controlled by your account:

```bash
mkdir -p .ql-demo
./target/debug/quantum-leap keygen --private .ql-demo/alice.key --public .ql-demo/alice.pub
./target/debug/quantum-leap keygen --private .ql-demo/bob.key --public .ql-demo/bob.pub
python -c "from pathlib import Path; Path('.ql-demo/input.bin').write_bytes(b'Hello through Quantum Leap! ' * 2000)"
```

Start a receiver, using a concrete local address:

```bash
./target/debug/quantum-leap receive \
  --bind 127.0.0.1 --port 49371 \
  --identity .ql-demo/bob.key --peer .ql-demo/alice.pub \
  --output .ql-demo/received.bin --timeout 30
```

Then send from another terminal:

```bash
./target/debug/quantum-leap send \
  --host 127.0.0.1 --port 49371 \
  --identity .ql-demo/alice.key --peer .ql-demo/bob.pub \
  --input .ql-demo/input.bin --timeout 30
```

```bash
python -c "from pathlib import Path; print(Path('.ql-demo/input.bin').read_bytes() == Path('.ql-demo/received.bin').read_bytes())"
```

Replace the Rust executable with `python -m quantum_leap` for the same reference
commands. Both implementations share seed, public-pin and wire formats. Existing
output/key files are never overwritten; choose new paths when repeating a run.
Listeners default to loopback and reject `0.0.0.0`. The default overall timeout is
600 seconds because stop-and-wait maximum-size transfers can take minutes over
higher-latency paths; the example explicitly uses a shorter local timeout.

On separate machines each endpoint generates and keeps its own seed. Exchange
only public pins, and authenticate their provenance through an independent
trusted channel. An unverified key file does not establish who a peer is. Seeds
are not encrypted at rest; private inputs must have no group/other permissions.
Input symlinks and special files are rejected. Seeds must be owned by the
effective UID or root; root-run commands require root-owned seeds and appropriate
root-owned output parents. CLI publication guarantees apply to trusted local
Linux/POSIX filesystems with unambiguous atomic hard-link semantics, not NFS or
other uncertain remote-filesystem outcomes. Path ancestors and same-user/root
access remain trusted.

If key generation published its seed but failed to publish the public file,
it preserves the seed and reports a partial pair. Recover the pin with:

```bash
./target/debug/quantum-leap export-public \
  --identity .ql-demo/alice.key --public .ql-demo/alice-recovered.pub
```

## Native delivery without TCP or UDP

Native mode is an explicit Linux raw-socket profile requiring `CAP_NET_RAW` or
equivalent local privileges. On a controlled host with those privileges:

```bash
./target/debug/quantum-leap demo --carrier raw-ip --ip-protocol 253
./target/debug/quantum-leap demo --carrier raw-ip --ip-protocol 254
python tools/interop.py --ip-protocol 253
python tools/interop.py --ip-protocol 254
```

For separate endpoint commands, add `--carrier raw-ip --ip-protocol 253` to both
sides and omit `--port`. Use `--local-ip` to select the sender's local address.
Native loopback examples bind client `127.0.0.2` and server `127.0.0.1` to keep
the local source/destination distinct. Both sides must choose the same carrier
and experimental number; the handshake binds that choice. No failed native
attempt automatically switches to UDP.

[IANA reserves 253 and 254 for experimentation and testing](https://www.iana.org/assignments/protocol-numbers).
They are shared experimental values, not a Quantum Leap allocation. The QLP2
magic rejects unrelated payloads without granting exclusive use. See
[RFC 4727](https://www.rfc-editor.org/rfc/rfc4727.html).

Ordinary IP routing can carry an unfamiliar next-layer protocol without a new
router implementation. Firewalls, NAT gateways and providers can still block
it. Native mode cannot promise reachability across every existing Internet
connection. UDP mode also needs a reachable allowed path. There is no automatic
NAT traversal, relay or TCP fallback. The path must carry the selected mode's
1200-byte QLP2 payload; automatic path-MTU discovery is not implemented.

## What acceptance means

A sender success means the pinned peer returned a valid receipt for this message
after its callback accepted it. The CLI callback fsyncs complete file contents
and atomically publishes a new destination before that receipt is sent. File
publication does not promise directory-entry durability after power failure.

A sender timeout or error after attempting DATA can leave delivery unconfirmed;
the receiver may have committed while the receipt was lost. The sender never
automatically starts a fresh session after DATA. Duplicate suppression is scoped
to the live session. Applications must reconcile uncertain outcomes or use their
own atomic transaction/deduplication system before retrying side effects.

## Limits that remain

- One outstanding chunk limits throughput to roughly one 1100-byte fragment per
  round trip. No congestion-controlled window, multiplexing or performance
  advantage over TCP/QUIC is claimed.
- One configured peer and one message per receive invocation. Key pinning is
  authorization for this callback, not a general service-access policy.
- No IPv6, 0-RTT, resumption, migration, multipath, FEC, raw Ethernet, durable
  cross-session exactly-once processing, automatic revocation or trust bootstrap.
- Encrypted client authentication is not traffic anonymity. Addresses, timing,
  sizes, server identity and a known one-client policy can identify participants.
- Traffic-root compromise exposes later epochs. Rotation alone cannot heal a
  compromised process. Ephemeral forward secrecy depends on erasure, which
  Python cannot guarantee and Rust cannot promise for every backend/compiler copy.
- Resource controls do not preserve a saturated link or stop a distributed
  reachable attacker from consuming admission capacity.
- Independent construction/code audit, sustained fuzzing, realistic network
  trials and platform/secret-lifecycle assessment remain necessary.

## Documentation

- [V2 audit findings and dispositions](docs/audits/V2_REMEDIATION.md)
- [Exact QLP2 wire specification](docs/PROTOCOL_V2.md)
- [Design decisions](docs/DESIGN.md)
- [Security model](SECURITY.md)
- [Security acceptance requirements](docs/SECURITY_REQUIREMENTS.md)
- [Validation evidence](docs/VALIDATION.md)
- [Roadmap](docs/ROADMAP.md)

The primitives are specified in [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), with KEM guidance in
[SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final) and HKDF in
[RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html). This is post-quantum
cryptography on ordinary computers, not quantum key distribution or a quantum
communications channel.

## License

Quantum Leap is licensed under the [Common Public Attribution License Version 1.0 (CPAL-1.0)](LICENSE).

Copyright (c) 2026 Blaine Bouvier. Attribution information is specified in
Exhibit B of the license. Third-party components remain subject to their own
licenses.
