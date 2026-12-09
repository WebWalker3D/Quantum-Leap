# Quantum Leap v3

**An experimental post-quantum message transport that can run directly over IPv4, without TCP or UDP.**

Quantum Leap gives participating applications mutually authenticated identities,
encrypted messages, automatic traffic-key updates and authenticated delivery
receipts. Native Linux mode uses IP protocol 253 or 254. An explicit UDP mode
supports paths that permit UDP. Neither mode requires changes to router firmware;
the selected traffic must still be allowed by the network's NAT/firewall policy.

**Current profile: wire version 3 (`QLP3`), software 0.3.0, Rust with an independent
Python reference implementation.** This is experimental software and a new,
internally reviewed cryptographic composition. It has not had an independent
external security audit. Standardized primitives do not establish the security
of the complete protocol.

IP remains the routing layer on the existing Internet. Quantum Leap replaces
transport and authentication functions for integrated applications. Applications
exchange complete bounded messages; the network still carries packets. The
outer IP header, carrier metadata, QLP3 header, sizes and timing remain visible.
Every application byte is encrypted and authenticated.

## What changed in v3

The [V2 audit and disposition report](docs/audits/V3_REMEDIATION.md) connects each
finding to its fix, validation and remaining limits. V3 adds:

- **Bounded windowed delivery.** Up to 16 chunk positions can be in flight, with
  authenticated selective ACKs, RTT estimation, paced sends, timeout backoff and
  a conservative congestion response. A hole cannot make the window drift.
- **Reordering across key rotation.** A 64-record anti-replay bitmap and temporary
  previous-epoch AES material accept legitimate delayed records once. Failed
  authentication cannot advance replay state or evict a needed key.
- **Application service binding.** `--service` is authenticated in the handshake.
  Different applications sharing identity keys must configure different labels.
- **Bounded initiator proof work.** Sixteen completed server-proof checks cover
  the entire send operation, including fresh pre-DATA attempts. Repeated rejected
  proof bytes do not invoke verification again.
- **Honest application outcomes.** Python callbacks must be synchronous and return
  exactly `None`; deferred work cannot earn a receipt. Typed send errors and CLI
  exit codes distinguish no DATA dispatch from delivery left unconfirmed.
- **Safer local APIs and files.** Rust transfers borrow carriers exclusively;
  Python leases restore socket timeout/mode. Public pin files require trusted
  ownership and no group/other write access. Raw CLI path spelling is preserved.
- **Installed-package and failure interoperation tests.** The source distribution
  includes its verification fixtures. Tests import the built wheel from outside
  the checkout, and both implementations face controlled loss, reordering,
  tampering, wrong pins/service labels and failed application publication.

All V3 domains and wire identifiers are separate from earlier versions. There is
no version, cipher or carrier fallback. Tests and internal review address concrete
cases; they cannot establish that every vulnerability has been found.

## Implemented profile

| Area | QLP3 behavior |
|---|---|
| Identity | Explicitly pinned, distinct ML-DSA-65 public keys and an authenticated service label |
| Key establishment | Fresh ephemeral ML-KEM-768 per handshake attempt |
| Record protection | AES-256-GCM, 128-bit tags, HKDF/HMAC-SHA384 |
| Native carrier | Linux raw IPv4 protocol 253 or 254; no TCP/UDP header |
| Compatibility carrier | Explicit UDP/IPv4; default for unprivileged examples |
| Message | One binary message/file, up to 8 MiB, per session |
| Reliability | 16-position selective-ACK window; adaptive RTO; pacing/congestion response; six transmissions per chunk |
| Key schedule | Separate roots; 1024-record epochs; global counters and a 64-position replay window |
| Admission | Cookie, bounded contexts, work budgets and absolute deadlines |
| Completion | Receipt after callback acceptance; bounded receipt linger |
| CLI files | Regular-file inputs, protected seeds/pins, atomic no-replace outputs |
| Tools | `keygen`, `export-public`, `send`, `receive`, `demo` |

The byte-exact [QLP3 specification](docs/PROTOCOL_V3.md) is the source of truth.
The [validation record](docs/VALIDATION.md) distinguishes completed checks from
outstanding evidence. Historical [v1 wire rules](docs/archive/PROTOCOL_V1.md) and
[v1 validation](docs/archive/VALIDATION_V1.md) are retained for comparison.

Library callers must give each whole-transfer call exclusive access to its
socket/descriptor until it returns. Rust requires a mutable carrier borrow; Python
rejects overlap on the same carrier object and restores its timeout. Neither can
prevent independent readers through descriptor aliases. Use separate carriers
for concurrent operations. Python acceptance callbacks must return exactly `None`.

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
python tools/fault_matrix.py
python tools/check_distribution.py
```

The independent fixture checker verifies fixed public test keys/signatures,
KEM agreement, transcript hashes, client AUTH and the first three traffic epochs.
The live interoperation tool transfers 1,310,976 bytes in each direction across
key rotation by default; `--size 8388608 --timeout 120` exercises the maximum.
The fault matrix uses a loopback UDP relay. For a lossless latency run, set
`--case latency --latency-bytes 8800 --latency-rtt-ms 300 --latency-timeout 30`.
The relay counts each original and repeated DATA transmission, excluding CLOSE.
Its flight estimate subtracts the largest forwarded ACK sequence from the number
of distinct DATA chunks seen. The sender's earliest outstanding position and its
consumption of forwarded ACKs are private to the sender.

The distribution checker uses setuptools and wheel. It compares the sdist test
inventory and contents with the repository and runs those tests from a separate
working directory against the installed project wheel. Dependencies come from
the existing Python environment, including any supplied dependency directory on
`PYTHONPATH`. The wheel installation uses pip with `--no-index --no-deps`.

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
  --output .ql-demo/received.bin --service example/files --timeout 30
```

Then send from another terminal:

```bash
./target/debug/quantum-leap send \
  --host 127.0.0.1 --port 49371 \
  --identity .ql-demo/alice.key --peer .ql-demo/bob.pub \
  --input .ql-demo/input.bin --service example/files --timeout 30
```

```bash
python -c "from pathlib import Path; print(Path('.ql-demo/input.bin').read_bytes() == Path('.ql-demo/received.bin').read_bytes())"
```

Replace the Rust executable with `python -m quantum_leap` for the same reference
commands. Both implementations share seed, public-pin and wire formats. Existing
output/key files are never overwritten; choose new paths when repeating a run.
Listeners default to loopback and reject `0.0.0.0`. The default overall timeout is
600 seconds. The example uses a shorter local timeout. Service names must match
exactly; the default is `quantum-leap/file/v3`. Labels contain 1–64 ASCII characters
and match `[a-z0-9][a-z0-9._/-]{0,63}` without normalization. The service identifier
is visible public metadata, not a secret or a full authorization policy.

On separate machines each endpoint generates and keeps its own seed. Exchange
only public pins, and authenticate their provenance through an independent
trusted channel. An unverified key file does not establish who a peer is. Seeds
are not encrypted at rest; private inputs must have no group/other permissions.
Input symlinks and special files are rejected. Seeds and public pins must be
owned by the effective UID or root; pins may be readable by others but not writable
by group/other users. Root-run commands require root-owned keys and appropriate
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
They are shared experimental values, not a Quantum Leap allocation. The QLP3
magic rejects unrelated payloads without granting exclusive use. See
[RFC 4727](https://www.rfc-editor.org/rfc/rfc4727.html).

Ordinary IP routing can carry an unfamiliar next-layer protocol without a new
router implementation. Firewalls, NAT gateways and providers can still block
it. Native mode cannot promise reachability across every existing Internet
connection. UDP mode also needs a reachable allowed path. There is no automatic
NAT traversal, relay or TCP fallback. The path must carry the selected mode's
1200-byte QLP3 payload; automatic path-MTU discovery is not implemented.

## What acceptance means

A sender success means the pinned peer returned a valid receipt for this message
after its callback accepted it. The CLI callback fsyncs complete file contents
and atomically publishes a new destination before that receipt is sent. File
publication does not promise directory-entry durability after power failure.

The send API reports `not-sent` or `unconfirmed` on operational failure. The
conservative uncertainty boundary is entry to a carrier operation that can write
DATA; a failure inside that operation may occur before the actual syscall. A
verified receipt is the only successful sender result. CLI exit codes are:

| Code | Meaning |
|---|---|
| 0 | Successful command; send received a verified acceptance receipt |
| 1 | Local/pre-DATA send error or receive failure |
| 2 | Invalid command-line options or values, including incompatible carrier options, addresses, ports, timeouts and service labels |
| 3 | Send delivery unconfirmed; reconcile before retrying effects |

A sender timeout or error after attempting DATA can leave delivery unconfirmed;
the receiver may have committed while the receipt was lost. The sender never
automatically starts a fresh session after DATA. Duplicate suppression is scoped
to the live session. Applications must reconcile uncertain outcomes or use their
own atomic transaction/deduplication system before retrying side effects.

## Limits that remain

- The 16-position window and 1100-byte chunks cap outstanding data near 17.6 KiB.
  This is a conservative experimental controller, not a demonstrated TCP/QUIC
  fairness or performance advantage. There is no multiplexing. The 4-second RTO
  cap, 32-second progress deadline and overall timeout bound outage tolerance.
- One configured peer and one message per receive invocation. A service label
  selects the intended context; the pinned peer is authorized for this callback.
  There is no general gateway or operation-level access policy.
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

- [V3 audit findings and dispositions](docs/audits/V3_REMEDIATION.md)
- [V3 dependency and provider snapshot](docs/audits/V3_DEPENDENCIES.md)
- [V3 implementation review record](docs/audits/V3_FINAL_REVIEW.md)
- [Historical V2 audit](docs/audits/V2_REMEDIATION.md)
- [Historical QLP2 contract](docs/PROTOCOL_V2.md)
- [Exact QLP3 wire specification](docs/PROTOCOL_V3.md)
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
