# Quantum Leap v5

**Experimental post-quantum transport with resumable large-file delivery, including
model files. Native IP carriers use neither TCP nor UDP.**

Quantum Leap authenticates both peers with pinned ML-DSA-65 identities, establishes
fresh ML-KEM-768 secrets and encrypts application traffic with AES-256-GCM. Native
Linux mode runs directly over IPv4 or IPv6 using experimental protocol 253/254.
An explicitly selected UDP carrier supports compatible networks. There is no
automatic carrier, version or cryptographic downgrade.

**V5 adds bounded-memory large-file transfer, durable checkpoints and verified
resume across process restarts and Rust/Python implementations.** It carries
[Shard Rush's verified shard-reuse ideas](docs/SHARD_RUSH_INTEGRATION.md) into
8 MiB segments, so large models can benefit from zero, repeat and explicit local
basis references without being loaded into memory as one object.

Wire **QLP5**, software **0.5.1**. Upgrade both endpoints together. This remains
experimental software without an independent external cryptographic/code audit
or production-readiness certification. See the [current contract](docs/PROTOCOL_V5.md),
[security model](SECURITY.md), [V5 fixes](docs/audits/V5_REMEDIATION.md) and
[actual validation](docs/VALIDATION.md).

**Release:** [v0.5.1 downloads](https://github.com/WebWalker3D/Quantum-Leap/releases/tag/v0.5.1)
include an optimized Linux x86-64 executable, Python wheel/source distribution,
third-party notices, source provenance and SHA-256 checksums. See
[installation and release notes](docs/releases/v0.5.1.md) and
[the v0.5.1 validation report](docs/audits/V5_0_5_1.md).
The [0.5.0 validation record](docs/VALIDATION.md) remains separate historical evidence.

V0.5.1 fixes staging-mutation checks, interrupted-publication recovery and Python
CLI cleanup outcomes. The QLP5 wire and checkpoint formats remain unchanged.

Existing routers still route IP packets. Quantum Leap replaces transport and
peer-authentication functions for participating applications; it cannot replace
IP across unchanged routers or force a NAT/firewall to permit an unfamiliar
protocol. Outer addresses, carrier metadata, session IDs, lengths and timing
remain visible. Application bytes are always encrypted and authenticated.

## Large files in V5

| Capability | Implemented behavior |
|---|---|
| Large logical files | 64-bit lengths and offsets, supported through 2^63−1 bytes; configurable receiver quota defaults to 1 TiB |
| Bounded memory | 8 MiB logical segments; hashing reads at most 1 MiB at a time; no whole-file buffer or whole-file shard list |
| Durable resume | An authenticated STATUS verifies the checkpoint's manifest, roles, offset and prefix hash before continuing |
| Cross-language restart | Rust and Python use the same 768-byte checkpoint and wire format |
| Fresh session keys | Each segment/control request establishes a new authenticated session; resume never restores old traffic keys or nonces |
| Safe final publication | Whole-file SHA-256, file sync, no-replace link, output-directory sync and a durable committed checkpoint |
| Slow verification | File requests can wait for a delayed receipt within the phase deadline without exceeding six DATA attempts |
| Explicit failure | Sender reports operation ID, last confirmed offset and `not-sent` or `unconfirmed`; an existing output is never overwritten |

A 1 TiB quota is a configuration limit, not a claim that a 1 TiB file was tested.
[The validation record](docs/VALIDATION.md) distinguishes actual transferred sizes,
synthetic offsets above 4 GiB, restart tests and remaining assurance work.

The existing commands retain their bounds: `send` handles one encoded message of
at most 65 MiB; `send-object` handles one logical object of at most 64 MiB. Use
**`send-file` / `receive-file` for larger files and durable resume**.

## Build and verify

The primary Rust implementation forbids unsafe application code. Dependency
internals and the cryptographic construction require separate assessment.

```bash
git clone https://github.com/WebWalker3D/Quantum-Leap.git
cd Quantum-Leap
cargo build --release --locked
cargo test --locked --all-targets
./target/release/quantum-leap demo
./target/release/quantum-leap demo --ipv6
```

The independent Python reference needs Python 3.11+ and a provider with actual
ML-KEM/ML-DSA support:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests -v
python tools/check_vectors.py
python tools/check_file_vectors.py
python tools/file_interop.py --binary ./target/release/quantum-leap --basis --ipv6
python tools/file_interop.py --binary ./target/release/quantum-leap \
  --size 25165841 --basis --resume-after-segments 1 --switch-languages
python tools/check_distribution.py
```

Public fixtures are test-only keys and data. The installed-distribution check
builds a wheel from the source package, installs it outside the checkout and runs
the shipped tests and independent checkers. Optional fuzz campaigns remain an
explicit workflow-dispatch choice; they are not part of the V5 completion claim.

## Transfer a model file

Create distinct identities and exchange **only public pins** through an
independently authenticated channel. Keep private seeds local and protected.

```bash
mkdir -m 700 .ql-demo
./target/release/quantum-leap keygen --private .ql-demo/alice.key --public .ql-demo/alice.pub
./target/release/quantum-leap keygen --private .ql-demo/bob.key --public .ql-demo/bob.pub
./target/release/quantum-leap fingerprint --public .ql-demo/alice.pub
./target/release/quantum-leap fingerprint --public .ql-demo/bob.pub
```

These loopback examples can run in two terminals. For separate hosts, use the
receiver's reachable concrete address and copy the appropriate public pin to
each host; each host keeps only its own private seed.

Receiver:

```bash
./target/release/quantum-leap receive-file \
  --bind 127.0.0.1 --port 49371 \
  --identity .ql-demo/bob.key --peer .ql-demo/alice.pub \
  --output .ql-demo/received-model.safetensors \
  --state-dir .ql-demo/model-transfer-state \
  --max-file-size 1099511627776
```

Sender:

```bash
./target/release/quantum-leap send-file \
  --host 127.0.0.1 --port 49371 \
  --identity .ql-demo/alice.key --peer .ql-demo/bob.pub \
  --input model.safetensors
```

Replace the executable with `python -m quantum_leap` at either endpoint. For
IPv6 loopback, use `--bind ::1` and `--host ::1`.

**To resume, rerun the same commands** with the same source, optional basis, peer
roles, output path and state directory. The default operation ID is derived from
those roles and the complete file manifest. The receiver and sender revalidate
the durable prefix before continuing. `--operation-id` can supply an explicit
32-hex-digit identifier; full manifest checks still apply. An existing unrelated
output or mismatched checkpoint causes a conflict, even if its name is convenient.

`--timeout` defaults to 600 seconds for each request or local hashing phase. Set
`--transfer-timeout` to cap the whole command, including prehashing. Choose a phase
budget suitable for a full final-file read on the actual disk; an individual
blocking filesystem call cannot be preempted. The receiver must own a private
checkpoint directory on the same filesystem as the final output. Keep that state
for recovery; the protocol does not automatically delete it or unrelated files.

Seeds, source data, staging and output files are **not encrypted at rest** by this
transport. Use appropriate storage protection separately.

## Shard Rush integration

V5 independently implements selected [Shard Rush](https://github.com/WebWalker3D/Shard-Rush)
mechanisms inside Quantum Leap's authenticated sessions:

| Mechanism | Quantum Leap implementation |
|---|---|
| Bounded pipelining | Up to 2048 DATA positions, separate authenticated receiver credit, one aggregate congestion controller and pacer |
| Batching | Two separately encrypted records can share a datagram; repairs reuse their exact ciphertext |
| Verified reuse | 64 KiB RAW, ZERO, same-offset BASIS and earlier REPEAT shards |
| Large-file application | Each 8 MiB segment uses those recipes, with a durable file manifest and verified prefix progress |
| Final integrity | Per-shard, per-segment and whole-file hashes before committed publication |

To transfer a revised model using an explicitly supplied prior version, add
`--basis previous-model.safetensors` at **both** endpoints. The complete basis
size/digest must agree. The peer never selects a receiver pathname or receives a
catalog of private files. Use `--literal` on the sender to disable shard reuse.

The recipes help when the data contains reusable blocks. For an 8 MiB segment,
a literal QLO5 pack is 8,392,944 bytes; a matching-basis segment with one changed
64 KiB shard can encode to 69,872 bytes. Add the 152-byte file header and transport
overhead separately. Fresh, unrepeated model bytes receive no such saving. Fixed
grid reuse also loses effectiveness when insertions shift later block boundaries.

Shard Rush's TCP/TLS lanes, fallback engine and C++ dependencies are not embedded.
Its own benchmarks are not Quantum Leap measurements. Historical V4 fresh-data
results and limitations remain in [PERFORMANCE_V4.md](docs/PERFORMANCE_V4.md).
V5 fixes premature loss recovery under reordering and queued feedback, but no
new WAN-speed or TCP/QUIC-superiority claim is made. [The integration report](docs/SHARD_RUSH_INTEGRATION.md)
explains provenance and content-dependent length leakage.

## Native delivery without TCP or UDP

At both endpoints replace the UDP port option with:

```bash
--carrier raw-ip --ip-protocol 253
```

Protocol 254 is also supported. Native Linux sockets require suitable local
privilege and a path that permits the selected experimental protocol. The sender
can choose an owned source address with `--local-ip`. The program does not alter
router, firewall, interface or kernel configuration. There is no automatic UDP or
TCP fallback when native traffic is blocked.

## Security and remaining scope

Authentication uses ML-DSA-65 pins; key establishment uses ephemeral ML-KEM-768;
records use AES-256-GCM with HKDF/HMAC-SHA384. Directional counters, a 2048-position
replay window and 4096-record epochs enforce bounded record state. Each direction
has a 2^20 fresh-record ceiling and a lifetime 1024 failed-tag budget. Cookies and
admission budgets constrain specific costs; distributed denial of service remains
possible. Full standalone DATA is 472 QLP bytes and a full two-cell bundle is 972.

V5 does not make endpoints unhackable, protect compromised signing seeds, hide
existing SSH/database listeners, implement automatic pin rotation/revocation, or
supply a service-authorization gateway. It does not provide Ethernet transport,
NAT traversal, path migration, multipath, validated PMTU discovery, generic
compression or content-defined delta. POSIX/Linux is the supported filesystem
implementation; Windows durability semantics have not been implemented.

See [SECURITY.md](SECURITY.md) for provider-erasure limitations, trusted local
filesystem assumptions, receipt uncertainty and disclosure guidance, and
[ROADMAP.md](docs/ROADMAP.md) for work that remains outside V5.

## License and attribution

Quantum Leap by **Blaine Bouvier**. Copyright (c) 2026 Blaine Bouvier.
The project remains [CPAL-1.0](LICENSE), with its existing attribution and network-use
terms. [ATTRIBUTION.md](ATTRIBUTION.md) records the existing attribution information;
third-party components retain their own licenses.
