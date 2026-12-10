# Quantum Leap 6.2.0

**Post-quantum connected-host tools, persistent sessions, Shard reuse and resumable
large-file delivery. Experimental software.**

6.2.0 adds **SRP/3-inspired adaptive grants, verified shard recovery and Merkle
commitments** to QLCP through the explicit QLF6 file profile. Four logical lanes
share one QLS6 congestion controller. Rust and Python implement the profile
independently, while QLF5 remains available for existing scripts and peers.

**QLCP, QLStatus, QLConnect and QLDisconnect**, plus QLServe, QLKeygen, QLTrust,
QLPing and QLDoctor, retain the connected-host workflow introduced in 6.1.0.
Install the Python package for these tools; the independent Rust transport CLI
also exposes the new large-file profile.

Start with the [two-machine tools guide](docs/TOOLS_6_2.md). The
[QLHttp protocol draft](docs/QLHTTP_DRAFT.md) is reserved for implementation in
**6.2.1**; the planned 6.1.1 is skipped and no HTTP runtime is included in this release. The
[ecosystem roadmap](docs/ECOSYSTEM_ROADMAP.md) distinguishes delivered commands
from future tool concepts and explains why each would be useful.

V6 extends Quantum Leap from bounded transfers into an application communication
transport. Authenticate once, exchange small Direct messages, keep independent
bidirectional Streams open, and encode repeated or revised application data with
Shard Rush-inspired content reuse. The Rust and Python APIs work on bytes; no
file transfer is required.

Quantum Leap authenticates both peers with pinned ML-DSA-65 identities, establishes
fresh ML-KEM-768 secrets and encrypts traffic with AES-256-GCM. Native Linux mode
runs directly over IPv4 or IPv6 using experimental protocol 253/254. Explicit UDP
supports compatible networks. No carrier, version or cryptographic downgrade is
automatic.

| V6 capability | Implemented behavior |
|---|---|
| Direct | Reliable messages up to 1000 bytes, independent of stream ordering |
| Stream | Persistent bidirectional streams with offsets, half-close, reset and independent flow credit |
| Shard | In-memory QSH6 packs, content-defined reuse across shifted data, RAW/ZERO/BASIS/REPEAT and optional bounded RLE1 |
| Scheduling | Interactive/normal/bulk priorities; one aggregate congestion controller and pacer per connection; bounded evidence-based fast recovery |
| Reliable control | Credit and lifecycle frames survive loss; ACKs use separate derived protection state |
| Ownership and limits | Single-owner pump, bounded queues/streams/replay state and fail-closed record budgets |
| Large files | QLF6 receiver grants, four logical lanes, 64 KiB verified shards in 8 MiB windows, SHA-256 plus Merkle commitment; preserved legacy QLF5 |

The V6 transport introduced in software **0.6.0** adds the explicit **QLS6** session service and **QSH6** codec over
the existing **QLP5** handshake/envelope. The V5 message, object, file and checkpoint
formats remain compatible. Both peers need V6 for persistent-session communication.
This remains experimental software without an independent external audit.

Start with the [V6 application guide](docs/COMMUNICATION_V6.md),
[session contract](docs/SESSION_V6.md), [Shard format](docs/SHARD_V6.md),
[Shard Rush integration](docs/SHARD_RUSH_INTEGRATION.md),
[security model](SECURITY.md) and [6.2.0 validation](docs/audits/V6_2_VALIDATION.md).
[6.2.0 release notes](docs/releases/v6.2.0.md) describe the SRP/3 adaptation;
[6.1.0 release notes](docs/releases/v6.1.0.md) describe the tools foundation;
[0.6.0 release notes](docs/releases/v0.6.0.md) describe the preceding transport work.
The existing [0.5.1 release](https://github.com/WebWalker3D/Quantum-Leap/releases/tag/v0.5.1)
and its [validation record](docs/audits/V5_0_5_1.md) remain historical artifacts;
they do not contain V6 communication.

## Use the connected-host tools

After exchanging public identity pins and starting `QLServe` on the receiving
machine as described in the [setup guide](docs/TOOLS_6_2.md):

```bash
python -m pip install .
QLConnect bob
QLStatus
QLPing bob
QLCP model.gguf bob:model.gguf
QLCP bob:model.gguf downloaded-model.gguf
# Require the new profile, or explicitly select legacy compatibility:
QLCP another-model.gguf bob:another-model.gguf --protocol 6
QLCP legacy-file.bin bob:legacy-file.bin --protocol 5
QLDisconnect bob
```

Lowercase commands (`qlcp`, `qlstatus`, and so on) and `ql <verb>` are equivalent.
QLCP requires one local and one named remote endpoint. It authenticates the file
manifest over persistent QLS6 control and uses a separate authenticated data
association. Default `--protocol auto` prefers QLF6 only when the authenticated
peer offers it; old peers remain on QLF5. A started operation never silently
changes profile after failure. Tool listeners support POSIX and UDP over IPv4/IPv6,
with an explicit pinned peer and export directory per listener.

QLF6 adapts the mechanisms in
[Shard Rush 0.4.0/SRP/3](https://github.com/WebWalker3D/Shard-Rush/releases/tag/v0.4.0),
retaining QL authentication and transport. It does not embed Shard Rush's C++
TCP/TLS engine or inherit its benchmark results. See the
[QLF6 contract](docs/FILE_V6.md) and
[mechanism mapping](docs/SHARD_RUSH_INTEGRATION.md).

## Try persistent communication APIs

```bash
cargo build --locked
./target/debug/quantum-leap session demo
./target/debug/quantum-leap session demo --ipv6
# Independent Python implementation:
python -m pip install -e .
python -m quantum_leap session demo
```

The demo pipelines Direct, Stream and Shard requests through **one handshake** and
verifies the reconstructed responses. `session serve` and `session request` expose
the same bounded verifier between pinned peers. Use `--mode direct --text ...
--repeat 50` for repeated commands, `--mode stream` for raw bodies, or `--mode shard
--basis ...` for revised state. The example verifier hashes requests; applications
define their own commands and side effects through the public session APIs.

Existing routers still route IP packets. Quantum Leap replaces transport and
peer-authentication functions for participating applications; it cannot replace
IP across unchanged routers or force a NAT/firewall to permit an unfamiliar
protocol. Outer addresses, carrier metadata, session IDs, lengths and timing
remain visible. Application bytes are always encrypted and authenticated.

## Resumable large files

| Profile | Selection and recovery |
|---|---|
| QLF6 | QLCP negotiates it by default with capable peers; low-level `send-file`/`receive-file` require `--protocol 6`. Receiver grants, four logical lanes, verified per-shard checkpoints, bounded reassignment and final SHA-256 plus Merkle verification. |
| QLF5 | Explicit `QLCP --protocol 5`, old tool peers, and the default low-level CLI. Ordered 8 MiB segments, verified-prefix resume and the original checkpoint format. |

Both profiles use private state, bounded memory, exact manifest/peer binding and
no-replace publication. QLF6 retains verified pieces in one active 8 MiB window;
it does not retain a whole-file shard inventory in memory. Complete connection
loss still requires verified recovery. Its logical lanes share the same path,
and the Merkle root does not provide proof exchange or partial-file access.

### Preserved QLF5 contract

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
