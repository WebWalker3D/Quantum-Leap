# Quantum Leap 6.2.5

**Verified progressive artifact delivery, post-quantum connected-host tools and
persistent application sessions. Experimental software.**

Move large artifacts securely, resume verified data, and read the parts you need
before the download finishes.

**Quantum Leap Firewall (QLFW)** provides QL-owned packet policy, connection
tracking and accept/drop decisions for IPv4/IPv6 TCP/UDP, plus authenticated
peer admission and application-frame enforcement in Python QLS6. Linux NFQUEUE
provides packet delivery; QL makes policy decisions. `qlfw demo` demonstrates the
engine and encrypted QL sessions without modifying host networking. See the
[firewall guide](docs/FIREWALL.md) and [example policies](examples/firewall).
QLdns and QLFW are included in the 6.2.5 source tree. Both remain experimental.

**QLdns/1 support** supplies shared native resolution framing and validation for
[QLdns-server](https://github.com/WebWalker3D/QLdns-server) and
[QLdns-client](https://github.com/WebWalker3D/QLdns-client). These separately installed
Linux applications let QL-aware software, including Feather, resolve names over
authenticated QLS6. See the [QLdns protocol and trust model](docs/QLDNS.md).

**6.2.4 reduces session feedback traffic and improves short-deadline recovery** in Rust and Python while preserving the wire format. See the [6.2.4 release notes](docs/releases/v6.2.4.md) and [6.2.5 release notes](docs/releases/v6.2.5.md).

**6.2.3 adds executable formal analysis and a separate internal construction
review of the hybrid handshake.** The ProVerif matrix checks 13 scenarios and
104 expected outcomes, including compromise cases and deliberately broken
signature checks. Releases require a fresh complete run in CI. See the
[analysis and assumptions](formal/README.md),
[construction review](docs/audits/V6_2_3_HANDSHAKE_REVIEW.md) and
[6.2.3 release notes](docs/releases/v6.2.3.md).

**6.2.2 adds X25519 + ML-KEM-768 hybrid key establishment in Rust and Python.**
New `qltrust add` entries select suite 2 by default. Existing trusted hosts keep
their original suite; use `--suite 2` explicitly on both low-level CLI endpoints.
The selected suite covers control connections, file workers and session lanes,
and never falls back after an error. See [setup and migration](docs/TOOLS_6_2.md#cryptographic-suite-policy)
and [6.2.2 release notes](docs/releases/v6.2.2.md).

6.2.1 makes **SRP/4 progressive transfer the preferred QLCP profile**, through
the new QLF7 application over QL's existing authenticated QLS6 transport. Source
preparation reads file metadata without scanning the payload. Receivers request
the blocks they need, verify them into a sparse durable cache, and can read a
verified range before the entire file arrives. A final whole-file SHA-256 and
SRP/4 Merkle seal are required before publishing a complete file.

Rust and Python implement the same wire and checkpoint formats independently.
QLF6/SRP/3 and QLF5 remain explicit compatibility profiles; existing checkpoints
are kept separate and are never reinterpreted as QLF7 state.

**QLCP, QLStatus, QLConnect and QLDisconnect**, plus QLServe, QLKeygen, QLTrust,
QLPing and QLDoctor, retain the connected-host workflow introduced in 6.1.0.
Install the Python package for these tools; the independent Rust transport CLI
also exposes the new large-file profile.

Start with the [two-machine tools guide](docs/TOOLS_6_2.md). The
[QLHttp protocol draft](docs/QLHTTP_DRAFT.md) remains future work; the current
release includes no HTTP runtime. The
[ecosystem roadmap](docs/ECOSYSTEM_ROADMAP.md) distinguishes delivered commands
from future tool concepts and explains why each would be useful.

V6 extends Quantum Leap from bounded transfers into an application communication
transport. Authenticate once, exchange small Direct messages, keep independent
bidirectional Streams open, and encode repeated or revised application data with
Shard Rush-inspired content reuse. The Rust and Python APIs work on bytes; no
file transfer is required.

Quantum Leap authenticates both peers with pinned ML-DSA-65 identities, establishes
fresh ML-KEM-768 secrets (combined with ephemeral X25519 in suite 2) and encrypts traffic with AES-256-GCM. The connected-host
tools use explicitly configured UDP over IPv4 or IPv6. The low-level Linux CLI
also supports native IP using experimental protocol 253/254 on paths that permit
it. No carrier, wire-version or cryptographic downgrade is automatic; QLCP's
authenticated file-profile selection is described below.

| Capability | Implemented behavior |
|---|---|
| Direct | Reliable messages up to 1000 bytes, independent of stream ordering |
| Stream | Persistent bidirectional streams with offsets, half-close, reset and independent flow credit |
| Shard | In-memory QSH6 packs, content-defined reuse across shifted data, RAW/ZERO/BASIS/REPEAT and optional bounded RLE1 |
| Scheduling | Interactive/normal/bulk priorities; one aggregate congestion controller and pacer per connection; bounded evidence-based fast recovery |
| Reliable control | Credit and lifecycle frames survive loss; ACKs use separate derived protection state |
| Ownership and limits | Single-owner pump, bounded queues/streams/replay state and fail-closed record budgets |
| Progressive files | QLF7 metadata-only preparation, bounded receiver demands, sparse verified reads and resume, final SHA-256 plus SRP/4 Merkle seal |
| File compatibility | Preserved QLF6/SRP/3 adaptive lanes and QLF5 sequential checkpoints; explicit capability negotiation and separate state |

## Software and wire versions

The software release number and the individual protocol names identify different
layers. Their numbers do not advance together:

| Name | Meaning and status in 6.2.5 |
|---|---|
| **6.2.5** | Software release; integrates 6.2.4 session improvements, native QLdns and experimental QLFW |
| **QLDNS/1** | Shared native authenticated name-resolution protocol; resolver and client applications are separate |
| **QLFW** | Python/Linux packet policy and opt-in authenticated session enforcement |
| **QLP5** | Existing mutually authenticated handshake and record envelope; still used by current sessions |
| **QLS6** | Persistent session service, including Direct messages and bidirectional Streams |
| **QSH6** | In-memory Shard content representation, including bounded reuse and optional RLE1 |
| **QLF7 / SRP/4** | Preferred progressive file/range application over QLS6 |
| **QLF6 / SRP/3** | Preserved file application with adaptive logical lanes and verified-shard checkpoints |
| **QLO5 / QLF5** | Preserved object recipes and sequential file-transfer/checkpoint compatibility |
| **QLH1** | QLHttp application draft; no HTTP runtime is included in this release |

The [changelog](CHANGELOG.md) records a rapid sequence of experimental protocol
iterations. Software **0.6.0** introduced QLS6 and QSH6 over QLP5; **6.1.0** adopted
the requested 6.1.x package numbering and added connected-host tools while retaining
the existing wire formats. **6.2.0** added the SRP/3 file profile, followed by SRP/4
in **6.2.1**. The 6.x package number is not a production-maturity or audit claim.
Both peers must support QLS6 for persistent-session communication; retained V5
message, object, file and checkpoint formats remain compatible.

The [protocol index](docs/PROTOCOL.md) links the contract for each layer.

The [hybrid handshake contract](docs/HYBRID_HANDSHAKE_DRAFT.md) specifies suite 2,
implemented in 6.2.2. Suite 1 remains available for explicit compatibility and
retains its exact published vectors. Both suites use pinned ML-DSA-65
authentication. The hybrid hedge concerns session-key establishment; it still
depends on correct authentication, the combiner and the implementation.
See the [dependency review](docs/CRYPTO_DEPENDENCY_REVIEW.md)
and [provider/erasure limits](SECURITY.md#ephemeral-secrets-and-providers).
This remains experimental software without an independent external audit.

Start with the [V6 application guide](docs/COMMUNICATION_V6.md),
[session contract](docs/SESSION_V6.md), [Shard format](docs/SHARD_V6.md),
[Shard Rush integration](docs/SHARD_RUSH_INTEGRATION.md),
[security model](SECURITY.md) and [6.2.1 validation](docs/audits/V6_2_1_VALIDATION.md).
[6.2.2 validation](docs/audits/V6_2_2_VALIDATION.md) records the hybrid checks.
[6.2.3 validation](docs/audits/V6_2_3_VALIDATION.md) records the formal-analysis gates
and their scope. Symbolic proofs assume ideal primitives and do not prove the
Rust/Python implementations or the actual HKDF combiner.
[6.2.1 release notes](docs/releases/v6.2.1.md) describe the SRP/4 integration;
[6.2.0 release notes](docs/releases/v6.2.0.md) describe the earlier SRP/3 adaptation;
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
QLCP another-model.gguf bob:another-model.gguf --protocol 7
QLCP srp3-file.bin bob:srp3-file.bin --protocol 6
QLCP legacy-file.bin bob:legacy-file.bin --protocol 5
QLDisconnect bob
```

Lowercase commands (`qlcp`, `qlstatus`, and so on) and `ql <verb>` are equivalent.
QLCP requires one local and one named remote endpoint. It authenticates the file
manifest over persistent QLS6 control and uses a separate authenticated data
association. Default `--protocol auto` prefers QLF7 when the authenticated peer
offers it, then QLF6, then QLF5. A started operation never silently
changes profile after failure. Tool listeners support POSIX and UDP over IPv4/IPv6,
with an explicit pinned peer and export directory per listener.

QLF7 adapts the progressive source, verified-reader and sealing mechanisms in
[Shard Rush SRP/4](https://github.com/WebWalker3D/Shard-Rush), retaining QL
authentication and transport. Its chunk and Merkle hashes match pinned SRP/4
vectors; its QLS6 application framing is specific to Quantum Leap. It does not
embed Shard Rush's C++ TCP/TLS engine or KAIRO/1 carrier, and does not inherit
their benchmark results. See the [QLF7 contract](docs/FILE_V7.md),
[preserved QLF6 contract](docs/FILE_V6.md) and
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
| QLF7 / SRP/4 | Preferred by QLCP with capable peers; low-level `send-file`/`receive-file` require `--protocol 7`. No initial payload scan, bounded receiver demands, sparse verified resume and `read-file` partial reads. Full SHA-256 and SRP/4 seal before publication. |
| QLF6 / SRP/3 | Explicit `--protocol 6` or negotiated compatibility. Receiver grants, four logical lanes, verified per-shard checkpoints, bounded reassignment and final SHA-256 plus Merkle verification. |
| QLF5 | Explicit `QLCP --protocol 5`, old tool peers, and the default low-level CLI. Ordered 8 MiB segments, verified-prefix resume and the original checkpoint format. |

All profiles use private state, bounded memory, exact manifest/peer binding and
no-replace publication. QLF7 holds a bounded packed block catalogue and requests
at most four blocks within an 8 MiB work budget (one larger block alone). Its
canonical block size grows from 64 KiB to at most 64 MiB to keep the catalogue
within 1,048,576 entries; the logical maximum is 64 TiB, with a default 1 TiB
receiver quota. These are format/configuration bounds, not tested transfer sizes.

QLF7 partial reads authenticate each block against the pinned source's current
generation. The source supplies the complete SHA-256 and Merkle seal only after
all blocks are verified. An initial generation identifier is not a preapproved
whole-file content hash. `read-file` leaves the reserved whole-file target
unpublished, even with `--complete`; ordinary file transfer publishes only after
full verification. Partial reader closure cannot count as a successful bulk copy.

See the [partial-reader commands and API](docs/TOOLS_6_2.md#read-a-verified-range)
and [trust boundary](docs/FILE_V7.md#verification-and-trust). This supplies a
building block for model streaming; expXa/GGUF demand paging and production
inference before download completion are separate integrations.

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
python tools/check_file7_vectors.py
python tools/file_v7_interop.py --binary ./target/release/quantum-leap
# Retained QLF5 compatibility checks:
python tools/file_interop.py --binary ./target/release/quantum-leap --basis --ipv6
python tools/file_interop.py --binary ./target/release/quantum-leap \
  --size 25165841 --basis --resume-after-segments 1 --switch-languages
python tools/check_distribution.py
```

Public fixtures are test-only keys and data. The installed-distribution check
builds a wheel from the source package, installs it outside the checkout and runs
the shipped tests and independent checkers. Optional fuzz campaigns remain an
explicit workflow-dispatch choice. The versioned validation records distinguish
completed release checks from optional campaigns and remaining assurance work.

## Transfer a model file with SRP/4

These low-level commands select **QLF7 explicitly** at both endpoints. Omitting
`--protocol 7` from `send-file` or `receive-file` retains QLF5 for existing scripts.
For the named-host workflow and authenticated profile selection, use `QLCP` above.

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
./target/release/quantum-leap receive-file --protocol 7 \
  --bind 127.0.0.1 --port 49371 \
  --identity .ql-demo/bob.key --peer .ql-demo/alice.pub \
  --output .ql-demo/received-model.safetensors \
  --state-dir .ql-demo/model-transfer-state \
  --max-file-size 1099511627776
```

Sender:

```bash
./target/release/quantum-leap send-file --protocol 7 \
  --host 127.0.0.1 --port 49371 \
  --identity .ql-demo/alice.key --peer .ql-demo/bob.pub \
  --input model.safetensors
```

Replace the executable with `python -m quantum_leap` at either endpoint. For
IPv6 loopback, use `--bind ::1` and `--host ::1`.

**To resume, rerun the same commands** with the same source generation, peer
roles, output path and state directory. QLF7 derives its default operation ID from
the peer roles, source generation and file geometry; source preparation does not
prehash the complete payload. Cached blocks are rehashed and checked against the
authenticated source before reuse. `--operation-id` can supply an explicit
32-hex-digit identifier; it does not bypass generation, manifest or peer checks.
An existing unrelated output or mismatched checkpoint causes a conflict.

Keep the source unchanged for the entire operation, or use an externally created
filesystem snapshot. Metadata checks do not freeze the file and cannot detect
every concurrent write; final sealing rereads the source and checks previously
served descriptors. QLF7 sends literal blocks and reuses verified cached bytes.
It does not accept an external `--basis` or inherit QLF6 compression/adaptive
lanes. The historical basis-reuse recipe below explicitly selects QLF5.

`--timeout` defaults to 600 seconds for each request or local hashing phase. Set
`--transfer-timeout` to cap the whole command, including local verification.
Choose a phase budget suitable for a full final-file read on the actual disk; an individual
blocking filesystem call cannot be preempted. The receiver must own a private
checkpoint directory on the same filesystem as the final output. Keep that state
for recovery; the protocol does not automatically delete it or unrelated files.

Seeds, source data, staging and output files are **not encrypted at rest** by this
transport. Use appropriate storage protection separately.

## Legacy QLF5 compatibility and basis-reuse example

The following behavior belongs to the retained **QLF5** profile. Current SRP/4
behavior is described in [Resumable large files](#resumable-large-files) and the
[mechanism mapping](docs/SHARD_RUSH_INTEGRATION.md). QLF5 independently implements
selected [Shard Rush](https://github.com/WebWalker3D/Shard-Rush) mechanisms inside
Quantum Leap's authenticated transfers:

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
[The legacy validation record](docs/VALIDATION.md) distinguishes actual transferred
sizes, synthetic offsets above 4 GiB, restart tests and remaining assurance work.

### QLO5 recipes within QLF5

| Mechanism | Quantum Leap implementation |
|---|---|
| Bounded pipelining | Up to 2048 DATA positions, separate authenticated receiver credit, one aggregate congestion controller and pacer |
| Batching | Two separately encrypted records can share a datagram; repairs reuse their exact ciphertext |
| Verified reuse | 64 KiB RAW, ZERO, same-offset BASIS and earlier REPEAT shards |
| Large-file application | Each 8 MiB segment uses those recipes, with a durable file manifest and verified prefix progress |
| Final integrity | Per-shard, per-segment and whole-file hashes before committed publication |

To use the earlier model as an external basis, select **`--protocol 5`** and add
`--basis previous-model.safetensors` at **both** low-level endpoints. Use the
identity/address options from the model example with a separate output path and
state directory for this legacy profile. The complete basis size/digest must
agree. The peer never selects a receiver pathname or receives a
catalog of private files. Use `--literal` on the sender to disable shard reuse.

For this **QLO5/QLF5 encoded-size example**, an 8 MiB literal segment is
8,392,944 bytes; a matching-basis segment with one changed 64 KiB shard can encode
to 69,872 bytes. The count excludes the 152-byte file header and transport
overhead. It demonstrates representation savings under those basis conditions;
it is not a QLF7 measurement, elapsed-time result or WAN speed claim. Fresh,
unrepeated model bytes receive no such saving. Fixed-grid reuse also loses
effectiveness when insertions shift later block boundaries.

Shard Rush's TCP/TLS lanes, fallback engine and C++ dependencies are not embedded.
Its own benchmarks are not Quantum Leap measurements. Historical V4 fresh-data
results and limitations remain in [PERFORMANCE_V4.md](docs/PERFORMANCE_V4.md).
V5 fixes premature loss recovery under reordering and queued feedback, but no
new WAN-speed or TCP/QUIC-superiority claim is made. [The integration report](docs/SHARD_RUSH_INTEGRATION.md)
explains provenance and content-dependent length leakage.

## Carriers and native IP deployment

The examples and connected-host tools use UDP over IPv4 or IPv6. The low-level
CLI can also use native Linux IP on a qualified path. Protocol numbers 253 and
254 are [shared experimental/testing assignments](https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml),
not exclusive QL allocations.
Native operation needs a path and local privileges that permit that carrier;
UDP operation still needs reachable configured endpoints and ports.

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

Both suites use ML-DSA-65 identity pins and AES-256-GCM records with
HKDF/HMAC-SHA384. [Suite 2](docs/HYBRID_HANDSHAKE_DRAFT.md) combines ephemeral
X25519 and ML-KEM-768; suite 1 retains ML-KEM-768. Limits depend
on the selected record profile:

| Record profile | Fresh records per epoch | Replay horizon | Fresh-record lifetime | Failed-tag lifetime |
|---|---:|---:|---|---|
| Retained QLP5 base traffic | 4,096 | 2,048 positions | 2^20 per direction | 1,024 actual failed tag checks per receiving state |
| QLS6 data and feedback lanes | 32,768 | 16,384 positions | 2^20 per lane and direction | 1,024 actual failed tag checks per receiving lane |

QLS6 derives separate data/feedback protection lanes after the authenticated
OPEN/READY exchange. Epoch changes and retransmissions never reset lifetime
budgets; provider or security-limit failure closes the connection. A 64-record
safety margin ends new session work before exhaustion. See the
[session contract](docs/SESSION_V6.md#establishment-and-traffic-protection).

**Traffic-key updates do not rotate identity pins.** The tools retain explicitly
provisioned ML-DSA identities; automatic identity rotation, revocation distribution
and recovery are future work. Cookies and admission budgets constrain specific
costs, while distributed denial of service remains possible. Endpoint compromise,
other services on the host and source/staging/output encryption at rest require
their own controls.

The release provides no NAT traversal, path migration, multipath or validated
PMTU discovery. QSH6's bounded RLE1/content reuse applies only to profiles that
use that codec; QLF7 does not add generic compression. POSIX/Linux is the supported
filesystem implementation; Windows durability semantics have not been implemented.

See [SECURITY.md](SECURITY.md) for trusted local filesystem assumptions, receipt
uncertainty and disclosure guidance. Its [provider section](SECURITY.md#ephemeral-secrets-and-providers)
describes RustCrypto and PyCA/OpenSSL, secret-erasure limits and the absence of
a whole-stack constant-time claim. The [dependency review](docs/CRYPTO_DEPENDENCY_REVIEW.md)
records reviewed provider versions and target-specific considerations. The
[ecosystem roadmap](docs/ECOSYSTEM_ROADMAP.md) distinguishes shipped functionality
from future work; [ROADMAP.md](docs/ROADMAP.md) preserves the earlier V5 scope.

## License and attribution

Quantum Leap by **Blaine Bouvier**. Copyright (c) 2026 Blaine Bouvier.
The project remains [CPAL-1.0](LICENSE), with its existing attribution and network-use
terms. [ATTRIBUTION.md](ATTRIBUTION.md) records the existing attribution information;
third-party components retain their own licenses.
