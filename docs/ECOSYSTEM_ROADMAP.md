# Quantum Leap ecosystem: 6.2.3 and later

This document records the **6.1.0 operator-tool foundation**, the **6.2.0
transfer and recovery implementation**, the **6.2.1 SRP/4 integration**, the
**6.2.2 hybrid runtime**, the **6.2.3 formal analysis**, and proposed future
products. The
operator-tool foundation followed
the earlier 0.6.0 package and does not rename QLP5, QLS6, QSH6, QLO5 or QLF5.
An entry in a future table is a proposal with prerequisites, not a shipped
command, release date or security/performance claim.

## 6.2.2 hybrid runtime and 6.2.3 assurance

6.2.2 implements the [X25519 + ML-KEM-768 suite](HYBRID_HANDSHAKE_DRAFT.md)
in both runtimes, including pinned operator policy, all file workers, native-IP
carriers and QLS6 lanes. Suite 1 remains explicit compatibility. The
[dependency review](CRYPTO_DEPENDENCY_REVIEW.md) records actual provider versions.
6.2.3 adds [executed ProVerif models](../formal/README.md), a separate internal
[construction review](audits/V6_2_3_HANDSHAKE_REVIEW.md), complete archived output
and a fresh-proof release gate. The evidence distinguishes symbolic properties,
implementation regressions and the still-outstanding independent external audit.

## 6.1.0: useful tools around the existing protocols

The tools provide named pinned hosts, an actual persistent authenticated control
connection, honest status and single-file copying. The operator layer is Python
and is distributed with the Python package. It initially supports **POSIX and
UDP over IPv4/IPv6**. The independent Rust engine and its native-IP support remain
available through their existing interface; the tools do not silently select
those carriers or advertise a Rust implementation of the new operator layer.

The `ql` umbrella command and installed lowercase/requested-case aliases expose
the same operations. Detailed invocation and current validation belong in the
repository's [README](../README.md) and release documentation; the table below
defines each tool's responsibility rather than claiming a published release.

| Tool and umbrella form | 6.1.0 responsibility | Why it is useful |
|---|---|---|
| `qlkeygen` / `QLKeygen` / `ql keygen` | Create the local identity or export its public material without implicitly replacing a private seed | Makes identity provisioning a deliberate operation separate from connecting |
| `qltrust` / `QLTrust` / `ql trust` | Explicitly add, list and remove host aliases with supplied peer pins | Gives scripts stable names while preserving out-of-band trust; discovery is not trust |
| `qlserve` / `QLServe` / `ql serve` | Serve one configured pinned client on its UDP control port and an explicit export root; writes require `--allow-write` | Creates an inspectable, narrow file-service boundary |
| `qlconnect` / `QLConnect` / `ql connect` | Authenticate the named host and retain the live QLS6 tools connection in a background per-alias agent | Avoids making every status/ping/control operation a fresh one-shot invocation |
| `qldisconnect` / `QLDisconnect` / `ql disconnect` | Close that agent's connection while retaining the host's trust configuration | Separates session lifecycle from identity revocation or trust removal |
| `qlstatus` / `QLStatus` / `ql status` | Show known/trusted hosts and query live local agents for actual connection health and counters | Distinguishes a configured peer from a responding authenticated session |
| `qlping` / `QLPing` / `ql ping` | Measure a nonce-bound authenticated application round trip | Confirms that the configured peer application responds; an open port alone cannot do this |
| `qlcp` / `QLCP` / `ql cp` | Push or pull one file using `local-file host:relative-path` or `host:relative-path local-file`, with existing bounded resumable file transfer and no implicit overwrite | Provides the practical remote-copy workflow while retaining durable receipts and checkpoints |
| `qldoctor` / `QLDoctor` / `ql doctor` | Inspect local identity/configuration, ownership/permissions and provider availability | Explains local setup failures without changing trust or probing arbitrary remote systems |

Configuration is selected by `--home` or `QL_HOME`. Private identity and local
control state belong to the owning user. CLI invocations contact the per-host
agent through private Unix-domain IPC; session traffic keys and counters are
not serialized to disk. Pins must be imported explicitly. There is no automatic
trust-on-first-use and no claim that a discovered name authenticates a host.

QLServe binds the export directory explicitly. Relative remote paths cannot
escape through parent traversal or symlinks, select the identity/configuration
store, or replace existing files silently. The initial server uses a separate
control port per configured client, consistent with the current fixed-peer
admission API. A multi-client public listener is future work.

### What the persistent connection carries

The tools' QLS6 connection carries bounded authorization/control messages and
authenticated heartbeats. One file job is active per peer session. QLCP carries
bulk file data over a separately authenticated QLF5 UDP channel, bound to the
authorized manifest and a one-use rendezvous token. That data channel performs
its own pinned handshake. A persistent control connection therefore does not
mean every file transfer shares one lifetime of traffic keys or one handshake.

This division retains the [existing durable file contract](PROTOCOL_V5.md)
without forcing large files through QLS6's finite record/stream lifetime.
Heartbeat progress can continue while the file worker hashes or transfers.
QLCP success means a verified durable receipt. Interruption preserves bounded
checkpoint state for reconciliation; an uncertain final outcome must remain
explicit and cannot authorize overwrite. Disconnect is not evidence that a
remote file operation was rolled back.

QLS6's general [Direct/Stream API](COMMUNICATION_V6.md) and
[QSH6 representation](SHARD_V6.md) remain available to application authors.
The tools agent does not implicitly route arbitrary future protocols over its
control stream. A later QLHttp client needs its own explicitly selected
application protocol and ownership policy.

### Boundaries of this release

6.1.0 does not add recursive synchronization, remote deletion, remote command
execution, a mounted filesystem, transparent proxies, automatic key rotation,
Windows agent support or browser HTTP compatibility. It does not alter router
or firewall configuration. Native raw-IP remains an explicit existing-engine
choice requiring appropriate platform privileges, separate from this initial
operator layer.

Live status is a timestamped observation of a local owner and authenticated
peer progress, not a guarantee of future delivery. Transport statistics must
retain their [documented meanings](COMMUNICATION_V6.md): application-byte and
DATA-record counters are not full wire bandwidth or proof of durable writes.
The local trust list remains meaningful even when no peer is connected.

## 6.2.0: adaptive transfer and recovery

QLCP explicitly negotiates QLF6 while retaining QLF5 compatibility. The new
profile uses bounded receiver grants, four logical lanes within one QLS6
congestion domain, verified 64 KiB shards in 8 MiB windows, granular resume and
a domain-separated Merkle commitment alongside conventional SHA-256. Session
fast recovery and profile/recovery diagnostics support the transfer work.
See [the QLF6 contract](FILE_V6.md) and [6.2 tools guide](TOOLS_6_2.md).

The previously proposed 6.1.1 was skipped. Neither 6.2.0 nor 6.2.1 installs an
HTTP runtime.

## 6.2.1: SRP/4 progressive delivery

QLCP now prefers QLF7 when the peer advertises it. QLF7 prepares a source without
scanning payload, verifies receiver-selected blocks into a sparse cache and
provides partial reads through independent Python/Rust APIs and `read-file`.
A complete file is published only after whole-file SHA-256, an SRP/4 Merkle seal
and durability barriers. QLF6/SRP/3 remains a selectable compatibility profile.
See [FILE_V7.md](FILE_V7.md) and [6.2.1 release notes](releases/v6.2.1.md).

This is a foundation for demand-driven model loading; expXa/GGUF loader changes
and verified production inference before download completion are future runtime
integrations. QLS6 and its security/record limits remain unchanged.

## Future QLHttp: after its specification gates

[QLHTTP_DRAFT.md](QLHTTP_DRAFT.md) is **specification only through 6.2.1**. Its
candidate implementation is a bounded native request/response service over QLS6, with
canonical authority/method/status/field framing, complete-body verification,
explicit cancellation/outcome reporting and negotiated QSH6 bodies. It reuses
the current protection rather than introducing new cryptography.

The first implementation should expose a small QLHttp client/server API and an
explicit example command. It should start with RAW bodies; QSH6 can be advertised
only after its cross-language vectors and rejection paths pass. Proposed command
names such as `ql http` or `QLHttp` are not installed commands in 6.2.1.

The 6.1.0 QLConnect agent owns a dedicated `quantum-leap/tools/1` session, not an
arbitrary application multiplexer. A future QLHttp integration should create separate
connections keyed by peer, application, authority and authorization scope while
reusing identity/trust and private agent-control machinery. Typed QLStatus and
QLDisconnect can expose and select those connections. A dedicated QLHttp
listener/process is also a valid first step. Mixing HTTP frames into the current
tools stream is invalid until a separate negotiated application-router design
exists; the [draft's migration section](QLHTTP_DRAFT.md#migration-from-the-610-tools-agent)
makes this boundary explicit.

The value is a reusable application contract for bounded APIs and state
snapshots, instead of every application inventing its own framing and ambiguous
retry behavior. The exit gate is independent review, exact shared vectors,
Rust/Python interoperability, malformed-input/resource tests and demonstrated
no-dispatch behavior on invalid input. HTTP/browser gateways are a separate
trust-boundary project; they are not implied by the protocol's name.

## Proposed additional tools

These are names for discussion, not commands to run. Prefer extending an existing
tool when that gives the same benefit without another daemon or trust store.

| Proposal | Practical purpose | Necessary boundary or prerequisite |
|---|---|---|
| **QLProbe** or a `ql doctor network` extension | Diagnose an explicitly chosen host's carrier reachability, family mismatch, path sizing and timeout stage | Bounded probes to user-selected endpoints; authenticated observations distinguished from unauthenticated hints; no automatic port scans or fallback |
| **QLStats / QLTrace** | Export structured connection/job metrics and reproducible diagnostic traces | Stable schemas and counter definitions, bounded retention, redacted paths/identifiers, no keys or payload capture by default |
| **QLMessage** or `ql message` | Send a bounded Direct message or framed stream through a defined application service | Explicit service selection, pin/authorization binding, delivery versus application-receipt semantics, cancellation and finite session lifetime |
| **QLSync** | Reconcile directory trees using verified manifests, reusable content and resumable file jobs | Per-path authorization, safe traversal, conflict policy, quotas and crash recovery; preview first and separately authorize deletion; no implicit shell execution |
| **QLService** supervisor | Operate several pinned clients/services with bounded listeners, lifecycle and per-peer resource accounting | Reviewed identity selection before admission, isolated routing, privilege separation, persistent configuration and multi-client fairness evidence |
| **QLGateway** | Expose an explicitly allowed HTTP/backend service to QLHttp peers | QLHttp conformance first; reviewed field/framing translation, backend authentication, route allowlists and independent authorization; no unrestricted CONNECT/SOCKS proxy |
| **QLIdentity** administration extension | Rotate pins, revoke peers and recover devices without ad hoc edits | An explicit administrator/recovery trust model, authenticated transition protocol, rollback/downgrade tests and bounded revocation state; no implicit TOFU |
| **QLBench** | Produce comparable correctness, latency, CPU, memory and byte-cost measurements | Reproducible fixtures and conditions, physical-wire counters where claimed, competing-flow/WAN trials, retained raw results and honest local-only labels |

Directory snapshots and model/state replication are useful applications of
QSH6, but a shared digest does not grant access to a basis. A future QLSync or
snapshot service must scope reuse to the same authorized peer, application and
dataset, verify the whole immutable basis and provide explicit literal
recovery. Size savings on one repeated fixture are not a general speed claim.

QLMount, generalized port forwarding, relays, NAT traversal and discovery remain
longer-term concepts. Mounting introduces conflict, durability and cancellation
semantics beyond remote copying. Relaying changes metadata exposure and resource
accounting. Discovery still requires authenticated naming or explicit pin
approval. These projects should not be smuggled into a convenience command by
silently trusting peers or forwarding arbitrary destinations.

## Versioned milestones and evidence

Dates and later package numbers are not committed. The order reflects useful
dependencies, not a promise that every item will ship.

| Milestone | Status | Evidence needed before calling it complete |
|---|---|---|
| **6.1.0 operator tools** | Delivered foundation | Real-process identity/trust/connect/status/ping/push/pull/resume/disconnect tests; wrong-pin, path-escape, refused-write and stale-agent negatives; existing Rust/Python gates and installed-package checks |
| **6.2.0 SRP/3 adaptation** | Preserved compatibility profile | Shared policy/Merkle vectors, chunk recovery and durable resume, Rust/Python interoperability, profile compatibility and existing regressions |
| **6.2.1 SRP/4 integration** | Current implementation/release scope | No-prehash preparation, verified partial ranges, exact SRP/4 vectors, cross-language sparse restart, final seal/no-replace publication, normal association rotation and faults |
| **Unassigned: QLHttp v1** | Planned; draft only today | Reviewed frozen grammar, shared vectors, both implementations, bounded parsing/body verification, cancellation races, explicit Shard agreement and no false acceptance |
| **6.3.x operations and integration** | Proposed | Stable SDK/JSON schemas, diagnostic/metrics coverage and, if included, isolated multi-client supervision with measured resource bounds |
| **6.4.x synchronization/adapters** | Proposed | Reviewed directory conflict/deletion policy or explicit HTTP gateway boundary, independent interoperability and recovery evidence; components can be released separately |
| **Unassigned: identity automation, reachability, mount/relay services** | Research/design required | Agreed threat/administration model, platform/network trials, external review where warranted and a deliberately versioned protocol |

The existing [post-V5 roadmap](ROADMAP.md) retains useful external-assurance,
routed-network, identity and deployment questions. Its old statements about
missing independent channels/content-defined reuse predate QLS6/QSH6; use the
current session/Shard specifications and [V6 validation record](audits/V6_VALIDATION.md)
for what was actually implemented and tested.

Each milestone should identify the exact source tested and distinguish local
loopback results, privileged/native-carrier results, installed-distribution
checks and hosted CI. Internal tests and review do not become an external audit.
No ecosystem tool should imply guaranteed reachability, exactly-once business
effects, unlimited sessions or universal superiority over established protocols.
