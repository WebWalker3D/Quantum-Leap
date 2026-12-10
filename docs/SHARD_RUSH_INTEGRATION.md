# Shard Rush concepts in Quantum Leap 6.2.1 and earlier

## 6.2.1: SRP/4 progressive delivery and verified readers

The pinned SRP/4 reference is Shard Rush commit
[`d23a33863cab588e499d55cd8fd9652321daba4f`](https://github.com/WebWalker3D/Shard-Rush/tree/d23a33863cab588e499d55cd8fd9652321daba4f).
The independent Python and Rust [QLF7 implementations](FILE_V7.md) carry its
progressive transfer mechanisms over QL's existing QLS6 sessions. QLCP now
prefers QLF7 from the authenticated capability offer. The older QLF6/SRP/3 and
QLF5 wire formats and checkpoint namespaces remain available explicitly.

| SRP/4 mechanism | QL 6.2.1 implementation | Boundary |
|---|---|---|
| Lazy progressive source | Metadata-only preparation; hash a requested block when it is demanded | A source generation is bound to the pinned source and checked metadata, not an initial independently approved whole-file hash |
| Verified positional reads | `VerifiedReader.read_at` and `read-file` verify whole backing blocks before returning a bounded range | Complete-file output remains unpublished; no transparent mmap or model loader is included |
| Sparse durable cache | Private staging and per-block checksummed hints; rehash selected cached bytes against current authenticated descriptors | Opening state does not scan or trust all cached payload; a damaged partial block is refetched |
| Exact chunk and Merkle hashes | SRP/4 domain separation, indexed/positioned leaves, odd-child duplication and final geometry-bound seal | Independent vectors include the pinned upstream 8195-byte odd-tree case; SRP/3 hash definitions are unchanged |
| End-of-transfer seal | Full source scan checks prior descriptors; receiver independently checks ordinary SHA-256 and SRP/4 seal | Whole-file publication requires both checks and durability barriers |
| Explicit reader closure | Partial-serving outcome distinct from a durable full-file receipt | A normal bulk sender cannot report success when a reader stops early |

QLF7 combines the authenticated block descriptor and literal data in one reply,
or sends only the descriptor when a freshly rehashed receiver hint matches.
It permits four bounded outstanding demands on one bulk stream. These are QL
application framing decisions, not a claim of native SRP/4 wire compatibility.
QLS6 remains the sole congestion, pacing, loss-recovery and cryptographic owner.
Drained associations rotate before the record lifetime; checkpoints never save
traffic keys. No Shard Rush C++ engine, TCP/TLS/shared-token mechanism or KAIRO/1
carrier is imported.

The first QLF7 profile uses literal data and verified cache elision. It does not
use QLF6's QSH6 compression or lane scheduler; those remain in the compatibility
profile. `--literal` also disables cache elision. Receiver-driven demand serves
different access patterns from ordered adaptive grants, so fewer preparation
reads or transferred cache bytes must not be presented as a blanket throughput
win. Local transfer validation is not a WAN performance comparison.

This creates an integration point for an expXa/GGUF loader that can request
needed tensors and wait for verified bytes. Production inference on incomplete
models, remote expert paging and model-state continuity remain separate runtime
work. Nothing in this release changes a model, expert routing or live Kairo.

## 6.2.0: SRP/3 scheduling, recovery and commitment

The 6.2.0 reference is [Shard Rush 0.4.0/SRP/3](https://github.com/WebWalker3D/Shard-Rush/blob/53678038fe573396e9e6fbb141bbc9543074fed0/docs/SRP3.md),
commit `53678038fe573396e9e6fbb141bbc9543074fed0`. The new [QLF6 contract](FILE_V6.md)
adapts its transfer policies within QL's pinned QLS6 authentication and transport.
The Python/Rust policy modules cite the upstream source. QL does not link to the
C++ implementation or introduce its TCP/TLS/shared-token transport.

| SRP/3 mechanism | QL 6.2.0 adaptation | Boundary |
|---|---|---|
| Receiver-local useful-throughput EWMA and RTT-based grants | Matching bounded grant policy uses locally observed QLS6 RTT and verified bytes | Work admission stays below QLS6 flow credit, aggregate congestion and pacing budgets |
| Small tail grants, retained rescue capacity | Tail grants become one shard/depth one; live logical lanes remain usable for reclaimed work | Logical lanes share one path and transport owner; they are not independent TCP connections |
| Exclusive leases and bounded reassignment | One owner per shard; four total assignments; reset plus producer quiescence before reclaim | No simultaneous receiver writes or speculative duplicate delivery |
| Verified per-shard progress | Private bitmap/hash journal for 64 KiB shards within one 8 MiB window; actual disk bytes revalidated on resume | Completed windows form the durable prefix; memory does not grow with file size |
| SHA-256 Merkle final commitment | Exact SRP/3 domain/geometry/index formula with an O(log N) accumulator, alongside conventional whole-file SHA-256 | Final commitment only; no proof exchange, multi-source fetch or partial-file publication |
| Terminal integrity failures remain terminal | Wrong context, manifest, hash, lease, path or disk outcome cannot trigger a weaker profile | QLF5 fallback is an initial explicit compatibility selection, never recovery after an uncertain QLF6 write |

QLS6 also gains evidence-based fast repair using authenticated subsequent
progress and a reordering guard. Retransmissions retain their original sealed
bytes and share the existing congestion and pacing budgets. This improves the
common QL session layer; it is not a new crypto or wire version.

QLCP negotiates QLF6 only when its authenticated peer advertises it. Low-level
Rust/Python file commands require `--protocol 6` on both ends; their default `5`
remains compatible with existing QLF5 automation. Profiles use isolated state.

Content-defined reuse, ZERO/REPEAT and compression predate SRP/3 in Shard Rush.
QLF6 uses QL's existing bounded QSH6 shard encoder, including RLE1 when useful;
it does not claim Zstandard or a new automatic basis-discovery service. Explicit
whole-file external bases remain supported by the preserved QLF5 path.

SRP/3's release has no real-WAN qualification claim. Its earlier SRP/2 benchmark
figures do not establish a 6.2.0 speedup. QL's validation must measure its own
correctness, latency, CPU/memory and datagram accounting. Per-shard durability
adds filesystem synchronization work, so throughput depends on storage as well
as network conditions.

QLHttp remained specification-only in 6.2.0. The subsequent 6.2.1 release is
the SRP/4 integration above; QLHttp is retained as future work.

## V6: reuse for protocol communication

V6 carries these ideas beyond files. A QLS6 session keeps authentication alive
while Direct messages and multiple bidirectional Streams share one scheduler.
The independent QSH6 codec accepts immutable application bytes and an explicit
basis; it neither selects files nor opens another network connection.

QSH6 adds deterministic content-defined chunks (4 KiB minimum, 64 KiB maximum),
checked arbitrary basis offsets and complete-basis commitment. Shifted inserts
can reuse later matching chunks. RAW/ZERO/BASIS/REPEAT are joined by optional
bounded RLE1 compression. Fixed RAW literal mode disables content-dependent
chunking and all references. See [the exact format](SHARD_V6.md) and
[communication examples](COMMUNICATION_V6.md).

This implementation is independently written Rust/Python. It imports no Shard
Rush C++ engine or separate TCP/TLS lanes. It does not import Zstandard: RLE1 is a
small explicit run-length format with different compression properties. Shared
fixed vectors test identical output from both implementations. Savings in
representation bytes do not establish network speedups.

The following V5 section documents the preserved object/file path; its fixed-grid
format is unchanged by V6. The newer QSH6 representation is an explicit mode,
not an incompatible reinterpretation of existing QLO5 packs or checkpoints.

## Preserved V5 integration

V5 independently implements selected mechanisms from
[Shard Rush](https://github.com/WebWalker3D/Shard-Rush/tree/ebb03c16f5f191372a97f8a19fe47e68e9613cb1),
reviewed at revision `ebb03c16f5f191372a97f8a19fe47e68e9613cb1` (0.3.0 lineage).
Both projects identify Blaine Bouvier as original developer and use CPAL-1.0.
Quantum Leap retains its license and notices. No Shard Rush C++ code, TLS/TCP
transport, shared bearer token, fallback engine or dependency was embedded.

The implementation borrows protocol ideas and reconstructs them within Quantum
Leap's authenticated native-IP/UDP model. The exact V5 contract is
[PROTOCOL_V5.md](PROTOCOL_V5.md); the source-level comparison is in the
[Shard Rush review](audits/V4_SHARD_RUSH_REVIEW.md).

| Shard Rush mechanism | Quantum Leap V5 implementation | Scope and tradeoff |
|---|---|---|
| Receiver-granted concurrent work | Separate authenticated receiver credit plus a 2048-cell positional aperture | One session controller and pacer, with all DATA and repair bytes charged. No separate TCP connections per lane. |
| Pipeline batches | Two independently encrypted cells can share a datagram | 972 bytes for two full cells. Any later repair reuses original inner ciphertext. Smaller-datagram recovery can disable bundling. |
| Verified shard recipes | QLO5 object packs, 64 KiB shards, per-shard and final SHA-256 | Decoder validates bounds and reconstructed data before acceptance. This is a separate reserved authenticated service. |
| Zero and repeat references | ZERO descriptors and backward REPEAT references | Reduces transmitted bytes; it does not guarantee sparse physical disk allocation. No cross-session/shared compression dictionary. |
| Receiver-local basis | Explicitly configured same-offset BASIS descriptors | Sender and receiver each supply the same bounded local snapshot. Complete basis digest/size and every reconstructed shard are checked. Remote peers cannot name local paths. |
| Verified final publish | File fsync, no-replace publication and destination-directory fsync before successful callback | Receipt commits to the encoded pack whose reconstructed contents were verified. Post-link sync failures preserve the visible file and report uncertainty. |

## What was deliberately not imported

Shard Rush's independent TCP/TLS lanes each obtain congestion behavior from the
underlying connection; its automatic transport mode can fall back to TCP. V5's
native mode must work alongside TCP/UDP over IP, so it keeps one aggregate
controller and explicit carrier selection. Performance improvements must not
come from secretly creating more competing congestion windows.

V5 adds a separate durable file profile around 8 MiB QLO5 segments. Its private
checkpoint binds ordered peers, full manifest, output identity and verified prefix.
A restart uses fresh authenticated STATUS and segment sessions, with no traffic-key
reuse. Rust and Python share the checkpoint format. This is file-specific resume,
not exactly-once business effects. Standalone `send-object` retains its 64 MiB
bound and does not acquire persistent resume.

Shard Rush's content-defined anchored delta and Zstandard are not imported. An
insertion that shifts blocks can remove fixed-grid savings. The peer still cannot
select arbitrary receiver files or obtain a private basis catalog.

The optional object representation leaks content-dependent length, including how
much data could be represented by zero/repeat/basis references. Use `--literal`
when those savings are inappropriate. An authenticated peer permitted to use a
basis can make guesses about its contents through acceptance behavior. Supply a
basis only to a peer authorized for that information.

## Large-file application

`send-file` and `receive-file` use the same verified recipes for every bounded
segment. The whole model can exceed the ordinary message/object bounds; memory
does not grow with total file size. Complete basis prehashing is streamed and each
pack binds only its matching bounded slice. All segments share the manifest,
while each request uses fresh authenticated traffic keys. The final file digest
and durable publication are required before COMMITTED.

## Performance evidence rules

Shard Rush's published real-network results are measurements of Shard Rush.
They cannot establish Quantum Leap performance. Its capped random-data SRP/1 and
SRP/2 comparison was effectively tied, while edited files with an available basis
saved most transferred bytes. Those are different mechanisms and workloads.

Quantum Leap measurements must report separately:

- useful reconstructed bytes and encoded object bytes;
- actual QLP datagrams, link-accounting bytes, retries and failures;
- throughput on fresh high-entropy data and savings on repeated/revised data;
- latency, queue, bandwidth, jitter/loss, direction and run count;
- local emulation, privileged local native tests and any real WAN experiment.

The validation record and raw experiment files carry actual results. A large
window's arithmetic bandwidth-delay ceiling is not a measured network rate.
