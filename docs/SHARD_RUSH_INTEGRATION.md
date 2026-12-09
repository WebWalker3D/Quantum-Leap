# Shard Rush concepts in Quantum Leap V5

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
