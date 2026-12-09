# V5 performance scope and large-file evidence

V5 adds bounded-memory segmented files and verified durable resume. It also fixes
premature fast-loss decisions under reordering and processes a bounded amount of
queued feedback before due recovery. Regression tests establish those causal
behaviors; they are not a fresh-data throughput benchmark.

No new V5-versus-V4 speed multiplier, WAN result or TCP/QUIC-superiority claim is
made. [The V4 performance report](PERFORMANCE_V4.md) remains historical. Its
aggregate improvement included several mechanisms and did not isolate Shard Rush's
individual contribution. V4's recorded jitter weakness must not be relabeled a
measured V5 improvement without a new controlled comparison.

## What Shard Rush contributes

QLO5's deterministic fixed-grid recipes can omit transmitting zeros, earlier
identical shards and unchanged same-offset data in an explicitly supplied basis.
For one 8 MiB logical segment:

| Representation | Encoded QLO5 bytes | QLF5 request bytes |
|---|---:|---:|
| All RAW / fresh unrepeated data | 8,392,944 | 8,393,096 |
| All ZERO | 4,336 | 4,488 |
| Matching basis with one changed 64 KiB shard | 69,872 | 70,024 |

These are representation sizes, excluding handshake, record and carrier overhead.
They do not measure elapsed network transfer. The complete logical file still
requires local hashing and receiver writes. High-entropy unrepeated bytes receive
no recipe reduction, and shifted insertions can remove same-offset basis savings.

## Reproducible observations

[VALIDATION.md](VALIDATION.md) records actual transfer size, direction, source
provenance, hash verification, restart offset and process resource observations.
The public `tools/file_interop.py` streams fixture generation and verification,
records endpoint `wait4` RSS on Linux, and preserves failures in its JSON output.
Mixed-fixture runs exercise recipes; fresh runs test literal-sized traffic. Neither
is presented as a controlled WAN speed result. Synthetic offsets beyond 4 GiB are
format-boundary tests, not proof of an actual transfer of that size.

For a controlled comparative experiment, `tools/network_benchmark.py` recognizes
QLP3, QLP4 and QLP5 and can use a separate clean baseline checkout/binary. It retains
physical datagrams, finite directional queues, bandwidth/latency/loss conditions,
failed trials and source/binary hashes. Those capabilities do not imply that a
new benchmark campaign was run for this release.
