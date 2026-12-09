# Quantum Leap V4 measured performance

Assessment date: **9 December 2026**. Corrected V4 source checkpoint:
`42f11836b4cf68800fe84d0ea1b93f7f3af180ea`. These are userspace UDP/IPv4 loopback
experiments with configured bandwidth, delay and finite queues. They are not
routed Internet measurements, security evidence or a comparison with TCP/QUIC.

The publicly available runtime at
[`9f5ac02b89b1532581171f36cf8a7b0fc3689a0c`](https://github.com/WebWalker3D/Quantum-Leap/commit/9f5ac02b89b1532581171f36cf8a7b0fc3689a0c)
has byte-identical runtime, build inputs and physical benchmark sources to the
clean local measurement checkpoint. The later CI latency-fixture correction is
separate from this benchmark; the [provenance record](audits/data/v4-build-provenance.json)
names the verified path sets.

## Repeated fresh-data comparison

With the same 8 MiB high-entropy input and configured 10 Mb/s, 100 ms round-trip
propagation and 125,000-byte directional FIFOs, V4's median confirmed goodput was
**4.442× V3 for Python→Rust and 7.364× for Rust→Python**. All six baseline and six
corrected V4 transfers completed with matching bytes and authenticated receipts.
The ranges matter: one corrected Rust→Python trial took 32.295 seconds.

Each table row has three trials. Times are sender process launch to exit measured
inside its monitor, including startup, authentication and receipt processing.
Goodput is verified useful bytes × 8 divided by that time, in decimal Mb/s. The
raw trial's separate total elapsed field also includes receiver/relay collection
and is not the denominator of this table.

| Direction | V3 median seconds (range) | V4 median seconds (range) | V3 median Mb/s | V4 median Mb/s (range) | Ratio of median rates |
|---|---:|---:|---:|---:|---:|
| python-to-rust | 57.608 (57.376–58.894) | 12.969 (11.301–13.630) | 1.165 | 5.175 (4.924–5.938) | 4.442× |
| rust-to-python | 89.761 (89.593–89.966) | 12.189 (11.171–32.295) | 0.748 | 5.506 (2.078–6.008) | 7.364× |

“Clean” means no independently injected random loss or jitter. The finite FIFO
still tail-drops packets when offered traffic exceeds its capacity. Five corrected
clean trials had 237–343 forward queue drops; the slowest had zero queue drops,
90 DATA repairs and 158.601 ms maximum relay forwarding lateness. That association
does not establish the cause of its slowdown. Endpoint ingress loss and controller
alarm histories were not captured. No completed trial was discarded as an outlier.

### Source, build and order

V3 is released commit `5b3e5930be3ceabf5c9f203313154a2a316e920c`, built in release
mode with Rust 1.100.1. Corrected V4 was built the same way from a separate clean
checkout. [Build provenance](audits/data/v4-build-provenance.json) records the
observed build commands and source/binary association; each raw trial independently
records source-file hashes, tree, commit, cleanliness and executable hash.
The same Python 3.12.16/cryptography 51.0.1/OpenSSL 4.1.1 environment served both.

The original paired matrix alternated version order across repetitions. The
whole-branch review then corrected V4 handshake pacing. Its six earlier V4 trials
are retained as **pre-fix observations**, not release-speed rows. The unchanged
six V3 baselines were reused, and all six corrected V4 trials ran afterward.
The corrected comparison therefore is **not temporally interleaved**. Host load
can differ over time; these three-repeat ranges are not confidence intervals.
The baseline operation deadline was 180 seconds and the corrected V4 deadline
120 seconds. Every sender and receiver exited within 120 seconds, so neither
ceiling truncated a compared success. Do not use this dataset to compare
completion probabilities at those different deadlines.

- [Original paired raw trials, including reused V3 baselines](audits/data/v4-v3-clean-pre-handshake-fix.json)
- [All corrected V4 clean raw trials](audits/data/v4-clean-release-8m.json)
- [All corrected V4 impaired/contending raw trials](audits/data/v4-impaired-release-1m.json)

The baseline and corrected high-entropy input SHA-256 is
`2df864d47e1fb140a425cfa41b9bde46e6616c9bef6a851f1dfc9903759ee109`.
Input file cache state and CPU affinity were not controlled. These observations
support this comparison on this host and workload, not a universal speed factor.

## Wire cost, CPU and memory tradeoffs

V4 permits 2048 positions of 400 useful bytes, versus V3's 16 positions of 1100.
That raises the useful flight ceiling from 17,600 to 819,200 bytes. It does not
multiply the link's capacity. Smaller cells also mean more record and ACK work.
For these incompressible transfers, V4 used more wire bytes despite finishing
faster. The object recipes below provide a separate route to reducing traffic.

The following are component-wise medians over the three trials in each row.
Wire counts include every physical IPv4/UDP envelope (28 bytes), handshake,
record and repair. Cipher counts include every observed inner RECORD after its
31-byte clear header, including AEAD tag and retransmissions. Encrypted handshake
subfields are excluded from the cipher column. Neither column is useful payload.

| Version and direction | Forward IP bytes | Reverse IP bytes | Forward record cipher/tag bytes | Reverse record cipher/tag bytes |
|---|---:|---:|---:|---:|
| V3 python-to-rust | 9,156,577 | 752,380 | 8,701,380 | 297,500 |
| V3 rust-to-python | 9,156,577 | 752,380 | 8,701,380 | 297,500 |
| V4 python-to-rust | 10,735,521 | 2,173,969 | 9,463,733 | 931,370 |
| V4 rust-to-python | 10,671,021 | 2,155,787 | 9,406,844 | 913,188 |

Linux `wait4` measures each endpoint's user+system CPU and peak RSS. CPU entries
are medians; RSS entries are the largest observed per-process high-water values
in the three trials. Every Rust endpoint reported exactly 16,000 KiB; the same
monitor also reported 16,000 KiB for a control executing `/usr/bin/true`. This
launcher/environment floor cannot resolve Rust-only peak memory below that level.
The readouts include runtime/provider and launch costs and are not the maximum
resource demand of the 64 MiB object profile. They do not sum to simultaneous RSS.

| Version and direction | Median sender / receiver CPU seconds | Largest sender / receiver RSS, KiB |
|---|---:|---:|
| V3 python-to-rust | 1.988 / 0.593 | 39,972 / 16,000 |
| V3 rust-to-python | 0.565 / 1.631 | 16,000 / 40,832 |
| V4 python-to-rust | 2.536 / 0.464 | 41,616 / 16,000 |
| V4 rust-to-python | 0.388 / 1.758 | 16,000 / 43,960 |

## Loss, jitter, smaller datagrams and contention

All **24 corrected impairment trials passed**, representing 30 completed flows.
Each condition ran three times in each language direction with **1 MiB per flow**,
the same 10 Mb/s, 100 ms and 125,000-byte FIFOs. These sizes differ from the 8 MiB
comparison above, so startup costs differ. There is no V3 comparator for this
matrix and no claim of a V4 speed advantage for these conditions.

| Condition | Passed trials | Completed flows | Per-flow confirmed Mb/s range | DATA repairs per flow |
|---|---:|---:|---:|---:|
| 0.1% seeded independent loss in each direction | 6/6 | 6 | 2.027–3.574 | 1–18 |
| Independent uniform ±5 ms delay variation | 6/6 | 6 | 0.767–1.028 | 2–11 |
| Drop DATA datagrams >600 bytes after 20 DATA sends | 6/6 | 6 | 1.033–1.605 | 16–50 |
| Two QL flows share each finite FIFO | 6/6 | 12 | 1.575–2.425 | 142–384 |

Each random-loss trial actually dropped four to six datagrams across the two
directions under the configured Bernoulli law. One also had six modeled FIFO
drops. Configuring a probability alone would not establish actual loss exposure.

**Delay variation is a measured performance weakness.** The ±5 ms jitter trials
achieved only 0.767–1.028 Mb/s despite zero modeled queue and random drops. All
bytes still arrived with a verified receipt. The jitter permits reordering, and
there were 2–11 repairs per flow. The counters do not identify endpoint arrival
order, endpoint kernel loss or individual loss-detector/window transitions, so
no specific mechanism is asserted as the cause. Further loss-detection and
congestion evaluation is required before claiming consistent WAN performance.

All six size-threshold trials actually discarded bundled cells. Across them,
**190 distinct discarded cells** were correlated with later forwarded standalone
repairs; every trial's dropped-cell and repair counts matched (16–50 per trial).
This establishes the implemented fallback for this specific 600-byte IPv4 UDP
condition. It is not validated PMTU discovery, upward probing or a test of paths
below the standalone base size.

The contention trials had positive overlapping DATA activity, admitted DATA while
the other flow occupied the same queue, and completed both messages. Their
completion-goodput Jain index was 0.988–1.000. That finite-transfer index includes
startup and differing completion times. It is not steady-state fairness, nor
fairness against TCP, QUIC, other RTTs or many competing senders.

## Shard Rush-inspired object byte savings

These are actual encode/decode measurements using the fixed 64 KiB shard format,
not elapsed-time comparisons. Every case reconstructs exact logical bytes and
has a recorded logical/pack hash. All-literal encoding is 8,392,944 bytes for
each 8 MiB case. The first row shows the 4,336-byte format overhead when no recipe
saves data.

| Fixture | Logical bytes | Encoded pack bytes | Pack as percentage of literal encoding |
|---|---:|---:|---:|
| fresh_high_entropy | 8,388,608 | 8,392,944 | 100.000% |
| zeros | 8,388,608 | 4,336 | 0.052% |
| repeated_block | 8,388,608 | 70,380 | 0.839% |
| one_changed_shard | 8,388,608 | 69,872 | 0.833% |

The revised fixture changes one 64 KiB shard at a fixed offset in an explicitly
provided basis. An inserted byte shifting the grid is a different workload and
has no promised delta saving. Hash/recipe verification and basis reads cost CPU
and memory. Representation-dependent lengths also disclose information; literal
mode avoids recipe-specific savings, but does not hide message length or timing.
[Raw encoding results and exact fixture rules](audits/data/v4-object-encoding.json)
make these byte counts reproducible. A separate real CLI test transferred the
mixed 262,161-byte fixture as 65,834 encoded bytes in both language directions;
[validation](VALIDATION.md) records that interoperation and the full-size runs.

## Harness limitations and failure evidence

All 30 corrected V4 trials and six reused baselines reported complete observations
at the relay's owned Linux UDP sockets: zero reported kernel drops, zero unread
queue memory, and no scheduled datagrams left at shutdown. These counters do not
observe the endpoints' socket queues or prove downstream delivery after sendto.
The final maximum relay lateness was 158.601 ms. Extra host delay is part of these
observations; the configured 100 ms propagation is not the measured total RTT.

The relay preserves physical datagrams and charges its finite queues until
serialization departure. Jitter/loss happen after consuming serialization time.
Both directions have independently shared FIFOs. No router was configured.
The driver preserves endpoint failure status and partial output, suppresses
successful goodput for unverified delivery, checks actual protocol version, and
atomically checkpoints attempts. A terminated run can leave a clearly marked
running attempt; it must not be reported as a successful trial.

Before the handshake correction, a 400-byte transfer with a 3,000-byte FIFO failed
before DATA in both directions. The corrected builds completed both with zero
queue drops. Those failed observations remain in
[before](audits/data/v4-handshake-before-fix.json) and
[after](audits/data/v4-handshake-after-fix.json). Their dirty corrected working-tree
provenance is disclosed; the release comparison uses the later clean freeze.
The earlier controller calibrations were debugging observations, not release
speed claims. Shard Rush's own performance figures are not reused as QL results.

## Reproduce a new comparison

Use the pinned toolchain and provider, and keep output JSON outside both checkouts
so the provenance check remains clean. A new fully paired experiment can use:

```sh
git worktree add --detach ../quantum-leap-v3 5b3e5930be3ceabf5c9f203313154a2a316e920c
cargo build --release --locked
(cd ../quantum-leap-v3 && cargo build --release --locked)
python tools/network_benchmark.py --binary target/release/quantum-leap \
  --baseline-root ../quantum-leap-v3 \
  --baseline-binary ../quantum-leap-v3/target/release/quantum-leap \
  --versions v3 v4 --size 8388608 --repeat 3 --timeout 180 \
  --mbps 10 --rtt-ms 100 --queue-bytes 125000 \
  --json ../qlp-results/clean.json
python tools/network_benchmark.py --binary target/release/quantum-leap \
  --versions v4 --size 1048576 --repeat 3 --timeout 120 \
  --mbps 10 --rtt-ms 100 --queue-bytes 125000 \
  --scenarios loss jitter mtu contention --json ../qlp-results/impaired.json
```

A privileged native path, a real routed link, a TCP/QUIC competitor and sustained
large-stream workloads require separate experiments. The current results justify
the narrower statements above.
