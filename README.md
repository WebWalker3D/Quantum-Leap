# Quantum Leap v4

**Experimental post-quantum transport and verified file delivery, with native IP
carriers that use neither TCP nor UDP.**

Quantum Leap authenticates both peers with pinned ML-DSA-65 identities, establishes
fresh ML-KEM-768 secrets and encrypts application traffic with AES-256-GCM. Native
Linux mode runs directly over IPv4 or IPv6 using experimental IP protocol 253/254.
An explicitly selected UDP carrier supports networks that permit UDP. No carrier,
version or cryptographic downgrade happens automatically.

V4 incorporates [Shard Rush's verified sharding and pipelining ideas](docs/SHARD_RUSH_INTEGRATION.md)
in independent Rust and Python implementations. It adds a much larger paced
flight, separate receiver credit, bounded coalescing, smaller-datagram recovery,
IPv6, and a file-object format that can avoid sending zeros, repeated blocks and
unchanged same-offset blocks from an explicitly supplied basis.

**Wire QLP4, software 0.4.0. Experimental and internally reviewed; no independent
external cryptographic/code audit or production-readiness certification.**
Upgrade both endpoints together. The [exact contract](docs/PROTOCOL_V4.md),
[security model](SECURITY.md), [V3 gap dispositions](docs/audits/V4_REMEDIATION.md)
and [validation record](docs/VALIDATION.md) qualify every capability.

**V4 verification:** [all five hosted CI jobs passed](https://github.com/WebWalker3D/Quantum-Leap/actions/runs/48335698025)
on implementation [`9f5ac02`](https://github.com/WebWalker3D/Quantum-Leap/commit/9f5ac02b89b1532581171f36cf8a7b0fc3689a0c),
including actual native IPv4/IPv6 transfers between Rust and Python over both
experimental protocol numbers. The validation record distinguishes privileged
execution from ordinary test skips and documents the corrected latency fixture.

Existing Internet routers still route IP packets. Quantum Leap replaces transport
and authentication functions for participating applications; it cannot replace IP
across unchanged routers or force a NAT/firewall to permit a new protocol. The
outer IP header, carrier metadata, session IDs, sizes and timing remain visible.
All application bytes are encrypted and authenticated.

## Shard Rush integration

V4 incorporates mechanisms from [Shard Rush](https://github.com/WebWalker3D/Shard-Rush)
through independent implementations in Quantum Leap's Rust and Python stacks.
They run inside Quantum Leap's post-quantum authenticated sessions and are part
of the implemented V4 profile.

| Adapted mechanism | What Quantum Leap implements |
|---|---|
| Bounded pipelining and receiver-granted work | Up to 2048 DATA positions, separate authenticated receiver credit, and one aggregate congestion controller and pacer |
| Pipeline batching | Two independently encrypted records can share a datagram; failed bundles are repaired using the original ciphertext in standalone datagrams |
| Verified shard reuse | 64 KiB shards represented as RAW data, ZERO blocks, unchanged same-offset BASIS blocks, or earlier REPEAT blocks |
| Verified final publication | Basis, shard and final-object checks before publication; file and destination-directory synchronization before successful acceptance |

The `send-object` and `receive-object` commands enable the object recipes; examples
follow below. A basis must be explicitly supplied at both endpoints when used;
remote peers cannot select local paths. Shard Rush's TCP/TLS transport, multiple
TCP lanes, fallback engine and C++ dependencies are not embedded. The
[integration report](docs/SHARD_RUSH_INTEGRATION.md) records the inspected source
revision, mechanism mapping, licensing and scope. Partial resume, general
compression and content-defined delta remain outside V4.

### Measured V4 results

The complete V4 implementation improved fresh-data goodput in a local UDP/IPv4
experiment using 8 MiB high-entropy messages, 10 Mb/s per direction, 100 ms
round-trip propagation and 125,000-byte directional queues. Each row has three
trials per version; all compared transfers verified exact bytes and receipts.

| Direction | V3 median Mb/s | V4 median Mb/s (range) | Ratio of median goodputs |
|---|---:|---:|---:|
| Python → Rust | 1.165 | 5.175 (4.924–5.938) | 4.442× |
| Rust → Python | 0.748 | 5.506 (2.078–6.008) | 7.364× |

These ratios measure all V4 changes together; Shard Rush's individual contribution
was not isolated. Corrected V4 trials ran after the unchanged V3 baselines, so
host-load differences can affect the comparison. Separate 1 MiB trials with
±5 ms jitter reached only 0.767–1.028 Mb/s, an unresolved performance weakness.
The [performance report and raw trials](docs/PERFORMANCE_V4.md) retain the full
method, scheduling limits and outliers. Routed WAN speed and TCP/QUIC superiority
have not been established.

Shard reuse also reduces encoded object bytes when the content permits it. An
8 MiB object with one changed 64 KiB shard encoded to **69,872 bytes** with a
matching basis, versus **8,392,944 bytes** for literal encoding. Fresh
high-entropy data retained that literal size. These are encoded pack sizes before
transport overhead. See the [encoding measurements](docs/audits/data/v4-object-encoding.json)
and the object-delivery section below for verification and information-leakage
boundaries.

## What V4 implements

| Area | Implemented profile |
|---|---|
| Authentication | Distinct pinned ML-DSA-65 identities; authenticated carrier and service; mutual proof and key confirmation |
| Key establishment | Fresh ephemeral ML-KEM-768 per attempt; no RSA substitution |
| Record protection | AES-256-GCM, HKDF/HMAC-SHA384, global directional counters |
| Native delivery | Linux raw IPv4/IPv6, explicitly chosen protocol 253 or 254 |
| Compatibility delivery | UDP/IPv4 or UDP/IPv6, explicitly selected |
| Pipeline | Up to 2048 positions of 400-byte DATA, separate receiver credit and one aggregate byte controller/pacer |
| Recovery | Compact selective ACKs, multiple proven-hole repairs, bounded timeout rescue and slow start; exact ciphertext retries |
| Datagram size | Full standalone DATA 472 bytes; optional two-record bundles 972 bytes; fall back to exact singles within the same session after a bundle-size failure |
| Replay/key rotation | 2048-position replay filter; 4096-record epochs; bounded previous material; original lifetime forgery and fresh-record ceilings |
| Messages | One encoded message of at most 65 MiB per session |
| Verified objects | Up to 64 MiB logical data; 64 KiB shards; RAW, ZERO, same-offset BASIS and backward REPEAT recipes |
| Publication | File fsync, atomic no-replace link, destination-directory fsync before acceptance |
| Outcomes | Authenticated receipt or explicit `not-sent`/`unconfirmed`; no automatic reconnect after DATA |

The slot count grew from 16 in V3 to 2048, but record payloads also became smaller.
The useful flight ceiling is 819,200 bytes, versus 17,600 bytes in V3. That arithmetic
is not a measured transfer rate. The [performance record](docs/PERFORMANCE_V4.md)
separates fresh-data throughput from object byte savings, uses actual failed-trial
and local-drop observations, and distinguishes emulation from WAN measurements.

## Build and verify

The primary Rust application forbids unsafe application code. Dependency internals
and the cryptographic construction require their own assessment. The checked-in
Rust toolchain and Cargo locks define the build inputs.

```bash
git clone https://github.com/WebWalker3D/Quantum-Leap.git
cd Quantum-Leap
cargo build --release --locked
cargo test --locked --all-targets
./target/release/quantum-leap demo
./target/release/quantum-leap demo --ipv6
```

The independent Python reference needs Python 3.11+ and
`cryptography>=51.0.1,<52.0.0` with real ML-KEM/ML-DSA provider support.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests -v
python tools/check_vectors.py
python -m quantum_leap demo --ipv6
python tools/interop.py --binary ./target/release/quantum-leap
python tools/interop.py --binary ./target/release/quantum-leap --ipv6
python tools/fault_matrix.py --binary ./target/release/quantum-leap
python tools/check_distribution.py
```

The crypto checker uses fixed public regression keys and independently derives
transcripts and traffic material. Those keys must never be used operationally.
The object fixture is independently decoded by both implementations. The source
package ships the verification tools, test inventory and fixture files; its checker
builds/installs a wheel and runs from outside the checkout. Dependencies are
preprovisioned in that environment rather than downloaded into an empty resolver.

## Send a message or file

Create distinct local identities, then exchange only the public pins over an
independently trusted channel. Keep signing seeds local and protected.

```bash
mkdir -p .ql-demo
./target/release/quantum-leap keygen --private .ql-demo/alice.key --public .ql-demo/alice.pub
./target/release/quantum-leap keygen --private .ql-demo/bob.key --public .ql-demo/bob.pub
```

On the receiving machine, use a concrete address owned by that host:

```bash
./target/release/quantum-leap receive \
  --bind 127.0.0.1 --port 49371 \
  --identity .ql-demo/bob.key --peer .ql-demo/alice.pub \
  --output .ql-demo/received.bin --service example/files --credit 2048
```

On the sender:

```bash
./target/release/quantum-leap send \
  --host 127.0.0.1 --port 49371 \
  --identity .ql-demo/alice.key --peer .ql-demo/bob.pub \
  --input input.bin --service example/files
```

For IPv6 use, for example, `--bind ::1` and `--host ::1` for a local test. For a
routed connection, select reachable addresses on the respective hosts. V6 sockets
are V6-only; mapped addresses, link-local scopes and family mismatches are rejected.
Replace the Rust executable with `python -m quantum_leap` for the reference CLI.
The implementations share public-pin/seed formats and wire encodings.

Both endpoints must choose the same message service. The default is
`quantum-leap/file/v4`; labels match `[a-z0-9][a-z0-9._/-]{0,63}` exactly. The label
binds application context; it is not a secret, automatic naming service or general
authorization policy. Receiver credit is 1..2048, independently of congestion state.
The default operation timeout is 600 seconds. Listeners require a concrete address.

## Shard Rush–inspired object delivery

Use `send-object` and `receive-object` for verified reconstruction. They select the
reserved authenticated object service; ordinary message commands cannot select it.

```bash
./target/release/quantum-leap receive-object \
  --bind 127.0.0.1 --port 49372 \
  --identity .ql-demo/bob.key --peer .ql-demo/alice.pub \
  --output new-model.bin --basis previous-model.bin
```

```bash
./target/release/quantum-leap send-object \
  --host 127.0.0.1 --port 49372 \
  --identity .ql-demo/alice.key --peer .ql-demo/bob.pub \
  --input revised-model.bin --basis previous-model.bin
```

Each endpoint's basis is its own explicit, read-only local snapshot. The sender
cannot select a receiver-side pathname. Both snapshots must have the expected
complete size/digest whenever a BASIS descriptor is used. Every reconstructed
shard and the final logical object are verified before publication. Both new and
basis files are bounded at 64 MiB. Omit `--basis` for a fresh copy; ZERO and REPEAT
can still save bytes. `--literal` sends only RAW recipes. Fixed-grid delta handles
same-offset changes; it does not promise savings after shifted insertions.

Object output identifies the submission and its logical digest. An explicit
`--operation-id` accepts 32 hexadecimal digits; otherwise a fresh random ID is
created. This ID does not provide partial resume, durable deduplication or an
exactly-once application transaction. After an unconfirmed result, reconcile the
receiver's state before submitting again. No automatic retry hides uncertainty.

In Python, `send_object` and `send_object_with_receipt` expose the generated or
supplied ID as `SendError.operation_id` if transport fails after encoding.
`message_id` and `digest` retain their transport meanings, identifying the
message and the encoded pack when available. If generating the operation ID
fails, `operation_id` is `None` and the outcome is `not-sent`.

Reference encoding reveals content-dependent length. It can expose that an object
contains repeated/zero blocks or matches the permitted basis. Use literal mode
where that information should not affect traffic size, and do not mix secrets
with attacker-controlled content in a shared representation. Basis access requires
trust in the authenticated peer even though the protocol sends no directory list.

## Native IP without TCP or UDP

Native sockets require Linux `CAP_NET_RAW` or equivalent privileges on the local
endpoint. They do not require router firmware changes. On an appropriately
privileged controlled host:

```bash
./target/release/quantum-leap demo --carrier raw-ip --ip-protocol 253
./target/release/quantum-leap demo --carrier raw-ip --ip-protocol 254 --ipv6
python tools/interop.py --binary ./target/release/quantum-leap --ip-protocol 253
python tools/interop.py --binary ./target/release/quantum-leap --ip-protocol 254 --ipv6
```

For separate native endpoints, add `--carrier raw-ip --ip-protocol 253` to both
commands and omit `--port`. `--local-ip` selects a native sender's local address.
Both ends must use the same experimental number and family. Failed native traffic
never silently switches to UDP or TCP.

[IANA's 253/254 values](https://www.iana.org/assignments/protocol-numbers) are shared
experimental numbers, not a Quantum Leap allocation. The QLP4 magic provides
protocol identification, not exclusive registry ownership. Firewalls, NATs and
providers can still block either native mode or UDP.

V4 sends handshakes as small standalone pieces. Full DATA needs 472 QLP bytes;
IPv4 with maximum 60-byte IP header and 8-byte UDP header therefore needs 540 bytes.
Optional 972-byte bundles can be abandoned in favor of cached singles after an
oversize error or timeout. This is bounded smaller-datagram recovery, not validated
PMTU discovery or upward probing. A path unable to carry the base records still
fails within deadlines. Linux sockets explicitly disable outgoing fragmentation;
that does not prevent kernel work on incoming fragments.

## Acceptance, uncertainty and local files

A successful sender receives the pinned peer's authenticated receipt after the
receiver's callback succeeds. For objects, that callback verifies reconstruction
first. The CLI synchronizes file data, publishes without replacing an existing
name and synchronizes the destination directory. If linking succeeds but directory
sync fails, the visible file is preserved and the receiver reports
`publication visible; durability unconfirmed`; no successful receipt is issued.

| Exit | Meaning |
|---|---|
| 0 | Successful command; a sender verified the peer's acceptance receipt |
| 1 | Local/pre-DATA send failure or receiver failure |
| 2 | Invalid options, values, address, carrier combination or service |
| 3 | DATA may have had an effect but acceptance is unconfirmed |

A lost receipt can leave a committed receiver and an unconfirmed sender. Retrying
under a new session is a separate application decision. Callback failure can also
follow an application effect and does not imply rollback. Rust owns a mutable
carrier borrow; Python leases a carrier object, restores its timeout/mode and
requires a synchronous callback returning exactly `None`. Descriptor aliases and
arbitrary application callbacks remain caller responsibilities.

Inputs must be bounded regular files, with final symlinks/special files rejected.
Signing seeds have restrictive owner-only modes; public pins require trusted
ownership and no group/other write permission. Seeds are plaintext at rest.
Trusted path ancestors and same-user/root access remain trust boundaries. Atomic
publication assumes local hard-link semantics and a filesystem/device honoring
sync. NFS/FUSE uncertainty and malicious hardware are not repaired by the protocol.
If key generation published a seed but not its pin, use `export-public` with the
retained seed and a new public-file path.

## Limits and next work

V4 is a bounded message/object profile, not a transparent replacement for arbitrary
TCP applications. It has no general service gateway, multiple simultaneous message
channels, TCP fallback, NAT traversal, relay, Ethernet carrier, migration, multipath,
FEC, compression, 0-RTT, partial resume or durable exactly-once effects. Pin bootstrap,
revocation and recovery are explicit operator responsibilities.

Traffic-root or endpoint compromise exposes future symmetric epochs; rotation does
not heal it. Rust owned buffers are zeroized where supported, but provider/stack/
hardware copies and the locked GHASH/POLYVAL erasure limits remain. Python cannot
promise secure erasure. Neither implementation guarantees anonymity or availability
against a saturated link or an authorized malicious application.

Internal reviews, vectors, regression suites and bounded fuzzing are evidence for
specific cases, not a proof of complete security. A new protocol still needs
independent construction/code review, sustained stateful fuzzing, additional
implementations, realistic routed deployment and competing TCP/QUIC evaluation.
See [the roadmap](docs/ROADMAP.md) for the remaining acceptance gates.

Copyright (c) 2026 Blaine Bouvier. [CPAL-1.0](LICENSE).
