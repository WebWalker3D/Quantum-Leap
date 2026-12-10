# Building applications with Quantum Leap V6

V6 exposes a persistent authenticated connection in both implementations. A
single connection can carry small Direct messages and multiple bidirectional
Streams. QSH6 can encode arbitrary immutable application data onto a stream; no
file path, filesystem or transfer command is required.

This is software version 0.6.0. The outer handshake/envelope is still QLP5; the
explicit new service is `quantum-leap/session/v6`, its session profile is QLS6,
and the independent content representation is QSH6. The existing QLO5 object and
QLF5 resumable file services remain byte-compatible. An older package does not
implement the QLS6 service. No profile or carrier silently falls back.

## Choose the work's semantics

| Mode | API | Useful for | Behavior |
|---|---|---|---|
| Direct | `queue_direct` | Commands, notifications, small requests and responses | 0–1000 bytes per message; reliable, individually delivered, may arrive out of order |
| Stream | `open_stream`, `write_stream`, `finish_stream` | Events, RPC bodies, live byte protocols, bounded chunks of larger state | Independent ordered byte offsets; both ends may send; independent half-close and reset |
| Shard | `shards.encode/decode` (Python), `shard::encode/decode` (Rust), carried by a stream | Revised snapshots or repeated structured/binary data | Up to 64 MiB logical bytes per pack; content-defined references, whole-basis and whole-message verification |

A tiny message should normally use Direct. Content-defined scanning, basis
hashing and recipes cost CPU and metadata; they are useful when saved bytes
justify that cost. A stream can carry any application framing. QSH6 is one such
representation, selected explicitly by the application. It is not silently
applied to all traffic.

For durable files larger than the in-memory limits, retain `send-file` and
`receive-file`. Their checkpoint/manifest/publication protocol remains the V5
file service. V6 does not replace those durable semantics with an in-memory
stream or restore traffic keys after a restart.

## Runnable communication commands

Build with `cargo build --locked`. The examples below also work with
`python -m quantum_leap` in place of `./target/debug/quantum-leap`.

```bash
./target/debug/quantum-leap session demo
./target/debug/quantum-leap session demo --ipv6
```

The demo opens one authenticated session, pipelines Direct requests alongside
Stream and Shard requests, checks every application receipt, then closes. It
prints JSON counts and session statistics. A receipt in this example means the
peer reconstructed and hashed the complete in-memory request. It does not mean a
file was durably stored or a remote command was executed.

Create two identities and exchange only their public pins, as described in the
README. Start the bounded verifier with a concrete local address:

```bash
./target/debug/quantum-leap session serve \
  --bind 127.0.0.1 --port 49372 \
  --identity bob.key --peer alice.pub \
  --service example/state/v6 --timeout 120
```

Send fifty protocol requests through one authenticated connection:

```bash
./target/debug/quantum-leap session request \
  --host 127.0.0.1 --port 49372 \
  --identity alice.key --peer bob.pub \
  --service example/state/v6 \
  --mode direct --text '{"method":"status","params":{}}' --repeat 50
```

This example's Direct envelope uses 53 bytes, leaving **947 bytes** for the
request itself. The underlying QLS6 Direct API still accepts 1000 bytes. Input
can be supplied by `--text` or `--input`; files are merely CLI input adapters.

For larger raw protocol bodies, select `--mode stream --input state.bin`.
For reuse, configure the **same explicit immutable basis** at both peers:

```bash
# Server, in one terminal:
./target/debug/quantum-leap session serve \
  --bind 127.0.0.1 --port 49372 --identity bob.key --peer alice.pub \
  --service example/state/v6 --basis previous-state.bin

# Client, in another terminal:
./target/debug/quantum-leap session request \
  --host 127.0.0.1 --port 49372 --identity alice.key --peer bob.pub \
  --service example/state/v6 --mode shard \
  --input revised-state.bin --basis previous-state.bin --compress
```

`--compress` selects the bounded RLE1 codec; this implementation does not embed
Zstandard. `--literal` disables references, CDC and compression and uses fixed
RAW chunks. Literal representation size depends only on input length.

All communication commands accept explicit UDP or native IPv4/IPv6 carriers.
For native mode select `--carrier raw-ip --ip-protocol 253` (or 254), omit the UDP
port, and provide the needed Linux raw-socket privilege. Use a suitable
`--local-ip` on the requester. A firewall/router must permit that explicit IP
protocol; no automatic UDP/TCP fallback is performed.

## Public session API

Python owns the carrier's I/O through a session lease. Rust holds an exclusive
borrow. One owner drives each connection; do not have independent workers read
its socket or manipulate encryption counters. Session state is never serialized.

Python connection establishment:

```python
from quantum_leap import carriers, session
import time

# identity is an MLDSA65PrivateKey; peer is the independently verified public pin.
with carriers.udp() as sock:
    with session.connect(sock, ("127.0.0.1", 49372), identity, peer, timeout=10) as conn:
        request_id = conn.queue_direct(b"status", session.Priority.INTERACTIVE)
        stream_id = conn.open_stream(session.Priority.NORMAL)
        conn.write_stream(stream_id, b"an application-framed byte sequence")
        conn.finish_stream(stream_id)

        end = time.monotonic() + 30
        while time.monotonic() < end:
            event = conn.poll(min(end, time.monotonic() + 0.05))
            if event is None:
                continue
            # Dispatch by event.kind. The application defines response semantics.
            if event.kind == "Closed":
                break
```

A server first binds a concrete address, then calls
`session.accept(sock, identity, peer, timeout=30)`. A successful `accept` is one
pinned peer, not a multi-client listener/router. An application can manage
multiple independently owned endpoints outside this API.

The corresponding Rust functions are:

```rust,ignore
let mut conn = quantum_leap::session::connect(
    &mut carrier, peer_address, &identity, &peer_pin, absolute_deadline,
)?;
let id = conn.queue_direct(b"status", Priority::Interactive)?;
let stream = conn.open_stream(Priority::Normal)?;
conn.write_stream(stream, b"application bytes")?;
conn.finish_stream(stream)?;
while let Some(event) = conn.poll(absolute_deadline)? {
    // Dispatch the enum variants and enforce the application's own deadline.
}
```

`poll` drives outbound work as well as inbound delivery. Queueing data alone
cannot progress a connection. A short poll deadline returning no event is a
normal timer tick. A cryptographic, authenticated-protocol or security-budget
failure terminates the connection. A failed connection does not roll back work
already accepted by the peer.

| Operation/event | Meaning |
|---|---|
| `queue_direct` / `Direct` | Independent reliable message with a directional correlation ID |
| `open_stream` / `StreamOpened` | New odd client/even server stream; both ends can send |
| `write_stream` / `StreamData` | Enqueue bytes / consume the next ordered extent of that stream |
| `finish_stream` / `StreamFinished` | End only this sender's stream half at its final byte offset |
| `reset_stream` / `StreamReset` | Cancel this sender's half; discard queued unsent bytes; account missing dispatched bytes through reset extent |
| `close` / `Closed` | Close the connection; continue polling until the final packet is acknowledged or the application's deadline expires |
| `is_idle`, Python `pending` | Inspect locally queued and outstanding work; this is not a business-transaction receipt |
| `stats` | Read the session's record/application-byte counters, retransmissions and handshake count |

`sent_records`/`received_records` count reliable DATA-lane records, including
controls, rather than all physical datagrams. Byte counters represent flow-control
accounting, including application framing and reset extents; they are not a
wire-bandwidth or durable-acceptance measurement. Handshakes counts the one
established session owner, not retransmitted handshake packets.

Queues reject growth before exceeding 8 MiB / 16,384 application items. Python
reports queue backpressure with `BufferError`; Rust uses `WouldBlock`. Retain the
unsent immutable input, drive `poll`, and retry the same local enqueue. This is
not a replay of an ambiguously completed remote operation. Do not catch a
terminal protocol/security error and retry it as ordinary queue pressure.

Each initiator can open at most 128 stream IDs over a session lifetime (256
total). Finished IDs are not
recycled. The lane lifetime is bounded; reconnect with a fresh handshake when
required and reconcile application operations explicitly. V6 does not promise
an immortal connection or transparent migration between network addresses.

## Applying Shard to an application protocol

The codec works on immutable bytes. Choose a context that includes your
application version, authorization domain and mode. Supply the same expected
context to the decoder; do not accept the context merely because it arrived in
the peer's message.

```python
import hashlib
from quantum_leap import shards

context = hashlib.sha256(b"example/state/v6:tenant-123:shard").digest()
operation_id = bytes.fromhex("00112233445566778899aabbccddeeff")
pack = shards.encode(new_state, context, operation_id, old_state, compress=True)
# Carry a length-framed pack on a QLS6 stream, enforcing aggregate application limits.
verified_state = shards.decode(received_pack, context, authorized_old_state)
# Only now may this application's state-update validation and commit run.
```

The codec verifies the complete selected basis, each reconstructed chunk and the
whole output. The session authenticates the peer and encrypted bytes. Your
application still decides who can read/use that basis and what the decoded
message means. Supply each peer only a basis they are authorized to use.

Use operation IDs for application reconciliation. An ACK confirms transport
admission; the QLE6 example's receipt confirms in-memory reconstruction. Neither
creates exactly-once side effects across reconnects. Missing a receipt may mean
that the peer accepted work but the reply was lost. There is no automatic literal
retry after a timeout or stale-basis failure in the CLI.

## QLE6 example protocol

`session serve/request/demo` implement a small bounded demonstration service.
It performs no arbitrary commands or durable writes. All integer fields are
unsigned big endian. `application_context` is
`SHA256("QLE6/application\0" || service_ascii)`; the service label uses the same
syntax/64-byte limit as the existing service helper. This application binding is
checked inside authenticated QLS6 data, before application acceptance. The
cryptographic handshake's reserved service remains `quantum-leap/session/v6`.

The common 53-byte prefix is `"QLE6" || kind:u8 || context[32] || operation[16]`.

| Kind | Carrier and bytes after prefix |
|---|---|
| 0 | Direct request: arbitrary remaining bytes, at most 947 |
| 1 | One stream: encoded length:u64, logical length:u64, logical SHA256[32], raw bytes |
| 2 | One stream: the same 48-byte declaration, followed by exactly one QSH6 pack |
| 3 | Direct receipt: logical length:u64, logical SHA256[32] |

The stream header is 101 bytes; its FIN must match its declared encoded length.
Shard context is `SHA256("QLE6/shard\0" || application_context)`. Its operation ID
must equal the outer operation ID. No receipt is queued until decoding and the
whole logical size/digest checks pass. After completion, the verifier finishes
its empty opposite stream half and returns the receipt as interactive traffic.

The verifier caps aggregate incomplete request buffers at 80 MiB, each logical
request at 64 MiB, each encoded pack at the QSH6 limit, and accepted operation IDs
at 1024. It remembers an operation's mode and receipt during this connection and
rejects conflicting reuse. This cache is volatile and not a durable idempotency
store. The requester uses fresh random IDs and verifies exact receipts.

Sender batch preparation is also bounded: 1–1024 requests, at most 128 streams,
and an 80 MiB worst-case input/header/recipe budget. Deadlines are checked around
encoding/decoding and before acceptance. These checks bound when an operation can
be accepted; the pure codec itself has no interruptible wall-clock cancellation.

CLI exit 3 means request outcome **unconfirmed** after work was queued; it is
conservative and may include locally queued bytes that never reached the peer.
In `session request`, after all receipts are verified, close failure cannot turn confirmed acceptance
into a failed request: JSON reports `close_confirmed: false` separately. The example server keeps the
closed connection pumping for up to 500 ms to answer a lost final ACK with the
cached ciphertext. This short linger is not a guarantee that arbitrary network
loss or long delay can complete shutdown.

## Validation tools

```bash
python tools/session_interop.py
python tools/session_interop.py --ipv6
python tools/session_interop.py --faults
python tools/session_interop.py --mode shard --wrong-basis --timeout 4
python tools/session_interop.py --mode direct --wrong-context --timeout 4
```

The fault proxy operates without traffic keys. It drops a READY, loses records,
corrupts ciphertext, duplicates packets and delays selected records. Counts and
elapsed time are local harness observations. They do not establish WAN speed,
fairness across unrelated Internet flows, or an independent security audit.

See [SESSION_V6.md](SESSION_V6.md) for the session state/wire contract,
[SHARD_V6.md](SHARD_V6.md) for the exact codec grammar and
[V6 validation](audits/V6_VALIDATION.md) for completed evidence and limitations.
