# QLS6 persistent session contract

Software V6 adds an explicitly selected `quantum-leap/session/v6` service. Its
mutually authenticated ML-KEM-768 / ML-DSA-65 handshake and outer record envelope
are QLP5. This is a new application protocol, not an automatic version fallback.
Existing message, QLO5 object and QLF5 file services retain their formats.

All integers below are unsigned, big-endian. All encodings are exact: trailing
bytes, unknown kinds, invalid lengths, arithmetic overflow and violations by an
authenticated peer terminate the session. The datagram ceiling remains 1200.

## Establishment and traffic protection

The normal QLP5 cookie, INIT, SERVER, AUTH and ESTABLISHED exchange runs once.
ESTABLISHED is server base-record sequence 0. The client then transmits OPEN at
client base-record sequence 0. The server accepts a session only on this valid
authenticated OPEN, and transmits READY at server base-record sequence 1.

```
PROFILE = u32(32768) || u32(16384) || u32(1048576)
CONTEXT = "QLS6" || 0x01 || PROFILE
OPEN    = 0x30 || CONTEXT
READY   = 0x31 || CONTEXT
```

Both peers consume their base Records owner exactly once, while its directional
epochs are still zero. The client must have authenticated READY; the server must
have authenticated OPEN and sealed READY. Base traffic is never used again.
Exact OPEN and READY ciphertext images are retained: a duplicate OPEN elicits
the same READY, including after the server has switched to session lanes.

Two fresh directional protection lanes are derived with the existing HKDF and
AES-GCM implementation. In the formulas below `root` is the corresponding base
directional traffic root and `base_sid` is the 16-byte handshake SID:

```
salt = SHA384("QLS6/session lanes\0" || base_sid || CONTEXT)
label = "QLS6/data" or "QLS6/feedback"
lane_root = HKDF-SHA384(ikm=root, salt=salt, info=label, length=48)
lane_sid = SHA256("QLS6/lane sid\0" || base_sid || CONTEXT || label)[0:16]
```

Each lane uses the existing QLP5 record envelope, record nonce construction and
traffic-update labels, with the fixed profile: 32768 records per traffic epoch,
a 16384-record replay horizon, and a lifetime limit of 1048576 fresh records per
direction. The lifetime failed-tag limit remains 1024 per lane. Counters begin
at zero independently. Any cryptographic provider or security-limit failure
closes the whole connection. Neither epoch updates nor retransmissions reset a
lifetime budget. The final 64 record numbers form an unused safety margin:
implementations reject new application work and fail closed when either lane
reaches that margin. This is an explicit reconnect requirement, not a promise
of graceful close or automatic key renewal at exhaustion.

The DATA lane carries every reliable frame, including flow credit and lifecycle
controls. The FEEDBACK lane carries only ACK snapshots. It is never acknowledged.
Thus ACK traffic cannot retire keys for a lost reliable DATA-lane record. An
unchanged ACK snapshot is retransmitted as its exact previous ciphertext; idle
polling and duplicates must not continuously allocate fresh ACK records.

## Reliable frames

One DATA-lane record contains exactly one frame. Application payloads have a
1000-byte maximum. Priorities are 0 (interactive), 1 (normal), 2 (bulk).

| Kind | Encoding after the one-byte kind | Meaning |
| --- | --- | --- |
| `0x01` DIRECT | `id:u64, priority:u8, length:u16, bytes[length]` | One independently delivered message; length 0..1000 |
| `0x02` STREAM_OPEN | `stream:u64, priority:u8` | Open a bidirectional byte stream |
| `0x03` STREAM_DATA | `stream:u64, offset:u64, length:u16, bytes[length]` | Stream bytes; length 1..1000 |
| `0x04` STREAM_FIN | `stream:u64, final_offset:u64` | Finish the sender's half of a stream |
| `0x05` STREAM_RESET | `stream:u64, final_offset:u64, code:u16` | Cancel the sender's half of a stream |
| `0x06` CREDIT | `connection_consumed:u64, stream:u64, stream_consumed:u64` | Absolute bytes consumed by the application; stream 0 requires stream_consumed 0 |
| `0x07` CLOSE | `code:u16` | Close the connection |

Direct IDs are nonzero, start at 1 in each sending direction and are correlation
IDs. The public sender never reuses an ID; record numbers provide the protocol's
duplicate suppression, rather than a durable application-ID ledger. Direct
messages may be delivered out of order. Exact encrypted-record retransmissions
are acknowledged again and never delivered twice. A transport ACK confirms
bounded admission at the peer, not a durable application transaction.

Client-initiated stream IDs are odd and server-initiated IDs are even, starting
at 1 and 2 respectively. IDs are never reused. Each initiator has an independent
limit of 128 streams over one session lifetime, including finished streams; the
connection therefore retains at most 256 streams. Both peers may write on an
opened stream. Its originator waits for the packet ACK of STREAM_OPEN before
sending that stream's DATA/FIN/RESET; its local API may queue those calls earlier.
This removes unknown-stream ambiguity during packet reordering.

Each stream direction orders bytes by its explicit offset, independently of
record sequence and other streams. Offsets are bounded by 2^63-1. Adjacent,
non-overlapping extents may arrive out of order. Conflicting/overlapping extents,
DATA past a known final offset, and fresh duplicate or inconsistent FIN/RESET frames are protocol
errors. FIN may arrive before DATA and becomes an application event only after
the entire preceding byte prefix has been queued for delivery. Each direction
has independent FIN/RESET state.

RESET drops locally queued but undispatched bytes and carries the actual
dispatched byte extent. Its receiver discards buffered and queued application
bytes for that stream direction, accounts all missing bytes through the declared
final offset as received and consumed, and advertises that absolute credit.
Already authenticated late DATA within that reset extent is acknowledged and
discarded without counting it again. RESET does not cancel other streams or the
opposite direction of the same stream.

## Acknowledgment and recovery

One FEEDBACK-lane record contains:

```
0x80 || base:u64 || bitmap_length:u16 || bitmap[bitmap_length]
```

`base` is the first unreceived DATA-lane record. All record numbers below it are
acknowledged. Bit `i` of the bitmap (least significant bit first in each octet)
acknowledges `base + i`. The bitmap is at most 1024 bytes (8192 positions), its
first bit is zero, and a nonempty bitmap's last octet is nonzero. An ACK cannot
name a record that the sender has not dispatched. Snapshots may arrive out of
order; acknowledgment knowledge is combined monotonically.

The sender's newest DATA-lane number must remain less than oldest-unacknowledged
plus 8192. The receiver accepts only its current 8192-position window. Reliable
retries resend the identical sealed record, with bounded attempts and an
exponential retransmission timer. Accepted records are dispatched immediately to
their stream/message state, even when an earlier packet on another stream is
missing. The packet receipt bitmap is independent of application byte ordering.

ACK snapshots are generated for newly accepted DATA-lane records and replayed
for exact authenticated duplicates. No more than one fresh feedback record is
generated per newly accepted reliable record. An ACK never causes another ACK.
All reliable frames share one congestion window, RTT estimator, retransmission
controller and pacer. Feedback uses a bounded response pacer. Stream lifecycle
and credit controls receive scheduling priority; application classes use a
weighted round robin with weights 8:4:1 and round robin among equal-priority
streams/direct traffic. Blocked streams do not block other runnable streams.

## Flow control and bounds

Initial connection application credit is 4 MiB per direction; initial credit is
256 KiB per stream direction. Every newly dispatched DIRECT or STREAM_DATA byte
consumes connection credit; STREAM_DATA additionally consumes stream credit.
Receiving bytes does not replenish application credit. Removing an application
event through `poll` consumes its bytes and schedules an absolute CREDIT update.
Updates may be coalesced before sealing and safely arrive out of order.

Reliable CREDIT/OPEN/FIN/RESET/CLOSE frames consume packet and congestion budgets
but no application-byte credit. Capacity is reserved for these controls so a full
application queue cannot prevent credit or shutdown. Application send queues are
bounded at 8 MiB; received application data (queued events plus out-of-order
extents) is bounded by the negotiated fixed credits. Accepted ciphertext replay
caches and packet bookkeeping have separate bounds imposed by the 8192-position
flight window and 16384-position replay horizon. Streams and queues reject work
before allocating beyond their limits. Arithmetic is checked before mutation.

Application send and receive metadata are each additionally capped at 16384
items, including empty Direct messages and one-byte stream fragments. When the
receive item bound is full, application frames are deferred before replay state
is committed and before acknowledgment; consuming events permits their exact
retransmissions to be admitted. Lifecycle and credit control capacity is separate.

## Public API and ownership

Rust exposes `session::connect`, `session::accept`, `Connection`, `Priority` and
`Event`. Python exposes the corresponding functions/classes in `session.py`.
One Connection exclusively owns one carrier and one pair of traffic lanes.
`queue_direct`, `open_stream`, `write_stream`, `finish_stream`, `reset_stream`
and `close` queue work without another handshake. `poll(deadline)` drives both
directions, timers, ACKs, credits and the scheduler and returns the next event or
a deadline result. Callers must continue polling for progress, including after
queueing only outbound work. Python retains process/thread ownership and rejects
reentrant session operations. Session keys/counters are never serialized.

Events are Direct, StreamOpened, StreamData, StreamFinished, StreamReset and
Closed. Concurrent application traffic runs through the one event pump. The
caller may create application wrappers around it, but multiple workers must not
independently read the carrier or seal records. Session failure does not imply
that previously sent application work was rolled back; callers reconcile
side effects with their own operation identifiers.

Local `close` prevents new application submissions but drains previously queued
data, controls and FIN/RESET frames and their acknowledgments before sealing
CLOSE. It does not automatically finish still-open stream halves. Receiving a
peer CLOSE abandons outstanding local outbound work (which remains unconfirmed),
retains already accepted application events, and makes the final CLOSE ACK
eligible before returning the Closed event. Retained ciphertext and feedback
state permit exact CLOSE retries to be acknowledged while the caller continues
polling; no persistence or restart-level exactly-once guarantee is implied.

Native raw sockets may reflect an endpoint's own ciphertext, particularly when
both endpoints use the same IPv6 address. Each owner keeps a bounded cache of
32768 SHA-256 wire-image fingerprints, also compares exact outstanding reliable
ciphertexts and the current ACK image, and discards recognized local reflections
before trying the opposite-direction key. This cache does not replace peer
authentication, replay checking or the lifetime failed-tag limit.
