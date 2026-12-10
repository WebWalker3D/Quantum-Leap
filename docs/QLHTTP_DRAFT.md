# QLHttp application protocol — future draft

**Status: specification only. Package 6.2.1 does not implement QLHttp.** This
document proposes wire profile **QLH1**, version 1, for a future
implementation in Rust and Python. The requirements below describe that proposed
profile; they are not statements that a handler, command, browser adapter or
conformance suite already exists. Wire changes remain possible until shared
vectors and interoperability tests freeze the profile.

## 1. Purpose and scope

QLHttp gives a pinned client a bounded request/response API over an existing
[QLS6 session](SESSION_V6.md). It uses familiar methods, status codes and fields,
with explicit authority, application authorization and optional
[QSH6](SHARD_V6.md) body reuse. It adds no cryptographic primitive, key exporter,
certificate scheme, transport fallback or replacement congestion controller.

The initial profile handles complete bodies up to 16 MiB. It intentionally
requires known lengths and hashes before sending a body. Indefinite event
streams, WebSocket, CONNECT tunnels, server push, trailers, informational
responses and transparent forward proxying need separate future profiles.
Large durable files continue to use QLCP's independently versioned file profiles.

QLH1 is not HTTP/1.1, HTTP/2 or HTTP/3 wire syntax. An ordinary browser or HTTP
client cannot connect directly. This draft does not register a URI scheme or
ALPN identifier, make a QL connection an HTTPS origin, provide browser cookies
or implement CORS. A future HTTP gateway would be an explicit trusted endpoint
with a separately secured HTTP leg. It must not claim end-to-end QL protection
through a backend that terminates that protection.

HTTP terminology and method/status meanings are drawn from
[RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html). The binary framing,
limits, dispatch states and negotiation below are original QLHttp design choices.
The stricter field rules are deliberate restrictions of this initial profile.

## 2. Identity, authority and application separation

The cryptographic handshake service remains exactly
`quantum-leap/session/v6`. An endpoint selects QLHttp explicitly after that
handshake; it never guesses between QLE6, the 6.1.0 tools protocol and QLH1 from
an arbitrary application's bytes.

QLHttp's application service identifier is the ASCII constant
`quantum-leap/qlhttp/v1`. A deployment additionally configures:

- A `deployment_service` matching ASCII
  `[a-z0-9][a-z0-9._/-]{0,63}`, the existing service-label grammar, for example
  `example/catalog/v1`.
- One canonical `authority`, for example `api.example:443`.
- A 32-byte `scope_id` identifying its authorization partition. All-zero is
  permitted only when explicitly configured for a single partition.
- The allowed peer pin, methods, routes, basis objects and resource limits.

`authority` is a logical name, not a command to resolve or dial another host.
Its initial grammar is a lowercase ASCII DNS-style name followed by a required
colon and a decimal port in 1–65535, without leading zeroes. The name has 1–253
bytes; each dot-separated label has 1–63 lowercase letters, digits or hyphens
and begins and ends with a letter or digit. A trailing dot, empty label,
userinfo, wildcard, whitespace, percent escape, Unicode spelling or bracketed
IP literal is invalid. A preconfigured ASCII A-label is allowed without doing
IDNA conversion on received input. The maximum authority length is 259 bytes.
The logical port need not equal the UDP carrier port.

A server compares these values with local configuration before accepting
requests. A client verifies its configured pin and expected authority mapping.
Neither DNS resolution, a signed peer identity nor a supplied authority alone
grants permission to use a route or basis. This profile permits one authority
and scope per connection; no origin coalescing occurs.

All integers are unsigned big endian. `lp8(x)` is `length:u8 || x` and `lp16(x)`
is `length:u16 || x`, with exact lengths and no terminators. Define:

```text
APPLICATION_SERVICE = ASCII("quantum-leap/qlhttp/v1")
application_context = SHA256(
    ASCII("QLHttp/application\0") || u16(1) ||
    lp8(APPLICATION_SERVICE) || lp8(deployment_service) ||
    lp16(authority) || scope_id[32])
```

The final zero byte in each quoted domain label is literal. The receiver
computes its expected context from configuration; copying the peer's context
into the expected-value argument is invalid. These hashes bind application
meaning inside authenticated QLS6 traffic. They are not new encryption keys.

### Migration from the 6.1.0 tools agent

In 6.1.0, QLConnect owns a dedicated `quantum-leap/tools/1` application
connection behind per-alias, per-role Unix-domain IPC. That connection's single
control stream carries canonical tools JSON; its Direct traffic carries tools
heartbeats. It is not an untyped session pool. Sending QLH1 frames, opening an
HTTP exchange stream or changing the tools hello on that connection would
violate the implemented tools state machine.

The recommended future ownership key is a **service-scoped connection**:
`(configured peer/pin, role, application, authority, scope_id)`. QLHttp can reuse
6.1.0's identity provisioning, explicit host trust, private IPC discipline and
agent lifecycle machinery while establishing a separate QLS6 connection for
its own application. The authority/scope components are explicit QLHttp
configuration; tools connections retain their distinct application identifier.
Peer/endpoint trust changes must invalidate every connection derived from that
host, not just whichever application last answered status.

Extend QLStatus with typed application/authority/scope and connection identifiers,
and let QLDisconnect select one such connection or explicitly all connections
for the host. Preserve the existing tools default through an explicit API/schema
version rather than making old commands silently change scope. IPC paths should
use a bounded hash of the full ownership key; a remote authority must never
become an unchecked local pathname.

A simpler initial implementation may instead provide a dedicated QLHttp
listener/client process and UDP endpoint, with the same identity/trust store
and clear ownership reporting. The current fixed-peer listener API makes that
separation practical. Sharing one carrier/listener or multiplexing tools and
QLHttp inside one QLS6 session requires an explicitly negotiated application
router with stream allocation, quotas and cancellation rules. That router is
not present in 6.1.0 and is not implicitly specified by QLH1.

## 3. Streams, setup and fixed limits

The first client-initiated QLS6 stream, ID 1, is the bidirectional control stream
at interactive priority. Only it carries setup and control frames. The client
waits for WELCOME before opening request streams. Each subsequent odd stream
carries exactly one exchange: request on the client half, response on the
server half. Server-initiated streams and QLS6 Direct messages are invalid in
QLH1. They are not silently forwarded to another application.

Because QLS6 allows 128 client-initiated streams over a connection lifetime,
this mapping permits **127 exchanges**, including failed or canceled ones.
IDs are not recycled. QLS6's record lifetime may require reconnecting earlier.
A fresh connection uses a fresh handshake; it does not restore old keys or
automatically replay outstanding requests.

| Limit | Profile hard maximum | Suggested default |
|---|---:|---:|
| Concurrent exchanges | 16 | 4 |
| Logical body, each direction | 16,777,216 bytes | 8,388,608 bytes |
| Encoded body, each direction | 17,825,792 bytes | 9,437,184 bytes |
| Complete request/response HEAD payload | 32,768 bytes | Same |
| Encoded field section, including its count and lengths | 16,384 bytes | Same |
| Fields / name bytes / value bytes | 64 / 64 / 8,192 | Same |
| Target bytes / method bytes | 8,192 / 16 | Same |
| DATA payload | 65,536 bytes | Same |
| Control payload / sent control frames per endpoint | 1,024 bytes / 1,024 frames per connection | Same |
| Complete explicit basis | 16,777,216 bytes | At most selected logical limit |
| Retained basis objects | 2 objects, 32 MiB total per connection | Disabled |
| In-flight body buffers and codec reservations | 80 MiB per connection, both directions combined | Same |
| Exchange deadline | 300,000 ms | 30,000 ms |
| Setup deadline | 5,000 ms after QLS6 establishment | Same |

Deployment limits can be lower, never higher, in version 1. Setup proposes
`LIMITS`, exactly:

```text
max_active:u16 || max_logical:u32 || max_encoded:u32 ||
max_field_bytes:u16 || features:u16 || max_deadline_ms:u32
```

All limits are positive; `max_field_bytes` is at least 256 and `max_encoded`
is at least `max_logical`. Feature bit 0 permits QSH6, bit 1 permits its RLE1
descriptors and requires bit 0; every other bit is zero. RAW bodies are always
available. Features are permission to propose a representation, not permission
to access any basis.

HELLO payload is:

```text
version:u16=1 || client_nonce[16] || application_context[32] ||
lp8(deployment_service) || lp16(authority) || scope_id[32] || LIMITS
```

WELCOME payload is:

```text
version:u16=1 || server_nonce[16] || application_context[32] ||
hello_hash[32] || selected_LIMITS
```

Both nonces come from the existing cryptographic random provider. `hello_hash`
is SHA-256 of the complete HELLO frame. Selected numerical limits are no larger
than either endpoint's offered/local values; selected features are a subset.
Each setup frame occurs exactly once. No request is accepted before successful
setup. Unsupported versions, invalid limits or a wrong context close the
connection without a downgrade. Define:

```text
connection_context = SHA256(ASCII("QLHttp/connection\0") ||
                            complete_HELLO_frame || complete_WELCOME_frame)
```

This binding covers the selected feature set and separates body contexts across
connections. Nonces and contexts are public protocol metadata inside the
encrypted channel, not credentials to save or reuse.

## 4. Canonical frame grammar

Every frame begins with this 12-byte header:

| Offset | Bytes | Meaning |
|---:|---:|---|
| 0 | 4 | ASCII `QLH1` |
| 4 | 1 | Frame type |
| 5 | 1 | Flags, exactly zero |
| 6 | 2 | Reserved, exactly zero |
| 8 | 4 | Exact payload length, excluding this header |

QLS6 events need not align with frames. Parsers accumulate a header first,
validate the type-specific bound, and only then reserve payload storage. All
length arithmetic is checked before allocation or slicing. Unknown types,
nonzero reserved fields, payload leftovers and frames on the wrong stream are
protocol errors. Version 1 has no ignorable-extension convention.

| Type | Name | Stream/direction | Payload |
|---:|---|---|---|
| `0x01` | HELLO | Control, client | Setup grammar above |
| `0x02` | WELCOME | Control, server | Setup grammar above |
| `0x10` | REQUEST_HEAD | Exchange, client | Request grammar below |
| `0x11` | RESPONSE_HEAD | Exchange, server | Response grammar below |
| `0x12` | DATA | Exchange, either | 1–65,536 encoded body bytes |
| `0x13` | END | Exchange, either | `head_hash[32] || logical_length:u64 || logical_sha256[32]` |
| `0x20` | BODY_READY | Control, either | `stream:u64 || exchange[16] || direction:u8 || head_hash[32]` |
| `0x21` | ERROR | Control, either | `stream:u64 || exchange[16] || direction:u8 || head_hash[32] || code:u16 || disposition:u8` |
| `0x22` | CANCEL | Control, client | `stream:u64 || exchange[16] || request_head_hash[32] || reason:u16` |
| `0x23` | CANCEL_RESULT | Control, server | `stream:u64 || exchange[16] || request_head_hash[32] || state:u8` |
| `0x24` | RECEIVED | Control, client | `stream:u64 || exchange[16] || request_head_hash[32] || response_head_hash[32]` |
| `0x25` | DRAIN | Control, server | `last_admissible_stream:u64 || reason:u16` |

For direction, 0 means request and 1 means response. `head_hash` is SHA-256 of
the entire corresponding HEAD frame, including its frame header. A control
reference must match the known stream, exchange ID, direction and hash. At most
one instance of each applicable control type/direction is sent per exchange;
transport retransmission already provides reliable delivery. Fresh duplicate
controls or inconsistent references are errors, not another invocation.
A matching control arriving after a terminal decision is recorded but cannot
reopen the exchange. In particular, late BODY_READY must not restart a canceled
body, and late ERROR/CANCEL_RESULT cannot erase a verified complete response.
Contradictory claims about whether the same attempt was dispatched are errors.

## 5. Request, response and field encodings

`BODY` is exactly this declaration:

```text
encoding:u8 || logical_length:u64 || encoded_length:u64 ||
logical_sha256[32] || basis_length:u64 || basis_sha256[32]
```

Encoding 0 is RAW; encoding 1 is one complete QSH6 pack. RAW requires equal
logical/encoded lengths and a zero basis tuple. An absent basis is encoded as
length zero and 32 zero bytes. A present basis has positive length within the
selected limit and the digest of all its bytes. Empty bodies use RAW, both
lengths zero, SHA-256 of the empty string and an absent basis. Unknown encodings
are errors. Declared sizes must also fit local aggregate reservations.

REQUEST_HEAD payload:

```text
exchange_id[16] || lp8(method) || lp16(target) || deadline_ms:u32 || BODY ||
response_features:u8 || response_basis_length:u64 || response_basis_sha256[32] ||
FIELDS
```

The random, nonzero exchange ID must be unique over this connection. It labels
an attempt, not a durable business transaction. The receiver retains bounded
terminal metadata for all 127 possible attempts and rejects reused IDs.
`response_features` uses the same two feature bits, restricted to selected
features. It permits the server to choose QSH6 and, independently, RLE1 for its
response. RAW is always permitted. The response basis tuple offers at most one
explicit immutable basis; it must be absent unless QSH6 is offered.

RESPONSE_HEAD payload:

```text
exchange_id[16] || request_head_hash[32] || status:u16 ||
disposition:u8 || BODY || FIELDS
```

Exactly one final response is permitted. Status is 200–599, without a reason
phrase. Disposition 0 means `NOT_DISPATCHED`; disposition 1 means `DISPATCHED`.
A response with disposition 0 must have a 400–599 status and an empty body, and
the server must irrevocably prevent dispatch for that attempt. It may send this
early rejection after validating the request HEAD, before receiving the body.
Disposition 1 means the handler was invoked, not that a transaction was durable.

`FIELDS` is `count:u16`, followed by `count` entries:

```text
name_length:u8 || name[name_length] || value_length:u16 || value[value_length]
```

Names are nonempty lowercase ASCII HTTP token characters; uppercase letters,
colons and non-ASCII bytes are invalid. Values contain only ASCII 0x20–0x7e,
with no leading/trailing space. Empty values are allowed. Reject CR, LF, NUL,
tabs and other controls rather than repairing them. Names are ordered by their
unsigned bytes. Duplicates are forbidden except response `set-cookie`, whose
entries remain adjacent and preserve application order; never join them.

QLH1 forbids `host`, `connection`, `proxy-connection`, `keep-alive`, `upgrade`,
`transfer-encoding`, `te`, `trailer`, `expect`, and pseudo-header names.
Authority, framing and body readiness already have unambiguous typed fields.
There is no chunked transfer coding, HPACK, QPACK or shared field dictionary.
This restriction addresses the same connection-field separation discussed in
[RFC 9113, section 8.2.2](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2.2);
it does not import HTTP/2 framing.

If `content-length` is present, it is a single canonical decimal value without
leading zeroes except `0`, equal to `logical_length`. For responses to HEAD or
status 304 it can instead describe the selected representation; the actual
body must still be empty. It is prohibited on status 204. Responses with status
205 also have an empty body. `content-encoding` and `accept-encoding`, if present,
must be exactly `identity` in this initial profile. QSH6 is an explicit QL
body representation, not an HTTP content coding.

Methods are case-sensitive uppercase ASCII tokens, at most 16 bytes. GET, HEAD,
POST, PUT, DELETE and OPTIONS retain their HTTP meanings. PATCH may be enabled
by a route with an explicit media-type contract. CONNECT and TRACE are rejected;
an otherwise valid unsupported method receives 501, and a disallowed method
receives 405 with the route's allowed-method metadata. GET, HEAD, DELETE and
OPTIONS have empty request bodies in this bounded profile.

The target uses only ASCII 0x21–0x7e and is an origin-form path beginning `/`,
optionally followed by `?` and a query, or exactly `*` for OPTIONS. Absolute URIs,
fragments, raw
backslashes and control bytes are invalid. Percent escapes have two uppercase
hexadecimal digits; unreserved ASCII letters, digits and `-._~` use their
literal spelling.
Reject escapes for NUL/CR/LF, encoded slash/backslash in the path, and path
segments that become `.` or `..` after one percent decoding. Preserve query
order and repeated parameters. Authorization and routing must share one parsed
target representation; no second decode or filesystem path interpretation is
implied. These are QLHttp restrictions, not claims about every valid HTTP URI.

## 6. Body transfer, validation and dispatch

Each stream half has the sequence HEAD, zero or more DATA frames, END, then
QLS6 FIN. Every DATA frame except the last has exactly 65,536 payload bytes;
the last has the remaining positive length. This canonical segmentation bounds
frame count independently of an adversary choosing one-byte fragments. QLS6
still fragments these bytes into its own records and schedules other streams.

For a nonempty encoded body, the sender waits for matching BODY_READY before
queueing any DATA or END. The receiver sends BODY_READY only after validating
HEAD, authorization, declared limits and the complete explicit basis, and
reserving the body/codec capacity. A held basis is immutable through decode.
An empty body needs no BODY_READY and sends END immediately. Neither readiness
nor transport ACK means handler dispatch or application acceptance.

The receiver checks the encoded-byte total, END's hash/length repetition and
FIN at exactly the byte offset after END. Missing END/FIN, extra frames, excess
bytes, reset or hash failure prevents complete-message acceptance. RAW is
hashed while collecting. QSH6 is decoded with the expected context, then the
whole logical length and digest are checked again against HEAD.

The initial server buffers and verifies the complete request before invoking
its handler. It must not stream unverified request bytes into a database, shell,
HTTP backend or durable publication callback. An application needing incremental
effects requires a separately specified commit protocol. A client similarly
exposes response bytes as complete only after full response verification.

After verification the client queues RECEIVED, binding both HEADs. This tells
the server that this peer verified the response; it is not a storage receipt.
The client's successful response remains successful if later RECEIVED delivery
or connection cleanup is unconfirmed. Server receipt metadata remains bounded
until RECEIVED or the exchange deadline; response buffers can be released once
their bytes have been safely copied into the transport queue.

An exchange occupies the client's concurrency slot through verified response
completion or terminal rejection/cancellation. The server can release its active
handler/body slot after queueing the complete response and FIN, or after making
a terminal rejection. Small terminal metadata remains until connection end.
This ordering permits a new request after response completion without requiring
the opposite endpoint to have already observed a cross-stream receipt.

## 7. Explicit Shard negotiation and literal recovery

A QSH6 body is valid only when connection negotiation permits it; a response
additionally requires the request's response offer. RLE1 descriptors require
both applicable RLE1 permissions. No Zstandard support is implied. Define:

```text
shard_context = SHA256(ASCII("QLHttp/shard\0") || connection_context ||
    direction:u8 || stream_id:u64 || exchange_id[16] || head_hash[32])
```

The embedded QSH6 operation ID equals `exchange_id`; its context equals the
computed value. Its logical length/hash and complete basis tuple must match
HEAD. The response's selected basis must equal the single offered tuple, or be
absent. No peer can name a local path, search a private basis catalogue or request
cross-authority/tenant reuse. A basis identifier is not an access capability.

The HEAD hash includes the body hash and encoded length. QSH6's encoded length
does not depend on its context bytes: an encoder can first determine the recipe
and length, serialize HEAD, compute its hash, then serialize the final pack with
the expected context. It must not iterate a hash fixed point or use a placeholder
context on the wire. Decoders always verify the final binding.

Check route/basis authorization before answering whether a proposed digest is
available. Missing, stale or unauthorized bases never trigger silent RAW
substitution after HEAD. Before dispatch, a matching server ERROR for direction 0
with disposition `NOT_DISPATCHED` can explicitly reject the attempted request
representation. A caller may then choose a **new exchange ID and
stream** carrying RAW bytes with the same logical digest. Automatic fallback is
disabled by default and is forbidden on a timeout, reset or lost receipt alone.
Any service-level idempotency key remains governed by that service's contract.
A response-basis failure does not authorize repeating the original request:
the handler may already have changed state. Recovering that response needs a
separately defined application reconciliation operation.

Reference and compression sizes can expose similarities. They are off by
default for credential-bearing or mixed secret/attacker-controlled content.
No fields or cross-request dictionary are compressed. A privacy-sensitive caller
selects RAW and withholds basis offers; its body representation length depends
only on body length. Timing, lengths and endpoint metadata remain observable.

## 8. Error, cancellation, retry and shutdown semantics

ERROR codes are fixed for version 1: 1 `PROTOCOL`, 2 `LIMIT`, 3 `DEADLINE`,
4 `CANCELED`, 5 `BASIS_UNAVAILABLE`, 6 `BASIS_MISMATCH`, 7 `BODY_MISMATCH`,
8 `UNSUPPORTED`, 9 `BUSY`, 10 `AUTHORIZATION`, 11 `APPLICATION_FAILURE`.
Unknown codes are errors. Diagnostics remain local; peers do not supply arbitrary
error text to render or log. ERROR disposition is 0 `NOT_DISPATCHED`,
1 `DISPATCHED`, or 2 `UNKNOWN`. Only the server can assert a request was not
dispatched, and it must enforce that terminal state before sending the claim.
A client's response-parse failure cannot prove the request was not executed.
CANCEL reason is 3 (`DEADLINE`) or 4 (`CANCELED`). DRAIN reason is 0 (planned
shutdown), 3 (`DEADLINE`) or 9 (`BUSY`); other reason values are invalid.

An invalid authenticated frame layout, unknown frame type, bad setup/control
state or unbounded declaration closes QLHttp/QLS6. A valid, correlated exchange
that fails a local limit, basis check, body verification or deadline can receive
ERROR and be canceled while other exchanges continue. Ordinary route outcomes
such as missing resources or application validation failures use a final HTTP
status response. A malformed HEAD that cannot safely identify an exchange is
closed, not echoed in an invented success or rejection receipt.
On ERROR or an early `NOT_DISPATCHED` response, stop the local outgoing body,
RESET that half if it has not already finished, and discard bounded late bytes
using the cancellation path below. This does not require an additional CANCEL
exchange or turn an already verified response into a failure.

CANCEL asks the server to stop one exchange. The server atomically checks the
dispatch state, prevents future dispatch if it has not started, and sends one
CANCEL_RESULT: 0 `NOT_DISPATCHED`, 1 `DISPATCH_STARTED`, 2 `HANDLER_FINISHED`,
or 3 `UNKNOWN`. States 1–3 do not prove rollback. If cancellation races with an
already verified response, that response remains valid.

Each side stops producing its own exchange half using QLS6 RESET unless it has
already finished it. RESET only cancels its sender's half; the control message
requests cooperation on the opposite half. Continue polling and discard bounded
late exchange data until FIN/RESET, preserving progress for other streams.
CANCEL can overtake REQUEST_HEAD or STREAM_OPEN. The server therefore retains
a bounded tombstone for that stream/exchange/hash and rejects a subsequent
matching request before dispatch. Valid tombstones use only the 127 possible
request stream IDs; conflicting IDs/hashes are errors. The client sends at most
one CANCEL per exchange. A terminal rejection/cancellation never reopens a slot
for the same exchange ID.

The client starts an absolute monotonic deadline before preparation/encoding.
The server starts a five-second complete-HEAD deadline at STREAM_OPEN. Its
exchange deadline starts at that same event and is capped by the requested
interval and local/selected policy once HEAD is parsed. Neither timer is
refreshed by partial traffic. Check deadlines before/after codec work and immediately before
dispatch. The pure QSH6 API is not preemptible: a strict CPU-time stop requires
a bounded worker mechanism, not an assertion that a deadline interrupts hashing.

Result categories must remain distinct:

| Result | What it establishes |
|---|---|
| Local failure before any request submission | Nothing was sent by this attempt |
| Authenticated, matching `NOT_DISPATCHED` | A compliant peer terminally refused this attempt before handler invocation |
| Verified complete response | Status, fields and body were received and verified; application durability depends on the service contract |
| Timeout, disconnect, reset, incomplete response or `UNKNOWN` | Remote effects may have occurred; outcome is unconfirmed |

Do not retry merely because a method appears safe. HTTP idempotence concerns
intended effects, and automatic non-idempotent retry requires additional
knowledge; see [RFC 9110, section 9.2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.2.2).
QLHttp defaults to no automatic application retry. An explicit retry policy
needs a reproducible body, authorization and a service-defined durable
reconciliation/idempotency mechanism. A new random exchange ID alone cannot
prevent duplicated effects after reconnect.

DRAIN is sent once by the server after it has stopped admitting higher stream
IDs. Its cutoff is zero or an odd request ID in 3–255; requests above it will
never be dispatched on that connection. Lower IDs are not thereby confirmed as
accepted. The client stops opening streams and lets existing exchanges settle
within their deadlines. After settling, both sides finish the control halves
and drive QLS6 close. An abrupt control reset, premature control FIN or QLS6
failure leaves outstanding outcomes unconfirmed. Neither graceful cleanup nor
the record budget promises an immortal connection.

## 9. Flow control, resources, caching and trust

Use one QLS6 owner/event pump. Control uses interactive priority; request/response
streams use the configured normal or bulk priority. Honor enqueue backpressure
by retaining the same unsent immutable chunk and polling; do not create a new
exchange to retry a local `WouldBlock`/`BufferError`.

QLS6 returns byte credit when `poll` removes an event, not when a business handler
finishes. Consequently, a wrapper cannot claim that its downstream consumer
automatically controls QLS6 credit. Before BODY_READY it reserves enough bounded
capacity to continue pumping approved bodies even while a handler is stalled.
It stops granting readiness when capacity is unavailable. Control parsing,
timers and other streams remain runnable.

The 80 MiB body budget counts simultaneously owned raw input, encoded packs,
decoded output, queued application chunks and conservative codec workspace
reservations. Count both copies when they coexist. For the initial QSH6 APIs,
reserve at least twice the encoded length plus twice the logical length plus
8 MiB for descriptor/index/work buffers per codec job, or a higher audited
implementation-specific bound. Release unused reservation only after those
temporaries are gone. The full-basis cache has its separate 32 MiB cap. Headers,
QLS6's bounded queues,
allocator overhead and application-retained results add memory beyond these
figures. A deployment must also cap process-wide connections, jobs, memory and
CPU; this is not a universal RSS guarantee. Permit at most one concurrent codec
job per connection and keep it outside the event-pump critical section where
possible, without giving a worker access to session keys or the carrier.

The initial implementation has no shared response cache or automatic cookie jar.
Explicit basis retention is separate from treating a cached response as fresh.
Partition any retained basis by both peer pins, deployment service, authority,
scope, route/representation identity and authorization context. A SHA-256
digest alone is not a cache partition. Expired authorization or policy eviction
invalidates future offers; a held immutable basis cannot change during decode.

Apply `no-store` to future retention; this profile also disables basis offers
and QSH6 for an exchange with a `no-store` directive known at HEAD time. Content
already selected by an earlier independent operation is not retroactively
erased by that directive. The application's own retention/deletion policy must
be explicit. Any later HTTP cache needs correct freshness, validation, `Vary`,
private-response and authorization behavior under
[RFC 9111](https://www.rfc-editor.org/rfc/rfc9111.html), not just matching hashes.

Do not follow redirects automatically. A future redirect policy must validate
the destination's pin/authority and avoid forwarding credentials across scopes.
Never use a target or authority to open an arbitrary backend connection.
An HTTP gateway requires explicit route allowlists, independent backend
authentication, unambiguous content-length generation, strict field translation
and request-smuggling tests informed by
[RFC 9112, section 11.2](https://www.rfc-editor.org/rfc/rfc9112.html#section-11.2).
Peer authentication does not turn a gateway into an unrestricted proxy.

## 10. Implementation and compatibility gates

**Through 6.2.1:** this draft and ecosystem plan only; no executable QLHttp claim.
The originally proposed 6.1.1 was skipped; 6.2.0 delivered SRP/3 transfer work,
and the user-directed 6.2.1 release integrates SRP/4 progressive delivery.

**Future candidate, without a reserved package version:** freeze QLH1 after independent review; implement
bounded Rust and Python parsers and request/response state machines over the
existing session API; add an explicit native QLHttp client/server example.
Start with RAW, then enable negotiated QSH6 only after its vectors and negative
cases pass. Each advertised capability must actually be implemented. A partial
implementation must not advertise features it silently ignores.

Release evidence must include:

1. Shared exact-byte vectors for setup, heads, fields, every control and each
   body representation; independently checked context/hash calculations.
2. Split/coalesced input at every framing boundary; bounds checked before
   allocation; malformed fields, ambiguous length, partial END/FIN and unknown
   flag/type rejection; optimized Python tests.
3. Cross-language authority/scope/mode/direction/exchange substitutions, wrong
   pins, changed bases and bytes outside referenced basis extents.
4. Handler counters proving no dispatch on bad framing/hash/basis or expired
   pre-dispatch deadline; cancellation before OPEN/HEAD, during body and after
   dispatch; duplicate IDs and lost response/RECEIVED outcomes.
5. Concurrent slow consumers, exhausted reservations, one-byte QLS6 fragments,
   queue pressure, reordered controls/data, transport loss and key-epoch crossing.
6. Stream 127/lifetime exhaustion, fresh reconnect without automatic replay,
   DRAIN races, terminal cleanup and preserved successful response reporting.
7. Explicit RAW fallback after a correlated pre-dispatch rejection, and proof
   that unconfirmed outcomes do not trigger that fallback automatically.
8. Source review of trust/cache/privacy boundaries and measured peak memory/CPU
   for the configured maxima. Local tests do not substitute for external audit
   or routed-network validation.

**Later, uncommitted milestones:** separately version streaming bodies, trailers,
HTTP adapters, stronger idempotency services or cache extensions. Adding one
must define its resource/commit/trust semantics and negotiation; do not reinterpret
reserved bits or silently downgrade QLH1. The eventual package version and application
wire version 1 are separate version spaces, as are QLP5, QLS6 and QSH6.
