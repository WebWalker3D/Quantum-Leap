# QL tools control application v1

This document describes the Python operator application's 6.2.1 contract and
its backward-compatible extensions to 6.1.0. It is separate from the future
[QLHttp profile](QLHTTP_DRAFT.md). The public [tools guide](TOOLS_6_2.md)
covers normal operation.

## Layers and identity

The carrier is UDP over a concrete IPv4 or IPv6 endpoint. Each server listener
is configured with one peer pin and permitted source address. It uses the
existing QLS6 handshake service `quantum-leap/session/v6`, with no new keys,
cryptographic primitives or fallback behavior. After that handshake, the tools
application negotiates `quantum-leap/tools/1` explicitly.

One client-initiated bidirectional QLS6 stream carries application control.
Additional streams, stream termination, malformed application frames and
unexpected application messages terminate this connection. Heartbeats use
Direct messages so file preparation and ordered control replies do not block
liveness checks.

The first request is `hello` with exactly
`{"app":"quantum-leap/tools/1"}`. The response confirms `app`, `bulk:"QLF5"`,
the server's write policy and maximum file size. A connection becomes
`connected` only after negotiation and a matching fresh authenticated pong.
Trust records are checked again during use. A pin or endpoint change closes
the old session.

6.2.1 retains the exact legacy hello request and `bulk:"QLF5"` response marker,
advertising `bulk_profiles:["qlf7","qlf6","qlf5"]`. A missing profile field means QLF5 only.
An offered list has 1–8 unique ASCII alphanumeric names, each 1–16 bytes, and
must retain `qlf5` consistently with the legacy marker. Unknown future names
do not become supported profiles. A malformed offer terminates negotiation.
The client selects the highest supported profile from this authenticated offer
in order QLF7, QLF6, QLF5, before preparing the source or requesting a remote
job. Explicitly requiring an unavailable
profile fails locally. No operation changes profile after it begins.

## Control framing

Each message is a four-byte unsigned big-endian length followed by 1–8192 bytes
of JSON. The current tools implementation uses Python's canonical encoder
settings: ASCII escaping, lexicographically sorted keys, separators `,`/`:`,
no whitespace and no nonfinite numbers. A decoder re-encodes and requires an
exact byte match. This is this application's encoding rule, not a claim of
RFC 8785 JSON canonicalization. Other-language implementations need matching
encoding vectors before claiming this application profile's interoperability.

Duplicate keys are rejected. Nesting is bounded to 12 levels. Integers fit
`[-2^63, 2^64-1]`; only finite floating-point values are allowed. The retained
incremental frame buffer is at most 8192 bytes. Eight network requests and eight
local IPC requests can be pending; the outgoing framed-message queue is limited
to 16 items, in addition to QLS6's own flow/queue limits.

Requests are objects with exactly `id`, `command`, and `args`. `id` is a strictly
increasing positive integer below 2^63 within this connection; `command` is text;
`args` is an object. Replies echo the ID and carry either `ok:true,result` or
`ok:false,code,error`. Each reply corresponds to one outstanding request.

### File commands

| Command | Arguments | Result |
|---|---|---|
| `prepare` | `direction`, relative `path`, `literal`, phase `timeout`, optional `transfer_timeout`; push also includes the complete `manifest`; QLF6/QLF7 add `profile:"qlf6"`/`"qlf7"` | Prepared worker's data port, random 32-byte token, selected profile and exact manifest |
| `finish` | Current or last job `token`; optional matching `operation_id` | Actual running status or the worker's terminal result |
| `cancel` | Exact current job `token` | Cancellation requested, or an already completed result |

One active worker is permitted per listener. Cancellation keeps the slot occupied
until that worker actually exits, including across control-session turnover.
`finish` never publishes a file or fabricates a receipt. A terminal worker emits
`{"event":"bulk","token":...,"result":...}` on the same ordered stream;
this clears stale outgoing job status. A client that abandoned its local prepare
RPC cancels the matching token once the remote ready response arrives.

The QLF5 manifest has exactly `operation_id`, `size`, `digest`, `basis_size`,
`basis_digest`, and `flags`, with fixed-length lowercase hexadecimal strings for
binary values. It uses the existing QLF5 meanings. QLCP disallows a peer-selected
basis, binds the operation identifier to the remote path, and requires the data
channel's manifest to equal the control-authorized manifest before mutation.
For QLF6 the manifest additionally requires `merkle_root`, a 32-byte lowercase
hexadecimal commitment. QLF7 instead has exactly `operation_id`, `generation`,
`size`, `block_size` and `count`; it has no initial whole-file digest or Merkle
root. Its operation and generation are lowercase hexadecimal with exact lengths,
and geometry/count must be canonical. Control binds this exact source generation
before the data channel opens, while full-file hashes arrive at completion.
Other extra fields are rejected. QLF5 requests omit
`profile` for compatibility with 6.1.0 servers. A missing ready-profile field
means QLF5; any different profile from the selected request is rejected and
the exact prepared token is cancelled before the caller opens transfer resources.

## Heartbeats and closure

A heartbeat is exactly 53 bytes:

```text
"QLA1" || kind:u8 || SHA256(ASCII("quantum-leap/tools/1"))[32] || nonce[16]
```

Kind 1 is ping; kind 2 is pong. Nonces are freshly random and a pong updates
liveness only when it matches an outstanding local ping. Authentication and
replay protection come from QLS6. The normal heartbeat interval is 5 seconds;
the liveness bound is 15 seconds. A missing or stale matched pong cannot produce
`connected:true`.

Disconnect drains/ends the connection within a bounded close period. Outbound
agents then exit. Incoming servers return to listening. No operation or
connection is automatically replayed after an ambiguous failure. The transport's
finite record lifetime still applies; reconnect after exhaustion.

## Bulk rendezvous and durable transfer

`prepare` opens a separate UDP bulk socket, optionally at a configured fixed
port. The client sends `"QLR6" || token[32]`; the selected server replies with
`"QLA6" || token[32]`. The ready token is delivered through authenticated
control, then echoed in the rendezvous datagrams. The source address must match the authenticated control peer's IP.
The worker binds to the first valid token-bearing source endpoint. Replies to
duplicate probes are bounded and rate limited so a lost acknowledgement can be
recovered. Malformed or unrelated datagrams are discarded within deadlines.

The token is rendezvous authorization, not an encryption key or a replacement
for peer authentication. Legacy bulk uses unchanged QLF5 pinned handshakes,
8 MiB segments and prefix checkpoints. QLF6 uses a separate pinned QLS6
association, four logical lanes, verified shard checkpoints and both SHA-256
and Merkle commitment, as defined in [FILE_V6.md](FILE_V6.md). QLF7 uses a pinned
QLS6 association with one control and one data stream, sparse demand-driven
verification, and a final SHA-256/SRP/4 seal, as defined in [FILE_V7.md](FILE_V7.md).
All profiles enforce the authorized manifest and no-replace publication. Control remains available while the
worker hashes/transfers. Filesystem synchronization errors remain fatal; resource
cleanup cannot replace a confirmed file receipt or the original failure.

## Local RPC and storage

Local IPC uses one request/response per private Unix-domain stream socket. Its
framing and bounds match the control encoding; requests use `command,args`
without a network request ID. Allowed operations are `status`, `ping`,
`disconnect`, `prepare`, `finish`, `cancel`, and the local-only `progress` update.
Filesystem ownership/modes,
peer credentials where available, and per-role locks protect the endpoint.
Stale sockets are replaced only after ownership and inode checks; no process is
signalled using a PID read from status or a file. RPC uses one absolute monotonic
deadline across connect, send and every receive.

`progress` is never sent to the remote tools service. It reports diagnostics
from a local QLF6/QLF7 client worker to its owning agent using the exact active job
token. Its `metrics` object may contain only `verified_shards`,
`reassigned_shards`, `recovered_lanes`, `active_lanes`, `encoded_size` and
`durable_prefix`, each a nonnegative u64 integer; active lanes cannot exceed4.
It cannot replace job identity, manifest, lifecycle outcome or a receipt.
Stale tokens are rejected. Diagnostic failure cannot change a copy's outcome.
QLF7 uses the existing bounded names for its verified block count and durable
prefix; it does not fabricate QLF6 reassignment or recovered-lane statistics.
QLF7 encoded bytes count accepted literal data, not descriptor or transport bytes.

Status adds `supported_bulk_profiles` and, where learned from the authenticated
server hello, `peer_bulk_profiles`. An inbound connection does not claim to know
the client's full capabilities from the legacy hello. Session RTT/recovery
counters and current bulk diagnostics retain their documented meanings;
encoded payload bytes are not a full network traffic count.

The active home contains an ML-DSA seed, public export, versioned host database
and private runtime directory. No session traffic keys are saved. The file
service excludes this home and overlapping export roots. Remote paths never
follow symlinks or select internal `.ql*` checkpoint names. The local filesystem
and same-UID/root processes remain trusted.
