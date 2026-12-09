# Quantum Leap v3 design decisions

The byte-exact contract is [PROTOCOL_V3.md](../PROTOCOL_V3.md). The [audit disposition
report](../audits/V3_REMEDIATION.md) traces V2 weaknesses to changes and limits.

## Keep native IP and explicit carriers

Native Linux mode places QLP3 directly in IPv4 protocol 253/254. This preserves
the user's requirement to avoid TCP and UDP on a suitable existing routed path.
Compatibility mode explicitly uses UDP. No mode silently falls back. IP remains
necessary across the unchanged Internet; raw Ethernet would be a separate local
link profile. Carrier IDs are bound into the cookie and signed transcript.

## Authenticate the server before revealing a client identity proof

V1's clear client pin hashes and signature made repeated identities observable
and disclosed a proof to an unverified responder. V2's fresh unsigned INIT carries
an ephemeral KEM public key. The server signs and confirms the full transcript;
the client verifies that proof before encrypting its own signature. Both ordered
identity hashes are in the encrypted client signature input. The clear server
signature omits the expected client pin, preventing that field from becoming a
client-pin testing oracle. Metadata and server identity remain visible.

This changes resource costs: a reachable unauthenticated client can trigger
server KEM/signing work. A return-path cookie is only admission evidence. A valid
AUTH tag is also insufficient to identify a client because an initiator knows
its own handshake secret. V2 independently budgets those operations and the
mandatory pinned-client signature verification.

## Make ownership and stage transitions explicit

A pending server cannot expose application Records before AUTH verification.
A provisional client can only verify ESTABLISHED before enabling application
records. One-use owners and immutable cached flights prevent fresh encryptions
with a repeated key/nonce. Python's copy/fork/thread guards protect supported
usage, not against arbitrary hostile interpreter code. Rust uses private fields,
exclusive ownership and consumed pending state. Exceptions after a nonce might
have reached the cipher never roll the counter back.

## Separate traffic roots from their derived AES keys

Each direction has a 48-byte update root, from which the current AES key/IV and
next root are derived with different labels. A disclosure confined to a derived
record key need not reveal the update chain. Root/process compromise still
reveals future epochs; no compromise-healing claim follows from symmetric
rotation. The 1024 failed-tag lifetime cap is a conservative profile choice,
not a NIST security-strength calculation.

## Bound admission without one unauthenticated session taking the receiver

The receiver keeps a finite set of source/SID contexts with separate per-IP and
global budgets and absolute expirations. Partial INIT, pending AUTH and confirmed
pre-DATA contexts all count toward capacity. Invalid fragments do not reset
other assemblies. Valid duplicates do not extend a lifetime. A confirmed client
that never starts DATA cannot permanently occupy the receiver; another bounded
handshake can proceed. Distributed sources and shared NAT create unavoidable
fairness/availability tradeoffs; they are documented rather than hidden.

## Change window, replay, epochs and timers together

V2's stop-and-wait design needs 7,627 round trips for an 8 MiB message. At a
hypothetical 100 ms RTT that is at least 762.7 seconds before handshake overhead.
V3 permits 16 chunk positions from the earliest unacknowledged chunk, never an
unbounded gap opened by selective ACKs. Canonical absolute ACK snapshots cannot
acknowledge unsent data or end the final receipt wait. A 64-record replay bitmap
and temporary previous AES material allow delayed records across epoch boundaries.

The first DATA remains gated to select a single admitted context. Subsequent
sends obey a capped congestion window, Karn RTT sampling, smoothed RTT/variance,
one retransmission timer and pacing. Timeout repairs only the earliest hole,
collapses the window and backs off. This intentionally omits fast retransmit,
ECN and large windows. Actual fairness, PMTU and routed-network behavior need
separate evidence. RFC timer principles inform this controller; QLP3 is not TCP.

Receipt creation precedes the callback; transmission follows acceptance. The
exact recent request cache can replay the final receipt for any outstanding chunk,
including a lower-index chunk that completed reassembly last. Sender success also
requires every DATA dispatch plus a matching authenticated receipt. No transport
window solves cross-session transaction uncertainty.

## Bind service and enforce application acceptance

Pinning identifies a key. V3 separately binds a literal service label into CI and
the signed transcript so reused keys cannot silently select another configured
service. A context mismatch is rejected before responder KEM/signature work.
Public pin files also receive descriptor-based integrity checks; readable public
material is still a trust anchor. Initial provisioning remains external.

The Python synchronous callback must return exactly None. A coroutine object or
Future is not acceptance, and the API cannot undo a callback's external effects.
Typed sender outcomes record a conservative potentially-effectful DATA boundary.
CLI exit3 makes an unconfirmed send distinguishable from usage2 and local error1.

## File publication is a real commit point

The CLI writes into private same-filesystem staging, fsyncs and atomically links
into a new final name. It never exposes a partly written final file or unlinks a
published path as rollback. File reads reject symlinks and nonregular objects.
Two separately named key files cannot be an atomic pair; preserve a published
seed and offer public-key export recovery. Trust in path ancestors and same-user
or root access remains an operating-system boundary.

## Evidence and constraints

Two implementations, fixed public vectors, adversarial regressions, bounded fuzz
campaigns and native CI checks provide specific evidence. They are developed
within this project and do not constitute an external audit or a security proof.
No production, router/firewall or paid infrastructure changes are part of this
revision. Git history contains no co-author trailers.
