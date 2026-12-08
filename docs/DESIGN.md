# Quantum Leap v0.1: design contract

Status: experimental protocol with Rust and Python implementations, 8 December 2026.

## Security implementation addendum

The owner's subsequent security requirements make Rust the primary implementation
target, with the Python version retained as an executable interoperability
reference. Application code must forbid unsafe Rust; cryptographic primitives
come from established libraries. Dependency internals still require assessment.

Application plaintext is never an allowed wire mode. Peer pinning is mutual,
keys are independent of IP identity, and cipher downgrade is not permitted.
Automatically rotate directional traffic keys every 1024 fresh records using
the exact epoch schedule in PROTOCOL.md. Retain monotonic record numbers and
authenticate before committing a candidate receive epoch. A symmetric traffic
ratchet does not provide post-compromise healing; fresh KEM entropy requires a
new session.

Include malformed-input regression tests, coverage-guided fuzz targets, and
interoperability checks between implementations. Record actual fuzz duration
and results; a short run is not an extensive external security evaluation.
An independent external security audit is a production acceptance requirement
that remains outstanding until an external review actually occurs.

## Carrier addendum approved during implementation

The owner proposed a carrier-independent core with raw IP as an experimental
mode and UDP as its compatible mode. Add a Linux raw-IPv4 adapter, explicitly
selected with experimental IP protocol 253 or 254. These are shared experiment
values, not a Quantum Leap allocation. UDP remains the default; neither carrier
falls back silently. The security/record/message bytes remain identical.

The raw adapter requires local raw-socket permission and a path that permits
the selected IP protocol. It does not require router firmware changes, but
cannot promise passage through all NAT/firewall policies. The original
no-privileges statement below applies to the UDP reference profile. Raw
Ethernet is a further local-network carrier direction, not part of the first
implemented extension. Native raw-IP validation must be reported separately
from ordinary UDP tests and cannot be claimed when host capabilities prevent it.

## Agreed scope

Quantum Leap replaces TCP's transport behavior and RSA's cryptographic roles
for participating applications. The compatible carrier retains UDP and IP
without raw-socket privileges. The explicit native carrier retains IP, uses
experimental protocol 253 or 254, and requires local raw-socket permission.
Neither carrier requires router firmware changes. This is a new protocol
proposal, not a claim of proven novelty, security, performance superiority,
or an IP replacement.

Version 0.1 must include a working Rust implementation and Python reference,
exact wire documentation, executable tests, and two-process message/file transfer.
It is deliberately a small research baseline. Do not claim an implemented
feature when it exists only in the roadmap.

## Fixed constraints

- Project name: Quantum Leap; Python package: `quantum_leap`.
- Wire magic: `QLP1`; wire version: 1; a single mandatory suite, no fallback.
- Python >=3.11; `cryptography>=50.0.0,<51.0.0`; standard-library unittest.
- Real ML-KEM-768, ML-DSA-65, AES-256-GCM with 128-bit tags, HKDF-SHA-384.
- All application bytes are encrypted and authenticated before delivery.
- Both peers use explicitly pinned ML-DSA public keys. No implicit first-use trust.
- Fresh client ephemeral ML-KEM keys per session; mutual transcript authentication.
- Complete canonical handshake binds version, suite, session ID, peer identities,
  nonces, and ephemeral KEM material; roles use distinct domain labels.
- Require key confirmation before application delivery. No 0-RTT or resumption.
- Maximum carrier payload: 1200 bytes, including the Quantum Leap header and tag.
- Fragment large handshake messages at this layer; do not deliberately rely on IP
  fragmentation. Paths unable to carry the selected carrier's 1200-byte Quantum
  Leap payload are outside v0.1.
- Pre-handshake return-path cookie; bounded reassembly and timeouts; no large
  response before cookie verification. Cookie proof is not identity proof.
- Separate sending/receiving traffic keys and monotonically increasing record
  numbers; authenticate headers; no nonce reuse when plaintext/AAD changes.
- Authenticate before updating replay state or allocating payload reassembly.
- Session-wide record budget <=2**20 per direction; fail closed at exhaustion.
- Automatic directional traffic-key epoch change every 1024 newly encrypted records.
- Bounded messages: <=8 MiB; bounded outstanding/partial messages and fragments.
- Reliable message boundaries, duplicates suppressed, explicit completion receipt.
- Retries are bounded and back off; sending is paced. Conservative stop-and-wait
  is acceptable for the initial reference profile, but must be labeled honestly.
- Support a live UDP loopback demonstration and separate sender/receiver CLI.
- No outside deployment, infrastructure changes, paid resources, or messages to others.
- No `Co-authored-by` or other co-author trailers in any Git commit.

## Cryptographic handshake direction

Use a signed ephemeral-KEM exchange built from the standardized primitives,
not a newly invented cipher. A small probe/Retry validates the return path.
The client's signed Hello binds both pinned identities, its fresh nonce, session
ID, and ephemeral ML-KEM public key. The server encapsulates to that key and
authenticates the complete transcript with its own ML-DSA signature and a
Finished MAC. The client verifies the server and returns its Finished MAC.
The server confirms establishment in a protected record. All traffic secrets
are domain-separated by role, purpose, and the agreed transcript.

Canonical lengths and encoding must be fixed in implementation and documented.
Retransmitted handshake flights must be idempotent: never regenerate incompatible
KEM state when answering duplicates. Reject conflicting fragments. A repeated
or replayed handshake must not recreate an already-used traffic-key/nonce pair.

The Python reference must not claim secure memory erasure. Deleting references
is best effort; forward-secrecy claims are conditional on ephemeral key deletion
and endpoint integrity. Rust should zeroize owned secret buffers where supported,
without claiming every platform or dependency copy is provably erased. No
post-compromise recovery is claimed. Establish a new session for fresh KEM
entropy and before reaching the session record budget.

## Endpoint transport

Applications send complete bounded binary messages. The first CLI profile sends
one message/file per connection to one configured peer and exits after an
authenticated completion exchange. The outer IP header, optional UDP header, sizes, timing,
and initial handshake fields are visible. The encrypted record body contains
message identity, fragment offset/total, acknowledgments, and application bytes.

Use a simple, auditable sender state machine before optimizing throughput. A
conservative paced stop-and-wait profile is acceptable, including a bound on
handshake retransmissions. If full independent-channel multiplexing, receiver
credit negotiation, migration, PMTU discovery, NAT traversal/relaying, FEC, or
adaptive congestion control is absent, place it in the roadmap rather than the
implemented-feature list. Receiver admission limits are not general flow control.

The reference server must bind loopback by default. Listening on an external
interface is an explicit user choice. WAN use requires a reachable path for
the selected carrier; blocked traffic and arbitrary NAT mappings remain outside
the protocol's control.

## Validation requirements

Test real ML-KEM agreement and ML-DSA transcript signatures; wrong pins and
tampered authentication; wrong versions and truncated/oversized input; AEAD
tampering including AAD; replay and reflection; nonce/key separation; record
exhaustion; message reassembly under duplicates/reordering/loss; conflicting
fragments and bounded memory; malformed input not crashing the receiver;
handshake retransmissions; and a timeout against an absent peer.

Run an actual UDP integration transfer with fresh keys and compare exact bytes
and SHA-256 digests. Exercise deliberate packet loss and lost completion/ACKs.
Distinguish local or simulated evidence from public Internet interoperability,
formal security analysis, or comparative performance benchmarks.

## Primary references

- ML-KEM: https://csrc.nist.gov/pubs/fips/203/final
- ML-DSA: https://csrc.nist.gov/pubs/fips/204/final
- KEM use: https://csrc.nist.gov/pubs/sp/800/227/final
- AES-GCM: https://csrc.nist.gov/pubs/sp/800/38/d/final
- HKDF: https://www.rfc-editor.org/rfc/rfc5869.html
- UDP deployment/congestion requirements: https://www.rfc-editor.org/rfc/rfc8085.html
- Relevant transport precedent: https://www.rfc-editor.org/rfc/rfc9002.html
- ML-KEM API: https://cryptography.io/en/50.0.0/hazmat/primitives/asymmetric/mlkem/
- ML-DSA API: https://cryptography.io/en/50.0.0/hazmat/primitives/asymmetric/mldsa/
