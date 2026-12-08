# Quantum Leap security model

## Status and reporting

Quantum Leap v0.1 is an experimental protocol with a Rust implementation and
a Python reference.
It has not received a formal security proof, an independent cryptographic
audit, broad interoperability testing, or production deployment validation.
Using NIST-standardized algorithms does not confer NIST approval on this
protocol, software, or its cryptographic module.

Report reproducible issues to the repository maintainer. Do not include private
identity files, shared secrets, or other users' confidential data in public
reports. No dedicated private reporting address has been established here.

## Intended attacker model

The design aims to resist a network attacker who can read, inject, modify,
reorder, duplicate, delay, and drop carrier datagrams. Its public-key primitives
are designed for resistance to known classical and quantum cryptanalytic
attacks, under the assumptions of those algorithms. Availability against an
attacker who can indefinitely drop packets is impossible.

The endpoint operating systems, random-number generators, cryptographic
library, and initial public-key pins are trusted. The protocol does not defend
against a compromised endpoint, stolen signing key, malicious application,
corrupted trust bootstrap, or a break of the selected primitives.

## Trust and authentication

Each peer is explicitly configured with the other peer's ML-DSA-65 public key.
A self-generated key or fingerprint is an identity label, not proof that the
key belongs to a particular person, organization, or hostname. Users must
authenticate the initial exchange of pins independently.

The v0.1 protocol has one suite and one supported version. Unsupported values
are rejected. There is no silent fallback to RSA, an unauthenticated handshake,
or plaintext. The initial probe/Retry exchange is not identity authentication;
its purpose is return-path validation and resource admission.

ML-KEM establishes a secret. ML-DSA authenticates the exchange. AES-GCM protects
subsequent data. None of these roles can be omitted because another one exists.
Every handshake signature and Finished value is tied to the canonical
transcript described in [the wire specification](docs/PROTOCOL.md).

## Forward secrecy and key lifecycle

The client creates a fresh ephemeral ML-KEM key for each session. The server
creates fresh encapsulation randomness and authenticates the exchange.
Traffic keys are separated by direction and purpose. Previous traffic is
intended to remain confidential after later identity-key exposure, assuming
the ephemeral session material was not retained or compromised.

The primary application is Rust and forbids unsafe application code. Owned
secret material uses zeroization where supported. This narrows certain memory
corruption and retention risks but does not establish correctness of the
protocol, every dependency, or the execution platform.

The Python reference's memory management cannot guarantee that every copy of a secret is
securely overwritten. Dropping references is best effort. The prototype must
not be used as evidence of secure zeroization or unconditional forward secrecy.

Directional traffic material automatically ratchets every 1024 newly encrypted
records. Sequence numbers remain global and monotonic. A receive-side next
epoch is only committed after a valid authentication tag; far-future epoch
requests are rejected before an unbounded sequence of key derivations.

The profile bounds each direction's record budget at no more than
2**20 encrypted records and ends the connection rather than rolling the nonce
counter back. It has no session resumption and does not restore traffic keys
after a restart. Fresh sessions perform new key establishment.

Deriving later epochs from a compromised traffic secret does not restore secrecy. Quantum
Leap v0.1 does not claim post-compromise recovery or protection against an
attacker who still controls an endpoint. Identity-key replacement currently
requires a new, independently authenticated public-key pin.

## Record protection and replays

AES-256-GCM uses a full 128-bit authentication tag. The 256-bit key size is not
a claim of 256-bit authentication security or a single end-to-end quantum
security level for the whole system.

Sending and receiving keys are distinct. Record numbers are monotonically
allocated for fresh encryption. An exact cached ciphertext may be resent;
changing plaintext or authenticated header bytes while reusing its nonce is
forbidden. Any retransmission scheme must respect that distinction.

An unauthenticated packet cannot advance replay state or authorize message
allocation. Duplicate authenticated records can trigger a cached response
when reliability requires it, but cannot cause a second application delivery.
The bounds and replay behavior of the reference stop-and-wait state machine
are specified explicitly; it is not a general unordered multipath receiver.

## Resource and denial-of-service limits

The receiver validates a return-path cookie before accepting large handshake
fragments. Cookies bind the source address and connection context and expire.
They do not identify the sender and are not a complete denial-of-service defense.

Handshake messages, fragment counts, message sizes, retransmission counts, and
deadlines are bounded. The reference server accepts one configured peer/session
at a time. Partial progress cannot authorize unbounded memory or an indefinite
session. The maximum application message is 8 MiB.

An on-path attacker or a sender able to receive cookies can still occupy the
single session, consume verification work, or force timeouts. Production-scale
admission control, aggregate rate limits, fair scheduling across clients, and
CPU/memory accounting require additional engineering.

## Metadata and privacy

Application contents and established-session control records are encrypted.
The IP delivery header, UDP header in compatible mode, sizes, timing, and initial handshake
fields are observable. The protocol offers no anonymity, cover traffic, or
general traffic-analysis resistance. Stable peer identifiers in the handshake
can be linkable.

The destination must remain routable through the unchanged Internet.
Encrypting the application data does not conceal the outer destination from
the forwarding infrastructure.

## Raw-IP carrier boundary

Native mode is an explicit Linux raw-IPv4 profile using experimental protocol
253 or 254. It does not use UDP/TCP, but it still uses IP and is subject to
existing network filtering. These shared experimental values are not owned
by this project and must not be represented as a permanent allocation.

The raw receiver validates the IPv4 framing and selected protocol before
passing Quantum Leap bytes to the same authenticated protocol engine. Source
locators use the IPv4 source and a zero port in the existing cookie encoding.
An IP source address is never an authenticated peer identity. The raw carrier
has no silent UDP fallback, no port mapping, and no automatic NAT traversal.

Raw sockets require local privilege. The ordinary UDP profile does not.
Do not grant broad raw-network capabilities to an unrestricted system-wide
Python interpreter merely to run this experiment; use an appropriately
isolated privileged process or test environment.

## Delivery and local files

An authenticated completion receipt attests to successful receiver acceptance.
The reference CLI runs its output callback before returning that receipt.
This is not a durable distributed transaction and does not guarantee that bytes
will survive a subsequent crash or power failure. A sender timeout can coexist
with receiver acceptance if the receipt is lost.

Local private keys are stored without password encryption. Private files are
created with restrictive permissions where the platform supports them.
Existing identity and output files are not silently overwritten. Public pins
are safe to distribute for verification; private identity material is not.

## What has and has not been evaluated

See [the validation record](docs/VALIDATION.md) for exact commands and results.
Unit tests and live loopback transfers can expose implementation defects; they
do not prove resistance to all active attacks, quantum cryptanalysis,
implementation side channels, or wide-area congestion interactions.

Before production use, the project needs a complete external handshake review,
state-machine analysis, fuzzing, independent interoperable implementations,
dependency and platform assessment, and realistic network experiments. Those
are development requirements, not accomplishments claimed by v0.1.

## Primary references

- [NIST ML-KEM standard](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST ML-DSA standard](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST recommendations for KEMs](https://csrc.nist.gov/pubs/sp/800/227/final)
- [NIST AES-GCM recommendation](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [HKDF](https://www.rfc-editor.org/rfc/rfc5869.html)
