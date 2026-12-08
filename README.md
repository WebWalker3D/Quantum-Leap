# Quantum Leap

**An experimental post-quantum encrypted message protocol with interchangeable carriers.**

Quantum Leap gives participating applications a transport with its own
authentication, encrypted records, message boundaries, and delivery receipts.
Its default compatible mode uses existing Internet routing and ordinary UDP
sockets. Its native experimental mode carries the same protocol directly in
IPv4. Routers do not need to interpret Quantum Leap's encrypted messages.

The compatible mode retains **UDP and IP**; native mode retains **IP only**.
Both replace TCP's role for participating applications and use post-quantum
cryptography instead of RSA. This is not an IP replacement, a packetless network,
or a drop-in replacement for every existing application's networking stack.

**Status: v0.1 experimental Rust implementation with a Python reference.** The wire format and security
composition are new and unaudited. Standardized cryptographic components do not
make the whole protocol a standardized or proven secure construction. This
version establishes a working, testable foundation; it does not claim to beat
TCP or QUIC on throughput, latency, or security.

## What v0.1 provides

| Area | v0.1 profile |
|---|---|
| Peer authentication | Mutually pinned ML-DSA-65 public keys |
| Session secret | Fresh ephemeral ML-KEM-768 exchange |
| Application protection | AES-256-GCM with full 128-bit authentication tags |
| Key derivation | Domain-separated HKDF-SHA-384 |
| Traffic-key rotation | Automatic directional epochs every 1024 fresh records |
| Carrier | UDP/IPv4 by default; explicit raw IPv4 experimental mode |
| Application model | One complete binary message/file per session, up to 8 MiB |
| Reliability | Bounded stop-and-wait retransmission with pacing and backoff |
| Admission | Stateless return-path cookie before large handshake allocation |
| Framing | At most 1200 protocol bytes per carrier datagram; explicit handshake fragmentation |
| Replay handling | Authentication before replay-state changes; duplicate delivery suppression |
| Completion | Authenticated receipt after receiver acceptance |
| Tools | Identity generation, sender, receiver, and live loopback demo |

The exact wire rules and limits are in [the protocol specification](docs/PROTOCOL.md).
The [security model](SECURITY.md) explains what these mechanisms do and do not
protect. [Validation evidence](docs/VALIDATION.md) records the checks actually run.

## Quick start

The primary implementation is Rust. Install a current stable
[Rust toolchain](https://www.rust-lang.org/tools/install), then:

```bash
git clone https://github.com/WebWalker3D/Quantum-Leap.git
cd Quantum-Leap
cargo build --locked
cargo run --locked -- demo
cargo test --locked
```

The application library and binary forbid unsafe Rust. Cryptography is provided
by established crates, including RustCrypto ML-KEM and ML-DSA; this is not a
claim that every dependency has been independently audited. The Python reference
is retained for a second implementation and cross-language interoperability.

### Python reference

Use Python 3.11 or newer with a cryptography backend that supports ML-KEM and
ML-DSA. The project declares `cryptography>=50.0.0,<51.0.0`. The reference code
fails if those algorithms are unavailable; it does not replace them with mock
cryptography or RSA.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python -m quantum_leap demo
```

Both demos use real UDP sockets on loopback, fresh identities, and the real
cryptographic primitives. They validate the received bytes. They are local
correctness checks; public Internet and performance testing remain separate.

Run the tests:

```bash
python -m unittest discover -s tests -v
```

### Two separate processes (Rust)

The following is a local laboratory example. Create the two identities once:

```bash
mkdir -p .ql-demo
./target/debug/quantum-leap keygen --private .ql-demo/alice.key --public .ql-demo/alice.pub
./target/debug/quantum-leap keygen --private .ql-demo/bob.key --public .ql-demo/bob.pub
python -c "from pathlib import Path; Path('.ql-demo/input.bin').write_bytes(b'Hello through Quantum Leap! ' * 2000)"
```

Start the receiver in one terminal:

```bash
./target/debug/quantum-leap receive \
  --bind 127.0.0.1 --port 49371 \
  --identity .ql-demo/bob.key --peer .ql-demo/alice.pub \
  --output .ql-demo/received.bin --timeout 30
```

Run the sender in another terminal:

```bash
./target/debug/quantum-leap send \
  --host 127.0.0.1 --port 49371 \
  --identity .ql-demo/alice.key --peer .ql-demo/bob.pub \
  --input .ql-demo/input.bin --timeout 30
```

Then compare the results:

```bash
python -c "from pathlib import Path; a=Path('.ql-demo/input.bin').read_bytes(); b=Path('.ql-demo/received.bin').read_bytes(); print('identical:', a == b)"
```

Identity and output creation are exclusive: existing files are not silently
overwritten. Use new filenames when repeating the example.

The Python reference accepts the same commands and flags: replace
`./target/debug/quantum-leap` with `python -m quantum_leap`. The two
implementations share the seed, public-key and wire formats. After building
Rust and installing the Python reference, `python tools/interop.py` exercises
both directions with a message large enough to cross a key-rotation boundary.
Use peers from the same release; experimental intermediate commits do not
carry a compatibility guarantee.

On separate machines, each peer generates and retains its own private identity.
Exchange **only the public files**, and authenticate that exchange through a
trusted channel. Copying an arbitrary public key from an untrusted peer is not
identity verification. The private files are local secrets and are not encrypted
at rest by this prototype.

For remote use, choose an explicit listening interface and a reachable UDP
address. The sample port is only a local example, not an assigned protocol port.
The reference profile requires UDP reachability and a path that carries its
1200-byte UDP payload. It does not create NAT mappings, bypass firewalls, or
supply a TCP fallback. Loopback is the default listening scope.

## How the protocol works

### Carrier modes

| Mode | Wire carrier | Scope |
|---|---|---|
| Compatible (default) | Quantum Leap inside UDP/IPv4 | Ordinary UDP-reachable networks; no raw-socket privilege |
| Native (explicit) | Quantum Leap directly inside IPv4 protocol 253 or 254 | Controlled experiments on paths that allow the selected protocol; raw-socket privilege required |
| Direct Ethernet (future) | Quantum Leap directly in Ethernet frames | Proposed local Layer 2 profile; not implemented in this release |

The protocol engine uses a datagram interface: send bytes to a peer, receive
bytes with a source locator, and honor a timeout. Authentication, key derivation,
records, message boundaries, receipts and retries are the same in both implemented
modes. Carrier-specific bytes are outside Quantum Leap's authenticated header.
There is no silent fallback or automatic carrier selection.

Raw IPv4 is implemented for Linux. It uses the kernel's IPv4 header generation;
the Quantum Leap bytes are the IP payload and there is no UDP or TCP header.
Raw sockets require `CAP_NET_RAW` or equivalent local privileges. Start a
controlled native test with those privileges and an explicitly selected
experimental value:

```bash
./target/debug/quantum-leap demo --carrier raw-ip --ip-protocol 253
```

On separate endpoints, add `--carrier raw-ip --ip-protocol 253` to both
send/receive commands and omit `--port`; raw IP has no UDP ports. Both endpoints
must use the same experimental protocol value. An explicit `--local-ip` on
the sender can select its source address. UDP mode rejects the raw-IP option;
raw mode rejects a UDP port.

[IANA lists 253 and 254 for experimentation and testing](https://www.iana.org/assignments/protocol-numbers).
They are shared values, not an allocation to Quantum Leap. The `QLP1`
discriminator helps reject unrelated experimental payloads but grants no
exclusive use. The choice is configurable and requires explicit opt-in, as
experimental values are not permanent production identifiers. See
[RFC 4727](https://www.rfc-editor.org/rfc/rfc4727.html).

Ordinary IP forwarding does not require TCP or UDP, but an existing firewall,
NAT, or provider policy can still block raw protocol 253/254. Native mode does
not promise to work on every ordinary Internet connection. UDP is the default
because it is generally easier to deploy through existing middleboxes.

### Session and delivery

1. A small probe and stateless Retry cookie check that the initiating address
   can receive replies before the receiver allocates a large handshake buffer.
2. The peers authenticate a fresh ephemeral ML-KEM exchange with their pinned
   ML-DSA identity keys. The transcript binds roles, version, identities, and
   session material. Finished messages confirm possession of the shared secret.
3. Independently derived traffic keys protect each direction. An authenticated
   header and unique record number bind every encrypted body to its session.
   Directional keys automatically advance to a new epoch every 1024 fresh
   records. Sequence numbers never reset, and an unauthenticated record cannot
   advance the receiver's key epoch.
4. The sender divides a bounded message into encrypted fragments. Stop-and-wait
   delivery, acknowledgments, retries, and duplicate suppression reconstruct it.
5. A protected completion receipt tells the sender that the receiver accepted
   the complete message. The close exchange allows prompt cleanup, with bounded
   lingering when responses are lost.

The Internet still carries packets. The new application abstraction is a
complete message with an explicit acceptance result. Future independent
channels and object scheduling are described in [the roadmap](docs/ROADMAP.md).

## What success means

A sender success means the authenticated peer accepted the complete message
according to the protocol's acceptance callback. The reference receiver writes
its output before generating that receipt. This does **not** promise storage
durability across power loss or a machine crash.

A sender timeout does not prove the receiver never accepted the message: the
receipt may have been lost. The protocol suppresses duplicates within its
bounded session state; it does not provide durable exactly-once application
transactions across restarts or independently retried sessions.

## Deliberate limits

- Both implementations have one data fragment in flight. On a high-latency link,
  this limits throughput to roughly one fragment per round trip. It is a
  correctness baseline, not a high-performance transport yet.
- One configured peer and one message per connection. No general service
  discovery, public certificate authority, or automatic trust bootstrap.
- No 0-RTT, resumption, multipath, migration, erasure coding, automatic path-MTU
  discovery, or traffic-analysis anonymity.
- No claim of post-compromise healing. New sessions introduce new ephemeral
  KEM secrets. The automatic symmetric ratchet does not hide future keys from
  an attacker who knows the current secret. Python cannot guarantee secure
  erasure of all prior copies; Rust zeroizes owned secret material where supported.
- The handshake, transport composition, and implementation need independent
  cryptographic and network review before use with valuable secrets or as an
  Internet-facing service.

## Documentation

- [Design contract](docs/DESIGN.md)
- [Wire protocol and state machines](docs/PROTOCOL.md)
- [Security and threat model](SECURITY.md)
- [Security requirements and acceptance gates](docs/SECURITY_REQUIREMENTS.md)
- [Validation record](docs/VALIDATION.md)
- [Development roadmap](docs/ROADMAP.md)

## Standards used

The new protocol is built from established cryptographic primitives:

- [NIST FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST SP 800-227: KEM use](https://csrc.nist.gov/pubs/sp/800/227/final)
- [NIST SP 800-38D: AES-GCM](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [RFC 5869: HKDF](https://www.rfc-editor.org/rfc/rfc5869.html)
- [RFC 8085: UDP usage](https://www.rfc-editor.org/rfc/rfc8085.html)

This repository does not currently grant a software license. A license choice
is separate from making the source publicly readable.
