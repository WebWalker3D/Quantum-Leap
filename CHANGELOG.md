# Quantum Leap changes

## 0.3.0 / QLP3 — 9 December 2026

This revision develops the Quantum Leap Original Code by Blaine Bouvier. It
preserves the project's CPAL-1.0 license, attribution notices and third-party
license boundaries. The [license](LICENSE) contains the project attribution
exhibits. No co-author trailers were added to this work's commits.

- Replaced stop-and-wait delivery with a bounded 16-position selective-ACK
  window, adaptive retransmission timers, pacing and congestion response.
- Added service-bound authentication and a 16-dispatch initiator proof budget
  shared by all pre-DATA attempts.
- Added a 64-position authenticated replay window and bounded previous-epoch
  decryption material for reordered traffic across key updates.
- Hardened state ownership, provider errors, callback acceptance, carrier
  deadlines, pin integrity, command-line outcomes and atomic file publication.
- Added phase-checked cross-language fault tests, maximum-message latency
  checks, installed-distribution tests and expanded fuzz witnesses.
- Retained direct Linux IPv4 protocol 253/254 and explicitly selected UDP with
  no carrier, cipher or protocol-version fallback.

QLP3 deliberately does not interoperate with QLP1 or QLP2. Both participating
endpoints must run V3 and use the same explicit carrier and service label.
Initial identity pin provisioning remains external. This remains experimental
software without an independent external cryptographic/code audit.

The [audit disposition](docs/audits/V3_REMEDIATION.md),
[exact protocol](docs/PROTOCOL_V3.md), [security model](SECURITY.md) and
[validation evidence](docs/VALIDATION.md) document the changes and their limits.

## Earlier versions

Historical [QLP2](docs/PROTOCOL_V2.md) and [QLP1](docs/archive/PROTOCOL_V1.md)
contracts and validation records remain in the repository. Their dated results
describe those versions; they are not V3 test results.
