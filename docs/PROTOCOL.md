# Quantum Leap protocol specifications

The current software release is **6.2.3**. Software versions and protocol-layer
identifiers are independent: SRP/4 file delivery uses QLF7 over QLS6 sessions,
whose authenticated establishment and record envelope use a locally pinned
QLP5 suite: suite 1 (ML-KEM-768) or suite 2 (X25519 + ML-KEM-768).
The package's earlier 0.6.0-to-6.1.0 numbering change did not rename the wire
protocols. See [the changelog](../CHANGELOG.md) for release history.

| Contract | Responsibility and status |
|---|---|
| [QLP5/version 5/suite 1](PROTOCOL_V5.md) | Implemented mutual authentication, envelope and base records; also specifies retained QLO5/QLF5 compatibility services |
| [QLS6](SESSION_V6.md) | Implemented persistent sessions, separate data/feedback protection lanes and explicit session limits |
| [QSH6](SHARD_V6.md) | Implemented content representation; used by QLF6 and explicitly selected communication modes |
| [QLF7 / SRP/4](FILE_V7.md) | Preferred QLCP profile: receiver-selected verified blocks, sparse recovery, partial reads and final whole-file sealing |
| [QLF6 / SRP/3](FILE_V6.md) | Preserved verified-window file-transfer profile |
| [QLH1](QLHTTP_DRAFT.md) | Separate HTTP-like application draft; no HTTP runtime in this release |
| [QLP5/version 5/suite 2](HYBRID_HANDSHAKE_DRAFT.md) | Implemented X25519 + ML-KEM-768 handshake, suite-bound records and QLS6 lanes |

Both endpoints must select the same carrier and suite. Low-level commands retain
suite 1 by default; select `--suite 2` at both endpoints for hybrid establishment.
New `qltrust add` entries default to suite 2; existing host entries remain suite 1.
QLCP selects a supported file profile inside an authenticated connection; that
application capability selection cannot downgrade authentication or change the
carrier. The low-level file commands retain QLF5 defaults for compatibility;
select `--protocol 7` explicitly for SRP/4, as in the [current quickstart](../README.md).

Current assurance and provider boundaries are documented in
[SECURITY.md](../SECURITY.md) and the
[cryptographic dependency review](CRYPTO_DEPENDENCY_REVIEW.md).
The [executable ProVerif analysis](../formal/README.md) and
[construction review](audits/V6_2_3_HANDSHAKE_REVIEW.md) qualify selected suite-2
properties under explicit assumptions; they do not change the wire contract.

Historical contracts remain: [QLP4](PROTOCOL_V4.md), [QLP3](PROTOCOL_V3.md),
[QLP2](PROTOCOL_V2.md), and [QLP1](archive/PROTOCOL_V1.md).
Historical [V4 validation](archive/VALIDATION_V4.md) and
[V4 performance](PERFORMANCE_V4.md) are not V5 measurements.
