# Quantum Leap changes

## 6.2.5 / Native resolution and firewall

- Integrate shared QLDNS/1 native resolution and authenticated reader transport.
- Add experimental Python/Linux QLFW, including kernel NFQUEUE integration and opt-in native session policy.
- Retain 6.2.4 recovery and feedback scheduling, and require firewall CI before release publication.
- See [release notes](docs/releases/v6.2.5.md) for scope and limitations.

## 6.2.4 / Session performance and recovery

- Coalesce absolute stream credit and seal feedback at transmission time.
- Preserve committed ciphertext across polling deadlines and retry session handshake flights sooner within short operation deadlines.
- See [release notes](docs/releases/v6.2.4.md).

## 6.2.3 / Executable handshake assurance — 10 December 2026

- Add 13 ProVerif 2.05 scenarios covering 104 expected secrecy, agreement and
  completion outcomes, with complete compressed prover output and source hashes.
- Model active network attacks, either/both exchange-component compromise,
  identity compromise before and after completed sessions, a bounded ephemeral
  disclosure witness, and negative controls that remove each signature check.
- Require a fresh complete proof run in CI before release. Reject unknown,
  missing, timed-out and unexpected outcomes; verify archived evidence separately.
- Retain checker regressions and include all models, evidence and review material
  in the source distribution. No proof tool is needed at runtime.
- Publish the separate internal construction review, including integration and
  lifecycle findings corrected during 6.2.2 development and their regressions.
- State the ideal-KDF and primitive assumptions, bounded-negative scope and
  separation from computational proof, implementation verification and external
  audit. Preserve the 6.2.2 runtime and all existing wire/checkpoint formats.

See [release notes](docs/releases/v6.2.3.md),
[validation](docs/audits/V6_2_3_VALIDATION.md) and
[formal analysis](formal/README.md).

## 6.2.2 / Hybrid session-key establishment — 10 December 2026

- Implement QLP5 suite 2 in Rust and Python: ephemeral X25519 + ML-KEM-768,
  pinned ML-DSA-65 authentication, suite-separated transcripts, Finished,
  AUTH, records, cookies, bundles and QLS6 data/feedback lanes.
- Pin the suite through every control and file association. New `qltrust add`
  entries default to suite 2; existing trust and low-level API/CLI defaults
  retain suite 1. Both peers must select the same suite; no automatic fallback.
- Bind native IPv4/IPv6 parsing to the selected suite. Retire authenticated
  null-share attempts and close/release owners on local provider failures.
- Reject stale legacy agents for hybrid connect, ping and copy operations;
  distinguish configured policy from authenticated suite in status.
- Add 88-field deterministic independent vectors, both-language vector checks,
  negative/provider/ownership regressions, packet-observed downgrade rejection,
  impaired QLS6/QLF7 interoperability and a reproducible local cost sample.
- Add `x25519-dalek 3.0.0` and `curve25519-dalek 5.1.0` to both Rust locks.
- Explain software releases separately from handshake, session and file-profile
  identifiers; make the low-level model-copy walkthrough explicitly select
  QLF7/SRP/4 and label historical QLF5 measurements and compatibility examples.
- Distinguish QLP5 and QLS6 traffic limits, traffic-key updates and long-term
  identity-pin management; surface provider and implementation limitations.
- Raise RustCrypto dependency floors to `ml-kem 0.3.7` and `ml-dsa 0.1.3` and
  refresh both locks to include `module-lattice 0.2.6`. Record upstream
  target-specific timing-hardening scope and compatibility verification in the
  [dependency review](docs/CRYPTO_DEPENDENCY_REVIEW.md).
- Promote the previously published hybrid draft to an implementation contract;
  keep its link stable and preserve all suite-1 bytes and fixed vectors.
- Keep the published `v6.2.1` tag and artifacts immutable. Formal-model evidence
  follows in 6.2.3; this release does not claim an independent external audit.

See [release notes](docs/releases/v6.2.2.md) and
[validation](docs/audits/V6_2_2_VALIDATION.md).

## 6.2.1 / SRP/4 progressive delivery — 10 December 2026

- Add the independent Rust/Python QLF7 application over existing QLS6 sessions:
  metadata-only source preparation, bounded receiver-selected blocks, sparse
  verified caching and exact SRP/4 chunk/Merkle construction.
- Expose verified positional reads and completion without publication through
  `VerifiedReader` and `read-file`; distinguish partial source service from a
  successful full-file receipt.
- Require final whole-file SHA-256, SRP/4 seal and durable no-replace publication
  for bulk completion. Revalidate cache bytes on demand and refetch damaged
  incomplete blocks without silently repairing a committed destination.
- Prefer QLF7 in authenticated QLCP capability negotiation; retain explicit
  QLF6/SRP/3 and QLF5 compatibility and isolated checkpoint namespaces.
- Rotate drained associations with fresh keys before session limits, preserving
  sparse application state and never persisting traffic keys or counters.
- Add independent fixed vectors, cross-language progressive/restart/fault
  harnesses, operator regressions, release gates and installed-package checks.
- Move the QLHttp implementation draft to a future milestone. This release is
  SRP/4 integration; it does not include an HTTP runtime or an expXa model pager.

See [release notes](docs/releases/v6.2.1.md), [tools guide](docs/TOOLS_6_2.md),
[QLF7 contract](docs/FILE_V7.md) and [validation](docs/audits/V6_2_1_VALIDATION.md).

## 6.2.0 / SRP/3 transfer and recovery — 10 December 2026

- Fix persistent-session polling so a scheduling wake cannot discard an already
  acquired datagram; retain the legacy one-shot hard-deadline behavior.

- Add the explicit QLF6 profile in Rust and Python: receiver-adaptive grants,
  four logical QLS6 lanes, verified 64 KiB shards in bounded 8 MiB windows,
  granular durable resume, bounded reassignment and final Merkle commitment.
- Preserve conventional whole-file SHA-256, pinned peers, private checkpoints,
  anchored exports, no-replace publication and verified completion receipts.
- Improve QLS6 loss recovery with authenticated later-progress evidence while
  retaining exact-ciphertext repair, reordering tolerance and aggregate pacing.
- Let QLCP negotiate QLF6 explicitly, retain QLF5 compatibility and expose
  selected profiles and recovery diagnostics. Add low-level profile selection.
- Adapt shared primitives from Shard Rush 0.4.0/SRP/3 with independent streaming
  Merkle calculation and matching Rust/Python vectors; import no TCP/TLS engine.
- Skip the planned 6.1.1. Move QLHttp implementation to **6.2.1**; retain its
  specification without introducing an HTTP runtime.

See [release notes](docs/releases/v6.2.0.md), the [tools guide](docs/TOOLS_6_2.md),
[QLF6 contract](docs/FILE_V6.md), and [validation record](docs/audits/V6_2_VALIDATION.md).

## 6.1.0 / connected-host tools — 10 December 2026

- Add QLCP, QLStatus, QLConnect and QLDisconnect, with lowercase aliases and the
  `ql` umbrella command in the Python distribution.
- Add QLKeygen, QLTrust, QLServe, QLPing and QLDoctor for identity, explicit trust,
  serving, authenticated liveness and local diagnostics.
- Hold real QLS6 connections in private per-host agents, expose incoming and
  outgoing status, and keep file preparation independent of heartbeat processing.
- Authorize exact QLF5 file manifests over the persistent control channel and
  support resumable push/pull, bounded bulk workers and fixed or ephemeral UDP
  data ports. Preserve no-replace publication and explicit uncertain outcomes.
- Add descriptor-relative export traversal, private versioned host configuration,
  manifest-bound file stores and cooperative file-job cancellation.
- Draft QLHttp for 6.1.1 without implementing it. Document future ecosystem tools
  and the reason for each proposal.
- Adopt the requested 6.1.x package numbering from 0.6.0 while preserving QLP5,
  QLS6, QLO5 and QLF5 compatibility. Rust protocol functionality remains unchanged.

See [the tools guide](docs/TOOLS_6_1.md), [release notes](docs/releases/v6.1.0.md),
[QLHttp draft](docs/QLHTTP_DRAFT.md), and [ecosystem roadmap](docs/ECOSYSTEM_ROADMAP.md).

## 0.6.0 / QLS6 + QSH6 over QLP5 — 10 December 2026

- Add one-handshake persistent communication in independent Rust and Python implementations.
- Add reliable Direct messages, bidirectional multiplexed Streams, per-stream byte ordering,
  half-close/reset, absolute receive credit and bounded backpressure.
- Derive independent reliable and ACK protection lanes with explicit profile parameters;
  preserve V5 cryptographic defaults, wire vectors, objects and durable file checkpoints.
- Add weighted interactive/normal/bulk scheduling, aggregate congestion control/pacing,
  identical-ciphertext repairs, replay caches and bounded session lifetimes.
- Add deterministic content-defined QSH6 packs for arbitrary immutable messages/state,
  complete-basis verification, backward references, optional RLE1 and fixed RAW literal mode.
- Add session APIs, runnable mixed-mode demos, request/receipt examples, codec commands,
  cross-language vectors and a fault-injection interoperability harness.
- Preserve verified application receipts if connection cleanup later fails; report close
  confirmation separately. Do not automatically replay uncertain operations.
- Keep the resumable large-file service and model-file workflows available unchanged.

See [the application guide](docs/COMMUNICATION_V6.md), [session contract](docs/SESSION_V6.md),
[codec contract](docs/SHARD_V6.md) and [completed validation](docs/audits/V6_VALIDATION.md).
No Shard Rush C++/TCP/TLS implementation, Zstandard dependency or external benchmark claim
is imported. This remains experimental software, not an external security certification.

## 0.5.1 / QLP5 — 9 December 2026

- Reject staged-file mutation in Rust before acknowledging more progress using
  its running prefix hash.
- Reject Python staging-file changes during resume hashing and retain the verified
  metadata stamp after reopening.
- Finish verified same-inode publication recovery through Python STATUS, matching
  Rust's COMMITTED checkpoint behavior after an interrupted final journal write.
- Preserve Python CLI success and original transfer uncertainty when descriptor
  cleanup reports an error.
- Remove filesystem-clock assumptions from mutation regressions and verify that
  identical metadata timestamps cannot bypass whole-file content validation.
- Add focused regressions for all four defects and retain the existing QLP5 wire
  format, checkpoint layout and cryptographic algorithms.
- Publish checked Linux and Python artifacts with source provenance, SHA-256
  checksums and third-party notices after all required CI jobs pass.

See [release notes](docs/releases/v0.5.1.md) and
[release validation](docs/audits/V5_0_5_1.md). The 0.5.0 observations below remain
historical; they are not substituted for release-commit verification.

## 0.5.0 / QLP5 — 9 December 2026

- Added a dedicated large-file service with 64-bit sizes/offsets, bounded 8 MiB
  segments, a configurable 1 TiB receiver quota and streaming whole-file hashes.
- Applied Shard Rush-inspired RAW/ZERO/REPEAT/BASIS recipes independently to each
  segment without loading the complete model file into memory.
- Added durable, portable checkpoints and verified resume across process restart
  and Rust/Python implementation changes, with role-bound operation identifiers.
- Added no-replace final publication, staged-inode crash reconciliation, strict
  source/basis checks and precise uncertain-outcome reporting.
- Bound file responses to their requests and separated response preparation,
  sealing, durable application and transmission. Slow final hashing can use the
  phase deadline without exceeding packet retry caps.
- Added a persistent file listener, bounded delayed-receipt recovery, whole-file
  Python socket ownership and a separate selected-request deadline.
- Added an RTT time guard to fast loss and bounded handling of queued feedback
  before timeout recovery. Existing aggregate congestion and pacing limits remain.
- Updated command lines, protocol/security documentation, independent fixtures,
  installed-distribution verification and native cross-language file checks.
- Kept fuzz campaigns available as an explicit optional workflow; no Daybreak scan
  or new local fuzz/stress campaign was used to complete this revision.

QLP5 deliberately rejects older wire profiles. Upgrade both peers together.
The default services now end in `/v5`. Ordinary `send` remains bounded at 65 MiB;
standalone `send-object` remains bounded at 64 MiB; use `send-file` for larger data.
See [the V5 contract](docs/PROTOCOL_V5.md), [fixes](docs/audits/V5_REMEDIATION.md)
and [actual validation](docs/VALIDATION.md). This is experimental software.

## 0.4.0 / QLP4 — 9 December 2026

- Independently adapted Shard Rush's bounded pipeline and verified object recipes
  into Rust and Python while preserving CPAL-1.0 attribution. No TCP/TLS lanes,
  bearer-token fallback or upstream benchmark claims were imported.
- Expanded delivery to 2048 positions with separately enforced receiver credit,
  byte congestion accounting, pacing, concurrent proven-hole repair and corrected
  post-timeout recovery. Every repair uses the same aggregate budget.
- Coupled the larger flight with a 2048-position replay window and 4096-record
  key epochs, preserving global sequence numbers and existing cryptographic limits.
- Added independently authenticated two-record bundles and smaller standalone
  repair after size failure or bundled-record timeout, with Linux fragmentation
  disabled. This is not a PMTU discovery algorithm.
- Added 64 MiB verified objects, fixed-grid RAW/ZERO/BASIS/REPEAT recipes, explicit
  local basis snapshots, operation IDs and a reserved validation service.
- Raised the encoded-message limit to 65 MiB and added IPv6 UDP and native
  protocol 253/254 carriers with distinct authenticated identities for each mode.
- Synced the destination directory before file-acceptance success; visible but
  unconfirmed publications remain intact and receive no successful receipt.
- Added finite-queue physical-datagram experiments, protocol/exposure checks,
  failure-preserving measurement, relay overflow visibility and resource capture.

QLP4 deliberately rejects QLP3 and earlier profiles. Both endpoints must use V4
and the same explicit carrier and service. There is no silent fallback, partial
resume, durable cross-session deduplication or automatic identity lifecycle.
See [the disposition](docs/audits/V4_REMEDIATION.md),
[protocol](docs/PROTOCOL_V4.md), [performance](docs/PERFORMANCE_V4.md) and
[validation](docs/archive/VALIDATION_V4.md). This remains experimental software.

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
