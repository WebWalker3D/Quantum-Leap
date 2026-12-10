# Quantum Leap 6.1.0 local validation record

This is the prepublication local record for the connected-host tools, based on
main commit `2d0eef5e2b25f4f369217ead3c628a5a900e1d0b`. Exact-head hosted results
and merge status belong to the associated PR. They were pending when this local
record was written; local skips are not substituted for hosted evidence.

## Completed gates

| Gate | Observed result |
|---|---|
| Python full suite | 362 tests run; OK; nine reported skips |
| Optimized Python tools suite | 59 tests run; OK; six reported skips |
| Rust existing suite | 120 passed, zero failed; one privileged test ignored |
| Rust formatting, clippy, debug and optimized builds | Passed; clippy uses `-D warnings` |
| QLP5 fixed public vectors | Signatures, KEM, transcripts, AUTH, roots and epochs verified |
| QLF5/QLR5/QLC5 independent vectors | 30 verified |
| sdist-built wheel outside the checkout | 362 tests run; OK; twelve reported skips |
| Installed operator entry points | All 19 operator names returned matching 6.1.0 versions |
| Installed legacy and V6 demos | Passed with verified payload receipts |
| Independent implementation review | Concrete issues reproduced, corrected, and rechecked |

The local executor rejects `socket(AF_UNIX, SOCK_STREAM)` with EPERM. Six new
tests that require actual Unix IPC therefore skip locally: three IPC-specific
tests and three full CLI process workflows. Real authenticated UDP control,
bulk transfer and the other tools tests still run. Native raw-IP privileges are
also unavailable. The extracted distribution deliberately has no Rust binary,
which accounts for three additional skips there. Test frameworks can report
skipped subtests separately; do not derive an exact method-pass count by
subtracting these reported skip totals from the full-suite count.

The hosted workflow has a separate tools gate that **fails on any skipped tool
test**, so actual Unix IPC, two-machine CLI workflows and IPv6 must run there
before the branch is considered ready. The existing native/cross-language CI
gates are retained.

## Behaviors exercised locally

- Private identity creation, reuse, interrupted-publication repair and refusal
  to replace existing identity material; explicit pin import and fingerprint
  checks; concurrent atomic trust updates and malformed configuration rejection.
- Real QLS6 persistent control with one handshake and one control stream across
  commands, bidirectional authenticated ping, incoming disconnect/reconnect,
  stale-status rejection and trust revocation.
- Real QLF5 push and pull, IPv6, files beyond one 8 MiB segment, resumed durable
  prefixes after reopening, completed-transfer reconciliation and exact manifest
  binding before mutation.
- Lost rendezvous reply recovery, malformed endpoint discard, configured source
  address enforcement, fixed-port conflicts, quotas on the actual retained file
  descriptor and total-deadline propagation.
- Export traversal/symlink/internal-state rejection, descriptor stability across
  parent rename, no-replace publication, guarded hardlink handling and exclusion
  of the active private home in both ancestry directions.
- Exact-token cancellation, cancellation of abandoned prepare requests, retaining
  a worker slot until termination, and control responsiveness during bulk work.
- Injected cleanup failures preserve verified receipts and original failures;
  required filesystem synchronization failures remain fatal.
- Canonical/bounded framing, absolute RPC deadlines under slow-drip input and
  concurrency around starting one connection owner.

The full subprocess CLI workflows retained for hosted execution additionally
cover QLServe readiness, both incoming/outgoing QLStatus, QLConnect, QLPing,
QLCP push/pull/resume, read-only rejection, recovery after a local destination
conflict, IPv6 and QLDisconnect. This record does not claim they ran locally.

## Scope and limits

The tests are isolated; no production hosts or user data were involved. They
establish the listed behavior in these environments, not realistic-WAN speed,
Internet NAT traversal, one-TiB file completion, external cryptographic review
or universal filesystem crash guarantees. QLHttp is documentation only and has
no implementation or conformance result in 6.1.0.

Machine-readable details and artifact hashes are in
[ql61-local-summary.json](data/ql61-local-summary.json). Raw local evidence:
[Python](data/ql61-python-tests.log), [optimized tools](data/ql61-optimized-tools.log),
and [Rust build/lint gates](data/ql61-rust-gates.log).
