# V1 audit findings and v2 dispositions

Baseline: [`f59165e`](https://github.com/WebWalker3D/Quantum-Leap/commit/f59165e29d1eef46bed7e7bc64ca2baa95df8a2d),
Quantum Leap v0.1. Reviewed 8 December 2026. The scope covers the available Rust
and Python source, wire/cryptographic composition, transport/admission, carriers,
CLI/file handling and validation. Three separate internal audit passes informed
the redesign. A subsequent design review and implementation reviews challenge
the fixes. This is neither an external audit nor a complete vulnerability proof.

The baseline suites passed (16 Rust, 45 Python plus one raw-capability skip),
demonstrating why passing tests alone did not rule out these design/API gaps.
No reviewed finding established a primitive break or an unauthenticated
application-plaintext delivery bypass. Some findings require low-level embedding
misuse or local directory control; they are not all remote exploits.

## Findings and chosen treatment

Severity is a prioritization for the stated reachability, not a CVSS assessment.
The treatment column describes the v2 contract and implementation work. Exact
completed validation and final review results are recorded in [VALIDATION.md](../VALIDATION.md).

| ID | Finding and reachability | Priority | V2 treatment |
|---|---|---|---|
| QL-01 | Python reusable completion/mutable/copyable record state could repeat a GCM key/nonce in a low-level integration; shipping CLI used a single owner | High consequence, API misuse | Private one-use pending/record state; copy/deepcopy/serialization/PID/thread guards; reserve before encryption; poison uncertain provider failure |
| QL-02 | Crypto helpers exposed traffic state before client confirmation, although transport gated it | High consequence, API boundary | Server PendingAuth activates only after AUTH; client provisional state accepts only seq0 ESTABLISHED before application access |
| QL-03 | Clear stable pin hashes and client signature expose/link initiator identity before intended server proves itself | Medium, privacy | Unsigned fresh INIT, server-first proof, encrypted client AUTH; server/metadata visibility disclosed |
| QL-04 | No cumulative record-tag failure counter; repeated speculative next-key checks | Medium, integrity budget/CPU | 1024 actual failed-tag lifetime cap across epochs; terminal error; at most one speculative next root |
| QL-05 | Current 36-byte AES material also seeded future epochs | Medium, narrow key-exposure containment | Separate 48-byte directional update roots, distinct derivation labels for AES material and next root; root compromise still exposes future |
| QL-06 | Incompatible v1 epoch-schedule revision reused wire identifiers | Medium, interoperability | New QLP2 magic/version and all new cryptographic domains; no QLP1 fallback |
| QL-07 | Carrier choice was local rather than mutually authenticated | Conditional policy gap | Canonical carrier ID bound into cookie/INIT/transcript; compare with local mode |
| QL-08 | One reachable unauthenticated peer held sole handshake slot for 5.75 s, exceeding another client's 4.75 s reply waits | High, availability | Bounded parallel pre-DATA contexts, per-IP cap, finite absolute lifetimes; confirmed idle peers remain bounded candidates |
| QL-09 | Retry response loop and expensive admission/signature work lacked separate aggregate budgets | High, availability | Separate global/per-IP response, KEM/signing and client-verification token buckets; finite per-AUTH forgery cap and short response-write deadline |
| QL-10 | Conflicting pieces could reset collector state; no distinct authenticated-progress idle timer | Medium, availability | Preserve first valid piece, ignore conflicts, absolute collector/context expiry and DATA-progress idle deadline |
| QL-11 | First unauthenticated Retry could pin a failed attempt with no fresh-session recovery | Medium, availability | Up to three fresh attempts under original deadline, each with new SID/nonce/KEM; never restart after first DATA send attempt |
| QL-12 | Wildcard listener could reply from a different source address; reproduced on 127.0.0.2 | Medium, correctness | Require concrete receiver binding; no unimplemented reply-source-selection claim |
| QL-13 | Receipt sealing after callback, or CLOSE sealing after receipt, could report failure after commitment | Medium, outcome integrity | Prepare receipt before callback; send after success; entire post-confirmation close/linger is best effort |
| QL-14 | Python accepted mutable message views across hashing/waits; empty assembler completion was repeatable | Medium, API consistency | Immutable bytes input before networking; terminal empty/nonempty completion; receipt and content equality tests |
| QL-15 | Final filenames were visible while writing; error rollback could unlink a replacement | High, local directory race | Private anchored staging, fsync, atomic no-replace link; never unlink final destination as rollback |
| QL-16 | Input follows symlinks/special files; read limit does not prevent FIFO blocking; private-key permission/owner checks absent | High in privileged use | Nonblocking/no-follow descriptor open then fstat, regular/bounded reads, restrictive seed mode and effective-UID/root ownership |
| QL-17 | Partial keypair rollback could delete a published seed path | Medium, local correctness | Preserve published seed, report partial pair, provide export-public recovery |
| QL-18 | Baseline fuzz targets mostly ignored parser results; no state invariants or live254 evidence | Assurance gap | Fixed independent project vectors, record-state/assertion fuzz target, adversarial admission/delivery/file tests, live253+254 CI |
| QL-19 | PQ/provider maintenance versions and toolchain provenance needed refresh | Maintenance | Align both Cargo locks, pin tested Rust, check current RustSec ranges, and move Python to 51.0.1 with patched OpenSSL 4.1.1; report API reachability and snapshot limits |
| QL-20 | V2 review found post-acceptance CLI status printing/socket close could change process success | Medium, local outcome integrity | Best-effort completion diagnostics and close handling, including closed-pipe subprocess regression |
| QL-21 | V2 confirmed-candidate tag exhaustion could terminate the shared listener | Medium, availability; requires confirmed tuple/SID | Retire only that unselected candidate; keep other contexts and work budgets, verified with two real authenticated states |
| QL-22 | Delayed unattributed route errors from earlier admission replies could abort a selected receiver or its first receipt retry | Medium, availability | Narrow soft-route-error handling preserves cached bytes, send cap, pacing and original deadlines; fatal errors still propagate before acceptance |
| QL-23 | Rust idle SERVER collector and per-IP work cache could retain bounded state beyond their specified expiry | Low, resource contract | Receive wake times include collector/cache expiration even without more packets |
| QL-24 | Python supplied datagram sockets could be UDP-Lite while labeled UDP | Low, embedding policy | Check actual kernel socket type/domain/protocol on Linux; explicit metadata fallback; reject wrong-family and UDP-Lite descriptors |
| QL-25 | Rust KEM convenience RNG wrapper could panic on local entropy failure | Low, availability/error contract | Fallible OS entropy acquisition followed by the provider's standard KEM transform; no entropy fallback |
| QL-26 | Standalone vector checker used Python assertions removed under optimization | Low, verification tooling | Explicit mismatch exceptions; valid and corrupted fixture checks under `python -O` |

## Issues deliberately not disguised as solved

**Stop-and-wait throughput.** The local v1 experiment measured 31 DATA intervals
at 1.637 seconds with 50 ms added RTT. The calculated lossless lower bound for
an 8 MiB DATA phase at that delay is about 397 seconds with pacing. This is a
specific experimental observation and calculation, not a broad benchmark. V2
retains the model, increases the CLI default overall timeout to 600 seconds, and
makes no faster-than-TCP/QUIC claim. A window needs congestion control, ACK trust,
receiver credit, replay bitmap and epoch-retention analysis together.

**Receipt loss and cross-session effects.** A receiver can accept while its
receipt is lost. No protocol-level exactly-once transaction has been added. No
automatic fresh session follows a DATA attempt. Applications own durable
idempotency and reconciliation of an unconfirmed outcome.

**Distributed availability.** Per-IP work-cache history is bounded and can be
evicted; the global limits persist. Shared-NAT peers contend. A sufficiently
large reachable attacker can consume all admitted work or saturate a link.

**Identity lifecycle and endpoint compromise.** Pin provisioning, revocation,
credential theft, application vulnerabilities, live process compromise and
traffic analysis still require separate defenses. Symmetric key rotation does
not heal a compromised update root. Python memory erasure is not guaranteed.

**Routing and platforms.** Native IP needs a permitted path and local raw-socket
capability. IP remains the routing layer; a raw Ethernet profile is future work.
Loopback success does not prove NAT/ISP/firewall compatibility. Linux is the
verified CLI/native platform; Windows ACL and raw-socket behavior are unclaimed.

**Filesystem boundaries.** Publication assumes a trusted local filesystem with
unambiguous atomic hard-link results, trusted ancestors and no same-UID/root
attacker. NFS or other uncertain remote operation outcomes are outside the
contract. Rust destructor-only close errors and directory-entry durability
after power loss are explicitly unpromised. OS ACL policy remains trusted.

**New composition risk.** Standardized ML-KEM/ML-DSA do not prove this handshake.
The server-first design incurs cryptographic work before client identity proof;
its work budgets mitigate but cannot eliminate that tradeoff. An external
construction and implementation audit remains outstanding.

## Review record

- [V1 cryptographic audit](V1_CRYPTO.md)
- [V1 transport/admission audit](V1_TRANSPORT.md)
- [V1 application/filesystem/validation audit](V1_APPLICATION.md)
- [V2 handshake design review](V2_DESIGN_REVIEW.md)

- [V2 cryptographic implementation review and closures](V2_CRYPTO_REVIEW.md)
- [V2 filesystem/CLI review and closures](V2_FILES_REVIEW.md)
- [V2 transport implementation review and closures](V2_TRANSPORT_REVIEW.md)
- [Final integration review](V2_FINAL_REVIEW.md)
- [Dependency and upstream advisory review](V2_DEPENDENCIES.md)

The v1 reports preserve observations against their pinned baseline. Future fixes
do not retroactively change what the reviewer observed. Implementation review
findings and final validation are recorded separately so a reader can distinguish
proposed treatments from evidence about the delivered code.
