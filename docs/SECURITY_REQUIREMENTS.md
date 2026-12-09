# V3 security requirements and acceptance gates

The wire contract is [PROTOCOL_V3.md](PROTOCOL_V3.md). Evidence is separately
recorded in [VALIDATION.md](VALIDATION.md). An implementation requirement does
not imply independent proof that it holds for every execution.

| Requirement | Implementation / verification obligation |
|---|---|
| Memory-safe primary application | Rust forbids unsafe code; dependency and OS internals remain separate assessment |
| Mandatory content encryption | No plaintext application mode; callback accepts only mutually authenticated records |
| Mutual pinned identities | Distinct configured ML-DSA pins; transcript/role/carrier/service binding, key confirmation |
| Server first | No client signing/proof disclosure until pinned server signature and Finished verify |
| Fresh ephemeral KEM | New SID, nonce and keypair each attempt; single-use activation and no reuse after fork/copy |
| No fallback | Reject QLP1/QLP2, unknown suites and carrier mismatch; never silently adopt another profile |
| Bounded unauthenticated work | 16 proof checks per send, plus 16 total/2 per-IP contexts, exact sizes, absolute lifetimes, aggregate/per-IP work budgets |
| No nonce reuse | Private counters, consume-before-cipher, immutable cached retransmissions, no rollback on provider failure |
| Traffic-key rotation | Separate roots, 1024-record epochs, 2^20 total direction cap, authenticate-before-commit |
| Failed-tag bound | 1024 actual failed record verifications across lifetime; terminal error escapes packet-ignore paths |
| Window integrity | 16 positions, canonical ACK bitmap/count, no unsent/complete ACK, DATAseq=index, receipt/CLOSEseq=N |
| Reordered records | 64-bit replay bitmap, prior AES material only while in window, no unauthenticated epoch commit |
| Progress and recovery | Invalid/duplicate traffic cannot refresh idle timers; fresh retries only before first DATA attempt |
| Accurate acceptance | Receipt prepared before synchronous exact-result callback; any recent outstanding request can recover it; later failures preserve acceptance |
| Uncertain delivery | Typed not-sent/unconfirmed phase, no automatic new session after DATA dispatch; CLI exit3 |
| Packaging | Build sdist to wheel, include fixtures, assert installed provenance outside checkout and test entrypoints |
| Safe local publication | Regular-file/no-follow reads, restricted seeds and integrity-protected public pins, private staging, atomic no-replace commit |
| Interoperation | Fixed independent project vectors and two-way Rust/Python real transfers across epochs |
| Fuzzing | Bounded reproducible campaigns with useful state assertions; count/duration/sanitizer limits disclosed |
| Native coverage | Separate real Linux checks for 253 and 254; unprivileged skips are not native success evidence |
| External audit | Outstanding; internal reviews and testing do not satisfy this production gate |

Tests must distinguish locally injected failures, live loopback observations,
provider checks and theoretical guarantees. They must exercise failure paths
before and after application acceptance without pretending that a lost receipt
can be resolved by network retry alone.

## Private-service gateway remains separate

A future gateway could restrict backend services to explicitly authorized QLP
identities. That requires policy mapping keys to services/operations, isolated
backend listeners, revocation/recovery, safe adapters and operational tests.
The present one-message receiver does not hide existing SSH/database listeners,
configure host firewalls, provide an IP tunnel or authenticate application-level
permissions beyond the configured callback peer.

## Evidence still needed for production consideration

- Independent cryptographic construction and full implementation audit, with
  findings and verified fixes.
- Sustained parser and authenticated-state fuzzing, retained corpora and triage,
  including concurrency and platform/provider faults.
- Independently developed interoperation, operational key provisioning/rotation
  and revocation, provider/hardware side-channel and secret-lifecycle assessment.
- WAN loss, congestion and fairness experiments; NAT/firewall/MTU trials; resource
  exhaustion measurements and operational monitoring/recovery.
