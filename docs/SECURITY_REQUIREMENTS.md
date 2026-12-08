# Security requirements and acceptance gates

These requirements come from the project's owner. The implementations are
experimental; this document distinguishes protocol behavior from the evidence
needed to consider a production deployment.

| Requirement | Implementation or acceptance condition |
|---|---|
| Memory-safe application implementation | Primary implementation in Rust with unsafe application code forbidden; evaluate dependency internals separately |
| No plaintext application mode | Only authenticated encrypted RECORD bodies can reach the delivery callback |
| Mutual cryptographic authentication | Both identities explicitly pinned; both roles bound into the authenticated handshake |
| Ephemeral session keys | Fresh ML-KEM exchange for every connection; secure deletion remains a lifecycle assumption |
| No silent weaker fallback | One mandatory suite; wrong versions/suites rejected; carrier selection explicit |
| Minimal unauthenticated work | Fixed parsing limits, stateless source cookie, one bounded collector, hard deadlines and bounded replies |
| Cryptographic identity independent of IP | ML-DSA public key is the identity; network address is a delivery locator and cookie input |
| Automatic traffic-key rotation | New directional material every 1024 records; no sequence reset; authenticate before committing receive epoch |
| Fuzz testing | Reproducible malformed-input tests and coverage-guided Rust targets; record actual execution in VALIDATION.md |
| Independent security audit | Outstanding external production gate; internal agent reviews and tests do not satisfy it |

## Protection claims

The design targets content interception, active tampering, unauthenticated
injection, peer impersonation, and session replay under its cryptographic and
endpoint assumptions. Post-quantum key establishment is intended to protect
recorded ciphertext against future quantum attacks on older public-key systems.
These are design goals with limited implementation evidence, not a proof that
the system is unhackable.

IP spoofing does not establish the pinned peer's identity. It can still be used
to send malicious or distracting traffic. Return-path cookies, size limits,
reply budgets, and timeouts mitigate particular denial-of-service mechanisms;
they do not keep a saturated link available or make authentication work free.

Quantum Leap has no TCP handshake, so TCP SYN handling and TCP sequence numbers
are absent from its own transport. That does not remove the analogous attack
surface in Quantum Leap's parser, admission logic, handshake and session state.
The meaningful comparison is with current authenticated encrypted transports,
not only with an unencrypted TCP socket.

The protocol does not fix malware, stolen signing keys, application bugs,
incorrect authorization, or compromised trust bootstrap. A known-current-secret
attacker can derive later symmetric epochs; fresh authenticated KEM entropy and
the end of compromise are necessary for stronger recovery claims.

## Private-network gateway direction

A gateway could expose an application only to permitted Quantum Leap identities.
That requires an explicit authorization policy mapping keys to services and
operations, isolation of backend listeners, service adapters, safe credential
handling, and operational recovery. Authentication alone is not authorization.

The current reference receiver admits one configured peer to one bounded
message callback. It does not configure host firewalls, hide existing SSH or
database listeners, implement an IP tunnel, or automatically convert a server
into a Quantum Leap-only network. Those are separate gateway features.

## Production acceptance evidence still required

- External cryptographic and implementation review, with public or otherwise
  reviewable findings and verified fixes.
- Long-running coverage-guided fuzzing and protocol-state fuzzing, retained
  corpora and crash triage, including adversarial concurrency.
- Independent interoperation beyond the two implementations developed here.
- WAN congestion/fairness testing, realistic NAT and firewall trials, resource
  exhaustion testing, and platform/secret-lifecycle assessment.

Short local test and fuzz runs are useful engineering checks. Their bounded
scope must remain visible in any security or deployment claim.
