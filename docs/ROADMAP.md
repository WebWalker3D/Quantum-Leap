# Quantum Leap development roadmap

These are future work items, not implemented features or promised results.
Each milestone needs explicit evidence before its claim enters the README.

## 1. Independent security and state-machine review

- Review the exact authenticated key exchange against contemporary KEM guidance.
- Model transcript agreement, replay, role confusion, state exhaustion, and
  overlapping/repeated sessions. Analyze forward-secrecy assumptions explicitly.
- Sustain fuzzing of wire parsing, bounds and authenticated transitions. Extend the
  v3 adversarial regressions and public project vectors with externally authored
  traces, concurrency models and longer campaigns.
- Extend the existing Rust/Python interoperability checks with an independently
  developed implementation and externally authored vectors, to reveal shared
  design assumptions.

Exit evidence: independently reviewed construction, documented findings and
fixes, interoperable transcripts, and sustained fuzzing results.

## 2. A transport suitable for sustained WAN traffic

V3 implements a 16-position window, selective acknowledgements, RTT estimation,
pacing and timeout congestion response. It remains a small bounded-message
profile. Evaluate larger receiver credit separately from network congestion
state, improve loss recovery only with reviewed rules, and assess the fixed
RTO/progress limits and lack of PMTU discovery under realistic conditions.

Compare goodput, latency, CPU, memory, and fairness against current TCP and
QUIC under equal link conditions, with loss, jitter, reordering, bottleneck
queues, and competing flows. Do not call a local throughput measurement a WAN
advantage. All retransmissions and repair traffic must consume congestion budget.

Exit evidence: reproducible WAN-emulation experiments and bounded-resource
tests; no unsubstantiated speed or fairness claims.

## 3. Independent message channels and object delivery

Add concurrently active channels with independent ordering rules, explicit
message/object IDs, bounded receiver credit, cancellation, and priorities.
Loss in one channel should not prevent delivery of complete messages on another.

Applications should select reliable ordered, reliable unordered, or deadline
delivery consciously. Object manifests can authenticate size, identity, and
final digest. Resume and cross-session deduplication require persistent,
application-visible state and cannot be inferred from packet replay protection.

Optional forward-error correction needs bounded coding windows and authenticated
symbols before decoding. It trades bandwidth and computation for recovery; it
does not remove congestion or the network's packet framing.

## 4. Internet reachability and path changes

- A direct Ethernet carrier using an appropriately scoped experimental link
  identifier, explicit local neighbor addressing, and separate Layer 2 testing.
  This would remove IP on the local link; it would not provide public Internet
  reachability without a compatible network or another carrier.
- IPv6 and mixed address-family interoperability where not already provided.
- Probe-based path-MTU discovery and black-hole recovery instead of a fixed
  1200-byte UDP payload requirement.
- Authenticated path validation before connection migration or multipath use.
- Explicit NAT traversal and, where needed, relaying. Retain end-to-end
  authentication through relays and account for operational cost and metadata.
- Decide explicitly whether TCP fallback is permitted in a future deployment
  profile. The current protocol has none. A blocked UDP path requires a
  permitted native-IP path or a different deployment arrangement; neither
  carrier is a universal firewall traversal mechanism.

Exit evidence: separate-network trials with documented NAT/firewall behavior,
path changes, and packet-size limits. No promise of universal connectivity.

## 5. Long-lived identity and deployment

Add authenticated naming, safe identity rotation, revocation, and recovery.
Avoid reintroducing an RSA-only trust dependency into a claimed post-quantum
authentication chain. Recovery needs its own threat model and administrative
policy; a signed record cannot prove that an operator is honest.

Fresh authenticated KEM exchanges can refresh session entropy, but the exact
ratchet needs analysis before any claim of post-compromise security. Consider
cryptographic diversity and algorithm agility only with authenticated,
downgrade-resistant negotiation and tested migration rules.

Maintain and harden the Rust implementation, add platform packaging, assess
secret handling, and develop service APIs and application adapters. Existing
browsers and arbitrary TCP applications need explicit integration.

## 6. Identity-gated private services

Build an explicit authorization policy mapping verified public keys to services
and operations. Isolate backend listeners, enforce policy before opening an
application connection, and provide revocation, recovery, observability and
bounded per-peer resource limits. An authenticated peer is not automatically
authorized to use every service.

Exit evidence: tests that unauthorized identities cannot reach the backend,
reviewed administration and recovery flows, and a deployment guide that accounts
for existing listeners. The current message protocol does not provide this
gateway or alter host firewall configuration.

## Project decisions still reserved to the owner

- Public project governance; the current license is CPAL-1.0.
- Whether the primary goal is messages, bulk objects, interactive applications,
  or a general transport; benchmarks and API choices depend on that goal.
- Whether future versions may use compatibility fallbacks beyond UDP/IP.
- The deployment and audit budget.
