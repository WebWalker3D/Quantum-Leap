# Quantum Leap development roadmap after V5

V5 implements bounded messages, verified objects and durable large-file transfer described in
[PROTOCOL_V5.md](PROTOCOL_V5.md). This roadmap records remaining work, not promised
features. [The V5 disposition](audits/V5_REMEDIATION.md) maps each prior item to
an implemented improvement, a narrower supported scope or an explicit deferral.

## 1. Independent security and implementation assurance

Obtain an external review of the exact authenticated KEM exchange, both state
machines, providers and application boundaries. Model transcript agreement,
role/service/carrier confusion, replay, key retention, admission and acceptance
uncertainty. Extend the bounded internal fuzz runs into sustained stateful
campaigns with retained corpora, independently authored traces and triage.

A third independently developed implementation and externally generated vectors
would test assumptions shared by this repository's Rust and Python versions.
Assess compiler/provider/hardware side channels and secret erasure separately.
Symmetric epoch rotation does not heal compromise of the traffic root or endpoint.
Any fresh-entropy ratchet needs its own reviewed construction.

Exit evidence: independent reports, resolved findings, interoperable transcripts
and reproducible campaigns. Internal review does not meet this external gate.

## 2. Sustained routed transport and fairness

V5 separates receiver credit from one aggregate byte controller, expands the
positional window to 2048 cells and repairs multiple independently proven holes.
It introduces bounded coalescing and falls back to smaller sealed records after
size failure or timeout. The [performance record](PERFORMANCE_V4.md) describes
actual controlled experiments and their limits.

Next, measure routed hosts and competing TCP/QUIC traffic under equal bottleneck,
queue, loss, jitter and CPU conditions. Cover asymmetric links, short and long
flows, differing RTTs, delayed feedback and receiver stalls. Two QL flows sharing
a userspace FIFO are a contention test; they do not prove general fairness.
Measure sustained multi-GiB/TiB transfers on real storage and routed networks.
V5 now segments files beyond the 65 MiB message and 64 MiB object bounds; its
configured quota is not itself a validated deployment size.

Validated PMTU discovery, probing and upward recovery remain separate work.
The current smaller-datagram mechanism cannot rescue a path below the base record
size and does not prove that a drop was caused by MTU. Keep repairs, probes and
future coding overhead within congestion and pacing budgets.

## 3. Durable objects and independent channels

V5 provides a durable large-file service with bounded segments, portable checkpoints,
verified prefix resume and no-replace final publication. Its manifest and operation
ID reconcile one configured file across fresh sessions and process restarts.
Receiver state retention/cleanup remains operator controlled. The protocol does
not create exactly-once business effects or automatic cross-object deduplication.
Further work includes independently validated power-loss behavior across supported
filesystems, explicit cancellation/retention policy and deployment-scale quotas.

Concurrent message channels need explicit ordering, scheduling, cancellation,
priorities and separate receiver credit. New control records must preserve the
relationship among sequence numbers, outstanding positions and key retention.
General compression, shifted/content-defined delta and FEC need independent
resource and information-leak analysis. None is currently implemented.

## 4. Reachability and path changes

IPv4 and IPv6 UDP and native protocol 253/254 are implemented. Families and carriers
are explicit and transcript-bound; there is no mixed-family migration. Still open:

- Routed NAT/firewall/provider trials and deployable path diagnostics.
- Authenticated path validation before migration or multipath.
- Explicit NAT traversal and optional relaying with end-to-end authentication,
  bounded operational cost and documented metadata.
- A local Ethernet carrier with an appropriately scoped identifier and neighbour
  policy. It would not create public Internet routing without IP.
- Any TCP compatibility mode requires a future explicit profile decision. V5 has
  no TCP dependency or fallback and does not change router/firewall configuration.

Exit evidence: separate-network observations with configurations and failures
recorded. No carrier promises universal reachability.

## 5. Identity lifecycle and deployment

Implement authenticated naming, provisioning, rotation, revocation and recovery
with an explicit administrative trust model. Do not add an RSA-only root to a
post-quantum authentication chain. Algorithm agility must authenticate negotiation
and test downgrade resistance before release. Current mutually pinned identities
require trusted out-of-band distribution and manual lifecycle management.

Improve packaging and platform support based on real deployment targets. Browser
and existing TCP applications need adapters; this message/object protocol is not
a transparent replacement for their APIs. Signing seeds remain plaintext at rest.

## 6. Identity-gated private services

A gateway needs a policy mapping keys to particular services and operations,
isolated backend listeners, safe adapters, revocation/recovery, logging and bounded
per-peer resources. Verify authorization before any backend connection. A trusted
peer signature alone does not authorize every operation, nor does the current
receiver hide existing SSH, database or HTTP listeners.

Exit evidence: unauthorized keys cannot reach the backend, reviewed administration
and recovery, and deployment tests covering the existing listeners.

## Owner-controlled decisions

The project remains CPAL-1.0. Governance, audit/deployment budget and the choice
between interactive channels, richer file scheduling and service gateways
remain owner decisions. The implemented V5 scope is concrete and testable; these
future items are not silently included in its security or speed claims.
