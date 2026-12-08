# Quantum Leap protocol specifications

The current normative implementation contract is [QLP2 / wire version 2](PROTOCOL_V2.md),
implemented by software 0.2.0. QLP2 uses new magic, transcript labels and state
rules. Peers must run the same wire version and explicit carrier profile; no
compatibility or cipher fallback is negotiated.

The [historical QLP1 specification](archive/PROTOCOL_V1.md) describes the v0.1
baseline audited for this revision. It is retained for comparison, not as an
alternative accepted by v2.
