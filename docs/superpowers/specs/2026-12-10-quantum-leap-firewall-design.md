# Quantum Leap firewall design

## User requirement

Develop Quantum Leap itself into a firewall. QL must own packet admission,
policy, connection state and pass/drop decisions. The user explicitly requires
ordinary TCP/UDP support as well as native Quantum Leap traffic. A separate
firewall merely administered over QL, or a QL-only tunnel, does not satisfy this.

## Architecture

The Python Quantum Leap package gains a firewall engine with two native inputs:

1. IPv4/IPv6 packet bytes. QL parses packets, evaluates typed rules, tracks
   permitted TCP/UDP conversations and returns accept/drop decisions. Linux
   NFQUEUE supplies packets and applies those decisions. Its attachment rules
   only deliver traffic to QL; firewall policy is not translated into nft rules.
2. Authenticated QLS6 session admission and application frames. Existing QL
   cryptography proves the configured peer before the firewall receives a peer
   identity. The same policy document specifies permitted peer fingerprints,
   directions, suite 2, Direct/Stream access and resource limits.

This is an initial Linux implementation in the existing Quantum Leap repository,
under its CPAL-1.0 license. No new cryptographic construction or wire-version
change is introduced. Existing callers without a firewall retain their behavior.

## Safety and correctness boundaries

- Explicit default deny; strict JSON, unknown-key rejection and bounded inputs.
- IPv4 and IPv6; TCP, UDP and ICMP metadata. Fragmented packets and unsupported
  IPv6 extension forms fail closed. Do not infer ports from incomplete headers.
- Engine-owned bounded state; TCP ACK flags alone never create established flows.
  Accepted new SYNs and UDP requests can open state; reverse traffic is tied to
  that state and hook scope. Denies take precedence over tracked allowances.
- Only accepted packets refresh state. Policy replacement clears legacy flows
  and revokes native sessions by generation.
- QL-looking UDP bytes never constitute verified QL identity. Only the real
  authenticated session path may construct the native peer context.
- Native denied admission sends no READY; denied application data terminates
  the session before delivery, avoiding unrecoverable Stream holes.
- Linux queue attachments omit bypass/fail-open. No host rules are installed by
  validate, inspect, demo, or rule rendering. Applying queue hooks requires an
  explicit command and root/CAP_NET_ADMIN. Never flush the host ruleset.
- Preserve QLServe's private acceptor path when exposing firewall options there.
  Retained file-worker/V5 paths and the independent Rust implementation must be
  described explicitly rather than falsely claimed to inherit Python gates.

## Public module boundaries

- `firewall_packet.py`: immutable Packet metadata and strict parse_packet(bytes).
- `firewall.py`: Policy.from_dict/load; Firewall.evaluate_ip(raw, hook=...);
  Decision(accepted, reason, rule); Firewall.open_session(fingerprint, address,
  direction, suite) returning SessionGuard; guard.check_frame(kind, size=0,
  outbound=False), guard.close(); Firewall.snapshot(); Firewall.replace_policy.
- `firewall_queue.py`: NFQueue packet/verdict adapter; queue rule renderer using
  one dedicated table; queue lifecycle. No policy decisions outside the engine.
- `firewall_cli.py`: qlfw / QLFirewall / ql firewall / quantum-leap firewall;
  validate, inspect, hooks, run and demo. Explicit apply/remove hook operations.
- `session.py`: optional firewall gate at authenticated admission and unique
  authenticated frames, plus outbound queue admission and cleanup.

## Verification

Tests must demonstrate ordinary TCP/UDP decisions and return state, unsolicited
ACK rejection, malformed/fragment rejection, expiry/capacity/rate limits,
strict policy validation and native suite-2 identity/frame admission. Exercise
real NFQUEUE TCP/UDP packet delivery inside an isolated network namespace when
the environment supports it. Never alter the active host network to run tests.

## Scope and limitations

Packet filtering is not TLS decryption or malware inspection. Ordinary TCP/UDP
does not inherit QL cryptographic protection. The initial engine is Python and
has no line-rate performance claim. NFQUEUE requires Linux networking support;
kernel hook and network-namespace test evidence must be distinguished from
in-memory verdict tests. Existing other firewall tables and flow offload may
affect the interception boundary and must be documented.
