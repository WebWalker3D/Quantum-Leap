# Quantum Leap 6.1.0 tools design

## Intent

Make Quantum Leap usable between known machines with named, pinned hosts,
persistent authenticated connections, live status, and SCP-style push/pull.
The user explicitly requests QLCP, QLStatus, QLConnect, QLDisconnect, additional
useful ecosystem tools, and a QLHttp **draft only** for implementation in 6.1.1.
The prior instruction to merge ready work remains in effect.

## Implementation decisions

These are engineering choices for the requested implementation, not claims that
the user separately selected an architecture.

- Package and release version: **6.1.0**. Existing QLP5, QLS6, QLO5 and QLF5 wire
  formats remain unchanged. The former package version was 0.6.0.
- Ship a Python operator layer, with installed lowercase and requested-case
  command names and a `ql` umbrella command. The existing independent Rust
  transport remains available; the new tools require the Python package.
- QLConnect owns an actual QLS6 session in a background per-host agent. Local
  CLI invocations communicate over a private Unix-domain socket. No traffic
  keys are saved. QLStatus queries agents and distinguishes trust from liveness.
- The initial tools support POSIX and UDP over IPv4/IPv6. Each server listener
  is explicitly pinned to one client and uses its own UDP control port. This
  fits the existing fixed-peer admission API without introducing ambiguous
  public-key selection or competing raw-IP admissions.
- A bounded, versioned tools control application runs on one QLS6 stream.
  Nonce-bound heartbeats independently detect failed peers while a file worker
  hashes or transfers data. One active file job is allowed per peer session.
- Large files retain the existing QLF5 segment/checkpoint protocol on a separate
  authenticated UDP data channel. This preserves bounded memory and durable
  resume without exceeding a long-lived QLS6 connection's record budget.
  The control channel binds the exact manifest and provides a one-use rendezvous
  token. File traffic still performs QLF5 mutual pinned authentication.
- QLServe exports only its explicit directory. Remote path components are opened
  relative to descriptors without following symlinks. Remote paths cannot select
  identity files, internal transfer state, or locations above the export root.
  Writes require `--allow-write`. Existing files are never silently replaced.
- Copy success means a verified durable file receipt. Interruption preserves
  checkpoint state; rerunning the same operation reconciles progress. An uncertain
  final outcome is reported explicitly and does not become an automatic overwrite.
- Pin import is explicit; there is no automatic trust-on-first-use or network
  discovery presented as trust. Identity and config storage is owner-only,
  bounded, locked during changes, and atomically published.

## Approaches considered

Wrapping the one-shot transfer CLI alone would provide copy commands, but would
not establish a persistent connection or honest live connection status. Carrying
all model bytes on QLS6 would require application reconnection at the current
record lifetime limit and a larger change to the file engine. Persistent QLS6
control plus existing resumable QLF5 bulk transfer gives the requested tool
workflow while preserving the tested file durability rules.

## Commands

| Command | Shipped behavior |
|---|---|
| QLKeygen / ql keygen | Create or export the local ML-DSA identity; never replace a seed implicitly |
| QLTrust / ql trust | Explicit add, inspect, and remove pinned host aliases |
| QLServe / ql serve | Serve one configured peer and an explicit export directory |
| QLConnect / ql connect | Authenticate and retain a background connection |
| QLDisconnect / ql disconnect | Close an agent/session while retaining trust |
| QLStatus / ql status | Show known/trusted hosts, actual agent health and session counters |
| QLPing / ql ping | Measure a nonce-bound authenticated round trip |
| QLCP / ql cp | Copy `local-file host:relative-path` or `host:relative-path local-file` |
| QLDoctor / ql doctor | Inspect local identity, permissions, provider and configuration |

Human-readable output and `--json` are supported. Recursive synchronization,
remote shell commands, arbitrary proxying, remote deletion, automatic key rotation
and browser HTTP support are outside this release. Future tool concepts state
their purpose and dependencies in the ecosystem roadmap.

## Verification and delivery

Test two isolated local host configurations using real subprocesses and real
QL handshakes: identity/trust, listener, connection, ping/status, push, pull,
resume, disconnect, restart and unavailable peers. Exercise wrong pins, export
escape/symlink attempts, malformed bounded messages, interrupted work, duplicate
agents, stale IPC sockets and refused writes. Run the existing Python/Rust suites,
packaging checks and hosted CI before merging a feature PR.

QLHttp lives in `docs/QLHTTP_DRAFT.md`; no QLHttp runtime handler, browser adapter,
HTTP parser or executable is implemented in 6.1.0.
