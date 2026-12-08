# Quantum Leap v0.1 Implementation Plan

> **For agentic workers:** Use superpowers:subagent-driven-development to implement
> this plan. The user has authorized implementation and supplied the target
> repository. Proceed without another design-approval pause.

**Goal:** Build a documented, tested post-quantum message transport with native
IPv4 and compatible UDP carriers, a Rust implementation and Python reference.

**Architecture:** Pinned ML-DSA peer identities authenticate an ephemeral ML-KEM
handshake. A bounded encrypted record/message layer runs over a common carrier
interface; the profile prioritizes a small auditable state machine.

**Tech Stack:** Rust/RustCrypto, Python 3.11+, cryptography 50.x, unittest,
coverage-guided libFuzzer targets, UDP and Linux raw IPv4 sockets.

**Spec:** `docs/DESIGN.md` (binding design contract), `docs/PROTOCOL.md` (exact
wire specification, written alongside the implementation).

## Global Constraints

- Project name: Quantum Leap; Python package: `quantum_leap`.
- Wire magic: `QLP1`; wire version: 1; a single mandatory suite, no fallback.
- Python >=3.11; `cryptography>=50.0.0,<51.0.0`; standard-library unittest.
- Real ML-KEM-768, ML-DSA-65, AES-256-GCM with 128-bit tags, HKDF-SHA-384.
- Maximum carrier payload: 1200 bytes, including the Quantum Leap header and tag.
- Both peers use explicitly pinned ML-DSA public keys. No implicit first-use trust.
- Bounded messages: <=8 MiB; bounded outstanding/partial messages and fragments.
- No `Co-authored-by` or other co-author trailers in any Git commit.

## Review Focus

- Lost handshake/completion responses: retry idempotently without new incompatible secrets.
- Unauthenticated high record numbers: cannot poison replay state before AEAD succeeds.
- Conflicting or huge fragments: reject with bounded memory; receiver stays available.
- Lost final acknowledgment: do not report success unless the peer confirmed acceptance.
- Backend capability: fail clearly if ML-KEM/ML-DSA is unsupported; never substitute a mock.

### Task 1: Implement and validate the reference protocol

**Files:**
- Create: `quantum_leap/{__init__,__main__,crypto,wire,transport,cli}.py`.
- Create: `tests/test_crypto.py`, `tests/test_wire.py`, `tests/test_transport.py`.
- Create: `pyproject.toml`, `docs/PROTOCOL.md`.

**Interfaces:**
- Consumes: the constraints and handshake/transport behavior in `docs/DESIGN.md`.
- Produces: `python -m quantum_leap keygen`, `send`, `receive`, and `demo`.
- `keygen --private <path> --public <path>` creates a private identity and public pin.
- `receive --bind <ip> --port <port> --identity <private> --peer <public> --output <path> --timeout <seconds>` receives one binary message.
- `send --host <ip> --port <port> --identity <private> --peer <public> --input <path> --timeout <seconds>` transmits it and requires an authenticated receipt.
- `demo` runs actual UDP loopback with fresh ephemeral demo identities and checks bytes.
- `python -m unittest discover -s tests -v` runs all meaningful security/protocol checks.

- [x] Add adversarial and round-trip tests for the exact constraints above; demonstrate
  a missing-code failure before implementing each cohesive module.
- [x] Implement real cryptography, canonical framing, authenticated handshake,
  return-path validation, encrypted records, and bounded reliable message transport.
- [x] Implement CLI identity creation, separate send/receive, and loopback demo.
- [x] Document exact field encodings, sizes, state transitions, KDF inputs,
  nonce/record limits, retries, timeouts, trust assumptions, and known exclusions.
- [x] Run unit/integration tests and record commands/results.
- [x] Commit only Task 1 files with a concise summary and real newline bullets;
  no co-author trailer. Do not push.

### Task 2: Separate compatible and native carriers

**Files:**
- Create: `quantum_leap/carriers.py`, `tests/test_carriers.py`.
- Modify: `quantum_leap/cli.py`, the socket factory in `quantum_leap/transport.py`.

**Interfaces:**
- Consumes: existing socket-like send/receive interface and unchanged protocol bytes.
- Produces: `carriers.udp()` and `carriers.raw_ip(protocol)`.
- CLI: `--carrier {udp,raw-ip}` defaults to UDP; `--ip-protocol {253,254}` is
  required only for raw mode. UDP requires a port; raw mode rejects ports.

- [x] Implement strict IPv4 decapsulation, source normalization, explicit
  experimental-number selection, bounded receive filtering, and clear capability errors.
- [x] Add carrier parsing/selection/deadline tests and capability-gated native
  loopback integration. Do not equate an unavailable-capability skip with a pass.
- [x] Keep the security and delivery engine shared. Do not add a silent fallback.
- [x] Review the carrier boundary and document Linux/native reachability limits.

### Task 3: Rust implementation, key rotation and fuzzing

**Files:**
- Create: `Cargo.toml`, `Cargo.lock`, `src/`, `fuzz/`, `tools/interop.py`.
- Update: Python record implementation and rotation/malformed-input tests.
- Update: `docs/PROTOCOL.md` with the precise traffic-key epoch schedule.

**Interfaces:**
- Produces: safe Rust library/binary speaking the same QLP1 bytes as Python.
- Both implementations share raw identity seeds/public pins and carriers.
- Every direction rotates traffic material after 1024 fresh records; sequence
  numbers stay monotonic and candidate receive keys are committed only after AEAD.

- [x] Implement Rust core and CLI with established cryptographic crates and
  `#![forbid(unsafe_code)]`; validate using real KEM/signatures, not subprocess stubs.
- [x] Implement identical key epochs in Python and Rust; check fixed KDF vectors,
  boundary transitions and failed-authentication rollback behavior.
- [x] Run transfers in both Python/Rust directions across a rotation boundary.
- [x] Add bounded malformed-input corpora and coverage-guided fuzz targets;
  record what was run and distinguish it from an external audit.
- [x] Independently review the implementation and preserve accurate limits.

### Task 4: Review, document, and deliver

**Files:**
- Update: `README.md`, `docs/DESIGN.md`, `docs/PROTOCOL.md`.
- Create: `SECURITY.md`, `docs/ROADMAP.md`, `docs/VALIDATION.md`, `.github/workflows/tests.yml`.

**Interfaces:**
- Consumes: Task 1's executable CLI, actual wire protocol, and test evidence.
- Produces: reproducible install/run instructions, precise claims, CI, verified Git history.

- [x] Independently review Task 1 for spec compliance and security/state-machine defects.
- [x] Resolve important findings and rerun the tests that expose each defect.
- [x] Write README, threat model, limitations, and roadmap based on implemented behavior.
- [x] Run the complete test suite, two-process UDP transfer, and documented demo.
- [x] Check every commit for co-author trailers, secrets, and generated key artifacts.
- [x] Complete the broad whole-branch review and scoped verification of its fixes.
- [x] Commit reviewed changes and publish to the user-specified repository after validation.

Publication uses the connected GitHub integration because the local Git CLI
has no push credentials. The published snapshot's Git tree matches the reviewed
checkout. The first complete CI run passed all five jobs, including native
IPv4 demos and two-way cross-language native transfers; details are in
`docs/VALIDATION.md`.

## Implementation decisions

- The repository was empty. A local bootstrap commit precedes an isolated worktree.
- Existing Git author defaults named Codex; use Blaine Bouvier with the repository
  owner's GitHub noreply identity. Do not add co-author attribution.
- No external deployment or new service is part of this task.
