# Quantum Leap v2 implementation and validation plan

Base: f59165e29d1eef46bed7e7bc64ca2baa95df8a2d. User authorized audit, redesign,
implementation and repository updates. No co-author trailers. Do not change
production servers, routers or firewall settings. Source of truth:
`docs/PROTOCOL_V2.md`; baseline findings: `docs/audits/V1_*.md`.

## Outcome

Ship an incompatible QLP2 wire profile, software 0.2.0, with independently
implemented Rust and Python peers; close concrete state/admission/file-safety
findings and document residual risk. No claim of exhaustive bug discovery,
independent certification or production readiness.

## Work packages and ownership

1. Root: freeze exact handshake/KDF/wire/admission contract after adversarial
   design review, preserve v1 docs, create finding disposition table.
2. Rust implementer: own Cargo manifests/locks, src except files.rs, fuzz
   targets/seeds; implement state ownership, handshake, record limits, bounded
   admission, delivery commit ordering, CLI integration and regression tests.
3. Python implementer: own quantum_leap except files.py, tests except
   test_files.py, pyproject.toml; implement the same wire/state behavior with
   copy/fork/thread guards and regressions.
4. Files implementer: own src/files.rs, quantum_leap/files.py and
   tests/test_files.py; provide bounded regular-file reads and anchored atomic
   no-replace publication. Tell Rust implementer needed dependency/features.
5. Root: own docs, CI, tools/interop.py and cross-language public vectors. Extend
   native coverage to both 253 and 254, record tested provider/compiler versions.
6. Fresh reviewers: inspect exact diff against contract and security invariants.
   Fix blocking findings and rerun targeted gates before final broad review.
7. Root: execute complete Rust/Python tests, formatting/lints, two-way UDP and
   native interoperation, bounded stateful fuzz campaigns; publish exact checked
   Git tree using expected-head non-force update, then check CI outcome.

Independent ownership allows implementation in parallel without shared-file
edits; only root uses the shared Git index and creates commits. Agents report
changed paths, exact test commands/results, unresolved issues and review notes.

## Acceptance gates

- New magic/version/domains and explicit carrier-bound transcript; no fallback.
- Server proof verified before client identity proof; one-use AUTH and traffic
  activation, active records unavailable before mutual confirmation.
- Fixed schedule vectors through epoch boundary; independent-provider two-way
  payload equality and digest checks with >1024 records.
- Failed-tag lifetime cap, authenticate-before-state-commit, no nonce rollback,
  no accidental copy/fork/thread reuse; malformed-state and receipt-loss tests.
- Admission capacity, per-IP/global work and response budgets, hard collector
  expiry, conflict preservation and fresh pre-DATA recovery under original end.
- Exactly one callback in a session; receipt formed before acceptance and sent
  after; post-acceptance failures preserve success; no fresh session after DATA.
- File descriptors reject unsafe file types and final symlinks, complete-only
  atomic publication, competing destination preservation and keygen recovery.
- Actual raw Linux tests for protocol 253 and 254 in capability-enabled CI.
- Documentation distinguishes measured checks, known remaining constraints and
  future work. Internal reviews and fuzz budgets are described accurately.

Baseline reproduced on 8 December: Rust 16/16 tests pass; Python 45 pass and one
CAP_NET_RAW-dependent skip. Toolchain Rust 1.100.1, Python 3.12.16,
cryptography 50.0.0. These baseline results do not validate v2.
