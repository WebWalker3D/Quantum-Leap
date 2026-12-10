# Quantum Leap 6.2.3 validation

Date: 10 December 2026.

6.2.3 adds formal-analysis artifacts and their release gate to the hybrid
runtime qualified in [6.2.2](V6_2_2_VALIDATION.md). It does not change the
handshake, session, file or checkpoint bytes. This document separates executed
symbolic evidence from runtime compatibility and from the still-outstanding
independent external audit.

## Executed symbolic evidence

The [formal-analysis guide](../../formal/README.md) describes all assumptions,
scenarios and expected outcomes. The
[machine-readable manifest](../../formal/results/summary.json) retains actual
tool/version, executable and model hashes, exit codes, elapsed times, exact
verdict lines and hashes of the complete proof outputs (stored compressed).

The full matrix has 13 scenarios with eight queries each: 104 expected
outcomes. Both positive proofs and reconstructed negative attacks are required,
as is a completed-handshake witness in every scenario. An unknown verdict or
timeout is a failure, not an accepted security result.

Twelve scenarios use unbounded replicated roles. The explicitly labeled
ephemeral-disclosure negative control uses one completed execution as an
attack witness. It demonstrates that recovery of both client ephemeral secrets
reveals the payload probes. It makes no unbounded positive claim. Late
signing-key compromise is restricted to completed phase-0 sessions with no
subsequent honest handshakes.

The proof assumes an ideal domain-separated KDF. It does not discharge the
real HKDF combiner's computational obligations or connect the symbolic model
to implementation semantics through a formal refinement proof. Runtime tests
cover different obligations, as mapped by the
[construction review](V6_2_3_HANDSHAKE_REVIEW.md).

## Reproduction and release gate

```bash
# Actual proof execution, requiring ProVerif 2.05:
python formal/check_models.py --proverif proverif --jobs 2

# Evidence-integrity check only; does not execute the prover:
python formal/check_models.py --verify-recorded

# Fail-closed checker regressions; no prover required:
python -m unittest discover -s formal -p test_checker.py -v
```

CI builds the official ProVerif 2.05 source archive after verifying SHA-256
`4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4`.
The dedicated formal job runs the full fresh matrix, checks its resulting
manifest and confirms deterministic model generation. Release publication
depends on that job as well as the existing Python and Rust jobs.

Partial `--scenario` runs are useful for diagnosis; their manifests have
`all_passed: false` and cannot pass complete archived-evidence verification.
The default command runs every scenario. The checker rejects missing or
duplicated scenarios, wrong hashes, unknown or reordered query output and
declared verdicts inconsistent with actual prover output.

## Packaging and runtime compatibility

`tools/check_distribution.py` builds an sdist and a wheel from that sdist,
installs outside the checkout, validates all operator entry points, executes
the full Python test inventory and runs legacy/hybrid vectors and demos.
It also verifies the shipped formal archive and executes the checker
regressions from the unpacked distribution. All model templates, generated
models, checker source, full compressed outputs and the review ship in the
sdist and the Linux binary archive; ProVerif is not a runtime dependency.

The existing Rust job retains locked dependency builds, formatting, lint,
unit tests, cross-language UDP/native-IP transfers, IPv4/IPv6, packet faults,
suite-mismatch refusal and progressive-resume checks. The hosted Linux
operator tests require working local IPC with no skipped operator tests.
Privileged native-carrier checks run on the hosted runner; local development
sandboxes may lack those capabilities.

The release workflow runs against the exact source commit named by the release
and refuses to replace a previously published version. Release assets carry
source provenance and SHA-256 checksums. Hosted pass/fail evidence is linked
from each GitHub release's notes; an archived model result alone cannot cause
publication.

The shared release packager derives one validated version from Cargo and Python
metadata. Twelve packaging regressions exercise both 6.2.2 and 6.2.3 and reject
wrong binary/package versions, missing version-specific notes and modified input
bytes. The initial stale-version packaging failure was corrected before either
version was published. Maintenance releases require a branch matching the source
version and cannot replace main's latest-release designation.
