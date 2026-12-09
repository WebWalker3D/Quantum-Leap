# V3 dependency and provider snapshot

Assessment date: **9 December 2026**. This records a version/advisory comparison
and selected provider-source observations, not a dependency code audit,
constant-time assessment, software supply-chain attestation or guarantee about
undisclosed defects. The implemented source was frozen at local revision
`e170e7d4bfeb2e0058c5ea15665665eba621e148`; the final published source and hosted
CI provenance are recorded in [VALIDATION.md](../VALIDATION.md).

## Actual environment and dependency scope

| Component | Locally used version / scope |
|---|---|
| Stable Rust | 1.100.1, pinned in `rust-toolchain.toml` |
| Fuzz Rust | nightly-2026-12-08; cargo-fuzz 0.13.2 |
| Python | CPython 3.12.16 |
| PyCA cryptography | 51.0.1; project permits `>=51.0.1,<52.0.0` |
| Native provider used by PyCA | OpenSSL 4.1.1, 1 December 2026 |
| Python support dependencies | CFFI 2.1.1, pycparser 3.12 |
| Distribution builders | setuptools 84.2.1, wheel 0.48.0 |
| Rust post-quantum crates | `ml-kem` 0.3.6, `ml-dsa` 0.1.2 |
| Rust record protection | `aes-gcm` 0.10.3, with the selected locked dependency features |

The repository and fuzz lockfiles contain 81 and 87 registry package/version
pairs respectively; their union contains 87. The comparison uses exact versions,
not only direct dependencies. Lockfile SHA-256 values:

```
Cargo.lock       86e8eb687bc2c4a9c505b06691456fd68d4781c2d1f77f472b6207f4bf5fb004
fuzz/Cargo.lock  79e1840e029f53a6b2e5c5962b0870566d567abfb957649022b698fa379e71ae
```

The host Python standard-library `ssl` module separately reported OpenSSL
3.5.9. That is not the provider backing PyCA's QLP cryptographic operations.
This report does not claim a new complete assessment of host TLS, build tools,
the kernel, hardware or the whole operating-system image. Those remain distinct
deployment dependencies.

## RustSec snapshot

The [RustSec advisory database](https://github.com/RustSec/advisory-db) was read
at commit
[`94bf588e60c2b4779286058de56a44d65725d6ec`](https://github.com/RustSec/advisory-db/tree/94bf588e60c2b4779286058de56a44d65725d6ec).
Its downloaded archive had SHA-256
`1131c867c4b4d8d35e82fe87c020789c49d1a824d4bc54fb81a8e2418c30e638`.
The scan parsed 1,610 advisory records, matched package names against the union
of both lockfiles, and compared the resulting 13 records with their published
patched/unaffected version ranges. Every matching locked version was in a
patched range. This was a recorded snapshot comparison; it was not a claim that
the `cargo audit` executable was run.

| Advisory | Package | Locked version(s) | Disposition |
|---|---|---|---|
| [RUSTSEC-2023-0096](https://rustsec.org/advisories/RUSTSEC-2023-0096.html) | aes-gcm | 0.10.3 | Patched range |
| [RUSTSEC-2024-0404](https://rustsec.org/advisories/RUSTSEC-2024-0404.html) | anstream | 1.0.1 | Patched range |
| [RUSTSEC-2026-0003](https://rustsec.org/advisories/RUSTSEC-2026-0003.html) | cmov | 0.5.4 | Patched range |
| [RUSTSEC-2026-0385](https://rustsec.org/advisories/RUSTSEC-2026-0385.html) | ctutils | 0.4.9 | Patched range |
| [RUSTSEC-2020-0146](https://rustsec.org/advisories/RUSTSEC-2020-0146.html) | generic-array | 0.14.7 | Patched range |
| [RUSTSEC-2026-0012](https://rustsec.org/advisories/RUSTSEC-2026-0012.html) | keccak | 0.2.2 | Patched range |
| [RUSTSEC-2025-0144](https://rustsec.org/advisories/RUSTSEC-2025-0144.html) | ml-dsa | 0.1.2 | Patched range |
| [RUSTSEC-2019-0035](https://rustsec.org/advisories/RUSTSEC-2019-0035.html) | rand_core | 0.6.4, 0.10.1 | Patched ranges |
| [RUSTSEC-2021-0023](https://rustsec.org/advisories/RUSTSEC-2021-0023.html) | rand_core | 0.6.4, 0.10.1 | Patched range |
| [RUSTSEC-2026-0486](https://rustsec.org/advisories/RUSTSEC-2026-0486.html) | rustix | 1.1.6 | Patched range |
| [RUSTSEC-2021-0100](https://rustsec.org/advisories/RUSTSEC-2021-0100.html) | sha2 | 0.10.9 | Patched range |
| [RUSTSEC-2024-0006](https://rustsec.org/advisories/RUSTSEC-2024-0006.html) | shlex | 2.0.1 | Patched range |
| [RUSTSEC-2020-0079](https://rustsec.org/advisories/RUSTSEC-2020-0079.html) | socket2 | 0.6.5 | Patched range |

The exact extracted ranges and Python metadata result are retained in
[v3-dependency-snapshot.json](data/v3-dependency-snapshot.json). No advisory
match in this snapshot establishes the absence of a dependency vulnerability.
Recheck the current database before deployment or after a dependency change.

## Python and OpenSSL

The version-specific PyPI JSON metadata for
[cryptography 51.0.1](https://pypi.org/pypi/cryptography/51.0.1/json),
[cffi 2.1.1](https://pypi.org/pypi/cffi/2.1.1/json) and
[pycparser 3.12](https://pypi.org/pypi/pycparser/3.12/json) contained empty
`vulnerabilities` arrays on the assessment date. This metadata is one advisory
source, not a complete dependency or native-library security assessment.

The [PyCA changelog](https://cryptography.io/en/latest/changelog/#v51-0-0)
records that the 51.0 release wheels use OpenSSL 4.1.1. The local provider was
also queried directly; its version was not inferred from that release note.
The [OpenSSL 4.1 vulnerability page](https://openssl-library.org/news/vulnerabilities-4.1/)
was separately checked. Its fetched HTML had SHA-256
`2d4a154ab6c976c18cb8047d2c4d40669d33ad03a5e86482933cf55b73a682c2`.
Of 54 extracted numeric affected-version intervals across the listed branches,
16 concerned 4.1; all ran from 4.1.0 up to, but excluding, 4.1.1. None included
the actual 4.1.1 provider. The raw extraction is in
[v3-openssl-snapshot.json](data/v3-openssl-snapshot.json).
The page also contains cross-references; distinct CVE strings in the extraction
must not be treated as a count of distinct applicable advisories.

Source builds or other distribution wheels may select a different OpenSSL
provider. Query the loaded provider and assess that version in the deployment
environment. Project installation does not pin every possible operating-system
or build dependency.

## Secret handling and audit boundaries

The [cryptographic source review](V3_CRYPTO_AUDIT.md) found a concrete limitation
in the locked GHASH/POLYVAL implementation: the selected x86 runtime wrapper and
feature/drop paths do not establish complete erasure of retained authenticator
state. Rust's owned secret buffers are zeroized, but that is not a guarantee
about every backend key schedule or compiler/stack copy. Enabling an extra leaf
feature alone would not prove that the enclosing runtime wrapper executes the
required wipe. No residual-memory extraction was performed in this review.
Python also cannot guarantee erasure of immutable bytes or native provider
copies. The limitation remains explicitly documented in [SECURITY.md](../../SECURITY.md).

The new Rust application forbids unsafe application code, but uses dependency
and operating-system internals with separate trust and audit requirements.
The use of [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) and
[ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) does not make this application
a FIPS-validated cryptographic module. NIST publication errata and the current
[KEM guidance](https://csrc.nist.gov/pubs/sp/800/227/final) also remain relevant to
provider maintenance and independent construction review.
