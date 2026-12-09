# V5 dependency delta

Date: 9 December 2026. This is a locked-input comparison against published V4
`c9ee2e5ff80274a836c53bcf282c7c0a7e99de0c`, not a new vulnerability or provider audit.

[The machine-readable comparison](data/v5-dependency-delta.json) records all
81 main-lock and 87 fuzz-lock registry entries unchanged, including versions,
checksums and dependency lists. Only the local application version changes to
0.5.0. Rust is pinned to 1.100.1. No new crypto library or transport dependency was
introduced for segmented files or checkpoints.

The restored Python validation used cryptography 51.0.1 with OpenSSL 4.1.1,
CPython 3.12.16, setuptools 84.2.1 and wheel 0.48.0. The package requires
cryptography>=51.0.1,<52.0.0 and real ML-KEM/ML-DSA provider support. Installed
package verification used preinstalled dependencies, not an empty resolver.

Historical [V4](V4_DEPENDENCIES.md) and [V3](V3_DEPENDENCIES.md) review records
remain historical. No fresh advisory-index completeness claim, Daybreak scan or
complete dependency-source audit is made for V5. The documented GHASH/POLYVAL
erasure limitation, Python secret-copy limits and provider/side-channel review
requirements remain in [SECURITY.md](../../SECURITY.md).
