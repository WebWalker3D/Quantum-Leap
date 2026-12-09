# V4 dependency and provider delta

Assessment date: 9 December 2026. This records the exact change from released V3,
not a new dependency source audit or a claim about undisclosed vulnerabilities.
The [same-day V3 snapshot](V3_DEPENDENCIES.md) contains its advisory-source,
provider-source and erasure observations. Those limitations remain applicable.

Both lockfiles were parsed and compared with released baseline
`5b3e5930be3ceabf5c9f203313154a2a316e920c`. Every registry package record, including
version, checksum and dependency list, is identical. The application package
version changes from 0.3.0 to 0.4.0. The application manifest enables the existing
`rustix` crate's `net` feature for safe Linux fragmentation-policy setters and
queries. This adds used OS-wrapper code, even though registry versions do not
change. No Shard Rush C++ dependency, TLS/TCP lane or cryptographic provider is
imported.

| File | SHA-256 |
|---|---|
| Cargo.lock | `53eab9e5a148e544c5f4115c1faad420dab6ed61f89010aa7d5cf76a432199a2` |
| fuzz/Cargo.lock | `fd5fda52b29fa33eed8f8b8ff9f8c1e99ac5e4798c7a5dd8bd55842a281756fa` |

The application and fuzz locks retain 81 and 87 registry records respectively.
Rust ML-KEM 0.3.6, ML-DSA 0.1.2, AES-GCM 0.10.3, rustix 1.1.6 and socket2 0.6.5
remain locked. The local Python tests use cryptography 51.0.1 with its OpenSSL
4.1.1 provider, CFFI 2.1.1 and pycparser 3.12. The project constraint remains
`cryptography>=51.0.1,<52.0.0`; future resolution can differ. Build tooling uses
Rust 1.100.1, nightly-2026-12-08/cargo-fuzz 0.13.2, setuptools 84.2.1 and wheel
0.48.0 in the recorded local environment.

No fresh RustSec database scan is claimed for this delta. An unchanged lockfile
set does not show that dependencies have no new or undisclosed issue. Recheck
advisories and provider/platform assumptions before deployment. Existing incomplete
GHASH/POLYVAL drop erasure, Python immutable/native secret copies, unsafe/native
provider internals and hardware/OS trust boundaries remain in
[SECURITY.md](../../SECURITY.md). NIST algorithm conformance is not application
FIPS module validation.
