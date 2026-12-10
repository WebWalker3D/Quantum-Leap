# Cryptographic dependency review — 2026-12-10

This review accompanies **6.2.2**, including the maintenance change after v6.2.1. The
comparison baseline is release commit
`495d4b3eeac7769eb6b3e3d1b2235021e03f4e0b`. Existing v6.2.1 tags and downloadable
artifacts retain their original dependencies; updating the development branch does
not replace those artifacts.

The change raises the Rust provider floors and updates the main and fuzz lockfiles
to three compatible upstream patches. Python already uses the current released
provider series. Suite 1 remains ML-KEM-768 with ML-DSA-65 authentication;
6.2.2 additionally implements [hybrid suite 2](HYBRID_HANDSHAKE_DRAFT.md).

## X25519 providers added in 6.2.2

| Provider | Qualified version | Scope |
|---|---|---|
| Rust `x25519-dalek` | 3.0.0 | RFC 7748 operations, fresh per-attempt secrets, zeroize-on-drop enabled |
| Rust `curve25519-dalek` | 5.1.0 | Locked arithmetic provider, including the current patched backend |
| Python `cryptography` / OpenSSL | 51.0.1 / 4.1.1 | X25519 key generation/exchange, RFC 7748 decoding and null-share rejection |

The [x25519-dalek API](https://docs.rs/x25519-dalek/3.0.0/x25519_dalek/)
and downloaded crate sources were inspected. Both lockfiles select 3.0.0 and
curve25519-dalek 5.1.0. [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html)
identifies 5.1.0 as patched and explicitly excludes X25519's x-only operation
from the affected Edwards/Ristretto arithmetic. Using this patched lock avoids
carrying the affected older backend; it is not a claim that QL previously used
that vulnerable operation.

Independent fixed vectors and negative tests cover provider decoding, alternate
RFC 7748 encodings and low-order/null contributions. Unexpected provider errors
close the owner and release retained references. Python immutable/native copies
prevent a guarantee of physical erasure. Linux x86-64 is the measured target;
this review does not establish whole-program constant-time behavior.

The reproducible [handshake cost sample](audits/data/v6.2.2-handshake-cost.json)
records actual runtime versions, source hashes and methodology. It measures
local cryptographic work, not WAN latency or denial-of-service resistance.

## Decisions and affected targets

| Component | v6.2.1 locked version | Development lock | Decision and upstream reason |
|---|---:|---:|---|
| RustCrypto `ml-kem` | 0.3.6 | **0.3.7** | Raise the direct minimum from 0.3.5 to 0.3.7. Upstream replaces software multiplication of secret coefficients on plain RV32I with fixed-iteration multiplication. |
| RustCrypto `ml-dsa` | 0.1.2 | **0.1.3** | Raise the direct minimum to 0.1.3. Upstream hardens multiplication involving secret coefficients during key generation/signing on Arm Cortex-M3 and requires the newer shared arithmetic crate. |
| RustCrypto `module-lattice` | 0.2.5 | **0.2.6** | Update the shared transitive dependency. Upstream hardens Montgomery multiplication on plain RV32I; `ml-dsa` 0.1.3 requires at least this version. |
| PyCA `cryptography` | 51.0.1 qualified provider; package range `>=51.0.1,<52.0.0` | **Unchanged** | 51.0.1 is the latest released version found on the review date. The 52.0.0 changelog is explicitly unreleased. |
| OpenSSL behind the qualified Python wheel | 4.1.1 | **Unchanged: 4.1.1** | Runtime interrogation confirms 4.1.1. The official 51.0.0 wheel changelog documents this OpenSSL version, and the OpenSSL release list identifies 4.1.1 as the current 4.1 patch. |

Primary patch sources:
[ML-KEM 0.3.7 changelog](https://docs.rs/crate/ml-kem/0.3.7/source/CHANGELOG.md),
[ML-DSA 0.1.3 changelog](https://docs.rs/crate/ml-dsa/0.1.3/source/CHANGELOG.md),
[module-lattice 0.2.6 changelog](https://docs.rs/crate/module-lattice/0.2.6/source/CHANGELOG.md),
[PyCA changelog](https://cryptography.io/en/latest/changelog/), and
[OpenSSL release timeline](https://openssl-library.org/news/timeline/index.html).
The downloaded, Cargo-verified crate archives were also inspected, including the
module-lattice changelog; an older cached `latest` documentation page must not be
used to infer the installed version.

The timing fixes identify particular instruction sets and arithmetic operations.
They do not establish that the released Linux x86-64 binary exhibits those timing
defects. This review qualifies compatibility on Linux x86-64; it does **not**
measure RV32I or Cortex-M3 timing, certify constant-time behavior, or qualify those
targets for deployment.

The dependency updates preserve the existing `zeroize` features on both PQ
providers and `getrandom` on ML-KEM. Cargo resolved both lockfiles normally from
the registry. The earlier maintenance commit changed only the three PQ packages;
6.2.2 additionally adds the X25519 provider graph described above. Their registry checksums are:

| Crate | Registry SHA-256 |
|---|---|
| `ml-kem` 0.3.7 | `db23cb70644d33429056b818d723b97a1c4f830086d8240a6650c6e87331f7f1` |
| `ml-dsa` 0.1.3 | `38e28827319205698f363692c269e81a627ed8a4817b0e2e94e26a062c39614f` |
| `module-lattice` 0.2.6 | `fd2d44726fa99101900dbaee1ee3821fecffe3eac435ac75ffa18be3a538e8aa` |

## Remaining provider inventory and advisory scope

The relevant unchanged Rust lock entries include `aes-gcm` 0.10.3, `aes` 0.8.4,
`hkdf` 0.12.4, `hmac` 0.12.1, `sha2` 0.10.9, `subtle` 2.6.1, `zeroize` 1.9.2,
and the direct operating-system randomness provider `getrandom` 0.4.4. The full
resolved inventories remain in [Cargo.lock](../Cargo.lock) and
[fuzz/Cargo.lock](../fuzz/Cargo.lock).

Targeted advisory checks found that the locked AES-GCM version already meets the
patched threshold in
[RUSTSEC-2023-0096](https://rustsec.org/advisories/RUSTSEC-2023-0096.html), and both
the previous and new ML-DSA versions are beyond the patched threshold in
[RUSTSEC-2025-0144](https://rustsec.org/advisories/RUSTSEC-2025-0144.html). The
similarly named `pqcrypto-mlkem` and `pqcrypto-mldsa` packages in other advisories
are different implementations and are absent from these lockfiles. This is a
targeted provider/changelog review, not an exhaustive dependency audit or a claim
that the complete dependency graph has no vulnerabilities.

Python operations run through PyCA and native OpenSSL. A source-built Python
installation may use a different OpenSSL build than the qualified wheel, so
operators should record the actual runtime provider using:

```sh
python -c "import cryptography; from cryptography.hazmat.backends.openssl.backend import backend; print('cryptography', cryptography.__version__); print(backend.openssl_version_text())"
```

The [provider and erasure limitations](../SECURITY.md#ephemeral-secrets-and-providers)
continue to apply. Passing interoperation tests establishes compatible observable
behavior for the exercised cases; it does not prove the handshake construction,
side-channel resistance, memory erasure, or FIPS module validation.

## Compatibility verification

The review environment is Rust 1.100.1, Python 3.12.16, Linux x86-64, PyCA
cryptography 51.0.1, and OpenSSL 4.1.1. The following commands use the updated
locked dependencies and the existing, unchanged public protocol vectors.

| Check | Result |
|---|---|
| `cargo +1.100.1 test --locked --all-targets` | 169 passed; 0 failed; the one native raw-socket policy test remains explicitly ignored by this default command. |
| `cargo +1.100.1 clippy --locked --all-targets -- -D warnings` | Passed. |
| `cargo +1.100.1 build --locked` | Passed; produced the Rust binary used for interoperation below. |
| `cargo +1.100.1 metadata --locked --manifest-path Cargo.toml --format-version 1 --filter-platform x86_64-unknown-linux-gnu` | Resolved the updated locked dependency graph. |
| The same metadata command with `--manifest-path fuzz/Cargo.toml` | Resolved the same three provider versions in the fuzz workspace. |
| `python -m unittest discover -s tests -p test_crypto.py -v` | 23 passed; no skips. |
| `python tools/check_vectors.py` | Fixed signatures, KEM, transcripts, AUTH, roots, and epochs 0/1/2 verified. |
| `python tools/interop.py --size 8388608 --timeout 120` | Python-to-Rust and Rust-to-Python each verified 8 MiB over IPv4 UDP, crossing traffic-key epochs. |
| The same `interop.py` command with `--ipv6` | Both directions verified 8 MiB over IPv6 UDP. |
| `python tools/session_interop.py --faults --timeout 90` | Six cases passed: Direct, Stream, and Shard in both directions. Each retained one handshake and verified three operations while the harness injected bootstrap loss, dropped, duplicated, delayed, and corrupted records. |
| `python tools/file_v7_interop.py --size 262161 --resume --ipv6` | Both directions passed. Tail-first verified reads resumed across a language switch, reused 65,553 verified bytes, and completed with matching final SHA-256 and Merkle roots. |

The cross-language checks exercise the updated Rust implementation against the
unchanged Python provider, including
signature generation/verification, KEM agreement, confirmation, and application
traffic. No public vector is regenerated to accommodate a provider change.

For reproducibility, the 8 MiB interoperation payload's SHA-256 was
`7d212b9c884f5c77896de960ae17cc341cda43b14d6a971f34ca29ebd4badf7f`.
The 262,161-byte QLF7 payload's SHA-256 was
`e93b768abc8badf187f7955a1f18c6884ca89595b1ea3782bcd282faddfaf930` and
its SRP/4 Merkle root was
`d162917c41013ea5a84f579cb223b92f4794dd30ad78758c851a86830eb10a09`.
These are local compatibility fixtures, not WAN performance measurements or
hardware side-channel tests. The wider release/CI matrix remains a separate
gate before publishing new release artifacts.
