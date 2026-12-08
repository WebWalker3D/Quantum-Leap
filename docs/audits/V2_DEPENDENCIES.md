# QLP2 dependency advisory review, 8 December 2026

The final dependency range is `cryptography>=51.0.1,<52.0.0`. The tested Linux x86-64 wheel loaded OpenSSL 4.1.1. The OpenSSL 4.1 index contained 16 records and none of their affected ranges included 4.1.1. The previous 50.0.2 wheel loaded OpenSSL 4.0.3 and matched 16 affected ranges. Across both Cargo locks, every RustSec record naming a locked crate placed the locked version in a patched range.

## Rust release and fuzz locks

The release lock contained 81 registry crate/version pairs (73 crate names) plus one local package. The fuzz lock contained 87 registry pairs (79 names) plus two local packages. The 87 pairs in the union include build, target-specific and fuzz dependencies. The SHA-256 digests of the release and fuzz locks were `6431cd303aadd905ca0e873ed4537eabeba4fec6e065fa452c2ca011f0ed9cc9` and `1f61641b55632c86fbab71495dbac887af43fa975832874b1708478b52866522`.

I fetched the database head from the public RustSec GitHub repository and read its archive at commit `35cac1c5054654c38bccc4e77818412dd03f1f3d`, committed 8 December 2026 at 11:47:55 UTC. I parsed the TOML metadata from all 1,609 numbered advisories under `crates/`, matched exact package names and reviewed the patched ranges for all 13 matching records, including informational records. All 13 had patches covering every locked version of their named crate. The archive SHA-256 was `36b092ba4ba3ab211c6a215ae259dd84d5441e041fe688c5c46e4f80184d1ad1`. This was a direct database comparison. [RustSec snapshot](https://github.com/RustSec/advisory-db/tree/35cac1c5054654c38bccc4e77818412dd03f1f3d)

| Registry crate | Locked versions | RustSec records | Applicable patched range |
| --- | --- | --- | --- |
| aes-gcm | 0.10.3 | 2023-0096 | ≥0.10.3 |
| anstream | 1.0.1 | 2024-0404 | ≥0.6.8 |
| cmov | 0.5.4 | 2026-0003 | ≥0.4.4 |
| ctutils | 0.4.9 | 2026-0385 | ≥0.4.4 |
| generic-array | 0.14.7 | 2020-0146 | ≥0.13.3 |
| keccak | 0.2.2 | 2026-0012 | ≥0.1.6 |
| ml-dsa | 0.1.2 | 2025-0144 | ≥0.1.0-rc.3 |
| rand_core | 0.6.4, 0.10.1 | 2019-0035, 2021-0023 | ≥0.4.2 and ≥0.6.2, respectively |
| rustix | 1.1.6 | 2026-0486 | ≥1.1.6 |
| sha2 | 0.10.9 | 2021-0100 | ≥0.9.8 |
| shlex (fuzz tooling) | 2.0.1 | 2024-0006 | ≥1.3.0 |
| socket2 | 0.6.5 | 2020-0079 | ≥0.3.16 |

The ML-DSA decomposition timing advisory names the signing implementation used by this project and places 0.1.2 in its patched range. No RustSec record named the locked `ml-kem` 0.3.6. [ML-DSA advisory](https://rustsec.org/advisories/RUSTSEC-2025-0144.html)

## Python wheel and native libraries

I checked version-specific PyPI JSON responses for `cryptography` 50.0.2 and 51.0.1, `cffi` 2.1.1 and `pycparser` 3.12. Each returned an empty `vulnerabilities` list. All 19 published records returned by PyCA's project-advisory API identified fixed releases at or below 50.0.0. The upstream OpenSSL check independently identified affected vendored code in 50.0.2. [PyCA advisories](https://github.com/pyca/cryptography/security/advisories) · [PyCA changelog](https://cryptography.io/en/51.0.1/changelog/) · [PyPI 51.0.1 metadata](https://pypi.org/pypi/cryptography/51.0.1/json)

| Earlier OpenSSL 4.0.3 affected paths | CVEs (2026) | QLP2 source inspection |
| --- | --- | --- |
| OpenSSL TLS/DTLS, ECH, DANE, TLS key share | 120665, 123780, 84786, 35190 | Carriers use UDP or native raw IPv4. The transport implements its own handshake. |
| QUIC stream, connection and retransmission state | 84785, 107494, 124709, 88822, 95691 | Neither carrier invokes QUIC. |
| ASN.1 cached X.509 items, CRLs, PEM and CMS | 120667, 121482, 107493, 107496 | Identities and peer keys use fixed-size raw encodings. |
| AES-SIV or AES-GCM-SIV | 120666, 88823, 95692 | The AEAD operations call one-shot AES-256-GCM. |

I compared numeric versions with every affected interval in the OpenSSL 4.0 and 4.1 branch indices. Four affected records were published on 1 December and twelve in November. Source inspection identified none of those affected API paths in QLP2. OpenSSL 4.0.4 and 4.1.1 incorporate the fixes. [OpenSSL 4.0 ranges](https://openssl-library.org/news/vulnerabilities-4.0/) · [OpenSSL 4.1 ranges](https://openssl-library.org/news/vulnerabilities-4.1/) · [1 December advisory](https://openssl-library.org/news/secadv/20261201.txt)

The tested interpreter was CPython 3.12.16 on Linux x86-64 with glibc 2.41. The separately built standard-library SSL module reported OpenSSL 3.5.9. That version matched 13 records in the 3.5 branch, all drawn from the groups above. QLP2 uses Python's standard library for SHA-384 digests, HMAC and comparison. The project’s source did not show a path from these calls to the 13 affected APIs. The hosting interpreter and operating system determine this separate dependency. [OpenSSL 3.5 ranges](https://openssl-library.org/news/vulnerabilities-3.5/)

## Verification commands and results

The wheel was installed into an isolated target. The version check used the PyCA backend that performs the operations.

```sh
toolroot="$(mktemp -d)"
python -m pip --disable-pip-version-check install \
  --index-url https://pypi.org/simple --only-binary=:all: \
  --target "$toolroot/pyca5101" cryptography==51.0.1
PYTHONPATH="$toolroot/pyca5101" python -c 'import cryptography; from cryptography.hazmat.backends.openssl.backend import backend; print(cryptography.__file__, cryptography.__version__, backend.openssl_version_text())'
sha256sum Cargo.lock fuzz/Cargo.lock
```

The new provider resolved from `pyca5101/cryptography/__init__.py` and returned `51.0.1 OpenSSL 4.1.1 1 Dec 2026`. The same command with `pyca502` returned `50.0.2 OpenSSL 4.0.3 29 Sep 2026`. ML-KEM-768 generation, public-key round trip, encapsulation and decapsulation reproduced a 32-byte shared secret from a 1,088-byte ciphertext. ML-DSA-65 seed import, public-key import, signing and verification passed with a 3,309-byte signature. HKDF-SHA-384 derived an AES-256-GCM key that passed an encrypt/decrypt round trip with authenticated associated data.

Run the following in the directory containing the release lock to reproduce the RustSec candidate list. Compare the locked versions printed on each line with the published patched ranges in the table.

```python
import io
from pathlib import Path
import tarfile
import tomllib
from urllib.request import urlopen

versions = {}
for path in (Path("Cargo.lock"), Path("fuzz/Cargo.lock")):
    for package in tomllib.loads(path.read_text())["package"]:
        if "source" in package:
            versions.setdefault(package["name"], set()).add(package["version"])

ref = "35cac1c5054654c38bccc4e77818412dd03f1f3d"
url = f"https://codeload.github.com/rustsec/advisory-db/tar.gz/{ref}"
with urlopen(url) as response, tarfile.open(fileobj=io.BytesIO(response.read())) as archive:
    for item in archive.getmembers():
        if "/crates/" not in item.name or not Path(item.name).match("RUSTSEC-*.md"):
            continue
        body = archive.extractfile(item).read().decode()
        meta = tomllib.loads(body.split("```toml", 1)[1].split("```", 1)[0])
        advisory = meta["advisory"]
        if advisory["package"] in versions:
            print(advisory["id"], advisory["package"],
                  sorted(versions[advisory["package"]]), meta["versions"])
```

The findings describe published advisory coverage at the review date and one tested wheel. The evidence does not establish resistance to undisclosed vulnerabilities, constant-time operation of generated machine code, formal protocol security or FIPS validation.
