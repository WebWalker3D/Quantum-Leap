# SPDX-License-Identifier: CPAL-1.0
#
# The contents of this file are subject to the Common Public Attribution License Version 1.0
# (the “License”); you may not use this file except in compliance with the License. You may
# obtain a copy of the License at https://opensource.org/license/CPAL-1.0. The License is
# based on the Mozilla Public License Version 1.1 but Sections 14 and 15 have been added to
# cover use of software over a computer network and provide for limited attribution for the
# Original Developer. In addition, Exhibit A has been modified to be consistent with Exhibit
# B.
# Software distributed under the License is distributed on an “AS IS” basis, WITHOUT WARRANTY
# OF ANY KIND, either express or implied. See the License for the specific language governing
# rights and limitations under the License.
# The Original Code is Quantum Leap.
# The Original Developer is the Initial Developer.
# The Initial Developer of the Original Code is Blaine Bouvier. All portions of the code
# written by Blaine Bouvier are Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.
# Contributor: none designated in this notice.

"""Package the verified Quantum Leap release with notices and checksums."""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import tempfile
import tomllib


PLATFORM = "linux-x86_64-gnu"
TARGET = "x86_64-unknown-linux-gnu"
NOTICE_PREFIXES = ("LICENSE", "COPYING", "NOTICE", "COPYRIGHT")


class ReleaseError(RuntimeError):
    """An input did not satisfy the release contract."""


def release_version(root):
    """Read one matching stable V6 release version from the source manifests."""
    try:
        cargo = tomllib.loads((root / "Cargo.toml").read_text())["package"]["version"]
        project = tomllib.loads((root / "pyproject.toml").read_text())["project"]["version"]
    except (KeyError, TypeError, tomllib.TOMLDecodeError) as exc:
        raise ReleaseError("Cargo and Python package versions are missing or invalid") from exc
    if (type(cargo) is not str or type(project) is not str or cargo != project
            or re.fullmatch(r"6\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", cargo) is None):
        raise ReleaseError("Cargo and Python package versions must match as a stable 6.x.y release")
    return cargo


def command(args, root, label):
    try:
        return subprocess.run(args, cwd=root, check=True, capture_output=True,
                              text=True, timeout=120).stdout.strip()
    except (OSError, subprocess.SubprocessError) as exc:
        raise ReleaseError(f"{label} failed") from exc


def checked_file(path, base, label):
    """Resolve a regular input file without permitting a symlink to escape its root."""
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(base.resolve(strict=True))
        if not stat.S_ISREG(resolved.stat().st_mode):
            raise ValueError("not a regular file")
    except (OSError, ValueError) as exc:
        raise ReleaseError(f"missing, non-regular or escaping {label}") from exc
    return resolved


def file_record(path):
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ReleaseError(f"non-regular asset: {path.name}")
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
        after = os.fstat(source.fileno())
    identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    if identity(before) != identity(after) or size != after.st_size:
        raise ReleaseError(f"asset changed while hashing: {path.name}")
    return {"name": path.name, "sha256": digest.hexdigest(), "size": size}


def verified_python_assets(artifacts, version):
    if (artifacts / "verification.json").is_symlink():
        raise ReleaseError("verification.json must not be a symlink")
    verification = checked_file(artifacts / "verification.json", artifacts, "verification.json")
    report = json.loads(verification.read_text())
    names = {f"quantum_leap_transport-{version}.tar.gz",
             f"quantum_leap_transport-{version}-py3-none-any.whl"}
    if type(report) is not dict:
        raise ReleaseError("invalid distribution verification record")
    entries = report.get("artifacts")
    if report.get("version") != version or type(entries) is not list or len(entries) != 2:
        raise ReleaseError("distribution verification version or artifact count mismatch")
    seen = set()
    paths = []
    for entry in entries:
        if type(entry) is not dict:
            raise ReleaseError("invalid distribution artifact record")
        name = entry.get("name")
        if type(name) is not str or name not in names or name in seen:
            raise ReleaseError("unexpected or duplicate distribution artifact name")
        if (type(entry.get("size")) is not int or entry["size"] < 0
                or type(entry.get("sha256")) is not str
                or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])):
            raise ReleaseError(f"invalid distribution hash or size: {name}")
        if (artifacts / name).is_symlink():
            raise ReleaseError(f"distribution artifact must not be a symlink: {name}")
        path = checked_file(artifacts / name, artifacts, name)
        actual = file_record(path)
        if actual != {key: entry[key] for key in ("name", "sha256", "size")}:
            raise ReleaseError(f"distribution hash or size mismatch: {name}")
        seen.add(name)
        paths.append(path)
    return sorted(paths) + [verification]


def dependency_notices(root, rust_version):
    metadata = json.loads(command(
        ["cargo", "metadata", "--locked", "--offline", "--format-version", "1",
         "--filter-platform", TARGET], root, "locked Cargo metadata"))
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    root_id = metadata["resolve"]["root"]
    pending, resolved = [root_id], set()
    while pending:
        package_id = pending.pop()
        if package_id not in resolved:
            resolved.add(package_id)
            pending.extend(dep["pkg"] for dep in nodes[package_id]["deps"])
    packages, files, destinations = [], [], set()
    for package in sorted(metadata["packages"], key=lambda p: (p["name"], p["version"])):
        if package["id"] not in resolved or package["id"] == root_id:
            continue
        name, version, source = package["name"], package["version"], package["source"]
        if (not re.fullmatch(r"[A-Za-z0-9_.+-]+", name)
                or not re.fullmatch(r"[A-Za-z0-9_.+-]+", version)
                or type(source) is not str or not source.startswith("registry+")):
            raise ReleaseError("unexpected dependency identity or non-registry source")
        package_root = Path(package["manifest_path"]).parent.resolve(strict=True)
        notices = {p for p in package_root.iterdir()
                   if p.name.upper().startswith(NOTICE_PREFIXES) and not p.is_dir()}
        if package.get("license_file"):
            notices.add(package_root / package["license_file"])
        if not notices:
            raise ReleaseError(f"no license or notice files for registry package {name} {version}")
        names = []
        for notice in sorted(notices):
            path = checked_file(notice, package_root, f"dependency notice for {name} {version}")
            relative = notice.relative_to(package_root).as_posix()
            if ".." in Path(relative).parts:
                raise ReleaseError(f"escaping dependency notice path for {name} {version}")
            destination = f"licenses/crates/{name}-{version}/{relative}"
            if destination in destinations:
                raise ReleaseError(f"duplicate dependency notice for {name} {version}")
            destinations.add(destination)
            names.append(destination)
            files.append((path, destination, False))
        packages.append({"name": name, "version": version, "license": package.get("license"),
                         "source": source, "notice_files": names})

    sysroot = Path(command(["rustc", "--print", "sysroot"], root, "Rust sysroot"))
    rust_docs = sysroot / "share" / "doc" / "rust"
    license_dir = rust_docs / "licenses"
    if not license_dir.is_dir():
        raise ReleaseError("Rust toolchain license directory is missing")
    toolchain_notices = sorted(p for p in license_dir.rglob("*") if not p.is_dir())
    if not toolchain_notices:
        raise ReleaseError("Rust toolchain license directory is empty")
    copyright_notice = rust_docs / "COPYRIGHT-library.html"
    copyright_included = copyright_notice.exists()
    if copyright_included:
        toolchain_notices.append(copyright_notice)
    toolchain_names = []
    for notice in toolchain_notices:
        path = checked_file(notice, rust_docs, "Rust toolchain notice")
        destination = "licenses/rust/" + notice.relative_to(rust_docs).as_posix()
        toolchain_names.append(destination)
        files.append((path, destination, False))
    report = {"target": TARGET,
              "scope": "Locked Cargo dependency closure for this target, including build dependencies; not every package is necessarily linked into the binary.",
              "packages": packages,
              "rust_toolchain": {"version": rust_version, "notice_files": toolchain_names,
                                 "library_copyright_notice_included": copyright_included}}
    return files, report


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")


def atomic_write(path, data):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".release-", delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(data)
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def write_archive(path, top, files, third_party, timestamp):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".release-", delete=False) as handle:
            temporary = Path(handle.name)
            with gzip.GzipFile(filename="", mode="wb", fileobj=handle, mtime=timestamp) as compressed:
                with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
                    for source, relative, executable in files:
                        with source.open("rb") as content:
                            info = tarfile.TarInfo(f"{top}/{relative}")
                            info.size = os.fstat(content.fileno()).st_size
                            info.mode, info.mtime = (0o755 if executable else 0o644), timestamp
                            archive.addfile(info, content)
                    data = json_bytes(third_party)
                    info = tarfile.TarInfo(f"{top}/THIRD_PARTY.json")
                    info.size, info.mode, info.mtime = len(data), 0o644, timestamp
                    archive.addfile(info, io.BytesIO(data))
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def build_release(root, binary, artifacts, platform):
    if platform != PLATFORM:
        raise ReleaseError("unsupported release platform")
    version = release_version(root)
    if not artifacts.is_dir():
        raise ReleaseError("tested artifact directory is missing")
    artifacts = artifacts.resolve(strict=True)
    binary = checked_file(binary, binary.parent, "release binary")
    if command([str(binary), "--version"], root, "binary version check") != f"quantum-leap {version}":
        raise ReleaseError("release binary version mismatch")
    rust_version = command(["rustc", "--version"], root, "Rust version check")
    if f"host: {TARGET}" not in command(["rustc", "-vV"], root, "Rust host check").splitlines():
        raise ReleaseError("Rust host does not match the release platform")
    source_commit = command(["git", "rev-parse", "HEAD"], root, "source commit check")
    if not re.fullmatch(r"[0-9a-f]{40}", source_commit):
        raise ReleaseError("invalid source commit")
    timestamp = int(command(["git", "show", "-s", "--format=%ct", "HEAD"], root, "source timestamp check"))
    source_dirty = bool(command(["git", "status", "--porcelain", "--untracked-files=no"], root,
                                "source state check"))
    assets = verified_python_assets(artifacts, version)
    notices, third_party = dependency_notices(root, rust_version)
    files = [(binary, "quantum-leap", True)]
    project_files = {"LICENSE", "ATTRIBUTION.md", "README.md", "SECURITY.md", "CHANGELOG.md",
                     f"docs/releases/v{version}.md"}
    # Keep relative documentation links usable in the binary archive, without
    # collecting untracked files or generated artifacts from the working tree.
    project_files.update(command(["git", "ls-files", "--", "docs", "formal"], root,
                                 "tracked documentation inventory").splitlines())
    for name in sorted(project_files):
        files.append((checked_file(root / name, root, name), name, False))
    top = f"quantum-leap-{version}-{platform}"
    archive = artifacts / f"{top}.tar.gz"
    write_archive(archive, top, files + notices, third_party, timestamp)
    # Recheck the tested Python inputs after collecting notices and writing the archive.
    if assets != verified_python_assets(artifacts, version):
        raise ReleaseError("distribution input paths changed")
    manifest = {"version": version, "wire_version": 5, "session_profile": "QLS6", "shard_profile": "QSH6",
                "file_profiles": ["QLF7", "QLF6", "QLF5"], "preferred_file_profile": "QLF7",
                "platform": platform, "target": TARGET,
                "source_commit": source_commit, "source_dirty": source_dirty,
                "rust_version": rust_version,
                "artifacts": [file_record(path) for path in sorted(assets + [archive])]}
    manifest_path = artifacts / "release-manifest.json"
    atomic_write(manifest_path, json_bytes(manifest))
    sums = [*manifest["artifacts"], file_record(manifest_path)]
    atomic_write(artifacts / "SHA256SUMS", "".join(
        f"{record['sha256']}  {record['name']}\n" for record in sorted(sums, key=lambda x: x["name"])
    ).encode("ascii"))
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--platform", choices=[PLATFORM], required=True)
    args = parser.parse_args()
    try:
        manifest = build_release(Path(__file__).resolve().parents[1], args.binary,
                                 args.artifacts, args.platform)
    except ReleaseError as exc:
        parser.exit(1, f"release packaging failed: {exc}\n")
    except OSError as exc:
        parser.exit(1, f"release packaging failed: {exc.strerror or type(exc).__name__}\n")
    except (ValueError, KeyError, TypeError) as exc:
        parser.exit(1, f"release packaging failed: invalid metadata ({type(exc).__name__})\n")
    print(json.dumps({"version": manifest["version"], "source_commit": manifest["source_commit"],
                      "source_dirty": manifest["source_dirty"],
                      "assets": [record["name"] for record in manifest["artifacts"]]
                      + ["release-manifest.json", "SHA256SUMS"]}, sort_keys=True))


if __name__ == "__main__":
    main()
