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

"""Verify the sdist-built, separately installed wheel with preinstalled dependencies."""
import argparse
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib


def run(command, *, cwd, env=None, timeout=240):
    subprocess.run(command, cwd=cwd, env=env, check=True, timeout=timeout)


def compare_test_inventory(repository, distribution):
    def inventory(root):
        tests = root / "tests"
        return {path.relative_to(tests).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in tests.rglob("*") if path.is_file()
                and "__pycache__" not in path.parts and path.suffix not in (".pyc", ".pyo")}

    expected, shipped = inventory(repository), inventory(distribution)
    if not any(Path(path).match("test*.py") for path in expected):
        raise RuntimeError("repository has no discoverable test modules")
    if expected != shipped:
        missing = sorted(expected.keys() - shipped.keys())
        extra = sorted(shipped.keys() - expected.keys())
        changed = sorted(path for path in expected.keys() & shipped.keys() if expected[path] != shipped[path])
        raise RuntimeError(f"sdist test inventory mismatch: missing={missing}, extra={extra}, changed={changed}")
    return sorted(expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, help="optional destination for the tested sdist and wheel")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    expected_version = tomllib.loads((root / "pyproject.toml").read_text())["project"]["version"]
    with tempfile.TemporaryDirectory(prefix="qlp5-distribution-") as tmp:
        base = Path(tmp)
        source, artifacts, unpacked, installed, outside = (base / name for name in
            ("source", "artifacts", "unpacked", "installed", "outside"))
        shutil.copytree(root, source, ignore=shutil.ignore_patterns(
            ".git", ".worktrees", ".superpowers", "__pycache__", "*.egg-info", "target", "dist", "build", "fuzz"))
        for directory in (artifacts, unpacked, installed, outside):
            directory.mkdir()
        build_sdist = "import setuptools.build_meta as b,sys; b.build_sdist(sys.argv[1])"
        run([sys.executable, "-c", build_sdist, str(artifacts)], cwd=source)
        sdist, = artifacts.glob("*.tar.gz")
        with tarfile.open(sdist) as archive:
            archive.extractall(unpacked, filter="data")
        distribution, = unpacked.iterdir()
        suite = compare_test_inventory(root, distribution)
        for required in ("tools/check_vectors.py", "tools/fault_matrix.py", "tools/interop.py",
                         "tools/network_benchmark.py", "docs/PROTOCOL_V3.md", "docs/PROTOCOL_V4.md",
                         "docs/vectors/qlp5.txt", "docs/vectors/object5.bin", "docs/vectors/file5.txt",
                         "tools/check_file_vectors.py", "tools/file_interop.py", "docs/PROTOCOL_V5.md",
                         "tools/session_interop.py", "tests/shard_vectors.json", "docs/SESSION_V6.md",
                         "docs/SHARD_V6.md", "docs/COMMUNICATION_V6.md", "docs/vectors/session6.txt",
                         "docs/TOOLS_6_1.md", "docs/TOOLS_6_2.md", "docs/TOOLS_CONTROL_V1.md",
                         "docs/QLHTTP_DRAFT.md", "docs/ECOSYSTEM_ROADMAP.md", "docs/FILE_V6.md",
                         "tools/file_v6_interop.py", "tests/transfer_policy_vectors.tsv",
                         "docs/vectors/file6.txt", "docs/FILE_V7.md", "docs/vectors/file7.txt",
                         "tools/check_file7_vectors.py", "tools/file_v7_interop.py",
                         "tools/check_hybrid_vectors.py", "docs/vectors/qlp5_suite2.txt",
                         "formal/README.md", "formal/qlp5_suite2.pv.in", "formal/generate_models.py",
                         "formal/check_models.py", "formal/test_checker.py", "formal/results/summary.json",
                         "docs/audits/V6_2_3_HANDSHAKE_REVIEW.md"):
            if not (distribution / required).is_file():
                raise RuntimeError(f"sdist omitted required verification artifact: {required}")
        build_wheel = "import setuptools.build_meta as b,sys; b.build_wheel(sys.argv[1])"
        run([sys.executable, "-c", build_wheel, str(artifacts)], cwd=distribution)
        wheel, = artifacts.glob("*.whl")
        run([sys.executable, "-m", "pip", "--disable-pip-version-check", "install", "--no-index", "--no-deps",
             "--target", str(installed), str(wheel)], cwd=outside)
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONPATH"] = os.pathsep.join(filter(None, (str(installed), env.get("PYTHONPATH", ""))))
        provenance = (
            "import pathlib,sys,quantum_leap,cryptography; "
            "from cryptography.hazmat.backends.openssl.backend import backend; "
            "p=pathlib.Path(quantum_leap.__file__).resolve(); "
            "print('installed package',p); print(sys.version); "
            "print('cryptography',cryptography.__version__,backend.openssl_version_text()); "
            "p.relative_to(pathlib.Path(sys.argv[1]).resolve())"
        )
        run([sys.executable, "-c", provenance, str(installed)], cwd=outside, env=env)
        for command in ([sys.executable, "-m", "quantum_leap"], [str(installed / "bin" / "quantum-leap")]):
            version = subprocess.run([*command, "--version"], cwd=outside, env=env,
                                     text=True, capture_output=True, check=True, timeout=15).stdout.strip()
            if version != f"quantum-leap {expected_version}":
                raise RuntimeError(f"installed entry point version mismatch: {version}")
        operator_commands = ["ql", "qlcp", "QLCP", "qlstatus", "QLStatus", "qlconnect", "QLConnect",
                             "qldisconnect", "QLDisconnect", "qlkeygen", "QLKeygen", "qltrust", "QLTrust",
                             "qlserve", "QLServe", "qlping", "QLPing", "qldoctor", "QLDoctor"]
        for name in operator_commands:
            value = subprocess.run([str(installed / "bin" / name), "--version"], cwd=outside, env=env,
                                   text=True, capture_output=True, check=True, timeout=15).stdout.strip()
            if value != f"{name} {expected_version}":
                raise RuntimeError(f"installed operator entry point version mismatch: {value}")
        run([sys.executable, str(distribution / "tools" / "check_vectors.py")], cwd=outside, env=env)
        run([sys.executable, "-O", str(distribution / "tools" / "check_vectors.py")], cwd=outside, env=env)
        run([sys.executable, "-O", str(distribution / "tools" / "check_hybrid_vectors.py")], cwd=outside, env=env)
        run([sys.executable, "-O", str(distribution / "tools" / "check_file_vectors.py")], cwd=outside, env=env)
        run([sys.executable, "-O", str(distribution / "tools" / "check_file7_vectors.py")], cwd=outside, env=env)
        run([sys.executable, str(distribution / "formal" / "check_models.py"), "--verify-recorded"],
            cwd=outside, env=env)
        run([sys.executable, "-m", "unittest", "discover", "-s", str(distribution / "formal"),
             "-p", "test_checker.py", "-v"], cwd=outside, env=env)
        run([sys.executable, "-m", "unittest", "discover", "-s", str(distribution / "tests"), "-v"],
            cwd=outside, env=env)
        run([str(installed / "bin" / "quantum-leap"), "demo"], cwd=outside, env=env, timeout=20)
        run([str(installed / "bin" / "quantum-leap"), "demo", "--suite", "2"], cwd=outside, env=env, timeout=20)
        run([str(installed / "bin" / "quantum-leap"), "session", "demo"], cwd=outside, env=env, timeout=30)
        result = {"version": expected_version, "setuptools": importlib.metadata.version("setuptools"),
                  "wheel_builder": importlib.metadata.version("wheel"), "artifacts": [],
                  "verified_test_files": suite,
                  "verified_operator_entry_points": operator_commands,
                  "dependency_environment": "preinstalled site packages and supplied PYTHONPATH, pip --no-deps"}
        for artifact in (sdist, wheel):
            result["artifacts"].append({"name": artifact.name, "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
                                        "size": artifact.stat().st_size})
        if args.artifacts:
            args.artifacts.mkdir(parents=True, exist_ok=True)
            for artifact in (sdist, wheel):
                shutil.copy2(artifact, args.artifacts / artifact.name)
            (args.artifacts / "verification.json").write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
