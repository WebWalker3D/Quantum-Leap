# SPDX-License-Identifier: CPAL-1.0
# Quantum Leap. Original Developer: Blaine Bouvier, Copyright (c) 2026.
"""Release version, verified-input, archive and provenance regressions."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock


path = Path(__file__).resolve().parents[1] / "tools" / "package_release.py"
spec = importlib.util.spec_from_file_location("ql_package_release", path)
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


def write_versions(root, cargo, project):
    (root / "Cargo.toml").write_text("[package]\nversion = " + json.dumps(cargo) + "\n")
    (root / "pyproject.toml").write_text("[project]\nversion = " + json.dumps(project) + "\n")


class ReleaseVersions(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def test_matching_stable_v6_versions(self):
        for version in ("6.2.2", "6.2.3", "6.0.0", "6.10.23"):
            with self.subTest(version=version):
                write_versions(self.root, version, version)
                self.assertEqual(release.release_version(self.root), version)

    def test_mismatch_fails_before_artifacts_or_commands(self):
        write_versions(self.root, "6.2.2", "6.2.3")
        with mock.patch.object(release, "command") as command:
            with self.assertRaisesRegex(release.ReleaseError, "must match"):
                release.build_release(self.root, self.root / "missing-binary",
                                      self.root / "missing-assets", release.PLATFORM)
            command.assert_not_called()

    def test_invalid_release_versions_fail(self):
        versions = ("5.2.2", "7.0.0", "6.2", "6.02.3", "6.2.03", "6.2.3-rc.1",
                    "6.2.3+build", " 6.2.3", "6.2.3 ", "6.2.3\n", "6.\u0662.3",
                    "", 6, True, [6, 2, 3])
        for version in versions:
            with self.subTest(version=version):
                write_versions(self.root, version, version)
                with self.assertRaisesRegex(release.ReleaseError, "stable 6.x.y"):
                    release.release_version(self.root)

    def test_missing_or_malformed_version_metadata_fails(self):
        for cargo in ("[package]\n", "[package]\nversion = \"unterminated\n"):
            with self.subTest(cargo=cargo):
                write_versions(self.root, "6.2.3", "6.2.3")
                (self.root / "Cargo.toml").write_text(cargo)
                with self.assertRaisesRegex(release.ReleaseError, "missing or invalid"):
                    release.release_version(self.root)

    def test_cli_reports_the_selected_manifest_version(self):
        for version in ("6.2.2", "6.2.3"):
            with self.subTest(version=version):
                manifest = {"version": version, "source_commit": "a" * 40,
                            "source_dirty": False, "artifacts": [{"name": "asset"}]}
                output = io.StringIO()
                argv = ["package_release.py", "--binary", "binary", "--artifacts", "assets",
                        "--platform", release.PLATFORM]
                with mock.patch.object(sys, "argv", argv), \
                        mock.patch.object(release, "build_release", return_value=manifest), \
                        contextlib.redirect_stdout(output):
                    release.main()
                self.assertEqual(json.loads(output.getvalue())["version"], version)


@unittest.skipUnless(os.name == "posix" and shutil.which("git"), "requires POSIX executable and git")
class ReleasePackaging(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)

    def git(self, *args):
        return subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", *args],
            cwd=self.root, check=True, capture_output=True, text=True, timeout=15,
        ).stdout.strip()

    def executable(self, version):
        self.binary.write_text(
            f"#!{sys.executable}\nimport sys\n"
            "if sys.argv[1:] != ['--version']:\n    raise SystemExit(2)\n"
            f"print({'quantum-leap ' + version!r})\n"
        )
        self.binary.chmod(0o755)

    def fixture(self, version, *, formal=False):
        directory = self.base / str(len(list(self.base.iterdir())))
        self.root = directory / "source"
        self.root.mkdir(parents=True)
        self.artifacts = directory / "artifacts"
        self.artifacts.mkdir()
        self.binary = directory / "quantum-leap"
        self.executable(version)
        write_versions(self.root, version, version)
        for name in ("LICENSE", "ATTRIBUTION.md", "README.md", "SECURITY.md", "CHANGELOG.md"):
            (self.root / name).write_text(f"fixture {name}\n")
        notes = self.root / "docs" / "releases" / f"v{version}.md"
        notes.parent.mkdir(parents=True)
        notes.write_text(f"Release {version}\n")
        if formal:
            for name in ("formal/README.md", "formal/models/baseline.pv", "formal/results/summary.json"):
                path = self.root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(f"tracked fixture {name}\n")
        self.git("init", "-q")
        self.git("add", ".")
        self.git("-c", "user.name=Release Tests", "-c", "user.email=release-tests@example.invalid",
                 "commit", "-qm", "release fixture")
        # Untracked tools/evidence must not leak into the release archive.
        untracked = self.root / "formal" / "proverif"
        untracked.parent.mkdir(exist_ok=True)
        untracked.write_text("untracked prover executable fixture\n")
        entries = []
        for name in (f"quantum_leap_transport-{version}.tar.gz",
                     f"quantum_leap_transport-{version}-py3-none-any.whl"):
            data = f"verified package fixture {name}\n".encode()
            (self.artifacts / name).write_bytes(data)
            entries.append({"name": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
        self.verification = {"version": version, "artifacts": entries}
        self.write_verification()

    def write_verification(self):
        (self.artifacts / "verification.json").write_text(json.dumps(self.verification))

    def build(self, *, notices=None):
        # Execute the supplied binary and Git for real. The fixture substitutes
        # only unrelated local Rust-toolchain and dependency-notice inventory.
        original_command = release.command

        def command(args, root, label):
            if args == ["rustc", "--version"]:
                return "rustc fixture"
            if args == ["rustc", "-vV"]:
                return "rustc fixture\nhost: " + release.TARGET
            return original_command(args, root, label)

        with mock.patch.object(release, "command", side_effect=command), \
                mock.patch.object(release, "dependency_notices",
                                  side_effect=notices or (lambda *_: ([], {"fixture": True}))):
            return release.build_release(self.root, self.binary, self.artifacts, release.PLATFORM)

    def test_both_releases_build_versioned_archives_and_exact_checksums(self):
        for version in ("6.2.2", "6.2.3"):
            with self.subTest(version=version):
                self.fixture(version, formal=version == "6.2.3")
                manifest = self.build()
                self.assertEqual(manifest["version"], version)
                self.assertEqual(manifest["source_commit"], self.git("rev-parse", "HEAD"))
                self.assertIs(manifest["source_dirty"], False)
                top = f"quantum-leap-{version}-{release.PLATFORM}"
                expected = {f"{top}.tar.gz", "verification.json",
                            f"quantum_leap_transport-{version}.tar.gz",
                            f"quantum_leap_transport-{version}-py3-none-any.whl"}
                self.assertEqual({item["name"] for item in manifest["artifacts"]}, expected)
                with tarfile.open(self.artifacts / f"{top}.tar.gz") as archive:
                    names = set(archive.getnames())
                    self.assertIn(f"{top}/docs/releases/v{version}.md", names)
                    self.assertIn(f"{top}/LICENSE", names)
                    self.assertEqual(archive.getmember(f"{top}/quantum-leap").mode, 0o755)
                    self.assertEqual(archive.extractfile(f"{top}/quantum-leap").read(), self.binary.read_bytes())
                    self.assertNotIn(f"{top}/formal/proverif", names)
                    if version == "6.2.3":
                        for name in ("formal/README.md", "formal/models/baseline.pv", "formal/results/summary.json"):
                            self.assertIn(f"{top}/{name}", names)
                recorded = json.loads((self.artifacts / "release-manifest.json").read_text())
                self.assertEqual(recorded, manifest)
                sums = dict(line.split("  ", 1)[::-1]
                            for line in (self.artifacts / "SHA256SUMS").read_text().splitlines())
                self.assertEqual(set(sums), expected | {"release-manifest.json"})
                for name, digest in sums.items():
                    self.assertEqual(digest, hashlib.sha256((self.artifacts / name).read_bytes()).hexdigest())

    def test_actual_executable_wrong_version_is_rejected(self):
        self.fixture("6.2.3")
        self.executable("6.2.2")
        with self.assertRaisesRegex(release.ReleaseError, "binary version mismatch"):
            self.build()
        self.assertFalse((self.artifacts / "release-manifest.json").exists())

    def test_verified_package_version_must_match_source(self):
        self.fixture("6.2.3")
        self.verification["version"] = "6.2.2"
        self.write_verification()
        with self.assertRaisesRegex(release.ReleaseError, "verification version"):
            self.build()

    def test_artifact_name_must_match_selected_version(self):
        self.fixture("6.2.3")
        entry = self.verification["artifacts"][0]
        old_name = entry["name"]
        entry["name"] = old_name.replace("6.2.3", "6.2.2")
        (self.artifacts / old_name).rename(self.artifacts / entry["name"])
        self.write_verification()
        with self.assertRaisesRegex(release.ReleaseError, "unexpected or duplicate"):
            self.build()

    def test_selected_version_release_notes_are_required(self):
        self.fixture("6.2.3")
        (self.root / "docs" / "releases" / "v6.2.3.md").rename(
            self.root / "docs" / "releases" / "v6.2.2.md")
        with self.assertRaisesRegex(release.ReleaseError, "docs/releases/v6.2.3.md"):
            self.build()

    def test_verified_bytes_are_rechecked_after_archive_assembly(self):
        self.fixture("6.2.3")

        def notices(*_):
            asset = self.artifacts / self.verification["artifacts"][0]["name"]
            asset.write_bytes(asset.read_bytes() + b"changed after first verification")
            return [], {"fixture": True}

        with self.assertRaisesRegex(release.ReleaseError, "hash or size mismatch"):
            self.build(notices=notices)
        self.assertFalse((self.artifacts / "release-manifest.json").exists())

    def test_dirty_source_remains_visible_in_provenance(self):
        self.fixture("6.2.3")
        (self.root / "README.md").write_text("changed source\n")
        self.assertIs(self.build()["source_dirty"], True)


if __name__ == "__main__":
    unittest.main()
