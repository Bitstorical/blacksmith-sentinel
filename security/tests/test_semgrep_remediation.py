"""File purpose: Offline SEC-3.4 security invariants and candidate lab tests.
Version/date: SEC-3.7 / 2026-11-24
Company: Blacksmith Labs
Owner: Habip.D

How to use this script:
  python3 -m unittest discover -s security/tests -p 'test_semgrep_remediation.py' -v
No scanner installation, network calls, or actual Semgrep execution occurs.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

SRC = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SRC))
import semgrep_remediation as rem  # noqa: E402


SAMPLE_METADATA = ("Metadata-Version: 2.1\nName: semgrep\nVersion: 1.187.0\n"
                   "Requires-Dist: requests>=2\n"
                   + "".join(f"Requires-Dist: {name}{'>=0' if name != 'mcp' else '==1.29.0'}\n"
                             for name in rem.TARGETS)
                   + "\nExample body\n").encode()
BASE = {"semgrep": "1.187.0", "platform": "darwin-arm64", "python": "3.12",
        "original_wheel_sha256": "", "approved_lock_sha256": "a" * 64,
        "approved_package_count": 66, "manifest_sha256": "b" * 64}


def wheel(path, name, version, metadata):
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(f"{name}-{version}.dist-info/METADATA", metadata)
        z.writestr(f"{name}-{version}.dist-info/RECORD", "")
        z.writestr("sample.py", b"CONST = 1\n")


class MetadataTests(unittest.TestCase):
    def test_exactly_seven_requirements_modified_and_others_preserved(self):
        changed, old = rem.rewrite_metadata(SAMPLE_METADATA)
        self.assertEqual(set(old), set(rem.TARGETS))
        self.assertIn(b"Requires-Dist: requests>=2", changed)
        self.assertIn(b"Requires-Dist: mcp==1.30.0", changed)
        self.assertIn(b"Requires-Dist: opentelemetry-api==1.45.2", changed)
        self.assertIn(b"Requires-Dist: wcmatch==11.2", changed)
        self.assertIn(b"Example body", changed)
        self.assertNotIn(b"mcp==1.29.0", changed)

    def test_fails_closed_if_missing_upstream_dependency(self):
        with self.assertRaises(rem.RemediationError):
            rem.rewrite_metadata(SAMPLE_METADATA.replace(b"Requires-Dist: mcp==1.29.0\n", b""))

    def test_rejects_marked_requirement(self):
        bad = SAMPLE_METADATA.replace(b"Requires-Dist: mcp==1.29.0", b"Requires-Dist: mcp==1.29.0; python_version > '3.11'")
        with self.assertRaises(rem.RemediationError):
            rem.rewrite_metadata(bad)

    def test_rejects_duplicate_requirement(self):
        with self.assertRaises(rem.RemediationError):
            rem.rewrite_metadata(SAMPLE_METADATA.replace(b"Requires-Dist: mcp==1.29.0\n", b"Requires-Dist: mcp==1.29.0\nRequires-Dist: mcp==1.29.0\n"))

    def test_wheel_patch_does_not_change_code_and_regenerates_record(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "semgrep-1.187.0-py3-none-any.whl"
            custom = Path(temp) / "candidate.whl"
            wheel(source, "semgrep", "1.187.0", SAMPLE_METADATA)
            original_sha = rem._sha(source)
            changes = rem.patch_wheel(source, custom)
            self.assertEqual(set(changes), set(rem.TARGETS))
            self.assertEqual(rem._sha(source), original_sha)
            with zipfile.ZipFile(custom) as changed:
                self.assertEqual(changed.read("sample.py"), b"CONST = 1\n")
                self.assertIn(b"mcp==1.30.0", changed.read("semgrep-1.187.0.dist-info/METADATA"))
                record = changed.read("semgrep-1.187.0.dist-info/RECORD").decode()
                self.assertIn("sha256=", record)
                self.assertIn("semgrep-1.187.0.dist-info/METADATA", record)

    def test_rejects_symlinked_source_wheel(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "real.whl"
            wheel(source, "semgrep", "1.187.0", SAMPLE_METADATA)
            link = Path(temp) / "link.whl"
            link.symlink_to(source)
            with self.assertRaises(rem.RemediationError):
                rem.patch_wheel(link, Path(temp) / "dest.whl")


class CliIntegrationTests(unittest.TestCase):
    def test_cli_exposes_controlled_sec34_actions(self):
        from sentinel.cli import parser_factory
        parser = parser_factory()
        for action in ("status", "prepare", "verify", "test", "approve"):
            arguments = ["semgrep-remediation", action]
            if action == "approve":
                arguments.extend(["--sha256", "a" * 64, "--yes"])
            self.assertEqual(parser.parse_args(arguments).remediation_action, action)

    def test_cli_lab_approval_does_not_invoke_normal_installer(self):
        from sentinel.cli import semgrep_remediation_command
        from sentinel.config import Paths
        root = Path(__file__).resolve().parents[2]
        paths = Paths(root)
        class FakeResult:
            returncode = 0
        with patch("subprocess.run", return_value=FakeResult()) as proc:
            status = semgrep_remediation_command(paths, "approve", sha256="a" * 64, yes=True)
        self.assertEqual(status, 0)
        args = proc.call_args.args[0]
        self.assertIn("semgrep_remediation.py", args[1])
        self.assertNotIn("scanner_bootstrap.py", args)
        self.assertEqual(args[-3:], ["--sha256", "a" * 64, "--yes"])


class LabBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.lab = self.root / "sec34"
        self.cand = self.lab / "candidate"
        self.wheels = self.cand / "wheelhouse"
        self.wheels.mkdir(parents=True)
        self.globals = [patch.object(rem, "LAB", self.lab), patch.object(rem, "CANDIDATE", self.cand),
                        patch.object(rem, "WHEELS", self.wheels)]
        for p in self.globals:
            p.start()
            self.addCleanup(p.stop)

    def test_install_lab_refuses_unverified_candidate(self):
        with patch.object(rem, "verify", return_value={}):
            with self.assertRaises(rem.RemediationError):
                rem.install_lab()
        self.assertFalse((self.lab / "validated-venv").exists())

    def test_prepare_requires_explicit_network_permission(self):
        with self.assertRaises(rem.RemediationError):
            rem.prepare(allow_network=False)
        self.assertFalse((self.cand / "candidate.json").exists())

    def test_approve_rejects_missing_test_and_wrong_digest(self):
        (self.cand / "candidate.json").write_text("{}", encoding="utf-8")
        sha = rem._sha(self.cand / "candidate.json")
        with patch.object(rem, "verify", return_value={}):
            with self.assertRaises(rem.RemediationError):
                rem.approve(sha256="0" * 64, yes=True)
            with self.assertRaises(rem.RemediationError):
                rem.approve(sha256=sha, yes=False)
            with self.assertRaises(rem.RemediationError):
                rem.approve(sha256=sha, yes=True)
        self.assertFalse((self.cand / "approved.json").exists())

    def test_approve_lab_only_after_passed_test_and_explicit_digest(self):
        (self.cand / "candidate.json").write_text("{}", encoding="utf-8")
        sha = rem._sha(self.cand / "candidate.json")
        rem._save(self.cand / "test-result.json", {"schema": "SEC-3.4-test-v1", "state": "PASS", "candidate_sha256": sha})
        with patch.object(rem, "verify", return_value={}):
            rem.approve(sha256=sha, yes=True)
        approved = rem._load(self.cand / "approved.json")
        self.assertEqual(approved["scope"], "EXPERIMENTAL_LAB_ONLY_NO_OPERATIONAL_INSTALL")
        self.assertEqual(approved["candidate_sha256"], sha)
        self.assertFalse((self.root / "tools.json").exists())

    def _create_candidate(self):
        src = self.cand / "upstream" / "semgrep-1.187.0-py3-none-any.whl"
        src.parent.mkdir()
        wheel(src, "semgrep", "1.187.0", SAMPLE_METADATA)
        base = {**BASE, "original_wheel_sha256": rem._sha(src)}
        patched = self.wheels / src.name
        changes = rem.patch_wheel(src, patched)
        evidence_wheels = []
        rows = []
        names = [("semgrep", "1.187.0", patched)]
        for name, spec in rem.TARGETS.items():
            version = spec.removeprefix("==")
            local = self.wheels / f"{name.replace('-', '_')}-{version}-py3-none-any.whl"
            wheel(local, name.replace('-', '_'), version, f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n\n".encode())
            names.append((name, version, local))
        for name, version, path in names:
            sha = rem._sha(path)
            rows.append((name, version, sha))
            evidence_wheels.append({"name": name, "version": version, "filename": path.name, "sha256": sha,
                                    "origin": "local-metadata-rewrite" if name == "semgrep" else "pypi-published"})
        lock = self.cand / "requirements-experimental.txt"
        rem._write_lock(lock, base, rows)
        evidence = {"schema": rem.CANDIDATE_SCHEMA, "baseline": base, "experimental_only": True,
                    "modified_wheel_sha256": rem._sha(patched), "upstream_wheel_filename": src.name,
                    "requirements_sha256": rem._sha(lock), "modified_metadata": changes,
                    "wheels": evidence_wheels}
        rem._save(self.cand / "candidate.json", evidence)
        return base, evidence

    def test_verify_rejects_tampered_original_wheel_and_candidate(self):
        base, evidence = self._create_candidate()
        with patch.object(rem, "_approved_baseline", return_value=base), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(rem.verify()["schema"], rem.CANDIDATE_SCHEMA)
            upstream = self.cand / "upstream" / evidence["upstream_wheel_filename"]
            with upstream.open("ab") as output:
                output.write(b"tamper")
            with self.assertRaises(rem.RemediationError):
                rem.verify()

    def test_verify_rejects_any_unrecorded_wheel_file(self):
        base, evidence = self._create_candidate()
        (self.wheels / "unexpected.whl").write_bytes(b"not allowed")
        with patch.object(rem, "_approved_baseline", return_value=base):
            with self.assertRaises(rem.RemediationError):
                rem.verify()

    def test_test_failure_records_fail_and_never_approves(self):
        self._create_candidate()
        with patch.object(rem, "verify", return_value={"baseline": {"semgrep": "1.187.0"}}), \
             patch.object(rem, "_run", side_effect=rem.RemediationError("mocked failure")):
            with self.assertRaises(rem.RemediationError):
                rem.test()
        self.assertEqual(rem._load(self.cand / "test-result.json")["state"], "FAIL")
        self.assertFalse((self.cand / "approved.json").exists())


if __name__ == "__main__":
    unittest.main()
