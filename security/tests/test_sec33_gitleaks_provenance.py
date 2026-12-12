"""File purpose: SEC-3.3 focused Gitleaks provenance and retention contract tests.
Version/date: v0.2.0 / 2026-11-13
Company: Blacksmith Labs
Owner: Habip.D

Run from repository root: python -m unittest discover -s security/tests -p 'test_sec33_gitleaks_provenance.py' -v
Tests use temporary files only; never read actual repository secrets or invoke scanners.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


RUNNER_PATH = Path(__file__).resolve().parents[1] / "scripts" / "security_runner.py"
SPEC = importlib.util.spec_from_file_location("sec33_runner_provenance_test", RUNNER_PATH)
assert SPEC and SPEC.loader
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


class GitleaksProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.sandbox = tempfile.TemporaryDirectory(prefix="sec33-provenance-")
        self.addCleanup(self.sandbox.cleanup)
        self.root = Path(self.sandbox.name)
        self.security = self.root / "security"
        self.reports = self.security / "reports"
        self.reports.mkdir(parents=True)
        config = self.security / "configs" / "gitleaks"
        config.mkdir(parents=True)
        (config / "gitleaks.toml").write_text('title = "test"\n[[allowlists]]\npaths = ["^security/reports/"]\n')
        (config / "baseline.json").write_text("[]")
        self.patchers = [
            mock.patch.object(runner, "ROOT", self.root),
            mock.patch.object(runner, "SECURITY", self.security),
            mock.patch.object(runner, "REPORTS", self.reports),
        ]
        for patcher in self.patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

    def _write(self, filename: str, body: str) -> Path:
        path = self.root / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
        return path

    def test_does_not_certify_scan_outputs_without_explicit_allowlist(self):
        (self.security / "configs" / "gitleaks" / "gitleaks.toml").write_text('title = "test"\n')
        fingerprint, issue = runner._fingerprint_with_reason("gitleaks")
        self.assertIsNone(fingerprint)
        self.assertEqual(issue, "scanner_outputs_not_excluded")

    def test_ignored_env_is_part_of_directory_scan_fingerprint(self):
        self._write(".gitignore", "backend/.env\n")
        secret = self._write("backend/.env", "TEST_TOKEN=synthetic-only\n")
        first, issue = runner._fingerprint_with_reason("gitleaks")
        self.assertIsNone(issue)
        self.assertRegex(first, r"^[0-9a-f]{64}$")
        secret.write_text("TEST_TOKEN=synthetic-change\n")
        second = runner.input_fingerprint("gitleaks")
        self.assertNotEqual(first, second)

    def test_gitleaks_oversize_files_do_not_destroy_provenance(self):
        large = self.root / "large.bin"
        large.write_bytes(b"A" * (runner.GITLEAKS_MAX_TARGET_BYTES + 2))
        first, issue = runner._fingerprint_with_reason("gitleaks")
        self.assertIsNone(issue)
        large.write_bytes(b"B" * (runner.GITLEAKS_MAX_TARGET_BYTES + 2))
        # Gitleaks skips the contents of BOTH oversized files.
        self.assertEqual(first, runner.input_fingerprint("gitleaks"))
        large.write_bytes(b"now small")
        self.assertNotEqual(first, runner.input_fingerprint("gitleaks"))

    def test_symlink_outside_repository_is_skipped_not_followed(self):
        with tempfile.TemporaryDirectory(prefix="external-sec33-") as outside:
            path = Path(outside) / "external.txt"
            path.write_text("synthetic\n")
            link = self.root / "link.txt"
            link.symlink_to(path)
            first, issue = runner._fingerprint_with_reason("gitleaks")
            self.assertIsNone(issue)
            path.write_text("new external content")
            self.assertEqual(first, runner.input_fingerprint("gitleaks"))
            link.unlink()
            link.write_text("regular local file")
            self.assertNotEqual(first, runner.input_fingerprint("gitleaks"))

    def test_gitleaks_input_inventory_has_a_fail_closed_budget(self):
        self._write("a", "one")
        with mock.patch.object(runner, "GITLEAKS_MAX_INVENTORY_ENTRIES", 1):
            fingerprint, issue = runner._fingerprint_with_reason("gitleaks")
        self.assertIsNone(fingerprint)
        self.assertEqual(issue, "input_inventory_too_large")

    def test_report_output_is_not_self_referential_in_fingerprint(self):
        first = runner.input_fingerprint("gitleaks")
        (self.reports / "security-summary.json").write_text("{}")
        self.assertEqual(first, runner.input_fingerprint("gitleaks"))

    def test_scanner_source_mutation_during_run_is_unverified(self):
        source = self._write("source.py", "before")
        version = type("Result", (), {"returncode": 0, "stdout": "8.30.0", "stderr": ""})()

        def simulate_scanner(command, stdout_path, stderr_path, timeout):
            source.write_text("after")
            report_arg = command.index("--report-path") + 1
            Path(command[report_arg]).write_text("[]")
            return 0

        with (mock.patch.object(runner, "verified_tool", return_value={
                  "enabled": True, "binary": "gitleaks", "distribution": "release-archive",
                  "version": "8.30.0", "version_argument": "version", "timeout_seconds": 20}),
              mock.patch.object(runner.shutil, "which", return_value="/synthetic/gitleaks"),
              mock.patch.object(runner, "_verified_native_install", return_value=True),
              mock.patch.object(runner.subprocess, "run", return_value=version),
              mock.patch.object(runner, "_execute_scanner", side_effect=simulate_scanner),
              mock.patch.object(runner, "_safe_report", return_value=[]),
              mock.patch.object(runner, "_revision", return_value={"commit": "a" * 40, "working_tree_dirty": True})):
            row = runner._run_one({"tools": {"gitleaks": {}}}, "gitleaks")
        self.assertEqual(row["state"], "completed")
        self.assertIsNone(row["input_fingerprint"])
        self.assertEqual(row["fingerprint_issue"], "inputs_changed_during_scan")
        self.assertTrue((self.reports / "gitleaks" / "results.json").exists())

    def test_ledger_does_not_repair_unverified_scan_with_posthoc_hash(self):
        self._write("source.py", "data")
        target = self.reports / "gitleaks" / "results.json"
        target.parent.mkdir()
        target.write_text("[]")
        entry = {"tool": "gitleaks", "state": "completed_with_findings", "report":
                 "security/reports/gitleaks/results.json", "finding_count": 50,
                 "fingerprint_issue": "inputs_changed_during_scan", "input_fingerprint": None}
        runner._merge_check_status([entry], mode="gitleaks", timestamp="2026-11-13T00:00:00Z",
                                   revision={"commit": "a" * 40, "working_tree_dirty": True})
        ledger = json.loads((self.reports / "check-status.json").read_text())
        current = ledger["checks"]["gitleaks"]
        self.assertIsNone(current["input_fingerprint"])
        self.assertEqual(current["fingerprint_issue"], "inputs_changed_during_scan")
        self.assertRegex(current["report_sha256"], "^[0-9a-f]{64}$")

    def test_ledger_keeps_verified_digest_and_findings(self):
        self._write("source.py", "data")
        target = self.reports / "gitleaks" / "results.json"
        target.parent.mkdir()
        target.write_text("[]")
        fingerprint = runner.input_fingerprint("gitleaks")
        entry = {"tool": "gitleaks", "state": "completed_with_findings", "report":
                 "security/reports/gitleaks/results.json", "finding_count": 50,
                 "input_fingerprint": fingerprint, "fingerprint_issue": None}
        runner._merge_check_status([entry], mode="gitleaks", timestamp="2026-11-13T00:00:00Z",
                                   revision={"commit": "a" * 40, "working_tree_dirty": True})
        ledger = json.loads((self.reports / "check-status.json").read_text())
        self.assertEqual(ledger["checks"]["gitleaks"]["input_fingerprint"], fingerprint)
        self.assertEqual(ledger["checks"]["gitleaks"]["finding_count"], 50)


    def test_real_config_grouped_reports_exclusion_is_recognized(self):
        """Already-covered reports must not require a duplicate TOML allowlist."""
        config = self.security / "configs" / "gitleaks" / "gitleaks.toml"
        config.write_text("""title = "test"
[[allowlists]]
paths = ['^security/(reports|\\.tools)/']
""")
        self.assertTrue(runner._gitleaks_reports_excluded())
        self.assertIsNotNone(runner.input_fingerprint("gitleaks"))

    def test_globally_excluded_large_trees_are_pruned_but_env_is_hashed(self):
        config = self.security / "configs" / "gitleaks" / "gitleaks.toml"
        config.write_text("""title = "test"
[[allowlists]]
paths = [
  '(^|/)\\.git/',
  '(^|/)\\.venv[^/]*/',
  '(^|/)node_modules/',
  '^security/(reports|\\.tools)/',
]
""")
        excluded = [".git/objects/pack", ".venv-example/lib/python/site-packages", "frontend/node_modules/pkg"]
        for dirname in excluded:
            for i in range(10):
                self._write(f"{dirname}/item{i:02d}.py", "generated only")
        env = self._write("backend/.env", "TEST_KEY=synthetic-a")
        with mock.patch.object(runner, "GITLEAKS_MAX_INVENTORY_ENTRIES", 10):
            original, issue = runner._fingerprint_with_reason("gitleaks")
            self.assertIsNone(issue)
            self.assertIsNotNone(original)
            self._write(".venv-example/lib/python/site-packages/new.py", "generated change")
            self.assertEqual(original, runner.input_fingerprint("gitleaks"))
            env.write_text("TEST_KEY=synthetic-b")
            self.assertNotEqual(original, runner.input_fingerprint("gitleaks"))

    def test_unrecognized_path_regex_does_not_prune_entire_directory(self):
        config = self.security / "configs" / "gitleaks" / "gitleaks.toml"
        config.write_text("""title = "test"
[[allowlists]]
paths = ['^security/reports/', '^backend/only\\.txt$']
""")
        a = self._write("backend/.env", "synthetic_a")
        excluded = self._write("backend/only.txt", "synthetic_b")
        original = runner.input_fingerprint("gitleaks")
        excluded.write_text("synthetic_c")
        self.assertEqual(original, runner.input_fingerprint("gitleaks"))
        a.write_text("synthetic_d")
        self.assertNotEqual(original, runner.input_fingerprint("gitleaks"))

    def test_scoped_allowlist_cannot_certify_generated_report_exclusion(self):
        config = self.security / "configs" / "gitleaks" / "gitleaks.toml"
        config.write_text('title = "test"\n[[allowlists]]\ntargetRules = ["specific"]\npaths = ["^security/reports/"]\n')
        fingerprint, issue = runner._fingerprint_with_reason("gitleaks")
        self.assertIsNone(fingerprint)
        self.assertEqual(issue, "scanner_outputs_not_excluded")

    def test_permission_failure_produces_safe_diagnostic(self):
        self._write("backend/.env", "synthetic")
        with mock.patch.object(runner, "_hash_file", side_effect=PermissionError("sensitive path")):
            fingerprint, issue = runner._fingerprint_with_reason("gitleaks")
        self.assertIsNone(fingerprint)
        self.assertEqual(issue, "input_permission_denied")
        self.assertNotIn("sensitive", issue)

    def test_disappearing_file_has_distinct_diagnostic(self):
        self._write("backend/.env", "synthetic")
        with mock.patch.object(runner, "_hash_file", side_effect=FileNotFoundError("sensitive path")):
            fingerprint, issue = runner._fingerprint_with_reason("gitleaks")
        self.assertIsNone(fingerprint)
        self.assertEqual(issue, "input_disappeared_during_hash")

    def test_unsupported_file_type_fails_closed(self):
        self._write("backend/.env", "synthetic")
        with mock.patch.object(runner, "_hash_file", side_effect=ValueError("Unsupported scanned input type")):
            fingerprint, issue = runner._fingerprint_with_reason("gitleaks")
        self.assertIsNone(fingerprint)
        self.assertEqual(issue, "input_unsupported_type")


if __name__ == "__main__":
    unittest.main()
