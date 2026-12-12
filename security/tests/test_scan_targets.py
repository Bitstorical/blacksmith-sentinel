"""Purpose: Offline, mock-only SCAN-1.0 scope, safety, and reporting regressions.
Version/date: v1.0.2 / 2026-11-14
Company: Blacksmith Labs
Owner: Habip.D

Run: python -m unittest discover -s security/tests -p 'test_scan_targets.py' -v
No scanner, network access, database, Git mutation, or application service is used.
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[2]


def module_from_path(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ProfilesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="sentinel-profile-unit-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for folder in (
            "sentinel", "backend/app", "backend/tests", "frontend/src", "security/scripts",
            "security/configs/semgrep", "security/configs/gitleaks", "security/configs/osv",
            "security/configs/zizmor", ".github/workflows",
        ):
            (self.root / folder).mkdir(parents=True, exist_ok=True)
        shutil.copy2(SOURCE / "sentinel" / "targets.py", self.root / "sentinel/targets.py")
        shutil.copy2(SOURCE / "security/configs/scan-targets.json", self.root / "security/configs/scan-targets.json")
        (self.root / "backend/app/example.py").write_text("# synthetic source\n", encoding="utf-8")
        (self.root / "backend/tests/test_example.py").write_text("# synthetic test\n", encoding="utf-8")
        (self.root / "backend/requirements.lock").write_text("# synthetic lock\n", encoding="utf-8")
        (self.root / "frontend/package-lock.json").write_text("{}\n", encoding="utf-8")
        (self.root / "security/configs/semgrep/sentinel.yml").write_text("rules: []\n", encoding="utf-8")
        (self.root / "security/configs/gitleaks/gitleaks.toml").write_text('''[[allowlists]]
condition = "OR"
paths = ['^security/(reports|\\.tools)/']
''', encoding="utf-8")
        (self.root / "security/configs/gitleaks/baseline.json").write_text("[]\n", encoding="utf-8")
        (self.root / "security/configs/osv/README.md").write_text("synthetic\n", encoding="utf-8")
        (self.root / "security/configs/zizmor/README.md").write_text("synthetic\n", encoding="utf-8")
        (self.root / ".github/workflows/test.yml").write_text("name: synthetic\n", encoding="utf-8")
        (self.root / "security/configs/tools.json").write_text('{"schema":"SEC-3.0-tool-manifest-v1","tools":{}}')
        (self.root / "security/configs/exceptions.json").write_text('{"schema":"SEC-3.0-exceptions-v1","exceptions":[]}')
        (self.root / "security/configs/finding-status.json").write_text('{"schema":"SEC-3.0-finding-status-v1","statuses":[]}')
        self.targets = module_from_path("scan_targets_fixture", SOURCE / "sentinel/targets.py")
        self.runner = module_from_path("security_runner_fixture", SOURCE / "security/scripts/security_runner.py")
        self.original = (self.root / "security/configs/scan-targets.json").read_text(encoding="utf-8")
        self.environment = patch.multiple(self.runner, ROOT=self.root, SECURITY=self.root / "security", REPORTS=self.root / "security/reports")
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def test_selected_profiles_resolve_exact_scanner_directories(self):
        profiles = self.targets.load_profiles(self.root)
        self.assertEqual(set(profiles), {"application", "backend", "security", "repository"})
        self.assertEqual(profiles["backend"]["targets"]["semgrep"], ("backend/app", "backend/tests"))
        self.assertEqual(profiles["backend"]["targets"]["gitleaks"], ("backend",))
        self.assertEqual(self.targets.report_directory(self.root, "backend"), self.root / "security/reports/profiles/backend")
        self.assertEqual(self.targets.report_directory(self.root), self.root / "security/reports")

    def test_rejects_traversal_absolute_and_unexpected_scanner_root(self):
        for target in ("../outside", "/tmp", "security/reports", "security/.tools", ".git", "./../outside", "backend/./app", "-unsafe"):
            payload = json.loads(self.original)
            payload["profiles"]["backend"]["targets"]["semgrep"] = [target]
            (self.root / "security/configs/scan-targets.json").write_text(json.dumps(payload))
            with self.subTest(target=target), self.assertRaises(self.targets.TargetConfigurationError):
                self.targets.load_profiles(self.root)
        (self.root / "security/configs/scan-targets.json").write_text(self.original)

    def test_rejects_symlinked_target_and_report_directory(self):
        (self.root / "linked").symlink_to(self.root / "backend", target_is_directory=True)
        payload = json.loads(self.original)
        payload["profiles"]["backend"]["targets"]["semgrep"] = ["linked"]
        (self.root / "security/configs/scan-targets.json").write_text(json.dumps(payload))
        with self.assertRaises(self.targets.TargetConfigurationError):
            self.targets.load_profiles(self.root)
        (self.root / "security/configs/scan-targets.json").write_text(self.original)
        (self.root / "security/reports").mkdir(parents=True)
        (self.root / "security/reports/profiles").symlink_to(self.root / "frontend", target_is_directory=True)
        with self.assertRaises(self.targets.TargetConfigurationError):
            self.targets.report_directory(self.root, "backend")

    def test_semgrep_rejects_out_of_tree_nested_symlink_before_execution(self):
        (self.root / "backend/app/outside").symlink_to("/tmp", target_is_directory=True)
        with self.assertRaises(self.runner.ConfigurationError):
            self.runner._scanner_command("semgrep", profile="backend")

    def test_mac_alias_root_allows_valid_targets_but_still_rejects_escaping_symlinks(self):
        # Reproduce macOS's /var -> /private/var difference without requiring
        # a macOS host: the fixture's root can be reached via a symlink alias.
        alias = self.root.parent / (self.root.name + "-alias")
        alias.symlink_to(self.root, target_is_directory=True)
        self.addCleanup(alias.unlink)
        with patch.multiple(self.runner, ROOT=alias, SECURITY=alias / "security",
                            REPORTS=alias / "security/reports"):
            command, _ = self.runner._scanner_command("semgrep", profile="backend")
            self.assertEqual(command[-2:], ["backend/app", "backend/tests"])
            self.assertIsNotNone(self.runner.input_fingerprint("semgrep", profile="backend"))
            link = self.root / "backend/app/outside"
            link.symlink_to(self.root.parent, target_is_directory=True)
            with self.assertRaises(self.runner.ConfigurationError):
                self.runner._scanner_command("semgrep", profile="backend")
            link.unlink()
            # Symlinks into generated reports remain forbidden even when the
            # repository itself is accessed through the alias.
            (self.root / "security/reports").mkdir(exist_ok=True)
            link.symlink_to(self.root / "security/reports", target_is_directory=True)
            with self.assertRaises(self.runner.ConfigurationError):
                self.runner._scanner_command("semgrep", profile="backend")

    def test_mac_alias_legacy_scanner_evidence_remains_current_and_reusable(self):
        # An approved scanner result is current only if the input fingerprint
        # can be recomputed under the same physical repository, even when the
        # legacy test fixture names its root via a symlink alias.
        alias = self.root.parent / (self.root.name + "-report-alias")
        alias.symlink_to(self.root, target_is_directory=True)
        self.addCleanup(alias.unlink)
        reporter = module_from_path("security_report_alias_fixture", SOURCE / "security/scripts/security_report.py")
        with patch.multiple(self.runner, ROOT=alias, SECURITY=alias / "security",
                            REPORTS=alias / "security/reports"), patch.multiple(
                            reporter, ROOT=alias, REPORTS=alias / "security/reports",
                            EXCEPTIONS=alias / "security/configs/exceptions.json",
                            FINDING_STATUS=alias / "security/configs/finding-status.json"), patch.dict(
                            sys.modules, {"security_runner": self.runner}):
            semgrep_report = alias / "security/reports/semgrep/results.json"
            gitleaks_report = alias / "security/reports/gitleaks/results.json"
            self.runner._write_private_json(semgrep_report, {"results": [], "analysis_warnings": []})
            self.runner._write_private_json(gitleaks_report, [])
            before = self.runner.input_fingerprint("gitleaks")
            self.assertIsNotNone(before)
            results = [
                {"tool": "semgrep", "state": "completed", "report": "security/reports/semgrep/results.json"},
                {"tool": "gitleaks", "state": "completed", "report": "security/reports/gitleaks/results.json",
                 "input_fingerprint": before},
            ]
            self.runner._merge_check_status(results, mode="quick", timestamp="2026-11-14T00:00:00Z", revision={})
            summary = reporter.generate_report()
            self.assertEqual(summary["inputs"]["semgrep"], "parsed")
            self.assertEqual(summary["inputs"]["gitleaks"], "parsed")
            self.runner._merge_check_status([{"tool": "gitleaks", "state": "scanner_error", "report": None}],
                                            mode="gitleaks", timestamp="2026-11-14T00:01:00Z", revision={})
            previous = reporter.generate_report()
            self.assertEqual(previous["inputs"]["gitleaks"], "previous")
            self.assertFalse(previous["check_states"]["gitleaks"]["current"])

    def test_profile_scanner_commands_are_scoped_while_legacy_is_unchanged(self):
        command, result = self.runner._scanner_command("semgrep", profile="backend")
        self.assertEqual(command[-2:], ["backend/app", "backend/tests"])
        self.assertIn("--exclude", command)
        self.assertEqual(result, self.root / "security/reports/semgrep/results.json")  # report root set per runner invocation
        command, _ = self.runner._scanner_command("gitleaks", profile="backend")
        self.assertEqual(command[2], "backend")
        history, _ = self.runner._scanner_command("gitleaks", historical=True, profile="backend")
        self.assertEqual(history[1:3], ["git", "."])
        command, _ = self.runner._scanner_command("osv", profile="backend")
        self.assertIn("--lockfile=requirements.txt:backend/requirements.lock", command)
        self.assertNotIn("--lockfile=frontend/package-lock.json", command)
        command, _ = self.runner._scanner_command("semgrep")
        self.assertEqual(command[-3:], ["backend/app", "frontend/src", "security/scripts"])
        self.assertNotIn("--exclude", command)

    def test_scoped_fingerprints_track_profile_configuration_and_source_bytes(self):
        before = self.runner.input_fingerprint("semgrep", profile="backend")
        self.assertIsNotNone(before)
        (self.root / "backend/app/example.py").write_text("# changed source\n", encoding="utf-8")
        changed = self.runner.input_fingerprint("semgrep", profile="backend")
        self.assertNotEqual(before, changed)
        payload = json.loads(self.original)
        payload["profiles"]["backend"]["description"] += " changed"
        (self.root / "security/configs/scan-targets.json").write_text(json.dumps(payload))
        self.assertNotEqual(changed, self.runner.input_fingerprint("semgrep", profile="backend"))

    def test_runner_preserves_legacy_report_path_after_custom_profile(self):
        failed = {"tool": "semgrep", "state": "configuration_error", "exit_code": None, "report": None}
        with patch.object(self.runner, "_run_one", return_value=failed):
            self.assertEqual(self.runner.run("semgrep", profile="backend"), 2)
            self.assertEqual(self.runner.run("semgrep"), 2)
        custom = self.root / "security/reports/profiles/backend/run-status.json"
        default = self.root / "security/reports/run-status.json"
        self.assertTrue(custom.exists())
        self.assertTrue(default.exists())
        self.assertEqual(json.loads(custom.read_text())["scan_profile"], "backend")
        self.assertIsNone(json.loads(default.read_text())["scan_profile"])

    def test_legacy_report_override_is_not_replaced_by_security_directory(self):
        # SEC-3.3 isolated-test fixtures override REPORTS directly. The
        # SCAN-1.0 profile integration must not silently redirect legacy
        # run-status or check-status into the module's SECURITY directory.
        target = self.root / "security/reports"
        fake = {"tool": "semgrep", "state": "scanner_error", "report": None}
        with patch.object(self.runner, "SECURITY", self.root / "unexpected-security"), \
                patch.object(self.runner, "load_manifest", return_value={}), \
                patch.object(self.runner, "_run_one", return_value=fake):
            self.assertEqual(self.runner.run("semgrep"), 2)
        self.assertEqual(self.runner.REPORTS, target)
        status = json.loads((target / "run-status.json").read_text(encoding="utf-8"))
        ledger = json.loads((target / "check-status.json").read_text(encoding="utf-8"))
        self.assertEqual(status["tools"][0]["state"], "scanner_error")
        self.assertEqual(ledger["checks"]["semgrep"]["state"], "scanner_error")
        self.assertFalse((self.root / "unexpected-security/reports/run-status.json").exists())

    def test_legacy_run_keeps_scanner_and_reporter_evidence_in_sync(self):
        reporter = module_from_path("security_report_legacy_regression_fixture",
                                    SOURCE / "security/scripts/security_report.py")
        root_reports = self.root / "security/reports"
        output = root_reports / "semgrep/results.json"
        self.runner._write_private_json(output, {"results": [], "analysis_warnings": []})
        row = {"tool": "semgrep", "state": "completed", "exit_code": 0,
               "report": "security/reports/semgrep/results.json", "version": "1.182.0"}
        with patch.object(self.runner, "load_manifest", return_value={}), \
                patch.object(self.runner, "_run_one", return_value=row):
            self.assertEqual(self.runner.run("semgrep"), 0)
        with patch.multiple(reporter, ROOT=self.root, REPORTS=root_reports,
                            EXCEPTIONS=self.root / "security/configs/exceptions.json",
                            FINDING_STATUS=self.root / "security/configs/finding-status.json"), \
                patch.dict(sys.modules, {"security_runner": self.runner}):
            summary = reporter.generate_report()
        self.assertEqual(summary["inputs"]["semgrep"], "parsed")
        self.assertEqual(summary["check_states"]["semgrep"]["state"], "completed")

    def test_gitleaks_failed_rerun_retains_previous_evidence_without_current_coverage(self):
        reporter = module_from_path("security_report_gitleaks_regression_fixture",
                                    SOURCE / "security/scripts/security_report.py")
        root_reports = self.root / "security/reports"
        output = root_reports / "gitleaks/results.json"
        self.runner._write_private_json(output, [])
        fingerprint = self.runner.input_fingerprint("gitleaks")
        self.assertIsNotNone(fingerprint)
        good = {"tool": "gitleaks", "state": "completed", "exit_code": 0,
                "report": "security/reports/gitleaks/results.json",
                "input_fingerprint": fingerprint, "version": "8.30.0"}
        failed = {"tool": "gitleaks", "state": "scanner_error", "exit_code": 2,
                  "report": None}
        with patch.object(self.runner, "load_manifest", return_value={}), \
                patch.object(self.runner, "_run_one", side_effect=[good, failed]):
            self.assertEqual(self.runner.run("gitleaks"), 0)
            with patch.multiple(reporter, ROOT=self.root, REPORTS=root_reports,
                                EXCEPTIONS=self.root / "security/configs/exceptions.json",
                                FINDING_STATUS=self.root / "security/configs/finding-status.json"), \
                    patch.dict(sys.modules, {"security_runner": self.runner}):
                summary = reporter.generate_report()
                self.assertEqual(summary["inputs"]["gitleaks"], "parsed")
                self.assertEqual(self.runner.run("gitleaks"), 2)
                retained = reporter.generate_report()
        self.assertEqual(retained["inputs"]["gitleaks"], "previous")
        self.assertFalse(retained["check_states"]["gitleaks"]["current"])
        ledger = json.loads((root_reports / "check-status.json").read_text(encoding="utf-8"))
        self.assertEqual(ledger["checks"]["gitleaks"]["state"], "scanner_error")
        self.assertEqual(ledger["checks"]["gitleaks"]["last_success"]["state"], "completed")

    def test_profile_report_is_incomplete_if_scanners_did_not_run(self):
        report_module = module_from_path("security_report_fixture", SOURCE / "security/scripts/security_report.py")
        with patch.multiple(report_module,
                            ROOT=self.root, REPORTS=self.root / "security/reports",
                            EXCEPTIONS=self.root / "security/configs/exceptions.json",
                            FINDING_STATUS=self.root / "security/configs/finding-status.json"):
            with patch.dict(sys.modules, {"security_runner": self.runner}):
                summary = report_module.generate_report(profile="backend")
        self.assertEqual(summary["scan_profile"], "backend")
        self.assertEqual(summary["coverage"], "incomplete")
        self.assertFalse((self.root / "security/reports/security-summary.json").exists())
        self.assertTrue((self.root / "security/reports/profiles/backend/security-summary.json").exists())

    def test_custom_report_ledger_is_not_legacy_ledger(self):
        result = {"tool": "semgrep", "state": "running", "exit_code": None, "report": None}
        self.runner._merge_check_status([result], mode="semgrep", timestamp="2026-11-14T00:00:00Z", revision={}, profile="backend")
        custom = self.root / "security/reports/profiles/backend/check-status.json"
        self.assertTrue(custom.exists())
        ledger = json.loads(custom.read_text())
        self.assertEqual(ledger["scan_profile"], "backend")
        self.assertFalse((self.root / "security/reports/check-status.json").exists())


if __name__ == "__main__":
    unittest.main()
