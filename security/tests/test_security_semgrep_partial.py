"""File purpose: SEC-3.2.3 focused, offline Semgrep partial-analysis regression tests.
Version/date: v0.1.1 / 2026-12-04
Company: Blacksmith Labs
Owner: Habip.D

Run: python -m unittest discover -s security/tests -p 'test_security_*.py'
All scanner invocations, network and installations are mocked.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import security_runner as runner  # noqa: E402
import security_report as reporter  # noqa: E402

REV = {"commit": "a" * 40, "working_tree_dirty": True}
WARNED_FILES = (
    ("frontend/src/app/layouts/Layout.tsx", [361]),
    ("frontend/src/features/candidate-documents/pages/ResumePage.tsx", [420, 435]),
    ("frontend/src/features/employer/pages/EmployerPages.tsx", [1180]),
    ("frontend/src/features/settings/SettingsPage.tsx", [94]),
)


def semgrep_output(*, findings=23, partial=4, error_override=None):
    rows = [
        {"check_id": "sentinel.frontend-token-log", "path": "frontend/src/fixture.tsx",
         "start": {"line": index + 1}, "extra": {"severity": "WARNING", "message": "SECRET VALUE MUST NOT BE STORED"}}
        for index in range(findings)
    ]
    errors = [
        {"type": ["PartialParsing"], "level": "warn", "code": 3,
         "path": path,
         "spans": [{"start": {"line": line}} for line in lines],
         "message": "SECRET PARSER MESSAGE MUST NOT BE STORED"}
        for path, lines in WARNED_FILES[:partial]
    ]
    if error_override is not None:
        errors = error_override
    return {"results": rows, "errors": errors}


class SafeSemgrepParserTests(unittest.TestCase):
    def test_23_findings_and_4_partial_warnings_retained_without_raw_secrets(self):
        safe = runner._safe_report("semgrep", semgrep_output())
        self.assertEqual(len(safe["results"]), 23)
        self.assertEqual(len(safe["analysis_warnings"]), 4)
        self.assertEqual(safe["analysis_warnings"][1]["lines"], [420, 435])
        self.assertNotIn("SECRET", json.dumps(safe))
        self.assertNotIn("message", safe["analysis_warnings"][0])

    def test_empty_findings_with_partial_warnings(self):
        safe = runner._safe_report("semgrep", semgrep_output(findings=0, partial=1))
        self.assertEqual(len(safe["results"]), 0)
        self.assertEqual(len(safe["analysis_warnings"]), 1)

    def test_fatal_and_unknown_errors_rejected_even_with_findings(self):
        for error in (
            {"type": ["LexicalError"], "level": "warn", "code": 3, "path": "f.tsx", "spans": []},
            {"type": ["PartialParsing"], "level": "error", "code": 3, "path": "f.tsx", "spans": []},
            {"type": ["PartialParsing"], "level": "warn", "code": 7, "path": "f.tsx", "spans": []},
            {"type": "UnknownFutureError", "level": "warn", "code": 3, "path": "f.tsx", "spans": []},
        ):
            with self.subTest(error=error):
                with self.assertRaises(runner.SemgrepAnalysisError):
                    runner._safe_report("semgrep", semgrep_output(error_override=[error]))

    def test_unknown_error_structure_is_not_ignored(self):
        for data in (
            {"results": [], "errors": {"type": "PartialParsing"}},
            {"results": [], "errors": ["not-a-dict"]},
            {"results": [None], "errors": []},
            {"results": [], "errors": [{"type": ["PartialParsing"], "level": "warn", "code": 3, "path": "../escape.tsx", "spans": []}]},
        ):
            with self.subTest(data=data), self.assertRaises(ValueError):
                runner._safe_report("semgrep", data)

    def test_no_warnings_clean_report_kept_compatible(self):
        safe = runner._safe_report("semgrep", semgrep_output(findings=0, partial=0))
        self.assertEqual(safe, {"results": [], "analysis_warnings": []})


class PartialScanIntegrationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.reports = self.root / "security" / "reports"
        self.reports.mkdir(parents=True)
        self.output = self.reports / "semgrep" / "results.json"
        self.exceptions = self.root / "exceptions.json"
        self.exceptions.write_text('{"schema":"SEC-3.0-exceptions-v1","exceptions":[]}')
        managed = self.root / "security/.tools"
        binary = managed / "semgrep-venv/bin/semgrep"
        binary.parent.mkdir(parents=True)
        binary.write_text("synthetic scanner; subprocess mocked")
        binary.chmod(0o700)
        patches = [
            patch.object(runner, "ROOT", self.root),
            patch.object(runner, "REPORTS", self.reports),
            patch.object(runner, "_revision", return_value=REV),
            patch.object(runner, "input_fingerprint", return_value="f" * 64),
            patch.object(reporter, "_revision", return_value=REV),
            patch.object(reporter, "_current_fingerprint", return_value="f" * 64),
            patch.object(reporter, "_load_statuses", return_value=[]),
            patch.object(runner, "load_manifest", return_value={"tools": {"semgrep": {}}}),
            patch.object(runner, "verified_tool", return_value={"binary": "semgrep", "version": "1.182.0", "version_argument": "--version", "distribution": "pypi-locked", "timeout_seconds": 120}),
            patch.object(runner, "_verified_semgrep_install", return_value=True),
            patch.object(runner, "_semgrep_install_root", return_value=managed),
            patch.object(runner.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "1.182.0", "")),
            patch.object(runner, "_scanner_command", side_effect=lambda *a, **k: (["semgrep", "scan", "--output", str(self.output)], self.output)),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def scan_with(self, payload, *, exit_code=0):
        def emulate(command, stdout, stderr, timeout):
            Path(command[command.index("--output") + 1]).write_text(json.dumps(payload), encoding="utf-8")
            stdout.write_text("")
            stderr.write_text("")
            return exit_code
        with patch.object(runner, "_execute_scanner", side_effect=emulate):
            return runner.run("semgrep")

    def report(self):
        return reporter.generate_report(self.reports, self.exceptions)

    def test_partial_with_23_findings_is_preserved_and_non_pass(self):
        self.assertEqual(self.scan_with(semgrep_output()), 2)
        saved = json.loads(self.output.read_text())
        self.assertEqual(len(saved["results"]), 23)
        self.assertEqual(len(saved["analysis_warnings"]), 4)
        summary = self.report()
        self.assertEqual(summary["inputs"]["semgrep"], "partial")
        self.assertEqual(summary["partial_checks"], ["semgrep"])
        self.assertEqual(summary["analysis_warning_count"], 4)
        self.assertEqual(summary["finding_counts"]["potential_weakness"], 23)
        self.assertEqual(summary["finding_counts"]["missing_coverage"], 4)
        self.assertEqual(summary["coverage"], "incomplete")
        self.assertEqual(summary["check_states"]["semgrep"]["state"], "completed_partial_with_findings")
        self.assertTrue(summary["check_states"]["semgrep"]["current"])
        self.assertFalse(summary["check_states"]["semgrep"]["coverage_complete"])
        self.assertTrue(all(row["scan_current"] for row in summary["findings"] if row["tool"] == "semgrep"))
        markdown = (self.reports / "security-summary.md").read_text()
        self.assertIn("ResumePage.tsx", markdown)
        self.assertIn("420, 435", markdown)
        self.assertNotIn("SECRET", markdown)

    def test_partial_without_findings_is_not_a_clean_scan(self):
        self.assertEqual(self.scan_with(semgrep_output(findings=0, partial=1)), 2)
        summary = self.report()
        self.assertEqual(summary["check_states"]["semgrep"]["state"], "completed_partial")
        self.assertEqual(summary["finding_counts"]["potential_weakness"], 0)
        self.assertEqual(summary["finding_counts"]["missing_coverage"], 1)
        self.assertEqual(summary["coverage"], "incomplete")

    def test_failed_rerun_preserves_partial_findings_as_previous(self):
        self.assertEqual(self.scan_with(semgrep_output(findings=3, partial=1)), 2)
        self.assertEqual(self.scan_with(semgrep_output(error_override=[
            {"type": "Unknown", "code": 7, "level": "error"}]), exit_code=0), 2)
        status = json.loads((self.reports / "run-status.json").read_text())
        self.assertEqual(status["tools"][0]["state"], "scanner_error")
        self.assertIn("non-partial", status["tools"][0]["message"])
        self.assertEqual(len(json.loads(self.output.read_text())["results"]), 3)
        summary = self.report()
        self.assertEqual(summary["inputs"]["semgrep"], "previous")
        self.assertEqual(summary["finding_counts"]["potential_weakness"], 3)
        self.assertEqual(summary["finding_counts"]["scanner_error"], 1)
        self.assertTrue(all(not row.get("scan_current") for row in summary["findings"] if row["tool"] == "semgrep" and "scan_current" in row))

    def test_clean_scan_no_errors_has_original_clean_exit(self):
        self.assertEqual(self.scan_with(semgrep_output(findings=0, partial=0)), 0)
        summary = self.report()
        self.assertEqual(summary["inputs"]["semgrep"], "parsed")
        self.assertEqual(summary["analysis_warning_count"], 0)
        self.assertEqual(summary["finding_counts"]["missing_coverage"], 0)

    def test_corrupted_output_is_a_failure_not_coverage(self):
        self.assertEqual(self.scan_with({"results": "oops", "errors": []}), 2)
        self.assertFalse(self.output.exists())
        summary = self.report()
        self.assertEqual(summary["check_states"]["semgrep"]["state"], "scanner_error")


if __name__ == "__main__":
    unittest.main()
