"""File purpose: Validate Sentinel's display and history of partial Semgrep scans.
Version/date: v0.1.1 / 2026-11-13
Company: Blacksmith Labs
Owner: Habip.D

Run: python -m unittest discover -s sentinel/tests -p 'test_*.py'
No real scanners, networks, or installations are used.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sentinel.cli import run_scan
from sentinel.config import Paths
from sentinel.services.engine import SecurityService
from sentinel.services.process import Outcome


class SemgrepPartialConsoleTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.paths = Paths(Path(temp.name))
        self.paths.security.joinpath("scripts").mkdir(parents=True)
        self.paths.runner.write_text("# mocked script\n")
        self.paths.reports.mkdir(parents=True)

    def test_partial_scan_history_and_output_explain_coverage(self):
        summary = {"coverage": "incomplete", "gate": "informational", "partial_checks": ["semgrep"],
                   "check_states": {"semgrep": {"state": "completed_partial_with_findings", "finding_count": 23, "warning_count": 4,
                                                "analysis_warnings": [{"type": "PartialParsing", "path": "frontend/src/ResumePage.tsx", "lines": [420, 435]}]}}}

        def executor(cmd, **kwargs):
            if cmd[-1] == "semgrep":
                (self.paths.reports / "run-status.json").write_text(json.dumps({
                    "mode": "semgrep", "tools": [{"tool": "semgrep", "state": "completed_partial_with_findings", "finding_count": 23, "warning_count": 4}]}))
                return Outcome(2, 0.01, captured="semgrep: completed_partial_with_findings\n")
            (self.paths.reports / "security-summary.json").write_text(json.dumps(summary))
            return Outcome(0, 0.01)

        # Inject the mock instead of launching a real scanner.
        with patch("sentinel.cli.SecurityService", side_effect=lambda paths: SecurityService(paths, executor=executor)):
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                code = run_scan(self.paths, "semgrep", yes=True, no_interactive=True)
        self.assertEqual(code, 2)
        message = printed.getvalue()
        self.assertIn("23 potential findings retained", message)
        self.assertIn("4 partial-parsing warnings", message)
        self.assertIn("ResumePage.tsx:420,435", message)
        self.assertIn("incomplete", message)
        history = SecurityService(self.paths).history()
        self.assertEqual(history[0]["state"], "completed_partial_with_findings")
        self.assertEqual(history[0]["tools"][0]["warning_count"], 4)

    def test_syntax_warning_display_preserves_native_type_and_incomplete_status(self):
        summary = {"coverage": "incomplete", "gate": "informational", "partial_checks": ["semgrep"],
                   "check_states": {"semgrep": {"state": "completed_partial_with_findings", "finding_count": 2,
                                                "warning_count": 1, "analysis_warnings": [
                                                    {"type": "Syntax error", "path": "src/example.js", "lines": []}]}}}
        def executor(cmd, **kwargs):
            if cmd[-1] == "semgrep":
                (self.paths.reports / "run-status.json").write_text(json.dumps({"mode": "semgrep", "tools": [
                    {"tool": "semgrep", "state": "completed_partial_with_findings", "finding_count": 2, "warning_count": 1}]}))
                return Outcome(2, 0.01)
            (self.paths.reports / "security-summary.json").write_text(json.dumps(summary))
            return Outcome(0, 0.01)
        with patch("sentinel.cli.SecurityService", side_effect=lambda paths: SecurityService(paths, executor=executor)):
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                code = run_scan(self.paths, "semgrep", yes=True, no_interactive=True)
        self.assertEqual(code, 2)
        self.assertIn("1 partial-analysis warnings", printed.getvalue())
        self.assertIn("Syntax error: src/example.js", printed.getvalue())
        self.assertIn("Coverage is INCOMPLETE", printed.getvalue())

    def test_old_partial_status_cannot_turn_a_failed_attempt_into_partial(self):
        # A stale status for the same scanner must never be attributed to a
        # failed run if the runner did not rewrite run-status.json.
        status_file = self.paths.reports / "run-status.json"
        status_file.write_text(json.dumps({"mode": "semgrep", "tools": [
            {"tool": "semgrep", "state": "completed_partial_with_findings", "finding_count": 23}]}))

        def executor(_cmd, **_kwargs):
            return Outcome(2, 0.01, captured="semgrep: scanner_error\n")

        service = SecurityService(self.paths, executor=executor)
        result = service.scan("semgrep")
        self.assertEqual(result.state, "failed")
        history = service.history()
        self.assertEqual(history[0]["state"], "failed")
        self.assertNotIn("tools", history[0])

    def test_partial_status_can_be_recorded_with_old_filesystem_timestamp(self):
        # The reporter should not depend on a filesystem's clock granularity
        # or time synchronization when the status file was rewritten.
        status_file = self.paths.reports / "run-status.json"

        def executor(cmd, **_kwargs):
            if cmd[-1] == "semgrep":
                status_file.write_text(json.dumps({"mode": "semgrep", "tools": [
                    {"tool": "semgrep", "state": "completed_partial_with_findings", "finding_count": 23}]}))
                os.utime(status_file, (1, 1))
                return Outcome(2, 0.01)
            return Outcome(0, 0.01)

        result = SecurityService(self.paths, executor=executor).scan("semgrep")
        self.assertEqual(result.state, "completed_partial_with_findings")


if __name__ == "__main__":
    unittest.main()
