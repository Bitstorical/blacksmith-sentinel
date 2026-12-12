"""File purpose: SEC-3.0 and SEC-3.1 runner selection, pin, timeout and scope unit tests.
Version/date: v0.2.2 / 2026-11-13
Company: Blacksmith Labs
Owner: Habip.D
"""

from __future__ import annotations

import sys
from copy import deepcopy
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import security_runner as runner  # noqa: E402


class SecurityRunnerTests(unittest.TestCase):
    def test_unverified_scanner_is_refused_before_lookup_or_execution(self) -> None:
        manifest = deepcopy(runner.load_manifest())
        semgrep = manifest["tools"]["semgrep"]
        semgrep.pop("platforms", None)
        semgrep.update(verification_state="unverified", artifact_sha256=None)
        with patch.object(runner.shutil, "which") as which:
            result = runner._run_one(manifest, "semgrep")
        self.assertEqual(result["state"], "configuration_error")
        which.assert_not_called()

    def test_scopes_cannot_escape_repository(self) -> None:
        with self.assertRaises(runner.ConfigurationError):
            runner._within_root("../private-data")

    def test_quick_and_history_have_distinct_gitleaks_arguments(self) -> None:
        quick, _ = runner._scanner_command("gitleaks")
        history, _ = runner._scanner_command("gitleaks", historical=True)
        self.assertIn("dir", quick)
        self.assertIn("git", history)
        self.assertIn("--redact=100", quick)

    def test_timeout_bounds_are_enforced(self) -> None:
        manifest = runner.load_manifest()
        manifest["verification_state"] = "verified"
        manifest["tools"]["semgrep"].update(version="1.0", artifact_sha256="a" * 64, timeout_seconds=0)
        with self.assertRaises(runner.ConfigurationError):
            runner.verified_tool(manifest, "semgrep")

    def test_report_mode_does_not_call_scanner(self) -> None:
        with patch.object(runner, "_run_one") as scan, patch("security_report.generate_report", return_value={"coverage": "complete"}):
            self.assertEqual(runner.run("report"), 0)
        scan.assert_not_called()

    def test_partial_report_generation_returns_success_without_scanning(self) -> None:
        with patch.object(runner, "_run_one") as scan, patch("security_report.generate_report", return_value={"coverage": "incomplete", "findings": [{"kind": "missing_coverage"}]}):
            self.assertEqual(runner.run("report"), 0)
        scan.assert_not_called()

    def test_report_cli_main_returns_success_for_incomplete_coverage(self) -> None:
        with patch.object(sys, "argv", ["security_runner.py", "report"]), patch("security_report.generate_report", return_value={"coverage": "incomplete"}):
            self.assertEqual(runner.main(), 0)

    def test_report_configuration_error_remains_nonzero(self) -> None:
        with patch("security_report.generate_report", side_effect=ValueError("invalid exception policy")):
            self.assertEqual(runner.run("report"), 2)

    def test_help_does_not_read_manifest_or_run_scanner(self) -> None:
        with patch.object(runner, "load_manifest") as manifest, patch.object(runner, "_run_one") as scan:
            self.assertEqual(runner.run("help"), 0)
        manifest.assert_not_called()
        scan.assert_not_called()

    def test_gitleaks_exit_one_with_current_report_is_findings_not_clean(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "results.json"
            def fake_scan(command, *_args):
                Path(command[command.index("--report-path") + 1]).write_text('[{"RuleID":"synthetic","File":"fixture.txt","StartLine":1}]', encoding="utf-8")
                return 1

            config = {"binary": "gitleaks", "version": "1.0", "version_argument": "version", "timeout_seconds": 10, "binary_sha256": "a" * 64}
            with patch.object(runner, "ROOT", root), patch.object(runner, "verified_tool", return_value=config), patch.object(runner, "_sha256", return_value="a" * 64), patch.object(runner, "_revision", return_value={"commit": "test", "working_tree_dirty": False}), patch.object(runner.shutil, "which", return_value="/fake/gitleaks"), patch.object(runner, "_scanner_command", return_value=(["gitleaks", "--report-path", str(output)], output)), patch.object(runner.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="gitleaks 1.0", stderr="")), patch.object(runner, "_execute_scanner", side_effect=fake_scan):
                result = runner._run_one({}, "gitleaks")
            self.assertEqual(result["state"], "completed_with_findings")
            self.assertEqual(result["exit_code"], 1)

    def test_disabled_tool_does_not_launch_binary(self) -> None:
        with patch.object(runner, "verified_tool", return_value={"enabled": False}), patch.object(runner.subprocess, "run") as launch:
            result = runner._run_one({}, "semgrep")
        self.assertEqual(result["state"], "disabled")
        launch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
