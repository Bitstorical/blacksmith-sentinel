"""File purpose: Offline mock-only regression coverage for Blacksmith Sentinel.
Version/date: v0.3.0 / 2026-11-14
Company: Blacksmith Labs
Owner: Habip.D

How to use this script:
  From repository root: `python3 -m unittest discover -s sentinel/tests -v`.
  No actual scanner, updater, database, web request or external provider is invoked.
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch, MagicMock

from sentinel.cli import parser_factory, run, report
from sentinel.console import choice, _scanner_menu
from sentinel.config import Paths
from sentinel.services.engine import SecurityService
from sentinel.services.locking import OperationBusy, operation_lock
from sentinel.services.process import Outcome, safe_diagnostic
from sentinel.services.updates import UpdateService
from sentinel.services.versions import VersionRecord, VersionService, availability


class TempRepo(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.paths = Paths(Path(self.temp.name))
        (self.paths.security / "scripts").mkdir(parents=True)
        self.paths.runner.write_text("# stub for mock-only tests\n")
        self.paths.bootstrap.write_text("# stub for mock-only tests\n")
        self.paths.manifest.parent.mkdir(parents=True)
        self.paths.manifest.write_text("{}")
        self.paths.reports.mkdir(parents=True)


class CliTest(TempRepo):
    def test_all_scanners_available_as_individual_commands(self):
        parser = parser_factory()
        for scanner in ("semgrep", "gitleaks", "osv", "zizmor", "gitleaks-history"):
            with self.subTest(scanner=scanner):
                parsed = parser.parse_args(["scan", scanner])
                self.assertEqual(parsed.target, scanner)

    def test_direct_status_and_help_do_not_run_scanners(self):
        args = parser_factory().parse_args(["help"])
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(run(args, self.paths), 0)
        self.assertIn("versions", output.getvalue())
        self.assertIn("scan", output.getvalue())

    def test_install_requires_approval_without_tty(self):
        args = parser_factory().parse_args(["install", "gitleaks"])
        with patch("sys.stdin.isatty", return_value=False), patch("sentinel.cli.UpdateService") as mock_updates, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run(args, self.paths), 2)
            mock_updates.assert_not_called()

    def test_full_scan_requires_approval_in_headless_mode(self):
        args = parser_factory().parse_args(["scan", "full"])
        with patch("sys.stdin.isatty", return_value=False), patch("sentinel.cli.SecurityService") as mock_service, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run(args, self.paths), 2)
            mock_service.assert_not_called()

    def test_no_implicit_interactive_when_headless(self):
        args = parser_factory().parse_args([])
        with patch("sys.stdin.isatty", return_value=False), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(run(args, self.paths), 2)

    def test_report_show_only_reads_existing_file(self):
        (self.paths.reports / "security-summary.md").write_text("# Verified report\n")
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(report(self.paths, "show"), 0)
        self.assertIn("Verified report", output.getvalue())

    def test_report_export_refuses_symlink(self):
        source = self.paths.reports / "security-summary.md"
        source.write_text("report\n")
        link = self.paths.root / "output.md"
        link.symlink_to(source)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(report(self.paths, "export", output=link, yes=True, no_interactive=True), 2)

    def test_report_export_mode_0600(self):
        (self.paths.reports / "security-summary.md").write_text("report\n")
        output = self.paths.root / "export.md"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(report(self.paths, "export", output=output), 0)
        self.assertEqual(output.read_text(), "report\n")
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)


class ConsoleTest(TempRepo):
    def test_individual_scanner_menu_runs_only_selected_item(self):
        with patch("sentinel.console.choice", side_effect=["2", "9"]), patch("sentinel.console._scan_detail") as perform, contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(_scanner_menu(self.paths))
            perform.assert_called_once_with(self.paths, "gitleaks")

    def test_back_and_exit_actions_do_not_launch_scans(self):
        with patch("sentinel.console.choice", return_value="9"), patch("sentinel.console._scan_detail") as perform, contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(_scanner_menu(self.paths))
            perform.assert_not_called()
        with patch("sentinel.console.choice", return_value="0"), contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(_scanner_menu(self.paths))

    def test_numbered_menu_rejects_unexpected_selection(self):
        with patch("builtins.input", side_effect=["wrong", "3"]), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(choice("Select", {"0", "3"}), "3")


class EngineTest(TempRepo):
    def test_single_scan_calls_only_selected_scanner_and_always_reports(self):
        observed = []
        def fake_executor(cmd, **kwargs):
            observed.append(cmd)
            if cmd[-1] == "gitleaks":
                (self.paths.reports / "run-status.json").write_text(json.dumps({"mode": "gitleaks", "commit": "test", "tools": [{"tool": "gitleaks", "state": "completed_with_findings", "finding_count": 2}]}))
                return Outcome(1, 0.1)
            if cmd[-1] == "report":
                (self.paths.reports / "security-summary.json").write_text(json.dumps({"coverage": "incomplete", "gate": "informational"}))
                return Outcome(0, 0.1)
            raise AssertionError(cmd)
        service = SecurityService(self.paths, executor=fake_executor)
        result = service.scan("gitleaks")
        self.assertEqual(result.state, "completed_with_findings")
        self.assertEqual([cmd[-1] for cmd in observed], ["gitleaks", "report"])
        self.assertEqual(service.history()[0]["target"], "gitleaks")
        self.assertTrue((self.paths.reports / "sentinel/last-operation.md").exists())
        self.assertTrue(list((self.paths.reports / "sentinel/runs").glob("*.json")))

    def test_failed_scan_still_generates_both_reports(self):
        seen = []
        def executor(cmd, **kwargs):
            seen.append(cmd[-1])
            return Outcome(2 if cmd[-1] == "osv" else 0, 0.1)
        svc = SecurityService(self.paths, executor=executor)
        result = svc.scan("osv")
        self.assertEqual(seen, ["osv", "report"])
        self.assertEqual(result.state, "failed")
        self.assertIn("failed", (self.paths.reports / "sentinel/last-operation.md").read_text())

    def test_cancelled_scan_still_reports(self):
        seen = []
        def executor(cmd, **kwargs):
            seen.append(cmd[-1])
            return Outcome(130, 2.0, cancelled=True) if cmd[-1] == "semgrep" else Outcome(0, 0.1)
        result = SecurityService(self.paths, executor=executor).scan("semgrep")
        self.assertEqual(result.state, "cancelled")
        self.assertEqual(seen, ["semgrep", "report"])

    def test_rejects_unspecified_mode(self):
        with self.assertRaises(ValueError):
            SecurityService(self.paths, executor=lambda *a, **k: Outcome(0, 0)).scan("all-scanners-silently")

    def test_second_sentinel_lock_refused(self):
        with operation_lock(self.paths):
            with self.assertRaises(OperationBusy):
                with operation_lock(self.paths):
                    pass

    def test_metadata_has_no_secret_strings(self):
        self.assertEqual(safe_diagnostic("sk_test_SECRET123\ngitleaks: completed_with_findings\n"), "gitleaks: completed_with_findings")


class VersionTest(TempRepo):
    def test_semver_numeric_not_lexical(self):
        self.assertEqual(availability("1.9.0", "1.10.0"), "update available")
        self.assertEqual(availability("2.0.0", "1.9.0"), "newer than upstream")
        self.assertEqual(availability("1.0.0", "1.0.0"), "up to date")
        self.assertEqual(availability("not installed", "1.0.0"), "not installed")

    def test_metadata_only_with_mocked_fetcher(self):
        calls = []
        def fetcher(url):
            calls.append(url)
            return {"tag_name": "v8.31.0", "draft": False, "prerelease": False}
        service = VersionService(self.paths, fetcher=fetcher)
        record = VersionRecord("gitleaks", "8.30.0", "8.30.0")
        service.latest([record])
        self.assertEqual(record.latest, "8.31.0")
        self.assertEqual(record.update, "review required")
        self.assertEqual(len(calls), 1)

    def test_offline_version_failure_is_explicit(self):
        service = VersionService(self.paths, fetcher=lambda url: (_ for _ in ()).throw(OSError("offline")))
        record = VersionRecord("osv", "2.7.1", "2.7.1")
        service.latest([record])
        self.assertEqual(record.latest, "unavailable")
        self.assertIn("lookup", record.error)

    def test_invalid_comparison_does_not_claim_up_to_date(self):
        self.assertEqual(availability("present / unverified", "8.31.0"), "unknown")


class UpdateTest(TempRepo):
    @staticmethod
    def fake_runner():
        return SimpleNamespace(load_manifest=lambda path: {"tools": {"gitleaks": {"version": "8.30.0", "binary": "gitleaks"}}},
                               verified_tool=lambda manifest, name: manifest["tools"][name])

    def test_verified_install_runs_one_bootstrap_only(self):
        records = [VersionRecord("gitleaks", "not installed", "8.30.0", ready=False),
                   VersionRecord("gitleaks", "8.30.0", "8.30.0", ready=True)]
        calls = []
        def executor(cmd, **kwargs):
            calls.append(cmd)
            return Outcome(0, 0.1)
        with patch("sentinel.services.updates._load_runner", return_value=self.fake_runner()), patch("sentinel.services.updates.VersionService.local", side_effect=[[records[0]], [records[1]]]):
            result = UpdateService(self.paths, executor=executor).install("gitleaks")
        self.assertEqual(result.state, "installed")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][-3:], ["gitleaks", "--local", "--progress"])

    def test_failure_restores_old_binary(self):
        self.paths.tool_bin.mkdir(parents=True)
        binary = self.paths.tool_bin / "gitleaks"
        binary.write_bytes(b"OLD-BINARY")
        receipt = self.paths.tools / "gitleaks-receipt.json"
        receipt.write_text("old receipt")
        with patch("sentinel.services.updates._load_runner", return_value=self.fake_runner()), patch("sentinel.services.updates.VersionService.local", return_value=[VersionRecord("gitleaks", "present / unverified", "8.30.0", ready=False)]):
            result = UpdateService(self.paths, executor=lambda *a, **k: Outcome(2, 0.1)).install("gitleaks")
        self.assertEqual(result.state, "failed")
        self.assertEqual(binary.read_bytes(), b"OLD-BINARY")
        self.assertEqual(receipt.read_text(), "old receipt")

    def test_unverified_config_blocks_installation(self):
        fake = SimpleNamespace(load_manifest=lambda path: {}, verified_tool=lambda manifest, name: (_ for _ in ()).throw(ValueError("unverified")))
        with patch("sentinel.services.updates._load_runner", return_value=fake):
            result = UpdateService(self.paths, executor=lambda *a, **k: self.fail("should not execute")).install("gitleaks")
        self.assertEqual(result.state, "blocked")


if __name__ == "__main__":
    unittest.main()
