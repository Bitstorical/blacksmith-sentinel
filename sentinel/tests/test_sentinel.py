"""File purpose: Offline mock-only regression coverage for Blacksmith Sentinel.
Version/date: SENT-UX.1.3 / 2026-12-13
Company: BLACK< SMITH Labs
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

from sentinel.cli import parser_factory, run, report, run_scan
from sentinel.console import choice, _scanner_menu
from sentinel.config import Paths
from sentinel.services.engine import SecurityService, ScanResult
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

    def test_headless_scan_exit_contract(self):
        # Raw scanner exit stays independent from reporting; CI must fail closed
        # when reporting failed, even if the scanner itself returned 0 or 1.
        for scan_code in (0, 1, 2):
            for report_code in (0, 1, 2):
                with self.subTest(scan=scan_code, report=report_code):
                    result = ScanResult("semgrep", Outcome(scan_code, 0.1),
                                        Outcome(report_code, 0.1), "fixture-run",
                                        "completed", self.paths.reports / "security-summary.md")
                    with patch("sentinel.cli.SecurityService") as service, contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
                        service.return_value.scan.return_value = result
                        service.return_value.summary.return_value = None
                        actual = run_scan(self.paths, "semgrep", yes=True, no_interactive=True)
                    self.assertEqual(actual, scan_code if report_code == 0 else 2)
                    if report_code:
                        self.assertIn("do not use a retained report", err.getvalue())
                        service.return_value.summary.assert_not_called()

    def test_headless_scan_cancellation_or_timeout_never_returns_success(self):
        for phase in ("scan", "report"):
            for flag in ("cancelled", "timed_out"):
                with self.subTest(phase=phase, flag=flag):
                    # Even a contradictory process outcome must not produce success.
                    good = Outcome(0, 0.1)
                    bad = Outcome(0, 0.1, **{flag: True})
                    result = ScanResult("semgrep", bad if phase == "scan" else good,
                                        bad if phase == "report" else good, "fixture-run",
                                        "completed", self.paths.reports / "security-summary.md")
                    with patch("sentinel.cli.SecurityService") as service, contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                        service.return_value.scan.return_value = result
                        service.return_value.summary.return_value = None
                        self.assertEqual(run_scan(self.paths, "semgrep", yes=True, no_interactive=True), 2)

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
        with patch("sentinel.console.choice", side_effect=["2", "0"]), patch("sentinel.console._scan_detail") as perform, contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(_scanner_menu(self.paths))
            perform.assert_called_once_with(self.paths, "gitleaks")

    def test_back_and_interrupted_selection_do_not_launch_scans(self):
        with patch("sentinel.console.choice", return_value="0"), patch("sentinel.console._scan_detail") as perform, contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(_scanner_menu(self.paths))
            perform.assert_not_called()
        with patch("builtins.input", side_effect=EOFError), patch("sentinel.console._scan_detail") as perform, contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(_scanner_menu(self.paths))
            perform.assert_not_called()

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


class ReleaseUXTests(TempRepo):
    def test_home_is_read_only_and_correctly_branded(self):
        from sentinel.console import interactive
        from sentinel import __version__
        with patch('sentinel.console.choice', return_value='0'), \
             patch('sentinel.services.versions.VersionService.local') as local, \
             patch('sentinel.services.versions.VersionService.latest') as online, \
             patch('sentinel.services.engine.SecurityService.scan') as scan, \
             contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(interactive(self.paths), 0)
        local.assert_not_called(); online.assert_not_called(); scan.assert_not_called()
        for label in ('BLACK< SMITH Labs', f'v{__version__}', 'ASSESSMENT', 'SCANNERS & INTELLIGENCE', 'WORKSPACE', 'SYSTEM', '0. Exit Sentinel'):
            self.assertIn(label, out.getvalue())
        self.assertNotIn('\x1b', out.getvalue())

    def test_home_routes_all_nine_actions_with_context(self):
        from sentinel.console import interactive
        with contextlib.ExitStack() as stack:
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            stack.enter_context(patch('sentinel.console.choice', side_effect=list('1234567890')))
            hooks = {key: stack.enter_context(patch('sentinel.console.'+key)) for key in ('_scan_detail','_scanner_menu','_updates_menu','_rules_menu','_report_menu','_workspace_menu','_diagnostics_menu')}
            hooks['_workspace_menu'].return_value = self.paths, None
            self.assertEqual(interactive(self.paths), 0)
        self.assertEqual([call.args[1] for call in hooks['_scan_detail'].call_args_list], ['quick','full','ai'])
        for key in hooks.keys()-{'_scan_detail'}:
            hooks[key].assert_called_once()

    def test_scanner_management_entry_and_cancel_do_not_probe_or_mutate(self):
        from sentinel.console import _updates_menu
        with patch('sentinel.console.choice', side_effect=['2','0','4','0','0']), \
             patch('sentinel.console.pause'), \
             patch('sentinel.services.versions.VersionService.local') as local, \
             patch('sentinel.services.versions.VersionService.latest') as latest, \
             patch('sentinel.services.updates.UpdateService.install') as install, \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(_updates_menu(self.paths))
        local.assert_not_called(); latest.assert_not_called(); install.assert_not_called()

    def test_scanner_management_explicit_online_and_offline_status(self):
        from sentinel.console import _updates_menu
        with patch('sentinel.console.choice', side_effect=['1','6','0']), patch('sentinel.console.pause'), \
             patch('sentinel.cli.local_status') as status, contextlib.redirect_stdout(io.StringIO()):
            _updates_menu(self.paths)
        self.assertEqual([(c.args,c.kwargs) for c in status.call_args_list], [((self.paths,),{'latest':True}),((self.paths,),{})])

    def test_report_menu_reuses_services_and_keeps_profile(self):
        from sentinel.console import _report_menu
        with patch('sentinel.console.choice', side_effect=['1','2','3','4','5','0','0']), \
             patch('sentinel.console.pause'), patch('sentinel.cli.report') as report, \
             patch('sentinel.cli.list_findings') as findings, patch('sentinel.cli.history') as history, \
             patch('sentinel.services.engine.SecurityService.scan') as scan, contextlib.redirect_stdout(io.StringIO()):
            _report_menu(self.paths, profile='example')
        self.assertEqual([(c.args,c.kwargs) for c in report.call_args_list], [((self.paths,'show'),{'profile':'example'}),((self.paths,None),{'profile':'example'})])
        findings.assert_called_once_with(self.paths, profile='example'); history.assert_called_once_with(self.paths); scan.assert_not_called()

    def test_rule_validation_is_explicit_and_cancellable(self):
        from sentinel.console import _rules_menu
        with patch('sentinel.console.choice', side_effect=['1','2','2','3','0']), patch('sentinel.console.confirm', side_effect=[False,True]), \
             patch('sentinel.console.pause'), patch('sentinel.cli.show_rules') as inspect, \
             patch('sentinel.cli.show_rule_validation') as validate, patch('sentinel.cli.show_scanners') as registry, contextlib.redirect_stdout(io.StringIO()):
            _rules_menu(self.paths)
        inspect.assert_called_once_with(self.paths); validate.assert_called_once_with(self.paths); registry.assert_called_once_with()

    def test_profile_cancel_default_and_ninth_profile_are_distinct(self):
        from sentinel.console import _choose_profile
        profiles = {f'profile{i}': {'description':'synthetic','targets':{}} for i in range(1,11)}
        with patch('sentinel.cli._scope_ready', return_value=True), patch('sentinel.console.load_profiles', return_value=profiles), \
             patch('sentinel.console.choice', side_effect=['0','d','9']), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(_choose_profile(self.paths,'old'),'old')
            self.assertIsNone(_choose_profile(self.paths,'old'))
            self.assertEqual(_choose_profile(self.paths,'old'),'profile9')

    def test_workspace_cancel_keeps_profile_and_project_switch_resets_it(self):
        from sentinel.console import _workspace_menu
        with tempfile.TemporaryDirectory() as d:
            chosen = self.paths.with_project(d)
            with patch('sentinel.console.choice', side_effect=['1','0']), patch('sentinel.console._projects_menu', return_value=self.paths), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(_workspace_menu(self.paths,'old'),(self.paths,'old'))
            with patch('sentinel.console.choice', side_effect=['1','0']), patch('sentinel.console._projects_menu', return_value=chosen), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(_workspace_menu(self.paths,'old'),(chosen,None))

    def test_retained_overview_rejects_other_project_profile_and_symlink(self):
        from sentinel.console import _retained_overview
        with tempfile.TemporaryDirectory() as d:
            paths = self.paths.with_project(d)
            folder = paths.profile_reports(); folder.mkdir(parents=True)
            source = folder/'security-summary.json'
            data = {'schema':'SEC-3.0-summary-v1','project_root':str(paths.scan_root),'scan_profile':'project-default','report_status':'generated','finding_counts':{'potential_weakness':2,'confirmed_vulnerability':1,'code_quality_issue':4,'missing_coverage':5},'coverage':'incomplete','generated_at':'2026-12-13\x1b[31m'}
            source.write_text(json.dumps(data))
            with contextlib.redirect_stdout(io.StringIO()) as out: _retained_overview(paths,None)
            self.assertIn('3 security | 4 quality | 5 missing coverage',out.getvalue()); self.assertIn('not a current clearance',out.getvalue()); self.assertNotIn('\x1b',out.getvalue())
            for field,value in [('project_root','/different/project'),('scan_profile','another-profile')]:
                source.write_text(json.dumps({**data,field:value}))
                with contextlib.redirect_stdout(io.StringIO()) as out: _retained_overview(paths,None)
                self.assertIn('unavailable',out.getvalue()); self.assertNotIn('3 security',out.getvalue())
            source.unlink(); other=folder/'other.json'; other.write_text(json.dumps(data)); source.symlink_to(other)
            with contextlib.redirect_stdout(io.StringIO()) as out: _retained_overview(paths,None)
            self.assertIn('unavailable',out.getvalue())

    def test_console_ascii_frames_and_no_color(self):
        from sentinel.formatting import console_header, console_group, console_footer
        import os
        with patch.dict(os.environ, {'NO_COLOR':'1'}), patch('sentinel.formatting.terminal_width',return_value=36), contextlib.redirect_stdout(io.StringIO()) as out:
            console_header('ASSESSMENT'); console_group('WORKSPACE'); console_footer()
        result=out.getvalue()
        self.assertTrue(result.isascii()); self.assertIn('='*36,result); self.assertIn('-'*36,result); self.assertIn('WORKSPACE '+'.'*26,result)


class ScreenLifecycleTest(TempRepo):
    """Screen transitions must not affect execution or headless output."""

    CLEAR = "\x1b[2J\x1b[H"

    @contextlib.contextmanager
    def terminal(self, env=None, *, stdin=True, stdout=True):
        import os
        output = io.StringIO()
        with patch.dict(os.environ, {"TERM": "xterm-256color", "NO_COLOR": "1", **(env or {})}, clear=True), \
             contextlib.redirect_stdout(output), \
             patch("sys.stdin.isatty", return_value=stdin), \
             patch.object(output, "isatty", return_value=stdout):
            yield output

    def test_console_header_centers_visible_text_with_or_without_color(self):
        import os
        import re
        from sentinel.formatting import console_header, COMPANY_WORDMARK, BRAND_ORANGE, RESET
        title = "Software Security & Code Quality Assurance"
        for width in (20, 36, 42, 43, 80, 81, 100):
            for colored in (False, True):
                with self.subTest(width=width, colored=colored), self.terminal() as output, \
                     patch("sentinel.formatting.terminal_width", return_value=width), \
                     patch.dict(os.environ, {"TERM": "xterm-256color", **({} if colored else {"NO_COLOR": "1"})}, clear=True):
                    console_header(title, version="0.7.1")
                raw = output.getvalue().removeprefix(self.CLEAR)
                plain = re.sub(r"\x1b\[[0-9;]*m", "", raw).splitlines()
                expected = [COMPANY_WORDMARK, "SENTINEL  v0.7.1", title]
                self.assertEqual(plain, ["=" * width, *[" " * max(0, (width - len(line)) // 2) + line for line in expected], "=" * width])
                if colored:
                    self.assertIn(f"BLACK{BRAND_ORANGE}<{RESET} SMITH Labs", raw)
                else:
                    self.assertNotIn("\x1b", raw)

    def test_submenu_header_centers_without_version(self):
        from sentinel.formatting import console_header, COMPANY_WORDMARK
        with self.terminal() as output, patch("sentinel.formatting.terminal_width", return_value=80):
            console_header("SCANNER MANAGEMENT")
        lines = output.getvalue().removeprefix(self.CLEAR).splitlines()
        for actual, expected in zip(lines[1:4], (COMPANY_WORDMARK, "SENTINEL", "SCANNER MANAGEMENT")):
            self.assertEqual(actual, " " * ((80 - len(expected)) // 2) + expected)

    def test_clear_homes_cursor_without_erasing_scrollback(self):
        from sentinel.formatting import clear_screen
        with self.terminal() as output:
            self.assertTrue(clear_screen())
            self.assertEqual(output.getvalue(), self.CLEAR)

    def test_no_clear_for_redirected_dumb_or_ci_streams(self):
        from sentinel.formatting import clear_screen
        cases = [({}, False, True), ({}, True, False), ({"TERM": "dumb"}, True, True),
                 ({"TERM": ""}, True, True), ({"CI": "true"}, True, True),
                 ({"GITHUB_ACTIONS": "true"}, True, True)]
        for env, stdin, stdout in cases:
            with self.subTest(env=env, stdin=stdin, stdout=stdout), self.terminal(env, stdin=stdin, stdout=stdout) as output:
                self.assertFalse(clear_screen())
                self.assertEqual(output.getvalue(), "")

    def test_launch_submenus_back_and_exit_each_start_clean(self):
        from sentinel.console import interactive
        with self.terminal() as output, patch("sentinel.console.choice", side_effect=["3", "0", "5", "2", "0", "0", "6", "0", "7", "5", "0", "0", "8", "0", "9", "0", "0"]):
            self.assertEqual(interactive(self.paths), 0)
        screens = output.getvalue().split(self.CLEAR)
        self.assertEqual(screens[0], "")
        expected = ["Software Security & Code Quality Assurance", "INDIVIDUAL ASSESSMENT",
                    "Software Security & Code Quality Assurance", "SCANNER MANAGEMENT", "SELECT SCANNER",
                    "SCANNER MANAGEMENT", "Software Security & Code Quality Assurance", "RULES & DETECTION INVENTORY",
                    "Software Security & Code Quality Assurance", "REPORTS & FINDINGS", "EXPORT REPORT",
                    "REPORTS & FINDINGS", "Software Security & Code Quality Assurance", "PROJECTS & SCAN SCOPE",
                    "Software Security & Code Quality Assurance", "SYSTEM & SUPPORT",
                    "Software Security & Code Quality Assurance", "Sentinel closed."]
        self.assertEqual(len(screens), len(expected) + 1)
        for screen, title in zip(screens[1:], expected):
            self.assertIn(title, screen)
        self.assertNotIn("\x1b[3J", output.getvalue())

    def test_scan_result_remains_until_acknowledged(self):
        from sentinel.console import interactive
        def run_fake(*args, **kwargs):
            print("fixture scan progress")
            print("fixture diagnostic")
            result = ScanResult("quick", Outcome(2, 0.1), Outcome(0, 0.1), "fixture-run",
                                "failed", self.paths.reports / "security-summary.md")
            kwargs["on_assessment"](result, 2)
            return 2
        with self.terminal() as output:
            def acknowledge(prompt):
                self.assertIn("press Enter to return", prompt)
                # The old progress remains in scrollback, but no longer
                # clutters the new assessment-result screen.
                whole = output.getvalue()
                self.assertIn("fixture scan progress", whole)
                self.assertIn("fixture diagnostic", whole)
                current = whole.split(self.CLEAR)[-1]
                self.assertNotIn("fixture scan progress", current)
                self.assertIn("ASSESSMENT RESULT", current)
                self.assertIn("Scanner execution failed or blocked", current)
                self.assertIn("View technical diagnostics", current)
                return ""
            with patch("sentinel.console.choice", side_effect=["1", "0"]), \
                 patch("sentinel.console.confirm", return_value=True), \
                 patch("sentinel.cli._scope_ready", return_value=True), \
                 patch("sentinel.cli.run_scan", side_effect=run_fake) as scan, \
                 patch("builtins.input", side_effect=acknowledge) as wait:
                self.assertEqual(interactive(self.paths), 0)
            scan.assert_called_once()
            wait.assert_called_once()
        self.assertEqual(output.getvalue().count(self.CLEAR), 5)
        self.assertNotIn("\x1b[3J", output.getvalue())

    def test_direct_cli_and_headless_menu_emit_no_screen_controls(self):
        from sentinel.formatting import console_header, pause
        with self.terminal() as output:
            with patch("sentinel.console.interactive") as menu:
                args = parser_factory().parse_args(["--no-interactive", "help"])
                self.assertEqual(run(args, self.paths), 0)
                menu.assert_not_called()
        self.assertNotIn(self.CLEAR, output.getvalue())
        with self.terminal(stdout=False) as output, patch("builtins.input") as read:
            console_header("HEADLESS")
            pause()
            read.assert_not_called()
        self.assertNotIn("\x1b", output.getvalue())


if __name__ == "__main__":
    unittest.main()
