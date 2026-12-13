"""File purpose: Offline qualification of the SENT-UX.1.3 result view and evidence boundary.
Version/date: SENT-UX.1.3A / 2026-12-13
Company: Black < Smith Labs
Owner: Habip.D

All scanner and report outcomes are fixtures. No native scanner, network,
installer, real project or application execution.
"""
from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from sentinel.assessment import Assessment, Evidence, capture, read_local, LIMIT
from sentinel.cli import run_scan, _assessment_exit
from sentinel.config import Paths
from sentinel.console import _assessment_result_menu
from sentinel.services.engine import SecurityService, ScanResult
from sentinel.services.process import Outcome
from sentinel.scanners import REPORT_MODES

TS = "2026-12-13T11:41:27+00:00"
OLD = "2026-12-12T11:00:00+00:00"


def finding(tool="semgrep", kind="potential_weakness", severity="medium", *, category="sentinel.python-sql-string", ts=TS, current=True, fid="F1"):
    return {"tool": tool, "kind": kind, "severity": severity, "category": category,
            "finding_id": fid, "scan_current": current, "scan_timestamp": ts,
            "status": "Open", "location": "src/test.py:8", "recommended_remediation": "Review privately."}


def tool(key="semgrep", state="completed_partial_with_findings", findings=1, **kwargs):
    return {"tool": key, "state": state, "finding_count": findings, "exit_code": 0,
            "version": "1.189.0", **kwargs}


def check(state="completed_partial_with_findings", ts=TS, current=True, *, partial=2, **kwargs):
    return {"state": state, "timestamp": ts, "current": current, "coverage_complete": partial == 0,
            "source_coverage": {"selected": 1924, "state_counts": {"native_target_reported": 1924-partial,
                "native_package_source_reported": 0, "partial": partial, "unknown": 0, "native_skipped": 0,
                "finding_evidence_only": 0}}, **kwargs}


def fixture(target="semgrep", *, tools=None, checks=None, findings=None, state="completed_partial_with_findings", code=2,
            report=Outcome(0, .1), outcome=None, summary=True):
    rows = [tool(applicability={"state": "limited", "unselected_relevant_count": 23})] if tools is None else tools
    run = {"schema": "SEC-3.0-run-v1", "mode": target, "scan_profile": None, "timestamp": TS, "tools": rows}
    data = {"schema": "SEC-3.0-summary-v1", "scan_timestamp": TS, "report_status": "generated",
            "scan_profile": "project-default", "project_root": "/fixture/project", "coverage": "incomplete", "gate": "informational",
            "check_states": {"semgrep": check(analysis_warnings=[{"type": "PartialParsing", "path": "src/CommunicationsPage.tsx", "lines": [136]}, {"type": "PartialParsing", "path": "src/forgeCareerFitApi.ts", "lines": [108]}])} if checks is None else checks,
            "findings": [finding()] if findings is None else findings,
            "required_checks_incomplete": ["semgrep", "gitleaks"],
            "semgrep_rule_summary": [{"native_rule_id": "sentinel.python-sql-string", "rule_id": "sentinel.python-sql-string", "remediation": "Use bound SQL parameters."}]}
    return ScanResult(target, outcome or Outcome(code, 15.5), report, "fixture-run", state, Path("/fixture/reports/security-summary.md"),
                      Evidence(run, data if summary else None, "# Report\nfixture" if summary else None))


def view(result):
    return Assessment(result, exit_code=_assessment_exit(result, result.report_outcome.exit_code == 0 and not result.report_outcome.cancelled and not result.report_outcome.timed_out), project="Fixture project", profile="project-default")


def printed(action, width=100):
    with contextlib.redirect_stdout(io.StringIO()) as out, patch("sentinel.assessment.terminal_width", return_value=width), patch("sentinel.formatting.terminal_width", return_value=width):
        action()
    return out.getvalue()


class ResultViewTests(unittest.TestCase):
    def test_current_operation_excludes_other_scanners_stale_and_operational_records(self):
        rows = [finding(fid="current"), finding(kind="code_quality_issue", severity="info", fid="quality"),
                finding(ts=OLD, fid="old"), finding(current=False, fid="unverified"),
                finding(tool="gitleaks", severity="critical", fid="retained"), finding(kind="missing_coverage", severity="info", fid="warning")]
        v = view(fixture(findings=rows)); out = printed(v.render)
        self.assertEqual(len(v.security), 1); self.assertEqual(len(v.quality), 1)
        self.assertEqual(len(v.retained), 3)
        for text in ("Completed with findings and limitations", "Security: 1 (0 confirmed, 1 potential)", "Quality: 1", "Critical 0", "Medium 1", "Dynamic SQL", "Use bound SQL parameters.", "Outside selected/supported scope: 23", "CommunicationsPage.tsx:136", "forgeCareerFitApi.ts:108", "Project report (all retained checks)", "Other retained or unverified security/quality records: 3", "CI/CT exit: 2"):
            self.assertIn(text, out)
        self.assertNotIn("src/CommunicationsPage", out); self.assertNotIn("/fixture/reports", out)
        self.assertNotIn("Gitleaks:", out); self.assertNotIn("native reported=", out)
        self.assertNotIn("Critical 1", out)

    def test_all_scanners_and_combined_modes(self):
        for target, keys in REPORT_MODES.items():
            if target == "secrets": continue
            with self.subTest(target=target):
                rows = [tool(k, "completed_with_findings", 1) for k in keys]
                data = {k: check("completed_with_findings", partial=0) for k in keys}
                findings = [finding(k, severity="high", fid=k) for k in keys]
                v = view(fixture(target, tools=rows, checks=data, findings=findings, state="completed_with_findings", code=1))
                out = printed(v.render)
                self.assertEqual(v.keys, set(keys)); self.assertEqual(len(v.security), len(keys))
                self.assertIn("CI/CT exit: 1", out)
                if target != "ai":
                    self.assertIn("High " + str(len(keys)), out); self.assertIn("Prioritize critical/high", out)

    def test_specific_actions_for_credential_dependency_and_workflow(self):
        for key, action in [("gitleaks", "revoke or rotate"), ("gitleaks-history", "revoke or rotate"), ("osv", "affected version"), ("zizmor", "trust boundaries")]:
            v = view(fixture(key, tools=[tool(key)], checks={key: check()}, findings=[finding(key, severity="high")]))
            self.assertIn(action, printed(v.render)); self.assertIn(action, printed(v.show_findings))

    def test_offline_ai_is_never_application_clearance(self):
        v = view(fixture("ai", tools=[tool("offline-ai")], checks={"offline-ai": check(reference_current=True, offline_reference={"controls_passed":20,"controls_total":20,"reference_failed":0})}, findings=[]))
        out = printed(v.render)
        self.assertIn("20/20 passed", out); self.assertIn("Target application NOT ASSESSED", out); self.assertNotIn("Security severity:", out)
        v.checks["offline-ai"]["reference_current"] = False
        self.assertIn("unavailable or unverified", printed(v.render))

    def test_clean_and_not_applicable_are_distinct(self):
        v = view(fixture(tools=[tool(state="completed", findings=0)], checks={"semgrep":check("completed", partial=0)}, findings=[], state="completed", code=0))
        out=printed(v.render); self.assertIn("Completed — no reported findings", out); self.assertIn("Security: 0", out); self.assertIn("before release acceptance", out)
        v = view(fixture(tools=[tool(state="not_applicable", findings=0)], checks={}, findings=[], state="not_applicable", code=2))
        self.assertIn("No applicable inputs", printed(v.render)); self.assertNotIn("Security: 0", printed(v.render))

    def test_unmatched_native_findings_not_reported_as_zero(self):
        v = view(fixture(tools=[tool(findings=7)], findings=[])); out = printed(v.render)
        self.assertIn("Current severity breakdown unavailable", out); self.assertNotIn("Security: 0", out)

    def test_readiness_and_failure_statuses(self):
        for state, diagnostic, expected in [("failed", "managed_binary_missing", "Scanner not ready"), ("failed", "scope_or_configuration", "Scanner execution failed or blocked"), ("cancelled", None, "Assessment cancelled"), ("timeout", None, "Execution timed out")]:
            with self.subTest(state=state, diagnostic=diagnostic):
                v = view(fixture(tools=[tool(state="configuration_error", findings=None, diagnostic=diagnostic)], checks={}, findings=[], state=state, summary=False))
                out=printed(v.render); self.assertIn(expected, out); self.assertNotIn("Security: 0", out)
                if diagnostic=="managed_binary_missing": self.assertIn("approved Repair", out)

    def test_report_failure_and_cancelled_or_timed_out_exit(self):
        for scan in [Outcome(0,.1), Outcome(1,.1), Outcome(0,.1,cancelled=True), Outcome(0,.1,timed_out=True)]:
            for report in [Outcome(2,.1), Outcome(0,.1,cancelled=True), Outcome(0,.1,timed_out=True)]:
                v = view(fixture(state="completed", outcome=scan, report=report, summary=False))
                self.assertEqual(v.exit,2); self.assertIn("Report generation: failed",printed(v.render)); self.assertIn("unavailable", printed(v.show_report))

    def test_unknown_evidence_and_malformed_optional_fields_fail_safe(self):
        result=fixture(); result.evidence=None
        self.assertIn("Current severity breakdown unavailable",printed(view(result).render))
        result=fixture(findings=[finding(severity="unexpected"), {"tool": [], "kind": []}]); result.evidence.run["tools"][0]["diagnostic"]=[]
        self.assertIn("Unknown 1",printed(view(result).render))

    def test_findings_priority_and_no_raw_control_codes(self):
        rows=[finding(severity="low", fid="LOW"),finding(severity="critical", fid="CRITICAL"),finding(kind="code_quality_issue",severity="info",fid="QUALITY"),finding(tool="gitleaks",severity="high",fid="OTHER")]
        rows[0]["location"]="src/\x1b[31mfile.ts\nsecret-control"
        v=view(fixture(findings=rows)); out=printed(v.show_findings)
        self.assertLess(out.index("CRITICAL"),out.index("LOW")); self.assertLess(out.index("LOW"),out.index("QUALITY")); self.assertNotIn("OTHER",out); self.assertNotIn("\x1b",out)
        self.assertIn("Use bound SQL parameters",out)
        for width in (36,80,100):
            out=printed(v.render,width); self.assertTrue(all(len(line)<=width for line in out.splitlines()))

    def test_assessment_theme_contrast_and_no_color(self):
        from sentinel.formatting import assessment_color, assessment_theme
        for env, expected, code in [({"SENTINEL_TERMINAL_THEME":"light"}, "light", "94"),
                                    ({"SENTINEL_TERMINAL_THEME":"dark"}, "dark", "221"),
                                    ({"COLORFGBG":"0;15"}, "light", "94"),
                                    ({"COLORFGBG":"15;0"}, "dark", "221"),
                                    ({}, "neutral", None)]:
            with self.subTest(env=env), patch.dict("os.environ", env, clear=True), patch("sys.stdout.isatty", return_value=True):
                self.assertEqual(assessment_theme(), expected)
                text=assessment_color("Warning", "warning")
                self.assertIn(f"\x1b[38;5;{code}m" if code else "\x1b[1m", text)
                with patch.dict("os.environ", {"NO_COLOR":"1"}):
                    self.assertEqual(assessment_color("Warning", "warning"), "Warning")
            with patch("sys.stdout.isatty", return_value=False):
                self.assertEqual(assessment_color("Warning", "warning"), "Warning")

    def test_compact_columns_all_severities_and_coverage(self):
        rows=[finding(severity=s, fid=s) for s in ("critical", "high", "medium", "low", "info", "unknown")]
        v=view(fixture(findings=rows))
        for width in (20, 36, 80, 100):
            out=printed(v.render,width)
            self.assertTrue(all(len(row)<=width for row in out.splitlines()))
            for severity in ("Critical", "High", "Medium", "Low", "Info", "Unknown"):
                self.assertIn(severity+" 1",out)
        out=printed(v.render)
        self.assertEqual(out.count("Completed with findings and limitations"),1)
        self.assertIn("Non-partial native targets: 1,922 / 1,924",out)
        self.assertIn("Partial: 2",out)
        self.assertIn("Investigate 2 analysis warning(s)",out)
        self.assertNotIn("Unknown: 0",out)
        self.assertLess(out.index("RECOMMENDED ACTIONS"),out.index("PROJECT ASSESSMENT"))

    def test_unknown_and_finding_only_coverage_are_not_hidden(self):
        v=view(fixture())
        counts=v.checks["semgrep"]["source_coverage"]["state_counts"]
        counts.pop("unknown");counts["finding_evidence_only"]=3
        out=printed(v.render)
        self.assertIn("Unknown: unknown",out);self.assertIn("Finding only: 3",out)

    def test_diagnostics_and_report_are_on_demand(self):
        v=view(fixture()); v.evidence=Evidence(v.run,v.summary,"# Report\n\x1b[31mfixture",Path("/fixture/archive"))
        self.assertNotIn("fixture-run",printed(v.render)); self.assertIn("fixture-run",printed(v.show_diagnostics)); self.assertIn("src/CommunicationsPage.tsx",printed(v.show_diagnostics))
        out=printed(v.show_report); self.assertIn("Archived report:",out); self.assertIn("# Report",out); self.assertNotIn("\x1b",out)

    def test_result_navigation_and_non_tty(self):
        paths=SimpleNamespace(project=SimpleNamespace(display_name="Fixture"),standalone=True)
        with contextlib.redirect_stdout(io.StringIO()) as out, patch("sys.stdin.isatty",return_value=True), patch.object(out,"isatty",return_value=True), patch("sentinel.console.console_header") as header, patch("sentinel.console.pause") as pause, patch("builtins.input", side_effect=["1","2","3",""]):
            _assessment_result_menu(paths,fixture(),2)
        self.assertEqual(pause.call_count,3); self.assertIn("# Report",out.getvalue()); self.assertIn("Use bound SQL parameters",out.getvalue()); self.assertIn("Run ID: fixture-run",out.getvalue())
        self.assertEqual([c.args[0] for c in header.call_args_list], ["ASSESSMENT RESULT","DETAILED SECURITY REPORT","ASSESSMENT RESULT","FINDINGS & REMEDIATION","ASSESSMENT RESULT","ASSESSMENT DIAGNOSTICS","ASSESSMENT RESULT"])
        with patch("sys.stdin.isatty",return_value=False), patch("builtins.input") as read:
            printed(lambda:_assessment_result_menu(paths,fixture(),2)); read.assert_not_called()


class EvidenceBoundaryTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.base=Path(temp.name).resolve(); self.install=self.base/"install"; self.install.mkdir(); self.project=self.base/"project"; self.project.mkdir()
        self.paths=Paths(self.install).with_project(self.project); self.root=self.paths.profile_reports(); self.root.mkdir(parents=True)
        self.result=fixture(); self.run=self.result.evidence.run; self.summary=self.result.evidence.summary; self.summary["project_root"]=str(self.project)
        self.write()

    def write(self):
        (self.root/"run-status.json").write_text(json.dumps(self.run)); (self.root/"security-summary.json").write_text(json.dumps(self.summary)); (self.root/"security-summary.md").write_text("# Current fixture")

    def read(self,**kwargs):
        options=dict(status_changed=True,summary_changed=True,markdown_changed=True,report_ok=True,interrupted=False); options.update(kwargs)
        return capture(self.paths,"semgrep",None,self.root,**options)

    def test_capture_requires_new_matching_run_and_summary(self):
        self.assertEqual(self.read().summary,self.summary); self.assertEqual(self.read().markdown,"# Current fixture")
        for flag in ("status_changed","summary_changed","report_ok"):
            with self.subTest(flag=flag): self.assertIsNone(self.read(**{flag:False}).summary)
        self.assertIsNone(self.read(interrupted=True).run); self.assertIsNone(self.read(markdown_changed=False).markdown)
        for field,value in [("scan_timestamp",OLD),("project_root","/other"),("scan_profile","other"),("schema","unknown"),("findings",{})]:
            with self.subTest(field=field):
                saved=self.summary[field]; self.summary[field]=value; self.write(); self.assertIsNone(self.read().summary); self.summary[field]=saved
        self.write()

    def test_mismatched_run_and_symlink_or_oversize(self):
        for field,value in [("mode","osv"),("scan_profile","backend"),("tools",[tool("gitleaks")]),("tools",[tool(),tool()])]:
            saved=self.run[field]; self.run[field]=value; self.write(); self.assertIsNone(self.read().run); self.run[field]=saved
        self.write(); f=self.root/"security-summary.json"; f.unlink(); f.symlink_to(self.root/"run-status.json"); self.assertIsNone(self.read().summary)
        f.unlink(); f.write_bytes(b"x"*(LIMIT+1)); self.assertIsNone(read_local(f))

    def test_engine_captures_under_existing_lock_and_stale_report_rejected(self):
        # Existing engine executes exactly scan + report and retains its exit policy.
        (self.paths.security/"scripts").mkdir(parents=True); self.paths.runner.write_text("# fixture")
        calls=[]
        def executor(command,**kwargs):
            calls.append(command)
            if "semgrep" in command:
                (self.root/"run-status.json").write_text(json.dumps(self.run)); return Outcome(2,.1)
            (self.root/"security-summary.json").write_text(json.dumps(self.summary)); (self.root/"security-summary.md").write_text("# regenerated fixture"); return Outcome(0,.1)
        with patch.object(SecurityService,"_mark_attempt"), contextlib.redirect_stdout(io.StringIO()) as out:
            result=SecurityService(self.paths,executor=executor).scan("semgrep",capture_assessment=True)
        self.assertEqual(len(calls),2); self.assertEqual(result.evidence.summary,self.summary); self.assertEqual(result.evidence.markdown,"# regenerated fixture"); self.assertIsNotNone(result.evidence.archive_path); self.assertNotIn("Assessment history:",out.getvalue())
        with patch.object(SecurityService,"_mark_attempt"), contextlib.redirect_stdout(io.StringIO()):
            result=SecurityService(self.paths,executor=lambda *a,**k:Outcome(2,.1)).scan("semgrep",capture_assessment=True)
        self.assertIsNone(result.evidence.summary); self.assertIsNone(result.evidence.run)

    def test_cli_compact_callback_does_not_change_headless_contract(self):
        for code in (0,1,2):
            result=fixture(code=code)
            with patch("sentinel.cli.SecurityService") as service, patch("sentinel.cli._scope_ready",return_value=True), contextlib.redirect_stdout(io.StringIO()) as out:
                service.return_value.scan.return_value=result; service.return_value.summary.return_value=None; seen=[]
                actual=run_scan(self.paths,"semgrep",yes=True,no_interactive=False,on_assessment=lambda r,c:seen.append((r,c)))
                self.assertEqual(actual,code); self.assertEqual(seen,[(result,code)]); service.return_value.scan.assert_called_once_with("semgrep",profile=None,capture_assessment=True); self.assertEqual(out.getvalue(),"")
            with patch("sentinel.cli.SecurityService") as service, patch("sentinel.cli._scope_ready",return_value=True), contextlib.redirect_stdout(io.StringIO()) as out:
                service.return_value.scan.return_value=result; service.return_value.summary.return_value=None; seen=[]
                actual=run_scan(self.paths,"semgrep",yes=True,no_interactive=True,on_assessment=lambda r,c:seen.append((r,c)))
                self.assertEqual(actual,code); self.assertEqual(seen,[]); service.return_value.scan.assert_called_once_with("semgrep",profile=None); self.assertIn("Security check:",out.getvalue())


if __name__ == "__main__":
    unittest.main()
