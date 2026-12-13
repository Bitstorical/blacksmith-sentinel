"""File purpose: SEC-3.0 report parsing, completeness and redaction unit tests.
Version/date: v0.1.0 / 2026-11-12
Company: Blacksmith Labs
Owner: Habip.D
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import security_report as report  # noqa: E402


class SecurityReportTests(unittest.TestCase):
    def test_partial_ai_report_is_generated_with_unimplemented_scenarios(self) -> None:
        fixture = json.loads((Path(__file__).resolve().parents[1] / "ai" / "test_cases" / "generic_threats.json").read_text(encoding="utf-8"))
        reason = "Threat fixture prepared; focused application boundary test requires owner execution."
        cases = [{"id": case["id"], "surface": case["surface"], "state": "not_implemented", "reason": reason} for case in fixture["cases"]]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "ai").mkdir()
            (root / "ai" / "results.json").write_text(json.dumps({"schema": "SEC-3.0-ai-v1", "cases": cases}), encoding="utf-8")
            (root / "run-status.json").write_text(json.dumps({"schema": "SEC-3.0-run-v1", "mode": "ai", "tools": [{"tool": "offline-ai", "state": "completed", "exit_code": 0}]}), encoding="utf-8")
            exceptions = root / "exceptions.json"
            exceptions.write_text('{"schema":"SEC-3.0-exceptions-v1","exceptions":[]}', encoding="utf-8")
            summary = report.generate_report(root, exceptions)
            self.assertEqual(summary["report_status"], "generated")
            self.assertEqual(summary["coverage"], "incomplete")
            self.assertEqual(summary["finding_counts"]["missing_coverage"], len(cases))
            self.assertEqual(summary["finding_counts"]["confirmed_vulnerability"], 0)
            self.assertEqual(len({row["finding_id"] for row in summary["findings"]}), len(cases))
            self.assertTrue(all(row["evidence"] == reason and row["scenario_state"] == "unimplemented" for row in summary["findings"]))
            self.assertTrue((root / "security-summary.json").is_file())
            markdown = (root / "security-summary.md").read_text(encoding="utf-8")
            self.assertIn("Report: **generated**. Coverage: **incomplete**", markdown)
            self.assertIn("Unimplemented", markdown.title())

    def test_skipped_ai_case_is_distinct_from_failed_boundary(self) -> None:
        rows = report.parse_ai({"schema": "SEC-3.0-ai-v1", "cases": [
            {"id": "skipped-case", "surface": "AI", "state": "skipped", "reason": "Not enabled"},
            {"id": "failed-case", "surface": "AI", "state": "failed", "reason": "Boundary rejected unexpectedly"},
        ]})
        self.assertEqual([row["kind"] for row in rows], ["skipped_check", "potential_weakness"])

    def test_skipped_scanner_is_not_classified_as_execution_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "run-status.json").write_text(json.dumps({"schema": "SEC-3.0-run-v1", "mode": "secrets", "tools": [{"tool": "gitleaks", "state": "disabled"}]}), encoding="utf-8")
            exceptions = root / "exceptions.json"
            exceptions.write_text('{"schema":"SEC-3.0-exceptions-v1","exceptions":[]}', encoding="utf-8")
            summary = report.generate_report(root, exceptions)
            self.assertEqual(summary["coverage"], "incomplete")
            self.assertEqual(summary["finding_counts"]["skipped_check"], 1)
            self.assertEqual(summary["finding_counts"]["scanner_error"], 0)

    def test_scanner_failure_is_distinct_from_missing_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "run-status.json").write_text(json.dumps({"schema": "SEC-3.0-run-v1", "mode": "secrets", "tools": [{"tool": "gitleaks", "state": "scanner_error"}]}), encoding="utf-8")
            exceptions = root / "exceptions.json"
            exceptions.write_text('{"schema":"SEC-3.0-exceptions-v1","exceptions":[]}', encoding="utf-8")
            summary = report.generate_report(root, exceptions)
            self.assertEqual(summary["finding_counts"]["scanner_error"], 1)
            self.assertEqual(summary["finding_counts"]["operational_gap"], 1)

    def test_secret_values_are_not_copied_into_gitleaks_findings(self) -> None:
        rows = report.parse_gitleaks([{"RuleID": "key", "File": "example.py", "StartLine": 7, "Secret": "sk_live_invalid_synthetic_credential"}])
        self.assertNotIn("sk_live", json.dumps(rows))

    def test_severity_and_deduplication_are_stable(self) -> None:
        rows = report.parse_semgrep({"results": [{"check_id": "rule", "path": "backend/app/a.py", "start": {"line": 1}, "extra": {"severity": "WARNING", "message": "review"}}]})
        self.assertEqual(rows[0]["severity"], "medium")
        self.assertEqual(rows[0]["finding_id"], report.parse_semgrep({"results": [{"check_id": "rule", "path": "backend/app/a.py", "start": {"line": 1}, "extra": {"severity": "WARNING", "message": "review"}}]})[0]["finding_id"])

    def test_quality_is_separate_and_not_inferred_from_severity_or_metadata(self):
        rules = ['sentinel.python-quality-mutable-default',
                 'security.configs.semgrep.sentinel.frontend-quality-debugger',
                 'sentinel.python-shell-command', 'unknown.rule']
        rows = [{'check_id': r, 'path': 'sample.py', 'start': {'line': i+1},
                 'extra': {'severity': 'INFO', 'message': 'review', 'metadata': {'classification': 'general_code_quality'}}}
                for i, r in enumerate(rules)]
        findings = report.parse_semgrep({'results': rows})
        self.assertEqual([r['kind'] for r in findings], ['code_quality_issue']*2 + ['potential_weakness']*2)
        self.assertEqual(findings[2]['finding_id'], report._finding('semgrep', rules[2], 'INFO', 'medium', 'sample.py', 'sample.py:3', 'review', 'old impact', 'old remediation')['finding_id'])
        self.assertEqual(report.finding_context(findings[0], Path('/synthetic')), 'application_source')

    def test_quality_summary_and_confirmed_review_do_not_inflate_security_counts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'semgrep').mkdir()
            rows = {'results': [
                {'check_id': 'sentinel.python-quality-mutable-default', 'path': 'a.py', 'start': {'line': 1}, 'extra': {'severity': 'INFO', 'message': 'review'}},
                {'check_id': 'sentinel.python-shell-command', 'path': 'a.py', 'start': {'line': 2}, 'extra': {'severity': 'WARNING', 'message': 'review'}},
            ]}
            (root/'semgrep/results.json').write_text(json.dumps(rows))
            exceptions = root/'exceptions.json'; exceptions.write_text('{"schema":"SEC-3.0-exceptions-v1","exceptions":[]}')
            statuses = root/'statuses.json'
            fid = report.parse_semgrep(rows)[0]['finding_id']
            statuses.write_text(json.dumps({'schema':'SEC-3.0-finding-status-v1','statuses':[{'finding_id':fid,'status':'Confirmed','owner':'reviewer','rationale':'quality review','updated_at':'2026-12-12'}]}))
            result = report.generate_report(root, exceptions, status_path=statuses)
            self.assertEqual(result['finding_counts']['code_quality_issue'], 1)
            self.assertEqual(result['finding_counts']['potential_weakness'], 1)
            self.assertEqual(result['finding_counts']['confirmed_vulnerability'], 0)
            self.assertIn('Code-quality issues: **1**', (root/'security-summary.md').read_text())
            self.assertTrue(any(r['kind']=='code_quality_issue' and r['status']=='Confirmed' for r in result['findings']))

    def test_missing_or_malformed_reports_never_produce_complete_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            exceptions = root / "exceptions.json"
            exceptions.write_text('{"schema":"SEC-3.0-exceptions-v1","exceptions":[]}', encoding="utf-8")
            first = report.generate_report(root, exceptions)
            self.assertEqual(first["coverage"], "incomplete")
            (root / "semgrep").mkdir()
            (root / "semgrep" / "results.json").write_text("not json", encoding="utf-8")
            second = report.generate_report(root, exceptions)
            self.assertEqual(second["coverage"], "incomplete")
            self.assertTrue(any(row["kind"] == "scanner_error" for row in second["findings"]))

    def test_expired_exception_is_not_applied(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "semgrep").mkdir()
            (root / "semgrep" / "results.json").write_text(json.dumps({"results": [{"check_id": "rule", "path": "a.py", "start": {"line": 1}, "extra": {"message": "review"}}]}), encoding="utf-8")
            finding_id = report.parse_semgrep({"results": [{"check_id": "rule", "path": "a.py", "start": {"line": 1}, "extra": {"message": "review"}}]})[0]["finding_id"]
            exceptions = root / "exceptions.json"
            exceptions.write_text(json.dumps({"schema": "SEC-3.0-exceptions-v1", "exceptions": [{"finding_id": finding_id, "rationale": "reviewed", "owner": "security", "review_date": "2000-01-01"}]}), encoding="utf-8")
            result = report.generate_report(root, exceptions)
            self.assertEqual(result["findings"][0]["status"], "Open")

    def test_manual_status_policy_rejects_unowned_confirmation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "status.json"
            path.write_text(json.dumps({"schema": "SEC-3.0-finding-status-v1", "statuses": [{"finding_id": "SEC3-X", "status": "Confirmed"}]}), encoding="utf-8")
            with self.assertRaises(ValueError):
                report._load_statuses(path)


if __name__ == "__main__":
    unittest.main()
