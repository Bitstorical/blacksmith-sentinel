"""File purpose: SEC-3.2 offline tests for multi-scanner state and honest freshness.
Version/date: v0.1.1 / 2026-11-14
Company: Blacksmith Labs
Owner: Habip.D

How to use this script:
  python -m unittest discover -s security/tests -p 'test_security_*.py'
No scanners, network requests, database calls, or installs are performed.
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import security_report as reporter  # noqa: E402
import security_runner as runner  # noqa: E402

REVISION = {"commit": "a" * 40, "working_tree_dirty": True}


class CombinedReportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        # Normalize macOS /var -> /private/var aliases used by temporary fixtures.
        self.root = Path(self.temp.name).resolve()
        self.reports = self.root / "security" / "reports"
        self.reports.mkdir(parents=True)
        self.fingerprint = "f" * 64
        self.exceptions = self.root / "exceptions.json"
        self.exceptions.write_text('{"schema":"SEC-3.0-exceptions-v1","exceptions":[]}')
        self.patches = [
            patch.object(runner, "ROOT", self.root),
            patch.object(runner, "REPORTS", self.reports),
            patch.object(runner, "_revision", return_value=REVISION),
            patch.object(runner, "input_fingerprint", return_value=self.fingerprint),
            patch.object(reporter, "_revision", return_value=REVISION),
            patch.object(reporter, "_current_fingerprint", return_value=self.fingerprint),
            patch.object(reporter, "_load_statuses", return_value=[]),
            patch.object(runner, "load_manifest", return_value={}),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def _simulate(self, name: str, state: str, content=None, *, attested: bool = True):
        result_path = self.reports / name / "results.json"
        if content is not None:
            result_path.parent.mkdir(parents=True, exist_ok=True)
            result_path.write_text(json.dumps(content))
        reply = {"tool": name, "state": state, "exit_code": 1 if state == "completed_with_findings" else 2 if state == "scanner_error" else 0,
                 "report": f"security/reports/{name}/results.json" if state in {"completed", "completed_with_findings"} else None,
                 "finding_count": 1 if state == "completed_with_findings" else 0, "version": "test-1"}
        # The mocked _run_one bypasses the real Gitleaks pre/post-input hashing.
        # Simulate its verified attestation for successful scans only. The runner
        # must NOT manufacture a fingerprint after the scan or on failure.
        if name == "gitleaks" and state in {"completed", "completed_with_findings"} and attested:
            reply.update(input_fingerprint=self.fingerprint, fingerprint_issue=None)
        with patch.object(runner, "_run_one", return_value=reply):
            return runner.run(name)

    def _report(self):
        return reporter.generate_report(self.reports, self.exceptions)

    def test_sequential_individual_scans_preserve_all_findings_and_errors(self):
        self.assertEqual(self._simulate("gitleaks", "completed_with_findings", [{"RuleID": "demo", "File": "fixture.py", "StartLine": 3}]), 1)
        self.assertEqual(self._simulate("osv", "scanner_error"), 2)
        self.assertEqual(self._simulate("zizmor", "completed_with_findings", [{"ident": "unpinned", "path": ".github/workflows/test.yml", "location": "test.yml:5", "severity": "high", "confidence": "high"}]), 1)
        summary = self._report()
        self.assertEqual(summary["inputs"]["gitleaks"], "parsed")
        self.assertEqual(summary["inputs"]["zizmor"], "parsed")
        self.assertEqual(summary["inputs"]["osv"], "scanner_error")
        self.assertEqual(summary["inputs"]["semgrep"], "not_run")
        self.assertCountEqual(summary["executed_checks"], ["gitleaks", "zizmor"])
        self.assertEqual(summary["failed_or_skipped_checks"], ["osv"])
        self.assertEqual(summary["finding_counts"]["potential_weakness"], 2)
        self.assertEqual(summary["finding_counts"]["scanner_error"], 1)
        self.assertEqual(summary["coverage"], "incomplete")
        self.assertEqual((self.reports / "check-status.json").stat().st_mode & 0o777, 0o600)

    def test_failed_rerun_preserves_old_findings_but_not_current_coverage(self):
        self._simulate("gitleaks", "completed_with_findings", [{"RuleID": "demo", "File": "fixture.py", "StartLine": 3}])
        self._simulate("gitleaks", "scanner_error")
        summary = self._report()
        self.assertEqual(summary["inputs"]["gitleaks"], "previous")
        rows = [r for r in summary["findings"] if r["tool"] == "gitleaks"]
        self.assertTrue(any(r["kind"] == "scanner_error" for r in rows))
        self.assertTrue(any(r["kind"] == "potential_weakness" and not r["scan_current"] for r in rows))

    def test_dirty_worktree_is_not_stale_when_scanned_inputs_unchanged(self):
        self._simulate("gitleaks", "completed", [])
        summary = self._report()
        self.assertEqual(summary["inputs"]["gitleaks"], "parsed")
        self.assertTrue(summary["check_states"]["gitleaks"]["current"])
        with patch.object(reporter, "_current_fingerprint", return_value="e" * 64):
            changed = self._report()
        self.assertEqual(changed["inputs"]["gitleaks"], "stale")
        self.assertFalse(changed["check_states"]["gitleaks"]["current"])

    def test_unattested_gitleaks_result_does_not_count_as_current_coverage(self):
        # Missing pre/post-scan evidence must stay UNVERIFIED, not PASS.
        self._simulate("gitleaks", "completed", [], attested=False)
        status = json.loads((self.reports / "check-status.json").read_text())
        self.assertIsNone(status["checks"]["gitleaks"]["input_fingerprint"])
        summary = self._report()
        self.assertEqual(summary["inputs"]["gitleaks"], "unverified")
        self.assertFalse(summary["check_states"]["gitleaks"]["current"])

    def test_osv_parser_override_recognizes_requirements_lock(self):
        with patch.object(runner, "_within_root", side_effect=lambda path: Path(path)):
            command, _ = runner._scanner_command("osv")
        self.assertIn("--lockfile=requirements.txt:backend/requirements.lock", command)


if __name__ == "__main__":
    unittest.main()
