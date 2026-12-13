"""File purpose: Standalone applicability, coverage and ledger regression tests.
Version/date: SENT-STD.3.4 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

No native scanners, external services, or assessed application code execute.
"""
import contextlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'security/scripts'))
from standalone_scope import Scope
import security_runner as runner
import security_report as reporter
from sentinel.cli import show_discovery
from sentinel.config import Paths


class ApplicabilityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.project = self.base / 'project'; self.project.mkdir()
        self.install = self.base / 'installation'
        self.configs = self.install / 'security/configs'
        shutil.copytree(ROOT / 'security/configs', self.configs)
        self.reports = self.install / 'reports'; self.reports.mkdir()
        self.scope = Scope(self.project, self.install, self.reports)
        self.exceptions = self.reports / 'exceptions.json'
        self.exceptions.write_text('{"schema":"SEC-3.0-exceptions-v1","exceptions":[]}')
        self.statuses = self.reports / 'finding-status.json'
        self.statuses.write_text('{"schema":"SEC-3.0-finding-status-v1","statuses":[]}')

    def file(self, name, contents='example'):
        p = self.project / name; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(contents)
        return p

    def info(self, name):
        return self.scope.applicability()[name]

    def test_python_backend_no_workflows(self):
        self.file('api/nested/main.py'); self.file('requirements.txt')
        rows = self.scope.applicability()
        self.assertEqual([rows[name]['state'] for name in ('semgrep','gitleaks','osv','zizmor')], ['applicable','applicable','applicable','not_applicable'])
        self.assertEqual(rows['semgrep']['language_rule_counts']['python'], 20)
        self.assertEqual(rows['semgrep']['actual_coverage'], 'not_measured')
        self.assertEqual(rows['offline-ai']['state'], 'independent')
        self.assertFalse(rows['offline-ai']['required'])
        self.assertFalse(rows['zizmor']['required'])
        self.assertEqual(rows['semgrep']['readiness'], 'not_checked')

    def test_unsupported_source_not_mislabeled_absent(self):
        self.file('main.go')
        self.assertEqual(self.info('semgrep')['state'], 'unsupported')
        self.assertEqual(self.info('semgrep')['unselected_languages'], {'Go':1})
        self.file('main.py')
        self.assertEqual(self.info('semgrep')['state'], 'limited')
        self.assertEqual(self.info('semgrep')['unselected_relevant_paths'], ['main.go'])

    def test_known_language_unselected_extension(self):
        self.file('types.pyi')
        row = self.info('semgrep')
        self.assertEqual(row['state'], 'unsupported')
        self.assertEqual(row['unselected_languages'], {'Python':1})

    def test_manifest_only_and_mixed_lock(self):
        self.file('service/pyproject.toml')
        self.assertEqual(self.info('osv')['state'], 'unsupported')
        self.file('service/requirements.txt')
        row = self.info('osv')
        self.assertEqual(row['state'], 'limited')
        self.assertEqual(row['candidate_count'], 1)
        self.assertEqual(row['unselected_relevant_paths'], ['service/pyproject.toml'])

    def test_workflow_nested_not_absent(self):
        self.file('nested/.github/workflows/ci.yml')
        self.assertEqual(self.info('zizmor')['state'], 'unsupported')
        self.file('.github/workflows/main.yml')
        self.assertEqual(self.info('zizmor')['state'], 'limited')

    def test_rule_catalog_tampered_unknown_not_pass(self):
        self.file('main.py')
        (self.configs/'semgrep/sentinel.yml').write_text('changed')
        row = self.info('semgrep')
        self.assertEqual(row['state'], 'unknown')
        self.assertIsNone(row['language_rule_counts'])
        self.assertEqual(row['candidate_count'], 1)

    def test_scoped_profile_not_global_language_gap(self):
        self.file('service/main.py'); self.file('other/main.go')
        self.scope.profile = {'semgrep': ('service',), 'gitleaks': ('service',), 'osv': ('service',), 'zizmor': ('service',)}
        self.assertEqual(self.info('semgrep')['state'], 'applicable')
        self.assertEqual(self.scope.summary()['languages'], {'Go':1,'Python':1})

    def test_blocked_inventory_never_not_applicable(self):
        (self.project/'outside').symlink_to(self.install)
        self.assertEqual(self.info('zizmor')['state'], 'blocked')
        self.assertEqual(self.info('gitleaks-history')['state'], 'not_applicable')
        subprocess.run(['git','init','-q',str(self.project)], check=True)
        self.assertEqual(self.info('gitleaks-history')['state'], 'applicable')

    def test_git_root_and_unverified_marker(self):
        self.assertEqual(self.info('gitleaks-history')['state'], 'not_applicable')
        (self.project/'.git').mkdir()
        self.assertEqual(self.info('gitleaks-history')['state'], 'unknown')
        (self.project/'.git').rmdir()
        subprocess.run(['git','init','-q',str(self.project)], check=True)
        self.assertEqual(self.info('gitleaks-history')['state'], 'applicable')
        self.assertFalse(self.info('gitleaks-history')['required'])

    def test_not_applicable_skips_installation_check(self):
        with patch.multiple(runner, SCOPE=self.scope, REPORTS=self.reports), patch.object(runner, 'verified_tool') as verify:
            result = runner._run_one({}, 'zizmor')
            self.assertEqual(result['state'], 'not_applicable')
            verify.assert_not_called()
            self.file('main.go')
            result = runner._run_one({}, 'semgrep')
            self.assertEqual(result['state'], 'configuration_error')
            verify.assert_not_called()

    def test_missing_binary_is_not_not_applicable(self):
        self.file('main.py')
        with patch.multiple(runner, SCOPE=self.scope, REPORTS=self.reports), patch.object(runner, 'verified_tool', return_value={}), patch.object(runner, '_scanner_binary', return_value=None):
            row = runner._run_one({}, 'semgrep')
        self.assertEqual(row['state'], 'configuration_error')
        self.assertEqual(row['diagnostic'], 'managed_binary_missing')

    def ledger(self, checks):
        (self.reports/'check-status.json').write_text(json.dumps({'schema':'SEC-3.2-check-status-v1','checks':checks}))

    def success(self, name, data):
        path = self.reports/reporter.EXPECTED[name]; path.parent.mkdir(exist_ok=True, parents=True); path.write_text(json.dumps(data))
        return {'state':'completed','input_fingerprint':'f'*64,'version':'fixture'}

    def summary(self):
        with patch.object(reporter, '_current_fingerprint', return_value='f'*64), patch.object(reporter, '_revision', return_value={'commit':None,'working_tree_dirty':None}):
            return reporter.generate_report(self.reports, self.exceptions, status_path=self.statuses, project_root=self.project, applicability=self.scope.applicability())

    def test_complete_applicable_checks_not_file_coverage(self):
        self.file('main.py'); self.file('requirements.txt')
        self.ledger({'semgrep':self.success('semgrep', {'results':[]}), 'gitleaks':self.success('gitleaks', []), 'osv':self.success('osv', {'results':[]})})
        report = self.summary()
        self.assertEqual(report['coverage'], 'complete')
        self.assertEqual(report['actual_source_coverage'], 'not_measured')
        self.assertEqual(report['required_checks_incomplete'], [])
        self.assertEqual(report['inputs']['zizmor'], 'not_applicable')
        self.assertNotIn('zizmor', report['not_run_checks'])
        self.assertFalse(report['check_states']['zizmor']['coverage_complete'])
        self.assertIn('Actual file-level coverage: **not measured**', (self.reports/'security-summary.md').read_text())

    def test_stale_not_applicable_when_workflow_added(self):
        self.file('main.py'); self.ledger({'zizmor':{'state':'not_applicable'}})
        self.assertEqual(self.summary()['inputs']['zizmor'], 'not_applicable')
        self.file('.github/workflows/ci.yml')
        report = self.summary()
        self.assertEqual(report['inputs']['zizmor'], 'applicability_changed')
        self.assertIn('zizmor', report['required_checks_incomplete'])
        self.assertIn('zizmor', report['not_run_checks'])

    def test_limited_success_does_not_claim_complete(self):
        self.file('main.py'); self.file('main.rs')
        self.ledger({'semgrep':self.success('semgrep', {'results':[]}), 'gitleaks':self.success('gitleaks', [])})
        report = self.summary()
        self.assertEqual(report['coverage'], 'incomplete')
        self.assertTrue(report['check_states']['semgrep']['current'])
        self.assertFalse(report['check_states']['semgrep']['coverage_complete'])
        self.assertIn('semgrep', report['required_checks_incomplete'])

    def test_empty_project_not_complete(self):
        report = self.summary()
        self.assertEqual(report['required_checks'], [])
        self.assertEqual(report['coverage'], 'incomplete')
        self.assertEqual(report['executed_checks'], [])

    def test_configuration_error_remains_visible(self):
        self.file('main.py')
        self.ledger({'semgrep':{'state':'configuration_error','diagnostic':'managed_binary_missing'}})
        report = self.summary()
        self.assertEqual(report['check_states']['semgrep']['diagnostic'], 'managed_binary_missing')
        self.assertEqual(report['coverage'], 'incomplete')
        self.assertIn('semgrep', report['failed_or_skipped_checks'])

    def test_limited_selected_execution_nonzero_and_retains_state(self):
        self.file('main.py'); self.file('main.go')
        row = {'tool':'semgrep','state':'completed_with_findings','input_fingerprint':'f'*64,'finding_count':1}
        with patch.multiple(runner, SCOPE=self.scope, REPORTS=self.reports), patch.object(runner, 'load_manifest', return_value={}), patch.object(runner, '_run_one', return_value=row), patch.object(runner, '_merge_check_status'), patch.object(runner, '_revision', return_value={}), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(runner._run_selected_mode('semgrep', profile=None), 2)
        actual = json.loads((self.reports/'run-status.json').read_text())['tools'][0]
        self.assertEqual(actual['state'], 'completed_with_findings')
        self.assertEqual(actual['applicability']['state'], 'limited')

    def test_cli_json_preview_does_not_execute_scanner(self):
        self.file('main.py')
        paths = Paths(self.install).with_project(self.project)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(show_discovery(paths, as_json=True), 0)
        result = json.loads(out.getvalue())
        self.assertEqual(result['applicability']['semgrep']['state'], 'applicable')
        self.assertFalse(paths.project_report_root.exists())


if __name__ == '__main__': unittest.main()
