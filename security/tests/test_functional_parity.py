"""File purpose: Standalone cross-project and assessment parity regression.
Version/date: SENT-STD.3.8 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D
"""
from __future__ import annotations
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from compare_assessments import compare, load, PRIMARY
from run_standalone_regression import snapshot, execute_group, GROUPS
from sentinel.config import Paths

ROOT = Path(__file__).resolve().parents[2]


def evidence():
    status = {'schema': 'SEC-3.0-run-v1', 'mode': 'quick', 'timestamp': 'fixture-time', 'tools': []}
    summary = {'schema': 'SEC-3.0-summary-v1', 'mode': 'combined', 'report_status': 'generated',
               'scan_timestamp': 'fixture-time', 'scan_profile': 'project-default', 'project_root': '/synthetic/project',
               'check_states': {}, 'findings': []}
    for key in PRIMARY:
        status['tools'].append({'tool': key, 'state': 'completed_with_findings', 'version': '1.0.0',
                                'input_fingerprint': 'a'*64, 'exit_code': 0, 'finding_count': 1, 'warning_count': 0,
                                'execution': {'candidate_count': 2, 'batches_planned': 1, 'batches_completed': 1, 'batch_exit_codes': [0]},
                                'applicability': {'selection': 'selected', 'unselected_relevant_count': 0}})
        summary['check_states'][key] = {'current': True, 'timestamp': 'fixture-time', 'state': 'completed_with_findings',
                                        'version': '1.0.0', 'finding_count': 1}
        summary['findings'].append({'tool': key, 'kind': 'potential_weakness', 'finding_id': 'fixture-'+key, 'scan_current': True})
    return status, summary


class AssessmentComparisonTests(unittest.TestCase):
    def test_equal_evidence_and_combined_summary(self):
        before = evidence()
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            for name, data in zip(('run-status.json', 'security-summary.json'), before):
                (p/name).write_text(json.dumps(data))
            self.assertEqual(compare(load(p), before)['state'], 'matched')

    def test_same_counts_changed_finding_identity_is_not_parity(self):
        before = evidence(); after = copy.deepcopy(before)
        after[1]['findings'][0]['finding_id'] = 'another-id'
        row = compare(before, after)['scanners'][0]
        self.assertEqual((row['state'], row['added_ids'], row['removed_ids']), ('different', 1, 1))

    def test_quality_identity_changes_are_not_ignored(self):
        before = evidence(); after = copy.deepcopy(before)
        for status, summary in (before, after):
            summary['findings'][0]['kind'] = 'code_quality_issue'
        after[1]['findings'][0]['finding_id'] = 'different-quality-id'
        result = compare(before, after)['scanners'][0]
        self.assertEqual((result['state'], result['added_ids'], result['removed_ids']), ('different', 1, 1))

    def test_changed_fingerprints_and_versions_are_inconclusive(self):
        before = evidence(); after = copy.deepcopy(before)
        after[0]['tools'][0]['input_fingerprint'] = 'b'*64
        after[0]['tools'][1]['version'] = '2.0.0'
        self.assertEqual([r['state'] for r in compare(before, after)['scanners'][:2]], ['inconclusive']*2)

    def test_stale_check_is_inconclusive_and_wrong_project_rejected(self):
        before = evidence(); after = copy.deepcopy(before)
        after[1]['check_states']['semgrep']['current'] = False
        self.assertEqual(compare(before, after)['scanners'][0]['state'], 'inconclusive')
        after[1]['project_root'] = '/synthetic/other'
        with self.assertRaises(ValueError): compare(before, after)

    def test_osv_advisory_change_not_claimed_regression(self):
        before = evidence(); after = copy.deepcopy(before)
        after[1]['findings'][2]['finding_id'] = 'changed-advisory'
        self.assertEqual(compare(before, after)['scanners'][2]['state'], 'advisory_drift_or_difference')

    def test_duplicate_scanner_or_stale_finding_rejected(self):
        before = evidence(); after = copy.deepcopy(before)
        after[0]['tools'].append(after[0]['tools'][0])
        with self.assertRaises(ValueError): compare(before, after)
        after = copy.deepcopy(before); after[1]['findings'][0]['scan_current'] = False
        with self.assertRaises(ValueError): compare(before, after)

    def test_wrong_run_mode_or_timestamp_refused(self):
        status, summary = evidence()
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            for name, data in [('run-status.json', status), ('security-summary.json', summary)]:
                (p/name).write_text(json.dumps(data))
            status['mode'] = 'ai'
            (p/'run-status.json').write_text(json.dumps(status))
            with self.assertRaises(ValueError): load(p)
            status['mode'] = 'quick'; status['timestamp'] = 'different'
            (p/'run-status.json').write_text(json.dumps(status))
            with self.assertRaises(ValueError): load(p)


class RegressionHarnessTests(unittest.TestCase):
    def test_missing_and_empty_group_are_not_passes(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d); env = dict(os.environ)
            self.assertEqual(execute_group(p, 'absent.py', env, 10)['state'], 'missing')
            (p/'empty.py').write_text('')
            self.assertEqual(execute_group(p, 'empty.py', env, 10)['state'], 'invalid_result')

    def test_group_inventory_is_unique_and_complete(self):
        self.assertEqual(len(GROUPS), len(set(GROUPS)))
        actual = {str(p.relative_to(ROOT)) for folder in ('security/tests', 'sentinel/tests') for p in (ROOT/folder).glob('test_*.py')}
        self.assertEqual(set(GROUPS), actual)

    def test_skipped_group_is_partial(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d); (p/'fixture.py').write_text('import unittest\nclass T(unittest.TestCase):\n @unittest.skip("fixture")\n def test_a(self): pass\n')
            result = execute_group(p, 'fixture.py', dict(os.environ), 10)
            self.assertEqual((result['state'], result['passed'], result['skipped']), ('partial', 0, 1))


class CrossProjectParity(unittest.TestCase):
    def test_real_registration_switching_and_report_history_isolation(self):
        with tempfile.TemporaryDirectory(prefix='sentinel-parity-') as d:
            base = Path(d).resolve(); installation = base/'installation'; snapshot(ROOT, installation)
            a = base/'one'/'sample'; b = base/'two'/'sample'
            for project in (a, b):
                project.mkdir(parents=True); (project/'main.py').write_text('value = 1\n')
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', NO_COLOR='1')
            def run(*args, expected=0):
                r = subprocess.run([str(installation/'sentinel.sh'), *args], cwd=base, env=env, capture_output=True, text=True, timeout=30)
                self.assertEqual(r.returncode, expected, r.stdout+r.stderr)
                return r.stdout
            run('projects', 'add', 'one', str(a)); run('projects', 'add', 'two', str(b)); run('projects', 'select', 'one')
            run('scan','ai','--yes',expected=2)
            pa = Paths(installation).with_project(a); pb = Paths(installation).with_project(b)
            report_a = pa.profile_reports()/'security-summary.json'; old = report_a.read_bytes()
            history_a = list((pa.project_report_root/'history').iterdir()); self.assertEqual(len(history_a), 1)
            self.assertFalse(pb.project_report_root.exists())
            run('scan','ai','--target',str(b),'--yes',expected=2)
            self.assertEqual(json.loads((installation/'sentinel.json').read_text())['active_project'], 'one')
            report_b = pb.profile_reports()/'security-summary.json'
            self.assertEqual(json.loads(report_b.read_text())['project_root'], str(b))
            self.assertEqual(json.loads(old)['project_root'], str(a))
            self.assertEqual(report_a.read_bytes(), old)
            self.assertEqual(list((pa.project_report_root/'history').iterdir()), history_a)
            run('projects','select','two'); run('report','show')
            self.assertEqual(report_a.read_bytes(), old)
            self.assertEqual(len(list((pb.project_report_root/'history').iterdir())), 1)
            for project in (a,b):
                self.assertEqual(sorted(p.name for p in project.iterdir()), ['main.py'])


if __name__ == '__main__':
    unittest.main()
