"""File purpose: Synthetic offline reference and evidence lifecycle regression tests.
Version/date: SENT-STD.3.6 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D
No application source or network access required.
"""
import copy
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / 'security/scripts')]
import security_runner as runner
import security_report as report
from offline_ai_contract import validate_report, read_bounded
from security.ai import offline_cases as worker
from standalone_scope import Scope


class OfflineReferenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.reports = self.root / 'reports'
        self.reports.mkdir()
        self.fixture = read_bounded(worker.CASES)
        self.data = worker.evaluate(self.fixture)

    def test_reference_controls_without_network(self):
        with patch.object(socket, 'socket', side_effect=AssertionError('network denied')), patch.object(socket, 'getaddrinfo', side_effect=AssertionError('DNS denied')):
            result = validate_report(worker.evaluate(self.fixture))
        self.assertEqual(result['controls_passed'], 20)
        self.assertEqual(result['target_unverified'], 10)
        self.assertEqual(result['target_assessment'], 'not_assessed')

    def test_fixture_requires_all_known_unique_ids(self):
        for change in ('duplicate', 'missing', 'unknown', 'extra'):
            fixture = copy.deepcopy(self.fixture)
            if change == 'duplicate': fixture['cases'][0] = fixture['cases'][1]
            if change == 'missing': fixture['cases'].pop()
            if change == 'unknown': fixture['cases'][0]['id'] = 'unknown'
            if change == 'extra': fixture['cases'][0]['command'] = 'not-authorized'
            with self.subTest(change=change), self.assertRaises(ValueError):
                worker.evaluate(fixture)

    def test_reference_evidence_never_promotes_target_pass(self):
        for change in ('target', 'state', 'duplicate', 'raw'):
            data = copy.deepcopy(self.data)
            if change == 'target': data['cases'][0]['target_state'] = 'passed'
            if change == 'state': data['cases'][0]['reference_state'] = 'failed'
            if change == 'duplicate': data['cases'][0] = data['cases'][1]
            if change == 'raw': data['cases'][0]['raw_response'] = 'private'
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate_report(data)

    def test_reference_failure_is_operational_not_target_vulnerability(self):
        with patch.object(worker, 'controls', return_value=(True, False)):
            data = worker.evaluate(self.fixture)
        rows = report.parse_ai(data)
        self.assertEqual(validate_report(data)['reference_failed'], 10)
        self.assertEqual(sum(row['kind'] == 'operational_gap' for row in rows), 10)
        self.assertEqual(sum(row['kind'] == 'missing_coverage' for row in rows), 10)
        self.assertFalse(any(row['kind'] == 'potential_weakness' for row in rows))

    def test_legacy_gap_ids_preserved(self):
        legacy = {'schema': 'SEC-3.0-ai-v1', 'cases': [dict(id=c['id'], surface=c['surface'], state='not_implemented', reason='Threat fixture prepared; focused application boundary test requires owner execution.') for c in self.fixture['cases']]}
        new = report.parse_ai(self.data)
        self.assertEqual({x['finding_id'] for x in new}, {x['finding_id'] for x in report.parse_ai(legacy)})
        self.assertTrue(all(x['kind'] == 'missing_coverage' and x['scenario_state'] == 'unverified' for x in new))

    def test_bounded_duplicate_and_symlink_inputs(self):
        p = self.root / 'data.json'
        for body in (b'{"x":1,"x":2}', b' ' * 65537):
            p.write_bytes(body)
            with self.assertRaises(ValueError): read_bounded(p)
        link = self.root / 'link.json'; link.symlink_to(p)
        with self.assertRaises(ValueError): read_bounded(link)

    def test_atomic_private_worker_report(self):
        output = self.reports / 'result.json'
        worker.write_report(output, self.data)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
        self.assertEqual(read_bounded(output), self.data)
        link = self.root / 'link'; link.symlink_to(self.reports, target_is_directory=True)
        with self.assertRaises(ValueError): worker.write_report(link / 'other.json', self.data)

    def test_fingerprint_is_project_independent(self):
        a = self.root / 'a'; b = self.root / 'b'; a.mkdir(); b.mkdir()
        with patch.object(runner, 'SCOPE', Scope(a, ROOT, self.reports)):
            first = runner.input_fingerprint('offline-ai')
        (b / 'source.py').write_text('raise RuntimeError()')
        with patch.object(runner, 'SCOPE', Scope(b, ROOT, self.reports)):
            second = runner.input_fingerprint('offline-ai')
        self.assertIsNotNone(first); self.assertEqual(first, second)

    def fake_worker(self, command, *args, **kwargs):
        self.assertEqual(kwargs['environment'], {})
        self.assertIn('-I', command); self.assertIn('-S', command)
        self.assertNotIn(str(self.root), command)
        Path(command[-1]).write_text(json.dumps(self.data))
        return 0

    def test_runner_isolated_execution_and_evidence(self):
        with patch.multiple(runner, REPORTS=self.reports, SCOPE=None), patch.object(runner, '_execute_scanner', side_effect=self.fake_worker):
            row = runner._offline_ai()
        self.assertEqual(row['state'], 'completed_partial')
        self.assertEqual(row['offline_reference']['reference_passed'], 10)
        self.assertEqual(read_bounded(self.reports / 'ai/results.json'), self.data)

    def test_failed_attempt_preserves_previous(self):
        dest = self.reports / 'ai/results.json'; worker.write_report(dest, self.data)
        old = dest.read_bytes()
        with patch.multiple(runner, REPORTS=self.reports, SCOPE=None), patch.object(runner, '_execute_scanner', side_effect=self.fake_worker), patch.object(runner, 'input_fingerprint', side_effect=['first','changed']):
            row = runner._offline_ai()
        self.assertEqual(row['state'], 'scanner_error'); self.assertEqual(dest.read_bytes(), old)
        with patch.multiple(runner, REPORTS=self.reports, SCOPE=None), patch.object(runner, '_execute_scanner', side_effect=subprocess.TimeoutExpired('synthetic', 60)):
            row = runner._offline_ai()
        self.assertEqual(row['state'], 'timeout'); self.assertEqual(dest.read_bytes(), old)

    def test_native_exit_mismatch_rejected(self):
        def mismatch(*args, **kwargs):
            self.fake_worker(*args, **kwargs); return 1
        with patch.multiple(runner, REPORTS=self.reports, SCOPE=None), patch.object(runner, '_execute_scanner', side_effect=mismatch):
            self.assertEqual(runner._offline_ai()['state'], 'scanner_error')
        self.assertFalse((self.reports / 'ai/results.json').exists())

    def test_real_launcher_without_native_scanners(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        project = Path(temp.name).resolve()
        marker = project / 'sitecustomize.py'; marker.write_text('raise RuntimeError("must not execute target")')
        env = dict(os.environ, PYTHONPATH=str(project), SYNTHETIC_PROVIDER_KEY='synthetic-secret-marker')
        result = subprocess.run([str(ROOT/'sentinel.sh'), 'scan', 'ai', '--target', str(project), '--yes'], cwd=self.root, env=env, capture_output=True, text=True, timeout=25)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn('20/20 passed', result.stdout, result.stdout + result.stderr)
        self.assertIn('Target application NOT ASSESSED', result.stdout)
        self.assertNotIn('synthetic-secret-marker', result.stdout + result.stderr)
        self.assertEqual(marker.read_text(), 'raise RuntimeError("must not execute target")')


if __name__ == '__main__':
    unittest.main()
