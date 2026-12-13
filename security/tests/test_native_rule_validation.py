"""File purpose: Test native-validation contract with synthetic outputs; never run fixtures.
Version/date: SENT-KP.7.3 / 2026-12-13
Company: Black < Smith Labs
Owner: Habip.D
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
from unittest.mock import Mock, patch

from sentinel.config import Paths
from sentinel.cli import parser_factory, show_rule_validation
from sentinel.rule_validation import FIXTURES, EVIDENCE_NAME, ValidationError, evaluate, snapshot, validate_rules
from sentinel.services.locking import operation_lock

ROOT = Path(__file__).resolve().parents[2]
VERSION = '1.189.0'


class NativeRuleValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        shutil.copytree(ROOT/'security/configs', self.root/'security/configs')
        shutil.copytree(ROOT/'security/tests/rule-fixtures', self.root/'security/tests/rule-fixtures')
        self.paths = Paths(self.root)
        _, _, self.positive, self.negative, self.languages = snapshot(self.paths)
        self.item = {'version': VERSION, 'artifact_sha256': 'a'*64, 'timeout_seconds': 30}
        self.runner = Mock()
        self.runner.semgrep_runtime_env.side_effect = lambda binary, env: env
        self.runner._execute_scanner.side_effect = self.simulate

    def raw(self):
        return {'version': VERSION, 'paths': {'scanned': list(FIXTURES)}, 'errors': [],
                'results': [{'path': f, 'check_id': r, 'start': {'line': l}} for f,r,l in sorted(self.positive)]}

    def simulate(self, command, output, errors, timeout, *, cwd, environment):
        self.assertEqual(command[-3:], list(FIXTURES))
        self.assertIn('--no-rewrite-rule-ids', command)
        self.assertIn('--strict', command)
        self.assertNotIn('--test', command)
        self.assertNotEqual(cwd, self.root)
        self.assertEqual(environment['HOME'], str(cwd))
        self.assertEqual(environment['SEMGREP_SEND_METRICS'], 'off')
        self.assertEqual(set(p.name for p in cwd.iterdir()), {'sentinel.yml', *FIXTURES})
        output.write_text(json.dumps(self.raw()))
        errors.write_text('')
        return 0

    def run_mocked(self):
        with patch('sentinel.rule_validation._verified_runtime', return_value=(self.runner, Path('/managed/semgrep'), self.item)):
            return validate_rules(self.paths)

    def test_snapshot_exact_assertion_inventory(self):
        self.assertEqual((len(self.positive), len(self.negative)), (48, 40))
        self.assertEqual(self.languages, {'python':20,'javascript':9,'typescript':9})

    def test_valid_results(self):
        result = self.run_mocked()
        self.assertEqual(result['state'], 'passed')
        self.assertEqual(result['rule_language_pairs_matched'], 38)
        self.assertEqual(result['unique_rules_matched'], 29)
        self.assertEqual(result['negative_passed'], 40)
        saved = json.loads((self.paths.operation_directory/EVIDENCE_NAME).read_text())
        self.assertEqual(saved['state'], 'passed')
        self.assertEqual(saved['project_coverage'], 'not_measured')
        self.assertEqual(len(saved['fixture_sha256']), 3)
        self.assertFalse(self.paths.project_report_root.joinpath('latest').exists())

    def test_zero_hits_not_pass(self):
        raw = self.raw(); raw['results'] = []
        result = evaluate(raw, self.root, self.positive, self.negative, VERSION)
        self.assertEqual(result['state'], 'failed')
        self.assertEqual(len(result['missed']), 48)

    def test_one_missing_hit_not_pass(self):
        raw = self.raw(); raw['results'].pop()
        self.assertEqual(evaluate(raw,self.root,self.positive,self.negative,VERSION)['state'],'failed')

    def test_negative_hit_and_unexpected_hit(self):
        raw = self.raw(); f,r,l = next(iter(self.negative))
        raw['results'] += [{'path':f,'check_id':r,'start':{'line':l}}, {'path':f,'check_id':r,'start':{'line':1}}]
        result = evaluate(raw,self.root,self.positive,self.negative,VERSION)
        self.assertEqual((result['state'],result['negative_matched'],len(result['unexpected'])),('failed',1,2))

    def test_missing_fixture_or_skipped_or_parse_warning(self):
        for change in ('missing','skipped','warning'):
            with self.subTest(change=change):
                raw=self.raw()
                if change=='missing': raw['paths']['scanned'].pop()
                elif change=='skipped': raw['paths']['skipped']=[{'path':'sentinel.py'}]
                else: raw['errors']=[{'type':'PartialParsing'}]
                result=evaluate(raw,self.root,self.positive,self.negative,VERSION)
                self.assertEqual(result['state'],'failed'); self.assertIsNone(result['negative_passed'])

    def test_invalid_native_schema_or_version(self):
        for raw in ({}, {'version':VERSION}, {**self.raw(),'version':'0.1.0'}, {**self.raw(),'paths':{'scanned':'sentinel.py'}}):
            with self.subTest(raw=raw), self.assertRaises(ValidationError):
                evaluate(raw,self.root,self.positive,self.negative,VERSION)

    def test_outside_scope_or_unknown_rule(self):
        for field,value in [('path','../sentinel.py'),('check_id','unknown.rule')]:
            raw=self.raw(); raw['results'][0][field]=value
            with self.assertRaises(ValidationError): evaluate(raw,self.root,self.positive,self.negative,VERSION)

    def test_absolute_paths(self):
        raw=self.raw(); raw['paths']['scanned']=[str(self.root/f) for f in FIXTURES]
        for row in raw['results']: row['path']=str(self.root/row['path'])
        self.assertEqual(evaluate(raw,self.root,self.positive,self.negative,VERSION)['state'],'passed')

    def test_missing_annotation_or_fixture(self):
        p=self.root/'security/tests/rule-fixtures/sentinel.tsx'
        p.write_text(p.read_text().replace('// ok: sentinel.frontend-dangerous-html','// removed'))
        with self.assertRaises(ValidationError): snapshot(self.paths)
        result=self.run_mocked(); self.assertEqual(result['state'],'blocked')
        self.runner._execute_scanner.assert_not_called()

    def test_unready_scanner_blocks_and_replaces_pass(self):
        self.assertEqual(self.run_mocked()['state'],'passed')
        with patch('sentinel.rule_validation._verified_runtime',side_effect=ValidationError('Not ready')):
            result=validate_rules(self.paths)
        self.assertEqual(result['state'],'blocked')
        self.assertEqual(json.loads((self.paths.operation_directory/EVIDENCE_NAME).read_text())['state'],'blocked')
        self.assertEqual(self.runner._execute_scanner.call_count,1)

    def test_nonzero_exit_cannot_pass(self):
        def nonzero(*args,**kwargs): self.simulate(*args,**kwargs); return 2
        self.runner._execute_scanner.side_effect=nonzero
        self.assertEqual(self.run_mocked()['state'],'failed')

    def test_timeout_and_cancellation(self):
        for exc,state in [(subprocess.TimeoutExpired('semgrep',30),'failed'),(KeyboardInterrupt(),'cancelled')]:
            self.runner._execute_scanner.side_effect=exc
            self.assertEqual(self.run_mocked()['state'],state)

    def test_changed_fixture_after_execution(self):
        def mutate(*args,**kwargs):
            self.simulate(*args,**kwargs)
            p=self.root/'security/tests/rule-fixtures/sentinel.py'
            p.write_text(p.read_text()+'\n# changed\n')
            return 0
        self.runner._execute_scanner.side_effect=mutate
        self.assertEqual(self.run_mocked()['state'],'failed')

    def test_existing_operation_lock_blocks(self):
        with operation_lock(self.paths):
            self.assertEqual(self.run_mocked()['state'],'blocked')
        self.runner._execute_scanner.assert_not_called()

    def test_cli_exit_and_json(self):
        self.assertEqual(parser_factory().parse_args(['rules','validate','--json']).rules_action,'validate')
        with patch('sentinel.rule_validation.validate_rules',return_value={'state':'failed'}), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(show_rule_validation(self.paths,as_json=True),2)
        self.assertEqual(json.loads(out.getvalue())['state'],'failed')

    def test_reused_runner_isolated_cwd_and_environment(self):
        from sentinel.services.versions import _load_runner
        runner = _load_runner(Paths(ROOT))
        out, err = self.root / "stdout", self.root / "stderr"
        code = runner._execute_scanner([sys.executable, "-c", "import os; print(os.getcwd()); print(os.environ['SENTINEL_TEST_MARKER'])"], out, err, 10, cwd=self.root, environment={"SENTINEL_TEST_MARKER": "isolated"})
        self.assertEqual(code, 0)
        self.assertEqual(out.read_text().splitlines(), [str(self.root.resolve()), "isolated"])

    def test_symlink_evidence_blocks(self):
        self.paths.operation_directory.mkdir(parents=True)
        outside=self.root/'untouched'; outside.write_text('untouched')
        (self.paths.operation_directory/EVIDENCE_NAME).symlink_to(outside)
        self.assertEqual(self.run_mocked()['state'],'blocked')
        self.assertEqual(outside.read_text(),'untouched')
        self.runner._execute_scanner.assert_not_called()

if __name__ == '__main__': unittest.main()
