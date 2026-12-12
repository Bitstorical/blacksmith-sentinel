"""File purpose: Standard execution contract and multi-batch integration regression.
Version/date: SENT-STD.3.9A / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from contextlib import ExitStack

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'security/scripts'))
import scanner_execution as contract
import security_runner as runner
from standalone_scope import Scope
from sentinel.scanners import SCANNERS


class PlanningTests(unittest.TestCase):
    def test_contracts_match_reviewed_registry(self):
        self.assertEqual(set(contract.CONTRACTS), set(SCANNERS))

    def test_large_source_inventory_partitions_without_loss(self):
        paths = ['/project/' + 'é' * 45 + str(i) + '.py' for i in range(10000)]
        prefix = ['/bin/semgrep', 'scan', '--no-git-ignore']
        plan = contract.plan('semgrep', prefix + paths, {}, standalone=True)
        self.assertGreater(len(plan.commands), 1)
        self.assertEqual([p for b in plan.commands for p in b[len(prefix):]], paths)
        self.assertEqual(plan.candidate_count, len(paths))
        self.assertTrue(all(sum(map(contract._cost, b)) <= contract.argument_budget({}) for b in plan.commands))

    def test_osv_retains_flags_and_type_prefixes(self):
        targets = ['--lockfile=requirements.txt:/project/a/requirements.lock', '--lockfile=/project/b/uv.lock']
        prefix, suffix = ['/bin/osv-scanner', 'scan', 'source'], ['--format=json', '--output-file', '/tmp/output.json']
        with patch.object(contract, 'argument_budget', return_value=max(sum(map(contract._cost,prefix+[t]+suffix)) for t in targets)):
            plan = contract.plan('osv', prefix+targets+suffix, {}, standalone=True)
        self.assertEqual(plan.commands, tuple(tuple(prefix+[t]+suffix) for t in targets))

    def test_gitleaks_and_zizmor_do_not_split_context(self):
        for name, argv in [('gitleaks',['gitleaks','dir','/project']), ('zizmor',['zizmor','--format=json-v1','/project/a.yml'])]:
            self.assertEqual(contract.plan(name, argv, {}, standalone=True).commands, (tuple(argv),))
            with patch.object(contract, 'argument_budget', return_value=1):
                with self.assertRaises(contract.ExecutionPlanError): contract.plan(name, argv, {}, standalone=True)

    def test_unfit_single_target_and_legacy_fail_explicitly(self):
        with patch.object(contract, 'argument_budget', return_value=100):
            for standalone in (False, True):
                with self.assertRaises(contract.ExecutionPlanError):
                    contract.plan('semgrep', ['semgrep','--no-git-ignore','/'+'a'*200], {}, standalone=standalone)

    def test_environment_and_utf8_count_against_budget(self):
        self.assertGreater(contract._cost('é'), contract._cost('a'))
        with patch.object(contract.os,'sysconf', return_value=40_000):
            self.assertLess(contract.argument_budget({'A':'x'*10000}), contract.argument_budget({}))

    def test_output_redirection_does_not_change_source_argument(self):
        args = ['semgrep','--output','/old','--no-git-ignore','/old']
        self.assertEqual(contract.output_command('semgrep',args,'/old','/new'), ['semgrep','--output','/new','--no-git-ignore','/old'])
        with self.assertRaises(contract.ExecutionPlanError): contract.output_command('semgrep',args,'/wrong','/new')

    def test_non_object_results_fail_instead_of_silent_clean(self):
        for name, payload in [('gitleaks',[None]), ('zizmor',[None]), ('osv',{'results':[None]}), ('osv',{'results':[{'packages':[None]}]}), ('osv',{'results':[{'packages':[{'vulnerabilities':[None]}]}]})]:
            with self.subTest(name=name, payload=payload), self.assertRaises(ValueError):
                runner._safe_report(name,payload)

    def test_real_child_process_preserves_literal_arguments(self):
        with tempfile.TemporaryDirectory() as d:
            out, err = Path(d)/'out', Path(d)/'err'
            token = 'file with spaces; $(not-a-shell).py'
            code = runner._execute_scanner([sys.executable,'-c','import sys; print(sys.argv[1])',token], out, err, 5)
            self.assertEqual(code,0)
            self.assertEqual(out.read_text().strip(),token)

    def test_real_child_timeout(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(subprocess.TimeoutExpired):
                runner._execute_scanner([sys.executable,'-c','import time; time.sleep(30)'],Path(d)/'out',Path(d)/'err',0.1)


class RunnerBatchTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack(); self.addCleanup(self.stack.close)
        tmp = self.stack.enter_context(tempfile.TemporaryDirectory())
        self.root = Path(tmp).resolve(); self.project = self.root/'project'; self.project.mkdir()
        self.reports = self.root/'reports'; self.scope = Scope(self.project, self.root/'install', self.reports)
        self.paths = []
        for i in range(4):
            p = self.project/('source_'+str(i)+'_'+'a'*100+'.py'); p.write_text('print(1)'); self.paths.append(p)
        self.output = self.reports/'semgrep/results.json'; self.output.parent.mkdir(parents=True)
        self.output.write_text('{"results": ["previous"]}')
        self.previous = self.output.read_bytes()
        self.config = {'binary':'semgrep','version':'1.0','version_argument':'--version','distribution':'pypi-locked','timeout_seconds':10}
        for p in [patch.multiple(runner, ROOT=self.root, REPORTS=self.reports, SCOPE=self.scope),
                  patch.object(runner,'verified_tool',return_value=self.config),
                  patch.object(runner,'_scanner_binary',return_value='/fixture/semgrep'),
                  patch.object(runner,'_verified_semgrep_install',return_value=True),
                  patch.object(runner,'_verified_native_install',return_value=True),
                  patch.object(runner,'_version_matches',return_value=True),
                  patch.object(runner,'_revision',return_value={'commit':None,'working_tree_dirty':None}),
                  patch.object(runner.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'1.0','')),
                  patch.object(runner,'semgrep_runtime_env',return_value={}),
                  patch.object(runner,'_scanner_env',return_value={})]: self.stack.enter_context(p)
        # Force single-target batches using the actual redirected argv. A fixed
        # byte limit depends on TMPDIR length, config paths and pointer width.
        # Keep the real planner and its byte accounting; only mock its budget.
        real_plan = contract.plan

        def single_target_plan(name, command, environment, *, standalone):
            if name == 'semgrep':
                split = command.index('--no-git-ignore') + 1
                fixed, targets = command[:split], command[split:]
            elif name == 'osv':
                targets = [arg for arg in command if arg.startswith('--lockfile=')]
                fixed = [arg for arg in command if not arg.startswith('--lockfile=')]
            else:
                self.fail('Unexpected scanner in batch fixture: ' + name)
            self.assertTrue(targets)
            fixed_cost = sum(map(contract._cost, fixed))
            costs = sorted(map(contract._cost, targets))
            budget = fixed_cost + costs[-1]
            if len(costs) > 1:
                self.assertGreater(fixed_cost + costs[0] + costs[1], budget,
                                   'Fixture must fit one target but not two')
            with patch.object(contract, 'argument_budget', return_value=budget):
                planned = real_plan(name, command, environment, standalone=standalone)
            self.assertEqual(len(planned.commands), len(targets))
            self.assertTrue(all(sum(map(contract._cost, batch)) <= budget
                                for batch in planned.commands))
            return planned

        self.stack.enter_context(patch.object(contract, 'plan', side_effect=single_target_plan))
        self.seen=[]; self.timeouts=[]

    def semgrep_fake(self, argv, stdout, stderr, timeout):
        paths = argv[argv.index('--no-git-ignore')+1:]
        self.seen.extend(paths); self.timeouts.append(timeout)
        raw = Path(argv[argv.index('--output')+1])
        raw.write_text(json.dumps({'results':[{'check_id':'example','path':p,'start':{'line':1},'extra':{'severity':'WARNING','message':'DO_NOT_RETAIN_RAW'}} for p in paths],'errors':[]}))
        return 0

    def test_native_coverage_published_only_after_all_batches(self):
        def fake(argv, stdout, stderr, timeout):
            targets = argv[argv.index('--no-git-ignore')+1:]
            raw = Path(argv[argv.index('--output')+1])
            raw.write_text(json.dumps({'results': [], 'errors': [], 'paths': {'scanned': targets, 'skipped': []}}))
            return 0
        with patch.object(runner, '_execute_scanner', side_effect=fake):
            row = runner._run_one({}, 'semgrep')
        self.assertEqual(row['state'], 'completed', row)
        evidence = row['execution']['source_coverage']
        self.assertEqual(evidence['state_counts']['native_target_reported'], 4)
        self.assertEqual(evidence['submitted_explicit'], 4)
        self.assertEqual(evidence['actual_analysis_coverage'], 'not_established')
        self.assertEqual(evidence['accepted_batches'], row['execution']['batches_completed'])
        self.assertEqual(evidence['inventory']['records'],4)
        self.assertTrue((self.output.parent/evidence['inventory']['file']).is_file())

    def test_native_coverage_outside_batch_preserves_previous_evidence(self):
        def fake(argv, stdout, stderr, timeout):
            raw = Path(argv[argv.index('--output')+1])
            raw.write_text(json.dumps({'results': [], 'errors': [], 'paths': {'scanned': [str(self.paths[-1])], 'skipped': []}}))
            return 0
        with patch.object(runner, '_execute_scanner', side_effect=fake):
            row = runner._run_one({}, 'semgrep')
        self.assertEqual(row['state'], 'scanner_error', row)
        self.assertEqual(self.output.read_bytes(), self.previous)
        self.assertNotIn('source_coverage', row['execution'])

    def test_multi_batch_publishes_all_redacted_findings_and_metadata(self):
        with patch.object(runner,'_execute_scanner',side_effect=self.semgrep_fake):
            row = runner._run_one({},'semgrep')
        self.assertEqual(row['state'],'completed_with_findings',row)
        self.assertEqual(self.seen,list(map(str,self.paths)))
        self.assertEqual(row['finding_count'],4)
        meta=row['execution']; self.assertGreater(meta['batches_planned'],1)
        self.assertEqual(meta['batches_planned'],meta['batches_completed'])
        self.assertEqual(meta['candidate_count'],4)
        self.assertEqual(meta['coverage'],'not_measured')
        self.assertEqual(len(meta['batch_exit_codes']),meta['batches_completed'])
        self.assertTrue(row['input_fingerprint'])
        self.assertTrue(all(a>=b for a,b in zip(self.timeouts,self.timeouts[1:])))
        self.assertNotIn('DO_NOT_RETAIN_RAW',self.output.read_text())

    def test_batch_details_and_exact_duplicate_normalization(self):
        def duplicate(argv,*args):
            code=self.semgrep_fake(argv,*args)
            raw=Path(argv[argv.index('--output')+1]); data=json.loads(raw.read_text())
            data['results'] += data['results'][:1]; raw.write_text(json.dumps(data)); return code
        with patch.object(runner,'_execute_scanner',side_effect=duplicate): row=runner._run_one({},'semgrep')
        self.assertEqual(row['state'],'completed_with_findings',row)
        meta=row['execution']; self.assertEqual(row['finding_count'],4)
        self.assertEqual(meta['duplicate_records_removed'],meta['batches_completed'])
        self.assertNotIn('failed_batch',meta)
        self.assertTrue(all(x['state']=='accepted' for x in meta['batch_details']))

    def test_cancelled_later_batch_preserves_previous(self):
        def cancel(argv,*args):
            if self.seen: raise KeyboardInterrupt()
            return self.semgrep_fake(argv,*args)
        with patch.object(runner,'_execute_scanner',side_effect=cancel): row=runner._run_one({},'semgrep')
        self.assertEqual(row['state'],'cancelled',row)
        self.assertEqual(row['execution']['batch_details'][-1]['state'],'cancelled')
        self.assertEqual(row['execution']['failed_batch'],2)
        self.assertEqual(self.output.read_bytes(),self.previous)

    def test_late_failure_preserves_previous_and_does_not_reuse_raw(self):
        def fail(argv,*args):
            if self.seen: return 0  # deliberately produces no report
            return self.semgrep_fake(argv,*args)
        with patch.object(runner,'_execute_scanner',side_effect=fail): row=runner._run_one({},'semgrep')
        self.assertEqual(row['state'],'scanner_error',row)
        self.assertEqual(row['execution']['batches_completed'],1)
        self.assertEqual(self.output.read_bytes(),self.previous)
        self.assertIsNone(row['report'])

    def test_late_native_error_retains_safe_diagnostics_but_still_fails(self):
        def fail(argv, *args):
            previous = bool(self.seen)
            rc = self.semgrep_fake(argv, *args)
            if previous:
                raw = Path(argv[argv.index('--output')+1])
                data = json.loads(raw.read_text())
                data['errors'] = [
                    {'type': ['Syntax error', 'DO_NOT_RETAIN_RAW'], 'level': 'warn',
                     'code': 3, 'path': argv[-1], 'start': {'line': 7},
                     'message': 'DO_NOT_RETAIN_RAW', 'spans': [{'start': {'line': 8}, 'source': 'DO_NOT_RETAIN_RAW'}]},
                    {'type': 'DO_NOT_RETAIN_RAW', 'level': 'DO_NOT_RETAIN_RAW',
                     'code': 'DO_NOT_RETAIN_RAW', 'path': '/outside/DO_NOT_RETAIN_RAW.py'},
                ]
                raw.write_text(json.dumps(data))
            return rc
        with patch.object(runner, '_execute_scanner', side_effect=fail):
            row = runner._run_one({}, 'semgrep')
        self.assertEqual(row['state'], 'scanner_error')
        self.assertIsNone(row['report'])
        self.assertEqual(self.output.read_bytes(), self.previous)
        meta = row['execution']
        self.assertEqual(meta['failed_batch'], 2)
        self.assertEqual(meta['batches_completed'], 1)
        self.assertEqual(meta['batch_exit_codes'], [0, 0])
        self.assertEqual(meta['native_error_count'], 2)
        self.assertEqual(meta['native_errors'][0]['type'], 'unrecognized')
        self.assertIsNone(meta['native_errors'][0]['path'])
        self.assertEqual(meta['native_errors'][1], {'type': 'Syntax error', 'level': 'warn',
                         'code': 3, 'path': Path(self.seen[-1]).name, 'lines': [7, 8]})
        self.assertNotIn('DO_NOT_RETAIN_RAW', json.dumps(row))

    def test_diagnostic_cap_prioritizes_rejected_errors(self):
        errors = [{'type': 'PartialParsing', 'level': 'warn', 'code': 3}] * 40
        errors += [{'type': 'Timeout', 'level': 'warn', 'code': 2}]
        meta = runner._semgrep_failure_metadata({'errors': errors}, (), self.project)
        self.assertEqual(meta['native_error_count'], 41)
        self.assertEqual(len(meta['native_errors']), 32)
        self.assertTrue(meta['native_errors_truncated'])
        self.assertEqual(meta['native_errors'][0]['type'], 'Timeout')

    def test_scoped_syntax_warning_continues_all_batches_and_retains_findings(self):
        def warn(argv, *args):
            rc = self.semgrep_fake(argv, *args)
            if len(self.timeouts) == 2:
                raw = Path(argv[argv.index('--output')+1])
                data = json.loads(raw.read_text())
                data['errors'] = [{'type': 'Syntax error', 'level': 'warn', 'code': 3,
                                   'path': Path(argv[-1]).name, 'message': 'DO_NOT_RETAIN_RAW'}]
                raw.write_text(json.dumps(data))
            return rc
        with patch.object(runner, '_execute_scanner', side_effect=warn):
            row = runner._run_one({}, 'semgrep')
        self.assertEqual(row['state'], 'completed_partial_with_findings', row)
        self.assertEqual(row['execution']['batches_completed'], row['execution']['batches_planned'])
        self.assertGreaterEqual(row['execution']['batches_planned'], 3)
        self.assertEqual(self.seen, list(map(str, self.paths)))
        self.assertEqual(row['finding_count'], 4)
        self.assertEqual(row['warning_count'], 1)
        self.assertTrue(row['input_fingerprint'])
        safe = json.loads(self.output.read_text())
        self.assertEqual(safe['analysis_warnings'], [{'type': 'Syntax error', 'level': 'warn', 'code': 3,
                         'path': self.paths[1].name, 'lines': []}])
        self.assertNotIn('DO_NOT_RETAIN_RAW', self.output.read_text())
        from security_report import parse_semgrep
        self.assertEqual(len(parse_semgrep(safe)), 4)

    def test_syntax_warning_and_current_report_end_to_end(self):
        import security_report as reporter
        def warn(argv, *args):
            rc = self.semgrep_fake(argv, *args)
            if len(self.timeouts) == 1:
                raw = Path(argv[argv.index('--output')+1])
                data = json.loads(raw.read_text())
                data['errors'] = [{'type': 'Syntax error', 'level': 'warn', 'code': 3, 'path': argv[-1]}]
                raw.write_text(json.dumps(data))
            return rc
        with patch.object(runner, 'load_manifest', return_value={}), patch.object(runner, '_execute_scanner', side_effect=warn):
            self.assertEqual(runner.run('semgrep'), 2)
        exceptions = self.root / 'exceptions.json'
        exceptions.write_text('{"schema":"SEC-3.0-exceptions-v1","exceptions":[]}')
        with patch.object(reporter, '_load_statuses', return_value=[]), patch.object(reporter, '_current_fingerprint', side_effect=runner.input_fingerprint):
            summary = reporter.generate_report(self.reports, exceptions, project_root=self.project, applicability=self.scope.applicability())
        self.assertEqual(summary['coverage'], 'incomplete')
        self.assertEqual(summary['inputs']['semgrep'], 'partial')
        self.assertEqual(summary['analysis_warnings'][0]['type'], 'Syntax error')
        self.assertTrue(summary['analysis_warnings'][0]['scan_current'])
        self.assertEqual(summary['finding_counts']['potential_weakness'], 4)
        self.assertEqual(summary['finding_counts']['missing_coverage'], 1)
        self.assertFalse(summary['check_states']['semgrep']['coverage_complete'])
        self.assertIn('Syntax error', (self.reports / 'security-summary.md').read_text())

    def test_scoped_finding_outside_batch_rejected_even_with_recoverable_warning(self):
        batch = ('semgrep', '--no-git-ignore', str(self.paths[0]))
        with self.assertRaises(runner.SemgrepAnalysisError):
            runner._safe_report('semgrep', {'results': [{'check_id': 'example', 'path': str(self.paths[1]),
                'start': {'line': 1}, 'extra': {'severity': 'WARNING'}}], 'errors': [{'type': 'Syntax error',
                'level': 'warn', 'code': 3, 'path': str(self.paths[0])}]}, batch=batch)

    def test_syntax_warning_with_no_findings_is_partial(self):
        def warn(argv, *args):
            raw = Path(argv[argv.index('--output')+1])
            raw.write_text(json.dumps({'results': [], 'errors': [{'type': ['Syntax error'],
                'level': 'warn', 'code': 3, 'path': argv[-1], 'start': {'line': 5}}]}))
            return 0
        with patch.object(runner, '_execute_scanner', side_effect=warn):
            row = runner._run_one({}, 'semgrep')
        self.assertEqual(row['state'], 'completed_partial', row)
        self.assertEqual(row['finding_count'], 0)
        self.assertEqual(row['warning_count'], row['execution']['batches_planned'])

    def test_syntax_warning_requires_exact_authorized_batch_and_metadata(self):
        batch = ('semgrep', '--no-git-ignore', str(self.paths[0]))
        good = {'type': 'Syntax error', 'level': 'warn', 'code': 3, 'path': str(self.paths[0])}
        for override in ({'path': str(self.paths[1])}, {'path': '/outside/example.py'},
                         {'path': '../example.py'}, {'path': '.'}, {'path': 'a\t.py'},
                         {'path': None}, {'level': 'error'}, {'code': 3.0}, {'code': 2},
                         {'type': 'Timeout'}, {'type': 'Lexical error'}, {'type': 'UnknownFutureError'},
                         {'spans': [{'start': {'line': 0}}]}, {'start': {'line': True}},
                         {'spans': 'invalid'}):
            with self.subTest(override=override), self.assertRaises(runner.SemgrepAnalysisError):
                runner._safe_report('semgrep', {'results': [], 'errors': [good | override]}, batch=batch)
        with self.assertRaises(runner.SemgrepAnalysisError):
            runner._safe_report('semgrep', {'results': [], 'errors': [good]})

    def test_later_fatal_error_after_recoverable_warning_preserves_old_evidence(self):
        def warn_then_fail(argv, *args):
            rc = self.semgrep_fake(argv, *args)
            raw = Path(argv[argv.index('--output')+1])
            data = json.loads(raw.read_text())
            data['errors'] = [{'type': 'Syntax error' if len(self.timeouts) == 1 else 'Timeout',
                               'level': 'warn', 'code': 3, 'path': argv[-1]}]
            raw.write_text(json.dumps(data))
            return rc
        with patch.object(runner, '_execute_scanner', side_effect=warn_then_fail):
            row = runner._run_one({}, 'semgrep')
        self.assertEqual(row['state'], 'scanner_error', row)
        self.assertEqual(row['execution']['batches_completed'], 1)
        self.assertIsNone(row['report'])
        self.assertEqual(self.output.read_bytes(), self.previous)

    def test_late_invalid_json_preserves_previous(self):
        def fail(argv,*args):
            if self.seen:
                Path(argv[argv.index('--output')+1]).write_text('{invalid')
                return 0
            return self.semgrep_fake(argv,*args)
        with patch.object(runner,'_execute_scanner',side_effect=fail): row=runner._run_one({},'semgrep')
        self.assertEqual(row['state'],'scanner_error',row)
        self.assertEqual(self.output.read_bytes(),self.previous)

    def test_late_timeout_preserves_previous_and_progress(self):
        def fail(argv,*args):
            if self.seen: raise subprocess.TimeoutExpired('synthetic',1)
            return self.semgrep_fake(argv,*args)
        with patch.object(runner,'_execute_scanner',side_effect=fail): row=runner._run_one({},'semgrep')
        self.assertEqual(row['state'],'timeout',row)
        self.assertEqual(row['execution']['batches_completed'],1)
        self.assertEqual(self.output.read_bytes(),self.previous)

    def test_changed_input_is_not_current_evidence(self):
        def mutate(argv,*args):
            result=self.semgrep_fake(argv,*args)
            self.paths[0].write_text('changed')
            return result
        with patch.object(runner,'_execute_scanner',side_effect=mutate): row=runner._run_one({},'semgrep')
        self.assertIsNone(row['input_fingerprint'])
        self.assertEqual(row['fingerprint_issue'],'inputs_changed_during_scan')
        self.assertEqual(row['state'],'scanner_error')
        self.assertEqual(self.output.read_bytes(),self.previous)

    def test_absolute_partial_warning_inside_scope_is_retained(self):
        def warn(argv,*args):
            rc=self.semgrep_fake(argv,*args)
            raw=Path(argv[argv.index('--output')+1]); data=json.loads(raw.read_text())
            data['errors']=[{'type':'PartialParsing','level':'warn','code':3,'path':argv[-1],'spans':[]}]
            raw.write_text(json.dumps(data)); return rc
        with patch.object(runner,'_execute_scanner',side_effect=warn): row=runner._run_one({},'semgrep')
        self.assertEqual(row['state'],'completed_partial_with_findings',row)
        self.assertGreater(row['warning_count'],0)
        self.assertFalse(Path(json.loads(self.output.read_text())['analysis_warnings'][0]['path']).is_absolute())
        with self.assertRaises(runner.SemgrepAnalysisError): runner._safe_report('semgrep',{'results':[],'errors':[{'type':'PartialParsing','level':'warn','code':3,'path':'/outside/file.py','spans':[]}]})

    def test_integrity_failure_never_launches(self):
        with patch.object(runner,'_verified_semgrep_install',return_value=False), patch.object(runner,'_execute_scanner') as execute:
            row=runner._run_one({},'semgrep')
        self.assertEqual(row['state'],'configuration_error'); execute.assert_not_called()

    def test_osv_multi_batch_preserves_findings_exit_and_lockfiles(self):
        self.config.update(binary='osv-scanner',distribution='release-archive')
        manifests=[]
        for i in range(4):
            p=self.project/('nested_'+str(i)+'_'+'b'*100)/'requirements.txt'; p.parent.mkdir(); p.write_text('example==1.0'); manifests.append(p)
        seen=[]
        def fake(argv,*args):
            targets=[x.split('=',1)[1] for x in argv if x.startswith('--lockfile=')]; seen.extend(targets)
            groups=[{'source':{'path':p},'packages':[{'package':{'name':'example','version':'1.0'},'vulnerabilities':[{'id':'TEST-1'}]}]} for p in targets]
            Path(argv[argv.index('--output-file')+1]).write_text(json.dumps({'results':groups})); return 1
        with patch.object(runner,'_execute_scanner',side_effect=fake): row=runner._run_one({},'osv')
        self.assertEqual(row['state'],'completed_with_findings',row)
        self.assertGreater(row['execution']['batches_planned'],1)
        self.assertEqual(row['exit_code'],1); self.assertEqual(row['finding_count'],4); self.assertEqual(seen,list(map(str,manifests)))

    def test_combined_raw_output_limit_preserves_previous(self):
        with patch.object(runner,'MAX_OUTPUT_BYTES',500), patch.object(runner,'_execute_scanner',side_effect=self.semgrep_fake):
            row=runner._run_one({},'semgrep')
        self.assertEqual(row['state'],'scanner_error',row)
        self.assertIn('size limit',row['message'])
        self.assertEqual(self.output.read_bytes(),self.previous)

    def test_unverified_fingerprint_is_not_successful_mode_exit(self):
        with patch.object(runner,'load_manifest',return_value={}), patch.object(runner,'_run_one',return_value={'tool':'semgrep','state':'completed','exit_code':0,'report':None,'input_fingerprint':None}), patch.object(runner,'_merge_check_status'):
            self.assertEqual(runner.run('semgrep'),2)

    def test_pre_execution_inventory_change_blocks(self):
        original=runner._fingerprint_with_reason
        def change(*args,**kwargs):
            result=original(*args,**kwargs); (self.project/'added.py').write_text('print(2)'); return result
        with patch.object(runner,'_fingerprint_with_reason',side_effect=change), patch.object(runner,'_execute_scanner') as execute:
            row=runner._run_one({},'semgrep')
        self.assertEqual(row['state'],'configuration_error'); execute.assert_not_called()


if __name__=='__main__': unittest.main()
