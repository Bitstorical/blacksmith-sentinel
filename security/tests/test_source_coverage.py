"""File purpose: Native-shaped coverage evidence and report regression tests.
Version/date: SENT-STD.3.9A.1 / 2026-12-12
Company: Black < Smith Labs
Owner: Habip.D
"""
from __future__ import annotations
import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from coverage_evidence import CoverageCollector, CoverageError, current_evidence, has_known_gap
from standalone_scope import Scope, osv_lockfile_argument
import security_runner as runner
import security_report as report

ROOT = Path(__file__).resolve().parents[2]


class CoverageTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.project = Path(temporary.name).resolve()/'project'; self.project.mkdir()
        self.reports = self.project.parent/'reports'
        self.scope = Scope(self.project, ROOT, self.reports)

    def put(self, relative, content='print(1)\n'):
        p = self.project/relative; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(content); return p

    def batch(self, scanner, *paths):
        with patch.multiple(runner, SCOPE=self.scope, REPORTS=self.reports):
            return tuple(runner._COMMANDS[scanner](paths, self.reports/'result.json', historical=False)[0])

    def test_semgrep_distinguishes_clean_reported_partial_skipped_unknown(self):
        a,b,c,d,e = [self.put(name+'.py') for name in 'abcde']
        self.put('playwright-report/generated.js'); self.put('node_modules/ignored.js')
        collector = CoverageCollector('semgrep', self.scope)
        collector.accept(self.batch('semgrep', a,b), {'results':[], 'paths':{'scanned':[str(a), str(b)],'skipped':[]}, 'errors':[{'path':str(b)}]})
        collector.accept(self.batch('semgrep', c,d,e), {'results':[{'path':str(e)}], 'paths':{'scanned':[], 'skipped':[{'path':str(c), 'reason':'exceeded_size_limit', 'details':'DO_NOT_RETAIN'}]}, 'errors':[]})
        data = collector.finish(); cts = data['state_counts']
        self.assertEqual(cts, {'native_target_reported':1,'native_package_source_reported':0,'finding_evidence_only':1,'partial':1,'native_skipped':1,'unknown':1})
        self.assertEqual((data['selected'],data['submitted_explicit'],data['discovered_not_selected'],data['excluded_entries_or_subtrees']), (5,5,1,1))
        self.assertEqual(data['native_target_reported_count'],2)
        self.assertEqual(data['actual_analysis_coverage'],'not_established')
        self.assertNotIn('DO_NOT_RETAIN',json.dumps(data))

    def test_missing_native_paths_never_infers_clean_coverage(self):
        a,b=self.put('a.py'),self.put('b.py'); c=CoverageCollector('semgrep', self.scope)
        c.accept(self.batch('semgrep', a,b), {'results':[{'path':'a.py'}]})
        result=c.finish(); self.assertEqual(result['state_counts']['unknown'],1)
        self.assertEqual(result['state_counts']['finding_evidence_only'],1)
        self.assertEqual(result['evidence_kind'],'finding_locations_only')

    def test_outside_batch_scanned_evidence_rejected(self):
        a,b=self.put('a.py'),self.put('b.py')
        for path in (str(b), '../outside.py', '/outside.py', '\ninvalid.py'):
            c=CoverageCollector('semgrep',self.scope)
            with self.assertRaises(CoverageError): c.accept(self.batch('semgrep',a),{'results':[], 'paths':{'scanned':[path]}})

    def test_skips_outside_batch_not_attributed_and_skip_with_target_partial(self):
        a,b=self.put('a.py'),self.put('b.py'); c=CoverageCollector('semgrep',self.scope)
        c.accept(self.batch('semgrep',a),{'results':[], 'paths':{'scanned':['a.py'], 'skipped':[{'path':'a.py','reason':'wrong_language'}, {'path':'b.py','reason':'untrusted string'}]}})
        c.accept(self.batch('semgrep',b),{'results':[], 'paths':{'scanned':['b.py'],'skipped':[]}})
        result=c.finish(); self.assertEqual(result['state_counts']['partial'],1)
        self.assertEqual(result['diagnostics']['unattributed_native_skip_records'],1)
        self.assertNotIn('untrusted string',json.dumps(result))

    def test_missing_batch_or_duplicate_batch_rejected(self):
        a,b=self.put('a.py'),self.put('b.py'); c=CoverageCollector('semgrep',self.scope)
        batch=self.batch('semgrep',a); native={'results':[], 'paths':{'scanned':['a.py']}}
        c.accept(batch,native)
        with self.assertRaises(CoverageError): c.finish()
        with self.assertRaises(CoverageError): c.accept(batch,native)

    def test_gitleaks_directory_submission_and_only_finding_evidence(self):
        a,b=self.put('.env','fixture'),self.put('clean.txt','clean')
        c=CoverageCollector('gitleaks',self.scope); c.accept(self.batch('gitleaks',a,b),[{'File':str(a), 'Secret':'DO_NOT_RETAIN'}]); result=c.finish()
        self.assertIsNone(result['submitted_explicit']); self.assertEqual(result['directory_scope_candidates'],2)
        self.assertEqual(result['state_counts']['finding_evidence_only'],1); self.assertEqual(result['state_counts']['unknown'],1)
        self.assertNotIn('DO_NOT_RETAIN',json.dumps(result))

    def test_osv_native_package_counts_and_missing_manifest(self):
        a,b=self.put('requirements.txt','sample==1'),self.put('requirements-dev.txt','sample==1')
        c=CoverageCollector('osv',self.scope); pkg={'package':{'name':'sample','version':'1','ecosystem':'PyPI'}, 'vulnerabilities':[]}
        batch=self.batch('osv',a,b); self.assertIn('--all-packages',batch)
        c.accept(batch,{'results':[{'source':{'path':str(a)}, 'packages':[pkg,pkg,{'package':{'name':'unknown'}}]}]})
        result=c.finish(); self.assertEqual(result['state_counts']['native_package_source_reported'],1); self.assertEqual(result['state_counts']['unknown'],1)
        self.assertEqual(result['native_packages_reported'],1); self.assertEqual(result['unresolved_package_records'],1)
        self.assertEqual(result['package_coverage'],'not_measured')

    def test_zizmor_clean_workflow_is_unknown_and_local_finding_attributed(self):
        a,b=[self.put('.github/workflows/'+name+'.yml','name: fixture') for name in 'ab']
        c=CoverageCollector('zizmor',self.scope)
        c.accept(self.batch('zizmor',a,b),[{'locations':[{'symbolic':{'key':{'Local':{'verbatim_path':str(a)}}}}]}])
        data=c.finish(); self.assertEqual(data['state_counts']['finding_evidence_only'],1); self.assertEqual(data['state_counts']['unknown'],1)

    def test_detail_cap_does_not_change_counts(self):
        a,b=self.put('a.py'),self.put('b.py'); c=CoverageCollector('semgrep',self.scope)
        c.accept(self.batch('semgrep',a,b),{'results':[], 'paths':{'scanned':['a.py','b.py']}})
        with patch('coverage_evidence.MAX_DETAILS',1): result=c.finish()
        self.assertTrue(result['details_truncated']); self.assertEqual(len(result['details']),1); self.assertEqual(result['state_counts']['native_target_reported'],2)

    def test_coverage_summary_requires_fresh_complete_consistent_metadata(self):
        a=self.put('a.py'); c=CoverageCollector('semgrep',self.scope)
        c.accept(self.batch('semgrep',a),{'results':[], 'paths':{'scanned':['a.py']}})
        meta={'candidate_count':1,'batches_planned':1,'batches_completed':1,'source_coverage':c.finish()}
        self.assertIsNone(current_evidence(meta,'semgrep',current=False)); self.assertIsNone(current_evidence(meta,'osv',current=True))
        self.assertNotIn('details',current_evidence(meta,'semgrep',current=True))
        bad=copy.deepcopy(meta); bad['source_coverage']['state_counts']['unknown']=1
        self.assertIsNone(current_evidence(bad,'semgrep',current=True))
        bad=copy.deepcopy(meta); bad['batches_completed']=0
        self.assertIsNone(current_evidence(bad,'semgrep',current=True))

    def test_consolidated_summary_excludes_stale_native_evidence(self):
        a=self.put('a.py'); c=CoverageCollector('semgrep',self.scope)
        c.accept(self.batch('semgrep',a),{'results':[], 'paths':{'scanned':['a.py']}})
        self.reports.mkdir(); (self.reports/'semgrep').mkdir(); saved=self.reports/'semgrep/results.json'; saved.write_text('{"results": [], "analysis_warnings": []}')
        meta={'state':'completed','input_fingerprint':'test-fingerprint','report_sha256':hashlib.sha256(saved.read_bytes()).hexdigest(),'execution':{'candidate_count':1,'batches_planned':1,'batches_completed':1,'source_coverage':c.finish()}}
        (self.reports/'check-status.json').write_text(json.dumps({'schema':'SEC-3.2-check-status-v1','checks':{'semgrep':meta}}))
        for name,schema,key in [('exceptions.json','SEC-3.0-exceptions-v1','exceptions'),('statuses.json','SEC-3.0-finding-status-v1','statuses')]:
            (self.reports/name).write_text(json.dumps({'schema':schema,key:[]}))
        kwargs=dict(project_root=self.project, applicability=self.scope.applicability(),exception_path=self.reports/'exceptions.json',status_path=self.reports/'statuses.json')
        with patch.object(report,'_current_fingerprint',return_value='test-fingerprint'):
            summary=report.generate_report(self.reports,**kwargs)
        self.assertEqual(summary['actual_source_coverage'],'limited_native_evidence')
        self.assertEqual(summary['check_states']['semgrep']['source_coverage']['native_target_reported_count'],1)
        with patch.object(report,'_current_fingerprint',return_value='changed'):
            summary=report.generate_report(self.reports,**kwargs)
        self.assertEqual(summary['actual_source_coverage'],'not_measured'); self.assertNotIn('source_coverage',summary['check_states']['semgrep'])


    def test_literal_dependencies_include_and_unresolved_identity_diagnostics(self):
        a=self.put('requirements.txt','Demo_Pkg==1.2\nother>=2\ncondition==1; python_version > "3"\n')
        b=self.put('requirements-ci.txt','-r requirements.txt\n--constraint=../outside.txt\n')
        c=CoverageCollector('osv', self.scope)
        native={'results':[{'source':{'path':str(a)}, 'packages':[
            {'package':{'ecosystem':'PyPI','name':'demo-pkg','version':'1.2'}},
            {'package':{'ecosystem':'PyPI','name':'other','version':''}},
            {'package':{'ecosystem':'PyPI','name':None,'version':'2'}},
            {'package':{'name':'x','version':'2'}},
            {'package':{'ecosystem':'PyPI','name':'x','version':3}}]}]}
        c.accept(self.batch('osv',a,b),native)
        result=c.finish(); dep=result['dependency_reconciliation']; details={r['path']:r for r in result['details']}
        self.assertEqual((dep['expected_literal_identities'],dep['matched_literal_identities']), (1,1))
        self.assertEqual(dep['unresolved_reasons'], {'missing_version':1,'missing_name':1,'missing_ecosystem':1,'invalid_identity':1})
        self.assertEqual(details[b.name]['dependency_inventory_state'],'include_only')
        self.assertEqual(details[b.name]['state'],'unknown')
        self.assertEqual(details[b.name]['declaration_kinds'],{'include':2,'include_selected_target':1,'include_unverified_target':1})
        self.assertNotIn('outside.txt',json.dumps(result)); self.assertNotIn('demo-pkg',json.dumps(result))
        self.assertTrue(has_known_gap(result))

    def test_expected_literal_npm_inventory_omits_links_aliases_optional(self):
        a=self.put('package-lock.json',json.dumps({'lockfileVersion':3,'packages':{
            '':{'name':'fixture'},'node_modules/sample':{'version':'1.2.3'},
            'node_modules/@scope/other':{'version':'2.0.0'},
            'node_modules/alias':{'name':'actual','version':'1.0.0'},
            'node_modules/local':{'link':True,'version':'1.0.0'},
            'node_modules/optional':{'optional':True,'version':'1.0.0'}}}))
        c=CoverageCollector('osv',self.scope)
        c.accept(self.batch('osv',a),{'results':[{'source':{'path':str(a)}, 'packages':[
            {'package':{'ecosystem':'npm','name':'sample','version':'1.2.3'}}]}]})
        result=c.finish(); dep=result['dependency_reconciliation']
        self.assertEqual((dep['expected_literal_identities'],dep['matched_literal_identities']), (2,1))
        self.assertEqual(dep['declaration_kinds'],{'npm_resolved_entry':2,'npm_unresolved_entry':3})
        self.assertTrue(has_known_gap(result))

    def test_manifest_inspection_limit_preserves_native_evidence(self):
        a=self.put('requirements.txt','sample==1\n')
        with patch('coverage_evidence.MAX_DECLARATION_BYTES_TOTAL',1): c=CoverageCollector('osv',self.scope)
        c.accept(self.batch('osv',a),{'results':[{'source':{'path':str(a)},'packages':[]} ]})
        result=c.finish(); self.assertEqual(result['dependency_reconciliation']['manifest_states'],{'manifest_limit':1})
        self.assertTrue(has_known_gap(result)); self.assertEqual(result['state_counts']['native_package_source_reported'],1)

    def test_workflow_completion_requires_reviewed_version_and_clean_log(self):
        a=self.put('.github/workflows/clean.yml','name: fixture')
        b=self.put('.github/workflows/other.yml','name: fixture')
        log=f' INFO zizmor: 🌈 zizmor v1.32.0\n INFO audit: zizmor: 🌈 completed {a}\n'
        c=CoverageCollector('zizmor',self.scope)
        c.accept(self.batch('zizmor',a,b),[],stderr=log,version='1.32.0')
        result=c.finish(); self.assertEqual(result['evidence_kind'],'native_workflow_completion')
        self.assertEqual(result['state_counts']['native_target_reported'],1)
        self.assertEqual(result['state_counts']['unknown'],1); self.assertTrue(has_known_gap(result))
        for text,version in ((log,'1.33.0'),(log+'WARN arbitrary SOURCE_DO_NOT_RETAIN\n','1.32.0'),(f'INFO audit: zizmor: 🌈 completed {a}\n','1.32.0')):
            c=CoverageCollector('zizmor',self.scope); c.accept(self.batch('zizmor',a,b),[],stderr=text,version=version)
            result=c.finish(); self.assertEqual(result['state_counts']['unknown'],2)
            self.assertNotIn('SOURCE_DO_NOT_RETAIN',json.dumps(result))

    def test_inventory_independent_of_inline_cap_and_verified_on_read(self):
        a,b=self.put('a.py'),self.put('b.py')
        c=CoverageCollector('semgrep',self.scope)
        c.accept(self.batch('semgrep',a,b),{'results':[],'paths':{'scanned':['a.py','b.py'],'skipped':[]}})
        self.reports.mkdir()
        with patch('coverage_evidence.MAX_DETAILS',1): result=c.finish(self.reports)
        inv=result['inventory']; path=self.reports/inv['file']
        self.assertEqual(len(result['details']),1); self.assertEqual(inv['records'],2)
        self.assertFalse(inv['truncated']); self.assertEqual(path.stat().st_mode & 0o777,0o600)
        self.assertEqual(len(path.read_text().splitlines()),2)
        meta={'candidate_count':2,'batches_planned':1,'batches_completed':1,'source_coverage':result}
        summary=current_evidence(meta,'semgrep',current=True,inventory_directory=self.reports)
        self.assertEqual(summary['inventory_state'],'complete'); self.assertTrue(summary['native_evidence_complete'])
        path.write_text('corrupt\n')
        summary=current_evidence(meta,'semgrep',current=True,inventory_directory=self.reports)
        self.assertEqual(summary['inventory_state'],'unavailable'); self.assertFalse(summary['native_evidence_complete'])
        self.assertTrue(has_known_gap(summary))

    def test_inventory_bounded_and_symlink_refused(self):
        a=self.put('a.py'); c=CoverageCollector('semgrep',self.scope)
        c.accept(self.batch('semgrep',a),{'results':[],'paths':{'scanned':['a.py'],'skipped':[]}})
        self.reports.mkdir()
        with patch('coverage_evidence.MAX_INVENTORY_BYTES',1):
            result=c.finish(self.reports)
            self.assertTrue(result['inventory']['truncated']); self.assertEqual(result['inventory']['records'],0)
        result=c.finish(self.reports); path=self.reports/result['inventory']['file']
        other=self.reports/'other.jsonl'; path.rename(other); path.symlink_to(other)
        with self.assertRaises(CoverageError): c.finish(self.reports)
        meta={'candidate_count':1,'batches_planned':1,'batches_completed':1,'source_coverage':result}
        self.assertEqual(current_evidence(meta,'semgrep',current=True,inventory_directory=self.reports)['inventory_state'],'unavailable')
        self.assertFalse(any(p.name.startswith('.coverage-') for p in self.reports.iterdir()))

    def test_gitleaks_never_enables_trace_and_unknown_is_gap(self):
        a=self.put('clean.txt','clean')
        c=CoverageCollector('gitleaks',self.scope); batch=self.batch('gitleaks',a)
        self.assertNotIn('trace',batch); self.assertNotIn('--verbose',batch)
        c.accept(batch,[]); result=c.finish()
        self.assertTrue(has_known_gap(result)); self.assertEqual(result['state_counts']['unknown'],1)

    def test_archive_retains_only_referenced_inventory(self):
        from sentinel.services.engine import SecurityService
        from types import SimpleNamespace
        self.reports.mkdir(); scanner=self.reports/'semgrep'; scanner.mkdir()
        a=self.put('a.py'); c=CoverageCollector('semgrep',self.scope)
        c.accept(self.batch('semgrep',a),{'results':[],'paths':{'scanned':['a.py'],'skipped':[]}})
        cov=c.finish(scanner); name=cov['inventory']['file']
        (scanner/('coverage-'+'a'*64+'.jsonl')).write_text('not referenced')
        ledger={'checks':{'semgrep':{'last_success':{'execution':{'source_coverage':cov}}}}}
        (self.reports/'check-status.json').write_text(json.dumps(ledger))
        svc=SecurityService(SimpleNamespace(project_report_root=self.project.parent/'history-root'))
        svc._archive(SimpleNamespace(run_id='fixture'),self.reports)
        archived=svc.paths.project_report_root/'history/fixture/semgrep'
        self.assertEqual([p.name for p in archived.iterdir()],[name])
        self.assertEqual((archived/name).read_bytes(),(scanner/name).read_bytes())


    def test_hash_qualified_pins_and_continuations(self):
        h = 'a'*64
        a = self.put('requirements.lock', 'simple==1.2 --hash=sha256:' + h + '\n' +
                     'other==2.0 ' + chr(92) + '\n    --hash=sha256:' + h + ' ' + chr(92) + '\n    --hash=sha256:' + 'b'*64 + '\n' +
                     'invalid==3 --hash=sha256:wrong\n')
        c = CoverageCollector('osv', self.scope)
        c.accept(self.batch('osv', a), {'results':[{'source':{'path':str(a)},'packages':[
            {'package':{'ecosystem':'PyPI','name':'simple','version':'1.2'}},
            {'package':{'ecosystem':'PyPI','name':'other','version':'2.0'}}]}]})
        dep = c.finish()['dependency_reconciliation']
        self.assertEqual((dep['expected_literal_identities'],dep['matched_literal_identities']), (2,2))
        self.assertEqual(dep['declaration_kinds'], {'exact_pin':2, 'hash_qualified_pin':2, 'unsupported':1})
        self.assertNotIn(h, json.dumps(dep))

    def test_numeric_release_equivalence_and_mismatch_reason_partition(self):
        a = self.put('requirements.lock', 'Some_Pkg==1.0.0\nmissing==2\nchanged==3\nunresolved==4\npre==1.0rc1\n')
        c = CoverageCollector('osv',self.scope)
        packages = [{'package':{'ecosystem':'PyPI','name':name,'version':version}} for name,version in
                    [('some-pkg','1'),('changed','3.1'),('unresolved',''),('pre','1.0')]]
        c.accept(self.batch('osv',a),{'results':[{'source':{'path':str(a)},'packages':packages}]})
        result=c.finish(); dep=result['dependency_reconciliation']; detail=result['details'][0]
        self.assertEqual(dep['literal_match_modes'],{'numeric_release_equivalent':1})
        self.assertEqual(dep['literal_mismatch_reasons'],{'native_name_missing':1,'native_version_differs':2,'native_version_unresolved':1})
        self.assertEqual(len(detail['literal_mismatches']),4)
        self.assertEqual(dep['expected_literal_identities'],5)
        self.assertNotIn('Some_Pkg',json.dumps(result))
        meta={'candidate_count':1,'batches_planned':1,'batches_completed':1,'source_coverage':result}
        self.assertIsNotNone(current_evidence(meta,'osv',current=True))
        dep['literal_mismatch_reasons']['native_name_missing'] += 1
        self.assertIsNone(current_evidence(meta,'osv',current=True))

    def test_conventional_lock_compatibility_is_not_version_resolution(self):
        a=self.put('requirements.txt','first>=1,<3\nsecond~=2.0\nthird>=1\nfourth>=1\nunknown>=1\ncomplex==1.*\n')
        b=self.put('requirements.lock','first==2\nsecond==3.0\nthird==2\nfourth==1\nfourth==2\n')
        c=CoverageCollector('osv',self.scope)
        group=lambda path,items:{'source':{'path':str(path)},'packages':[{'package':{'ecosystem':'PyPI','name':n,'version':v}} for n,v in items]}
        c.accept(self.batch('osv',a,b),{'results':[group(a,[('first','')]),group(b,[('first','2'),('second','3.0'),('fourth','1'),('fourth','2')])]})
        result=c.finish(); dep=result['dependency_reconciliation']
        self.assertEqual(dep['candidate_lock_compatibility'],{'compatible_candidate':1,'incompatible_candidate':1,'native_identity_missing':2,'ambiguous_candidate':1,'not_comparable':1})
        self.assertEqual(result['unresolved_package_records'],1)
        self.assertEqual(result['package_coverage'],'not_measured')
        self.assertTrue(has_known_gap(result))

    def test_comment_only_distinct_from_unknown_declaration_and_includes(self):
        a=self.put('requirements-ci.txt','# placeholder\n\n')
        b=self.put('requirements-dev.txt','--index-url https://example.invalid/private\n')
        d=self.put('requirements-test.txt','-r requirements-ci.txt\n')
        c=CoverageCollector('osv',self.scope)
        c.accept(self.batch('osv',a,b,d),{'results':[]})
        result=c.finish(); states={row['path']:row['dependency_inventory_state'] for row in result['details']}
        self.assertEqual(states,{a.name:'no_direct_declarations',b.name:'native_source_missing',d.name:'include_only'})
        self.assertEqual(result['state_counts']['unknown'],3)
        self.assertNotIn('example.invalid',json.dumps(result))

    def test_native_zizmor_default_offline_notice_and_outside_event(self):
        a=self.put('.github/workflows/clean.yml','name: fixture')
        startup=' INFO zizmor: 🌈 zizmor v1.32.0\n'
        notice=' WARN audit: zizmor: zizmor is running in offline mode by default; some audits and auto-fixes will not be available. see https://docs.zizmor.sh/usage/#operating-modes for details\n'
        completed=f' INFO audit: zizmor: 🌈 completed {a}\n'
        c=CoverageCollector('zizmor',self.scope)
        batch=self.batch('zizmor',a)
        self.assertIn('--offline',batch)
        c.accept(batch,[],stderr=startup+notice+completed,version='1.32.0')
        self.assertEqual(c.finish()['state_counts']['native_target_reported'],1)
        for bad in (startup+notice+notice+completed, startup+completed+' INFO audit: zizmor: 🌈 completed /outside.yml\n',startup+notice.replace('offline mode','unknown mode')+completed):
            c=CoverageCollector('zizmor',self.scope); c.accept(batch,[],stderr=bad,version='1.32.0')
            self.assertEqual(c.finish()['state_counts']['unknown'],1)
        with patch.dict(runner.os.environ,{'RUST_LOG':'trace'},clear=True):
            self.assertEqual(runner._scan_execution_env('/fixture/zizmor',standalone=True)['RUST_LOG'],'warn,zizmor=info')
            self.assertEqual(runner._scan_execution_env('/fixture/gitleaks',standalone=True)['RUST_LOG'],'trace')

    def test_mismatch_lookup_requires_unchanged_manifest_and_inventory(self):
        from inspect_dependency_mismatches import inspect
        a=self.put('requirements.lock','sample==1\n')
        c=CoverageCollector('osv',self.scope); c.accept(self.batch('osv',a),{'results':[]})
        self.reports.mkdir(); (self.reports/'osv').mkdir()
        cov=c.finish(self.reports/'osv')
        status=self.reports/'run-status.json'
        status.write_text(json.dumps({'tools':[{'tool':'osv','state':'completed','execution':{'source_coverage':cov}}]}))
        result=inspect(self.project,status)
        self.assertEqual(result['mismatches'],[{'manifest':'requirements.lock','ecosystem':'PyPI','name':'sample','version':'1','reason':'native_name_missing'}])
        self.assertEqual(result['state'],'complete')
        a.write_text('sample==2\n')
        with self.assertRaises(ValueError): inspect(self.project,status)
        a.write_text('sample==1\n')
        (self.reports/'osv'/cov['inventory']['file']).write_text('corrupt\n')
        with self.assertRaises(ValueError): inspect(self.project,status)


if __name__ == '__main__': unittest.main()
