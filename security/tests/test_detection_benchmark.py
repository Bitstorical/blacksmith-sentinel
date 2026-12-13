"""File purpose: Offline detection benchmark scoring, isolation and evidence tests.
Version/date: SENT-STD.3.10A / 2026-12-13
Company: Black < Smith Labs
Owner: Habip.D
"""
from __future__ import annotations
import ast
from collections import Counter
from contextlib import redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import run_detection_benchmark as b


class DetectionBenchmarkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc=b.load_corpus()
        cls.cases=cls.doc['cases']

    def cases_for(self, name):
        return [c for c in self.cases if c['scanner']==name]

    def test_fixed_corpus_covers_all_rules_languages_and_balanced_labels(self):
        self.assertEqual(len(self.cases),136)
        self.assertEqual(sum(c['expected'] for c in self.cases),68)
        self.assertEqual(len({c['rule'] for c in self.cases_for('semgrep')}),21)
        self.assertEqual(len({(c['rule'],c['language']) for c in self.cases_for('semgrep')}),29)
        self.assertEqual(Counter(c['scanner'] for c in self.cases), b.COUNTS)
        for c in self.cases:
            self.assertTrue(c['rationale'])
            if c['language']=='python': ast.parse(c['source'])

    def test_changed_corpus_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Resolve only the fresh, test-owned temporary root (macOS /var alias).
            p=Path(tmp).resolve(strict=True)/'cases.json';p.write_bytes(b.CORPUS.read_bytes()+b' ')
            with patch.object(b,'CORPUS',p), self.assertRaises(ValueError): b.load_corpus()

    def test_discovery_exact_and_source_mutation_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            for name in b.SCANNERS:
                project=root/name;project.mkdir(); cases=self.cases_for(name)
                b.materialize(project,cases);b.verify_sources(project,cases)
                scope=b.Scope(project,b.ROOT,root/'reports')
                self.assertEqual({x.relative_to(project).as_posix() for x in scope.targets(name)}, {c['path'] for c in cases})
                (project/cases[0]['path']).write_text('changed')
                with self.assertRaises(ValueError):b.verify_sources(project,cases)

    def test_materialization_rejects_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve(strict=True);cases=self.cases_for('semgrep')[:1]
            b.materialize(root,cases)
            with self.assertRaises(FileExistsError):b.materialize(root,cases)

    def test_binary_case_metrics_and_deduplication(self):
        cases=self.cases_for('semgrep')[:4]
        coverage={c['path']:{'state':'native_target_reported'} for c in cases}
        rows=b.score_cases(cases,Counter({cases[0]['id']:3,cases[2]['id']:1}),coverage,True)
        m=b.summarize(rows)['observed_output']
        self.assertEqual([m[k] for k in ('tp','fp','tn','fn','unmeasured')],[1,1,1,1,0])
        for k in ('precision','recall','f1','false_positive_rate'):self.assertEqual(m[k],.5)
        self.assertEqual(rows[0]['matching_records'],3)

    def test_unknown_and_partial_not_certified_as_clean(self):
        cases=self.cases_for('semgrep')[:4]
        coverage={c['path']:{'state':s} for c,s in zip(cases,['partial','unknown','native_skipped','native_target_reported'])}
        rows=b.score_cases(cases,Counter({cases[0]['id']:1}),coverage,True)
        observed=b.metrics(rows,'output_outcome'); qualified=b.metrics(rows,'evidence_conditioned_outcome')
        self.assertEqual((observed['tp'],observed['fn'],observed['tn']),(1,1,2))
        self.assertEqual((qualified['unmeasured'],qualified['tn'],qualified['unmeasured_positive']),(3,1,2))
        self.assertIsNone(qualified['recall'])

    def test_gitleaks_positive_location_only_and_unknown_negative(self):
        cases=self.cases_for('gitleaks')[:4]
        coverage={c['path']:{'state':'finding_evidence_only' if i==0 else 'unknown'} for i,c in enumerate(cases)}
        rows=b.score_cases(cases,Counter({cases[0]['id']:1}),coverage,True)
        m=b.summarize(rows)
        self.assertEqual(m['observed_output']['recall'],.5)
        self.assertEqual(m['evidence_conditioned']['unmeasured'],3)
        self.assertIsNone(m['evidence_conditioned']['false_positive_rate'])

    def test_osv_requires_exact_supported_literal_identity(self):
        cases=self.cases_for('osv')
        coverage={c['path']:{'state':'native_package_source_reported','expected_literal_identities':1,'matched_literal_identities':1,'unresolved_package_records':0} for c in cases}
        coverage[cases[0]['path']]['matched_literal_identities']=0
        rows=b.score_cases(cases,{},coverage,True)
        self.assertEqual(rows[0]['evidence_conditioned_outcome'],'unmeasured')
        self.assertEqual(rows[1]['evidence_conditioned_outcome'],'fn')
        self.assertEqual(rows[2]['evidence_conditioned_outcome'],'tn')

    def test_failed_or_unselected_not_scored(self):
        cases=self.cases_for('semgrep')[:4]
        rows=b.score_cases(cases,Counter({cases[0]['id']:1}),{cases[0]['path']:{'state':'native_target_reported'}},False)
        for m in b.summarize(rows).values():
            if 'unmeasured' in m:self.assertEqual(m['unmeasured'],4);self.assertIsNone(m['precision']);self.assertIsNone(m['recall'])

    def test_semgrep_rule_prefix_and_other_rule_unlabelled(self):
        cases=self.cases_for('semgrep')[:2];root=Path('/synthetic/benchmark')
        data={'results':[{'path':str(root/cases[0]['path']),'check_id':'config.path.'+cases[0]['rule']}, {'path':cases[0]['path'],'check_id':'unlabelled.other'}]}
        hits,extras=b.extract_findings('semgrep',data,root,cases)
        self.assertEqual(hits,Counter({cases[0]['id']:1}));self.assertEqual(extras,1)
        data['results'][0]['path']='../outside.py'
        with self.assertRaises(ValueError):b.extract_findings('semgrep',data,root,cases)

    def test_osv_named_advisory_and_alias_not_other_package_or_advisory(self):
        cases=self.cases_for('osv'); c=cases[0];root=Path('/synthetic/benchmark')
        data={'results':[{'source':{'path':c['path']},'packages':[{'package':{'name':c['package'],'version':c['version'],'ecosystem':'PyPI'},'vulnerabilities':[{'id':c['aliases'][0]},{'id':'OTHER'}]}, {'package':{'name':'other','version':c['version'],'ecosystem':'PyPI'},'vulnerabilities':[{'id':c['rule']}]}]}]}
        hits,extras=b.extract_findings('osv',data,root,cases)
        self.assertEqual(hits,Counter({c['id']:1}));self.assertEqual(extras,2)

    def test_other_scanner_identity_extraction(self):
        for name,path_key,rule_key in [('gitleaks','File','RuleID'),('zizmor','path','ident')]:
            cases=self.cases_for(name);c=cases[0]
            hits,extra=b.extract_findings(name,[{path_key:c['path'],rule_key:c['rule']}],Path('/synthetic/benchmark'),cases)
            self.assertEqual(hits,Counter({c['id']:1}));self.assertEqual(extra,0)

    def inventory(self,directory,cases):
        rows=[{'path':c['path'],'state':'native_target_reported'} for c in cases]
        raw=''.join(json.dumps(x)+'\n' for x in rows).encode();sha=b.digest(raw);name=f'coverage-{sha}.jsonl'
        (directory/name).write_bytes(raw)
        return {'candidate_count':len(cases),'batches_completed':1,'batches_planned':1,'source_coverage':{'schema':'sentinel-source-coverage-v1','scanner':'semgrep','actual_analysis_coverage':'not_established','selected':len(cases),'accepted_batches':1,'state_counts':{'native_target_reported':len(cases)},'inventory':{'file':name,'sha256':sha,'bytes':len(raw),'records':len(cases),'truncated':False}}}

    def test_inventory_digest_and_exact_case_denominator(self):
        cases=self.cases_for('semgrep')[:4]
        with tempfile.TemporaryDirectory() as d:
            directory=Path(d).resolve(strict=True);e=self.inventory(directory,cases)
            self.assertEqual(set(b.inventory_rows('semgrep',e,directory,cases)),{c['path'] for c in cases})
            e['candidate_count']=3
            with self.assertRaises(ValueError):b.inventory_rows('semgrep',e,directory,cases)
            e['candidate_count']=4
            (directory/e['source_coverage']['inventory']['file']).write_text('tampered')
            with self.assertRaises(ValueError):b.inventory_rows('semgrep',e,directory,cases)

    def test_trusted_temporary_root_alias_does_not_relax_evidence_nofollow(self):
        # Emulate a platform-owned temporary directory alias on any POSIX host.
        # Resolve the test-owned root once, never the evidence leaf or children.
        cases=self.cases_for('semgrep')[:4]
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve(strict=True)
            actual=root/'actual';actual.mkdir()
            alias=root/'alias';alias.symlink_to(actual, target_is_directory=True)
            execution=self.inventory(actual,cases)
            name=execution['source_coverage']['inventory']['file']
            with self.assertRaises(OSError):
                b.read_bounded(alias/name,1024*1024)
            with self.assertRaises(ValueError):
                b.inventory_rows('semgrep',execution,alias,cases)
            trusted=alias.resolve(strict=True)
            self.assertEqual(set(b.inventory_rows('semgrep',execution,trusted,cases)), {c['path'] for c in cases})
            # Identical content and digest must not legitimize a symlink leaf.
            stored=actual/'stored.jsonl';(actual/name).rename(stored)
            (actual/name).symlink_to(stored)
            with self.assertRaises(ValueError):
                b.inventory_rows('semgrep',execution,trusted,cases)
            # A symlink below the canonical root is still refused.
            child=actual/'linked';child.symlink_to(root,target_is_directory=True)
            with self.assertRaises(OSError):
                b.read_bounded(child/'actual'/'stored.jsonl',1024*1024)

    def test_scanner_run_reuses_runner_and_normalized_inventory(self):
        cases=self.cases_for('semgrep')[:4]
        with tempfile.TemporaryDirectory() as d,tempfile.TemporaryDirectory() as r:
            base=Path(d).resolve();reports=Path(r).resolve()
            def fake(manifest,scanner):
                directory=b.runner.REPORTS/scanner;directory.mkdir()
                e=self.inventory(directory,cases)
                (directory/'results.json').write_text(json.dumps({'results':[{'check_id':cases[0]['rule'],'path':cases[0]['path']}]}))
                return {'state':'completed_with_findings','input_fingerprint':'a'*64,'version':'1.189.0','execution':e,'finding_count':1,'warning_count':0}
            # Only the scanner execution itself is mocked. Discovery, source
            # materialization, inventory verification and scoring are real.
            with patch.object(b.runner,'_run_one',side_effect=fake),patch.object(b.runner,'SCOPE',None),patch.object(b.runner,'REPORTS',reports),patch.object(b.runner,'PROJECT_REPORT_BASE',None),patch.object(b.runner,'PROJECT_PROFILE',None):
                result=b.scanner_run({},'semgrep',cases,base,reports)
            self.assertTrue(result['accepted']);self.assertEqual(result['summary']['observed_output']['tp'],1)
            self.assertEqual(result['summary']['observed_output']['fn'],1)
            self.assertNotIn('os.system',json.dumps(result))

    def test_cli_requires_consent_and_explicit_osv_authorization(self):
        for args in ([],['--yes','--scanner','osv']):
            with patch('sys.argv',['benchmark',*args]),redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as e:
                b.main()
            self.assertEqual(e.exception.code,2)

    def test_cli_no_osv_by_default_and_no_gate_change(self):
        executed=[]
        def fake(manifest,scanner,cases,base,reports):
            executed.append(scanner);rs=b.score_cases(cases,{}, {},False)
            return {'scanner':scanner,'accepted':False,'summary':b.summarize(rs),'cases':rs}
        with patch('sys.argv',['benchmark','--yes']),patch.object(b,'scanner_run',side_effect=fake),redirect_stdout(io.StringIO()) as out,redirect_stderr(io.StringIO()):
            code=b.main()
        self.assertEqual(executed,['semgrep','gitleaks','zizmor']);self.assertEqual(code,2)
        result=json.loads(out.getvalue());self.assertEqual(result['release_gate'],'unchanged_not_evaluated')
        self.assertEqual(result['scanners'][-1]['execution_state'],'not_selected')
        self.assertTrue(result['review_required'])


if __name__=='__main__':unittest.main()
