"""File purpose: Offline differential rule compatibility contract tests.
Version/date: SENT-INT.5A.3 / 2026-12-12
Company: Black < Smith Labs
Owner: Habip.D
"""
import copy
import json
from pathlib import Path
import tempfile
from contextlib import nullcontext
import unittest
from unittest.mock import patch
import compare_rule_compatibility as compat
import security_runner as runner
import security_report as report
from standalone_scope import Scope


class RuleCompatibilityTests(unittest.TestCase):
    def test_rule_pack_partition_and_exact_baseline(self):
        packs = compat.rule_packs()
        self.assertEqual([len(v[1]) for v in packs.values()], [13,21,8])
        self.assertEqual(packs['original'][1] | packs['additions'][1], packs['expanded'][1])
        self.assertFalse(packs['original'][1] & packs['additions'][1])
        self.assertEqual(compat.digest(packs['original'][0]), compat.BASELINE_BODY_SHA256)

    def test_scope_snapshot_rejects_escape_unselected_and_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve(); file = root/'test.ts'; file.write_text('const a = 1;')
            alias = root/'alias.ts'; alias.symlink_to(file)
            selected = {file,alias}
            self.assertEqual(compat.read_inputs(root, selected, ['test.ts']), {'test.ts': b'const a = 1;'})
            for names in (['../test.ts'], [str(file)], ['missing.ts'], ['test.ts','test.ts'], ['alias.ts']):
                with self.assertRaises((ValueError,OSError)): compat.read_inputs(root, selected, names)
            with patch.object(compat,'MAX_FILE',2), self.assertRaises(ValueError):
                compat.read_inputs(root,selected,['test.ts'])

    def test_compare_preserves_multiset_not_only_count(self):
        old = ['old','a.ts',2]; new = ['new','a.ts',4]
        def row(matches): return {'matches': matches, 'warnings': [], 'selected': 1, 'nonpartial_targets': 1,'diagnostics': {}}
        a,b,c = row([old]),row([old,new]),row([new])
        self.assertEqual(compat.compare(a,b,c,{'old'})['state'],'matched')
        b['matches'] = [['old','a.ts',3],new]
        self.assertEqual(compat.compare(a,b,c,{'old'})['state'],'review_required')
        b['matches'] = [old,old,new]
        self.assertEqual(compat.compare(a,b,c,{'old'})['original_matches_added'][0]['count'],1)

    def test_warning_hypotheses_never_certify_complete_coverage(self):
        a = {'matches': [], 'warnings': [], 'selected': 1,'nonpartial_targets':1,'diagnostics':{}}
        b=copy.deepcopy(a); c=copy.deepcopy(a)
        b['warnings']=[{'path':'a.ts','type':'PartialParsing','lines':[2]}]; b['nonpartial_targets']=0
        result=compat.compare(a,b,c,set())
        self.assertEqual(result['warning_comparison'],'expanded_pack_associated_warning')
        self.assertEqual(result['state'],'review_required')
        a=copy.deepcopy(b)
        self.assertEqual(compat.compare(a,b,c,set())['warning_comparison'],'warning_reproduced_with_original_pack')

    def test_variant_uses_existing_native_normalization_and_scope(self):
        with tempfile.TemporaryDirectory() as d:
            work=Path(d).resolve(); root=work/'source'; root.mkdir(); p=root/'a.ts'; p.write_text('debugger;')
            scope=Scope(root, compat.ROOT, work/'reports'); rule='sentinel.frontend-quality-debugger'
            native={'version':'1.189.0','results':[{'check_id':rule,'path':str(p),'start':{'line':1},'extra':{'severity':'INFO','message':'DO_NOT_RETAIN_SOURCE'}}],
                    'errors': [],'paths':{'scanned':[str(p)],'skipped':[]}}
            executed = []
            def fake(cmd, stdout, stderr, timeout, **kw):
                executed.append(cmd)
                self.assertIn('--no-rewrite-rule-ids',cmd)
                Path(cmd[cmd.index('--output')+1]).write_text(json.dumps(native))
                return 0
            with patch.object(runner,'SCOPE',scope), patch.object(runner,'_execute_scanner',side_effect=fake):
                item={'version':'1.189.0','timeout_seconds':10}
                result=compat.run_variant(runner,Path('/synthetic/semgrep'),item,scope,work,b'rules: []\n',{rule},'expanded')
                self.assertEqual(result['matches'],[[rule,'a.ts',1]])
                self.assertEqual(result['nonpartial_targets'],1)
                self.assertNotIn('DO_NOT_RETAIN_SOURCE',json.dumps(result))
                self.assertNotIn('--optimizations', executed[-1])
                unoptimized=compat.run_variant(runner,Path('/synthetic/semgrep'),item,scope,work,b'rules: []\n',{rule},'expanded_unoptimized')
                self.assertEqual(unoptimized['optimization_mode'],'none')
                self.assertEqual(executed[-1][executed[-1].index('--optimizations')+1],'none')
                self.assertEqual(result['matches'],unoptimized['matches'])
                native['results'][0]['path']=str(work/'outside.ts')
                with self.assertRaises(ValueError):
                    compat.run_variant(runner,Path('/synthetic/semgrep'),item,scope,work,b'rules: []\n',{rule},'expanded')

    def test_report_rule_reference_and_current_counts_preserve_identity(self):
        native={'results':[{'check_id':'security.configs.semgrep.sentinel.frontend-quality-empty-catch','path':'a.ts','start':{'line':1},'extra':{'severity':'INFO','message':'review'}},
                           {'check_id':'sentinel.python-shell-command','path':'b.py','start':{'line':2},'extra':{'severity':'WARNING','message':'review'}}]}
        rows=report.parse_semgrep(native); first=rows[0]['finding_id']; rows[0]['scan_current']=True
        grouped=report.semgrep_rule_summary(rows)
        q=next(x for x in grouped if x['kind']=='code_quality_issue')
        self.assertEqual((q['rule_id'],q['current'],q['historical_or_unverified']),('sentinel.frontend-quality-empty-catch',1,0))
        self.assertIn('document',q['remediation'])
        self.assertEqual(rows[0]['finding_id'],first)
        self.assertEqual(next(x for x in grouped if x['kind']=='potential_weakness')['historical_or_unverified'],1)
        with patch.object(report,'inspect_rules',side_effect=report.RuleInventoryError('fixture')):
            self.assertTrue(all(r['guidance_state']=='unavailable' for r in report.semgrep_rule_summary(rows)))

    def test_report_generation_exposes_rules_without_changing_findings(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); (root/'semgrep').mkdir()
            native={'results':[{'check_id':'sentinel.frontend-quality-empty-catch','path':'a.ts','start':{'line':2},'extra':{'severity':'INFO','message':'review'}}]}
            (root/'semgrep/results.json').write_text(json.dumps(native))
            exceptions=root/'exceptions.json'; exceptions.write_text('{"schema":"SEC-3.0-exceptions-v1","exceptions":[]}')
            result=report.generate_report(root,exceptions)
            self.assertEqual(result['finding_counts']['code_quality_issue'],1)
            self.assertEqual(result['finding_counts']['potential_weakness'],0)
            self.assertEqual(next(r['finding_id'] for r in result['findings'] if r['kind']=='code_quality_issue'),report.parse_semgrep(native)[0]['finding_id'])
            md=(root/'security-summary.md').read_text()
            self.assertIn('Semgrep rule-level review',md)
            self.assertIn('sentinel.frontend-quality-empty-catch',md)
            self.assertIn('Recommended review',md)
            self.assertIn('Rule / advisory',md)

    def test_markdown_rule_reference_is_safe(self):
        self.assertEqual(report._markdown_cell('<script>|\n'), '&lt;script&gt;\\| ')

    def test_isolation_partition_preserves_exact_rule_bytes(self):
        packs = compat.rule_packs()
        subsets = compat.isolation_packs(packs)
        self.assertEqual(len(subsets), 15)
        from collections import Counter
        self.assertEqual(Counter(len(ids) for _,ids in subsets.values()), {1:4, 2:6, 3:4, 4:1})
        self.assertEqual(len({frozenset(ids) for _,ids in subsets.values()}),15)
        for raw, ids in subsets.values():
            self.assertEqual(raw.count(b'  - id: '),len(ids))
            self.assertTrue(ids <= set(compat.FRONTEND_ADDITIONS))
            for line in raw.splitlines(keepends=True)[1:]:
                self.assertIn(line,packs['additions'][0].splitlines(keepends=True))
        corrupt = dict(packs)
        corrupt['additions'] = (packs['additions'][0],set())
        with self.assertRaises(ValueError): compat.isolation_packs(corrupt)

    def test_isolation_identifies_minimal_observed_subsets_per_warning(self):
        packs = compat.isolation_packs(compat.rule_packs())
        a,b,c,d = compat.FRONTEND_ADDITIONS
        wa = {'path':'a.ts','type':'PartialParsing','level':'warn','code':3,'lines':[2]}
        wb = {**wa,'path':'b.ts','lines':[7]}
        wc = {**wa,'path':'c.ts'}
        def row(name,warnings):
            return {'variant':name,'warnings':warnings,'matches':[],'selected':3,
                    'nonpartial_targets':3-len(warnings),'diagnostics':{}}
        results = [row(n,([wa] if a in ids else [])+([wb] if {b,c} <= ids else [])) for n,(_,ids) in packs.items()]
        result = compat.isolation_summary(results,packs,row('expanded',[wa,wb,wc]))
        self.assertEqual(result['state'],'review_required')
        self.assertEqual(result['variants_tested'],15)
        self.assertEqual(result['warnings'][0]['minimal_reproducing_subsets'],[[a]])
        self.assertEqual(result['warnings'][0]['interpretation'],'individual_rule_association')
        self.assertEqual(result['warnings'][1]['minimal_reproducing_subsets'],[sorted([b,c])])
        self.assertEqual(result['warnings'][1]['interpretation'],'combination_association')
        self.assertEqual(result['warnings'][2]['interpretation'],'not_reproduced_in_frontend_subsets')

    def test_isolation_rejects_changed_matches_and_missing_variants(self):
        packs=compat.isolation_packs(compat.rule_packs())
        rule=compat.FRONTEND_ADDITIONS[0]
        def row(name,ids):
            return {'variant':name,'warnings':[],'matches':[[rule,'a.ts',3]] if rule in ids else [],
                    'selected':1,'nonpartial_targets':1,'diagnostics':{}}
        expanded=row('expanded',{rule})
        results=[row(name,ids) for name,(_,ids) in packs.items()]
        self.assertEqual(compat.isolation_summary(results,packs,expanded)['state'],'matched')
        self.assertEqual(compat.isolation_summary(results[:-1],packs,expanded)['state'],'review_required')
        results[0]['matches'].append([rule,'a.ts',3])
        out=compat.isolation_summary(results,packs,expanded)
        self.assertEqual(out['state'],'review_required')
        self.assertEqual(out['finding_comparisons'][0]['subset_only_matches'][0]['count'],1)

    def test_external_project_rule_catalog_uses_installation_not_project(self):
        # Production report mode rebinds ROOT to the selected project. A target
        # catalog must never provide the shipped review references.
        catalog=report.inspect_rules(report.INSTALLATION_ROOT)
        rows=[]
        for r in catalog['semgrep']['rules']:
            rows.extend(report.parse_semgrep({'results':[{'check_id':'arbitrary.installation.prefix.'+r['id'],
                'path':'sample.ts','start':{'line':1},'extra':{'severity':r['severity'],'message':'review'}}]}))
        before=[r['finding_id'] for r in rows]
        with tempfile.TemporaryDirectory() as d:
            project=Path(d)
            configs=project/'security/configs'; configs.mkdir(parents=True)
            (configs/'rule-inventory.json').write_text('{"schema":"untrusted-target-catalog"}')
            with patch.object(report,'ROOT',project), patch.object(report,'inspect_rules',wraps=report.inspect_rules) as lookup:
                out=report.semgrep_rule_summary(rows)
                lookup.assert_called_once_with(report.INSTALLATION_ROOT)
                self.assertEqual(len(out),21)
                self.assertTrue(all(r['guidance_state']=='current_shipped_reference' and r['message'] and r['limitations'] and r['remediation'] for r in out))
                self.assertEqual([r['finding_id'] for r in rows],before)
                # Actual Markdown generation under external project ROOT.
                (project/'semgrep').mkdir()
                native={'results':[{'check_id':'arbitrary.installation.prefix.sentinel.frontend-quality-empty-catch',
                    'path':'sample.ts','start':{'line':1},'extra':{'severity':'INFO','message':'review'}}]}
                (project/'semgrep/results.json').write_text(json.dumps(native))
                exceptions=project/'exceptions.json'; exceptions.write_text('{"schema":"SEC-3.0-exceptions-v1","exceptions":[]}')
                generated=report.generate_report(project,exceptions,project_root=project)
                self.assertEqual(generated['semgrep_rule_summary'][0]['rule_id'],'sentinel.frontend-quality-empty-catch')
                self.assertNotIn('Reference unavailable',(project/'security-summary.md').read_text())
                self.assertEqual(generated['semgrep_rule_summary'][0]['guidance_state'],'current_shipped_reference')

    def test_isolation_execute_uses_same_snapshot_and_all_variants(self):
        packs=compat.rule_packs(); subsets=compat.isolation_packs(packs)
        expected_configs={**packs,**subsets}
        item={'version':'1.189.0','artifact_sha256':'synthetic','timeout_seconds':30}
        observed=[]
        def fake_variant(runner_obj,binary,item_arg,scope,work,config,ids,name):
            self.assertEqual((config,ids),expected_configs[name])
            self.assertGreater(item_arg['timeout_seconds'],0)
            self.assertLessEqual(item_arg['timeout_seconds'],30)
            self.assertEqual(set(p.name for p in scope.targets('semgrep')),{'modern.ts','modern.tsx','isolation.ts'})
            matches=[]
            for p in scope.targets('semgrep'):
                for i,line in enumerate(p.read_text().splitlines()):
                    if line.strip().startswith('// ruleid: '):
                        rule=line.strip().split(': ',1)[1]
                        if rule in ids: matches.append([rule,p.name,i+2])
            observed.append(name)
            return {'variant':name,'warnings':[],'matches':matches,'selected':3,'nonpartial_targets':3,'diagnostics':{}}
        with patch.object(compat,'operation_lock',return_value=nullcontext()),                 patch.object(compat,'_verified_runtime',return_value=(runner,Path('/synthetic/semgrep'),item)),                 patch.object(compat,'run_variant',side_effect=fake_variant):
            out=compat.execute(None,[],fixtures=True,isolate=True)
        self.assertEqual(observed,list(expected_configs))
        self.assertEqual(out['state'],'matched')
        self.assertEqual((out['fixture_expected'],out['fixture_matched'],out['fixture_unexpected']),(8,8,0))
        self.assertEqual(out['isolation']['variants_tested'],15)

    def test_isolation_deadline_blocks_before_additional_execution(self):
        item={'version':'1.189.0','artifact_sha256':'synthetic','timeout_seconds':30}
        with patch.object(compat,'operation_lock',return_value=nullcontext()),                 patch.object(compat,'_verified_runtime',return_value=(runner,Path('/synthetic/semgrep'),item)),                 patch.object(compat.time,'monotonic',side_effect=[0,181]),                 patch.object(compat,'run_variant') as run:
            with self.assertRaisesRegex(ValueError,'deadline'): compat.execute(None,[],fixtures=True,isolate=True)
            run.assert_not_called()

    def test_catch_candidate_changes_only_one_pattern_and_preserves_ids(self):
        packs = compat.rule_packs()
        variants = compat.catch_packs(packs)
        self.assertEqual(len(variants), 6)
        candidate, ids = variants['catch_candidate_expanded']
        self.assertEqual(ids, packs['expanded'][1])
        self.assertEqual(candidate.replace(compat.CATCH_CANDIDATE, compat.OLD_CATCH_PATTERN), packs['expanded'][0])
        self.assertEqual(variants['original_unoptimized'], packs['original'])
        self.assertEqual(variants['catch_candidate_expanded_unoptimized'], (candidate, ids))
        self.assertEqual(variants['catch_current'][1], {compat.EMPTY_CATCH_ID})

    def test_catch_diagnostic_requires_unoptimized_candidate_evidence(self):
        rule = compat.EMPTY_CATCH_ID
        def row(name, matches=(), warnings=()):
            return {'variant':name,'matches':list(matches),'warnings':list(warnings),
                    'diagnostics':{},'selected':1,'nonpartial_targets':int(not warnings)}
        names = ['original','expanded','additions',*compat.catch_packs(compat.rule_packs())]
        match = [rule,'a.ts',2]
        warning = {'path':'a.ts','type':'PartialParsing','code':3,'lines':[7]}
        results = [row(n, [match] if n.startswith('catch_candidate') or n=='expanded' else []) for n in names]
        out = compat.catch_summary(results,{},False)
        self.assertEqual(out['state'],'candidate_checks_passed')
        self.assertFalse(out['promotion_authorized'])
        self.assertFalse(out['production_changed'])
        by = {r['variant']:r for r in results}
        by['catch_current'].update(warnings=[warning],nonpartial_targets=0)
        by['original_unoptimized'].update(warnings=[warning],nonpartial_targets=0)
        by['catch_candidate_expanded_unoptimized'].update(warnings=[warning],nonpartial_targets=0)
        out = compat.catch_summary(results,{},False)
        self.assertEqual(out['state'],'review_required')
        self.assertEqual(out['warning_signatures_also_seen_in_unoptimized_original'],[warning])
        self.assertFalse(out['candidate_normal_and_unoptimized_nonpartial'])
        with self.assertRaises(ValueError): compat.catch_summary(results[:-1],{},False)

    def test_catch_candidate_rejects_lost_or_unreviewed_private_matches(self):
        names = ['original','expanded','additions',*compat.catch_packs(compat.rule_packs())]
        rule = compat.EMPTY_CATCH_ID
        old = [rule,'a.ts',2]; new = [rule,'a.ts',3]
        rows = [{'variant':n,'matches':([old] if n=='expanded' else [new] if n.startswith('catch_candidate') else []),
                 'warnings':[],'selected':1,'nonpartial_targets':1,'diagnostics':{}} for n in names]
        out=compat.catch_summary(rows,{},False)
        self.assertEqual(out['state'],'review_required')
        self.assertEqual(out['previous_matches_missing'][0]['line'],2)
        self.assertEqual(out['candidate_added_matches'][0]['line'],3)
        rows[1]['matches']=[]
        self.assertEqual(compat.catch_summary(rows,{},False)['state'],'review_required')

    def test_catch_candidate_fixture_expected_named_optional_and_negative(self):
        names = ['original','expanded','additions',*compat.catch_packs(compat.rule_packs())]
        rule = compat.EMPTY_CATCH_ID
        data={'a.ts':f'// ruleid: {rule}\ntry {{ f(); }} catch (e) {{ }}\n// candidate-only: {rule}\ntry {{ f(); }} catch {{ }}\n// ok: {rule}\ntry {{ f(); }} catch (e) {{ throw e; }}\n'.encode()}
        named=[rule,'a.ts',2]; optional=[rule,'a.ts',4]
        rows=[{'variant':n,'matches':([named,optional] if n.startswith('catch_candidate') else [named] if n=='expanded' else []),
               'warnings':[],'selected':1,'nonpartial_targets':1,'diagnostics':{}} for n in names]
        out=compat.catch_summary(rows,data,True)
        self.assertEqual(out['state'],'candidate_checks_passed')
        self.assertEqual((out['fixture_expected'],out['fixture_matched'],out['fixture_unexpected']),(2,2,0))
        rows[-1]['matches'].append([rule,'a.ts',6])
        self.assertEqual(compat.catch_summary(rows,data,True)['state'],'review_required')

    def test_catch_mode_reuses_private_snapshot_and_controlled_variants(self):
        packs=compat.rule_packs(); expected={**packs,**compat.catch_packs(packs)}
        item={'version':'1.189.0','artifact_sha256':'synthetic','timeout_seconds':30}
        seen=[]
        def fake(runner_obj,binary,item_arg,scope,work,config,ids,name):
            self.assertEqual((config,ids),expected[name])
            self.assertEqual(len(scope.targets('semgrep')),6)
            matches=[]
            for p in scope.targets('semgrep'):
                for i,line in enumerate(p.read_text().splitlines()):
                    if line.strip().startswith('// ruleid: ') or (name.startswith('catch_candidate') and line.strip().startswith('// candidate-only: ')):
                        rule=line.strip().split(': ',1)[1]
                        if rule in ids: matches.append([rule,p.name,i+2])
            seen.append(name)
            return {'variant':name,'warnings':[],'matches':matches,'selected':6,'nonpartial_targets':6,'diagnostics':{}}
        with patch.object(compat,'operation_lock',return_value=nullcontext()), patch.object(compat,'_verified_runtime',return_value=(runner,Path('/synthetic/semgrep'),item)), patch.object(compat,'run_variant',side_effect=fake):
            out=compat.execute(None,[],fixtures=True,empty_catch=True)
        self.assertEqual(seen,list(expected))
        self.assertEqual(out['empty_catch']['state'],'candidate_checks_passed')
        self.assertEqual(out['empty_catch']['fixture_expected'],18)

    def parser_test_rows(self):
        data = {n: (compat.FIXTURE_DIR/n).read_bytes() for n in compat.PARSER_FIXTURES}
        packs = compat.rule_packs()
        configs = {**packs, **compat.parser_packs(packs)}
        matches = [[compat.EMPTY_CATCH_ID,n,i+2] for n,raw in data.items()
                   for i,line in enumerate(raw.decode().splitlines())
                   if line.strip() == '// ruleid: '+compat.EMPTY_CATCH_ID]
        rows = [{'variant':n,'matches':copy.deepcopy(matches) if compat.EMPTY_CATCH_ID in ids else [],
                 'warnings':[], 'selected':4,'nonpartial_targets':4,'diagnostics':{},
                 'target_states':[{'path':f,'state':'native_target_reported'} for f in data]}
                for n,(_,ids) in configs.items()]
        return data, rows, configs

    def test_parser_probe_exact_rule_and_language_variants(self):
        packs=compat.rule_packs(); variants=compat.parser_packs(packs)
        self.assertEqual(tuple(variants), compat.PARSER_VARIANTS)
        current, ids=variants['catch_current']
        self.assertEqual(ids,{compat.EMPTY_CATCH_ID})
        self.assertEqual(variants['catch_ts_only'][0],current.replace(b'["typescript", "javascript"]',b'["typescript"]'))
        self.assertEqual(variants['catch_js_only'][0],current.replace(b'["typescript", "javascript"]',b'["javascript"]'))
        self.assertEqual(variants['expanded_unoptimized'],packs['expanded'])

    def test_parser_probe_control_counts_and_no_promotion(self):
        data,rows,_=self.parser_test_rows()
        out=compat.parser_summary(rows,data,True)
        self.assertEqual(out['state'],'matched')
        self.assertEqual((out['fixture_expected_expanded'],out['fixture_matched_expanded'],out['fixture_unexpected_expanded']),(8,8,0))
        self.assertFalse(out['promotion_authorized'])
        rows[1]['matches'].pop()
        self.assertEqual(compat.parser_summary(rows,data,True)['state'],'review_required')

    def test_parser_probe_association_preserves_partial_state_and_matches(self):
        data,rows,_=self.parser_test_rows(); r=rows[1]
        f=compat.PARSER_PAIRS[0][1]
        r['warnings']=[{'type':'PartialParsing','code':3,'path':f,'lines':[11]}]
        r['nonpartial_targets']=3
        next(t for t in r['target_states'] if t['path']==f)['state']='partial'
        out=compat.parser_summary(rows,data,True)
        self.assertEqual(out['state'],'review_required')
        self.assertEqual(out['pairs'][0]['warning_only_in_suspect_variants'],['expanded'])
        self.assertEqual(out['fixture_matched_expanded'],8)
        self.assertFalse(out['core_nonpartial_and_controls_passed'])

    def test_parser_probe_language_only_unknown_not_reported_as_complete(self):
        data,rows,_=self.parser_test_rows(); r=rows[-1]; f=compat.PARSER_FIXTURES[0]
        next(t for t in r['target_states'] if t['path']==f)['state']='unknown'
        r['nonpartial_targets']=3; r['matches']=[m for m in r['matches'] if m[1]!=f]
        out=compat.parser_summary(rows,data,True)
        row=next(v for t in out['targets'] if t['path']==f for v in t['variants'] if v['variant']=='catch_js_only')
        self.assertFalse(row['nonpartial_evidence']); self.assertEqual(len(row['missing']),2)
        self.assertFalse(out['promotion_authorized'])
        with self.assertRaises(ValueError): compat.parser_summary(rows[:-1],data,True)

    def test_parser_probe_executes_reviewed_snapshot_and_variants(self):
        data,rows,configs=self.parser_test_rows()
        by={r['variant']:r for r in rows}; seen=[]
        item={'version':'1.189.0','artifact_sha256':'synthetic','timeout_seconds':30}
        def fake(runner_obj,binary,item_arg,scope,work,config,ids,name):
            self.assertEqual((config,ids),configs[name]); self.assertGreater(item_arg['timeout_seconds'],0)
            self.assertEqual({p.name:p.read_bytes() for p in scope.targets('semgrep')},data)
            seen.append(name); return copy.deepcopy(by[name])
        with patch.object(compat,'operation_lock',return_value=nullcontext()), patch.object(compat,'_verified_runtime',return_value=(runner,Path('/synthetic/semgrep'),item)), patch.object(compat,'run_variant',side_effect=fake):
            out=compat.execute(None,[],fixtures=True,parser_probe=True)
        self.assertEqual(seen,list(configs)); self.assertEqual(out['state'],'matched')
        self.assertEqual(out['parser_probe']['fixture_expected_expanded'],8)

if __name__ == '__main__': unittest.main()
