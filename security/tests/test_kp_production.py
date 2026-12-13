"""File purpose: Production promotion and native identity/report contract regression.
Version/date: SENT-KP.7.3A / 2026-12-13
Company: Black < Smith Labs
Owner: Habip.D
"""
import json
from collections import Counter
from contextlib import ExitStack
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import run_kp_production as p
from security_report import redact, parse_semgrep, semgrep_rule_summary
from sentinel.rule_inventory import inspect_rules

b,k=p.b,p.k

class KPProductionTests(unittest.TestCase):
    def setUp(self):
        self.doc,self.meta,self.packs,self.dev=k.read_pack()
        self.new=set(self.meta['rule_ids'])
        self.old={r['id'] for r in b.archived_catalog()['semgrep']['rules']}
        self.allowed=self.old|self.new

    def test_exact_promoted_bytes_and_inventory(self):
        self.assertEqual(b.active_pack_state(),'promoted')
        self.assertEqual((b.ROOT/'security/configs/semgrep/sentinel.yml').read_bytes(),self.packs['B'])
        catalog=inspect_rules(b.ROOT)
        self.assertEqual({r['id'] for r in catalog['semgrep']['rules']},self.allowed)
        self.assertEqual(catalog['semgrep']['security_review_rule_count'],25)
        self.assertEqual(catalog['semgrep']['general_quality_rule_count'],4)
        self.assertEqual(catalog['semgrep']['rules'][:21],b.archived_catalog()['semgrep']['rules'])
        for r in catalog['semgrep']['rules'][21:]:
            self.assertIn(k.SOURCE_COMMIT,r['reference'])
            self.assertEqual(r['classification'],'security_related_review')

    def test_frozen_baseline_cannot_silently_scan_production(self):
        with self.assertRaisesRegex(ValueError,'Active baseline pack differs'):
            b.load_kp_baseline()
        self.assertEqual(len([c for c in b.load_kp_baseline(allow_promoted=True)['cases'] if c['scanner']=='semgrep']),208)

    def raw(self, ids):
        return {'results':[{'check_id':rid,'path':'test.py','start':{'line':i+1},'extra':{'severity':'WARNING','message':'token=private-value'}} for i,rid in enumerate(ids)],'errors':[]}

    def test_all_new_rule_ids_survive_normalizer_and_reporting(self):
        ids=sorted(self.new)
        with patch.object(b.runner,'SCOPE',None):
            retained=b.runner._normalize_semgrep(self.raw(['private.prefix.'+rid for rid in ids]))
        self.assertEqual([r['check_id'] for r in retained['results']],ids)
        self.assertNotIn('private',json.dumps(retained).replace('privately',''))
        self.assertTrue(p.report_contract(retained,self.allowed)['guidance_complete'])
        self.assertEqual(len({f['finding_id'] for f in parse_semgrep(retained)}),8)

    def test_legacy_rule_id_and_redaction_behavior_preserved(self):
        rid='legacy.prefix.sentinel.python-shell-command'
        raw=self.raw([rid]); raw['results'][0]['path']='sk-ABCDEFGHIJKLM.py'
        with patch.object(b.runner,'SCOPE',None):
            result=b.runner._normalize_semgrep(raw)['results'][0]
        self.assertEqual(result['check_id'],rid)
        self.assertEqual(result['path'],redact(raw['results'][0]['path']))
        self.assertNotIn('private-value',json.dumps(result))

    def test_unknown_candidate_ids_fail_closed(self):
        for rid in ('sentinel.kp.unknown','sentinel.kp.fla[REDACTED]','sentinel.kp.flask-debug-enabled.extra'):
            with self.subTest(rid=rid),patch.object(b.runner,'SCOPE',None),self.assertRaises(ValueError):
                b.runner._normalize_semgrep(self.raw([rid]))

    def test_unverified_inventory_cannot_preserve_candidate_id(self):
        with patch('sentinel.rule_inventory.inspect_rules',side_effect=ValueError('stale')),patch.object(b.runner,'SCOPE',None),self.assertRaises(ValueError):
            b.runner._normalize_semgrep(self.raw(['sentinel.kp.flask-debug-enabled']))

    def test_report_contract_rejects_missing_rule(self):
        with patch.object(b.runner,'SCOPE',None):
            retained=b.runner._normalize_semgrep(self.raw(sorted(self.new)[:-1]))
        with self.assertRaises(ValueError): p.report_contract(retained,self.allowed)

    def test_production_run_reads_actual_nested_scanner_report(self):
        # Exercise the real shared scanner_run, discovery, score calculation,
        # registry report path, normalizer, report contract and parity checks.
        # Mock only native execution and reference/host acquisition; no scanner
        # install, target execution, or operator report modification.
        cases=[c for c in self.doc['cases'] if c['scanner']=='semgrep']
        selected=[next(c for c in cases if c['rule']==rid and c['expected']) for rid in sorted(self.new)]
        native={'results':[{'check_id':c['rule'],'path':c['path'],'start':{'line':1},
                           'extra':{'severity':'WARNING','message':'Review trigger'}} for c in selected], 'errors':[]}
        coverage={c['path']:{'state':'native_target_reported'} for c in cases}
        scores=b.score_cases(cases,Counter(c['id'] for c in selected),coverage,True)
        expected={'scanner':'semgrep','variant':'B','config_sha256':b.digest(self.packs['B']),
                  'accepted':True,'scanner_version':'1.189.0','execution_state':'completed_with_findings',
                  'native_findings':8,'native_warnings':0,'other_rule_records_outside_label_scope':0,
                  'summary':b.summarize(scores),'cases':scores,
                  'kp_extension_summary':b.summarize([r for r in scores if r.get('family')]),
                  'legacy_semgrep_summary':b.summarize([r for r in scores if not r.get('family')]),
                  'native_records':[{'case_id':c['id'],'rule_id':c['rule'],'line':1,'within_label':True} for c in selected]}
        inputs=({}, {'B':p.p.detection_signature(expected)}, cases,self.packs,{'B':self.allowed},None)
        def fake_native(manifest,scanner):
            _,output=b.runner._standalone_command(scanner)
            self.assertEqual(output.relative_to(b.runner.REPORTS).as_posix(), 'semgrep/results.json')
            self.assertEqual(output.parent.parent.name,'semgrep')
            output.parent.mkdir(mode=0o700)
            # A decoy at the old wrong path must never be consumed.
            (output.parent.parent/'results.json').write_text('{}')
            retained=b.runner._normalize_semgrep(native)
            output.write_text(json.dumps(retained))
            rows=[{'path':c['path'],'state':'native_target_reported'} for c in cases]
            raw=''.join(json.dumps(r)+'\n' for r in rows).encode()
            sha=b.digest(raw); name=f'coverage-{sha}.jsonl';(output.parent/name).write_bytes(raw)
            return {'state':'completed_with_findings','input_fingerprint':'a'*64,'version':'1.189.0',
                    'finding_count':8,'warning_count':0,'execution':{'candidate_count':len(cases),
                    'batches_completed':1,'batches_planned':1,'source_coverage':{
                    'schema':'sentinel-source-coverage-v1','scanner':'semgrep','actual_analysis_coverage':'not_established',
                    'selected':len(cases),'accepted_batches':1,'state_counts':{'native_target_reported':len(cases)},
                    'inventory':{'file':name,'sha256':sha,'bytes':len(raw),'records':len(cases),'truncated':False}}}}
        with ExitStack() as stack:
            for name in ('SCOPE','REPORTS','PROJECT_REPORT_BASE','PROJECT_PROFILE'):
                stack.enter_context(patch.object(b.runner,name,getattr(b.runner,name)))
            stack.enter_context(patch.object(p.p,'reference_inputs',return_value=inputs))
            stack.enter_context(patch.object(p.p,'check_host'))
            stack.enter_context(patch.object(b.runner,'load_manifest',return_value={}))
            stack.enter_context(patch.object(b.runner,'_run_one',side_effect=fake_native))
            result=p.run(Path('unused-reference'),Path('unused-abc'))
        self.assertTrue(result['reference_detection_match'])
        self.assertEqual(result['production_report']['normalized_findings'],8)
        self.assertEqual(result['production_report']['candidate_rule_ids'],sorted(self.new))
        self.assertTrue(result['production_report']['guidance_complete'])

    def test_reviewed_out_of_label_cases_are_distinct_controls(self):
        source={c['id']:c for c in self.doc['cases']}
        self.assertIn('yaml.unsafe_load',source['B010']['source'])
        self.assertIn('verify_aud',source['K010']['source'])
        self.assertIn('verify_exp',source['K022']['source'])
        self.assertTrue(source['B010']['expected'])
        self.assertFalse(source['K010']['expected']);self.assertFalse(source['K022']['expected'])

if __name__=='__main__': unittest.main()
