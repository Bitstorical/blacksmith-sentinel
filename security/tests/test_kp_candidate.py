"""File purpose: Offline candidate pack integrity, isolation and comparison tests.
Version/date: SENT-KP.7.3 / 2026-12-13
Company: Black < Smith Labs
Owner: Habip.D
"""
import ast
from collections import Counter
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import run_kp_candidate as k


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.doc,self.meta,self.packs,self.dev=k.read_pack()
        self.cases=[x for x in self.doc['cases'] if x['scanner']=='semgrep']
        self.old={x['id'] for x in k.b.archived_catalog()['semgrep']['rules']}
        self.new=set(self.meta['rule_ids'])

    def test_pack_and_fixture_inventory(self):
        self.assertEqual(len(self.cases),208)
        self.assertEqual(len(self.old),21); self.assertEqual(len(self.new),8)
        self.assertFalse(self.old&self.new)
        self.assertEqual(len(self.dev),42)
        self.assertEqual(sum(x['expected'] for x in self.dev),21)
        for x in self.dev:
            if x['language']=='python': ast.parse(x['source'])
        self.assertTrue(all({x['expected'] for x in self.dev if x['rule']==rid}=={True,False} for rid in self.new))
        self.assertTrue(self.packs['B'].startswith(self.packs['A'].rstrip(b'\n')+b'\n'))
        self.assertEqual(k.b.digest(self.packs['A']),self.doc['kp_freeze']['baseline_files']['security/configs/semgrep/sentinel.yml'])

    def test_jwt_shadowing_fixture_contract(self):
        original = self.dev[:34]
        import hashlib
        import json
        self.assertEqual(hashlib.sha256(json.dumps(original, sort_keys=True, separators=(',', ':')).encode()).hexdigest(), '1006356c6c4e9744adb80ab2b25b9c707c203a7961a37d28c4b2aee984e7c88f')
        additional = self.dev[34:]
        self.assertEqual(len(additional), 8)
        for rid in ('sentinel.kp.jwt-time-validation-disabled', 'sentinel.kp.jwt-identity-validation-disabled'):
            cases = [c for c in additional if c['rule'] == rid]
            self.assertEqual([c['expected'] for c in cases], [False, False, True, True])
        # The failing fixture is preserved, not relabelled.
        case = next(c for c in original if c['id'] == 'D004')
        self.assertFalse(case['expected'])
        self.assertIn('def f(jwt,t,k)', case['source'])

    def test_candidate_is_outside_active_config(self):
        self.assertNotIn(k.PACK/'p1-semgrep.yml.txt',k.b.runner._standalone_configs('semgrep'))
        self.assertEqual(k.b.runner._standalone_configs('semgrep'),[k.b.ROOT/'security/configs/semgrep/sentinel.yml'])

    def test_tamper_reject(self):
        real=k.b.read_bounded
        for name in ('manifest.json',*self.meta['files']):
            with self.subTest(name=name):
                def changed(path,limit):
                    raw=real(path,limit)
                    return raw+b' ' if path==k.PACK/name else raw
                with patch.object(k.b,'read_bounded',side_effect=changed),self.assertRaises(ValueError): k.read_pack()

    def test_exact_dev_discovery(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d).resolve(); target=p/'target'; target.mkdir()
            k.b.materialize(target,self.dev)
            scope=k.b.Scope(target,k.b.ROOT,p/'reports')
            self.assertEqual({x.relative_to(target).as_posix() for x in scope.targets('semgrep')},{x['path'] for x in self.dev})
            k.b.verify_sources(target,self.dev)

    def test_normalize_label_and_prefix(self):
        c=next(x for x in self.cases if x['id']=='K010')
        other=next(x for x in self.cases if x['id']=='K013')['rule']
        rows={'results':[{'path':c['path'],'check_id':'tmp.prefix.'+other,'start':{'line':2}}]}
        actual=k.normalized_matches(rows,Path('/tmp/project'),[c],self.new)
        self.assertEqual(actual,[{'case_id':'K010','rule_id':other,'line':2,'within_label':False}])
        rows['results'][0]['check_id']='unknown.rule'
        with self.assertRaises(ValueError): k.normalized_matches(rows,Path('/tmp/project'),[c],self.new)

    def test_flask_rule_redaction_regression(self):
        from security_report import redact
        rid='sentinel.kp.flask-debug-enabled'
        self.assertEqual(redact(rid),'sentinel.kp.fla[REDACTED]')
        raw={'results':[{'check_id':'tmp.prefix.'+rid,'path':'cases/D001.py',
                         'start':{'line':1},'extra':{'severity':'WARNING','message':'token=private-value'}}], 'errors':[]}
        with patch.object(k.b.runner,'SCOPE',None):
            normalizer=k.b.runner._normalize_semgrep
            self.assertEqual(normalizer(raw)['results'][0]['check_id'],rid)
            safe=k.normalize_reviewed_semgrep(normalizer,raw,self.new)
        self.assertEqual(safe['results'][0]['check_id'],rid)
        self.assertEqual(safe['results'][0]['path'],'cases/D001.py')
        self.assertNotIn('private-value',json.dumps(safe))
        self.assertNotIn('tmp.prefix',json.dumps(safe))
        self.assertEqual(raw['results'][0]['check_id'],'tmp.prefix.'+rid)

    def test_reviewed_normalizer_rejects_redacted_or_unknown_ids(self):
        rid='sentinel.kp.flask-debug-enabled'
        for unknown in ('sentinel.kp.fla[REDACTED]', 'sentinel.kp.flask-debug-unrelated', rid+'.extra', None):
            with self.subTest(rule=unknown),patch.object(k.b.runner,'SCOPE',None):
                raw={'results':[{'check_id':unknown,'path':'cases/D001.py','start':{'line':1},'extra':{}}], 'errors':[]}
                with self.assertRaises(ValueError):
                    k.normalize_reviewed_semgrep(k.b.runner._normalize_semgrep,raw,self.new)
        with self.assertRaises(ValueError):
            k.reviewed_rule_id('prefix.'+rid, {rid,'kp.flask-debug-enabled'})

    def test_reviewed_normalizer_retains_native_validation(self):
        rid='sentinel.kp.flask-debug-enabled'
        raw={'results':[{'check_id':rid,'path':'cases/D001.py','start':{'line':0},'extra':{}}], 'errors':[]}
        with patch.object(k.b.runner,'SCOPE',None),self.assertRaises(ValueError):
            k.normalize_reviewed_semgrep(k.b.runner._normalize_semgrep,raw,self.new)
        raw['results'][0]['start']['line']=1
        with self.assertRaises(ValueError):
            k.normalize_reviewed_semgrep(lambda data,**kw:{'results':[]},raw,self.new)

    def test_reject_outside_source_and_location(self):
        c=self.dev[0];r={'path':'../other.py','check_id':c['rule'],'start':{'line':1}}
        with self.assertRaises(ValueError): k.normalized_matches({'results':[r]},Path('/tmp/project'),[c],self.new)
        r.update(path=c['path'],start={'line':999})
        with self.assertRaises(ValueError): k.normalized_matches({'results':[r]},Path('/tmp/project'),[c],self.new)

    def test_installation_target_rejected(self):
        with self.assertRaises(ValueError):
            k.execute_variant({},'C',self.packs['C'],self.dev,self.new,k.b.ROOT/'not-created',k.b.ROOT/'not-created')

    def test_scoped_override_restores_on_failure(self):
        original=k.b.runner._standalone_configs
        extractor=k.b.extract_findings
        normalizers=k.b.runner._NORMALIZERS
        with tempfile.TemporaryDirectory() as d:
            work=Path(d)
            def fail(*args):
                self.assertEqual(k.b.runner._standalone_configs('semgrep'),[work/'rules.yml'])
                self.assertIsNot(k.b.runner._NORMALIZERS,normalizers)
                self.assertEqual((work/'rules.yml').read_bytes(),self.packs['C'])
                raise ValueError('simulated failure')
            with patch.object(k.b,'scanner_run',side_effect=fail),self.assertRaises(ValueError):
                k.execute_variant({},'C',self.packs['C'],self.dev,self.new,work,k.b.Paths(k.b.ROOT).operation_directory/'test-only')
            self.assertIs(k.b.runner._standalone_configs,original)
            self.assertIs(k.b.extract_findings,extractor)
            self.assertIs(k.b.runner._NORMALIZERS,normalizers)

    def test_comparison_reconciles_unique_and_outside_label(self):
        case=next(x for x in self.cases if x['id']=='K001'); old=next(iter(self.old)); rid=case['rule']
        def row(hits,records):
            scored=k.b.score_cases([case],hits,{case['path']:{'state':'native_target_reported'}},True)
            return {'cases':scored,'native_records':records,'native_warnings':0,'kp_extension_summary':k.b.summarize(scored)}
        oldrec={'case_id':case['id'],'rule_id':old,'line':2,'within_label':False}
        newrec={'case_id':case['id'],'rule_id':rid,'line':2,'within_label':True}
        a=row({},[oldrec]);both=row({case['id']:1},[oldrec,newrec]);c=row({case['id']:1},[newrec])
        result=k.compare(a,both,c,self.old)
        self.assertEqual(result['new_detected_case_ids'],[case['id']])
        self.assertEqual(result['original_records_missing_in_B'],[])
        self.assertEqual(result['candidate_records_missing_in_B'],[])
        self.assertEqual(result['promotion'],'not_evaluated')

    def test_reference_drift_rejected(self):
        row={'execution_state':'completed_partial_with_findings','native_findings':2,'native_warnings':0,'other_rule_records_outside_label_scope':1,'summary':{},'cases':[]}
        ref={**row,'native_findings':1}
        with self.assertRaises(ValueError): k.assert_reference(row,ref)


if __name__=='__main__': unittest.main()
