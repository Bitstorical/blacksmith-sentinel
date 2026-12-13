"""File purpose: Paired benchmark regression tests; no native scans.
Version/date: SENT-UX.1.3A / 2026-12-13
Company: Black < Smith Labs
Owner: Habip.D
"""
import copy
from contextlib import redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import run_kp_comparative_performance as p


class PairedPerformanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        doc,meta,cls.packs,_=p.k.read_pack()
        cls.cases=[c for c in doc['cases'] if c['scanner']=='semgrep']
        old={x['id'] for x in p.b.archived_catalog()['semgrep']['rules']}
        new=set(meta['rule_ids']);cls.allowed={'A':old,'B':old|new,'C':new}
        cls.identity={'host':'mock-host'}; cls.hashes={'runner':'mock-hash'};cls.details={'host':'mock-details'}
        cls.rows={}
        for name in 'AB':
            records=[{'case_id':c['id'],'rule_id':c['rule'],'line':1,'within_label':True} for c in cls.cases if c['expected'] and c['rule'] in cls.allowed[name]]
            hits={r['case_id']:1 for r in records}
            coverage={c['path']:{'state':'partial' if c['id'] in ('B117','B118','B119','B120') else 'native_target_reported'} for c in cls.cases}
            rows=p.b.score_cases(cls.cases,hits,coverage,True)
            cls.rows[name]={'scanner':'semgrep','variant':name,'config_sha256':p.b.digest(cls.packs[name]),'accepted':True,'scanner_version':'1.189.0',
                'execution_state':'completed_partial_with_findings','native_findings':len(records),'native_warnings':4,'other_rule_records_outside_label_scope':0,
                'summary':p.b.summarize(rows),'kp_extension_summary':p.b.summarize([x for x in rows if x.get('family')]),
                'legacy_semgrep_summary':p.b.summarize([x for x in rows if not x.get('family')]),'cases':rows,'native_records':records,
                'input_fingerprint':'a'*64,'wall_seconds':2.0,'child_cpu_seconds':1.9,'native_batch_seconds':1.1}
        sig={v:p.validate_variant(cls.rows[v],v,cls.cases,cls.packs[v],cls.allowed[v]) for v in 'AB'}
        cls.inputs=(cls.identity,sig,cls.cases,cls.packs,cls.allowed,{})

    def data(self,name):
        return {'identity':self.identity,'host_details':self.details,'code_hashes':self.hashes,'candidate_manifest_sha256':p.k.PACK_SHA256,
                'row':copy.deepcopy(self.rows[name]),'resources':{'method':p.perf.MEMORY_METHOD,'waited_child_peak_rss_bytes':1000,'worker_peak_rss_bytes':500},
                'total_benchmark_wall_seconds':2.1,'worker_elapsed_seconds':2.2,'timestamp':'2026-12-13T11:00:00Z'}

    def sample(self,name='A',phase='measured',index=1,data=None):
        return p.collect_sample(data or self.data(name),name,phase,index,self.inputs,self.hashes,self.details)

    def series(self,n=5):
        return [self.sample(name,phase,index) for phase,index,name in p.schedule(n)]

    def test_schedule_alternates_and_excludes_warmups(self):
        schedule=list(p.schedule(5))
        self.assertEqual(schedule[:2],[('warmup',1,'A'),('warmup',1,'B')])
        self.assertEqual(''.join(x[2] for x in schedule[2:]),'ABBAABBAAB')
        samples=self.series()
        for s in samples[:2]: s['metrics']['wall_seconds']=99
        stats,cmp=p.compare_samples(samples,5)
        self.assertEqual(stats['A']['wall_seconds']['median'],2)
        self.assertEqual(cmp['wall_seconds']['median_change_percent'],0)
        self.assertEqual(len(cmp['wall_seconds']['paired_change_percent']),5)

    def test_proposed_limits_are_diagnostic(self):
        samples=self.series()
        for s in samples:
            if s['variant']=='B':
                s['metrics']['wall_seconds']=2.4
                s['metrics']['child_cpu_seconds']=2.3
                s['metrics']['waited_child_peak_rss_bytes']=1250
                s['metrics']['worker_peak_rss_bytes']=626
        _,cmp=p.compare_samples(samples,5)
        self.assertTrue(cmp['wall_seconds']['within_proposed_limit'])
        self.assertFalse(cmp['child_cpu_seconds']['within_proposed_limit'])
        self.assertTrue(cmp['waited_child_peak_rss_bytes']['within_proposed_limit'])
        self.assertFalse(cmp['worker_peak_rss_bytes']['within_proposed_limit'])
        self.assertIsNone(cmp['native_batch_seconds']['within_proposed_limit'])

    def test_incomplete_or_swapped_series_rejected(self):
        samples=self.series()
        for bad in (samples[:-1],samples[:2]+[samples[3],samples[2]]+samples[4:]):
            with self.assertRaises(ValueError): p.compare_samples(bad,5)

    def test_resource_invalid_values_rejected(self):
        for key,v in [('wall_seconds',0),('child_cpu_seconds',float('nan')),('worker_peak_rss_bytes',True),('waited_child_peak_rss_bytes',-1)]:
            d=self.data('A')
            (d['resources'] if key.endswith('_bytes') else d['row'])[key]=v
            with self.assertRaises(ValueError): self.sample(data=d)

    def test_config_host_code_and_method_drift_rejected(self):
        for path,key,value in [(None,'identity',{}),(None,'host_details',{}),(None,'code_hashes',{}),(None,'candidate_manifest_sha256','x'),('row','config_sha256','x'),('row','scanner_version','x'),('resources','method','x')]:
            d=self.data('A'); (d[path] if path else d)[key]=value
            with self.assertRaises(ValueError): self.sample(data=d)

    def test_input_fingerprint_is_not_required_to_equal_temporary_root(self):
        d=self.data('A');d['row']['input_fingerprint']='b'*64
        self.assertEqual(self.sample(data=d)['input_fingerprint'],'b'*64)

    def test_warning_and_record_location_drift_rejected(self):
        d=self.data('A');d['row']['native_warnings']+=1
        with self.assertRaisesRegex(ValueError,'drift'):self.sample(data=d)
        d=self.data('A');r=next(r for r in d['row']['native_records'] if len(next(c['source'] for c in self.cases if c['id']==r['case_id']).splitlines())>1)
        r['line']=2
        with self.assertRaisesRegex(ValueError,'drift'):self.sample(data=d)

    def test_case_outcome_and_label_drift_rejected(self):
        for field,value in [('source_sha256','z'),('output_outcome','unknown'),('matching_records',999)]:
            d=self.data('B');d['row']['cases'][0][field]=value
            with self.assertRaises(ValueError):self.sample('B',data=d)

    def test_unlabelled_record_is_not_silently_dropped(self):
        d=self.data('B');r=d['row']['native_records'][0];r['within_label']=False
        with self.assertRaisesRegex(ValueError,'label scope'):self.sample('B',data=d)

    def test_reference_byte_pinning(self):
        with tempfile.TemporaryDirectory() as tmp:
            file=Path(tmp).resolve()/'ref.json';file.write_bytes(b'{"x":1}')
            digest=p.b.digest(file.read_bytes());self.assertEqual(p.pinned_json(file,digest),{'x':1})
            file.write_bytes(b'{"x":1}\n')
            with self.assertRaises(ValueError):p.pinned_json(file,digest)

    def test_pinned_reference_rejects_symlink_ancestors(self):
        # Reproduce the macOS /var alias on any POSIX host. Only a trusted
        # test fixture directory may be canonicalized; production stays strict.
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve(); actual=root/'actual'; actual.mkdir()
            alias=root/'alias'; alias.symlink_to(actual, target_is_directory=True)
            file=actual/'ref.json'; file.write_bytes(b'{"x":1}')
            digest=p.b.digest(file.read_bytes())
            with self.assertRaises(OSError): p.pinned_json(alias/'ref.json',digest)
            self.assertEqual(p.pinned_json(alias.resolve()/'ref.json',digest),{'x':1})

    def run_cli(self,fail=False):
        stdout=io.StringIO()
        def run(name,reference):
            d=self.data(name)
            if fail and name=='B':d['row']['native_warnings']+=1
            if not fail and name=='B':d['row']['wall_seconds']=4
            return d
        with patch.object(p.sys,'argv',['run','--reference','before.json','--abc-reference','abc.json','--yes']),patch.object(p,'reference_inputs',return_value=self.inputs),patch.object(p,'check_host'),patch.object(p,'code_hashes',return_value=self.hashes),patch.object(p,'host_details',return_value=self.details),patch.object(p,'run_worker',side_effect=run),redirect_stdout(stdout),redirect_stderr(io.StringIO()):
            code=p.main()
        return code,json.loads(stdout.getvalue())

    def test_cli_measured_even_if_proposed_limit_exceeded(self):
        code,out=self.run_cli()
        self.assertEqual(code,0);self.assertEqual(out['state'],'measured');self.assertEqual(len(out['samples']),12)
        self.assertFalse(out['all_within_proposed_limits']);self.assertEqual(out['promotion'],'not_evaluated')

    def test_cli_failure_retains_prefix_without_statistics(self):
        code,out=self.run_cli(True)
        self.assertEqual(code,2);self.assertEqual(out['state'],'blocked_or_failed');self.assertEqual(len(out['samples']),1)
        self.assertNotIn('statistics',out);self.assertNotIn('comparison',out)

    def test_cli_requires_consent(self):
        with patch.object(p.sys,'argv',['run','--reference','before.json','--abc-reference','abc.json']),redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):p.main()

    def test_worker_uses_separate_process_and_preserves_native_deadlines(self):
        with patch.object(p.subprocess,'run',return_value=p.subprocess.CompletedProcess([],0,b'{"value":1}')) as run:
            d=p.run_worker('B',Path('/tmp/ref.json'))
            self.assertIn('--worker',run.call_args.args[0]);self.assertIn('B',run.call_args.args[0]);self.assertNotIn('timeout',run.call_args.kwargs)
            self.assertGreaterEqual(d['worker_elapsed_seconds'],0)


if __name__=='__main__':unittest.main()
