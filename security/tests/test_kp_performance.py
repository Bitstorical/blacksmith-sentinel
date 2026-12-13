"""File purpose: Offline regression tests for KP repeated resource baseline.
Version/date: SENT-UX.1.3A / 2026-12-13
Company: Black < Smith Labs
Owner: Habip.D
"""
import copy
from contextlib import redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
import platform
import resource
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import run_kp_performance as p


class KPPerformanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = p.b.load_kp_baseline(allow_promoted=True)
        cases = [c for c in cls.doc['cases'] if c['scanner'] == 'semgrep']
        coverage = {c['path']: {'state': 'partial' if c['id'] in ('B117','B118','B119','B120') else 'native_target_reported'} for c in cases}
        hits = {c['id']: 1 for c in cases if c['expected'] and not c.get('family')}
        rows = p.b.score_cases(cases, hits, coverage, True)
        cls.report = {'schema': 'sentinel-detection-benchmark-v1', 'timestamp': '2026-12-13T10:00:00+00:00',
            'state': 'measured', 'selected_scanners': ['semgrep'], 'release_gate': 'unchanged_not_evaluated',
            'corpus_version': cls.doc['version'], 'corpus_sha256': p.b.digest((p.b.CORPUS_SHA256+p.b.KP_CORPUS_SHA256).encode('ascii')),
            'kp_baseline': {'freeze_sha256': p.b.KP_FREEZE_SHA256, 'freeze': cls.doc['kp_freeze'], 'legacy_corpus_sha256': p.b.CORPUS_SHA256, 'extension_corpus_sha256': p.b.KP_CORPUS_SHA256},
            'config_sha256': {'semgrep': {'security/configs/semgrep/sentinel.yml': cls.doc['kp_freeze']['baseline_files']['security/configs/semgrep/sentinel.yml']}},
            'manifest_sha256': p.b.digest(p.b._read(p.b.runner.MANIFEST)),
            'host': {'system': platform.system(), 'machine': platform.machine(), 'python': platform.python_version()},
            'total_wall_seconds': 3.0, 'scanners': [{'scanner': 'semgrep', 'accepted': True, 'execution_state': 'completed_partial_with_findings',
            'scanner_version': '1.189.0', 'input_fingerprint': 'a'*64, 'native_findings': sum(hits.values()), 'native_warnings': 4,
            'other_rule_records_outside_label_scope': 0, 'wall_seconds': 2.7, 'child_cpu_seconds': 2.1, 'native_batch_seconds': 1.2,
            'summary': p.b.summarize(rows), 'cases': rows}]}
        cls.identity, cls.detection, _ = p.validate_report(cls.report, cls.doc)

    def data(self):
        return {'report': copy.deepcopy(self.report), 'resources': {'method': p.MEMORY_METHOD, 'waited_child_peak_rss_bytes': 40*1024**2, 'worker_peak_rss_bytes': 20*1024**2}, 'worker_elapsed_seconds': 3.1}

    def collect(self, data=None):
        return p.collect_sample(data if data is not None else self.data(), self.doc, self.identity, self.detection, 'measured', 1)

    def test_rss_platform_units_and_reject_invalid_values(self):
        self.assertEqual(p.rss_bytes(1024,'Darwin'),1024)
        self.assertEqual(p.rss_bytes(1024,'Linux'),1048576)
        for v,s in [(0,'Linux'),(-1,'Darwin'),(True,'Linux'),(1.0,'Linux'),(1,'Windows')]:
            with self.assertRaises(ValueError): p.rss_bytes(v,s)

    def test_real_fresh_worker_os_memory_smoke(self):
        # No scanner or fixture execution: a tiny benign child validates the OS API.
        code = 'import subprocess,sys,json; import run_kp_performance as p; subprocess.run([sys.executable,"-c","pass"],check=True); print(json.dumps(p.resource_sample()))'
        raw = subprocess.check_output([sys.executable,'-B','-c',code],cwd=Path(p.__file__).parent)
        values = json.loads(raw)
        self.assertEqual(values['method'],p.MEMORY_METHOD)
        self.assertGreater(values['waited_child_peak_rss_bytes'],0)
        self.assertGreater(values['worker_peak_rss_bytes'],0)

    def test_unique_temp_fingerprint_allowed(self):
        data = self.data(); data['report']['scanners'][0]['input_fingerprint']='b'*64
        self.assertEqual(self.collect(data)['input_fingerprint'],'b'*64)

    def test_manifest_or_runtime_drift_rejected(self):
        for kind in ('manifest','version','host'):
            data=self.data(); report=data['report']
            if kind=='manifest': report['manifest_sha256']='f'*64
            elif kind=='version': report['scanners'][0]['scanner_version']='1.190.0'
            else: report['host']['python']='3.12.99'
            with self.assertRaises(ValueError): self.collect(data)

    def test_same_aggregate_but_case_drift_rejected(self):
        data=self.data(); row=data['report']['scanners'][0]; rows=row['cases']
        a,b=[x for x in rows if x['expected'] and x.get('family')][:2]
        a['matching_records']=1; a['output_outcome']=a['evidence_conditioned_outcome']='tp'
        row['native_findings']+=1; row['summary']=p.b.summarize(rows)
        with self.assertRaisesRegex(ValueError,'Detection evidence drift'): self.collect(data)
        # Preserve aggregate, but move the match between case IDs.
        original=copy.deepcopy(data); ident,det,_=p.validate_report(original['report'],self.doc)
        a['matching_records']=0; a['output_outcome']=a['evidence_conditioned_outcome']='fn'
        b['matching_records']=1; b['output_outcome']=b['evidence_conditioned_outcome']='tp'
        self.assertEqual(row['summary'],p.b.summarize(rows))
        with self.assertRaisesRegex(ValueError,'Detection evidence drift'): p.collect_sample(data,self.doc,ident,det,'measured',1)

    def test_case_label_and_summary_tamper_rejected(self):
        for kind in ('source','summary','outcome','freeze'):
            data=self.data(); row=data['report']['scanners'][0]
            if kind=='source': row['cases'][0]['source_sha256']='0'*64
            elif kind=='summary': row['summary']['observed_output']['tp']+=1
            elif kind=='outcome': row['cases'][0]['output_outcome']='fn'
            else: data['report']['kp_baseline']['freeze_sha256']='0'*64
            with self.assertRaises(ValueError): self.collect(data)

    def test_partial_state_and_warning_drift_not_hidden(self):
        data=self.data(); data['report']['scanners'][0]['native_warnings']=5
        with self.assertRaisesRegex(ValueError,'Detection evidence drift'): self.collect(data)
        self.assertEqual(self.collect()['detection_sha256'],p.canonical_hash(self.detection))

    def test_bad_memory_and_time_rejected(self):
        for value in (0,-1,True,None):
            data=self.data(); data['resources']['waited_child_peak_rss_bytes']=value
            with self.assertRaises(ValueError): self.collect(data)
        data=self.data(); data['worker_elapsed_seconds']=float('nan')
        with self.assertRaises(ValueError): self.collect(data)

    def test_statistics_exclude_warmup(self):
        samples=[]
        for i in (100,1,2,3,4,5):
            s=self.collect(); s['phase']='warmup' if i==100 else 'measured'; s['metrics']={k:i for k in p.METRICS};samples.append(s)
        for stats in p.summarize(samples).values():
            self.assertEqual((stats['min'],stats['median'],stats['max'],stats['mean']),(1,3,5,3))

    def test_main_repeated_success_and_failure(self):
        with tempfile.TemporaryDirectory() as d:
            reference=Path(d).resolve()/'before.json';reference.write_text(json.dumps(self.report)); original=reference.read_bytes()
            argv=['run_kp_performance.py','--reference',str(reference),'--yes']
            for fail in (False,True):
                out=io.StringIO(); calls=[self.data() for _ in range(6)]
                if fail: calls[2]['report']['scanners'][0]['native_warnings']+=1
                # Simulate a frozen original checkout; worker is synthetic.
                with patch.object(sys,'argv',argv),patch.object(p.b,'active_pack_state',return_value='original'),patch.object(p,'run_worker',side_effect=calls) as worker,redirect_stdout(out),redirect_stderr(io.StringIO()):
                    result=p.main()
                report=json.loads(out.getvalue());self.assertEqual(reference.read_bytes(),original)
                if fail:
                    self.assertEqual(result,2);self.assertEqual(report['state'],'blocked_or_failed');self.assertNotIn('statistics',report);self.assertEqual(worker.call_count,3)
                else:
                    self.assertEqual(result,0);self.assertEqual(report['state'],'measured');self.assertEqual(worker.call_count,6);self.assertEqual(len(report['samples']),6);self.assertEqual(len(report['reference_partial_case_ids']),4)

    def test_worker_reuses_original_cli_and_reports_memory(self):
        def fake_main():
            self.assertEqual(sys.argv[1:], ['--kp-baseline', '--yes'])
            print(json.dumps(self.report))
            return 0
        out=io.StringIO()
        with patch.object(sys, 'argv', ['worker']), patch.object(p.b, 'main', side_effect=fake_main), patch.object(p, 'resource_sample', return_value=self.data()['resources']), redirect_stdout(out):
            self.assertEqual(p.worker(), 0)
        self.assertEqual(json.loads(out.getvalue())['report'], self.report)

    def test_subprocess_worker_failure_not_scored(self):
        with patch.object(p.subprocess, 'run', return_value=subprocess.CompletedProcess([], 2, b'{}')):
            with self.assertRaisesRegex(RuntimeError, 'returned 2'): p.run_worker()

    def test_consent_and_bounds(self):
        for args in (['--reference','x'],['--yes','--reference','x','--runs','4'],['--yes','--reference','x','--runs','21']):
            with patch.object(sys,'argv',['run_kp_performance.py']+args),redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as cm: p.main()
            self.assertEqual(cm.exception.code,2)


if __name__ == '__main__': unittest.main()
