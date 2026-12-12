"""File purpose: Regression tests for SENT-STD.3.5A completion.
Version/date: SENT-STD.3.5A / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D
Synthetic projects only; no external tools or services.
"""
import contextlib
import io
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from collections import Counter

import scanner_execution as contract
import security_runner as runner
import security_report as report
from standalone_scope import Scope, osv_lockfile_argument
from sentinel.cli import run_scan
from sentinel.config import Paths

ROOT = Path(__file__).resolve().parents[2]

class CompletionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.scope = Scope(self.root, ROOT, ROOT/'reports')

    def file(self, path, body='example'):
        p = self.root/path; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(body); return p

    def test_generated_artifacts_and_real_tests(self):
        for p in ['frontend/playwright-report/trace/assets/example.js', 'frontend/test-results/sample.ts', 'frontend/htmlcov/app.js', 'frontend/app.min.js', 'frontend/tests/example.spec.ts', 'frontend/src/app.ts', 'frontend/playwright-report/.env']:
            self.file(p)
        d = self.scope.summary()
        self.assertEqual(d['scanner_candidates']['semgrep'], ['frontend/src/app.ts', 'frontend/tests/example.spec.ts'])
        self.assertEqual(len(d['scanner_candidates']['gitleaks']), 7)
        self.assertEqual(d['file_classification']['generated_artifact'], 5)
        self.assertEqual(len(d['scanner_policy_exclusions']['semgrep']), 5)
        self.assertIn('frontend/playwright-report/.env', d['scanner_candidates']['gitleaks'])

    def test_requirements_variants_command_and_classification(self):
        paths = ['service/requirements.txt','service/requirements-dev.txt','service/requirements.lock','security/configs/tool/requirements-platform.txt','service/Dockerfile']
        for p in paths: self.file(p,'example==1.0')
        d = self.scope.summary(); details = {x['path']:x for x in d['manifest_details']}
        self.assertEqual(len(d['scanner_candidates']['osv']), 4)
        self.assertEqual(details[paths[1]]['context'], 'development_or_test')
        self.assertEqual(details[paths[3]]['context'], 'tooling')
        self.assertEqual(details[paths[4]]['reason'], 'container_assessment_not_enabled')
        with patch.multiple(runner, SCOPE=self.scope, REPORTS=self.root/'report'):
            argv, _ = runner._standalone_command('osv')
        self.assertIn('--lockfile=requirements.txt:'+str(self.root/paths[1]), argv)
        self.assertIn('--lockfile=requirements.txt:'+str(self.root/paths[3]), argv)
        self.assertEqual(osv_lockfile_argument(Path('/a:b/package-lock.json')), '--lockfile=:/a:b/package-lock.json')

    def npm(self):
        m = {'name':'fixture', 'version':'1.0.0','dependencies':{'sample':'^1.0.0'}}
        l = {'lockfileVersion':3,'packages':{'':m, 'node_modules/sample':{'version':'1.0.1'}}}
        return m,l

    def test_osv_native_group_source_stays_inside_explicit_batch(self):
        a=self.file('requirements-dev.txt','example==1.0'); b=self.file('requirements-ci.txt','example==1.0')
        batch=('osv-scanner','scan','source',osv_lockfile_argument(a))
        with patch.object(runner,'SCOPE',self.scope):
            good={'results':[{'source':{'path':a.name},'packages':[]}]}
            self.assertEqual(runner._safe_report('osv',good,batch=batch)['results'][0]['source']['path'],a.name)
            for path in (str(b), '/outside/requirements.txt', '../requirements.txt', ''):
                bad={'results':[{'source':{'path':path},'packages':[]}]}
                with self.assertRaises(ValueError): runner._safe_report('osv',bad,batch=batch)

    def test_matching_npm_relationship_bound_to_fingerprint(self):
        m,l = self.npm(); manifest = self.file('web/package.json',json.dumps(m)); self.file('web/package-lock.json',json.dumps(l))
        d = self.scope.summary(); row = d['applicability']['osv']
        self.assertEqual(row['represented_manifest_count'],1); self.assertEqual(row['unselected_relevant_count'],0)
        self.assertEqual(row['selection'],'selected'); self.assertEqual(d['manifest_details'][1]['represented_by'],'web/package-lock.json')
        before = self.scope.fingerprint('osv',[])
        m['dependencies']['other']='1.0.0'; manifest.write_text(json.dumps(m))
        self.assertNotEqual(before,self.scope.fingerprint('osv',[]))
        row = self.scope.summary()['applicability']['osv']; self.assertEqual(row['represented_manifest_count'],0); self.assertEqual(row['selection'],'limited')
        self.assertEqual(row['unselected_details'][0]['reason'],'npm_lockfile_relationship_unverified')

    def test_npm_missing_entry_and_workspace_not_certified(self):
        m,l = self.npm(); del l['packages']['node_modules/sample']; self.file('web/package.json',json.dumps(m)); self.file('web/package-lock.json',json.dumps(l))
        self.assertEqual(self.scope.summary()['applicability']['osv']['represented_manifest_count'],0)
        m,l=self.npm(); m['workspaces']=['packages/*']; self.file('web/package.json',json.dumps(m)); self.file('web/package-lock.json',json.dumps(l))
        self.assertEqual(self.scope.summary()['applicability']['osv']['represented_manifest_count'],0)

    def test_npm_lock_outside_profile_not_represented(self):
        m,l=self.npm(); self.file('web/package.json',json.dumps(m)); self.file('web/package-lock.json',json.dumps(l))
        self.scope.profile={key: ['web/package.json'] for key in ['osv','semgrep','gitleaks','zizmor']}
        row=self.scope.summary()['applicability']['osv']; self.assertEqual(row['represented_manifest_count'],0); self.assertEqual(row['selection'],'limited')

    def test_gitleaks_exclusion_details_and_native_config(self):
        p=self.file('data/archive.zip'); self.file('.env')
        with p.open('wb') as f: f.truncate(10_000_001)
        row=self.scope.summary()['applicability']['gitleaks']
        self.assertEqual(row['unselected_reason_counts'], {'exceeds_gitleaks_10MB_limit':1})
        self.assertEqual(row['archive_contents_coverage'],'not_measured'); self.assertEqual(row['selection'],'limited')
        import tomllib
        cfg=tomllib.loads(self.scope.gitleaks_config(ROOT/'security/configs/gitleaks/gitleaks.toml'))
        self.assertTrue(any(re.search(x,str(p)) for x in cfg['allowlists'][-1]['paths']))
        self.assertFalse(any(re.search(x,str(self.root/'.env')) for x in cfg['allowlists'][-1]['paths']))

    def test_context_keeps_severity_and_identity(self):
        cases={'backend/.env':'environment_configuration','.env.production.example':'example_configuration','tests/test_auth.py':'test_source_or_fixture','frontend/playwright-report/asset.js':'generated_artifact','analysis/example_audit.json':'report_or_log','tools/build.py':'tooling','src/main.py':'application_source'}
        for path, expected in cases.items():
            item=report.parse_gitleaks([{'RuleID':'example','File':str(self.root/path),'StartLine':1}])[0]
            self.assertEqual(report.finding_context(item,self.root),expected)
            self.assertEqual(item['severity'],'high'); self.assertEqual(item['status'],'Open')
        item=report.parse_gitleaks([{'RuleID':'example','File':'/outside/.env','StartLine':1}])[0]
        self.assertEqual(report.finding_context(item,self.root),'unknown')

    def test_exact_duplicate_normalized_findings_only(self):
        a={'path':'a.py','check_id':'sample','start':{'line':1},'extra':{'severity':'WARNING'}}
        b={**a,'path':'b.py'}
        data={'results':[a,a,b],'analysis_warnings':[]}
        self.assertEqual(contract.unique_results('semgrep',data)['results'],[a,b])
        p={'package':{'name':'example','version':'1','ecosystem':'PyPI'},'vulnerabilities':[{'id':'TEST'},{'id':'TEST'}]}
        data={'results':[{'source':{'path':'a.txt'},'packages':[p]},{'source':{'path':'b.txt'},'packages':[p]}]}
        self.assertEqual(contract.finding_count('osv',contract.unique_results('osv',data)),2)

    def test_report_context_and_advisory_groups_keep_provenance(self):
        self.file('src/app.py'); self.file('requirements.txt','example==1.0'); self.file('requirements-dev.txt','example==1.0')
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        dest = Path(tmp.name)
        (dest/'osv').mkdir(); (dest/'gitleaks').mkdir()
        group = lambda path: {'source': {'path':str(self.root/path)}, 'packages':[{'package':{'name':'example','version':'1.0','ecosystem':'PyPI'},'vulnerabilities':[{'id':'TEST-1','severity':'HIGH'}]}]}
        (dest/'osv/results.json').write_text(json.dumps({'results':[group('requirements.txt'),group('requirements-dev.txt')]}))
        (dest/'gitleaks/results.json').write_text(json.dumps([{'RuleID':'fixture','File':str(self.root/'.env'),'StartLine':1}]))
        (dest/'run-status.json').write_text(json.dumps({'mode':'quick','tools':[{'tool':name,'state':'completed_with_findings','input_fingerprint':'test-fingerprint'} for name in ['osv','gitleaks']]}))
        (dest/'exceptions.json').write_text(json.dumps({'schema':'SEC-3.0-exceptions-v1','exceptions':[]}))
        (dest/'statuses.json').write_text(json.dumps({'schema':'SEC-3.0-finding-status-v1','statuses':[]}))
        with patch.object(report,'_current_fingerprint',return_value='test-fingerprint'):
            summary=report.generate_report(dest,project_root=self.root,applicability=self.scope.applicability(),exception_path=dest/'exceptions.json',status_path=dest/'statuses.json')
        self.assertEqual(len(summary['dependency_advisory_groups']),1)
        self.assertEqual(len(summary['dependency_advisory_groups'][0]['locations']),2)
        self.assertEqual(len(summary['dependency_advisory_groups'][0]['finding_ids']),2)
        self.assertEqual(summary['finding_context_counts']['environment_configuration'],1)
        self.assertEqual(summary['finding_context_counts']['dependency_development_or_test'],1)
        self.assertIn('Context | Evidence', (dest/'security-summary.md').read_text())
        self.assertEqual(summary['coverage'],'incomplete')

    def test_discovery_and_preview_separate_status(self):
        self.file('src/app.py'); self.file('src/app.html')
        paths=Paths(ROOT).with_project(self.root,base=ROOT)
        stream=io.StringIO()
        with contextlib.redirect_stdout(stream), patch('sentinel.cli._scope_ready',return_value=True), patch('sentinel.cli._approve',return_value=False):
            self.assertEqual(run_scan(paths,'semgrep',yes=False,no_interactive=True),2)
        self.assertIn('applicability=applicable | selection=limited',stream.getvalue())

if __name__ == '__main__': unittest.main()
