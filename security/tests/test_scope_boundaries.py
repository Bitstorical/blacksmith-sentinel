"""File purpose: Regression of canonical standalone scope, Git boundaries and live evidence display.
Version/date: SENT-STD.3.5 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

Synthetic, disposable projects; no native scanner installation or execution.
"""
import contextlib
import io
import json
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'security/scripts'))
from standalone_scope import Scope, ScopeError, _open_regular_nofollow
import security_runner as runner
from sentinel.config import Paths
from sentinel.cli import show_discovery, show_rules
from sentinel.rule_validation import (FIXTURES, EVIDENCE_NAME, snapshot, evaluate,
                                      digest, current_validation_status)


class ScopeBoundariesTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.project = self.base / 'Example project (local)'; self.project.mkdir()
        self.install = self.base / 'installation'
        shutil.copytree(ROOT/'security/configs', self.install/'security/configs')
        self.report = self.install/'reports'
        self.scope = Scope(self.project, self.install, self.report)
        self.config = self.install/'security/configs/gitleaks/gitleaks.toml'

    def file(self, name, content='example'):
        path = self.project/name; path.parent.mkdir(parents=True, exist_ok=True); path.write_text(content)
        return path

    def environment(self, name):
        path = self.project/name
        self.file(name+'/pyvenv.cfg', 'home = /usr/bin\n')
        self.file(name+'/lib/python3.12/site-packages/third_party.py')
        (path/'bin').mkdir()
        for n in ('python', 'python3', 'python3.12'):
            (path/'bin'/n).symlink_to('/usr/bin/python3')
        return path

    def test_legacy_runtime_ten_links_do_not_block(self):
        for name in ('sec34/validated-venv', 'sec34/validated-venv.pre-repair-backup', 'semgrep-venv'):
            self.environment('security/.tools/'+name)
        folder = self.project/'security/.tools/bin'; folder.mkdir()
        (folder/'semgrep').symlink_to('../semgrep-venv/bin/semgrep')
        self.file('security/custom_rule.py'); self.file('backend/api.py'); self.file('frontend/src/App.tsx')
        report = self.scope.summary()
        self.assertEqual(report['state'], 'discovered')
        self.assertEqual(report['blockers'], [])
        self.assertEqual(report['scanner_candidates']['semgrep'], ['backend/api.py','frontend/src/App.tsx','security/custom_rule.py'])
        self.assertEqual(report['excluded_entries'], [{'path':'security/.tools','reason':'legacy_scanner_runtime'}])

    def test_custom_virtualenv_and_cache_pruned(self):
        self.environment('runtime [local]+')
        self.file('backend/.pytest_cache/cached.py'); self.file('backend/site-packages/package.py')
        self.file('frontend/node_modules/pkg/index.js'); self.file('backend/main.py')
        row = self.scope.summary()
        self.assertEqual(row['files'], ['backend/main.py'])
        self.assertEqual(row['state'], 'discovered')
        self.assertIn({'path':'runtime [local]+','reason':'python_virtual_environment'}, row['excluded_entries'])

    def test_partial_venv_shape_does_not_hide_source_or_links(self):
        self.file('application/pyvenv.cfg'); self.file('application/main.py')
        (self.project/'application/bin').symlink_to(self.base, target_is_directory=True)
        report = self.scope.summary()
        self.assertEqual(report['state'], 'blocked')
        self.assertIn('application/main.py', report['files'])
        self.assertEqual(report['blockers'][0]['path'], 'application/bin')

    def test_explicit_runtime_root_is_rejected(self):
        path = self.environment('custom-env')
        scope = Scope(path, self.install, self.report)
        self.assertEqual(scope.summary()['state'],'blocked')
        with self.assertRaises(ScopeError): scope.targets('semgrep')

    def test_internal_and_external_links_still_block(self):
        self.file('backend/app.py')
        (self.project/'internal.py').symlink_to('backend/app.py')
        (self.project/'escape').symlink_to(self.base, target_is_directory=True)
        self.assertEqual({r['path'] for r in self.scope.summary()['blockers']}, {'internal.py','escape'})
        with self.assertRaises(ScopeError): self.scope.targets('gitleaks')

    def test_fingerprint_reader_never_follows_parent_symlink(self):
        self.file('backend/main.py')
        elsewhere=self.base/'elsewhere'; elsewhere.mkdir(); (elsewhere/'main.py').write_text('outside')
        shutil.rmtree(self.project/'backend'); (self.project/'backend').symlink_to(elsewhere,target_is_directory=True)
        with self.assertRaises(OSError):
            with _open_regular_nofollow(self.project/'backend/main.py') as stream:
                stream.read()

    def test_nested_repository_still_requires_explicit_scope(self):
        nested = self.project/'nested'; nested.mkdir()
        subprocess.run(['git','init','-q',str(nested)],check=True)
        self.file('nested/main.py')
        self.assertEqual(self.scope.summary()['blockers'][0]['path'], 'nested')
        selected = Scope(nested,self.install,self.report)
        self.assertEqual(selected.summary()['git'],'repository_root')
        self.assertEqual(selected.summary()['files'],['main.py'])

    def test_root_backend_frontend_without_scope_expansion(self):
        subprocess.run(['git','init','-q',str(self.project)],check=True)
        self.file('backend/api/main.py'); self.file('backend/tests/test_api.py')
        self.file('frontend/src/App.tsx'); self.file('.github/workflows/ci.yml')
        self.environment('security/.tools/semgrep-venv')
        self.assertEqual(self.scope.summary()['git'],'repository_root')
        for name,expected in [('backend',['api/main.py','tests/test_api.py']),('frontend',['src/App.tsx'])]:
            scope=Scope(self.project/name,self.install,self.report)
            data=scope.summary()
            self.assertEqual(data['git'],'repository_subdirectory')
            self.assertEqual(data['git_repository_root'],str(self.project))
            self.assertEqual(data['scanner_candidates']['semgrep'],expected)
            self.assertEqual(data['applicability']['gitleaks-history']['state'],'conditional')
            self.assertEqual(data['applicability']['zizmor']['state'],'not_applicable')
            self.assertFalse(scope.git_root())
            with patch.multiple(runner,SCOPE=scope,REPORTS=self.report):
                with self.assertRaisesRegex(runner.NotApplicable,'select its root explicitly'):
                    runner._standalone_command('gitleaks', historical=True)

    def test_ignored_runtime_changes_do_not_invalidate_fingerprints(self):
        self.file('backend/main.py'); venv=self.environment('custom-env')
        for name in ('semgrep','gitleaks'):
            before=self.scope.fingerprint(name,[])
            (venv/'lib/python3.12/site-packages/third_party.py').write_text('changed '+name)
            self.assertEqual(before,self.scope.fingerprint(name,[]))
        before=self.scope.fingerprint('gitleaks',[])
        self.file('backend/main.py','different')
        self.assertNotEqual(before,self.scope.fingerprint('gitleaks',[]))

    def test_generated_artifacts_are_scanner_specific(self):
        self.file('backend/app.py'); self.file('backend/tests/test_app.py'); self.file('backend/.env')
        self.file('frontend/dist/bundle.js'); self.file('frontend/dist/.env'); self.file('frontend/dist/package-lock.json')
        row=self.scope.summary()
        self.assertEqual(row['file_classifications']['backend/tests/test_app.py'],'test_source_or_fixture')
        self.assertEqual(row['file_classifications']['frontend/dist/bundle.js'],'generated_artifact')
        self.assertEqual(row['scanner_candidates']['semgrep'],['backend/app.py','backend/tests/test_app.py'])
        self.assertIn('frontend/dist/.env',row['scanner_candidates']['gitleaks'])
        self.assertIn('backend/.env',row['scanner_candidates']['gitleaks'])
        self.assertEqual(row['scanner_candidates']['osv'],[])
        self.assertTrue(row['scanner_policy_exclusions']['semgrep'])

    def test_manifest_reason_and_applicability_separation(self):
        for name in ('backend/app.py','backend/template.html','backend/site.css','backend/requirements.txt','backend/requirements.lock','backend/pyproject.toml','backend/requirements-dev.txt'):
            self.file(name)
        row=self.scope.summary(); semgrep=row['applicability']['semgrep']; osv=row['applicability']['osv']
        self.assertEqual((semgrep['state'],semgrep['applicability'],semgrep['selection']),('limited','applicable','limited'))
        self.assertEqual(semgrep['selected_languages'],{'Python':1})
        self.assertEqual(semgrep['unselected_languages'],{'CSS':1,'HTML':1})
        self.assertEqual(osv['candidate_count'],3)
        details={r['path']:r for r in row['manifest_details']}
        self.assertTrue(details['backend/requirements.txt']['selected'])
        self.assertEqual(details['backend/pyproject.toml']['reason'],'manifest_format_not_selected_by_current_adapter')
        self.assertEqual(row['execution_coverage'],'not_measured')

    def test_exact_gitleaks_native_pruning_and_rules_preserved(self):
        venv=self.environment('runtime [local]+'); self.file('security/.tools/old.py')
        self.file('security/source.py'); self.file('frontend/dist/.env'); self.file('runtime [local]+-legit/app.py')
        native=tomllib.loads(self.scope.gitleaks_config(self.config))
        base=tomllib.loads(self.config.read_text())
        self.assertEqual(native['rules'],base['rules']); self.assertEqual(native['extend'],base['extend'])
        patterns=native['allowlists'][-1]['paths']
        self.assertTrue(any(re.search(p,str(venv)) for p in patterns))
        self.assertTrue(any(re.search(p,str(venv/'bin/python')) for p in patterns))
        for path in ('security/source.py','frontend/dist/.env','runtime [local]+-legit/app.py'):
            self.assertFalse(any(re.search(p,str(self.project/path)) for p in patterns))
        history=tomllib.loads(self.scope.gitleaks_config(self.config,historical=True))
        self.assertEqual(history['allowlists'][:len(base['allowlists'])],base['allowlists'])

    def test_gitleaks_oversize_is_unselected_and_not_clean(self):
        p=self.file('large.bin'); self.file('.env')
        with p.open('wb') as f: f.truncate(10_000_001)
        row=self.scope.summary()['applicability']['gitleaks']
        self.assertEqual(row['state'],'limited')
        self.assertEqual(row['unselected_details'],[{'path':'large.bin','reason':'exceeds_gitleaks_10MB_limit'}])
        self.assertTrue(self.scope.fingerprint('gitleaks',[]))
        patterns=tomllib.loads(self.scope.gitleaks_config(self.config))['allowlists'][-1]['paths']
        self.assertTrue(any(re.search(x,str(p)) for x in patterns))

    def test_target_ignore_disclosed_without_false_completeness(self):
        self.file('.gitleaksignore','fixture:rule:1'); self.file('main.py'); self.file('.semgrepignore','main.py')
        data=self.scope.summary()['applicability']
        self.assertEqual(data['gitleaks']['state'],'limited')
        self.assertIn('.gitleaksignore',data['gitleaks']['reason'])
        self.assertTrue(data['semgrep']['policy_notes'])

    def test_git_revision_does_not_execute_worktree_status(self):
        subprocess.run(['git','init','-q',str(self.project)],check=True)
        self.file('backend/app.py')
        scope=Scope(self.project/'backend',self.install,self.report)
        with patch.multiple(runner,SCOPE=scope), patch.object(runner,'_scanner_env',return_value={}), patch.object(scope,'git_state',return_value='repository_subdirectory'), patch.object(runner.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'a'*40+'\n','')) as run:
            self.assertEqual(runner._revision(),{'commit':'a'*40,'working_tree_dirty':None})
        self.assertEqual(run.call_count,1); self.assertEqual(run.call_args.args[0],['git','rev-parse','HEAD'])

    def run_gitleaks(self, result_path, mutate=None):
        config={'binary':'gitleaks','version':'8.30.1','version_argument':'version','distribution':'release-archive','timeout_seconds':10}
        def fake(argv,stdout,stderr,timeout):
            self.assertEqual(argv[1:3],['dir',str(self.project)])
            self.assertNotIn('--follow-symlinks',argv)
            self.assertIn('--ignore-gitleaks-allow',argv)
            self.assertEqual(Path(argv[argv.index('--gitleaks-ignore-path')+1]).read_text(),'')
            native=tomllib.loads(Path(argv[argv.index('--config')+1]).read_text())
            self.assertTrue(any(re.search(x,str(self.project/'security/.tools')) for x in native['allowlists'][-1]['paths']))
            Path(argv[argv.index('--report-path')+1]).write_text(json.dumps([{'File':str(result_path),'RuleID':'fixture','StartLine':1,'Fingerprint':'fixture','Secret':'DO_NOT_PERSIST'}]))
            if mutate: mutate()
            return 1
        with patch.multiple(runner,ROOT=self.install,SECURITY=self.install/'security',REPORTS=self.report,SCOPE=self.scope), patch.object(runner,'verified_tool',return_value=config), patch.object(runner,'_scanner_binary',return_value='/fixture/gitleaks'), patch.object(runner,'_verified_native_install',return_value=True), patch.object(runner,'_version_matches',return_value=True), patch.object(runner.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'8.30.1','')), patch.object(runner,'_revision',return_value={}), patch.object(runner,'_scanner_env',return_value={}), patch.object(runner,'_execute_scanner',side_effect=fake):
            return runner._run_one({},'gitleaks')

    def test_gitleaks_execution_enforces_generated_config_and_redacts(self):
        p=self.file('backend/.env'); self.file('security/.tools/old.py')
        row=self.run_gitleaks(p)
        self.assertEqual(row['state'],'completed_with_findings',row)
        self.assertTrue(row['input_fingerprint']); self.assertEqual(row['execution']['candidate_count'],1)
        self.assertEqual(row['execution']['scope_policy'],'canonical_directory_pruning')
        self.assertNotIn('DO_NOT_PERSIST',(self.report/'gitleaks/results.json').read_text())

    def test_gitleaks_outside_result_never_replaces_previous(self):
        self.file('backend/.env'); p=self.file('security/.tools/old.py')
        previous=self.report/'gitleaks/results.json'; previous.parent.mkdir(parents=True); previous.write_text('[]')
        row=self.run_gitleaks(p)
        self.assertEqual(row['state'],'scanner_error',row)
        self.assertEqual(previous.read_text(),'[]')

    def test_gitleaks_changed_scope_invalidates_result(self):
        p=self.file('backend/.env'); self.file('security/.tools/old.py')
        row=self.run_gitleaks(p,mutate=lambda:self.file('backend/new.py'))
        self.assertEqual(row['state'],'scanner_error',row)
        self.assertIsNone(row['input_fingerprint'])
        self.assertEqual(row['fingerprint_issue'],'inputs_changed_during_scan')


class ValidationStatusTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve()/'installation'
        shutil.copytree(ROOT/'security/configs',self.root/'security/configs')
        shutil.copytree(ROOT/'security/tests/rule-fixtures',self.root/'security/tests/rule-fixtures')
        self.paths=Paths(self.root); self.paths.operation_directory.mkdir(parents=True)
        self.evidence=self.paths.operation_directory/EVIDENCE_NAME
        catalog,data,positive,negative,languages=snapshot(self.paths)
        result=evaluate({'version':'1.189.0','paths':{'scanned':list(FIXTURES)},'errors':[],
                         'results':[{'path':f,'check_id':r,'start':{'line':l}} for f,r,l in positive]},self.root,positive,negative,'1.189.0')
        self.row={**result,'schema':'sentinel-native-rule-validation-v1','validator_revision':'SENT-STD.3.3A',
                  'platform':f'{platform.system().lower()}-{platform.machine().lower()}',
                  'scope':'bundled_semgrep_fixtures_only','finished_at':'2026-12-12T00:00:00+00:00',
                  'scanner_version':'1.189.0','approved_lock_sha256':'a'*64,'native_exit_code':0,
                  'manifest_sha256':digest(self.paths.manifest.read_bytes()),'config_sha256':digest(data['sentinel.yml']),
                  'fixture_sha256':{f:digest(data[f]) for f in FIXTURES},'expected_rule_count':catalog['semgrep']['local_rule_count']}
        self.runner=Mock(); self.runner.verified_tool.return_value={'version':'1.189.0','artifact_sha256':'a'*64}
        self.runner._verified_semgrep_install.return_value=True

    def save(self, **changes):
        self.evidence.write_text(json.dumps({**self.row,**changes}))

    def status(self):
        with patch('sentinel.rule_validation._load_runner',return_value=self.runner), patch('subprocess.run') as run:
            result=current_validation_status(self.paths)
            run.assert_not_called()
        return result['state']

    def test_pending_and_current_pass(self):
        self.assertEqual(self.status(),'pending')
        self.save(); self.assertEqual(self.status(),'validated')

    def test_changed_config_and_fixtures_stale(self):
        self.save(); path=self.paths.security/'configs/semgrep/sentinel.yml'; old=path.read_bytes(); path.write_bytes(old+b'\n')
        self.assertEqual(self.status(),'stale'); path.write_bytes(old)
        path=self.paths.security/'tests/rule-fixtures/sentinel.py'; path.write_bytes(path.read_bytes()+b'\n')
        self.assertEqual(self.status(),'stale')

    def test_approval_change_and_missing_receipt_stale(self):
        self.save(); self.runner._verified_semgrep_install.return_value=False
        self.assertEqual(self.status(),'stale')
        self.runner._verified_semgrep_install.return_value=True
        self.paths.manifest.write_bytes(self.paths.manifest.read_bytes()+b'\n')
        self.assertEqual(self.status(),'stale')

    def test_failed_and_incomplete_evidence_never_validated(self):
        self.save(state='failed'); self.assertEqual(self.status(),'failed')
        self.save(positive_matched=25); self.assertEqual(self.status(),'unknown')
        self.evidence.write_text('{'); self.assertEqual(self.status(),'unknown')

    def test_cli_discovery_and_rules_use_current_evidence(self):
        self.save(); project=self.root.parent/'project'; project.mkdir(); (project/'main.py').write_text('pass')
        with patch('sentinel.rule_validation._load_runner',return_value=self.runner):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(show_rules(self.paths,as_json=True),0)
            self.assertEqual(json.loads(out.getvalue())['native_validation'],'validated')
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(show_discovery(self.paths.with_project(project),as_json=True),0)
            self.assertEqual(json.loads(out.getvalue())['rule_inventory']['native_validation'],'validated')


if __name__ == '__main__': unittest.main()
