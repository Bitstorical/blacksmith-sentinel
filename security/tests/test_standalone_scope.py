"""File purpose: Standalone project target and isolation regressions.
Version/date: Standalone baseline / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D
"""
import json
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'security/scripts'))
from standalone_scope import Scope, ScopeError
import security_runner as runner
from sentinel.config import Paths
from sentinel.projects import add, load, select

class StandaloneScopeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve() / 'project'; self.root.mkdir()
        self.install = self.root / 'sentinel-install'; self.install.mkdir()
        self.other = self.root.parent / 'other'; self.other.mkdir()
        self.source = self.root / 'example.py'; self.source.write_text('print(1)')
        self.lock = self.root / 'requirements.txt'; self.lock.write_text('example==1.0')
        self.workflow = self.root / '.github/workflows/check.yml'; self.workflow.parent.mkdir(parents=True); self.workflow.write_text('name: CI')
        (self.install/'internal.py').write_text('private installation')
        self.scope = Scope(self.root, self.install, self.install/'reports')

    def test_installation_excluded_and_discovery(self):
        self.assertEqual(self.scope.targets('osv'), [self.lock])
        self.assertEqual(self.scope.targets('zizmor'), [self.workflow])
        self.assertIn(self.source, self.scope.files())
        self.assertNotIn(self.install/'internal.py', self.scope.files())
        with patch.multiple(runner, SCOPE=self.scope, REPORTS=self.install/'reports'):
            args, _ = runner._scanner_command('semgrep')
            self.assertIn(str(self.source), args)
            self.assertNotIn(str(self.install/'internal.py'), args)
            args, _ = runner._scanner_command('osv')
            self.assertIn('--lockfile='+str(self.lock), args)

    def test_fingerprint_changes_only_when_target_changes(self):
        digest = self.scope.fingerprint('semgrep', [])
        (self.install/'internal.py').write_text('changed')
        self.assertEqual(digest, self.scope.fingerprint('semgrep', []))
        self.source.write_text('print(2)')
        self.assertNotEqual(digest, self.scope.fingerprint('semgrep', []))

    def test_escaping_symlink_blocks_scan(self):
        (self.root/'outside').symlink_to(self.other, target_is_directory=True)
        with self.assertRaises(ScopeError): self.scope.files()

    def test_nested_checkout_blocks_ambiguous_workspace(self):
        nested=self.root/'nested'; nested.mkdir(); (nested/'.git').mkdir()
        with self.assertRaises(ScopeError): self.scope.files()

    def test_dynamic_gitleaks_configuration_is_valid(self):
        data = tomllib.loads(self.scope.gitleaks_config(ROOT/'security/configs/gitleaks/gitleaks.toml'))
        self.assertTrue(data['extend']['useDefault'])
        self.assertTrue(any('sentinel' in p for p in data['allowlists'][-1]['paths']))

    def test_project_registry_preserves_installation(self):
        add(self.install, 'Example', str(self.other), base=self.install)
        self.assertEqual(load(self.install)['projects'][0]['name'], 'Example')
        selected=select(self.install,'Example')
        self.assertEqual(selected.scan_root,self.other)
        self.assertEqual(selected.root,self.install)
        self.assertNotEqual(selected.project_report_root, Paths(self.install).with_project(self.root).project_report_root)

if __name__ == '__main__': unittest.main()
