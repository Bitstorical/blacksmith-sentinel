"""File purpose: SENT-STD.3.1 generic discovery and input selection tests.
Version/date: SENT-STD.3.5 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D
"""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'security/scripts'))
from standalone_scope import Scope, ScopeError
import security_runner as runner
from sentinel.cli import show_discovery, parser_factory
from sentinel.config import Paths


class GenericDiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve() / 'project'
        self.root.mkdir()
        self.install = self.root / 'sentinel-install'
        self.install.mkdir()
        self.scope = Scope(self.root, self.install, self.install / 'reports')

    def file(self, name, content='example'):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
        return p

    def test_recursive_mixed_language_candidates(self):
        names = ['api/routes/a.py', 'services/a.tsx', 'tests/t.py', 'drivers/main.cpp', 'modules/lib.rs', 'web/site.html', 'worker/main.go', 'main.java', 'backend/requirements.txt', 'web/package-lock.json', 'modules/Cargo.lock', 'worker/go.mod', 'web/package.json', 'backend/pyproject.toml', 'jvm/pom.xml', 'backend/requirements-dev.txt', '.github/workflows/ci.yml', 'module/.github/workflows/other.yaml', '.env']
        for n in names: self.file(n)
        report = self.scope.summary()
        self.assertEqual(report['discovered_files'], len(names))
        self.assertEqual(report['languages']['Python'], 2)
        self.assertEqual(report['languages']['Rust'], 1)
        self.assertEqual(report['languages']['Go'], 1)
        self.assertEqual(report['languages']['C++'], 1)
        self.assertEqual(report['scanner_candidates']['semgrep'], ['api/routes/a.py', 'services/a.tsx', 'tests/t.py'])
        self.assertEqual(len(report['scanner_candidates']['osv']), 5)
        self.assertIn('backend/requirements-dev.txt', report['manifests'])
        self.assertIn('backend/requirements-dev.txt', report['scanner_candidates']['osv'])
        self.assertIn('web/package.json', report['manifests'])
        self.assertEqual(report['workflow_candidates'], ['.github/workflows/ci.yml', 'module/.github/workflows/other.yaml'])
        self.assertEqual(report['scanner_candidates']['zizmor'], ['.github/workflows/ci.yml'])
        self.assertIn('.env', report['scanner_candidates']['gitleaks'])
        self.assertEqual(report['execution_coverage'], 'not_measured')
        self.assertEqual(report['git'], 'not_repository_root')

    def test_same_semgrep_candidates_for_execution_and_fingerprint(self):
        source = self.file('core/logic.py', 'print(1)')
        ignored = self.file('.semgrepignore', 'none')
        asset = self.file('assets/large.bin')
        with asset.open('wb') as out: out.truncate(10_000_001)
        cfg = ROOT / 'security/configs/semgrep/sentinel.yml'
        before = self.scope.fingerprint('semgrep', [cfg])
        with patch.multiple(runner, SCOPE=self.scope, REPORTS=self.install/'reports'):
            args, _ = runner._scanner_command('semgrep')
            self.assertEqual(args[args.index('--no-git-ignore')+1:], [str(source)])
            self.assertEqual(runner._fingerprint_with_reason('semgrep'), (before, None))
        asset.write_bytes(b'unrelated bytes')
        self.assertEqual(before, self.scope.fingerprint('semgrep', [cfg]))
        source.write_text('print(2)')
        after = self.scope.fingerprint('semgrep', [cfg])
        self.assertNotEqual(before, after)
        ignored.write_text('core/logic.py')
        self.assertNotEqual(after, self.scope.fingerprint('semgrep', [cfg]))

    def test_large_source_still_fails_fingerprint(self):
        p = self.file('large.py')
        with p.open('wb') as out: out.truncate(10_000_001)
        self.assertIn(p, self.scope.targets('semgrep'))
        with self.assertRaises(ScopeError): self.scope.fingerprint('semgrep', [])

    def test_profile_candidates_and_all_project_inventory(self):
        self.file('service/a.py'); self.file('other/b.py'); self.file('service/requirements.txt')
        self.scope.profile = {'semgrep': ('service',), 'gitleaks': ('service',), 'osv': ('service/requirements.txt',), 'zizmor': ('.github/workflows',)}
        info = self.scope.summary()
        self.assertEqual(info['languages'], {'Python':2})
        self.assertEqual(info['scanner_candidates']['semgrep'], ['service/a.py'])
        self.assertEqual(info['scanner_candidates']['gitleaks'], ['service/a.py','service/requirements.txt'])
        digest = self.scope.fingerprint('semgrep', [])
        self.file('other/b.py', 'changed')
        self.assertEqual(digest, self.scope.fingerprint('semgrep', []))

    def test_exclusions_and_blockers_visible_but_execution_stays_fail_closed(self):
        self.file('safe.py'); self.file('node_modules/pkg/index.js'); self.file('.venv-local/lib/a.py'); self.file('sentinel-install/internal.py')
        self.file('nested/.git/HEAD'); self.file('nested/a.py')
        (self.root/'link.py').symlink_to(self.root/'safe.py')
        info = self.scope.summary()
        self.assertEqual(info['files'], ['safe.py'])
        self.assertEqual(info['state'], 'blocked')
        self.assertEqual({row['path'] for row in info['blockers']}, {'link.py', 'nested'})
        self.assertEqual({row['path'] for row in info['excluded_entries']}, {'node_modules', '.venv-local', 'sentinel-install'})
        with self.assertRaises(ScopeError): self.scope.targets('semgrep')

    def test_nonregular_and_entry_limit(self):
        os.mkfifo(self.root/'pipe')
        self.assertEqual(self.scope.summary()['state'], 'blocked')
        (self.root/'pipe').unlink()
        self.file('a.py'); self.file('b.py')
        with patch('standalone_scope.MAX_ENTRIES', 1):
            self.assertEqual(self.scope.summary()['state'], 'blocked')
            with self.assertRaises(ScopeError): self.scope.files()

    def test_empty_and_containing_git_repository(self):
        self.assertEqual(self.scope.summary()['scanner_candidates']['semgrep'], [])
        subprocess.run(['git','init','-q',str(self.root)], check=True)
        self.assertEqual(self.scope.summary()['git'], 'repository_root')
        sub = self.root / 'backend'; sub.mkdir()
        self.assertEqual(Scope(sub, self.install, self.install/'reports').summary()['git'], 'repository_subdirectory')

    def test_menu_discovery_keeps_existing_profile_and_does_not_scan(self):
        from sentinel.console import interactive
        paths = Paths(self.install).with_project(self.root)
        with patch("sentinel.console.choice", side_effect=["8", "4", "0", "0"]), patch("sentinel.console.pause"), patch("sentinel.cli.show_discovery", return_value=0) as preview, patch("sentinel.services.engine.SecurityService.scan") as scan, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(interactive(paths), 0)
        preview.assert_called_once_with(paths, profile=None)
        scan.assert_not_called()

    def test_cli_read_only_and_blocked_exit(self):
        self.file('api/main.py')
        paths = Paths(self.install).with_project(self.root)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(show_discovery(paths, as_json=True), 0)
        self.assertEqual(json.loads(out.getvalue())['scanner_candidates']['semgrep'], ['api/main.py'])
        self.assertFalse(paths.project_report_root.exists())
        (self.root/'link.py').symlink_to(self.root/'api/main.py')
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(show_discovery(paths, as_json=True), 2)
        self.assertEqual(json.loads(out.getvalue())['state'], 'blocked')
        self.assertEqual(parser_factory().parse_args(['targets','discover','--json']).targets_action, 'discover')


if __name__ == '__main__': unittest.main()
