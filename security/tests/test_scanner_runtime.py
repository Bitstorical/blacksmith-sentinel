"""File purpose: Offline regression tests for approved scanner runtime isolation.
Version/date: SENT-STD.2.1 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D
"""
import hashlib
import importlib.util
import json
import os
import platform
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sentinel.config import Paths
from sentinel.services.semgrep_updates import _lock_helper
from sentinel.services.versions import _load_runner, VersionService, VersionRecord
from sentinel.services.updates import UpdateService

ROOT = Path(__file__).resolve().parents[2]


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.helper = _lock_helper(Paths(ROOT))
        self.runner = _load_runner(Paths(ROOT))
        self.manifest = self.runner.load_manifest(ROOT / 'security/configs/tools.json')
        self.item = {**self.manifest['tools']['semgrep'], **self.manifest['tools']['semgrep']['platforms']['darwin-arm64']}

    def test_approved_lock_independent_of_app_python(self):
        with patch.object(self.helper, 'current_python', return_value='3.14'), patch.object(self.helper, 'platform_id', return_value='darwin-arm64'):
            path = ROOT / self.item['requirements_ci']
            self.assertEqual(self.helper.runtime_version(self.item), '3.12')
            self.assertEqual(self.helper.validate_lock(path, self.item, self.item, python_version='3.12')[1], self.item['artifact_sha256'])
            with self.assertRaises(self.helper.LockError):
                self.helper.validate_lock(path, self.item, self.item)

    def test_runtime_header_requires_approved_hash(self):
        with self.assertRaisesRegex(self.helper.LockError, 'digest/path'):
            self.helper.approved_python(ROOT / self.item['requirements_ci'], '0' * 64)

    def test_runner_uses_lock_runtime_even_if_app_newer(self):
        with patch.object(self.runner, '_semgrep_lock_helper', return_value=self.helper), patch.object(self.helper, 'current_python', return_value='3.14'), patch.object(self.helper, 'platform_id', return_value='darwin-arm64'):
            self.assertEqual(self.runner.validate_semgrep_dependency_lock(self.item), self.item['artifact_sha256'])
            with patch.object(self.helper, 'resolve_runtime', return_value='/opt/homebrew/bin/python3.12') as resolve:
                self.assertEqual(self.runner.semgrep_runtime(self.item), ('3.12', '/opt/homebrew/bin/python3.12'))
                resolve.assert_called_once_with('3.12')

    def test_wrong_platform_still_rejected(self):
        with patch.object(self.helper, 'platform_id', return_value='linux-amd64'):
            with self.assertRaises(self.helper.LockError):
                self.helper.validate_lock(ROOT / self.item['requirements_ci'], self.item, self.item, python_version='3.12')

    def test_probe_selects_matching_interpreter_and_filters_relative_path(self):
        with tempfile.TemporaryDirectory() as temp:
            runtime = Path(temp) / 'python3.12'
            runtime.write_text('synthetic; never execute')
            runtime.chmod(0o700)
            payload = ['cpython', [3,12], platform.system(), platform.machine(), True]
            def probe(argv, **kwargs):
                self.assertEqual(argv[1:3], ['-I', '-c'])
                self.assertEqual(kwargs['cwd'], ROOT)
                self.assertNotIn('PYTHONPATH', kwargs['env'])
                self.assertNotIn('TEST_API_KEY', kwargs['env'])
                return subprocess.CompletedProcess(argv, 0, json.dumps(payload if argv[0] == str(runtime) else ['cpython',[3,14],platform.system(),platform.machine(),True]), '')
            with patch.object(self.helper, 'current_python', return_value='3.14'), patch.dict(os.environ, {'PATH': 'relative:' + temp, 'PYTHONPATH':'evil','TEST_API_KEY':'fixture'}, clear=True), patch.object(self.helper.subprocess, 'run', side_effect=probe):
                self.assertEqual(self.helper.resolve_runtime('3.12'), str(runtime))

    def test_missing_runtime_has_actionable_guidance_no_download(self):
        with patch.object(self.helper, 'current_python', return_value='3.14'), patch.object(self.helper.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, '[]', '')):
            with self.assertRaisesRegex(self.helper.LockError, 'brew install python@3.12'):
                self.helper.resolve_runtime('3.12')

    def test_resolution_uses_selected_runtime_in_disposable_venv(self):
        with tempfile.TemporaryDirectory() as temp:
            destination = Path(temp) / 'resolution'
            def run(argv, **kwargs):
                self.assertEqual(argv, ['/trusted/python3.12','-I','-m','venv',str(destination)])
                self.assertEqual(kwargs['cwd'], ROOT)
                executable = destination / 'bin/python'
                executable.parent.mkdir(parents=True)
                executable.write_text('synthetic interpreter')
                executable.chmod(0o700)
                return subprocess.CompletedProcess(argv,0,'','')
            self.assertEqual(self.helper.resolution_python('/trusted/python3.12',destination,runner=run),str(destination / 'bin/python'))

    def test_resolution_venv_failure_is_explicit(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(self.helper.LockError, 'temporary scanner resolution venv'):
                self.helper.resolution_python('/trusted/python3.12',Path(temp)/'resolution',runner=lambda *a, **kw: subprocess.CompletedProcess([],1,'',''))

    def test_missing_runtime_does_not_hide_installed_readiness(self):
        row = VersionRecord('semgrep','1.187.0','1.187.0',ready=True,runtime='Python 3.12 / blocked',runtime_available=False)
        VersionService(Paths(ROOT), fetcher=lambda _: {'info': {'version':'1.189.0'}}).latest([row])
        self.assertTrue(row.ready)
        self.assertEqual(row.update,'runtime/approval blocked')

    def test_new_install_blocked_before_mutation(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as temp:
            paths = Paths(Path(temp))
            fake = SimpleNamespace(load_manifest=lambda *_:{}, verified_tool=lambda *_:self.item,
                                   semgrep_runtime=lambda *_: (_ for _ in ()).throw(ValueError('Python 3.12 required')))
            with patch('sentinel.services.updates._load_runner', return_value=fake), patch('sentinel.services.updates.VersionService.local', return_value=[VersionRecord('semgrep','not installed','1.187.0')]):
                result = UpdateService(paths)._install_locked('semgrep', repair=True)
            self.assertEqual(result.diagnostic,'runtime_unavailable')
            self.assertFalse(paths.tools.exists())


if __name__ == '__main__':
    unittest.main()
