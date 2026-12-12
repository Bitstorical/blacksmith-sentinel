"""File purpose: Verify the shared Sentinel launcher and Makefile entry points offline.
Version/date: v1.0.0 / 2026-12-04
Company: Blacksmith Labs
Owner: Habip.D

Only temporary repositories and a fake interpreter are used; no scans or installs.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
MODES = ('help', 'preflight', 'semgrep', 'gitleaks', 'gitleaks-history', 'osv', 'zizmor', 'quick', 'full', 'ai', 'report')


class SentinelLauncherTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='sentinel test ')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        shutil.copy2(ROOT / 'Makefile.sentinel', self.root / 'Makefile')
        shutil.copy2(ROOT / 'sentinel.sh', self.root / 'sentinel.sh')
        self.interpreter = self.root / '.sentinel/venv/bin/python'
        self.interpreter.parent.mkdir(parents=True)
        self.interpreter.write_text('#!/bin/sh\nif [ "$1" = "-c" ]; then exit "${FIXTURE_PROBE_EXIT:-0}"; fi\nprintf "%s\\n" "$PWD" "$@"\nexit "${FIXTURE_EXIT:-0}"\n')
        self.interpreter.chmod(0o700)
        self.env = {**os.environ, 'FIXTURE_EXIT': '0'}

    def call(self, *args, cwd=None):
        return subprocess.run(args, cwd=cwd or self.root, env=self.env,
                              capture_output=True, text=True, timeout=10)

    def test_standalone_preserves_console_arguments_and_root(self):
        result = self.call(str(self.root / 'sentinel.sh'), 'scan', 'semgrep', cwd=self.root.parent)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.splitlines(), [str(self.root.resolve()), '-m', 'sentinel', 'scan', 'semgrep'])

    def test_automation_uses_existing_runner_and_same_interpreter(self):
        result = self.call('./sentinel.sh', '--runner', 'preflight')
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.splitlines(), [str(self.root.resolve()), '-B', '-m', 'sentinel', '--runner', 'preflight'])

    def test_invalid_python_runtime_is_rejected_before_launch(self):
        self.env['FIXTURE_PROBE_EXIT'] = '1'
        result = self.call('./sentinel.sh', 'status')
        self.assertEqual(result.returncode, 2)
        self.assertIn('Python 3.11+', result.stderr)
        self.assertEqual(result.stdout, '')

    def test_runner_exit_status_is_preserved(self):
        for code in ('1', '2'):
            self.env['FIXTURE_EXIT'] = code
            result = self.call('./sentinel.sh', '--runner', 'preflight')
            self.assertEqual(result.returncode, int(code))

    @unittest.skipUnless(shutil.which('make'), 'make unavailable')
    def test_all_make_security_targets_delegate_without_menu(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                result = self.call('make', '--no-print-directory', f'security-{mode}')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines()[-6:], [str(self.root.resolve()), '-B', '-m', 'sentinel', '--runner', mode])

    @unittest.skipUnless(shutil.which('make'), 'make unavailable')
    def test_make_does_not_convert_failure_to_success(self):
        self.env['FIXTURE_EXIT'] = '2'
        result = self.call('make', '--no-print-directory', 'security-preflight')
        self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    unittest.main()
