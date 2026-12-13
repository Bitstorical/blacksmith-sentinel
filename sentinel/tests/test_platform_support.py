"""File purpose: Platform capability and native Windows entry-point tests.
Version/date: SENT-STD.3.10B / 2026-12-13
Company: Blacksmith Labs
Owner: Habip.D
"""
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch
from contextlib import redirect_stderr
from io import StringIO

from sentinel.platform_support import host_error, require_supported_host, WINDOWS_GUIDANCE

ROOT = Path(__file__).resolve().parents[2]


class PlatformSupportTests(unittest.TestCase):
    def test_posix_platform_policy(self):
        for host in ('linux', 'darwin'):
            self.assertIsNone(host_error(host, True))
            self.assertIn('will not bypass', host_error(host, False))

    def test_native_windows_is_not_claimed_supported(self):
        for capable in (True, False):
            self.assertEqual(host_error('win32', capable), WINDOWS_GUIDANCE)
            self.assertIn('WSL2', WINDOWS_GUIDANCE)

    def test_other_platforms_fail_closed(self):
        self.assertIn('Unsupported Sentinel host', host_error('freebsd14', True))

    def test_guard_diagnostic_and_exit(self):
        with patch('sentinel.platform_support.sys.platform', 'win32'), redirect_stderr(StringIO()) as out:
            with self.assertRaises(SystemExit) as exc:
                require_supported_host()
            self.assertEqual(exc.exception.code, 2)
            self.assertIn(WINDOWS_GUIDANCE, out.getvalue())

    def test_real_host_entrypoints(self):
        # The Windows CI job proves a clean fail-closed boundary only, not Windows scanning.
        commands = (['-m', 'sentinel', '--version'],
                    ['security/tests/run_detection_benchmark.py', '--help'],
                    ['security/tests/run_standalone_regression.py', '--help'],
                    ['security/tests/compare_rule_compatibility.py', '--help'])
        for command in commands:
            with self.subTest(command=command):
                result = subprocess.run([sys.executable, '-B', *command], cwd=ROOT,
                                        capture_output=True, text=True, timeout=30)
                if sys.platform == 'win32':
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn(WINDOWS_GUIDANCE, result.stderr)
                    self.assertNotIn('Traceback', result.stderr)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertNotIn(WINDOWS_GUIDANCE, result.stderr)
