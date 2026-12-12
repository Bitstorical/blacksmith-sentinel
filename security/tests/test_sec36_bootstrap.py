"""File purpose: SEC-3.6 offline Semgrep wheelhouse bootstrap regression tests.
Version/date: SENT-STD.2.1 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

Does not install software or access the network; mocks subprocess execution.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


class OfflineBootstrapTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        (self.root / 'security' / 'configs').mkdir(parents=True)
        self.lock = self.root / 'security' / 'configs' / 'lock.txt'
        self.lock.write_text('approved-test-lock\n')
        self.manifest = self.root / 'security' / 'configs' / 'tools.json'
        self.manifest.write_text(json.dumps({'tools': {'semgrep': {}}}))
        self.wheels = self.root / 'security' / '.tools' / 'release-candidates' / 'semgrep' / 'wheels'
        self.wheels.mkdir(parents=True)
        self.commands = []
        self.destination = self.root / 'security' / '.tools'
        self.binary = self.destination / 'semgrep-venv/bin/semgrep'
        self.receipt = self.destination / 'semgrep-receipt.json'
        self.link = self.destination / 'bin/semgrep'
        self.diagnostic = self.destination / 'last-bootstrap-semgrep.json'
        self.failure = None
        self.version = '1.185.0'
        self.version_stderr = ''
        self.version_exit = 0
        source_dir = Path(__file__).resolve().parents[1] / 'scripts'
        sys.path.insert(0, str(source_dir))
        self.addCleanup(lambda: sys.path.remove(str(source_dir)))
        spec = importlib.util.spec_from_file_location('sec36_bootstrap_fixture', source_dir / 'scanner_bootstrap.py')
        self.assertIsNotNone(spec)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.module = module

    def fake_run(self, command, **kwargs):
        self.commands.append(command)
        self.assertNotIn('PYTHONPATH', kwargs['env'])
        self.assertNotIn('FIXTURE_API_KEY', kwargs['env'])
        self.assertNotIn('PIP_INDEX_URL', kwargs['env'])
        self.assertEqual(kwargs['env']['PIP_CONFIG_FILE'], os.devnull)
        if 'venv' in command:
            dest = Path(command[-1]) / 'bin'
            self.assertFalse(dest.parent.exists(), 'must not reuse the previous venv')
            dest.mkdir(parents=True, exist_ok=True)
        elif 'pip' in command and 'install' in command:
            if self.failure == 'hash':
                raise subprocess.CalledProcessError(1, command, stderr='THESE PACKAGES DO NOT MATCH THE HASHES; do not retain private fixture text')
            if self.failure == 'timeout':
                raise subprocess.TimeoutExpired(command, 600)
            self.assertIn('--require-hashes', command)
            self.assertIn('--no-index', command)
            self.assertIn('--find-links', command)
            self.assertNotIn('https://pypi.org/simple', command)
            dest = self.root / 'security' / '.tools' / 'semgrep-venv' / 'bin' / 'semgrep'
            dest.write_text('#!/bin/sh\necho 1.185.0\n')
            dest.chmod(0o700)
        elif 'pip' in command and 'check' in command:
            if self.failure == 'dependencies':
                raise subprocess.CalledProcessError(1, command, stderr='incompatible dependencies')
        elif '--version' in command:
            self.assertEqual(kwargs['env']['NO_COLOR'], '1')
            self.assertEqual(kwargs['env']['TERM'], 'dumb')
            self.assertNotIn('FORCE_COLOR', kwargs['env'])
            self.assertEqual(kwargs['env']['PATH'].split(os.pathsep)[0], str(self.binary.parent))
            return SimpleNamespace(returncode=self.version_exit, stdout=self.version, stderr=self.version_stderr)
        return SimpleNamespace(returncode=0, stdout='', stderr='')

    def _bootstrap(self):
        item = {'binary': 'semgrep', 'version': '1.185.0',
                'requirements_ci': str(self.lock.relative_to(self.root)),
                'artifact_sha256': hashlib.sha256(self.lock.read_bytes()).hexdigest()}
        with patch.object(self.module, 'ROOT', self.root), \
             patch.object(self.module, 'MANIFEST', self.manifest), \
             patch.object(self.module, 'preflight', return_value=['semgrep']), \
             patch.object(self.module, 'verified_tool', return_value=item), \
             patch.object(self.module, 'semgrep_runtime', return_value=('3.12', '/trusted/python3.12')), \
             patch.object(self.module.subprocess, 'run', side_effect=self.fake_run), \
             patch.dict(os.environ, {'SENTINEL_APPROVED_WHEELHOUSE': str(self.wheels), 'PYTHONPATH': '/untrusted', 'FIXTURE_API_KEY': 'synthetic-only', 'PIP_INDEX_URL': 'https://invalid.example', 'FORCE_COLOR': '1'}, clear=True):
            return self.module.bootstrap('semgrep')

    def test_preverified_wheelhouse_is_consumed_without_redownload(self):
        bindir = self._bootstrap()
        self.assertTrue((bindir / 'semgrep').is_symlink())
        receipt = json.loads((self.root / 'security' / '.tools' / 'semgrep-receipt.json').read_text())
        self.assertEqual(receipt['version'], '1.185.0')
        self.assertEqual(len(self.commands), 4)
        self.assertEqual(self.commands[0][0], '/trusted/python3.12')
        self.assertIn('check', self.commands[2])
        self.assertEqual(json.loads(self.diagnostic.read_text())['state'], 'completed')

    def test_external_symlink_wheelhouse_refused(self):
        outside = self.root / 'outside'
        outside.mkdir()
        self.wheels.rmdir()
        self.wheels.symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(Exception, 'unsafe_approved_wheelhouse'):
            self._bootstrap()

    def _old_install(self):
        self.binary.parent.mkdir(parents=True)
        self.binary.write_text('old scanner')
        self.binary.chmod(0o700)
        self.link.parent.mkdir(parents=True)
        self.link.symlink_to(self.binary)
        self.receipt.write_text('old receipt')
        (self.binary.parent.parent / 'old-only-package').write_text('must not leak into new install')

    def _assert_old_restored(self):
        self.assertEqual(self.binary.read_text(), 'old scanner')
        self.assertEqual(self.receipt.read_text(), 'old receipt')
        self.assertEqual(self.link.resolve(), self.binary)
        self.assertTrue((self.binary.parent.parent / 'old-only-package').exists())
        self.assertEqual(list(self.destination.glob('semgrep-bootstrap-rollback-*')), [])

    def test_existing_installation_is_replaced_by_clean_venv(self):
        self._old_install()
        original_manifest = self.manifest.read_bytes()
        self._bootstrap()
        self.assertFalse((self.binary.parent.parent / 'old-only-package').exists())
        self.assertEqual(json.loads(self.receipt.read_text())['version'], '1.185.0')
        self.assertEqual(self.manifest.read_bytes(), original_manifest)
        self.assertEqual(list(self.destination.glob('semgrep-bootstrap-rollback-*')), [])

    def test_hash_rejection_rolls_back_and_records_safe_diagnostic(self):
        self._old_install()
        original_manifest = self.manifest.read_bytes()
        self.failure = 'hash'
        with self.assertRaisesRegex(self.module.BootstrapFailure, 'dependency_hash_mismatch'):
            self._bootstrap()
        self._assert_old_restored()
        self.assertEqual(self.manifest.read_bytes(), original_manifest)
        report = json.loads(self.diagnostic.read_text())
        self.assertEqual(report['stage'], 'install-locked-dependencies')
        self.assertEqual(report['rollback'], 'restored')
        self.assertEqual(report['state'], 'failed')
        self.assertNotIn('private fixture text', self.diagnostic.read_text())
        self.assertEqual(self.diagnostic.stat().st_mode & 0o777, 0o600)
        self.assertEqual(len(self.commands), 2)

    def test_timeout_without_previous_installation_leaves_no_receipt(self):
        self.failure = 'timeout'
        with self.assertRaisesRegex(self.module.BootstrapFailure, 'timeout'):
            self._bootstrap()
        self.assertFalse(self.binary.parent.parent.exists())
        self.assertFalse(self.link.is_symlink())
        self.assertFalse(self.receipt.exists())
        self.assertEqual(json.loads(self.diagnostic.read_text())['rollback'], 'candidate_removed')

    def test_dependency_validation_failure_preserves_old_install(self):
        self._old_install()
        self.failure = 'dependencies'
        with self.assertRaisesRegex(self.module.BootstrapFailure, 'validate-dependencies'):
            self._bootstrap()
        self._assert_old_restored()
        self.assertEqual(len(self.commands), 3)

    def test_wrong_version_preserves_old_install(self):
        self._old_install()
        self.version = '1.185.01'
        with self.assertRaisesRegex(self.module.BootstrapFailure, 'version_mismatch'):
            self._bootstrap()
        self._assert_old_restored()

    def test_color_and_version_prefix_are_not_integrity_failures(self):
        self.version = '\x1b[1msemgrep version: v1.185.0\x1b[0m\n'
        self.assertNotIn('1.185.0', self.version.split())  # old check would fail
        self._bootstrap()
        report = json.loads(self.diagnostic.read_text())
        self.assertEqual(report['version_probe'], {'status': 'recognized', 'reported_version': '1.185.0'})

    def test_real_mismatch_reports_observed_version_without_raw_output(self):
        self._old_install()
        self.version = '1.184.0\n'
        self.version_stderr = 'Upgrade available: 1.185.0 (private fixture)'
        with self.assertRaisesRegex(self.module.BootstrapFailure, 'version_mismatch'):
            self._bootstrap()
        self._assert_old_restored()
        report = json.loads(self.diagnostic.read_text())
        self.assertEqual(report['version_probe'], {'status': 'recognized', 'reported_version': '1.184.0'})
        self.assertNotIn('private fixture', self.diagnostic.read_text())

    def test_exit_failure_remains_blocked_even_if_version_matches(self):
        self._old_install()
        self.version_exit = 1
        with self.assertRaisesRegex(self.module.BootstrapFailure, 'version_probe_exit_1'):
            self._bootstrap()
        self._assert_old_restored()

    def test_unsafe_venv_link_blocks_before_execution(self):
        external = self.root / 'outside-venv'
        external.mkdir()
        (external / 'keep').write_text('unchanged')
        (self.destination / 'semgrep-venv').symlink_to(external, target_is_directory=True)
        with self.assertRaisesRegex(self.module.BootstrapFailure, 'unsafe_managed_installation'):
            self._bootstrap()
        self.assertEqual(self.commands, [])
        self.assertEqual((external / 'keep').read_text(), 'unchanged')
        self.assertEqual(json.loads(self.diagnostic.read_text())['rollback'], 'not_needed')


if __name__ == '__main__':
    unittest.main()
