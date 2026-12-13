"""File purpose: SENT-INF application lifecycle, UI and real offline installer regression.
Version/date: SENT-STD.2.1 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

Synthetic publisher metadata/wheels only; no real release downloads, scanners,
customer data, application database, or installed developer tools are touched.
"""
from __future__ import annotations

import contextlib
import hashlib
import tarfile
import importlib.util
import io
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from sentinel.cli import main, parser_factory, verify_scanners
from sentinel.config import Paths
from sentinel.console import _updates_menu
from sentinel.services.locking import operation_lock
from sentinel.services.process import Outcome
from sentinel.services.release_updates import ReleaseError, ReleaseUpdateService
from sentinel.services.semgrep_updates import SemgrepUpdateService, _lock_helper
from sentinel.services.simple_updates import approve_initial_semgrep, update_selected
from sentinel.services.updates import UpdateService
from sentinel.services.versions import VersionRecord, VersionService
from security.tests.test_sentinel_offline_lifecycle import fixture_wheel, sha, PLATFORMS

ROOT = Path(__file__).resolve().parents[2]


class LifecycleFixture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='sentinel lifecycle ')
        self.addCleanup(temp.cleanup)
        self.paths = Paths(Path(temp.name).resolve())
        self.paths.security.joinpath('configs/semgrep').mkdir(parents=True)
        self.paths.security.joinpath('scripts').mkdir()
        # The standalone runner imports the canonical scanner registry and
        # sibling adapters. Exercise a complete isolated installation, not
        # a pre-registry three-script subset that fails before bootstrap.
        shutil.copytree(ROOT / 'sentinel', self.paths.root / 'sentinel',
                        ignore=shutil.ignore_patterns('__pycache__', 'tests'))
        for source in (ROOT / 'security/scripts').glob('*.py'):
            shutil.copy2(source, self.paths.security / 'scripts' / source.name)
        self.paths.tool_bin.mkdir(parents=True)


@unittest.skipUnless(importlib.util.find_spec('ensurepip') and (platform.system(), platform.machine()) in PLATFORMS,
                     'requires supported Unix host with Python ensurepip')
class RealOfflineLifecycle(LifecycleFixture):
    def test_internal_initial_approval_update_failure_retry_and_approved_repair(self):
        paths = self.paths
        publisher = paths.root / 'synthetic-publisher'
        publisher.mkdir()
        dep = fixture_wheel(publisher, 'sentinel-fixture-dep', '1.0')
        old_wheel = fixture_wheel(publisher, 'semgrep', '1.0.0', scanner=True)
        new_wheel = fixture_wheel(publisher, 'semgrep', '1.1.0', scanner=True, reported_version='0.9.9')
        pid = PLATFORMS[(platform.system(), platform.machine())]
        manifest = {'schema': 'SEC-3.0-tool-manifest-v1', 'github_actions': {
            'actions/checkout': '3d3c42e5aac5ba805825da76410c181273ba90b1',
            'actions/upload-artifact': 'ea165f8d65b6e75b540449e92b4886f43607fa02'},
            'tools': {'semgrep': {'version': '1.0.0', 'binary': 'semgrep', 'distribution': 'pypi-locked',
                'version_argument': '--version', 'timeout_seconds': 30,
                'requirements_ci': 'security/configs/semgrep/requirements-ci.txt',
                'platforms': {pid: {'verification_state': 'unverified', 'wheel_sha256': sha(old_wheel),
                                     'artifact_sha256': None, 'binary_sha256': None}}}}}
        native_before = {}
        for scanner, name in (('gitleaks', 'gitleaks'), ('osv', 'osv-scanner'), ('zizmor', 'zizmor')):
            binary = paths.tool_bin / name
            binary.write_text('#!/bin/sh\necho 1.0.0\n')
            binary.chmod(0o700)
            native_before[binary] = sha(binary)
            manifest['tools'][scanner] = {'version': '1.0.0', 'binary': name, 'distribution': 'release-archive',
                                          'version_argument': '--version', 'timeout_seconds': 30,
                                          'verification_state': 'verified', 'artifact_sha256': sha(binary), 'binary_sha256': sha(binary)}
        paths.manifest.write_text(json.dumps(manifest))
        latest = ['1.0.0']
        downloads = []
        metadata_calls = []
        helper = _lock_helper(paths)

        def publisher_sha(name, version, filename):
            metadata_calls.append((name, version, filename))
            return sha(publisher / filename)

        helper._pypi_sha = publisher_sha

        def simulated_download(argv, **kwargs):
            # Only the download stage is simulated. The offline dependency
            # resolution and operational bootstrap use actual Python/pip.
            if 'download' in argv:
                self.assertIn('https://pypi.org/simple', argv)
                self.assertEqual(kwargs['env']['PIP_CONFIG_FILE'], os.devnull)
                self.assertIn('-I', argv)
                version = argv[-1].split('==')[1]
                dest = Path(argv[argv.index('--dest') + 1])
                shutil.copy2(publisher / f'semgrep-{version}-py3-none-any.whl', dest)
                shutil.copy2(dep, dest)
                downloads.append(version)
                return SimpleNamespace(returncode=0)
            if 'venv' not in argv:
                self.assertIn('--no-index', argv)
                self.assertIn('--require-hashes', argv)
            return subprocess.run(argv, **kwargs)

        service = SemgrepUpdateService(paths, fetcher=lambda _: {'info': {'version': latest[0]}}, runner=simulated_download)
        with patch('sentinel.services.semgrep_updates._lock_helper', return_value=helper), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(ReleaseError):
                approve_initial_semgrep(paths, owner_confirmed=False, allow_network=True, semgrep_service=service)
            self.assertEqual(downloads, [])
            initial = approve_initial_semgrep(paths, owner_confirmed=True, allow_network=True, semgrep_service=service)
            self.assertEqual(initial.state, 'installed')
            self.assertEqual(initial.version, '1.0.0')
            self.assertTrue(VersionService(paths).local(('semgrep',))[0].ready)
            old_manifest = paths.manifest.read_bytes()
            old_receipt = (paths.tools / 'semgrep-receipt.json').read_bytes()
            with self.assertRaisesRegex(ReleaseError, 'unapproved publisher pin'):
                approve_initial_semgrep(paths, owner_confirmed=True, allow_network=True, semgrep_service=service)
            latest[0] = '1.1.0'
            # Correct publisher checksum, but a fixture runtime version mismatch.
            # This reaches the actual bootstrap and exercises the outer rollback.
            with self.assertRaisesRegex(ReleaseError, 'version_mismatch'):
                update_selected(paths, 'semgrep', expected_version='1.1.0', owner_confirmed=True,
                                allow_network=True, semgrep_service=service)
            self.assertEqual(paths.manifest.read_bytes(), old_manifest)
            self.assertEqual((paths.tools / 'semgrep-receipt.json').read_bytes(), old_receipt)
            self.assertEqual(VersionService(paths).local(('semgrep',))[0].installed, '1.0.0')
            self.assertTrue(VersionService(paths).local(('semgrep',))[0].ready)
            self.assertIn('version_mismatch', UpdateService(paths).bootstrap_diagnostic('semgrep'))
            self.assertIn('observed_version=0.9.9', UpdateService(paths).bootstrap_diagnostic('semgrep'))
            # Replacing a failed cached candidate must recheck the official hashes.
            # The verified retry returns a version with presentation formatting.
            # Old bootstrap's whitespace check rejects this exact output.
            fixture_wheel(publisher, 'semgrep', '1.1.0', scanner=True,
                          reported_version='\x1b[1msemgrep version: v1.1.0\x1b[0m')
            prepared = service.prepare(allow_network=True, expected_version='1.1.0')
            with self.assertRaisesRegex(ReleaseError, 'digest changed'):
                service.activate(yes=True, expected_digest='0' * 64)
            self.assertEqual(paths.manifest.read_bytes(), old_manifest)
            upgraded = update_selected(paths, 'semgrep', expected_version='1.1.0', owner_confirmed=True,
                                        allow_network=True, semgrep_service=service)
            self.assertEqual(upgraded.version, '1.1.0')
            self.assertEqual(verify_scanners(paths), 0)
            active = paths.manifest.read_bytes()
            active_pin = json.loads(active)['tools']['semgrep']['platforms'][pid]
            approved_lock = paths.root / active_pin['requirements_ci']
            approved_bytes = approved_lock.read_bytes()
            # Recreate damaged lock and environment from the exact approved cache,
            # with no publisher access and no manual approval/pin change.
            approved_lock.write_text('corrupt local lock')
            (paths.tools / 'semgrep-venv/bin/semgrep').unlink()
            self.assertFalse(VersionService(paths).local(('semgrep',))[0].ready)
            repair = UpdateService(paths).install('semgrep', repair=True)
            self.assertEqual(repair.state, 'installed', repair.message)
            self.assertEqual(approved_lock.read_bytes(), approved_bytes)
            self.assertEqual(paths.manifest.read_bytes(), active)
            self.assertEqual(verify_scanners(paths), 0)
        self.assertEqual(downloads, ['1.0.0', '1.1.0', '1.1.0'])
        self.assertTrue(metadata_calls)
        self.assertEqual(native_before, {p: sha(p) for p in native_before})
        self.assertEqual(list(paths.tools.glob('sentinel-rollback-*')), [])


class RealNativeLifecycle(LifecycleFixture):
    def test_native_publisher_update_and_approved_cache_repair(self):
        paths = self.paths
        pid = PLATFORMS.get((platform.system(), platform.machine()))
        if pid is None:
            self.skipTest('unsupported platform')
        binary = paths.tool_bin / 'gitleaks'
        binary.write_bytes(b'#!/bin/sh\necho 1.0.0\n')
        binary.chmod(0o700)
        other = paths.tool_bin / 'zizmor'
        other.write_bytes(b'unrelated scanner fixture')
        old_url = 'https://github.com/gitleaks/gitleaks/releases/download/v1.0.0/gitleaks_1.0.0_fixture.tar.gz'
        new_url = old_url.replace('1.0.0', '1.1.0')
        manifest = {'schema': 'SEC-3.0-tool-manifest-v1', 'github_actions': {
            'actions/checkout': '3d3c42e5aac5ba805825da76410c181273ba90b1',
            'actions/upload-artifact': 'ea165f8d65b6e75b540449e92b4886f43607fa02'},
            'tools': {'gitleaks': {'version': '1.0.0', 'binary': 'gitleaks', 'distribution': 'release-archive',
                'version_argument': 'version', 'timeout_seconds': 30, 'archive_member': 'gitleaks',
                'platforms': {pid: {'verification_state': 'verified', 'artifact_url': old_url,
                                    'artifact_sha256': sha(binary), 'binary_sha256': sha(binary)},
                              'other-platform-fixture': {'verification_state': 'unverified'}}}}}
        paths.manifest.write_text(json.dumps(manifest))
        old_manifest = paths.manifest.read_bytes()
        fixture = b'#!/bin/sh\necho 1.1.0\n'
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode='w:gz') as archive:
            member = tarfile.TarInfo('gitleaks')
            member.size = len(fixture)
            archive.addfile(member, io.BytesIO(fixture))
        artifact = stream.getvalue()
        digest = hashlib.sha256(artifact).hexdigest()
        payload = {'tag_name': 'v1.1.0', 'assets': [{'name': new_url.rsplit('/',1)[1],
                    'browser_download_url': new_url, 'digest': 'sha256:' + digest, 'size': len(artifact)}]}
        bad = [True]
        def download(url, destination, *, expected):
            self.assertEqual((url, expected), (new_url, digest))
            destination.write_bytes(b'corrupted' if bad[0] else artifact)
        service = ReleaseUpdateService(paths, fetcher=lambda _: payload, downloader=download)
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(ReleaseError, 'publisher size/digest'):
                update_selected(paths, 'gitleaks', expected_version='1.1.0', owner_confirmed=True,
                                allow_network=True, native_service=service)
            self.assertEqual(paths.manifest.read_bytes(), old_manifest)
            bad[0] = False
            result = update_selected(paths, 'gitleaks', expected_version='1.1.0', owner_confirmed=True,
                                     allow_network=True, native_service=service)
            self.assertEqual(result.state, 'installed')
            self.assertEqual(binary.read_bytes(), fixture)
            self.assertTrue(VersionService(paths).local(('gitleaks',))[0].ready)
            self.assertEqual(json.loads(paths.manifest.read_text())['tools']['gitleaks']['platforms']['other-platform-fixture'], {'verification_state': 'unverified'})
            approved = paths.manifest.read_bytes()
            binary.write_bytes(b'not the verified executable')
            self.assertFalse(VersionService(paths).local(('gitleaks',))[0].ready)
            repaired = UpdateService(paths).install('gitleaks', repair=True)
            self.assertEqual(repaired.state, 'installed', repaired.message)
            self.assertEqual(binary.read_bytes(), fixture)
            self.assertEqual(paths.manifest.read_bytes(), approved)
        self.assertEqual(other.read_bytes(), b'unrelated scanner fixture')


class InternalManagementTests(LifecycleFixture):
    def test_menu_update_single_selection_no_extra_hash_prompt(self):
        record = VersionRecord('semgrep', '1.0.0', '1.0.0', '1.1.0', ready=True, integrity='verified', update='review required', pin_verified=True)
        with patch('sentinel.services.versions.VersionService.local', return_value=[record]), \
             patch('sentinel.services.versions.VersionService.latest', return_value=[record]), \
             patch('sentinel.console.choice', side_effect=['2', '1', '0']), \
             patch('sentinel.console.pause'), \
             patch('sentinel.services.simple_updates.update_selected', return_value=SimpleNamespace(state='installed', detail='verified')) as update, \
             contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertFalse(_updates_menu(self.paths))
        update.assert_called_once_with(self.paths, 'semgrep', expected_version='1.1.0', owner_confirmed=True, allow_network=True, progress=print)
        self.assertIn('No hashes to enter', out.getvalue())

    def test_menu_verify_and_repair_are_internal(self):
        with patch('sentinel.services.versions.VersionService.local', return_value=[]), \
             patch('sentinel.services.versions.VersionService.latest', return_value=[]), \
             patch('sentinel.console.choice', side_effect=['3', '4', '2', '5', '0']), \
             patch('sentinel.console.pause'), patch('sentinel.cli.verify_scanners') as verify, \
             patch('sentinel.cli.scanner_diagnostics') as diag, \
             patch('sentinel.services.updates.UpdateService.install', return_value=SimpleNamespace(state='installed', message='verified')) as repair, \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(_updates_menu(self.paths))
        verify.assert_called_once_with(self.paths)
        repair.assert_called_once_with('gitleaks', repair=True)
        diag.assert_called_once_with(self.paths)

    def test_cli_repair_requires_authorization(self):
        from sentinel.cli import run
        self.paths.manifest.write_text('{}')
        with patch('sentinel.cli.UpdateService') as service, contextlib.redirect_stdout(io.StringIO()):
            service.return_value.install.return_value = SimpleNamespace(state='installed', message='verified')
            self.assertEqual(run(parser_factory().parse_args(['repair', 'semgrep', '--yes']), self.paths), 0)
            service.return_value.install.assert_called_once_with('semgrep', update=False, repair=True)
        with patch('sentinel.cli.UpdateService') as service, patch('sys.stdin.isatty', return_value=False), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run(parser_factory().parse_args(['repair', 'semgrep']), self.paths), 2)
            service.assert_not_called()

    def test_runner_and_interactive_share_operation_lock(self):
        with operation_lock(self.paths), patch('sentinel.cli.Paths.discover', return_value=self.paths), \
                patch('sentinel.cli.subprocess.run') as child, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(['--runner', 'preflight']), 2)
            child.assert_not_called()

    def test_stale_diagnostic_not_reported_as_current(self):
        svc = UpdateService(self.paths)
        path = self.paths.tools / 'last-bootstrap-semgrep.json'
        path.write_text(json.dumps({'schema': 'sentinel-bootstrap-diagnostic-v1', 'scanner': 'semgrep', 'version': '1.1.0',
            'stage': 'install-locked-dependencies', 'code': 'dependency_hash_mismatch', 'state': 'failed', 'rollback': 'restored'}))
        before = svc._diagnostic_identity('semgrep')
        self.assertEqual(svc.bootstrap_diagnostic('semgrep', before=before, fresh_only=True), '')
        self.assertEqual(svc.bootstrap_diagnostic('semgrep', version='1.0.0'), '')
        self.assertIn('dependency_hash_mismatch', svc.bootstrap_diagnostic('semgrep'))
        path.write_text(path.read_text().replace('dependency_hash_mismatch', 'raw token: secret fixture'))
        self.assertEqual(svc.bootstrap_diagnostic('semgrep'), '')

    def test_failed_rollback_retains_old_executable_and_never_claims_restoration(self):
        paths = self.paths
        binary = paths.tool_bin / 'gitleaks'
        binary.write_bytes(b'old')
        fake = SimpleNamespace(load_manifest=lambda _: {}, verified_tool=lambda *_: {'version': '1.0.0', 'binary': 'gitleaks'})
        original_rename = Path.rename

        def rename(source, dest):
            if source.parent.name.startswith('sentinel-rollback-'):
                raise OSError('synthetic restore failure')
            return original_rename(source, dest)

        with patch('sentinel.services.updates._load_runner', return_value=fake), \
             patch('sentinel.services.updates.VersionService.local', return_value=[VersionRecord('gitleaks','present / unverified','1.0.0')]), \
             patch.object(Path, 'rename', rename):
            result = UpdateService(paths, executor=lambda *a, **k: Outcome(2, 0.1)).install('gitleaks', repair=True)
        self.assertEqual(result.state, 'failed')
        self.assertIn('Rollback incomplete', result.message)
        self.assertIn('rollback_recovery_required', result.diagnostic)
        backups = list(paths.tools.glob('sentinel-rollback-gitleaks-*/0-gitleaks'))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_bytes(), b'old')
        self.assertFalse(binary.exists())


if __name__ == '__main__':
    unittest.main()
