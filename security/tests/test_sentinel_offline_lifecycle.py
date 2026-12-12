"""File purpose: Real offline bootstrap and Make preflight integration with synthetic wheels.
Version/date: v1.0.0 / 2026-12-04
Company: Blacksmith Labs
Owner: Habip.D

Uses a temporary repository, stdlib-created wheels and tiny version-only shell
fixtures. No real scanner, database or network request is used.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
PLATFORMS = {('Darwin', 'arm64'): 'darwin-arm64', ('Darwin', 'x86_64'): 'darwin-amd64',
             ('Linux', 'x86_64'): 'linux-amd64', ('Linux', 'aarch64'): 'linux-arm64'}


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fixture_wheel(directory: Path, name: str, version: str, *, scanner: bool = False, reported_version: str | None = None) -> Path:
    normalized = name.replace('-', '_')
    info = f'{normalized}-{version}.dist-info'
    path = directory / f'{normalized}-{version}-py3-none-any.whl'
    files = {
        f'{normalized}/__init__.py': f'__version__ = {version!r}\n',
        f'{info}/METADATA': (f'Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n'
                             + ('Requires-Dist: sentinel-fixture-dep (==1.0)\n' if scanner else '') + '\n'),
        f'{info}/WHEEL': 'Wheel-Version: 1.0\nGenerator: sentinel-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n',
    }
    if scanner:
        files[f'{normalized}/__init__.py'] += ('def main():\n    print(__version__)\n' if reported_version is None else f'def main():\n    print({reported_version!r})\n')
        files[f'{info}/entry_points.txt'] = '[console_scripts]\nsemgrep = semgrep:main\n'
    files[f'{info}/RECORD'] = ''.join(f'{filename},,\n' for filename in files) + f'{info}/RECORD,,\n'
    with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        for filename, body in files.items():
            archive.writestr(filename, body)
    return path


@unittest.skipUnless(shutil.which('make') and importlib.util.find_spec('ensurepip')
                     and (platform.system(), platform.machine()) in PLATFORMS,
                     'requires supported Unix host, make and Python ensurepip')
class SentinelOfflineLifecycleTests(unittest.TestCase):
    def test_hash_locked_bootstrap_make_preflight_and_rollback(self):
        with tempfile.TemporaryDirectory(prefix='sentinel offline ') as directory:
            root = Path(directory).resolve()
            shutil.copy2(ROOT / 'Makefile.sentinel', root / 'Makefile')
            shutil.copy2(ROOT / 'sentinel.sh', root / 'sentinel.sh')
            shutil.copytree(ROOT / 'sentinel', root / 'sentinel', ignore=shutil.ignore_patterns('__pycache__', 'tests'))
            scripts = root / 'security/scripts'
            scripts.mkdir(parents=True)
            for name in ('security_runner.py', 'scanner_bootstrap.py', 'semgrep_lock.py'):
                shutil.copy2(ROOT / 'security/scripts' / name, scripts / name)
            locks = root / 'security/configs/semgrep'
            locks.mkdir(parents=True)
            manifest_path = locks.parent / 'tools.json'
            managed = root / 'security/.tools'
            bin_dir = managed / 'bin'
            bin_dir.mkdir(parents=True)
            wheelhouse = managed / 'release-candidates/semgrep/wheelhouse'
            wheelhouse.mkdir(parents=True)
            interpreter = root / '.sentinel/venv/bin/python'
            interpreter.parent.mkdir(parents=True)
            interpreter.symlink_to(Path(sys.executable).absolute())
            dependency = fixture_wheel(wheelhouse, 'sentinel-fixture-dep', '1.0')
            manifest = {'schema': 'SEC-3.0-tool-manifest-v1', 'tools': {}, 'github_actions': {
                'actions/checkout': '3d3c42e5aac5ba805825da76410c181273ba90b1',
                'actions/upload-artifact': 'ea165f8d65b6e75b540449e92b4886f43607fa02'}}
            for name, executable in (('gitleaks', 'gitleaks'), ('osv', 'osv-scanner'), ('zizmor', 'zizmor')):
                binary = bin_dir / executable
                binary.write_text('#!/bin/sh\nprintf "1.0.0\\n"\n')
                binary.chmod(0o700)
                manifest['tools'][name] = {'binary': executable, 'distribution': 'release-archive',
                    'verification_state': 'verified', 'version': '1.0.0', 'version_argument': '--version',
                    'timeout_seconds': 10, 'artifact_sha256': sha(binary), 'binary_sha256': sha(binary)}

            def pin_version(version: str) -> Path:
                wheel = fixture_wheel(wheelhouse, 'semgrep', version, scanner=True)
                lock = locks / f'fixture-{version}.txt'
                lock.write_text(f'# Semgrep-Lock-Version: 1\n# Platform: {PLATFORMS[(platform.system(), platform.machine())]}\n'
                                f'# Python: {sys.version_info.major}.{sys.version_info.minor}\n# Semgrep: {version}\n'
                                f'semgrep=={version} --hash=sha256:{sha(wheel)}\n'
                                f'sentinel-fixture-dep==1.0 --hash=sha256:{sha(dependency)}\n')
                manifest['tools']['semgrep'] = {'binary': 'semgrep', 'distribution': 'pypi-locked',
                    'verification_state': 'verified', 'version': version, 'version_argument': '--version',
                    'timeout_seconds': 30, 'artifact_sha256': sha(lock), 'binary_sha256': None,
                    'wheel_sha256': sha(wheel), 'requirements_ci': str(lock.relative_to(root))}
                manifest_path.write_text(json.dumps(manifest))
                return wheel

            # No managed scanner on PATH. The only approved install source is
            # the fixture wheelhouse. Remove CI/temp and pip config overrides.
            env = {k: v for k, v in os.environ.items()
                   if k not in {'RUNNER_TEMP', 'PYTHONPATH', 'PYTHONHOME', 'VIRTUAL_ENV'} and not k.startswith('PIP_')}
            env.update(PATH=os.defpath, SENTINEL_APPROVED_WHEELHOUSE=str(wheelhouse),
                       PIP_CONFIG_FILE=os.devnull, PYTHONDONTWRITEBYTECODE='1')
            make = shutil.which('make')

            def run(*args, expected=0):
                result = subprocess.run(args, cwd=root, env=env, capture_output=True, text=True, timeout=120)
                self.assertEqual(result.returncode, expected, result.stdout + '\n' + result.stderr)
                return result

            pin_version('1.0.0')
            old_manifest = manifest_path.read_bytes()
            run(sys.executable, str(scripts / 'scanner_bootstrap.py'), 'semgrep', '--local')
            receipt = managed / 'semgrep-receipt.json'
            old_receipt = receipt.read_bytes()
            self.assertEqual(json.loads(old_receipt)['version'], '1.0.0')
            preflight = run(make, '--no-print-directory', 'security-preflight')
            self.assertEqual(preflight.stdout.count('execution_ready=True'), 4)
            direct = run('./sentinel.sh', '--runner', 'preflight')
            self.assertEqual(preflight.stdout.splitlines()[-4:], direct.stdout.splitlines())

            # New fixture candidate is damaged AFTER its approved hash is recorded.
            candidate = pin_version('1.1.0')
            with candidate.open('ab') as handle:
                handle.write(b'tampered after pinning')
            result = run(sys.executable, str(scripts / 'scanner_bootstrap.py'), 'semgrep', '--local', expected=2)
            self.assertIn('dependency_hash_mismatch', result.stderr)
            self.assertEqual(receipt.read_bytes(), old_receipt)
            self.assertEqual(run(str(managed / 'semgrep-venv/bin/semgrep'), '--version').stdout.strip(), '1.0.0')
            diagnostic = json.loads((managed / 'last-bootstrap-semgrep.json').read_text())
            self.assertEqual(diagnostic['rollback'], 'restored')
            self.assertEqual(diagnostic['state'], 'failed')
            # The release orchestrator owns this manifest rollback; this test
            # deliberately exercises the lower-level direct bootstrap.
            manifest_path.write_bytes(old_manifest)
            self.assertEqual(run(make, '--no-print-directory', 'security-preflight').stdout.count('execution_ready=True'), 4)

            # A clean, newly approved fixture candidate can replace the old one
            # on retry, using only the verified wheelhouse and the same launcher.
            pin_version('1.1.0')
            native_before = {name: sha(bin_dir / name) for name in ('gitleaks', 'osv-scanner', 'zizmor')}
            run(sys.executable, str(scripts / 'scanner_bootstrap.py'), 'semgrep', '--local')
            self.assertEqual(json.loads(receipt.read_text())['version'], '1.1.0')
            self.assertEqual(run(str(managed / 'semgrep-venv/bin/semgrep'), '--version').stdout.strip(), '1.1.0')
            self.assertEqual(run(make, '--no-print-directory', 'security-preflight').stdout.count('execution_ready=True'), 4)
            self.assertEqual(native_before, {name: sha(bin_dir / name) for name in native_before})
            self.assertEqual(list(managed.glob('semgrep-bootstrap-rollback-*')), [])


if __name__ == '__main__':
    unittest.main()
