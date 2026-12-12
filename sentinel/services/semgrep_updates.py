"""File purpose: SEC-3.6 verified, single-confirmation official Semgrep wheel updates.
Version/date: SENT-STD.2.1 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

The approved scanner and manifest remain unchanged until PyPI wheel hashes,
full dependency resolution and offline lock validation succeed. This updater
never modifies Semgrep dependency metadata or claims upstream CVEs are fixed.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from sentinel.config import Paths
from sentinel.services.locking import operation_lock
from sentinel.services.release_updates import (_canonical, _hash, _private_file,
                                               _regular, ReleaseError, ReleaseResult)
from sentinel.services.versions import RELEASE_SOURCES, VersionService, _load_runner, _version_tuple
from sentinel.services.updates import UpdateService

MAX_LOCK = 512 * 1024
MAX_WHEELS = 180
MAX_WHEEL_SIZE = 110 * 1024 * 1024
MAX_TOTAL_WHEELS = 1024 * 1024 * 1024
REQUIREMENT = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)==([A-Za-z0-9][A-Za-z0-9_.!+\-]*) --hash=sha256:([0-9a-f]{64})$")
MAX_EXPANDED_MEMBER = 512 * 1024 * 1024
MAX_EXPANDED_WHEEL = 1024 * 1024 * 1024


def _safe_wheel(path: Path) -> None:
    """Bound wheel expansion and reject archive traversal/symlink tricks."""
    try:
        with zipfile.ZipFile(path) as archive:
            members = archive.infolist()
            if not members or len(members) > 100_000:
                raise ReleaseError('Invalid or excessive wheel members')
            seen = set()
            total = 0
            for member in members:
                name = member.filename
                path_parts = name.split('/')
                mode = (member.external_attr >> 16) & 0o170000
                if (not name or name.startswith('/') or '\\' in name
                        or '..' in path_parts or '.' in path_parts
                        or mode == stat.S_IFLNK or name in seen):
                    raise ReleaseError('Unsafe wheel archive member')
                seen.add(name)
                if member.file_size > MAX_EXPANDED_MEMBER:
                    raise ReleaseError('Wheel archive member exceeds bounded size')
                total += member.file_size
                if total > MAX_EXPANDED_WHEEL:
                    raise ReleaseError('Wheel expanded content exceeds bounded size')
    except zipfile.BadZipFile as exc:
        raise ReleaseError('Invalid Semgrep dependency wheel archive') from exc


def _lock_helper(paths: Paths):
    location = paths.security / 'scripts' / 'semgrep_lock.py'
    if location.is_symlink() or not location.is_file():
        raise ReleaseError('Approved Semgrep lock verifier is missing or unsafe')
    spec = importlib.util.spec_from_file_location('sentinel_sec36_semgrep_lock', location)
    if spec is None or spec.loader is None:
        raise ReleaseError('Cannot load Semgrep lock verifier')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.ROOT = paths.root.resolve()
    module.MANIFEST = paths.manifest
    module.LOCK_DIR = (paths.security / 'configs' / 'semgrep').resolve()
    return module


def _release_warning(requires_dist: list[str]) -> str:
    vulnerable = []
    for item in requires_dist:
        low = item.lower().replace(' ', '')
        if (low.startswith('mcp==1.29.') or
            low.startswith(('opentelemetry-api~=1.37.', 'opentelemetry-sdk~=1.37.'))):
            # Provider metadata is untrusted terminal text: strip control codes.
            label = re.sub(r'[^ -~]', '', item.split(';', 1)[0])[:140]
            if label and len(vulnerable) < 6:
                vulnerable.append(label)
    return 'Known unresolved upstream constraints: ' + '; '.join(vulnerable) if vulnerable else ''


class SemgrepUpdateService:
    def __init__(self, paths: Paths, *, fetcher=None, runner=None, update_service=None, progress=None):
        self.paths = paths
        self.fetcher = fetcher or VersionService._fetch
        self.run_process = runner or subprocess.run
        self.update_service = update_service or UpdateService
        self.progress = progress or (lambda _: None)

    def _root(self) -> Path:
        base = self.paths.tools
        if base.is_symlink():
            raise ReleaseError('Unsafe tools directory')
        base.mkdir(mode=0o700, parents=True, exist_ok=True)
        base.chmod(0o700)
        result = base / 'release-candidates'
        if result.is_symlink():
            raise ReleaseError('Unsafe candidate directory')
        result.mkdir(mode=0o700, exist_ok=True)
        result.chmod(0o700)
        return result

    def _current(self, *, initial: bool = False):
        validator = _load_runner(self.paths)
        manifest = validator.load_manifest(self.paths.manifest)
        if initial:
            helper = _lock_helper(self.paths)
            approved, entry = helper.platform_config(manifest)
            if entry.get('verification_state') != 'unverified':
                raise ReleaseError('Initial approval requires an unapproved publisher pin; use approved repair or official update')
            if _version_tuple(str(approved.get('version', ''))) is None:
                raise ReleaseError('No valid pinned Semgrep version for initial approval')
        else:
            approved = validator.verified_tool(manifest, 'semgrep')
        if approved['distribution'] != 'pypi-locked':
            raise ReleaseError('Semgrep is not an approved PyPI wheel distribution')
        return manifest, approved

    def _candidate(self) -> Path:
        result = self._root() / 'semgrep'
        if result.is_symlink():
            raise ReleaseError('Unsafe Semgrep candidate directory')
        return result

    def _latest(self):
        payload = self.fetcher(RELEASE_SOURCES['semgrep'][1])
        info = payload.get('info') or {}
        version = str(info.get('version', ''))
        if _version_tuple(version) is None:
            raise ReleaseError('PyPI did not publish a stable Semgrep release version')
        warnings = _release_warning([str(x) for x in (info.get('requires_dist') or [])])
        return version, warnings

    def prepare(self, *, allow_network: bool, replace: bool = False, initial: bool = False, expected_version: str | None = None) -> ReleaseResult:
        if not allow_network:
            raise ReleaseError('Explicit operator network authorization is required')
        with operation_lock(self.paths):
            return self._prepare_locked(replace=replace, initial=initial, expected_version=expected_version)

    def _prepare_locked(self, *, replace: bool, initial: bool = False, expected_version: str | None = None) -> ReleaseResult:
        self.progress('Checking approved platform and official release metadata ...')
        _, approved = self._current(initial=initial)
        version, warning = (approved['version'], '') if initial else self._latest()
        if expected_version is not None and expected_version != version:
            raise ReleaseError('Official release differs from selected version; refresh scanner management')
        if not initial and _version_tuple(version) <= _version_tuple(approved['version']):
            return ReleaseResult('semgrep', 'up-to-date', 'Official Semgrep release is already approved/current', version=approved['version'])
        target = self._candidate()
        if target.is_dir() and not replace:
            try:
                existing = self.verify()
                if existing.version == version:
                    # Recheck official publisher metadata before reusing a cached
                    # candidate; self-consistent local hashes alone are not approval.
                    self.progress('Rechecking cached wheels against official publisher digests ...')
                    helper = _lock_helper(self.paths)
                    for wheel in (target / 'wheels').iterdir():
                        name, wheel_version = helper._wheel_metadata(wheel)
                        if _hash(wheel) != helper._pypi_sha(name, wheel_version, wheel.name):
                            raise ReleaseError('Cached wheel no longer matches official publisher checksum')
                    return ReleaseResult('semgrep', 'prepared', 'Reusing previously verified Semgrep candidate. ' + warning,
                                         digest=existing.digest, version=version, download_bytes=0)
            except (OSError, ValueError):
                pass
        elif target.exists() and not target.is_dir():
            raise ReleaseError('Unsafe candidate path')
        helper = _lock_helper(self.paths)
        pid = helper.platform_id()
        runtime = helper.runtime_version(approved, initial=initial)
        try:
            python = helper.resolve_runtime(runtime)
        except ValueError as exc:
            raise ReleaseError(str(exc)) from exc
        tag = "py" + runtime.replace(".", "")
        # Staging is beneath private .tools; downloaded wheelhouse is reusable only
        # after every archive has independently matched its PyPI release SHA-256.
        with tempfile.TemporaryDirectory(prefix='semgrep-pypi-', dir=self._root()) as scratch:
            staging = Path(scratch) / 'candidate'
            staging.mkdir(mode=0o700)
            wheels = staging / 'wheels'
            wheels.mkdir(mode=0o700)
            cache = self.paths.tools / 'pip-cache'
            if cache.is_symlink():
                raise ReleaseError('Unsafe pip cache directory')
            cache.mkdir(mode=0o700, exist_ok=True)
            cache.chmod(0o700)
            validator = _load_runner(self.paths)
            environment = {key: value for key, value in validator._scanner_env().items()
                           if key not in {'PYTHONPATH', 'PYTHONHOME', 'PYTHONUSERBASE', 'VIRTUAL_ENV'}
                           and not key.startswith('PIP_')}
            environment.update(PIP_CONFIG_FILE=os.devnull, PYTHONNOUSERSITE='1')
            # Use a disposable venv for pip even if the matching Python is a
            # package-manager-managed interpreter (PEP 668). Never install into it.
            try:
                pip_python = helper.resolution_python(python, Path(scratch) / 'resolve-venv', runner=self.run_process, environment=environment)
            except ValueError as exc:
                raise ReleaseError(str(exc)) from exc
            argv = [pip_python, '-I', '-m', 'pip', '--isolated', 'download',
                    '--only-binary=:all:', '--disable-pip-version-check',
                    '--index-url', 'https://pypi.org/simple', '--cache-dir', str(cache),
                    '--dest', str(wheels), f'semgrep=={version}']
            self.progress('Resolving and downloading compatible official wheels ...')
            completed = self.run_process(argv, cwd=self.paths.root, capture_output=True,
                                         text=True, timeout=900, check=False, env=environment)
            if completed.returncode != 0:
                raise ReleaseError('PyPI dependency resolution failed; no pins or installations changed')
            downloaded = sorted(wheels.iterdir())
            if not 2 <= len(downloaded) <= MAX_WHEELS or any(f.is_symlink() or f.suffix != '.whl' for f in downloaded):
                raise ReleaseError('Semgrep wheelhouse is not a complete binary-only dependency set')
            total = 0
            rows = []
            seen = set()
            official_wheel = None
            previous = {}
            current_lock = None if initial else self.paths.root / approved['requirements_ci']
            for line in (current_lock.read_text(encoding='utf-8').splitlines() if current_lock else []):
                match = REQUIREMENT.fullmatch(line.strip())
                if match:
                    previous[helper.normalize(match.group(1))] = (match.group(2), match.group(3))
            self.progress(f'Checking {len(downloaded)} wheel archives against approved/PyPI digests ...')
            for wheel in downloaded:
                _regular(wheel, max_bytes=MAX_WHEEL_SIZE)
                _safe_wheel(wheel)
                total += wheel.stat().st_size
                if total > MAX_TOTAL_WHEELS:
                    raise ReleaseError('Downloaded wheelhouse exceeds bounded total size')
                try:
                    name, package_version = helper._wheel_metadata(wheel)
                except (ValueError, zipfile.BadZipFile) as exc:
                    raise ReleaseError('Unsafe Semgrep dependency wheel metadata') from exc
                key = helper.normalize(name)
                if key in seen:
                    raise ReleaseError('Duplicate Semgrep dependency wheel: ' + key)
                seen.add(key)
                digest = _hash(wheel)
                # Reuse the previously approved exact wheel hash for unchanged
                # packages; new or changed ones must match published PyPI JSON.
                if previous.get(key) != (package_version, digest):
                    published = helper._pypi_sha(name, package_version, wheel.name)
                    if digest != published:
                        raise ReleaseError('Dependency wheel differs from official PyPI checksum: ' + key)
                if key == 'semgrep':
                    if package_version != version:
                        raise ReleaseError('Downloaded Semgrep version differs from publisher release')
                    # Check Semgrep release's exact platform wheel in PyPI JSON too.
                    if digest != helper._pypi_sha(name, package_version, wheel.name):
                        raise ReleaseError('Semgrep wheel hash differs from official publisher metadata')
                    if initial and digest != approved['platforms'][pid]['wheel_sha256']:
                        raise ReleaseError('Official wheel does not match the previously pinned platform wheel')
                    official_wheel = digest
                rows.append((key, package_version, digest))
            if official_wheel is None:
                raise ReleaseError('Official Semgrep wheel not found in resolved wheelhouse')
            header = (f'# Semgrep-Lock-Version: 1\n# Platform: {pid}\n'
                      f'# Python: {runtime}\n# Semgrep: {version}\n'
                      '# Source: HTTPS PyPI release JSON SHA-256; SEC-3.6 explicit user-selected update.\n'
                      '# File purpose: Verified Semgrep platform dependency lock.\n'
                      '# Version/date: v1.0.0 / 2026-11-14\n# Company: Blacksmith Labs\n# Owner: Habip.D\n')
            data = (header + '\n'.join(f'{key}=={ver} --hash=sha256:{sha}' for key, ver, sha in sorted(rows)) + '\n').encode()
            if len(data) > MAX_LOCK:
                raise ReleaseError('Semgrep lock exceeds allowed size')
            _private_file(staging / 'requirements.txt', data)
            # Helper validates the lock must be under the approved config path.
            # Full syntactic validation is performed here before any approved file
            # is modified; offline pip --require-hashes validates the entire closure.
            if 'semgrep' not in seen or len(rows) < 2:
                raise ReleaseError('Incomplete Semgrep dependency closure')
            for key, ver, sha in rows:
                if not REQUIREMENT.fullmatch(f'{key}=={ver} --hash=sha256:{sha}'):
                    raise ReleaseError('Unpinned Semgrep dependency')
            trial = [pip_python, '-I', '-m', 'pip', '--isolated', 'install', '--dry-run', '--ignore-installed',
                     '--require-hashes', '--only-binary=:all:', '--no-index', '--find-links', str(wheels),
                     '-r', str(staging / 'requirements.txt')]
            self.progress('Validating complete hash-locked dependency closure offline ...')
            outcome = self.run_process(trial, cwd=self.paths.root, capture_output=True, text=True,
                                       timeout=300, check=False, env=environment)
            if outcome.returncode:
                raise ReleaseError('Offline hash-locked dependency closure validation failed')
            evidence = {'schema': 'sentinel-semgrep-release-v1', 'version': version,
                        'previous_version': approved['version'], 'previous_manifest_sha256': _hash(self.paths.manifest),
                        'previous_lock_sha256': _hash(current_lock) if current_lock else None, 'initial': initial, 'platform': pid, 'python': tag,
                        'wheel_sha256': official_wheel, 'lock_sha256': hashlib.sha256(data).hexdigest(),
                        'package_count': len(rows), 'warning': warning}
            evidence['candidate_sha256'] = hashlib.sha256(_canonical(evidence)).hexdigest()
            _private_file(staging / 'candidate.json', json.dumps(evidence, indent=2).encode() + b'\n')
            if target.exists():
                if target.is_symlink() or not target.is_dir():
                    raise ReleaseError('Unsafe Semgrep candidate path')
                shutil.rmtree(target)
            # Atomic local rename avoids a second copy of the wheelhouse.
            staging.rename(target)
        return ReleaseResult('semgrep', 'prepared', f'{len(rows)} official PyPI-hash-verified wheels. ' + warning,
                             digest=evidence['candidate_sha256'], version=version, download_bytes=total,
                             artifact_digest=official_wheel)

    def verify(self) -> ReleaseResult:
        candidate = self._candidate()
        if candidate.is_symlink() or not candidate.is_dir():
            raise ReleaseError('No verified Semgrep candidate prepared')
        file = candidate / 'candidate.json'
        lock = candidate / 'requirements.txt'
        _regular(file, max_bytes=16 * 1024)
        _regular(lock, max_bytes=MAX_LOCK)
        evidence = json.loads(file.read_text(encoding='utf-8'))
        if not isinstance(evidence, dict) or evidence.get('schema') != 'sentinel-semgrep-release-v1':
            raise ReleaseError('Invalid Semgrep update evidence')
        claimed = evidence.get('candidate_sha256')
        content = {k: v for k, v in evidence.items() if k != 'candidate_sha256'}
        if hashlib.sha256(_canonical(content)).hexdigest() != claimed:
            raise ReleaseError('Semgrep evidence digest mismatch')
        initial = evidence.get('initial', False)
        if type(initial) is not bool:
            raise ReleaseError('Invalid candidate approval mode')
        _, approved = self._current(initial=initial)
        helper = _lock_helper(self.paths)
        if (evidence.get('platform') != helper.platform_id() or evidence.get('python') != 'py' + helper.runtime_version(approved, initial=initial).replace('.', '')
                or evidence.get('previous_version') != approved['version']
                or evidence.get('previous_manifest_sha256') != _hash(self.paths.manifest)
                or evidence.get('previous_lock_sha256') != (None if initial else _hash(self.paths.root / approved['requirements_ci']))
                or _hash(lock) != evidence.get('lock_sha256')):
            raise ReleaseError('Semgrep candidate is stale or its lock was modified')
        if (_version_tuple(str(evidence.get('version', ''))) is None
                or (evidence['version'] != approved['version'] if initial else _version_tuple(evidence['version']) <= _version_tuple(approved['version']))):
            raise ReleaseError('Invalid or outdated Semgrep release version')
        wheels = candidate / 'wheels'
        if wheels.is_symlink() or not wheels.is_dir():
            raise ReleaseError('Unsafe candidate wheelhouse')
        files = list(wheels.iterdir())
        if not 2 <= len(files) <= MAX_WHEELS:
            raise ReleaseError('Incomplete candidate wheelhouse')
        packages = {}
        for line in lock.read_text(encoding='utf-8').splitlines():
            match = REQUIREMENT.fullmatch(line.strip())
            if line.strip() and not line.lstrip().startswith('#') and not match:
                raise ReleaseError('Invalid unpinned dependency in candidate lock')
            if match:
                name, version, digest = match.groups()
                name = helper.normalize(name)
                if name in packages:
                    raise ReleaseError('Duplicate locked dependency')
                packages[name] = (version, digest)
        observed = {}
        total = 0
        for wheel in files:
            if wheel.is_symlink() or wheel.suffix != '.whl':
                raise ReleaseError('Unexpected wheelhouse member')
            _regular(wheel, max_bytes=MAX_WHEEL_SIZE)
            _safe_wheel(wheel)
            total += wheel.stat().st_size
            if total > MAX_TOTAL_WHEELS:
                raise ReleaseError('Candidate wheelhouse too large')
            try:
                name, version = helper._wheel_metadata(wheel)
            except (ValueError, zipfile.BadZipFile) as exc:
                raise ReleaseError('Unsafe or modified Semgrep candidate wheel') from exc
            key = helper.normalize(name)
            if key in observed or packages.get(key) != (version, _hash(wheel)):
                raise ReleaseError('Wheelhouse differs from verified lock')
            observed[key] = True
        if set(observed) != set(packages) or len(packages) != evidence.get('package_count'):
            raise ReleaseError('Wheelhouse incomplete or unexpected')
        if packages.get('semgrep') != (evidence['version'], evidence['wheel_sha256']):
            raise ReleaseError('Semgrep publisher wheel does not match approved candidate')
        if initial and evidence['wheel_sha256'] != approved['platforms'][helper.platform_id()]['wheel_sha256']:
            raise ReleaseError('Initial candidate wheel differs from pinned publisher digest')
        return ReleaseResult('semgrep', 'verified', f"{len(packages)} hash-locked official PyPI wheels verified. {evidence.get('warning', '')}",
                             digest=claimed, version=evidence['version'], download_bytes=total,
                             artifact_digest=evidence['wheel_sha256'])

    def activate(self, *, yes: bool, expected_digest: str) -> ReleaseResult:
        if not yes:
            raise ReleaseError('Explicit user selection and confirmation required')
        with operation_lock(self.paths):
            self.progress('Rechecking selected candidate and activating verified release ...')
            verified = self.verify()
            if not isinstance(expected_digest, str) or not re.fullmatch(r'[0-9a-f]{64}', expected_digest) or verified.digest != expected_digest:
                raise ReleaseError('Selected Semgrep candidate digest changed before activation')
            candidate = self._candidate()
            evidence = json.loads((candidate / 'candidate.json').read_text())
            manifest_original = self.paths.manifest.read_bytes()
            manifest = json.loads(manifest_original)
            platform = evidence['platform']
            row = manifest['tools']['semgrep']['platforms'][platform]
            lock_path = self.paths.security / 'configs' / 'semgrep' / f"requirements-{platform}-{evidence['python']}-v{verified.version}.txt"
            if lock_path.is_file() and not lock_path.is_symlink() and _hash(lock_path) != evidence['lock_sha256']:
                lock_path = lock_path.with_name(lock_path.stem + '-' + evidence['lock_sha256'] + '.txt')
            if lock_path.is_symlink() or (lock_path.exists() and (not lock_path.is_file() or _hash(lock_path) != evidence['lock_sha256'])):
                raise ReleaseError('Unsafe versioned lock path; no overwrite permitted')
            lock_created = not lock_path.exists()
            if lock_path.parent.is_symlink() or not lock_path.parent.is_dir():
                raise ReleaseError('Unsafe Semgrep lock directory')
            if lock_created:
                _private_file(lock_path, (candidate / 'requirements.txt').read_bytes())
            row.update({'version': verified.version, 'wheel_sha256': evidence['wheel_sha256'],
                        'artifact_sha256': evidence['lock_sha256'], 'binary_sha256': None,
                        'requirements_ci': str(lock_path.relative_to(self.paths.root)),
                        'verification_state': 'verified'})
            # Validate approval through SEC-3.x's actual lock validator before
            # triggering installation. Keep old platform pins as they were.
            try:
                helper = _lock_helper(self.paths)
                runtime = helper.approved_python(lock_path, row['artifact_sha256'])
                helper.resolve_runtime(runtime)
                helper.validate_lock(lock_path, {'version': verified.version}, row, python_version=runtime)
                _private_file(self.paths.manifest, json.dumps(manifest, indent=2).encode() + b'\n')
                service = self.update_service(self.paths)
                result = service._install_locked('semgrep', update=True, wheelhouse=candidate / 'wheels', repair=True)
                if result.state != 'installed':
                    service._record_update('semgrep', result, update=True)
                    raise ReleaseError('Semgrep installation blocked: ' + result.message)
            except (Exception, KeyboardInterrupt):
                self.progress('Restoring previous approved manifest ...')
                _private_file(self.paths.manifest, manifest_original)
                if lock_created:
                    lock_path.unlink(missing_ok=True)
                raise
            service._record_update('semgrep', result, update=True)
            return ReleaseResult('semgrep', 'installed',
                                 f'Official Semgrep {verified.version} installed; {evidence.get("warning", "Dependency vulnerabilities remain subject to separate review.")}',
                                 version=verified.version, digest=verified.digest, artifact_digest=verified.artifact_digest)
