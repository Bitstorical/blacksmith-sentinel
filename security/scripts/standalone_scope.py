"""File purpose: Project-bound discovery and scanner scope adapter.
Version/date: SENT-STD.3.7 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

Discovery is candidate inventory, not proof of scanner execution or coverage.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from sentinel.scanners import SCANNERS, REGISTRY, require_bindings

# Reserved runtime/cache conventions; prune before examining descendants.
SKIP_DIRS = {'.git', 'node_modules', '.venv', 'venv', '__pycache__', '.cache', '.sentinel',
             'site-packages', '.pytest_cache', '.mypy_cache', '.ruff_cache', '.tox', '.nox', '.next', '.turbo'}
GENERATED_DIRS = {'dist', 'build', 'coverage', 'playwright-report', 'test-results', 'htmlcov', 'allure-report', 'allure-results', '.nyc_output'}
GITLEAKS_MAX_BYTES = 10_000_000
SCOPE_REVISION = 'sentinel-scope-v3.5a'


def _real_dir(path: Path) -> bool:
    try:
        return stat.S_ISDIR(path.lstat().st_mode)
    except FileNotFoundError:
        return False


def _regular(path: Path) -> bool:
    try:
        return stat.S_ISREG(path.lstat().st_mode)
    except FileNotFoundError:
        return False


def _venv(path: Path) -> bool:
    # Recognize non-standard names by structure; never read/follow interpreter links.
    return (_real_dir(path) and _regular(path / 'pyvenv.cfg') and
            ((_real_dir(path / 'bin') and _real_dir(path / 'lib')) or
             (_real_dir(path / 'Scripts') and _real_dir(path / 'Lib'))))


@contextmanager
def _open_regular_nofollow(path: Path):
    """Open a canonical absolute path without following any path component.

    This hardens the local fingerprint reader; it is not an OS sandbox for
    external scanners. A concurrently modified tree still requires a rerun.
    """
    if not path.is_absolute() or '..' in path.parts:
        raise ScopeError('Input path is not canonical')
    directory = os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, 'rb') as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ScopeError('Input is not a regular file')
            yield stream
    finally:
        os.close(directory)


def _regex_literal(value: str) -> str:
    # Go/RE2 metacharacters only (Python re.escape also escapes spaces).
    return re.sub(r'([\\.^$|?*+()\[\]{}])', r'\\\1', value)

# Keep the reviewed OSV invocation contract; other manifests are discovery only.
LOCK_NAMES = {'requirements.txt', 'requirements.lock', 'poetry.lock', 'uv.lock', 'Pipfile.lock', 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'go.mod', 'go.sum', 'Cargo.lock', 'Gemfile.lock', 'composer.lock', 'packages.lock.json', 'pubspec.lock'}
MANIFEST_NAMES = LOCK_NAMES | {'pyproject.toml', 'setup.py', 'setup.cfg', 'Pipfile', 'package.json', 'Cargo.toml', 'pom.xml', 'build.gradle', 'build.gradle.kts', 'gradle.lockfile', 'Gemfile', 'composer.json', 'pubspec.yaml', 'Paket.lock', 'paket.lock', 'Package.swift', 'Package.resolved', 'conanfile.txt', 'conanfile.py', 'vcpkg.json', 'Dockerfile', 'Containerfile'}
def is_requirements_variant(path: Path) -> bool:
    return bool(re.fullmatch(r'requirements(?:[-_.][A-Za-z0-9][A-Za-z0-9_.-]*)?\.txt', path.name))


def osv_lockfile_argument(path: Path) -> str:
    prefix = 'requirements.txt:' if path.name == 'requirements.lock' or (is_requirements_variant(path) and path.name != 'requirements.txt') else ':' if ':' in str(path) else ''
    return '--lockfile=' + prefix + str(path)


def dependency_context(path: Path) -> str:
    parts = path.parts[:-1]
    if any(part in {'security', '.agents', '.codex', '.github', 'tools', 'tooling'} for part in parts):
        return 'tooling'
    if any(part in {'tests', 'test', 'fixtures', '__tests__'} for part in parts) or re.search(r'[-_.](dev|test|ci)(?:[-_.]|$)', path.name):
        return 'development_or_test'
    if path.name in {'Dockerfile', 'Containerfile'}:
        return 'container_definition'
    return 'application_or_unknown'


def _bounded_json(path: Path):
    with _open_regular_nofollow(path) as stream:
        data = stream.read(10_000_001)
    if len(data) > 10_000_000:
        raise ValueError('Manifest exceeds relationship inspection limit')
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError('Expected manifest object')
    return value


def npm_companion(manifest: Path, candidates: set[Path]) -> tuple[str, Path | None]:
    # A sibling filename alone is not evidence. Compare declared dependency
    # maps and require a concrete direct package entry for each declaration.
    # Workspaces, local links, optional/platform-specific missing packages and
    # older lock formats remain conservatively unverified.
    lock = next((manifest.parent / name for name in ('npm-shrinkwrap.json', 'package-lock.json')
                 if manifest.parent / name in candidates), None)
    if lock is None:
        return 'no_selected_npm_lockfile', None
    try:
        declared, data = _bounded_json(manifest), _bounded_json(lock)
        packages = data.get('packages')
        if data.get('lockfileVersion') not in (2, 3) or not isinstance(packages, dict) or not isinstance(packages.get(''), dict):
            return 'npm_lockfile_relationship_unverified', lock
        root = packages['']
        if declared.get('workspaces') or root.get('workspaces') or any(declared.get(k) != root.get(k) for k in ('name', 'version') if k in declared or k in root):
            return 'npm_lockfile_relationship_unverified', lock
        for group in ('dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'):
            a, b = declared.get(group, {}), root.get(group, {})
            if not isinstance(a, dict) or a != b:
                return 'npm_lockfile_relationship_unverified', lock
            for name, spec in a.items():
                entry = packages.get('node_modules/' + name)
                if (not isinstance(spec, str) or spec.startswith(('file:', 'link:', 'workspace:', 'git', 'http', 'npm:'))
                        or not isinstance(entry, dict) or entry.get('link') or not isinstance(entry.get('version'), str) or not entry['version']):
                    return 'npm_lockfile_relationship_unverified', lock
        return 'represented_by_selected_npm_lockfile', lock
    except (OSError, ValueError, TypeError):
        return 'npm_lockfile_relationship_unverified', lock


SEMGREP_SUFFIXES = frozenset({'.py', '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'})
LANGUAGES = {**dict.fromkeys(('.py', '.pyi'), 'Python'),
             **dict.fromkeys(('.js', '.jsx', '.mjs', '.cjs'), 'JavaScript'),
             **dict.fromkeys(('.ts', '.tsx', '.mts', '.cts'), 'TypeScript'),
             **dict.fromkeys(('.c', '.h'), 'C / C headers'),
             **dict.fromkeys(('.cc', '.cpp', '.cxx', '.hpp', '.hh', '.hxx'), 'C++'),
             **dict.fromkeys(('.kt', '.kts'), 'Kotlin'),
             **dict.fromkeys(('.sh', '.bash', '.zsh'), 'Shell'),
             **dict.fromkeys(('.html', '.htm'), 'HTML'),
             '.rs': 'Rust', '.go': 'Go', '.java': 'Java', '.cs': 'C#', '.rb': 'Ruby',
             '.php': 'PHP', '.swift': 'Swift', '.scala': 'Scala', '.dart': 'Dart',
             '.lua': 'Lua', '.sql': 'SQL', '.css': 'CSS', '.vue': 'Vue', '.svelte': 'Svelte',
             '.m': 'Objective-C', '.mm': 'Objective-C++', '.ps1': 'PowerShell'}
MAX_ENTRIES = 250_000


class ScopeError(ValueError):
    """An unsafe or unavailable project inventory."""


@dataclass(frozen=True)
class Inventory:
    files: tuple[Path, ...]
    exclusions: tuple[tuple[Path, str], ...]
    blockers: tuple[tuple[Path, str], ...]

    def require_safe(self) -> None:
        if self.blockers:
            path, reason = self.blockers[0]
            raise ScopeError(f'{reason}: {str(path)!r}; inspect targets discover or select a narrower project')


class Scope:
    def __init__(self, root: Path, installation: Path, report: Path):
        self.root, self.installation, self.report = root, installation, report
        self.profile = None
        self.exclude = installation.relative_to(root).as_posix() if installation.is_relative_to(root) else None

    def exclusion_reason(self, p: Path) -> str | None:
        if p == self.installation or p.is_relative_to(self.installation):
            return 'sentinel_installation'
        if self.report != self.root and self.report.is_relative_to(self.root) and p.is_relative_to(self.report):
            return 'sentinel_report'
        parts = p.relative_to(self.root).parts
        for part in parts:
            if part in SKIP_DIRS or part.startswith('.venv'):
                return 'runtime_or_cache_policy:' + ('.venv*' if part.startswith('.venv') else part)
        # This exact conventional subtree is reserved by the legacy scanner
        # layout. This is scope classification, not integrity attestation.
        for i in range(len(parts)-1):
            if parts[i:i+2] in {('security', '.tools'), ('security', 'reports')}:
                return 'legacy_scanner_runtime' if parts[i+1] == '.tools' else 'legacy_scanner_reports'
        if _venv(p):
            return 'python_virtual_environment'
        return None

    def excluded(self, p: Path) -> bool:
        return self.exclusion_reason(p) is not None

    def classification(self, p: Path) -> str:
        return self.classify_relative(p.relative_to(self.root))

    @classmethod
    def classify_relative(cls, p: Path) -> str:
        parts = p.parts[:-1]
        if any(part in GENERATED_DIRS for part in parts) or p.name.endswith(('.min.js', '.min.css', '.js.map', '.css.map')):
            return 'generated_artifact'
        if cls.is_workflow(p):
            return 'workflow'
        if cls.is_manifest(p):
            return 'dependency_manifest'
        if any(part in {'tests', 'test', '__tests__', 'fixtures'} for part in parts) or p.name.startswith('test_') or p.stem.endswith(('_test', '.test', '.spec')):
            return 'test_source_or_fixture'
        if p.suffix.lower() in LANGUAGES:
            return 'application_source'
        if p.name.startswith('.env') or p.suffix.lower() in {'.json', '.toml', '.yaml', '.yml', '.ini', '.cfg', '.conf'}:
            return 'configuration_or_data'
        return 'other'

    def discover(self) -> Inventory:
        """Walk once, without following links. Retain exclusions and blockers.

        Existing fail-closed execution policy is unchanged: symlinks, nested
        repositories and unreadable/unsupported entries block scanner use.
        Excluded directories are pruned; their descendants are not counted.
        """
        result, excluded, blocked = [], [], []
        count = 0
        # Selecting an environment itself is not an application scan.
        if _venv(self.root) or self.root.name in SKIP_DIRS or self.root.name.startswith('.venv') or self.root.parts[-2:] in {('security', '.tools'), ('security', 'reports')}:
            return Inventory((), (), ((self.root, 'Selected root is a reserved runtime/cache directory'),))

        def fail(error):
            blocked.append((Path(error.filename or self.root), 'Unreadable directory'))

        for parent, dirs, files in os.walk(self.root, topdown=True, followlinks=False, onerror=fail):
            base = Path(parent)
            children = sorted(dirs)
            dirs[:] = []
            for name, directory in [(d, True) for d in children] + [(f, False) for f in sorted(files)]:
                p = base / name
                count += 1
                if count > MAX_ENTRIES:
                    blocked.append((self.root, 'Project inventory exceeds entry limit'))
                    return Inventory(tuple(sorted(result)), tuple(excluded), tuple(blocked))
                try:
                    reason = self.exclusion_reason(p)
                except OSError:
                    blocked.append((p, 'Unreadable runtime classification'))
                    continue
                if reason:
                    excluded.append((p, reason))
                    continue
                try:
                    mode = p.lstat().st_mode
                    if any(ord(c) < 32 or ord(c) == 127 for c in name):
                        reason = 'Control character in scan path'
                    elif stat.S_ISLNK(mode):
                        reason = 'Symlink in scan scope'
                    elif directory and not stat.S_ISDIR(mode):
                        reason = 'Directory changed during discovery'
                    elif directory and ((p / '.git').exists() or (p / '.git').is_symlink()):
                        reason = 'Nested Git repository in scan scope'
                    elif not directory and not stat.S_ISREG(mode):
                        reason = 'Nonregular file in scan scope'
                    else:
                        reason = None
                except OSError:
                    reason = 'Unreadable or disappeared entry'
                if reason:
                    blocked.append((p, reason))
                elif directory:
                    dirs.append(name)
                else:
                    result.append(p)
        return Inventory(tuple(sorted(result)), tuple(excluded), tuple(blocked))

    def files(self):
        inventory = self.discover()
        inventory.require_safe()
        return list(inventory.files)

    def _profile_files(self, name: str, files):
        if not self.profile:
            return list(files)
        roots = [self.root / p for p in self.profile[name]]
        return [p for p in files if any(p == r or p.is_relative_to(r) for r in roots)]

    def _select_gitleaks(self, p: Path) -> str | None:
        try:
            if p.lstat().st_size > GITLEAKS_MAX_BYTES:
                return 'exceeds_gitleaks_10MB_limit'
        except OSError:
            return 'input_unavailable'
        return None

    def _select_semgrep(self, p: Path) -> str | None:
        return 'source_extension_outside_adapter' if p.suffix.lower() not in SEMGREP_SUFFIXES else None

    def _select_osv(self, p: Path) -> str | None:
        if p.name not in LOCK_NAMES and not is_requirements_variant(p):
            if p.name in {'Dockerfile', 'Containerfile'}:
                return 'container_assessment_not_enabled'
            return 'manifest_format_not_selected_by_current_adapter'
        return None

    def _select_zizmor(self, p: Path) -> str | None:
        if not (p.parent == self.root / '.github' / 'workflows' and p.suffix in {'.yml', '.yaml'}):
            return 'workflow_outside_selected_root_workflow_directory'
        return None

    def _selection_reason(self, name: str, p: Path) -> str | None:
        if name not in _SELECTION_POLICIES:
            raise ScopeError("Unsupported scanner identity")
        if not REGISTRY[name].include_generated and self.classification(p) == 'generated_artifact':
            return 'generated_artifact_not_selected_for_' + name
        return _SELECTION_POLICIES[name](self, p)

    def _targets(self, name: str, files):
        return [p for p in self._profile_files(name, files) if self._selection_reason(name, p) is None]

    def targets(self, name: str):
        if name not in REGISTRY:
            raise ScopeError("Unsupported scanner identity")
        return self._targets(name, self.files())

    def git_context(self):
        # Nearest Git marker only; never expand the static assessment boundary.
        try:
            for parent in (self.root, *self.root.parents):
                marker = parent / '.git'
                if marker.is_symlink():
                    return 'unverified', None
                if marker.exists():
                    proc = subprocess.run(['git', 'rev-parse', '--show-toplevel'], cwd=self.root,
                                          capture_output=True, text=True, timeout=5, env=self.git_env())
                    if proc.returncode or Path(proc.stdout.strip()).resolve() != parent:
                        return 'unverified', None
                    return ('repository_root' if parent == self.root else 'repository_subdirectory'), parent
        except (OSError, subprocess.TimeoutExpired, ValueError):
            return 'unverified', None
        return 'not_repository_root', None

    def git_state(self):
        return self.git_context()[0]

    @staticmethod
    def is_manifest(p):
        return (p.name in MANIFEST_NAMES or
                (p.name.startswith('requirements') and p.suffix == '.txt') or
                p.suffix in {'.csproj', '.fsproj'})

    @staticmethod
    def is_workflow(p):
        return p.parent.name == 'workflows' and p.parent.parent.name == '.github' and p.suffix in {'.yml', '.yaml'}

    @staticmethod
    def offline_ai_applicability():
        return {'state': 'independent', 'reason': 'Optional synthetic reference controls; target application not assessed',
                'required': False, 'role': 'optional', 'readiness': 'not_checked', 'candidate_count': None,
                'actual_coverage': 'not_measured', 'applicability': 'independent', 'selection': 'not_selected'}

    def applicability(self, inventory=None, *, git_state=None):
        """Classify current scoped inputs; no scanner invocation or coverage claim.

        Limited means some discovered relevant inputs are outside the existing
        adapter contract, not that the remaining candidates were analyzed.
        """
        inventory = inventory if inventory is not None else self.discover()
        git_state = self.git_state() if git_state is None else git_state
        from sentinel.rule_inventory import inspect_rules, RuleInventoryError
        try:
            rules = inspect_rules(self.installation)['semgrep']['language_rule_counts']
        except RuleInventoryError:
            rules = None
        rows = {}
        for name in SCANNERS:
            scoped = self._profile_files(name, inventory.files)
            candidates = self._targets(name, inventory.files)
            selected = set(candidates)
            unsupported = []
            represented = []
            if name == 'semgrep':
                unsupported = [p for p in scoped if p.suffix.lower() in LANGUAGES and p not in selected and self.classification(p) != 'generated_artifact']
                if rules is not None:
                    unsupported += [p for p in candidates if not rules.get(LANGUAGES.get(p.suffix.lower(), '').lower(), 0)]
            elif name == 'osv':
                unsupported = [p for p in scoped if self.is_manifest(p) and p not in selected and self.classification(p) != 'generated_artifact']
                represented = [p for p in unsupported if p.name == 'package.json' and npm_companion(p, selected)[0] == 'represented_by_selected_npm_lockfile']
                unsupported = [p for p in unsupported if p not in represented]
            elif name == 'gitleaks':
                unsupported = [p for p in scoped if p not in selected]
            elif name == 'zizmor':
                unsupported = [p for p in scoped if self.is_workflow(p) and p not in selected and self.classification(p) != 'generated_artifact']
            notes = []
            if name == 'osv' and represented:
                notes.append(f'{len(represented)} npm manifests represented by selected matching lockfile declarations; native package coverage not measured')
            if name == 'gitleaks':
                # Pinned CLI always loads a target-root ignore file.
                ignore = self.gitleaks_root() / '.gitleaksignore'
                if ignore in scoped:
                    notes.append('Native Gitleaks loads the target .gitleaksignore; findings may be suppressed')
            if name == 'semgrep' and any(p.name == '.semgrepignore' for p in scoped):
                notes.append('Native Semgrep ignore configuration may restrict execution; actual coverage not measured')
            unknown_rules = name == 'semgrep' and bool(candidates) and rules is None
            if inventory.blockers:
                state, reason = 'blocked', 'Project discovery has blocking entries'
            elif unknown_rules:
                state, reason = 'unknown', 'Current local rule inventory unavailable'
            elif unsupported:
                state = 'limited' if candidates else 'unsupported'
                reason = ('Discovered inputs excluded by file-size safety policy' if name == 'gitleaks' and all(self._selection_reason(name, p) == 'exceeds_gitleaks_10MB_limit' for p in unsupported) else 'Discovered inputs outside the current adapter or configured rule scope')
            elif notes and name == 'gitleaks' and candidates:
                state, reason = 'limited', notes[0]
            elif candidates:
                state, reason = 'applicable', 'Candidate inputs discovered'
            else:
                state, reason = 'not_applicable', 'No matching inputs discovered in selected scope'
            rows[name] = {'state': state, 'reason': reason, 'candidate_count': len(candidates),
                          'applicability': 'applicable' if state == 'limited' else state,
                          'selection': 'limited' if unsupported else 'selected' if candidates else 'none',
                          'policy_notes': notes,
                          'unselected_details': [{'path': p.relative_to(self.root).as_posix(),
                                                   'reason': (npm_companion(p, selected)[0] if name == 'osv' and p.name == 'package.json' else self._selection_reason(name, p) or 'no_configured_language_rule')} for p in unsupported],
                          'unselected_relevant_count': len(unsupported),
                          'unselected_relevant_paths': [p.relative_to(self.root).as_posix() for p in unsupported],
                          'required': state != 'not_applicable', 'role': 'primary', 'readiness': 'not_checked', 'actual_coverage': 'not_measured'}
            if name == 'gitleaks':
                rows[name]['unselected_reason_counts'] = dict(Counter(self._selection_reason(name, p) or 'unknown' for p in unsupported))
                rows[name]['archive_contents_coverage'] = 'not_measured'
            if name == 'osv':
                rows[name]['represented_manifest_count'] = len(represented)
                rows[name]['represented_manifests'] = [p.relative_to(self.root).as_posix() for p in represented]
            if name == 'semgrep':
                rows[name]['language_rule_counts'] = rules
                rows[name]['selected_languages'] = dict(sorted(Counter(LANGUAGES.get(p.suffix.lower(), 'Unknown') for p in candidates).items()))
                rows[name]['unselected_languages'] = dict(sorted(Counter(LANGUAGES.get(p.suffix.lower(), 'Unknown') for p in unsupported).items()))
        state = {'repository_root': 'applicable', 'not_repository_root': 'not_applicable', 'repository_subdirectory': 'conditional', 'unverified': 'unknown'}[git_state]
        # Repository history is independent of working-tree inventory.
        rows['gitleaks-history'] = {'state': state, 'reason': 'Containing repository detected; select its root explicitly for repository-wide history' if state == 'conditional' else 'Git history requires an explicitly selected verified repository root',
                                    'required': False, 'role': 'optional', 'readiness': 'not_checked', 'candidate_count': None, 'actual_coverage': 'not_measured', 'applicability': state, 'selection': 'not_selected'}
        rows['offline-ai'] = self.offline_ai_applicability()
        return rows

    def summary(self) -> dict:
        """Local, read-only preview. Counts are never execution coverage."""
        inventory = self.discover()
        def rel(p):
            return p.relative_to(self.root).as_posix() if p.is_relative_to(self.root) else '.'
        def paths(items): return [rel(p) for p in items]
        languages = Counter(LANGUAGES[p.suffix.lower()] for p in inventory.files if p.suffix.lower() in LANGUAGES)
        manifests = [p for p in inventory.files if self.is_manifest(p)]
        workflows = [p for p in inventory.files if self.is_workflow(p)]
        targets = {name: paths(self._targets(name, inventory.files)) for name in SCANNERS}
        git_state, git_root = self.git_context()
        osv_scoped = set(self._profile_files('osv', inventory.files))
        osv_selected = set(self._targets('osv', inventory.files))
        def manifest_detail(p):
            selected = p in osv_selected
            reason = ('selected_by_current_adapter' if selected else 'outside_selected_profile' if p not in osv_scoped else self._selection_reason('osv', p))
            companion = None
            if not selected and p in osv_scoped and p.name == 'package.json' and self.classification(p) != 'generated_artifact':
                reason, companion = npm_companion(p, osv_selected)
            return {'path': rel(p), 'format': p.name, 'selected': selected, 'reason': reason,
                    'context': dependency_context(p.relative_to(self.root)),
                    'represented_by': rel(companion) if reason == 'represented_by_selected_npm_lockfile' else None,
                    'related_lockfile': rel(companion) if companion else None,
                    'parser': 'requirements.txt' if selected and (is_requirements_variant(p) or p.name == 'requirements.lock') else 'auto' if selected else None}
        return {'schema': 'sentinel-discovery-v1', 'root': str(self.root),
                'state': 'blocked' if inventory.blockers else 'discovered',
                'execution_coverage': 'not_measured', 'git': git_state, 'git_repository_root': str(git_root) if git_root else None,
                'scope_revision': SCOPE_REVISION, 'file_classification': dict(sorted(Counter(self.classification(p) for p in inventory.files).items())),
                'file_classifications': {rel(p): self.classification(p) for p in inventory.files},
                'manifest_details': [manifest_detail(p) for p in manifests],
                'scanner_policy_exclusions': {name: [{'path': rel(p), 'reason': self._selection_reason(name, p)} for p in self._profile_files(name, inventory.files) if self.classification(p) == 'generated_artifact' and self._selection_reason(name, p)] for name in SCANNERS if not REGISTRY[name].include_generated},
                'discovered_files': len(inventory.files), 'languages': dict(sorted(languages.items())),
                'files': paths(inventory.files), 'manifests': paths(manifests), 'workflow_candidates': paths(workflows),
                'scanner_candidates': targets, 'applicability': self.applicability(inventory, git_state=git_state),
                'excluded_entries': [{'path': rel(p), 'reason': reason} for p, reason in inventory.exclusions],
                'blockers': [{'path': rel(p), 'reason': reason} for p, reason in inventory.blockers]}

    def gitleaks_root(self):
        return self.root / self.profile['gitleaks'][0] if self.profile else self.root

    def gitleaks_config(self, base, *, historical=False):
        # In 8.30.1 global path allowlists prune directory traversal itself.
        # Directory mode replaces only the two shipped legacy scope blocks with
        # exact exclusions from the canonical inventory. History is unchanged.
        value = base.read_text(encoding='utf-8')
        if historical:
            # Preserve the earlier history configuration; the working-tree
            # exclusion policy must not silently change history findings.
            legacy = {'.git', 'node_modules', '.venv', 'venv', '__pycache__', '.cache', '.sentinel', 'dist', 'build', 'coverage'}
            patterns = [r'(^|/)' + _regex_literal(x) + r'(/|$)' for x in sorted(legacy)]
            patterns.append(r'(^|/)\.venv[^/]*/')
            for p in (self.installation, self.report):
                if p != self.root and p.is_relative_to(self.root):
                    patterns.append(r'(^|/)' + _regex_literal(p.relative_to(self.root).as_posix()) + r'(/|$)')
            return value + '\n[[allowlists]]\ncondition = "OR"\npaths = [' + ', '.join(json.dumps(p, ensure_ascii=False) for p in patterns) + ']\n' 
        import tomllib
        sections = re.split(r'(?m)^\[\[allowlists\]\]\s*$', value)
        kept = [sections[0]]
        for section in sections[1:]:
            block = '[[allowlists]]\n' + section
            entry = tomllib.loads(block)['allowlists'][0]
            if entry.get('description') not in {'Generated local dependencies and scanner reports', 'Exclude Sentinel-generated security reports'}:
                kept.append(block)
        # Refuse to accidentally discard detection rules if an installation
        # customizes the reviewed file layout.
        original = tomllib.loads(value)
        retained = tomllib.loads('\n'.join(kept))
        expected = [row for row in original.get('allowlists', []) if row.get('description') not in {'Generated local dependencies and scanner reports', 'Exclude Sentinel-generated security reports'}]
        if ({k:v for k,v in original.items() if k != 'allowlists'} != {k:v for k,v in retained.items() if k != 'allowlists'} or retained.get('allowlists', []) != expected):
            raise ScopeError('Cannot safely separate legacy Gitleaks scope allowlists')
        inventory = self.discover()
        inventory.require_safe()
        scan_root = self.gitleaks_root()
        paths = [p for p, _ in inventory.exclusions if p.is_relative_to(scan_root)]
        # Also exclude oversized files from native traversal and fingerprint set.
        paths += [p for p in self._profile_files('gitleaks', inventory.files) if self._selection_reason('gitleaks', p)]
        patterns = ['^' + _regex_literal(str(p)) + r'(/|$)' for p in sorted(set(paths))]
        # No arbitrary shell interpolation or broad unanchored path expressions.
        if not patterns:
            return '\n'.join(kept)
        return '\n'.join(kept) + '\n[[allowlists]]\ndescription = "Sentinel canonical directory exclusions"\ncondition = "OR"\npaths = [' + ', '.join(json.dumps(p, ensure_ascii=False) for p in patterns) + ']\n'

    @staticmethod
    def git_env():
        return {**{k:v for k,v in os.environ.items() if not k.startswith('GIT_')}, 'GIT_OPTIONAL_LOCKS':'0'}

    def git_root(self):
        return self.git_state() == 'repository_root'

    def fingerprint(self, name, config_files):
        digest = hashlib.sha256(SCOPE_REVISION.encode()+b'\0'+name.encode()+os.fsencode(self.root)+json.dumps(self.profile, sort_keys=True).encode())
        if name == 'gitleaks-history':
            if not self.git_root(): raise ScopeError('Not a Git repository root')
            p = subprocess.run(['git','rev-parse','HEAD'],cwd=self.root,capture_output=True,text=True,timeout=5,env=self.git_env())
            if p.returncode or not re.fullmatch(r'[0-9a-f]{40,64}',p.stdout.strip()): raise ScopeError('No Git revision')
            digest.update(p.stdout.encode()); files=[]
        elif name == 'offline-ai': files=[]
        elif name == 'semgrep':
            # Bind the fingerprint to the same reviewed candidate set used in
            # execution, plus ignore policy files. Not a coverage attestation.
            digest.update(b'\0sentinel-semgrep-input-v2\0')
            inventory = self.files()
            files = self._targets(name, inventory)
            files.extend(p for p in inventory if p.name in {'.semgrepignore', '.gitignore'})
            files = sorted(set(files))
        elif name == 'gitleaks':
            inventory = self.discover()
            inventory.require_safe()
            files = self._targets(name, inventory.files)
            scan_root = self.gitleaks_root()
            digest.update(json.dumps([(str(p), reason) for p, reason in inventory.exclusions if p.is_relative_to(scan_root)], ensure_ascii=True).encode())
            selected = set(files)
            digest.update(json.dumps([str(p) for p in self._profile_files(name, inventory.files) if p not in selected]).encode())
        elif name == 'osv':
            inventory = self.files()
            files = self._targets(name, inventory)
            # Bind companion declaration evidence (including mismatches) to the scan.
            files = sorted(set(files) | {p for p in self._profile_files(name, inventory) if p.name == 'package.json' and self.classification(p) != 'generated_artifact'})
        else: files=self.targets(name)
        for path in [*files,*config_files]:
            before=path.lstat()
            if not stat.S_ISREG(before.st_mode): raise ScopeError('Input is no longer a regular file')
            digest.update(os.fsencode(path)); digest.update(b'\0')
            if before.st_size > 10_000_000:
                raise ScopeError('File exceeds fingerprint limit')
            with _open_regular_nofollow(path) as f:
                opened = os.fstat(f.fileno())
                if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino): raise ScopeError('Input changed before hash')
                for block in iter(lambda:f.read(262144),b''): digest.update(block)
            after=path.lstat()
            if (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns): raise ScopeError('Input changed during scan')
        return digest.hexdigest()


_SELECTION_POLICIES = require_bindings({
    'semgrep': Scope._select_semgrep, 'gitleaks': Scope._select_gitleaks,
    'osv': Scope._select_osv, 'zizmor': Scope._select_zizmor,
}, SCANNERS, stage="scope selection")
