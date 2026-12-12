"""File purpose: Project-bound discovery and scanner scope adapter.
Version/date: SENT-STD.3.1 / 2026-12-12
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
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = {'.git', 'node_modules', '.venv', 'venv', '__pycache__', '.cache', '.sentinel', 'dist', 'build', 'coverage'}
# Keep the reviewed OSV invocation contract; other manifests are discovery only.
LOCK_NAMES = {'requirements.txt', 'requirements.lock', 'poetry.lock', 'uv.lock', 'Pipfile.lock', 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'go.mod', 'go.sum', 'Cargo.lock', 'Gemfile.lock', 'composer.lock', 'packages.lock.json', 'pubspec.lock'}
MANIFEST_NAMES = LOCK_NAMES | {'pyproject.toml', 'setup.py', 'setup.cfg', 'Pipfile', 'package.json', 'Cargo.toml', 'pom.xml', 'build.gradle', 'build.gradle.kts', 'gradle.lockfile', 'Gemfile', 'composer.json', 'pubspec.yaml', 'Paket.lock', 'paket.lock', 'Package.swift', 'Package.resolved', 'conanfile.txt', 'conanfile.py', 'vcpkg.json', 'Dockerfile', 'Containerfile'}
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
        for part in p.relative_to(self.root).parts:
            if part in SKIP_DIRS or part.startswith('.venv'):
                return 'existing_exclusion_policy:' + ('.venv*' if part.startswith('.venv') else part)
        return None

    def excluded(self, p: Path) -> bool:
        return self.exclusion_reason(p) is not None

    def discover(self) -> Inventory:
        """Walk once, without following links. Retain exclusions and blockers.

        Existing fail-closed execution policy is unchanged: symlinks, nested
        repositories and unreadable/unsupported entries block scanner use.
        Excluded directories are pruned; their descendants are not counted.
        """
        result, excluded, blocked = [], [], []
        count = 0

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
                reason = self.exclusion_reason(p)
                if reason:
                    excluded.append((p, reason))
                    continue
                try:
                    mode = p.lstat().st_mode
                    if stat.S_ISLNK(mode):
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

    def _targets(self, name: str, files):
        files = self._profile_files(name, files)
        if name == 'semgrep': return [p for p in files if p.suffix.lower() in SEMGREP_SUFFIXES]
        if name == 'osv': return [p for p in files if p.name in LOCK_NAMES]
        if name == 'zizmor': return [p for p in files if p.parent == self.root / '.github' / 'workflows' and p.suffix in {'.yml', '.yaml'}]
        return files

    def targets(self, name: str):
        return self._targets(name, self.files())

    def summary(self) -> dict:
        """Local, read-only preview. Counts are never execution coverage."""
        inventory = self.discover()
        def rel(p):
            return p.relative_to(self.root).as_posix() if p.is_relative_to(self.root) else '.'
        def paths(items): return [rel(p) for p in items]
        languages = Counter(LANGUAGES[p.suffix.lower()] for p in inventory.files if p.suffix.lower() in LANGUAGES)
        manifests = [p for p in inventory.files if p.name in MANIFEST_NAMES or
                     (p.name.startswith('requirements') and p.suffix == '.txt') or p.suffix in {'.csproj', '.fsproj'}]
        workflows = [p for p in inventory.files if p.parent.name == 'workflows' and p.parent.parent.name == '.github' and p.suffix in {'.yml', '.yaml'}]
        targets = {name: paths(self._targets(name, inventory.files)) for name in ('semgrep', 'gitleaks', 'osv', 'zizmor')}
        try:
            git_root = self.git_root()
            git_state = 'repository_root' if git_root else 'not_repository_root'
        except (OSError, subprocess.TimeoutExpired, ValueError):
            git_state = 'unverified'
        return {'schema': 'sentinel-discovery-v1', 'root': str(self.root),
                'state': 'blocked' if inventory.blockers else 'discovered',
                'execution_coverage': 'not_measured', 'git': git_state,
                'discovered_files': len(inventory.files), 'languages': dict(sorted(languages.items())),
                'files': paths(inventory.files), 'manifests': paths(manifests), 'workflow_candidates': paths(workflows),
                'scanner_candidates': targets,
                'excluded_entries': [{'path': rel(p), 'reason': reason} for p, reason in inventory.exclusions],
                'blockers': [{'path': rel(p), 'reason': reason} for p, reason in inventory.blockers]}

    def gitleaks_root(self):
        return self.root / self.profile['gitleaks'][0] if self.profile else self.root

    def gitleaks_config(self, base):
        # Regex path allowlist, not a new detection mechanism. All scope exclusions
        # are also used by the inventory. Keep user-supplied paths as data.
        value = base.read_text(encoding='utf-8')
        patterns = [r'(^|/)' + re.escape(x) + r'(/|$)' for x in sorted(SKIP_DIRS)]
        patterns.append(r'(^|/)\.venv[^/]*/')
        for p in (self.installation, self.report):
            if p != self.root and p.is_relative_to(self.root):
                relative = p.relative_to(self.root).as_posix()
                patterns.append(r'(^|/)' + re.escape(relative) + r'(/|$)')
        return value + '\n[[allowlists]]\ncondition = "OR"\npaths = [' + ', '.join(json.dumps(p) for p in patterns) + ']\n'

    @staticmethod
    def git_env():
        return {**{k:v for k,v in os.environ.items() if not k.startswith('GIT_')}, 'GIT_OPTIONAL_LOCKS':'0'}

    def git_root(self):
        # Never silently scan the history of a containing repository.
        if not (self.root / '.git').exists(): return False
        if (self.root / '.git').is_symlink(): return False
        proc = subprocess.run(['git','rev-parse','--show-toplevel'], cwd=self.root, capture_output=True, text=True, timeout=5, env=self.git_env())
        return proc.returncode == 0 and Path(proc.stdout.strip()).resolve() == self.root

    def fingerprint(self, name, config_files):
        digest = hashlib.sha256(name.encode()+os.fsencode(self.root)+json.dumps(self.profile, sort_keys=True).encode())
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
        else: files=self.targets(name)
        for path in [*files,*config_files]:
            before=path.stat()
            digest.update(os.fsencode(path)); digest.update(b'\0')
            if before.st_size > 10_000_000:
                if name != 'gitleaks': raise ScopeError('File exceeds fingerprint limit')
                digest.update(b'oversize'); continue
            with path.open('rb') as f:
                for block in iter(lambda:f.read(262144),b''): digest.update(block)
            after=path.stat()
            if (before.st_ino,before.st_size,before.st_mtime_ns)!=(after.st_ino,after.st_size,after.st_mtime_ns): raise ScopeError('Input changed during scan')
        return digest.hexdigest()
