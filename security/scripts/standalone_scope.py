"""File purpose: Project-bound scope adapter for existing scanner execution.
Version/date: SENT-STD.2 integration baseline / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D
"""
from __future__ import annotations
import hashlib
import json
import os
import re
import stat
import subprocess
from pathlib import Path

SKIP_DIRS = {'.git', 'node_modules', '.venv', 'venv', '__pycache__', '.cache', '.sentinel', 'dist', 'build', 'coverage'}
LOCK_NAMES = {'requirements.txt', 'requirements.lock', 'poetry.lock', 'uv.lock', 'Pipfile.lock', 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'go.mod', 'go.sum', 'Cargo.lock', 'Gemfile.lock', 'composer.lock', 'packages.lock.json', 'pubspec.lock'}

class ScopeError(ValueError): pass

class Scope:
    def __init__(self, root: Path, installation: Path, report: Path):
        self.root, self.installation, self.report = root, installation, report
        self.profile = None
        self.exclude = installation.relative_to(root).as_posix() if installation.is_relative_to(root) else None

    def excluded(self, p: Path) -> bool:
        return p == self.installation or p.is_relative_to(self.installation) or any(x in SKIP_DIRS or x.startswith('.venv') for x in p.relative_to(self.root).parts)

    def files(self):
        result = []
        def fail(e): raise e
        for parent, dirs, files in os.walk(self.root, followlinks=False, onerror=fail):
            base = Path(parent)
            for d in list(dirs):
                p = base / d
                if self.excluded(p): dirs.remove(d); continue
                if p.is_symlink(): raise ScopeError('Symlink in scan scope; select a narrower project')
                if (p / '.git').exists(): raise ScopeError('Nested Git repository in scan scope; select it separately')
            for f in files:
                p = base / f
                if self.excluded(p): continue
                if p.is_symlink(): raise ScopeError('Symlink in scan scope; select a narrower project')
                if not stat.S_ISREG(p.stat().st_mode): raise ScopeError('Nonregular file in scan scope')
                result.append(p)
                if len(result)>250000: raise ScopeError('Project file inventory exceeds limit')
        return sorted(result)

    def targets(self, name: str):
        files = self.files()
        if self.profile:
            roots = [self.root / p for p in self.profile[name]]
            files = [p for p in files if any(p == r or p.is_relative_to(r) for r in roots)]
        if name == 'osv': return [p for p in files if p.name in LOCK_NAMES]
        if name == 'zizmor': return [p for p in files if p.parent == self.root / '.github' / 'workflows' and p.suffix in {'.yml','.yaml'}]
        return files

    def gitleaks_root(self):
        return self.root / self.profile["gitleaks"][0] if self.profile else self.root

    def gitleaks_config(self, base):
        # Regex path allowlist, not a new detection mechanism. All scope exclusions
        # are also used by the inventory. Keep user-supplied paths as data.
        value = base.read_text(encoding="utf-8")
        patterns = [r"(^|/)" + re.escape(x) + r"(/|$)" for x in sorted(SKIP_DIRS)]
        patterns.append(r"(^|/)\.venv[^/]*/")
        if self.exclude:
            patterns.append(r"(^|/)" + re.escape(self.exclude) + r"(/|$)")
        return value + '\n[[allowlists]]\ncondition = "OR"\npaths = [' + ', '.join(json.dumps(p) for p in patterns) + ']\n'

    @staticmethod
    def git_env():
        return {**{k:v for k,v in os.environ.items() if not k.startswith("GIT_")}, "GIT_OPTIONAL_LOCKS":"0"}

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
