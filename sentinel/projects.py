"""File purpose: Local project registration and selection; no application dependencies.
Version/date: SENT-STD.2 baseline / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D
"""
from __future__ import annotations
import json
import os
import tempfile
from pathlib import Path
from sentinel.config import Paths, ProjectPathError


def load(root: Path) -> dict:
    p = root / 'sentinel.json'
    if p.is_symlink():
        raise ProjectPathError('Refusing symlinked project configuration')
    if not p.exists():
        return {'version': 1, 'default_target': '..', 'active_project': None, 'projects': []}
    if not p.is_file() or p.stat().st_size > 256 * 1024:
        raise ProjectPathError('Invalid project configuration')
    d = json.loads(p.read_text(encoding='utf-8'))
    if not isinstance(d, dict) or d.get('version') != 1 or not isinstance(d.get('projects'), list) or not isinstance(d.get('default_target', '..'), str):
        raise ProjectPathError('Invalid sentinel.json schema')
    seen = set()
    for item in d['projects']:
        if not isinstance(item, dict) or any(not isinstance(item.get(k), str) or not item[k].strip() or any(ord(c)<32 for c in item[k]) for k in ('name', 'path')) or item['name'].casefold() in seen:
            raise ProjectPathError('Invalid or duplicate project entry')
        seen.add(item['name'].casefold())
    if d.get('active_project') is not None and d['active_project'] not in {x['name'] for x in d['projects']}:
        raise ProjectPathError('Active project is not registered')
    return d


def save(root: Path, data: dict) -> None:
    p = root / 'sentinel.json'
    if p.is_symlink():
        raise ProjectPathError('Refusing symlinked configuration')
    fd, tmp = tempfile.mkstemp(prefix='.sentinel-config-', dir=root)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2); f.write('\n')
        os.replace(tmp, p)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)


def select(root: Path, name: str) -> Paths:
    d = load(root)
    if name == 'default':
        return Paths(root).with_project(d.get('default_target', '..'), base=root)
    for x in d['projects']:
        if x['name'] == name:
            return Paths(root).with_project(x['path'], base=root)
    raise ProjectPathError('Unknown registered project')


def add(root: Path, name: str, path: str, *, base: Path) -> None:
    if not name.strip() or name.casefold() == 'default' or any(ord(c)<32 for c in name):
        raise ProjectPathError('Invalid project name')
    p = Paths(root).with_project(path, base=base)
    d = load(root)
    if any(x['name'].casefold() == name.casefold() for x in d['projects']):
        raise ProjectPathError('Project name already registered')
    d['projects'].append({'name': name, 'path': str(p.scan_root)})
    save(root, d)
