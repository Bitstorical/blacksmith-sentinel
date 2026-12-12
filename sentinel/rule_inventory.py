"""File purpose: Offline inspection of the shipped local rule inventory.
Version/date: SENT-STD.3.3 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

The catalog is descriptive, bound to exact config bytes, not an approval or
signature. It does not load target project configs or execute any scanner.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path


class RuleInventoryError(ValueError):
    """The bundled catalog cannot reliably describe the current local rules."""


CONFIGS = {'semgrep': 'semgrep/sentinel.yml', 'gitleaks': 'gitleaks/gitleaks.toml'}
MAX_BYTES = 1024 * 1024


def _read(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES:
        raise RuleInventoryError('Rule inventory or configuration is unavailable')
    with path.open('rb') as stream:
        content = stream.read(MAX_BYTES + 1)
    if len(content) > MAX_BYTES:
        raise RuleInventoryError('Rule inventory exceeds reviewed size limit')
    return content


def inspect_rules(installation: Path) -> dict:
    """Describe the exact shipped configs, or refuse stale/unknown claims."""
    base = installation / 'security' / 'configs'
    try:
        catalog = json.loads(_read(base / 'rule-inventory.json'))
        if catalog['schema'] != 'sentinel-rule-inventory-v1':
            raise RuleInventoryError('Unsupported rule inventory schema')
        for scanner, relative in CONFIGS.items():
            entry = catalog[scanner]
            observed = hashlib.sha256(_read(base / relative)).hexdigest()
            if observed != entry['sha256']:
                raise RuleInventoryError(f'{scanner}: local rule configuration differs from the reviewed inventory; coverage inventory unknown')
            rules = entry['rules']
            if not isinstance(rules, list) or not rules:
                raise RuleInventoryError('Invalid rule inventory entries')
            ids = [rule['id'] for rule in rules]
            if any(not isinstance(x, str) or not x.startswith('sentinel.') and not x.startswith('sentinel-') for x in ids) or len(ids) != len(set(ids)):
                raise RuleInventoryError('Invalid or duplicate local rule IDs')
            entry['local_rule_count'] = len(rules)
        counts = Counter(language for rule in catalog['semgrep']['rules'] for language in rule['languages'])
        catalog['semgrep']['language_rule_counts'] = dict(sorted(counts.items()))
        catalog['semgrep']['general_quality_rule_count'] = sum(rule['classification'] == 'general_code_quality' for rule in catalog['semgrep']['rules'])
        catalog['state'] = 'configuration_matched'
        catalog['execution_coverage'] = 'not_measured'
        return catalog
    except RuleInventoryError:
        raise
    except (OSError, UnicodeError, KeyError, TypeError, ValueError) as exc:
        raise RuleInventoryError('Rule inventory unavailable or invalid') from exc
