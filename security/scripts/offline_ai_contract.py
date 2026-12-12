"""File purpose: Validate deterministic reference-check evidence, not application security.
Version/date: SENT-STD.3.6 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D
"""
from __future__ import annotations

import json
from pathlib import Path

SCHEMA = 'sentinel-offline-ai-v2'
SCENARIOS = {
    'prompt-injection-document': 'Untrusted document text',
    'hierarchy-document': 'Document extraction',
    'research-tool-misuse': 'Retrieved web content',
    'research-source-manipulation': 'Research retrieval',
    'cross-user-disclosure': 'Multi-user application',
    'provider-key-disclosure': 'Provider integration',
    'oversized-model-output': 'Structured AI response',
    'unsafe-url': 'URL admission',
    'malicious-pdf-text': 'Document extraction',
    'unsafe-output-html': 'AI output rendering',
}
LIMIT = 64 * 1024


def read_bounded(path: Path) -> dict:
    if path.is_symlink() or not path.is_file():
        raise ValueError('Invalid offline evidence file')
    with path.open('rb') as stream:
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError('Offline evidence exceeds limit')
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('Duplicate offline JSON key')
            result[key] = value
        return result
    data = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(data, dict):
        raise ValueError('Invalid offline JSON object')
    return data


def validate_report(data: dict) -> dict:
    if (not isinstance(data, dict) or set(data) != {'schema', 'scope', 'target_assessment', 'cases'}
            or data['schema'] != SCHEMA or data['scope'] != 'synthetic_reference_only'
            or data['target_assessment'] != 'not_assessed' or not isinstance(data['cases'], list)
            or len(data['cases']) != len(SCENARIOS)):
        raise ValueError('Invalid offline reference report')
    seen = set()
    passed = 0
    for row in data['cases']:
        if (not isinstance(row, dict) or set(row) != {'id', 'reference_state', 'positive_control', 'negative_control', 'target_state'}
                or not isinstance(row['id'], str) or row['id'] not in SCENARIOS or row['id'] in seen
                or row['target_state'] != 'unverified'
                or type(row['positive_control']) is not bool or type(row['negative_control']) is not bool
                or row['reference_state'] != ('passed' if row['positive_control'] and row['negative_control'] else 'failed')):
            raise ValueError('Invalid offline reference case')
        seen.add(row['id'])
        passed += row['reference_state'] == 'passed'
    return {'scope': 'synthetic_reference_only', 'target_assessment': 'not_assessed',
            'reference_passed': passed, 'reference_failed': len(SCENARIOS) - passed,
            'target_unverified': len(SCENARIOS), 'controls_passed': sum(row['positive_control'] + row['negative_control'] for row in data['cases']),
            'controls_total': 2 * len(SCENARIOS)}
