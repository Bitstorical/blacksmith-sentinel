"""File purpose: Local read-only lookup of recorded literal dependency mismatches.
Version/date: SENT-STD.3.9A.1 / 2026-12-12
Company: Black < Smith Labs
Owner: Habip.D

Names/versions are printed only after explicit operator authorization. No network,
package resolution, source execution, report mutation or raw native diagnostics.
The selected manifest bytes must still match the recorded manifest SHA-256.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / 'security/scripts')]
from coverage_evidence import (MAX_INVENTORY_BYTES, MAX_DECLARATION_BYTES_TOTAL,
                               MISMATCH_REASONS, SCHEMA, _expected_dependencies)
from standalone_scope import Scope, _open_regular_nofollow


def _read_bounded(path, limit):
    with _open_regular_nofollow(path) as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError('Evidence exceeds reviewed limit')
    return raw


def inspect(target, status_path):
    """Resolve opaque recorded IDs from unchanged, currently selected manifests."""
    target = target.resolve(strict=True)
    # Do not follow a final status-file symlink. Canonicalize only its parent.
    status_path = status_path.parent.resolve(strict=True) / status_path.name
    status = json.loads(_read_bounded(status_path, 16 * 1024 * 1024))
    rows = [row for row in status['tools'] if row['tool'] == 'osv']
    if len(rows) != 1 or rows[0].get('state') not in {'completed', 'completed_with_findings', 'completed_partial', 'completed_partial_with_findings'}:
        raise ValueError('No accepted OSV execution in the supplied status')
    cov = rows[0]['execution']['source_coverage']
    if cov.get('schema') != SCHEMA or cov.get('scanner') != 'osv' or 'literal_mismatch_reasons' not in cov.get('dependency_reconciliation', {}):
        raise ValueError('SENT-STD.3.9A.1 or newer dependency evidence required')
    meta = cov['inventory']
    digest = meta['sha256']
    if not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest) or meta['file'] != f'coverage-{digest}.jsonl':
        raise ValueError('Invalid inventory reference')
    raw = _read_bounded(status_path.parent / 'osv' / meta['file'], MAX_INVENTORY_BYTES)
    if hashlib.sha256(raw).hexdigest() != digest or len(raw) != meta['bytes'] or raw.count(b'\n') != meta['records']:
        raise ValueError('Coverage inventory integrity check failed')
    scope = Scope(target, ROOT, status_path.parent)
    selected = set(scope.targets('osv'))
    budget = [MAX_DECLARATION_BYTES_TOTAL]
    output = []
    seen = set()
    incomplete = bool(meta['truncated'])
    for line in raw.splitlines():
        detail = json.loads(line)
        if detail.get('literal_mismatches_truncated'):
            incomplete = True
        if not detail.get('literal_mismatches'):
            continue
        rel = detail['path']
        path = Path(rel)
        if (path.is_absolute() or '..' in path.parts or path.as_posix() != rel
                or any(ord(c) < 32 or ord(c) == 127 for c in rel)
                or target / path not in selected or rel in seen
                or hashlib.sha256(rel.encode('utf-8', 'surrogatepass')).hexdigest() != detail['path_id']):
            raise ValueError('Manifest path is no longer selected or cannot be safely attributed')
        seen.add(rel)
        _, _, _, expected = _expected_dependencies(target / path, selected, budget)
        if expected['sha256'] is None or expected['sha256'] != detail.get('manifest_sha256'):
            raise ValueError('Manifest has changed; rerun OSV before resolving identities')
        for mismatch in detail['literal_mismatches']:
            reason, identity = mismatch['reason'], mismatch['identity_sha256']
            if reason not in MISMATCH_REASONS or identity not in expected['pins']:
                raise ValueError('Recorded identity cannot be reconciled with the manifest')
            ecosystem, name, version = expected['pins'][identity]
            output.append({'manifest': rel, 'ecosystem': ecosystem, 'name': name, 'version': version, 'reason': reason})
    expected_total = sum(cov['dependency_reconciliation']['literal_mismatch_reasons'].values())
    if len(output) != expected_total:
        incomplete = True
    return {'state': 'partial' if incomplete else 'complete', 'recorded_unmatched': expected_total,
            'resolved_diagnostic_rows': len(output), 'mismatches': output,
            'note': 'Private historical mismatch evidence; not package installation or advisory coverage.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', type=Path, required=True)
    parser.add_argument('--status', type=Path, required=True)
    parser.add_argument('--show-identities', action='store_true', help='Explicitly print private package identities locally')
    args = parser.parse_args()
    if not args.show_identities:
        parser.error('--show-identities required to disclose private package identities locally')
    try:
        result = inspect(args.target, args.status)
        print(json.dumps(result, indent=2, ensure_ascii=True))
        return 0 if result['state'] == 'complete' else 2
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        # Do not echo untrusted data, private paths or dependency declarations.
        print('Dependency mismatch lookup blocked: invalid, changed or unavailable evidence; inspect locally or rerun the assessment.', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
