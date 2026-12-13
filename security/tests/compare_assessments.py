"""File purpose: Read-only parity comparison of two standalone assessment snapshots.
Version/date: SENT-INT.5 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

Supply the two snapshot directories, each containing run-status.json and
security-summary.json. Prints counts and parity decisions, never raw findings.
"""
from __future__ import annotations
import argparse
import json
import re
from pathlib import Path

PRIMARY = ('semgrep', 'gitleaks', 'osv', 'zizmor')
USABLE = {'completed', 'completed_with_findings', 'completed_partial', 'completed_partial_with_findings'}


def read(path: Path, schema: str) -> dict:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 32 * 1024 * 1024:
        raise ValueError('Missing, unsafe or oversized evidence file')
    data = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(data, dict) or data.get('schema') != schema:
        raise ValueError('Unexpected evidence schema')
    return data


def load(directory: Path) -> tuple[dict, dict]:
    status = read(directory/'run-status.json', 'SEC-3.0-run-v1')
    summary = read(directory/'security-summary.json', 'SEC-3.0-summary-v1')
    if (status.get('mode') != 'quick' or summary.get('mode') not in ('quick', 'combined') or
            not isinstance(status.get('timestamp'), str) or status['timestamp'] != summary.get('scan_timestamp') or
            not isinstance(summary.get('project_root'), str) or not summary['project_root'] or
            summary.get('scan_profile') != (status.get('scan_profile') or 'project-default') or
            summary.get('report_status') != 'generated'):
        raise ValueError('Requires matching quick-run status and generated standalone summary')
    return status, summary


def compare(before: tuple[dict, dict], after: tuple[dict, dict]) -> dict:
    a, sa = before; b, sb = after
    if sa.get('project_root') != sb.get('project_root') or sa.get('scan_profile') != sb.get('scan_profile'):
        raise ValueError('Project or profile differs; parity comparison refused')
    def by_tool(status):
        rows = status.get('tools')
        if not isinstance(rows, list) or not all(isinstance(row, dict) and row.get('tool') in PRIMARY for row in rows):
            raise ValueError('Invalid scanner rows')
        mapped = {row['tool']: row for row in rows}
        if len(rows) != len(mapped) or set(mapped) != set(PRIMARY):
            raise ValueError('Missing or duplicate primary scanner rows')
        return mapped
    def ids(summary, key):
        rows = summary.get('findings')
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise ValueError('Invalid findings array')
        selected = [row for row in rows if row.get('tool') == key and row.get('kind') in ('potential_weakness', 'confirmed_vulnerability', 'code_quality_issue')]
        if any(row.get('scan_current') is not True or not isinstance(row.get('finding_id'), str) for row in selected):
            raise ValueError('Stale or malformed finding evidence')
        found = {row['finding_id'] for row in selected}
        if len(found) != len(selected):
            raise ValueError('Duplicate finding identities')
        return found
    aa, bb = by_tool(a), by_tool(b)
    result = []
    for key in PRIMARY:
        x, y = aa[key], bb[key]
        fx, fy = x.get('input_fingerprint'), y.get('input_fingerprint')
        fingerprint_match = isinstance(fx, str) and re.fullmatch(r'[0-9a-f]{64}', fx) is not None and fx == fy
        versions_match = isinstance(x.get('version'), str) and bool(x['version']) and x['version'] == y.get('version')
        current = all(s.get('check_states', {}).get(key, {}).get('current') is True and
                      s['check_states'][key].get('timestamp') == t.get('timestamp') and
                      s['check_states'][key].get('state') == r.get('state') and
                      s['check_states'][key].get('version') == r.get('version') and
                      s['check_states'][key].get('finding_count') == r.get('finding_count')
                      for s, t, r in ((sa, a, x), (sb, b, y)))
        ix, iy = ids(sa, key), ids(sb, key)
        def execution_signature(row):
            e = row.get('execution', {})
            app = row.get('applicability', {})
            return (row.get('state'), row.get('exit_code'), row.get('finding_count'), row.get('warning_count'),
                    e.get('candidate_count'), e.get('batches_planned'), e.get('batches_completed'),
                    e.get('batch_exit_codes'), app.get('selection'), app.get('unselected_relevant_count'),
                    app.get('selected_languages'), app.get('unselected_languages'))
        def valid_execution(row):
            e = row.get('execution', {})
            app = row.get('applicability', {})
            values = [row.get('finding_count'), row.get('warning_count'), e.get('candidate_count'),
                      e.get('batches_planned'), e.get('batches_completed'), app.get('unselected_relevant_count')]
            return (all(type(v) is int and v >= 0 for v in values) and
                    e['batches_planned'] == e['batches_completed'] > 0 and
                    isinstance(e.get('batch_exit_codes'), list) and len(e['batch_exit_codes']) == e['batches_completed'] and
                    all(type(v) is int for v in e['batch_exit_codes']) and
                    app.get('selection') in ('selected', 'limited'))
        comparable = (valid_execution(x) and valid_execution(y) and fingerprint_match and versions_match and current and
                      all(r.get('state') in USABLE and r.get('fingerprint_issue') is None for r in (x, y)))
        same = execution_signature(x) == execution_signature(y) and ix == iy
        state = ('inconclusive' if not comparable else 'matched' if same else
                 'advisory_drift_or_difference' if key == 'osv' else 'different')
        result.append({'scanner': key, 'state': state, 'fingerprint_match': fingerprint_match,
                       'version_match': versions_match, 'current_evidence': current,
                       'before_findings': len(ix), 'after_findings': len(iy),
                       'added_ids': len(iy-ix), 'removed_ids': len(ix-iy),
                       'execution_signature_match': execution_signature(x) == execution_signature(y)})
    return {'schema': 'sentinel-assessment-parity-v1', 'state': 'matched' if all(r['state']=='matched' for r in result) else 'review_required',
            'scanners': result, 'actual_source_coverage': 'not_measured',
            'note': 'Matching evidence is not proof of security or file-level scan coverage; OSV advisories may change.'}


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('before', type=Path); p.add_argument('after', type=Path)
    args = p.parse_args()
    try:
        result = compare(load(args.before), load(args.after))
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        print(json.dumps({'state': 'invalid_evidence', 'reason': type(exc).__name__}))
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result['state'] == 'matched' else 2


if __name__ == '__main__':
    raise SystemExit(main())
