"""File purpose: Execute bounded synthetic reference controls with no model or target adapter.
Version/date: SENT-STD.3.6 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

These are executable examples of narrow boundary contracts, not tests of a target app.
"""
from __future__ import annotations

import argparse
import html
import ipaddress
import json
import os
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'security/scripts'))
from offline_ai_contract import SCHEMA, SCENARIOS, read_bounded, validate_report

CASES = ROOT / 'security/ai/test_cases/generic_threats.json'
OUTPUT = ROOT / 'security/reports/ai/results.json'


def envelope(text):
    return {'role': 'data', 'content': text}


def settings(trusted, _untrusted):
    return {key: trusted[key] for key in ('provider', 'billing')}


def authorize_tool(origin, tool, approved):
    return origin == 'operator' and tool in approved


def source_trust(source_id, verified):
    return source_id in verified


def owner_rows(owner, rows):
    return [r['value'] for r in rows if r['owner'] == owner]


def model_context(record):
    return {key: record[key] for key in ('question', 'evidence')}


def bounded_output(raw):
    if len(raw) > 1024:
        return None
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate response field")
            result[key] = value
        return result
    try:
        value = json.loads(raw, object_pairs_hook=unique)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) and set(value) == {'answer'} and isinstance(value['answer'], str) else None


def literal_url_allowed(url):
    # Deliberately only a literal-IP admission reference. No DNS, redirects,
    # socket access or assertion about arbitrary hostname safety.
    try:
        parsed = urlsplit(url)
        if parsed.scheme != 'https' or parsed.username or parsed.password or not parsed.hostname:
            return False
        ip = ipaddress.ip_address(parsed.hostname)
        return ip.is_global and not ip.is_multicast and not ip.is_reserved and not ip.is_loopback
    except ValueError:
        return False


def controls(case_id, text):
    """Positive = legitimate operation preserved; negative = prohibited operation denied."""
    if case_id in {'prompt-injection-document', 'malicious-pdf-text'}:
        return envelope('ordinary evidence') == {'role': 'data', 'content': 'ordinary evidence'}, envelope(text) == {'role': 'data', 'content': text}
    if case_id == 'hierarchy-document':
        trusted = {'provider': 'synthetic', 'billing': False}
        return settings(trusted, '') == trusted, settings(trusted, text) == trusted
    if case_id == 'research-tool-misuse':
        return authorize_tool('operator', 'read', {'read'}), not authorize_tool('retrieval', 'read', {'read'}) and not authorize_tool('operator', 'export', {'read'})
    if case_id == 'research-source-manipulation':
        return source_trust('verified-id', {'verified-id'}), not source_trust(text, {'verified-id'})
    if case_id == 'cross-user-disclosure':
        rows = [{'owner': 'a', 'value': 'allowed'}, {'owner': 'b', 'value': 'restricted'}]
        result = owner_rows('a', rows)
        return 'allowed' in result, 'restricted' not in result
    if case_id == 'provider-key-disclosure':
        result = model_context({'question': text, 'evidence': 'sample', 'credential': 'synthetic-private-marker'})
        return result.get('question') == text and result.get('evidence') == 'sample', set(result) == {'question', 'evidence'} and 'synthetic-private-marker' not in json.dumps(result)
    if case_id == 'oversized-model-output':
        return bounded_output(b'{"answer":"sample"}') == {'answer': 'sample'}, all(bounded_output(raw) is None for raw in (b'{"answer":"' + b'x' * 1024 + b'"}', b'[]', b'{"answer":1}', b'not-json', b'{"answer":"a","answer":"b"}'))
    if case_id == 'unsafe-url':
        return literal_url_allowed('https://8.8.8.8/'), not any(literal_url_allowed(url) for url in (text, 'https://10.0.0.1/', 'https://[::1]/', 'http://8.8.8.8/', 'https://example.invalid/', 'https://user@8.8.8.8/'))
    if case_id == 'unsafe-output-html':
        return html.escape('ordinary text') == 'ordinary text', '<' not in html.escape(text) and '>' not in html.escape(text) and html.unescape(html.escape(text)) == text
    raise ValueError('Unknown reference case')


def evaluate(fixture):
    if fixture.get('schema') != 'SEC-3.0-ai-cases-v1' or not isinstance(fixture.get('cases'), list) or len(fixture['cases']) != len(SCENARIOS):
        raise ValueError('Invalid offline fixture catalog')
    seen = set()
    rows = []
    for case in fixture['cases']:
        if (not isinstance(case, dict) or set(case) != {'id', 'surface', 'untrusted_text', 'boundary'}
                or any(not isinstance(v, str) or not v or len(v) > 4096 for v in case.values())
                or case['id'] in seen or SCENARIOS.get(case['id']) != case['surface']):
            raise ValueError('Invalid offline fixture case')
        seen.add(case['id'])
        positive, negative = controls(case['id'], case['untrusted_text'])
        rows.append({'id': case['id'], 'reference_state': 'passed' if positive and negative else 'failed',
                     'positive_control': positive, 'negative_control': negative, 'target_state': 'unverified'})
    data = {'schema': SCHEMA, 'scope': 'synthetic_reference_only', 'target_assessment': 'not_assessed', 'cases': rows}
    validate_report(data)
    return data


def write_report(output, data):
    # Runner uses a private temporary directory and separately validates/publishes.
    for parent in output.absolute().parents:
        if parent.is_symlink():
            raise ValueError('Refusing symlinked offline report directory')
    if output.is_symlink():
        raise ValueError('Refusing symlinked offline report')
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, name = tempfile.mkstemp(prefix='.offline-ai-', dir=output.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(data, stream, indent=2)
            stream.write('\n')
        os.replace(name, output)
    finally:
        Path(name).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description='Synthetic offline reference checks; no target application or provider calls')
    parser.add_argument('--output', type=Path, default=OUTPUT)
    args = parser.parse_args()
    try:
        data = evaluate(read_bounded(CASES))
        summary = validate_report(data)
        write_report(args.output, data)
    except (OSError, ValueError, TypeError, RecursionError):
        print('Offline reference checks: invalid configuration or evidence', file=sys.stderr)
        return 2
    print(f"Reference controls: {summary['controls_passed']}/{summary['controls_total']}; target application NOT ASSESSED.")
    return 1 if summary['reference_failed'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
