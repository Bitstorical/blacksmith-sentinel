"""File purpose: Native Semgrep fixture acceptance with exact match reconciliation.
Version/date: SENT-KP.7.3 / 2026-12-13
Company: Blacksmith Labs
Owner: Habip.D

No target project code is loaded or executed. Only reviewed local fixture copies
are scanned, using the existing managed scanner and installation-wide lock.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from sentinel.config import Paths
from sentinel.rule_inventory import inspect_rules, _read
from sentinel.services.locking import operation_lock, OperationBusy
from sentinel.services.versions import VersionService, _load_runner

FIXTURES = {'sentinel.py': 'python', 'sentinel.jsx': 'javascript', 'sentinel.tsx': 'typescript'}
ANNOTATION = re.compile(r'^\s*(?:#|//)\s*(ruleid|ok):\s*(sentinel\.[\w.-]+)\s*$')
MAX_REPORT = 8 * 1024 * 1024
EVIDENCE_NAME = 'native-rule-validation.json'


class ValidationError(ValueError):
    pass


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def snapshot(paths: Paths) -> tuple[dict, dict[str, bytes], set, set, dict]:
    catalog = inspect_rules(paths.root)
    config = paths.security / 'configs/semgrep/sentinel.yml'
    data = {'sentinel.yml': _read(config)}
    if digest(data['sentinel.yml']) != catalog['semgrep']['sha256']:
        raise ValidationError('Rule configuration changed during snapshot')
    folder = paths.security / 'tests/rule-fixtures'
    if folder.is_symlink() or not folder.is_dir():
        raise ValidationError('Fixture directory unavailable')
    positive, negative = set(), set()
    by_language = {}
    for filename, language in FIXTURES.items():
        data[filename] = _read(folder / filename)
        lines = data[filename].decode('utf-8').splitlines()
        expected = {r['id'] for r in catalog['semgrep']['rules'] if language in r['languages']}
        if not expected:
            raise ValidationError(f'No configured rules for {language}')
        for i, line in enumerate(lines):
            match = ANNOTATION.fullmatch(line)
            if not match:
                if re.match(r'^\s*(?:#|//)\s*(?:ruleid|ok|todoruleid|todook)\s*:', line):
                    raise ValidationError(f'Invalid fixture annotation: {filename}:{i+1}')
                continue
            kind, rule = match.groups()
            if rule not in expected or i + 1 >= len(lines) or not lines[i+1].strip() or lines[i+1].lstrip().startswith(('#', '//')):
                raise ValidationError(f'Invalid fixture assertion: {filename}:{i+1}')
            (positive if kind == 'ruleid' else negative).add((filename, rule, i+2))
        for assertions in (positive, negative):
            if {r for f, r, _ in assertions if f == filename} != expected:
                raise ValidationError(f'Missing positive or negative rule assertions: {filename}')
        by_language[language] = len(expected)
    if positive & negative or {r for f,r,l in positive} != {r['id'] for r in catalog['semgrep']['rules']}:
        raise ValidationError('Contradictory or incomplete rule assertions')
    return catalog, data, positive, negative, by_language


def _verified_runtime(paths: Paths):
    # VersionService.local invokes the existing pin/receipt/version checks, with
    # the same standalone managed root as the normal CLI (no PATH fallback).
    rows = VersionService(paths).local(('semgrep',))
    if len(rows) != 1 or not rows[0].ready or rows[0].integrity != 'verified' or rows[0].installed != rows[0].approved:
        raise ValidationError('Approved managed Semgrep is not ready; use Scanner Management / verify semgrep')
    runner = _load_runner(paths)
    item = runner.verified_tool(runner.load_manifest(paths.manifest), 'semgrep')
    binary = paths.tools / 'semgrep-venv/bin/semgrep'
    if item.get('enabled') is False or item['distribution'] != 'pypi-locked' or item['version'] != rows[0].approved or not binary.is_file() or binary.is_symlink():
        raise ValidationError('Managed Semgrep changed during verification')
    return runner, binary, item


def _fixture_name(value: object, directory: Path) -> str:
    if not isinstance(value, str) or not value:
        raise ValidationError('Invalid native result path')
    path = Path(value)
    path = path if path.is_absolute() else directory / path
    canonical = path.resolve()
    if canonical.parent != directory.resolve() or canonical.name not in FIXTURES:
        raise ValidationError('Native result path outside fixture scope')
    return canonical.name


def evaluate(raw: dict, directory: Path, positive: set, negative: set, version: str) -> dict:
    if not isinstance(raw, dict) or raw.get('version') != version:
        raise ValidationError('Native result version missing or different from approved scanner')
    results, errors, paths = raw.get('results'), raw.get('errors'), raw.get('paths')
    if not isinstance(results, list) or not isinstance(errors, list) or not isinstance(paths, dict):
        raise ValidationError('Incomplete native JSON result')
    scanned = paths.get('scanned')
    skipped = paths.get('skipped', [])
    if not isinstance(scanned, list) or not isinstance(skipped, list):
        raise ValidationError('Native scanned/skipped inventory invalid')
    observed_files = {_fixture_name(p, directory) for p in scanned}
    observed = set()
    known = {rule for _, rule, _ in positive}
    for row in results:
        if not isinstance(row, dict) or not isinstance(row.get('start'), dict):
            raise ValidationError('Malformed native finding')
        rule, line = row.get('check_id'), row['start'].get('line')
        if not isinstance(rule, str) or rule not in known or type(line) is not int or line < 1:
            raise ValidationError('Unknown rule or malformed native finding location')
        observed.add((_fixture_name(row.get('path'), directory), rule, line))
    def entries(values):
        return [{'fixture': f, 'rule': r, 'line': l} for f,r,l in sorted(values)]
    missed, unexpected = positive - observed, observed - positive
    negative_hits = negative & observed
    complete = observed_files == set(FIXTURES) and not skipped and not errors
    return {'state': 'passed' if complete and not missed and not unexpected else 'failed',
            'scanned_fixtures': sorted(observed_files), 'missing_fixtures': sorted(set(FIXTURES)-observed_files),
            'native_errors': len(errors), 'native_skipped': len(skipped),
            'native_error_types': sorted({e['type'] if isinstance(e, dict) and isinstance(e.get('type'), str) and re.fullmatch(r'[A-Za-z][A-Za-z0-9_ ]{0,63}', e['type']) else 'unclassified' for e in errors}),
            'positive_expected': len(positive), 'positive_matched': len(positive & observed),
            'negative_expected': len(negative), 'negative_matched': len(negative_hits),
            'negative_passed': len(negative-negative_hits) if complete else None,
            'missed': entries(missed), 'unexpected': entries(unexpected), 'negative_hits': entries(negative_hits),
            'rule_language_pairs_matched': len({(f,r) for f,r,l in positive & observed}),
            'unique_rules_matched': len({r for f,r,l in positive & observed})}


def _write_evidence(paths: Paths, result: dict) -> None:
    folder = paths.operation_directory
    dest = folder / EVIDENCE_NAME
    if folder.is_symlink() or dest.is_symlink():
        raise ValidationError('Refusing symlinked native validation evidence')
    fd, name = tempfile.mkstemp(prefix='.rule-validation-', dir=folder)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(result, stream, indent=2, sort_keys=True)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, dest)
    finally:
        Path(name).unlink(missing_ok=True)


def validate_rules(paths: Paths) -> dict:
    result = {'schema': 'sentinel-native-rule-validation-v1', 'state': 'blocked',
              'scope': 'bundled_semgrep_fixtures_only', 'started_at': datetime.now(timezone.utc).isoformat(),
              'project_coverage': 'not_measured', 'validator_revision': 'SENT-STD.3.3A',
              'platform': f'{platform.system().lower()}-{platform.machine().lower()}'}
    try:
        with operation_lock(paths):
            # Replace earlier evidence at the start: even abrupt interruption cannot
            # leave a previous pass presented as this attempt's result.
            _write_evidence(paths, {**result, 'state': 'running'})
            try:
                catalog, data, positive, negative, languages = snapshot(paths)
                result.update(config_sha256=digest(data['sentinel.yml']),
                              fixture_sha256={f: digest(data[f]) for f in FIXTURES},
                              expected_rule_count=catalog['semgrep']['local_rule_count'],
                              expected_rule_language_pairs=sum(languages.values()), language_rule_counts=languages,
                              positive_expected=len(positive), negative_expected=len(negative))
                runner, binary, item = _verified_runtime(paths)
                result.update(scanner_version=item['version'], approved_lock_sha256=item['artifact_sha256'])
                manifest_sha = digest(_read(paths.manifest))
                result['manifest_sha256'] = manifest_sha
                with tempfile.TemporaryDirectory(prefix='sentinel-rule-validation-') as temporary:
                    work = Path(temporary).resolve()
                    for name, content in data.items():
                        (work / name).write_bytes(content)
                    # No user HOME/config, project cwd, credentials, remote rules or
                    # inherited Semgrep/Git environment. Not an OS network sandbox.
                    environment = runner.semgrep_runtime_env(binary, {'PATH': os.defpath, 'HOME': str(work),
                        'TMPDIR': str(work), 'LANG': 'en_US.UTF-8', 'PYTHONNOUSERSITE': '1',
                        'SEMGREP_SEND_METRICS': 'off', 'SEMGREP_ENABLE_VERSION_CHECK': '0'})
                    command = [str(binary), 'scan', '--config', 'sentinel.yml', '--json', '--strict',
                        '--metrics', 'off', '--disable-version-check', '--no-git-ignore', '--disable-nosem',
                        '--no-rewrite-rule-ids', '--oss-only', *FIXTURES]
                    output, errors = work / 'native.json', work / 'native.stderr'
                    code = runner._execute_scanner(command, output, errors, item['timeout_seconds'], cwd=work, environment=environment)
                    result['native_exit_code'] = code
                    if output.stat().st_size > MAX_REPORT:
                        raise ValidationError('Native fixture report exceeds size limit')
                    try:
                        raw = json.loads(output.read_bytes())
                    except (ValueError, UnicodeError) as exc:
                        raise ValidationError('Native scanner returned invalid JSON') from exc
                    result.update(evaluate(raw, work, positive, negative, item['version']))
                    if code != 0:
                        result.update(state='failed', negative_passed=None, error='Native Semgrep exited unsuccessfully')
                    if any((work / name).read_bytes() != content for name, content in data.items()):
                        raise ValidationError('Isolated fixture/config changed during scan')
                if snapshot(paths)[1] != data or digest(_read(paths.manifest)) != manifest_sha:
                    raise ValidationError('Local rules, fixtures or manifest changed during validation')
                # Recheck the exact approved managed version/lock before publication.
                _, _, after = _verified_runtime(paths)
                if after['version'] != item['version'] or after['artifact_sha256'] != item['artifact_sha256']:
                    raise ValidationError('Managed scanner approval changed during validation')
            except subprocess.TimeoutExpired:
                result.update(state='failed', error='Native Semgrep validation timed out')
            except KeyboardInterrupt:
                result.update(state='cancelled', error='Native validation cancelled')
            except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
                result.update(state='failed' if 'scanner_version' in result else 'blocked',
                              error=str(exc) if isinstance(exc, ValidationError) else f'Validation unavailable ({type(exc).__name__})')
            result['finished_at'] = datetime.now(timezone.utc).isoformat()
            _write_evidence(paths, result)
            result['evidence'] = str(paths.operation_directory.relative_to(paths.root) / EVIDENCE_NAME)
    except (OSError, ValueError, OperationBusy) as exc:
        result.update(state='blocked', error=f'Validation evidence or operation lock unavailable ({type(exc).__name__})')
        result.pop('evidence', None)
    return result


def current_validation_status(paths: Paths) -> dict:
    """Read local acceptance evidence without invoking scanners or changing state.

    A matching receipt/config/fixture/approval is not runtime-file attestation.
    The existing verify command remains responsible for live version checks.
    """
    def status(state, reason, version=None):
        return {'state': state, 'reason': reason, 'scanner_version': version}

    evidence = paths.operation_directory / EVIDENCE_NAME
    try:
        if any(p.is_symlink() for p in (evidence, evidence.parent, paths.reports, paths.security)):
            return status('unknown', 'Validation evidence path is symlinked')
        if not evidence.exists():
            return status('pending', 'No local native validation evidence')
        row = json.loads(_read(evidence))
        if not isinstance(row, dict) or row.get('schema') != 'sentinel-native-rule-validation-v1' or row.get('validator_revision') != 'SENT-STD.3.3A':
            return status('unknown', 'Unrecognized validation evidence')
        if row.get('state') == 'running':
            return status('pending', 'Validation running or interrupted')
        if row.get('state') not in {'passed', 'failed', 'blocked', 'cancelled'}:
            return status('unknown', 'Unrecognized validation state')
        if row.get('state') != 'passed' and not row.get('config_sha256'):
            return status(row['state'], 'Latest validation did not complete a configuration snapshot')
        version = row.get('scanner_version')
        current_config = digest(_read(paths.security / 'configs/semgrep/sentinel.yml'))
        current_fixtures = {f: digest(_read(paths.security / 'tests/rule-fixtures' / f)) for f in FIXTURES}
        if (row.get('platform') != f'{platform.system().lower()}-{platform.machine().lower()}' or
                row.get('config_sha256') != current_config or
                row.get('fixture_sha256') != current_fixtures):
            return status('stale', 'Platform, rule configuration or fixtures changed', version)
        if row.get('state') != 'passed' and not version:
            return status(row['state'], 'Latest validation did not reach native execution')
        if row.get('manifest_sha256') != digest(_read(paths.manifest)):
            return status('stale', 'Approved scanner manifest changed', version)
        # Existing offline lock and receipt checks; no --version subprocess.
        catalog, data, positive, negative, languages = snapshot(paths)
        runner = _load_runner(paths)
        try:
            item = runner.verified_tool(runner.load_manifest(paths.manifest), 'semgrep')
        except (OSError, ValueError, KeyError):
            return status('stale', 'Approved Semgrep lock or manifest no longer verifies', version)
        if (version != item['version'] or row.get('approved_lock_sha256') != item['artifact_sha256'] or
                not runner._verified_semgrep_install(paths.tools / 'semgrep-venv/bin/semgrep', item)):
            return status('stale', 'Approved version, lock or installation receipt no longer matches', version)
        if row['state'] != 'passed':
            return status(row['state'], 'Latest matching native validation did not pass', version)
        if (row.get('scope') != 'bundled_semgrep_fixtures_only' or not row.get('finished_at') or
                row.get('native_exit_code') != 0 or row.get('native_errors') != 0 or row.get('native_skipped') != 0 or
                row.get('scanned_fixtures') != sorted(FIXTURES) or row.get('missing_fixtures') != [] or
                row.get('missed') != [] or row.get('unexpected') != [] or row.get('negative_hits') != [] or
                row.get('positive_expected') != len(positive) or row.get('positive_matched') != len(positive) or
                row.get('negative_expected') != len(negative) or row.get('negative_passed') != len(negative) or
                row.get('expected_rule_count') != catalog['semgrep']['local_rule_count'] or
                row.get('rule_language_pairs_matched') != sum(languages.values()) or
                row.get('unique_rules_matched') != catalog['semgrep']['local_rule_count']):
            return status('unknown', 'Recorded pass lacks complete acceptance evidence', version)
        return status('validated', 'Matching local native fixture evidence; use verify for live scanner readiness', version)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, AttributeError):
        return status('unknown', 'Current validation evidence or approval could not be verified')
