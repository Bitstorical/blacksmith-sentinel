"""File purpose: Operator-only differential Semgrep parser/rule compatibility check.
Version/date: SENT-KP.7.3 / 2026-12-13
Company: Black < Smith Labs
Owner: Habip.D

Read-only project inputs; disposable private copies; no report replacement,
installation, approval changes or target execution. Not full-project parity.
"""
from __future__ import annotations
import argparse
from collections import Counter
from itertools import combinations
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / 'security/scripts')]
if __name__ == '__main__':
    from sentinel.platform_support import require_supported_host
    require_supported_host()
from sentinel.config import Paths
from sentinel.rule_inventory import inspect_rules, _read
from sentinel.rule_validation import _verified_runtime, digest
from sentinel.services.locking import operation_lock
from standalone_scope import Scope, _open_regular_nofollow
from coverage_evidence import CoverageCollector
from security_report import redact

BASELINE_BODY_SHA256 = '18a00ea4c633809eb66a51c2df859b756da80987e0444a16e4c96ba09e54b690'
MAX_FILE = 2 * 1024 * 1024
MAX_FILES = 16
MAX_TOTAL = 8 * 1024 * 1024
FIXTURE_DIR = ROOT / 'security/tests/compatibility-fixtures'
FIXTURE_NAMES = ('modern.ts', 'modern.tsx')
ISOLATION_FIXTURE = 'isolation.ts'
FRONTEND_ADDITIONS = (
    'sentinel.frontend-inner-html-assignment',
    'sentinel.frontend-wildcard-message',
    'sentinel.frontend-quality-debugger',
    'sentinel.frontend-quality-empty-catch',
)
MAX_ISOLATION_VARIANTS = 15
ISOLATION_DEADLINE_SECONDS = 180
EMPTY_CATCH_ID = 'sentinel.frontend-quality-empty-catch'
CATCH_FIXTURES = ('catch_controls.js', 'catch_controls.ts', 'catch_controls.tsx')
OLD_CATCH_PATTERN = b'    pattern: "try { ... } catch ($ERR) { }"\n'
# Structural candidate, NOT a production configuration. No regex-only fallback.
CATCH_CANDIDATE = (b'    pattern-either:\n'
                   b'      - pattern: "try { ... } catch ($ERR) { }"\n'
                   b'      - pattern: "try { ... } catch { }"\n')


def catch_packs(packs):
    raw, ids = packs['expanded']
    # Require exact isolated historical definition, modify only its pattern.
    block = isolation_packs(packs)['isolate:frontend-quality-empty-catch'][0]
    if block.count(OLD_CATCH_PATTERN) != 1 or raw.count(OLD_CATCH_PATTERN) != 1:
        raise ValueError('Reviewed empty-catch pattern unavailable')
    candidate = raw.replace(OLD_CATCH_PATTERN, CATCH_CANDIDATE, 1)
    return {
        'original_unoptimized': packs['original'],
        'expanded_unoptimized': packs['expanded'],
        'catch_current': (block, {EMPTY_CATCH_ID}),
        'catch_current_unoptimized': (block, {EMPTY_CATCH_ID}),
        'catch_candidate_expanded': (candidate, ids),
        'catch_candidate_expanded_unoptimized': (candidate, ids),
    }


def catch_summary(results, data, fixtures):
    """Never treat a warning-free prefiltered run as a parser correction."""
    by = {r['variant']: r for r in results}
    required = {'original', 'expanded', 'additions', 'original_unoptimized',
                'expanded_unoptimized', 'catch_current', 'catch_current_unoptimized',
                'catch_candidate_expanded', 'catch_candidate_expanded_unoptimized'}
    if set(by) != required or len(results) != len(required):
        raise ValueError('Incomplete catch comparison')
    def warnings(name):
        return {(w['path'], w['type'], w['code'], tuple(w['lines'])) for w in by[name]['warnings']}
    def matches(name):
        return Counter(tuple(m) for m in by[name]['matches'])
    def complete(name):
        r = by[name]
        return not r['warnings'] and not r['diagnostics'] and r['nonpartial_targets'] == r['selected']
    def rows(c):
        return [{'rule': m[0], 'path': m[1], 'line': m[2], 'count': n} for m,n in sorted(c.items())]
    before = matches('expanded')
    after = matches('catch_candidate_expanded')
    unoptimized = matches('catch_candidate_expanded_unoptimized')
    other_before = Counter({m:n for m,n in before.items() if m[0] != EMPTY_CATCH_ID})
    other_after = Counter({m:n for m,n in after.items() if m[0] != EMPTY_CATCH_ID})
    prior_lost = before - after
    added = after - before
    expected = Counter()
    required_baseline = Counter()
    if fixtures:
        for name, content in data.items():
            for i,line in enumerate(content.decode().splitlines()):
                for prefix in ('// ruleid: ', '// candidate-only: '):
                    if line.strip().startswith(prefix):
                        match = (line.strip()[len(prefix):], name, i+2)
                        expected[match] += 1
                        if prefix == '// ruleid: ': required_baseline[match] += 1
    candidate_complete = all(complete(n) for n in ('catch_candidate_expanded', 'catch_candidate_expanded_unoptimized'))
    fixture_ok = not fixtures or (after == expected and not (required_baseline - before))
    # All findings gained or lost on private sources require review; no silent promotion.
    ready = (candidate_complete and after == unoptimized and not prior_lost and
             other_before == other_after and fixture_ok and (fixtures or not added))
    common = warnings('catch_current') & warnings('original_unoptimized')
    return {'state': 'candidate_checks_passed' if ready else 'review_required',
            'production_changed': False, 'promotion_authorized': False,
            'warning_signatures_also_seen_in_unoptimized_original': [
                {'path': p, 'type': t, 'code': c, 'lines': list(ls)} for p,t,c,ls in sorted(common)],
            'candidate_normal_and_unoptimized_nonpartial': candidate_complete,
            'candidate_optimization_match_parity': after == unoptimized,
            'previous_matches_missing': rows(prior_lost), 'candidate_added_matches': rows(added),
            'other_rule_match_parity': other_before == other_after,
            'fixture_expected': sum(expected.values()) if fixtures else None,
            'fixture_matched': sum((expected & after).values()) if fixtures else None,
            'fixture_unexpected': sum((after-expected).values()) if fixtures else None,
            'baseline_required_matches_missing': rows(required_baseline-before) if fixtures else [],
            'note': 'Candidate checks are focused evidence only. Unoptimized comparison may reveal parser limits; no production promotion, source changes or warning suppression.'}




# Paired generic reproductions; declaration helper is compiler-only, never scanned
# by this explicit fixture probe. No private project source is shipped.
PARSER_PAIRS = (
    ('jsx_bare_ampersand', 'parser_jsx_raw.tsx', 'parser_jsx_expression.tsx'),
    ('inline_import_type', 'parser_inline_import.ts', 'parser_named_import.ts'),
)
PARSER_FIXTURES = tuple(name for _, suspect, control in PARSER_PAIRS for name in (suspect, control))
PARSER_VARIANTS = ('original_unoptimized', 'expanded_unoptimized', 'catch_current',
                   'catch_current_unoptimized', 'catch_ts_only', 'catch_js_only')


def parser_packs(packs):
    # Use exact current catch rule; language-only variants are diagnostic, not
    # candidates for production. Their target selection may differ natively.
    block, ids = isolation_packs(packs)['isolate:frontend-quality-empty-catch']
    languages = b'    languages: ["typescript", "javascript"]\n'
    if block.count(languages) != 1:
        raise ValueError('Reviewed catch language declaration unavailable')
    return {'original_unoptimized': packs['original'],
            'expanded_unoptimized': packs['expanded'],
            'catch_current': (block, ids), 'catch_current_unoptimized': (block, ids),
            'catch_ts_only': (block.replace(languages, b'    languages: ["typescript"]\n'), ids),
            'catch_js_only': (block.replace(languages, b'    languages: ["javascript"]\n'), ids)}


def parser_summary(results, data, fixtures):
    """Separate detection continuity from warning absence and language eligibility."""
    by = {r['variant']: r for r in results}
    required = {'original', 'expanded', 'additions', *PARSER_VARIANTS}
    if set(by) != required or len(results) != len(required):
        raise ValueError('Incomplete parser probe')
    expected = Counter()
    if fixtures:
        if set(data) != set(PARSER_FIXTURES):
            raise ValueError('Unexpected parser fixture inventory')
        for name, raw in data.items():
            for i, line in enumerate(raw.decode('utf-8').splitlines(), 1):
                if line.strip() == '// ruleid: ' + EMPTY_CATCH_ID:
                    expected[(EMPTY_CATCH_ID, name, i+1)] += 1
        if len(expected) != 8 or any(sum(n for m,n in expected.items() if m[1] == f) != 2 for f in data):
            raise ValueError('Expected two continuity controls per parser fixture')
    core = ('original', 'original_unoptimized', 'expanded', 'expanded_unoptimized',
            'additions', 'catch_current', 'catch_current_unoptimized')
    rows = []
    baseline = Counter(tuple(m) for m in by['expanded']['matches'])
    catch_baseline = Counter({m:n for m,n in baseline.items() if m[0] == EMPTY_CATCH_ID})
    def row(name, filename):
        r = by[name]
        states = [x['state'] for x in r['target_states'] if x['path'] == filename]
        if len(states) != 1:
            raise ValueError('Missing or ambiguous target state in parser probe')
        warnings = [w for w in r['warnings'] if w['path'] == filename]
        observed = Counter(tuple(m) for m in r['matches'] if m[1] == filename)
        # Only exact bundled fixture annotations establish expected findings.
        goal = Counter({m:n for m,n in expected.items() if m[1] == filename}) if fixtures else None
        if fixtures and name.startswith('original'):
            goal = Counter()
        complete = states[0] == 'native_target_reported' and not warnings and not r['diagnostics']
        return {'variant': name, 'target_state': states[0], 'warnings': warnings,
                'matches': [list(m) for m in sorted(observed.elements())],
                'expected': sum(goal.values()) if goal is not None else None,
                'missing': [list(m) for m in sorted((goal-observed).elements())] if goal is not None else [],
                'unexpected': [list(m) for m in sorted((observed-goal).elements())] if goal is not None else [],
                'nonpartial_evidence': complete}
    # Redaction already applies in run_variant. Match that same path representation.
    for f in sorted(data):
        filename = redact(f)
        variants = [row(n, filename) for n in by]
        rows.append({'path': filename, 'variants': variants})
    by_path = {r['path']: {v['variant']:v for v in r['variants']} for r in rows}
    pair_rows = []
    if fixtures:
        for name, suspect, control in PARSER_PAIRS:
            a,b = by_path[suspect],by_path[control]
            hits = [v for v in core if a[v]['warnings'] and b[v]['nonpartial_evidence'] and not b[v]['missing'] and not b[v]['unexpected']]
            pair_rows.append({'construct': name, 'suspect': suspect, 'control': control,
                              'warning_only_in_suspect_variants': hits,
                              'interpretation': 'construct_associated_warning' if hits else 'not_isolated_by_pair'})
    # Do not treat language-only variants with unselected targets as passing.
    # They are diagnostic evidence, not replacements for the full rule pack.
    all_core_complete = all(v['nonpartial_evidence'] and not v['missing'] and not v['unexpected']
                            for r in rows for v in r['variants'] if v['variant'] in core)
    def matches(n): return Counter(tuple(m) for m in by[n]['matches'])
    parity = (matches('expanded_unoptimized') == baseline and
              matches('original_unoptimized') == matches('original') and
              matches('catch_current') == catch_baseline and
              matches('catch_current_unoptimized') == catch_baseline)
    return {'state': 'matched' if all_core_complete and parity else 'review_required',
            'production_changed': False, 'promotion_authorized': False,
            'fixture_expected_expanded': sum(expected.values()) if fixtures else None,
            'fixture_matched_expanded': sum((expected & baseline).values()) if fixtures else None,
            'fixture_unexpected_expanded': sum((baseline-expected).values()) if fixtures else None,
            'core_detection_parity': parity, 'core_nonpartial_and_controls_passed': all_core_complete,
            'pairs': pair_rows, 'targets': rows,
            'note': 'Language-only variants are diagnostic and may have different native eligibility. No warning absence or parser continuity result establishes full analysis or authorizes a runtime/rule change.'}


def rule_packs():
    from run_detection_benchmark import archived_catalog, active_pack_state
    active_pack_state()
    catalog = archived_catalog()
    raw = _read(ROOT / 'security/tests/benchmark/kp-baseline-semgrep.yml.txt')
    if digest(raw) != catalog['semgrep']['sha256']:
        raise ValueError('Configuration changed during read')
    start = raw.index(b'rules:\n')
    matches = list(re.finditer(rb'^  - id: (sentinel\.[a-z0-9-]+)\s*$', raw, re.M))
    ids = [m.group(1).decode('ascii') for m in matches]
    if len(ids) != 21 or ids != [r['id'] for r in catalog['semgrep']['rules']]:
        raise ValueError('Expected reviewed 21-rule inventory')
    baseline = raw[start:matches[13].start()]
    if digest(baseline) != BASELINE_BODY_SHA256:
        raise ValueError('Original rule definitions differ from reviewed baseline')
    return {'original': (baseline, set(ids[:13])), 'expanded': (raw, set(ids)),
            'additions': (b'rules:\n' + raw[matches[13].start():], set(ids[13:]))}


def isolation_packs(packs):
    """Build the 15 nonempty frontend subsets using exact reviewed rule bytes."""
    raw, ids = packs['additions']
    matches = list(re.finditer(rb'^  - id: (sentinel\.[a-z0-9-]+)\s*$', raw, re.M))
    blocks = {m.group(1).decode('ascii'): raw[m.start():matches[i+1].start() if i+1 < len(matches) else len(raw)]
              for i, m in enumerate(matches)}
    if set(blocks) != ids or not set(FRONTEND_ADDITIONS) <= ids:
        raise ValueError('Reviewed frontend subset unavailable')
    result = {}
    for size in range(1, len(FRONTEND_ADDITIONS)+1):
        for subset in combinations(FRONTEND_ADDITIONS, size):
            name = 'isolate:' + '+'.join(rule.removeprefix('sentinel.') for rule in subset)
            result[name] = (b'rules:\n' + b''.join(blocks[r] for r in subset), set(subset))
    if len(result) != MAX_ISOLATION_VARIANTS:
        raise ValueError('Unexpected isolation variant count')
    return result


def isolation_summary(results, packs, expanded):
    """Attribute observed warning signatures to tested subsets, not inferred causes."""
    def signatures(row):
        return {(w['path'], w['type'], w['code'], tuple(w['lines'])) for w in row['warnings']}
    signatures_by_variant = {r['variant']: signatures(r) for r in results}
    observed = set().union(signatures(expanded), *signatures_by_variant.values())
    rows = []
    for path, kind, code, lines in sorted(observed):
        sig = (path, kind, code, lines)
        hits = [name for name, found in signatures_by_variant.items() if sig in found]
        minimal = [name for name in hits if not any(packs[other][1] < packs[name][1] for other in hits)]
        rows.append({'path': path, 'type': kind, 'code': code, 'lines': list(lines),
                     'observed_in_expanded': sig in signatures(expanded),
                     'reproduced_variants': hits,
                     'minimal_reproducing_subsets': [sorted(packs[name][1]) for name in minimal],
                     'interpretation': ('individual_rule_association' if any(len(packs[n][1]) == 1 for n in minimal)
                         else 'combination_association' if minimal else 'not_reproduced_in_frontend_subsets')})
    expanded_matches = Counter(tuple(m) for m in expanded['matches'])
    parity = []
    for result in results:
        name = result['variant']; ids = packs[name][1]
        before = Counter({m:n for m,n in expanded_matches.items() if m[0] in ids})
        after = Counter(tuple(m) for m in result['matches'])
        def rows_for(counter):
            return [{'rule': m[0], 'path': m[1], 'line': m[2], 'count': n} for m,n in sorted(counter.items())]
        complete = (not result['warnings'] and not result['diagnostics'] and
                    result['nonpartial_targets'] == result['selected'] and not expanded['warnings'] and
                    not expanded['diagnostics'] and expanded['nonpartial_targets'] == expanded['selected'])
        parity.append({'variant': name, 'rule_ids': sorted(ids),
                       'state': 'matched' if complete and before == after else 'review_required',
                       'expanded_matches_missing': rows_for(before-after), 'subset_only_matches': rows_for(after-before)})
    return {'variants_tested': len(results), 'warnings': rows, 'finding_comparisons': parity,
            'state': 'matched' if len(results) == len(packs) and not rows and all(r['state']=='matched' for r in parity) else 'review_required',
            'note': 'Minimal subsets are observed associations under this snapshot, not proof of parser root cause.'}


def read_inputs(root, selected, names):
    if not names or len(names) > MAX_FILES or len(set(names)) != len(names):
        raise ValueError('Select 1–16 distinct relative JS/JSX/TS/TSX files')
    result = {}
    for name in names:
        p = Path(name)
        if (p.is_absolute() or '..' in p.parts or p.as_posix() != name
                or p.suffix not in {'.ts', '.tsx', '.js', '.jsx'} or len(name) > 512
                or any(ord(c) < 32 or ord(c) == 127 for c in name)
                or root / p not in selected):
            raise ValueError('Input is outside authorized frontend candidates')
        with _open_regular_nofollow(root / p) as stream:
            data = stream.read(MAX_FILE + 1)
        if len(data) > MAX_FILE:
            raise ValueError('Input exceeds per-file safety limit')
        result[name] = data
    if len({redact(n) for n in result}) != len(result):
        raise ValueError('Redacted source paths are ambiguous')
    if sum(map(len, result.values())) > MAX_TOTAL:
        raise ValueError('Input snapshot exceeds total safety limit')
    return result


def compare(original, expanded, additions, original_ids):
    # Multisets preserve repeated findings on the same line. No count-only parity.
    before = Counter(tuple(x) for x in original['matches'])
    after = Counter(tuple(x) for x in expanded['matches'] if x[0] in original_ids)
    new = Counter(tuple(x) for x in expanded['matches'] if x[0] not in original_ids)
    standalone = Counter(tuple(x) for x in additions['matches'])
    warning_sets = [set((w['path'], w['type'], tuple(w['lines'])) for w in r['warnings'])
                    for r in (original, expanded, additions)]
    a, b, c = warning_sets
    if not a and b:
        hypothesis = 'expanded_pack_associated_warning'
    elif a and a == b:
        hypothesis = 'warning_reproduced_with_original_pack'
    elif a != b:
        hypothesis = 'warning_pattern_changed'
    else:
        hypothesis = 'no_warning_in_original_or_expanded_snapshot'
    complete = all(r['nonpartial_targets'] == r['selected'] and not r['warnings']
                   and not r['diagnostics'] for r in (original, expanded, additions))
    def rows(values):
        return [{'rule': x[0], 'path': x[1], 'line': x[2], 'count': n}
                for x,n in sorted(values.items())]
    return {'state': 'matched' if complete and before == after and new == standalone else 'review_required',
            'warning_comparison': hypothesis, 'original_matches_removed': rows(before-after),
            'original_matches_added': rows(after-before), 'expanded_only_new_matches': rows(new-standalone),
            'additions_only_matches': rows(standalone-new),
            'full_actual_analysis': 'not_established'}


def run_variant(runner, binary, item, scope, work, config, ids, name):
    cfg = work / 'rules.yml'
    cfg.write_bytes(config)
    raw = work / 'native.json'
    raw.unlink(missing_ok=True)
    cmd, _ = runner._command_semgrep(sorted(scope.targets('semgrep')), raw, historical=False)
    cmd[0] = str(binary)
    cmd[cmd.index('--config')+1] = str(cfg)
    marker = cmd.index('--no-git-ignore')
    cmd[marker:marker] = ['--disable-version-check', '--no-rewrite-rule-ids', '--oss-only']
    if name.endswith('_unoptimized'):
        cmd[marker:marker] = ['--optimizations', 'none']
    env = runner.semgrep_runtime_env(binary, {'PATH': os.defpath, 'HOME': str(work),
        'TMPDIR': str(work), 'LANG': 'en_US.UTF-8', 'PYTHONNOUSERSITE': '1',
        'SEMGREP_SEND_METRICS': 'off', 'SEMGREP_ENABLE_VERSION_CHECK': '0'})
    started = time.monotonic()
    code = runner._execute_scanner(cmd, work/'stdout', work/'stderr', item['timeout_seconds'],
                                   cwd=scope.root, environment=env)
    elapsed = round(time.monotonic()-started, 3)
    if code not in (0, 1) or not raw.is_file() or raw.stat().st_size > runner.MAX_OUTPUT_BYTES:
        raise ValueError('Native compatibility execution failed')
    native = json.loads(raw.read_bytes())
    if _read(cfg) != config:
        raise ValueError('Rule snapshot changed during execution')
    if not isinstance(native, dict) or not isinstance(native.get('errors'), list) or native.get('version') != item['version']:
        raise ValueError('Native version differs from approval')
    safe = runner._normalize_semgrep(native, batch=tuple(cmd))
    if code and not safe['results']:
        raise ValueError('Native nonzero exit without findings')
    collector = CoverageCollector('semgrep', scope)
    collector.accept(tuple(cmd), native)
    cov = collector.finish()
    matches = []
    for row in native['results']:
        rule = row['check_id']
        if rule not in ids:
            raise ValueError('Unexpected rule identity')
        p = Path(row['path'])
        p = p if p.is_absolute() else scope.root / p
        matches.append([rule, redact(p.relative_to(scope.root).as_posix()), row['start']['line']])
    return {'variant': name, 'config_sha256': digest(config), 'seconds': elapsed,
            'optimization_mode': 'none' if name.endswith('_unoptimized') else 'default',
            'selected': cov['selected'], 'nonpartial_targets': cov['state_counts']['native_target_reported'],
            'diagnostics': cov['diagnostics'], 'state_counts': cov['state_counts'],
            'matches': sorted(matches), 'warnings': safe['analysis_warnings'],
            'target_states': [{'path': r['path'], 'state': r['state']} for r in cov['details']],
            'findings_per_rule': dict(sorted(Counter(r[0] for r in matches).items()))}


def execute(target, names, fixtures=False, isolate=False, empty_catch=False, parser_probe=False):
    paths = Paths(ROOT)
    with operation_lock(paths):
        packs = rule_packs()
        if sum((isolate, empty_catch, parser_probe)) > 1:
            raise ValueError('Choose one diagnostic mode')
        subsets = isolation_packs(packs) if isolate else catch_packs(packs) if empty_catch else parser_packs(packs) if parser_probe else {}
        if fixtures:
            root = FIXTURE_DIR.resolve(strict=True)
            names = PARSER_FIXTURES if parser_probe else FIXTURE_NAMES + (ISOLATION_FIXTURE,) + CATCH_FIXTURES if empty_catch else FIXTURE_NAMES + (ISOLATION_FIXTURE,) if isolate else FIXTURE_NAMES
            selected = {root / name for name in names}
        else:
            project = paths.with_project(Path(target), base=Path.cwd())
            root = project.scan_root
            selected = set(Scope(root, ROOT, project.profile_reports(None)).targets('semgrep'))
        data = read_inputs(root, selected, names)
        runner, binary, item = _verified_runtime(paths)
        if empty_catch and item['version'] != '1.189.0':
            raise ValueError('Catch diagnostic requires reviewed Semgrep 1.189.0')
        manifest_digest = digest(_read(paths.manifest))
        with tempfile.TemporaryDirectory(prefix='sentinel-compatibility-') as temp:
            work = Path(temp).resolve()
            snapshot = work / 'source'; snapshot.mkdir()
            for name, content in data.items():
                p = snapshot / name; p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(content)
            scope = Scope(snapshot, ROOT, work/'reports')
            if set(scope.targets('semgrep')) != {snapshot/n for n in names}:
                raise ValueError('Snapshot candidate inventory differs')
            previous_scope = runner.SCOPE
            try:
                runner.SCOPE = scope
                results = []
                deadline = time.monotonic() + ISOLATION_DEADLINE_SECONDS if (isolate or empty_catch or parser_probe) else None
                for name, (config, ids) in {**packs, **subsets}.items():
                    variant_item = item
                    if deadline is not None:
                        remaining = int(deadline - time.monotonic())
                        if remaining < 1:
                            raise ValueError('Isolation deadline exceeded')
                        variant_item = {**item, 'timeout_seconds': min(item['timeout_seconds'], remaining)}
                    results.append(run_variant(runner, binary, variant_item, scope, work, config, ids, name))
                    if read_inputs(snapshot, set(scope.targets('semgrep')), names) != data:
                        raise ValueError('Source snapshot changed during comparison')
            finally:
                runner.SCOPE = previous_scope
        if not fixtures:
            selected = set(Scope(root, ROOT, project.profile_reports(None)).targets('semgrep'))
        if (read_inputs(root, selected, names) != data or rule_packs() != packs
                or digest(_read(paths.manifest)) != manifest_digest):
            raise ValueError('Source, configuration or approval changed during comparison')
        _, _, after = _verified_runtime(paths)
        if (after['version'], after['artifact_sha256']) != (item['version'], item['artifact_sha256']):
            raise ValueError('Managed scanner changed during comparison')
        comparison = compare(*results[:3], packs['original'][1])
        if isolate:
            comparison['isolation'] = isolation_summary(results[3:], subsets, results[1])
            if comparison['isolation']['state'] != 'matched':
                comparison['state'] = 'review_required'
        if empty_catch:
            comparison['empty_catch'] = catch_summary(results, data, fixtures)
            # Existing production comparison remains authoritative; candidate is separate.
            if comparison['empty_catch']['state'] != 'candidate_checks_passed':
                comparison['state'] = 'review_required'
        if parser_probe:
            comparison['parser_probe'] = parser_summary(results, data, fixtures)
            if comparison['parser_probe']['state'] != 'matched':
                comparison['state'] = 'review_required'
        if fixtures and not empty_catch and not parser_probe:
            expected = set()
            for name, content in data.items():
                for i, line in enumerate(content.decode().splitlines()):
                    if line.strip().startswith('// ruleid: '):
                        expected.add((line.strip().split(': ',1)[1], name, i+2))
            observed = Counter(tuple(r) for r in results[1]['matches'])
            expected = Counter(expected)
            comparison['fixture_expected'] = sum(expected.values())
            comparison['fixture_matched'] = sum((expected & observed).values())
            comparison['fixture_unexpected'] = sum((observed-expected).values())
            if observed != expected:
                comparison['state'] = 'review_required'
        return {'schema': 'sentinel-rule-compatibility-v1', 'scope': 'synthetic' if fixtures else 'explicit_private_source_snapshot',
                'scanner_version': item['version'], 'approval_sha256': item['artifact_sha256'],
                'inputs': [{'path': redact(n), 'sha256': digest(v)} for n,v in sorted(data.items())],
                'variants': results, **comparison,
                'note': 'Focused isolated comparison; project ignore configuration not copied. Match identity is rule/path/line with multiplicity. Not full-project parity, root cause proof or security clearance.'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--target'); mode.add_argument('--fixtures', action='store_true')
    p.add_argument('--file', action='append', default=[])
    diagnostic = p.add_mutually_exclusive_group()
    diagnostic.add_argument('--isolate', action='store_true', help='Test all 15 nonempty subsets of the four added frontend rules; bounded diagnostic only')
    diagnostic.add_argument('--empty-catch', action='store_true', help='Compare normal and unoptimized execution and a non-production structural candidate')
    diagnostic.add_argument('--parser-probe', action='store_true', help='Paired TS/TSX parser and detection-continuity probe; language-only variants are diagnostic')
    p.add_argument('--yes', action='store_true')
    a = p.parse_args()
    if not a.yes or (a.fixtures and a.file) or (a.target and not a.file):
        p.error('Explicit --yes and either --fixtures or --target with --file required')
    try:
        result = execute(a.target, a.file, a.fixtures, a.isolate, a.empty_catch, a.parser_probe)
    except (Exception, KeyboardInterrupt) as exc:
        result = {'schema': 'sentinel-rule-compatibility-v1', 'state': 'blocked_or_failed',
                  'diagnostic': type(exc).__name__, 'note': 'No native acceptance established; verify managed Semgrep and authorized inputs.'}
    print(json.dumps(result, indent=2))
    return 0 if result['state'] == 'matched' else 2

if __name__ == '__main__':
    raise SystemExit(main())
