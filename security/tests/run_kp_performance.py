"""File purpose: Repeat frozen KP benchmark with isolated OS resource high-water marks.
Version/date: SENT-KP.2.3 / 2026-12-13
Company: Black < Smith Labs
Owner: Habip.D

Local synthetic scans only; no target execution, network lookup or rule changes.
"""
from __future__ import annotations

import argparse
from contextlib import redirect_stdout
from datetime import datetime, timezone
import hashlib
import io
import json
import math
import os
from pathlib import Path
import platform
import re
import statistics
import subprocess
import sys
import time

import run_detection_benchmark as b

SCHEMA = 'sentinel-kp-performance-v1'
MEMORY_METHOD = 'fresh_worker_posix_rusage_maxrss_v1'
REFERENCE_LIMIT = 2 * 1024 * 1024
METRICS = ('wall_seconds', 'child_cpu_seconds', 'native_batch_seconds',
           'total_benchmark_wall_seconds', 'worker_elapsed_seconds',
           'waited_child_peak_rss_bytes', 'worker_peak_rss_bytes')
CASE_KEYS = ('id', 'scanner', 'rule', 'language', 'scenario', 'partition', 'expected',
             'label_domain', 'source_sha256', 'family', 'matching_rule_ids',
             'coverage_state', 'matching_records', 'output_outcome', 'evidence_conditioned_outcome')


def canonical_hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def rss_bytes(value, system):
    """Darwin exposes bytes; Linux exposes KiB. Never subtract high-water marks."""
    if type(value) is not int or value <= 0:
        raise ValueError('Missing positive OS RSS high-water mark')
    if system == 'Darwin':
        return value
    if system == 'Linux':
        return value * 1024
    raise ValueError('Unsupported RSS unit convention')


def resource_sample():
    import resource
    system = platform.system()
    return {'method': MEMORY_METHOD,
            'waited_child_peak_rss_bytes': rss_bytes(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss, system),
            'worker_peak_rss_bytes': rss_bytes(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss, system)}


def worker():
    # Reuse the exact existing entry point and its scanner lifecycle/operation lock.
    from sentinel.platform_support import require_supported_host
    require_supported_host()
    buf = io.StringIO()
    sys.argv = [str(b.__file__), '--kp-baseline', '--yes']
    with redirect_stdout(buf):
        code = b.main()
    report = json.loads(buf.getvalue())
    sample = {'report': report, 'resources': resource_sample() if code == 0 else None}
    print(json.dumps(sample, allow_nan=False))
    return code


def run_worker():
    started = time.monotonic()
    # No outer timeout that could orphan a separate native scanner process group.
    # Existing scanner deadlines and interrupt cleanup remain authoritative.
    result = subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()), '--worker', '--yes'],
                            cwd=b.ROOT, stdout=subprocess.PIPE, check=False)
    elapsed = time.monotonic() - started
    if len(result.stdout) > REFERENCE_LIMIT:
        raise ValueError('Worker output exceeds reviewed size limit')
    if result.returncode != 0:
        raise RuntimeError(f'Benchmark worker returned {result.returncode}')
    data = json.loads(result.stdout)
    data['worker_elapsed_seconds'] = elapsed
    return data


def finite_nonnegative(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError('Invalid timing measurement')
    return value


def validate_report(report, doc):
    if (report['schema'] != 'sentinel-detection-benchmark-v1' or report['state'] != 'measured'
            or report['selected_scanners'] != ['semgrep'] or report['release_gate'] != 'unchanged_not_evaluated'
            or report['corpus_version'] != doc['version']
            or report['corpus_sha256'] != b.digest((b.CORPUS_SHA256 + b.KP_CORPUS_SHA256).encode('ascii'))
            or report['kp_baseline']['freeze_sha256'] != b.KP_FREEZE_SHA256
            or report['kp_baseline']['freeze'] != doc['kp_freeze']
            or report['kp_baseline']['legacy_corpus_sha256'] != b.CORPUS_SHA256
            or report['kp_baseline']['extension_corpus_sha256'] != b.KP_CORPUS_SHA256
            or report['config_sha256'] != {'semgrep': {'security/configs/semgrep/sentinel.yml': doc['kp_freeze']['baseline_files']['security/configs/semgrep/sentinel.yml']}}):
        raise ValueError('Not the reviewed frozen KP baseline report')
    rows = [x for x in report['scanners'] if x['scanner'] == 'semgrep']
    if len(rows) != 1:
        raise ValueError('Missing unique Semgrep report')
    row = rows[0]
    if (row['accepted'] is not True or row['execution_state'] not in b.runner.USABLE_STATES
            or not re.fullmatch(r'[0-9a-f]{64}', row['input_fingerprint'])
            or not re.fullmatch(r'[0-9a-f]{64}', report['manifest_sha256'])
            or not isinstance(row['scanner_version'], str) or not row['scanner_version']):
        raise ValueError('Incomplete accepted scanner evidence')
    cases = row['cases']
    expected_cases = [c for c in doc['cases'] if c['scanner'] == 'semgrep']
    expected = {x['id']: x for x in b.score_cases(expected_cases, {}, {}, False)}
    if len(cases) != 208 or {x['id'] for x in cases} != set(expected):
        raise ValueError('Benchmark case inventory mismatch')
    immutable_keys = CASE_KEYS[:-4]
    for x in cases:
        if any(x.get(k) != expected[x['id']].get(k) for k in immutable_keys):
            raise ValueError('Benchmark case labels or sources differ')
        if x['coverage_state'] not in b.STATES or type(x['matching_records']) is not int or x['matching_records'] < 0:
            raise ValueError('Invalid case evidence')
    # Recompute outcome semantics using the same existing scoring implementation.
    hits = {x['id']: x['matching_records'] for x in cases}
    paths = {c['id']: c['path'] for c in expected_cases}
    coverage = {paths[x['id']]: {'state': x['coverage_state']} for x in cases}
    recomputed = b.score_cases(expected_cases, hits, coverage, True)
    signature = lambda rs: sorted(({k: x.get(k) for k in CASE_KEYS} for x in rs), key=lambda x: x['id'])
    if signature(cases) != signature(recomputed) or row['summary'] != b.summarize(recomputed):
        raise ValueError('Case outcomes or summary do not reconcile')
    for key in ('native_findings', 'native_warnings', 'other_rule_records_outside_label_scope'):
        if type(row[key]) is not int or row[key] < 0:
            raise ValueError('Invalid scanner record count')
    if sum(hits.values()) + row['other_rule_records_outside_label_scope'] != row['native_findings']:
        raise ValueError('Finding counts do not reconcile')
    # Temporary target roots differ on each invocation; native input fingerprint
    # includes the absolute root, so preserve it but do not compare its value.
    identity = {k: report[k] for k in ('corpus_version', 'corpus_sha256', 'manifest_sha256', 'config_sha256', 'host')}
    identity.update({'freeze_sha256': report['kp_baseline']['freeze_sha256'], 'scanner_version': row['scanner_version']})
    detection = {k: row[k] for k in ('execution_state', 'native_findings', 'native_warnings', 'other_rule_records_outside_label_scope', 'summary')}
    detection['cases'] = signature(cases)
    for key in ('wall_seconds', 'child_cpu_seconds', 'native_batch_seconds'):
        finite_nonnegative(row[key])
    finite_nonnegative(report['total_wall_seconds'])
    return identity, detection, row


def collect_sample(data, doc, reference_identity, reference_detection, phase, index):
    report = data['report']
    identity, detection, row = validate_report(report, doc)
    if identity != reference_identity:
        raise ValueError('Scanner, manifest, configuration or host differs from KP.2.2 reference')
    if detection != reference_detection:
        before = {x['id']: x for x in reference_detection['cases']}
        changed = [x['id'] for x in detection['cases'] if x != before[x['id']]]
        raise ValueError('Detection evidence drift: ' + (','.join(changed) if changed else 'native counts/state'))
    mem = data['resources']
    if mem['method'] != MEMORY_METHOD:
        raise ValueError('Unexpected resource measurement method')
    for key in ('waited_child_peak_rss_bytes', 'worker_peak_rss_bytes'):
        if type(mem[key]) is not int or mem[key] <= 0:
            raise ValueError('Missing positive memory measurement')
    values = {k: row[k] for k in ('wall_seconds', 'child_cpu_seconds', 'native_batch_seconds')}
    values.update(total_benchmark_wall_seconds=report['total_wall_seconds'],
                  worker_elapsed_seconds=finite_nonnegative(data['worker_elapsed_seconds']),
                  waited_child_peak_rss_bytes=mem['waited_child_peak_rss_bytes'], worker_peak_rss_bytes=mem['worker_peak_rss_bytes'])
    return {'phase': phase, 'index': index, 'timestamp': report['timestamp'], 'metrics': values,
            'input_fingerprint': row['input_fingerprint'], 'report_sha256_canonical': canonical_hash(report),
            'detection_sha256': canonical_hash(detection), 'detection_matches_reference': True}


def summarize(samples):
    measured = [s['metrics'] for s in samples if s['phase'] == 'measured']
    if not measured:
        raise ValueError('No measured samples')
    return {k: {'median': statistics.median(v), 'min': min(v), 'max': max(v),
                'mean': statistics.mean(v), 'population_stddev': statistics.pstdev(v)}
            for k in METRICS for v in [[s[k] for s in measured]]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--yes', action='store_true', help='Authorize repeated local synthetic Semgrep scans')
    p.add_argument('--reference', type=Path, help='Existing KP.2.2 sentinel-kp-before.json (read-only)')
    p.add_argument('--runs', type=int, default=5, help='Measured samples (5–20); one separate warm-up')
    p.add_argument('--worker', action='store_true', help=argparse.SUPPRESS)
    args = p.parse_args()
    if not args.yes:
        p.error('Explicit --yes required')
    if args.worker:
        if args.reference or args.runs != 5:
            p.error('Internal worker cannot select a reference or run count')
        return worker()
    if args.reference is None or not 5 <= args.runs <= 20:
        p.error('--reference and 5–20 measured runs required')
    from sentinel.platform_support import require_supported_host
    require_supported_host()
    output = {'schema': SCHEMA, 'state': 'blocked_or_failed', 'timestamp': datetime.now(timezone.utc).isoformat(),
              'release_gate': 'unchanged_not_evaluated', 'thresholds': 'not_approved',
              'mode': 'frozen_before', 'warmup_runs': 1, 'requested_measured_runs': args.runs, 'samples': []}
    try:
        doc = b.load_kp_baseline()
        raw = b.read_bounded(args.reference.absolute(), REFERENCE_LIMIT)
        reference = json.loads(raw)
        identity, detection, _ = validate_report(reference, doc)
        if identity['host'] != {'system': platform.system(), 'machine': platform.machine(), 'python': platform.python_version()}:
            raise ValueError('Current host/Python differs from reference')
        if b.digest(b._read(b.runner.MANIFEST)) != identity['manifest_sha256']:
            raise ValueError('Current manifest differs from reference')
        output.update(reference_sha256=b.digest(raw), identity=identity,
                      reference_detection_sha256=canonical_hash(detection), reference_detection_summary=detection['summary'],
                      reference_detection_state=detection['execution_state'],
                      reference_partial_case_ids=[x['id'] for x in detection['cases'] if x['coverage_state'] == 'partial'],
                      resource_method=MEMORY_METHOD,
                      host_details={'system_release': platform.release(), 'logical_cpu_count': os.cpu_count(), 'python_implementation': platform.python_implementation()},
                      benchmark_runner_sha256=b.digest(Path(b.__file__).read_bytes()),
                      performance_runner_sha256=b.digest(Path(__file__).read_bytes()),
                      limitations=['Fresh process per sample. OS RUSAGE_CHILDREN ru_maxrss is a waited-child high-water mark (including version/setup probes and OS-accounted descendants), not scanner-exclusive or aggregate concurrent process-tree RSS.',
                                   'Worker RSS is separate. Neither metric is a sum or delta. Darwin bytes, Linux KiB normalized to bytes.',
                                   'Existing scanner deadlines and per-run lock retained. Warm-up excludes one complete run from statistics; no OS cache flush. Host workload/power/thermal conditions remain operator-controlled.',
                                   'Synthetic corpus only. Known partial cases are preserved, not certified clean. No release or performance threshold evaluated.'])
        for i in range(args.runs + 1):
            phase = 'warmup' if i == 0 else 'measured'
            print(f'KP performance: {phase} {i if i else 1}/{args.runs if i else 1}', file=sys.stderr, flush=True)
            data = run_worker()
            sample = collect_sample(data, doc, identity, detection, phase, i if i else 1)
            output['samples'].append(sample)
        if b.digest(b.read_bounded(args.reference.absolute(), REFERENCE_LIMIT)) != output['reference_sha256']:
            raise ValueError('Reference report changed during repeated benchmark')
        b.load_kp_baseline()
        if b.digest(b._read(b.runner.MANIFEST)) != identity['manifest_sha256']:
            raise ValueError('Scanner manifest changed during repeated benchmark')
        output['statistics'] = summarize(output['samples'])
        output['state'] = 'measured'
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, KeyboardInterrupt) as exc:
        output['error_type'] = type(exc).__name__
        output['diagnostic'] = str(exc) if isinstance(exc, (ValueError, RuntimeError)) else type(exc).__name__
        print(json.dumps(output, indent=2, allow_nan=False))
        return 2
    print(json.dumps(output, indent=2, allow_nan=False))
    return 0


if __name__ == '__main__':
    sys.exit(main())
