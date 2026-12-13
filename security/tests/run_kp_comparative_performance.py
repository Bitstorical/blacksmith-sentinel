"""File purpose: Repeated paired A/B measurement of frozen KP.4.1 rules.
Version/date: SENT-KP.7.3 / 2026-12-13
Company: Black < Smith Labs
Owner: Habip.D

Synthetic targets only. Reuses managed scanner and KP.2.3 resource helpers.
No scanner installation, source execution, promotion or release gate changes.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import re
import statistics
import subprocess
import sys
import tempfile
import time

import run_kp_candidate as k
import run_kp_performance as perf

b = k.b
SCHEMA = 'sentinel-kp-comparative-performance-v1'
ABC_SHA256 = '7e5b4f63ae2308b852ae365082712e880c23797648e3bf423d46c7731e888d50'
THRESHOLDS = {'wall_seconds': 20, 'child_cpu_seconds': 20,
              'waited_child_peak_rss_bytes': 25, 'worker_peak_rss_bytes': 25}
ROW_KEYS = ('scanner','variant','config_sha256','accepted','scanner_version',
            'execution_state','native_findings','native_warnings',
            'other_rule_records_outside_label_scope','summary', 'kp_extension_summary',
            'legacy_semgrep_summary')


def host_details():
    return {'system_release': platform.release(), 'logical_cpu_count': os.cpu_count(),
            'python_implementation': platform.python_implementation()}


def code_hashes():
    # Trace these entry points and normalization path; not full runtime attestation.
    paths = [Path(x.__file__).resolve() for x in (k, perf, b, b.runner)]
    paths += [Path(__file__).resolve(), b.ROOT/'security/scripts/security_report.py']
    return {str(p.relative_to(b.ROOT)): b.digest(b.read_bounded(p, 2*1024*1024)) for p in paths}


def pinned_json(path, digest):
    raw = b.read_bounded(path.absolute(), perf.REFERENCE_LIMIT)
    if b.digest(raw) != digest:
        raise ValueError('Reference byte hash differs from reviewed evidence')
    return json.loads(raw)


def detection_signature(row):
    return {**{key: row[key] for key in ROW_KEYS}, 'cases': k.case_signature(row),
            'native_records': sorted(row['native_records'], key=lambda r: (r['case_id'],r['rule_id'],r['line'],r['within_label']))}


def validate_variant(row, name, cases, config, allowed):
    if (row['variant'] != name or row['scanner'] != 'semgrep' or row['accepted'] is not True
            or row['scanner_version'] != '1.189.0' or row['execution_state'] not in b.runner.USABLE_STATES
            or row['config_sha256'] != b.digest(config) or not re.fullmatch('[0-9a-f]{64}', row['input_fingerprint'])):
        raise ValueError('Variant identity or execution evidence differs')
    paths = {c['id']: c for c in cases}
    rows = row['cases']
    if len(rows) != len(paths) or {x['id'] for x in rows} != set(paths):
        raise ValueError('Variant case inventory differs')
    hits = {cid: 0 for cid in paths}
    extra = 0
    for r in row['native_records']:
        c = paths.get(r['case_id'])
        if c is None or r['rule_id'] not in allowed or type(r['line']) is not int or not 0 < r['line'] <= len(c['source'].splitlines()):
            raise ValueError('Unexpected native record')
        within = r['rule_id'] in c.get('matching_rule_ids', [c['rule']])
        if r['within_label'] is not within:
            raise ValueError('Native record label scope differs')
        if within:
            hits[c['id']] += 1
        else:
            extra += 1
    for key in ('native_findings','native_warnings','other_rule_records_outside_label_scope'):
        if type(row[key]) is not int or row[key] < 0:
            raise ValueError('Invalid native record count')
    if row['native_findings'] != len(row['native_records']) or extra != row['other_rule_records_outside_label_scope']:
        raise ValueError('Native record counts differ')
    if any(x['coverage_state'] not in b.STATES for x in rows):
        raise ValueError('Unknown coverage state')
    coverage = {paths[x['id']]['path']: {'state': x['coverage_state']} for x in rows}
    expected = b.score_cases(cases, hits, coverage, True)
    if k.case_signature(row) != k.case_signature({'cases': expected}) or row['summary'] != b.summarize(expected):
        raise ValueError('Native record/case outcome reconciliation failed')
    for field, family in [('kp_extension_summary', True), ('legacy_semgrep_summary', False)]:
        if row[field] != b.summarize([x for x in expected if bool(x.get('family')) == family]):
            raise ValueError('Partition summary differs')
    for key in ('wall_seconds','child_cpu_seconds','native_batch_seconds'):
        perf.finite_nonnegative(row[key])
    return detection_signature(row)


def reference_inputs(reference, abc_reference):
    doc, meta, packs, dev = k.read_pack()
    original = pinned_json(reference, k.REFERENCE_SHA256)
    identity, baseline_detection, _ = perf.validate_report(original, doc)
    abc = pinned_json(abc_reference, ABC_SHA256)
    if (abc['schema'] != 'sentinel-kp-candidate-result-v1' or abc['state'] != 'measured'
            or abc['mode'] != 'abc' or abc['release_gate'] != 'unchanged_not_evaluated'
            or abc['identity'] != identity or abc['reference_sha256'] != k.REFERENCE_SHA256
            or abc['candidate_manifest_sha256'] != k.PACK_SHA256 or abc['source_commit'] != k.SOURCE_COMMIT
            or set(abc['variants']) != set('ABC')):
        raise ValueError('Not the reviewed KP.5.1 comparison')
    cases = [x for x in doc['cases'] if x['scanner'] == 'semgrep']
    old = {x['id'] for x in b.archived_catalog()['semgrep']['rules']}
    new = set(meta['rule_ids'])
    if len(old) != 21 or len(new) != 8 or old & new:
        raise ValueError('Unexpected original or candidate rule inventory')
    allowed = {'A':old, 'B':old|new, 'C':new}
    signatures = {name: validate_variant(abc['variants'][name], name, cases, packs[name], allowed[name]) for name in 'ABC'}
    k.assert_reference(abc['variants']['A'], baseline_detection)
    if k.compare(*(abc['variants'][name] for name in 'ABC'), old) != abc['comparison']:
        raise ValueError('Comparison summary differs from native records')
    return identity, signatures, cases, packs, allowed, baseline_detection


def check_host(identity):
    host = {'system':platform.system(),'machine':platform.machine(),'python':platform.python_version()}
    if host != identity['host'] or b.digest(b._read(b.runner.MANIFEST)) != identity['manifest_sha256']:
        raise ValueError('Host/Python or managed scanner manifest differs from native reference')


def historical_reference(path, identity, baseline_detection):
    raw = b.read_bounded(path.absolute(), perf.REFERENCE_LIMIT)
    r = json.loads(raw)
    det_hash = perf.canonical_hash(baseline_detection)
    if (r['schema'] != perf.SCHEMA or r['state'] != 'measured' or r['mode'] != 'frozen_before'
            or r['identity'] != identity or r['reference_sha256'] != k.REFERENCE_SHA256
            or r['reference_detection_sha256'] != det_hash or r['resource_method'] != perf.MEMORY_METHOD
            or r['host_details'] != host_details() or r['warmup_runs'] != 1
            or type(r['requested_measured_runs']) is not int or not 5 <= r['requested_measured_runs'] <= 20):
        raise ValueError('Historical KP.2.3 reference differs')
    n = r['requested_measured_runs']
    if [(s['phase'],s['index']) for s in r['samples']] != [('warmup',1)]+[('measured',i) for i in range(1,n+1)]:
        raise ValueError('Historical sample inventory differs')
    for s in r['samples']:
        if s['detection_matches_reference'] is not True or s['detection_sha256'] != det_hash:
            raise ValueError('Historical detection reference differs')
        validate_metrics(s['metrics'])
    if perf.summarize(r['samples']) != r['statistics']:
        raise ValueError('Historical statistics do not reconcile')
    return {'sha256':b.digest(raw),'statistics':r['statistics'],'measured_runs':n,
            'role':'context_only_different_orchestration_not_acceptance'}


def validate_metrics(metrics):
    if set(metrics) != set(perf.METRICS):
        raise ValueError('Resource metric inventory differs')
    for key,v in metrics.items():
        if key.endswith('_rss_bytes'):
            if type(v) is not int or v <= 0:
                raise ValueError('Invalid RSS measurement')
        else:
            perf.finite_nonnegative(v)
            if v <= 0:
                raise ValueError('Missing positive timing measurement')


def schedule(n):
    yield 'warmup',1,'A'; yield 'warmup',1,'B'
    for i in range(1,n+1):
        for name in ('AB' if i%2 else 'BA'):
            yield 'measured',i,name


def worker(name, reference):
    # Same work for A and B. No large ABC reference parsing in timed workers.
    started = time.monotonic()
    from sentinel.platform_support import require_supported_host
    require_supported_host()
    with b.operation_lock(b.Paths(b.ROOT)):
        doc, meta, packs, dev = k.read_pack()
        identity, det, _ = perf.validate_report(pinned_json(reference,k.REFERENCE_SHA256),doc)
        check_host(identity)
        hashes = code_hashes()
        manifest = b.runner.load_manifest()
        old = {x['id'] for x in b.archived_catalog()['semgrep']['rules']}
        new = set(meta['rule_ids'])
        if len(old)!=21 or len(new)!=8 or old&new:
            raise ValueError('Unexpected rule inventory')
        cases = [x for x in doc['cases'] if x['scanner']=='semgrep']
        with tempfile.TemporaryDirectory(prefix='kp-paired-') as tmp, tempfile.TemporaryDirectory(prefix='kp-paired-report-',dir=b.Paths(b.ROOT).operation_directory) as reports:
            row = k.execute_variant(manifest,name,packs[name],cases,old if name=='A' else old|new,Path(tmp).resolve(),Path(reports).resolve())
        if name=='A':
            k.assert_reference(row,det)
        if k.read_pack() != (doc,meta,packs,dev) or code_hashes()!=hashes:
            raise ValueError('Worker input changed during execution')
        pinned_json(reference,k.REFERENCE_SHA256)
        check_host(identity)
    data = {'identity':identity,'host_details':host_details(),'code_hashes':hashes,
            'candidate_manifest_sha256':k.PACK_SHA256,'row':row,'resources':perf.resource_sample(),
            'total_benchmark_wall_seconds':time.monotonic()-started,
            'timestamp':datetime.now(timezone.utc).isoformat()}
    print(json.dumps(data,allow_nan=False))
    return 0


def run_worker(name, reference):
    started = time.monotonic()
    # Preserve existing native timeouts and interrupt handling; no outer kill
    # that could orphan native scanner process groups.
    r = subprocess.run([sys.executable,'-B',str(Path(__file__).resolve()),'--worker',name,
                        '--reference',str(reference.absolute()),'--yes'],cwd=b.ROOT,stdout=subprocess.PIPE,check=False)
    elapsed = time.monotonic()-started
    if r.returncode != 0:
        raise RuntimeError(f'Variant {name} worker returned {r.returncode}')
    if len(r.stdout)>perf.REFERENCE_LIMIT:
        raise ValueError('Worker output exceeds reviewed size limit')
    data=json.loads(r.stdout)
    data['worker_elapsed_seconds']=elapsed
    return data


def collect_sample(data, name, phase, index, inputs, hashes, details):
    identity, signatures, cases, packs, allowed, _ = inputs
    if (data['identity']!=identity or data['host_details']!=details or data['code_hashes']!=hashes
            or data['candidate_manifest_sha256']!=k.PACK_SHA256):
        raise ValueError('Worker input or host identity drift')
    row=data['row']
    sig=validate_variant(row,name,cases,packs[name],allowed[name])
    if sig!=signatures[name]:
        raise ValueError(f'Variant {name} detection or native record drift from KP.5.1')
    mem=data['resources']
    if mem['method']!=perf.MEMORY_METHOD:
        raise ValueError('Resource method differs')
    values={key:row[key] for key in ('wall_seconds','child_cpu_seconds','native_batch_seconds')}
    values.update({key:data[key] for key in ('total_benchmark_wall_seconds','worker_elapsed_seconds')})
    values.update({key:mem[key] for key in ('waited_child_peak_rss_bytes','worker_peak_rss_bytes')})
    validate_metrics(values)
    return {'variant':name,'phase':phase,'index':index,'timestamp':data['timestamp'],'metrics':values,
            'input_fingerprint':row['input_fingerprint'],'config_sha256':row['config_sha256'],
            'detection_sha256':perf.canonical_hash(sig),'detection_matches_reference':True,
            'row_sha256_canonical':perf.canonical_hash(row)}


def compare_samples(samples,n):
    if [(s['phase'],s['index'],s['variant']) for s in samples] != list(schedule(n)):
        raise ValueError('Incomplete or out-of-order paired sample series')
    for s in samples: validate_metrics(s['metrics'])
    stats={v:perf.summarize([s for s in samples if s['variant']==v]) for v in 'AB'}
    paired={i:{s['variant']:s['metrics'] for s in samples if s['phase']=='measured' and s['index']==i} for i in range(1,n+1)}
    comparison={}
    for key in perf.METRICS:
        a,b_=stats['A'][key]['median'],stats['B'][key]['median']
        delta=(b_/a-1)*100
        pair_delta=[(p['B'][key]/p['A'][key]-1)*100 for p in paired.values()]
        limit=THRESHOLDS.get(key)
        comparison[key]={'median_A':a,'median_B':b_,'absolute_change':b_-a,
                         'median_change_percent':delta,'paired_change_percent':pair_delta,
                         'median_paired_change_percent':statistics.median(pair_delta),
                         'proposed_max_increase_percent':limit,'proposed_B_limit':a*(1+limit/100) if limit is not None else None,
                         'within_proposed_limit':b_<=a*(1+limit/100) if limit is not None else None}
    return stats,comparison


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--yes',action='store_true')
    p.add_argument('--reference',required=True,type=Path,help='Original unchanged KP.2.2 JSON')
    p.add_argument('--abc-reference',type=Path,help='Original unchanged KP.5.1 ABC JSON')
    p.add_argument('--historical',type=Path,help='Optional original KP.2.3 JSON for context')
    p.add_argument('--runs',type=int,default=5,help='Measured pairs (5–20), plus two warm-ups')
    p.add_argument('--worker',choices=['A','B'],help=argparse.SUPPRESS)
    args=p.parse_args()
    if not args.yes: p.error('Explicit --yes required')
    if args.worker:
        if args.abc_reference or args.historical or args.runs!=5: p.error('Invalid internal worker arguments')
        try: return worker(args.worker,args.reference)
        except (OSError,ValueError,RuntimeError,KeyError,TypeError,KeyboardInterrupt) as exc:
            print(f'KP paired worker failed: {type(exc).__name__}: {str(exc)[:200]}',file=sys.stderr);return 2
    if not args.abc_reference or not 5<=args.runs<=20: p.error('--abc-reference and 5–20 measured pairs required')
    out={'schema':SCHEMA,'state':'blocked_or_failed','timestamp':datetime.now(timezone.utc).isoformat(),
         'release_gate':'unchanged_not_evaluated','thresholds':'not_approved','promotion':'not_evaluated',
         'resource_method':perf.MEMORY_METHOD,'warmup_runs_per_variant':1,'requested_measured_pairs':args.runs,'samples':[]}
    try:
        from sentinel.platform_support import require_supported_host
        require_supported_host()
        inputs=reference_inputs(args.reference,args.abc_reference)
        identity,signatures,_,packs,_,det=inputs
        check_host(identity)
        hashes,details=code_hashes(),host_details()
        out.update(identity=identity,host_details=details,code_hashes=hashes,
                   reference_sha256=k.REFERENCE_SHA256,abc_reference_sha256=ABC_SHA256,
                   candidate_manifest_sha256=k.PACK_SHA256,source_commit=k.SOURCE_COMMIT,
                   config_sha256={v:b.digest(packs[v]) for v in 'AB'},
                   detection_sha256={v:perf.canonical_hash(signatures[v]) for v in 'AB'},
                   historical=historical_reference(args.historical,identity,det) if args.historical else None,
                   limitations=['Synthetic corpus only; same known four partial cases and three unadjudicated out-of-label records preserved. No independent holdout or project-level qualification.',
                                'Fresh workers; waited-child and worker RSS are separate high-water marks, not scanner-exclusive or concurrent tree memory. No cache flush or power/thermal control.',
                                'Each sample retains existing operation lock and native deadlines. No series-wide host exclusivity. A/B alternate order; odd pair count has one extra A-first pair.',
                                'Historical KP.2.3 uses different orchestration. Total benchmark and worker timings/RSS may include differing validation overhead. Fresh A/B medians alone determine proposed-limit observations.',
                                'Thresholds are diagnostic proposals, not approved gates; exit 0 means complete measurement even if limits are exceeded.'])
        for phase,i,name in schedule(args.runs):
            print(f'KP paired performance: {phase} {i}/{1 if phase=="warmup" else args.runs} — {name}',file=sys.stderr,flush=True)
            out['samples'].append(collect_sample(run_worker(name,args.reference),name,phase,i,inputs,hashes,details))
        # All reference and configuration inputs must remain identical through series.
        if reference_inputs(args.reference,args.abc_reference)!=inputs or code_hashes()!=hashes or host_details()!=details:
            raise ValueError('Series input changed')
        check_host(identity)
        if args.historical and historical_reference(args.historical,identity,det)!=out['historical']:
            raise ValueError('Historical reference changed')
        stats,comparison=compare_samples(out['samples'],args.runs)
        out.update(statistics=stats,comparison=comparison,
                   all_within_proposed_limits=all(comparison[k]['within_proposed_limit'] for k in THRESHOLDS),state='measured')
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,KeyboardInterrupt) as exc:
        out.update(error_type=type(exc).__name__,diagnostic=str(exc)[:300])
        print(json.dumps(out,indent=2,allow_nan=False));return 2
    print(json.dumps(out,indent=2,allow_nan=False));return 0


if __name__=='__main__': sys.exit(main())
