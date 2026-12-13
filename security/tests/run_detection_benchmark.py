"""File purpose: Fixed, scenario-labelled native detection effectiveness benchmark.
Version/date: SENT-KP.7.3 / 2026-12-13
Company: Black < Smith Labs
Owner: Habip.D

Operator-only, synthetic sources; never execute, import or install fixture code.
No private targets, downloads, approval changes, report replacement or release
threshold changes. OSV online queries require explicit authorization.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
import platform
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
import resource
import security_runner as runner
from coverage_evidence import _verify_inventory
from standalone_scope import Scope, _open_regular_nofollow
from sentinel.config import Paths
from sentinel.rule_inventory import inspect_rules, _read, QUALITY_RULE_IDS
from sentinel.services.locking import operation_lock

CORPUS = ROOT / 'security/tests/benchmark/cases.json'
CORPUS_SHA256 = '9a7767e22378ff17800d002b31c1620966b5106b406dc962a433fa4cde7daddb'
KP_CORPUS = CORPUS.parent / 'kp-p1-cases.json'
KP_FREEZE = CORPUS.parent / 'kp-baseline-freeze.json'
KP_CORPUS_SHA256 = 'b56926ca8ffb127e570d8c4cd2da4b3a4bc1605f6244c25d13ed607415f0a54b'
KP_FREEZE_SHA256 = '3e63d80c85bf89506f5a221fc0f385e0c8dc9383e843e00b5ea701bc470ec2b1'
KP_COUNTS = {'KP-001':12,'KP-002':12,'KP-003':12,'KP-004':12,'KP-005':16,'KP-006':8,'KP-007':8,'KP-008':8}
SCANNERS = ('semgrep', 'gitleaks', 'zizmor', 'osv')
COUNTS = {'semgrep': 120, 'gitleaks': 8, 'zizmor': 4, 'osv': 4}
STATES = {'native_target_reported', 'native_package_source_reported', 'finding_evidence_only', 'partial', 'native_skipped', 'unknown'}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read_bounded(path, limit):
    with _open_regular_nofollow(path) as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError('Benchmark evidence exceeds reviewed size limit')
    return raw


PROMOTED_CONFIG_SHA256 = 'b4a1295c2900064f0f03bc2bb63aed60c36b0ff98c2d4000cc537ede9667162f'
PROMOTED_INVENTORY_SHA256 = '9f294665a17e6cae7fc300ee99853df384fac541b68a21da28b732f4fd2ea961'


def archived_catalog():
    raw = read_bounded(KP_FREEZE, 64 * 1024)
    if digest(raw) != KP_FREEZE_SHA256:
        raise ValueError('KP freeze differs from reviewed digest')
    freeze = json.loads(raw)
    for name, expected in freeze['snapshot_files'].items():
        if digest(read_bounded(KP_FREEZE.parent/name, 512*1024)) != expected:
            raise ValueError('Archived baseline differs from frozen original')
    return json.loads(read_bounded(KP_FREEZE.parent/'kp-baseline-rule-inventory.json',512*1024))


def active_pack_state():
    catalog = inspect_rules(ROOT)
    config = digest(read_bounded(ROOT/'security/configs/semgrep/sentinel.yml',512*1024))
    inventory = digest(read_bounded(ROOT/'security/configs/rule-inventory.json',512*1024))
    frozen = archived_catalog()
    if config == frozen['semgrep']['sha256'] and inventory == '71a26587b8d3d1f7d7820657288d563bc95aec1b458d068eab58f87104237c7c':
        return 'original'
    if config == PROMOTED_CONFIG_SHA256 and inventory == PROMOTED_INVENTORY_SHA256 and catalog['semgrep']['rules'][:21] == frozen['semgrep']['rules']:
        return 'promoted'
    raise ValueError('Active configuration differs from reviewed original or promoted pack')


def load_corpus():
    raw = read_bounded(CORPUS, 512 * 1024)
    if digest(raw) != CORPUS_SHA256:
        raise ValueError('Bundled benchmark corpus differs from its reviewed digest')
    doc = json.loads(raw)
    if doc['schema'] != 'sentinel-effectiveness-corpus-v1':
        raise ValueError('Unknown benchmark schema')
    cases = doc['cases']
    if Counter(c['scanner'] for c in cases) != COUNTS or len({c['id'] for c in cases}) != len(cases):
        raise ValueError('Benchmark inventory mismatch')
    active_pack_state()
    catalog = archived_catalog()
    rules = {(rule['id'], language) for rule in catalog['semgrep']['rules'] for language in rule['languages']}
    observed = {(c['rule'], c['language']) for c in cases if c['scanner'] == 'semgrep'}
    if observed != rules:
        raise ValueError('Benchmark rule/language inventory differs from shipped catalog')
    if {c['rule'] for c in cases if c['scanner'] == 'gitleaks'} != {r['id'] for r in catalog['gitleaks']['rules']}:
        raise ValueError('Benchmark marker rule inventory differs from shipped catalog')
    for c in cases:
        if not re.fullmatch(r'B[0-9]{3}', c['id']) or type(c['expected']) is not bool:
            raise ValueError('Invalid benchmark case identity or label')
        path = c['path']; cid = c['id']; scanner = c['scanner']
        allowed = (f'.github/workflows/{cid}.yml' if scanner == 'zizmor' else
                   f'cases/{cid}/requirements.txt' if scanner == 'osv' else
                   f'cases/{cid}' + Path(path).suffix)
        if path != allowed or (scanner == 'semgrep' and Path(path).suffix not in {'.py','.js','.jsx','.ts','.tsx'}) or (scanner == 'gitleaks' and Path(path).suffix != '.txt'):
            raise ValueError('Invalid benchmark path')
        if not isinstance(c['source'], str) or not 0 < len(c['source'].encode()) <= 8192:
            raise ValueError('Invalid benchmark source')
    for scanner in SCANNERS:
        groups = defaultdict(set)
        for c in cases:
            if c['scanner'] == scanner:
                groups[(c['rule'],c['language'])].add(c['expected'])
        if any(v != {True,False} for v in groups.values()):
            raise ValueError('Benchmark label pair missing')
    return doc



def load_kp_baseline(*, allow_promoted=False):
    """Opt-in combined corpus, fail closed unless the original active pack matches."""
    legacy = load_corpus()
    freeze_raw = read_bounded(KP_FREEZE, 64 * 1024)
    extension_raw = read_bounded(KP_CORPUS, 512 * 1024)
    if digest(freeze_raw) != KP_FREEZE_SHA256 or digest(extension_raw) != KP_CORPUS_SHA256:
        raise ValueError('KP benchmark freeze or corpus differs from reviewed digest')
    freeze = json.loads(freeze_raw)
    extension = json.loads(extension_raw)
    if (freeze['schema'] != 'sentinel-kp-baseline-freeze-v1'
        or extension['schema'] != 'sentinel-kp-p1-corpus-v1'
        or freeze['original_cases_sha256'] != CORPUS_SHA256
        or freeze['extension_cases_sha256'] != KP_CORPUS_SHA256):
        raise ValueError('KP freeze schema or identity mismatch')
    state = active_pack_state()
    if state != 'original' and not allow_promoted:
        raise ValueError('Active baseline pack differs from frozen original; use the archived pre-integration checkout for KP.2.3')
    for name, expected_hash in freeze['snapshot_files'].items():
        if digest(read_bounded(KP_FREEZE.parent / name, 512 * 1024)) != expected_hash:
            raise ValueError('Archived baseline differs from frozen original')
    cases = extension['cases']
    if Counter(c['family'] for c in cases) != KP_COUNTS or len({c['id'] for c in cases}) != 88:
        raise ValueError('KP case inventory mismatch')
    balances = Counter((c['family'], c['expected']) for c in cases)
    if any(balances[(family, expected)] != total // 2 for family, total in KP_COUNTS.items() for expected in (True, False)):
        raise ValueError('KP family label imbalance')
    for c in cases:
        suffix = {'python':'.py','javascript':'.js','typescript':'.ts'}.get(c['language'])
        if (c['scanner'] != 'semgrep' or not re.fullmatch(r'K[0-9]{3}', c['id'])
            or suffix is None or c['path'] != f"cases/{c['id']}{suffix}"
            or type(c['expected']) is not bool or not re.fullmatch(r'sentinel\.kp\.[a-z-]+', c['rule'])
            or c['matching_rule_ids'] != [c['rule']] + (['sentinel.python-unsafe-yaml-load'] if c['family']=='KP-004' else [])
            or not isinstance(c['source'], str) or not 0 < len(c['source'].encode()) <= 8192):
            raise ValueError('Invalid KP case or matching policy')
    return {**legacy, 'version':extension['version'], 'cases':legacy['cases']+cases,
            'label_policy':legacy['label_policy']+' '+extension['label_policy'], 'kp_freeze':freeze}


def materialize(project, cases):
    for c in cases:
        p = project / c['path']
        p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with p.open('xb') as stream:
            stream.write(c['source'].encode('utf-8'))
        p.chmod(0o600)


def verify_sources(project, cases):
    if any(read_bounded(project/c['path'], 8192) != c['source'].encode('utf-8') for c in cases):
        raise ValueError('Benchmark source changed during execution')


def relative(value, project, paths):
    if not isinstance(value,str) or not value or any(ord(x)<32 for x in value):
        raise ValueError('Missing benchmark finding path')
    p = Path(value)
    if '..' in p.parts:
        raise ValueError('Invalid benchmark finding path')
    p = p if p.is_absolute() else project/p
    if not p.is_relative_to(project) or p.relative_to(project).as_posix() not in paths:
        raise ValueError('Unexpected benchmark finding path')
    return p.relative_to(project).as_posix()


def extract_findings(scanner, data, project, cases):
    """Normalize only case/rule identities. Other-rule findings are out of label scope."""
    paths = {c['path']:c for c in cases}
    matched = Counter(); extras = 0
    def add(path, rule, package=None):
        nonlocal extras
        path = relative(path,project,paths); c=paths[path]
        if not isinstance(rule,str) or not rule:
            raise ValueError('Missing benchmark finding identity')
        same = rule == c['rule']
        if scanner == 'semgrep':
            same = any(rule == rid or rule.endswith('.'+rid) for rid in c.get('matching_rule_ids',[c['rule']]))
        if scanner == 'osv':
            same = (same or rule in c['aliases']) and package == (c['package'],c['version'],'PyPI')
        if same: matched[c['id']] += 1
        else: extras += 1
    if scanner == 'semgrep':
        for row in data['results']: add(row['path'],row['check_id'])
    elif scanner == 'gitleaks':
        for row in data: add(row['File'],row['RuleID'])
    elif scanner == 'zizmor':
        for row in data: add(row['path'],row['ident'])
    elif scanner == 'osv':
        for group in data['results']:
            for p in group['packages']:
                info=p['package']; identity=(info['name'],info['version'],info['ecosystem'])
                for v in p['vulnerabilities']: add(group['source']['path'],v['id'],identity)
    else: raise ValueError('Unknown benchmark scanner')
    return matched, extras


def inventory_rows(scanner, execution, directory, cases):
    cov=execution['source_coverage']; meta=cov['inventory']
    if (cov['schema'] != 'sentinel-source-coverage-v1' or cov['scanner'] != scanner or cov['actual_analysis_coverage'] != 'not_established'
        or cov['selected'] != len(cases) or execution['candidate_count'] != len(cases)
        or execution['batches_completed'] != execution['batches_planned']
        or cov['accepted_batches'] != execution['batches_completed'] or meta['truncated']
        or not _verify_inventory(meta,directory,len(cases))):
        raise ValueError('Benchmark selected inventory not reconciled')
    rows={}
    raw=read_bounded(directory/meta['file'],1024*1024)
    if digest(raw) != meta['sha256']:
        raise ValueError('Benchmark inventory changed')
    for line in raw.splitlines():
        row=json.loads(line); path=row['path']
        if path in rows or row['state'] not in STATES:
            raise ValueError('Invalid benchmark inventory row')
        rows[path]=row
    if set(rows) != {c['path'] for c in cases} or Counter(r['state'] for r in rows.values()) != Counter({k:v for k,v in cov['state_counts'].items() if v}):
        raise ValueError('Benchmark inventory paths/counts mismatch')
    return rows


def score_cases(cases, matched, coverage, accepted):
    """Two views: observed report output, and evidence-conditioned case results.

    An absent finding is never treated as a verified negative on unknown/partial
    native evidence. Even nonpartial evidence does not establish rule execution.
    """
    results=[]
    for c in cases:
        row=coverage.get(c['path'],{}); state=row.get('state','not_assessed')
        hits=matched.get(c['id'],0) if accepted else 0
        present=bool(hits)
        usable=accepted and state in STATES
        outcome=('tp' if present else 'fn') if c['expected'] else ('fp' if present else 'tn')
        observed=outcome if usable else 'unmeasured'
        # A concrete reported match is evidence of output even for partial or
        # finding-only sources. Keep partial cases separate for conditional metrics.
        if c['scanner'] == 'osv':
            nonpartial=(state=='native_package_source_reported' and row.get('expected_literal_identities')==1 and row.get('matched_literal_identities')==1 and row.get('unresolved_package_records')==0)
        else:
            nonpartial=state=='native_target_reported'
        hit_supported=present and state in {'native_target_reported','native_package_source_reported','finding_evidence_only'}
        qualified=outcome if usable and (nonpartial or (hit_supported and c['scanner']=='gitleaks')) else 'unmeasured'
        results.append({'id':c['id'],'scanner':c['scanner'],'rule':c['rule'],'language':c['language'],
                        'scenario':c['scenario'], 'partition':('kp_p1_extension' if c.get('family') else 'known_parser_stress' if c['scenario']=='parser_stress' else 'scenario_benchmark'),
                        **({'family':c['family'],'matching_rule_ids':c['matching_rule_ids']} if c.get('family') else {}),
                        'rule_language':c['rule']+' / '+c['language'],'expected':c['expected'],'rationale':c['rationale'],
                        'label_domain': ('code_quality' if c['rule'] in QUALITY_RULE_IDS else
                                         {'semgrep':'security_review','gitleaks':'synthetic_credential_marker',
                                          'osv':'selected_advisory','zizmor':'workflow_security'}[c['scanner']]),
                        'source_sha256':digest(c['source'].encode()),'coverage_state':state,
                        'matching_records':hits,'output_outcome':observed,'evidence_conditioned_outcome':qualified})
    return results


def metrics(rows, key):
    counts=Counter(r[key] for r in rows)
    tp,fp,tn,fn=(counts[k] for k in ('tp','fp','tn','fn'))
    def ratio(a,b): return round(a/b,6) if b else None
    return {'cases':len(rows),'tp':tp,'fp':fp,'tn':tn,'fn':fn,'unmeasured':counts['unmeasured'],
            'unmeasured_positive':sum(r[key]=='unmeasured' and r['expected'] for r in rows),
            'unmeasured_negative':sum(r[key]=='unmeasured' and not r['expected'] for r in rows),
            'precision':ratio(tp,tp+fp),'recall':ratio(tp,tp+fn),
            'f1':ratio(2*tp,2*tp+fp+fn),'false_positive_rate':ratio(fp,fp+tn),
            'measured_fraction':ratio(tp+fp+tn+fn,len(rows))}


def summarize(rows):
    return {'observed_output':metrics(rows,'output_outcome'),
            'evidence_conditioned':metrics(rows,'evidence_conditioned_outcome'),
            'coverage_counts':dict(sorted(Counter(r['coverage_state'] for r in rows).items()))}


def grouped(rows,key):
    groups=defaultdict(list)
    for r in rows: groups[r[key]].append(r)
    return {k:summarize(v) for k,v in sorted(groups.items())}


def scanner_run(manifest, scanner, cases, base, reports):
    project=base/scanner; project.mkdir(mode=0o700)
    report_dir=reports/scanner; report_dir.mkdir(mode=0o700)
    materialize(project,cases)
    runner.configure_project(project)
    runner.REPORTS=report_dir
    runner.SCOPE=Scope(project,ROOT,report_dir)
    if {p.relative_to(project).as_posix() for p in runner.SCOPE.targets(scanner)} != {c['path'] for c in cases}:
        raise ValueError('Benchmark discovery does not match reviewed corpus')
    start=time.monotonic(); usage=resource.getrusage(resource.RUSAGE_CHILDREN)
    row=runner._run_one(manifest,scanner)
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    elapsed=round(time.monotonic()-start,3)
    if row.get('state')=='cancelled': raise KeyboardInterrupt()
    verify_sources(project,cases)
    accepted=row.get('state') in runner.USABLE_STATES and bool(row.get('input_fingerprint'))
    matched=Counter(); coverage={}; extras=0
    if accepted:
        if not re.fullmatch(r'[0-9a-f]{64}',row['input_fingerprint']) or not row.get('version'):
            raise ValueError('Benchmark runtime evidence is incomplete')
        execution=row['execution']; directory=report_dir/scanner
        coverage=inventory_rows(scanner,execution,directory,cases)
        data=json.loads(read_bounded(directory/'results.json',runner.MAX_OUTPUT_BYTES))
        matched,extras=extract_findings(scanner,data,project,cases)
        if sum(matched.values())+extras != row['finding_count']:
            raise ValueError('Benchmark findings do not reconcile with accepted scanner result')
    results=score_cases(cases,matched,coverage,accepted)
    return {'scanner':scanner,'execution_state':row.get('state'),'accepted':accepted,
            'scanner_version':row.get('version'),'input_fingerprint':row.get('input_fingerprint'),
            'native_findings':row.get('finding_count'),'native_warnings':row.get('warning_count'),
            'other_rule_records_outside_label_scope':extras if accepted else None,
            'wall_seconds':elapsed,'child_cpu_seconds':round(after.ru_utime+after.ru_stime-usage.ru_utime-usage.ru_stime,6),
            'native_batch_seconds':round(sum(b.get('duration_seconds',0) for b in row.get('execution',{}).get('batch_details',[])),3),
            'diagnostic':row.get('diagnostic') if not accepted else None,
            'summary':summarize(results),'by_rule':grouped(results,'rule'),
            'by_language':grouped(results,'language'),'by_scenario':grouped(results,'scenario'),
            'by_label_domain':grouped(results,'label_domain'),'by_rule_language':grouped(results,'rule_language'),
            'by_partition':grouped(results,'partition'),
            **({'by_kp_family':grouped([r for r in results if r.get('family')],'family'),
                'legacy_semgrep_summary':summarize([r for r in results if not r.get('family')]),
                'kp_extension_summary':summarize([r for r in results if r.get('family')])} if any(r.get('family') for r in results) else {}),
            'cases':results}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--yes',action='store_true',help='Authorize local native synthetic scans')
    p.add_argument('--with-osv',action='store_true',help='Authorize online OSV lookup of the four synthetic pinned package versions')
    p.add_argument('--scanner',choices=SCANNERS,action='append',help='Select a subset; default all local scanners, OSV only with --with-osv')
    p.add_argument('--kp-baseline',action='store_true',help='Measure frozen original pack against 208 Semgrep cases; no candidate rules or OSV')
    args=p.parse_args()
    if not args.yes: p.error('Explicit --yes required')
    if args.scanner and 'osv' in args.scanner and not args.with_osv: p.error('OSV requires explicit --with-osv')
    if args.kp_baseline and (args.with_osv or (args.scanner and set(args.scanner) != {'semgrep'})):
        p.error('--kp-baseline supports Semgrep only')
    selected={'semgrep'} if args.kp_baseline else set(args.scanner or (SCANNERS if args.with_osv else SCANNERS[:-1]))
    try:
        doc=load_kp_baseline() if args.kp_baseline else load_corpus(); started=time.monotonic(); rows=[]
        with operation_lock(Paths(ROOT)), tempfile.TemporaryDirectory(prefix='sentinel-benchmark-') as target, tempfile.TemporaryDirectory(prefix='benchmark-',dir=Paths(ROOT).operation_directory) as reports:
            if args.kp_baseline:
                load_kp_baseline()  # Recheck after acquiring the operation lock.
            manifest=runner.load_manifest()
            manifest_hash=digest(_read(runner.MANIFEST))
            configs={name:{str(p.relative_to(ROOT)):digest(_read(p)) for p in runner._standalone_configs(name)} for name in selected}
            for scanner in SCANNERS:
                cases=[c for c in doc['cases'] if c['scanner']==scanner]
                if scanner not in selected:
                    results=score_cases(cases,{}, {},False)
                    rows.append({'scanner':scanner,'execution_state':'not_selected','accepted':False,'summary':summarize(results),'cases':results})
                    continue
                print(f'Benchmark: {scanner} — {len(cases)} labelled cases',file=sys.stderr,flush=True)
                try:
                    rows.append(scanner_run(manifest,scanner,cases,Path(target).resolve(),Path(reports).resolve()))
                except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
                    # Do not certify malformed evidence or discard other scanner results.
                    results=score_cases(cases,{}, {},False)
                    rows.append({'scanner':scanner,'execution_state':'evidence_rejected','accepted':False,
                                 'diagnostic':type(exc).__name__,'summary':summarize(results),'cases':results})
            if manifest_hash!=digest(_read(runner.MANIFEST)) or any(digest(_read(ROOT/p))!=h for group in configs.values() for p,h in group.items()):
                raise ValueError('Approved scanner manifest or config changed during benchmark')
            if args.kp_baseline:
                load_kp_baseline()  # Recheck immutable input and inventory after execution.
        accepted=all(r['accepted'] for r in rows if r['scanner'] in selected)
        result={'schema':'sentinel-detection-benchmark-v1','timestamp':datetime.now(timezone.utc).isoformat(),
                'corpus_version':doc['version'],'corpus_sha256':(digest((CORPUS_SHA256+KP_CORPUS_SHA256).encode('ascii')) if args.kp_baseline else CORPUS_SHA256),'label_policy':doc['label_policy'],
                **({'kp_baseline':{'freeze_sha256':KP_FREEZE_SHA256,'legacy_corpus_sha256':CORPUS_SHA256,'extension_corpus_sha256':KP_CORPUS_SHA256,'combined_digest_policy':'sha256 of concatenated lowercase hex corpus digests','freeze':doc['kp_freeze']}} if args.kp_baseline else {}),
                'manifest_sha256':manifest_hash,'config_sha256':configs,'selected_scanners':sorted(selected),
                'state':'measured' if accepted else 'incomplete','release_gate':'unchanged_not_evaluated',
                'thresholds':'not_approved','review_required': (not accepted or any(
                    r['summary']['observed_output']['fp'] or r['summary']['observed_output']['fn'] or
                    r['summary']['evidence_conditioned']['unmeasured'] for r in rows if r['scanner'] in selected)),
                'scope':'synthetic_scenario_labels_only',
                'resource_scope':'wall_and_child_cpu_only_no_peak_rss',
                'host':{'system':platform.system(),'machine':platform.machine(),'python':platform.python_version()},
                'total_wall_seconds':round(time.monotonic()-started,3),'scanners':rows,
                'limitations':['Observed-output metrics measure reported matches against fixed case labels, not complete scanner analysis. A negative outcome on partial or unknown evidence is not a verified clean case.',
                    'Evidence-conditioned metrics are conditional on available native evidence; per-rule coverage is not established. Unmeasured cases are excluded from ratios and shown separately.',
                    'Semgrep semantic negatives may be intentional review matches; not necessarily defective rules. Gitleaks tests artificial markers, not real credential validity. OSV tests one named advisory; other advisories are not false positives. Zizmor tests one audit. No cross-scanner pooled accuracy.',
                    'Corpus separately authored from development fixtures, not independently third-party adjudicated. Paired JS/TS examples are correlated. No statistical generalization or release threshold.',
                    'Child CPU time includes native process and child setup as exposed by the OS; native batch time excludes setup. Per-scanner peak RSS not measured. OSV advisory data may change; no fixed advisory database snapshot. No target execution or OS sandbox claim.']}
        print(json.dumps(result,indent=2))
        return 0 if accepted else 2
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,KeyboardInterrupt) as exc:
        print(json.dumps({'schema':'sentinel-detection-benchmark-v1','state':'blocked_or_failed','release_gate':'unchanged_not_evaluated','error_type':type(exc).__name__}))
        return 2


if __name__=='__main__':
    sys.exit(main())
