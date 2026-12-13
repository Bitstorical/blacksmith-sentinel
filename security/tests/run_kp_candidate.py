"""File purpose: Test-only candidate qualification and A/B/C detection comparison.
Version/date: SENT-KP.7.3 / 2026-12-13
Company: Black < Smith Labs
Owner: Habip.D

Uses the managed scanner, original frozen corpus and existing scanner runner.
No arbitrary config or target inputs, source execution, downloads or promotion.
"""
from __future__ import annotations
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import sys
import tempfile
from unittest.mock import patch

import run_detection_benchmark as b
import run_kp_performance as perf

PACK = b.CORPUS.parent / 'kp-candidate'
PACK_SHA256 = '08598f91c4249c4db68fceeba6f804cdd10a4a2855a7f3bd289f8b97e7f99109'
REFERENCE_SHA256 = '4e4f2b9a975b20bc1fd16103470c057ec44d9c47de2dc0b407ef46023d286bab'
SOURCE_COMMIT = 'b76cf16b6b6b9d386f37ca15dbc8b4d292c9a7f6'


def read_pack():
    doc = b.load_kp_baseline(allow_promoted=True)
    raw = b.read_bounded(PACK/'manifest.json', 64*1024)
    if b.digest(raw) != PACK_SHA256:
        raise ValueError('Candidate manifest differs from reviewed digest')
    meta = json.loads(raw)
    if (meta['schema'] != 'sentinel-kp-candidate-v1' or meta['source_commit'] != SOURCE_COMMIT
            or meta['baseline_freeze_sha256'] != b.KP_FREEZE_SHA256
            or set(meta['files']) != {'p1-semgrep.yml.txt','source-lock.json','CLOUDFLARE-LICENSE.txt','development-cases.json'}):
        raise ValueError('Unexpected candidate manifest')
    files = {name: b.read_bounded(PACK/name, 512*1024) for name in meta['files']}
    if any(b.digest(raw) != meta['files'][name] for name,raw in files.items()):
        raise ValueError('Candidate file differs from reviewed digest')
    source = json.loads(files['source-lock.json'])
    if (source['commit'] != SOURCE_COMMIT or source['archive']['sha256'] != meta['source_archive_sha256']
            or b.digest(files['CLOUDFLARE-LICENSE.txt']) != source['files']['LICENSE']['sha256']):
        raise ValueError('Candidate provenance differs')
    original = b.read_bounded(b.KP_FREEZE.parent/'kp-baseline-semgrep.yml.txt',512*1024)
    candidate = files['p1-semgrep.yml.txt']
    # Only a single, top-level rules list is appended. No YAML parsing dependency
    # at runtime. Exact reviewed bytes are required; structural validation is in tests.
    marker = b'\nrules:\n'
    if candidate.count(marker) != 1 or original.count(marker) != 1:
        raise ValueError('Unexpected config structure')
    combined = original.rstrip(b'\n') + b'\n' + candidate.split(marker,1)[1]
    devdoc = json.loads(files['development-cases.json'])
    dev = devdoc['cases']
    ids = set(meta['rule_ids'])
    frozen_ids = {c['rule'] for c in doc['cases'] if c.get('family')}
    if (devdoc['schema'] != 'sentinel-kp-development-cases-v1' or len(ids) != 8 or ids != frozen_ids
            or len(dev) != meta['development_cases'] or len({c['id'] for c in dev}) != len(dev)):
        raise ValueError('Candidate rule or fixture inventory differs')
    for c in dev:
        suffix = {'python':'.py','javascript':'.js','typescript':'.ts'}.get(c['language'])
        if (c['scanner'] != 'semgrep' or not b.re.fullmatch(r'D[0-9]{3}',c['id']) or c['rule'] not in ids
                or suffix is None or c['path'] != 'cases/'+c['id']+suffix or type(c['expected']) is not bool
                or not isinstance(c['source'],str) or not 0<len(c['source'].encode())<=8192):
            raise ValueError('Invalid development fixture')
    return doc,meta,{'A':original,'B':combined,'C':candidate},dev


def reviewed_rule_id(native, allowed):
    """Resolve only a unique ID from the verified configuration allowlist.

    Semgrep may prepend its config path. Never persist that prefix or infer
    a rule identity from redacted text.
    """
    if not isinstance(native, str):
        raise ValueError('Invalid native rule identity')
    matches = [rid for rid in allowed if native == rid or native.endswith('.' + rid)]
    if len(matches) != 1:
        raise ValueError('Native rule identity not uniquely in reviewed configuration')
    return matches[0]


def normalize_reviewed_semgrep(normalizer, data, allowed, *, batch=None):
    """Retain the normalizer's checks/redaction except for known rule identities.

    Its generic secret regex treats the 'sk-debug-enabled' suffix of the Flask
    rule as a credential. Resolve identity from raw structured metadata, not
    the redacted value, and emit only the canonical, reviewed constant.
    No raw native data, path prefixes or source text is retained.
    """
    safe = normalizer(data, batch=batch)
    raw_rows = data['results']
    safe_rows = safe['results']
    if len(raw_rows) != len(safe_rows):
        raise ValueError('Native and normalized finding counts differ')
    # The existing normalizer preserves row order. Verify path and line remain
    # associated before substituting the allowlisted identity.
    from security_report import redact
    for raw, row in zip(raw_rows, safe_rows):
        if row['path'] != redact(raw.get('path', '')) or row['start']['line'] != raw['start']['line']:
            raise ValueError('Native and normalized finding locations differ')
        row['check_id'] = reviewed_rule_id(raw.get('check_id'), allowed)
    return safe


def normalized_matches(data, project, cases, allowed):
    """Preserve every native record including findings outside case label scope."""
    paths={c['path']:c for c in cases}
    records=[]
    for r in data['results']:
        c=paths[b.relative(r['path'],project,paths)]
        rid=reviewed_rule_id(r['check_id'], allowed)
        if type(r['start']['line']) is not int or not 0<r['start']['line']<=len(c['source'].splitlines()):
            raise ValueError(f'Native finding location outside reviewed fixture: {c["id"]}')
        records.append({'case_id':c['id'],'rule_id':rid,'line':r['start']['line'],
                        'within_label':rid in c.get('matching_rule_ids',[c['rule']])})
    return sorted(records,key=lambda x:(x['case_id'],x['rule_id'],x['line']))


def execute_variant(manifest, name, config, cases, allowed, work, reports):
    # The temporary target must be outside the Sentinel installation; the
    # existing Scope deliberately excludes all installation descendants.
    if work.is_relative_to(b.ROOT):
        raise ValueError('Synthetic scan target must be outside installation')
    target=work/'targets'; target.mkdir(mode=0o700)
    if not reports.is_relative_to(b.Paths(b.ROOT).operation_directory.resolve()):
        raise ValueError('Benchmark report directory must be in the operation store')
    cfg=work/'rules.yml'; cfg.write_bytes(config); cfg.chmod(0o600)
    active=b.ROOT/'security/configs/semgrep/sentinel.yml'
    # Use the active config only when its exact bytes match the requested variant;
    # otherwise use the private verified archive/candidate snapshot.
    selected=active if b.digest(b.read_bounded(active,512*1024)) == b.digest(config) else cfg
    original_configs=b.runner._standalone_configs
    original_extract=b.extract_findings
    records=[]
    def configs(scanner):
        return [selected] if scanner=='semgrep' else original_configs(scanner)
    def extract(scanner,data,project,inputs):
        records.extend(normalized_matches(data,project,inputs,allowed))
        return original_extract(scanner,data,project,inputs)
    original_normalizers=b.runner._NORMALIZERS
    identity_errors=[]
    def normalize(data, *, batch=None):
        try:
            return normalize_reviewed_semgrep(original_normalizers['semgrep'],data,allowed,batch=batch)
        except ValueError as exc:
            # Do not retain arbitrary native strings or source text.
            if str(exc) in {'Invalid native rule identity',
                            'Native rule identity not uniquely in reviewed configuration',
                            'Native and normalized finding counts differ',
                            'Native and normalized finding locations differ'}:
                identity_errors.append(str(exc))
            raise
    normalizers=b.runner.require_bindings({**original_normalizers,'semgrep':normalize},b.runner.SCANNERS,stage='candidate test normalization')
    # Scoped override for all A/B/C variants, with the same resource overhead.
    # Keep all existing native validation, redaction, coverage and approvals.
    with (patch.object(b.runner,'_standalone_configs',side_effect=configs),
          patch.object(b.runner,'_NORMALIZERS',normalizers),
          patch.object(b,'extract_findings',side_effect=extract)):
        row=b.scanner_run(manifest,'semgrep',cases,target,reports)
    if identity_errors:
        raise ValueError(identity_errors[0])
    if b.digest(b.read_bounded(selected,512*1024))!=b.digest(config):
        raise ValueError('Rule config changed during execution')
    if not row['accepted'] or row['scanner_version']!='1.189.0' or len(records)!=row['native_findings']:
        raise ValueError('Native candidate measurement rejected or version differs')
    row.update(variant=name,config_sha256=b.digest(config),native_records=records)
    return row


def case_signature(row):
    return sorted(({k:x.get(k) for k in perf.CASE_KEYS} for x in row['cases']),key=lambda x:x['id'])


def assert_reference(row,detection):
    current={k:row[k] for k in ('execution_state','native_findings','native_warnings','other_rule_records_outside_label_scope','summary')}
    current['cases']=case_signature(row)
    if current!=detection:
        raise ValueError('A does not reproduce the reference case evidence')


def record_counter(row):
    return Counter((r['case_id'],r['rule_id'],r['line']) for r in row['native_records'])


def expand(counter):
    return [{'case_id':a,'rule_id':b_,'line':c,'count':n} for (a,b_,c),n in sorted(counter.items())]


def compare(a,both,c,original_ids):
    aa,bb,cc=map(record_counter,(a,both,c))
    b_old=Counter({k:v for k,v in bb.items() if k[1] in original_ids})
    b_new=bb-b_old
    before={x['id']:x for x in a['cases']}; after={x['id']:x for x in both['cases']}
    if set(before)!=set(after): raise ValueError('A/B case inventory differs')
    outcomes=lambda row:[x for x in row['cases'] if x['label_domain']=='security_review']
    missing=[cid for cid,x in before.items() if x['evidence_conditioned_outcome']=='tp' and after[cid]['evidence_conditioned_outcome']!='tp']
    new_fp=[cid for cid,x in before.items() if x['evidence_conditioned_outcome']!='fp' and after[cid]['evidence_conditioned_outcome']=='fp']
    coverage_changes=[{'case_id':cid,'before':x['coverage_state'],'after':after[cid]['coverage_state']} for cid,x in before.items() if x['coverage_state']!=after[cid]['coverage_state']]
    return {'security_before':b.summarize(outcomes(a)),'security_after':b.summarize(outcomes(both)),
            'p1_before':a['kp_extension_summary'],'p1_after':both['kp_extension_summary'],'p1_candidate_only':c['kp_extension_summary'],
            'new_detected_case_ids':[cid for cid,x in before.items() if x['evidence_conditioned_outcome']=='fn' and after[cid]['evidence_conditioned_outcome']=='tp'],
            'lost_correct_detection_case_ids':missing,'new_false_positive_case_ids':new_fp,
            'coverage_changes':coverage_changes,'warning_count_delta':both['native_warnings']-a['native_warnings'],
            'original_records_missing_in_B':expand(aa-b_old),'original_records_added_in_B':expand(b_old-aa),
            'candidate_records_missing_in_B':expand(cc-b_new),'candidate_records_added_in_B':expand(b_new-cc),
            'new_out_of_label_records':[r for r in both['native_records'] if r['rule_id'] not in original_ids and not r['within_label']],
            'review_required':True,'promotion':'not_evaluated'}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--yes',action='store_true',help='Authorize synthetic managed Semgrep scans')
    p.add_argument('--reference',required=True,type=Path,help='Read-only original KP.2.2 report')
    p.add_argument('--mode',choices=['fixtures','abc'],default='fixtures')
    args=p.parse_args()
    if not args.yes: p.error('Explicit --yes required')
    out={'schema':'sentinel-kp-candidate-result-v1','timestamp':datetime.now(timezone.utc).isoformat(),
         'state':'blocked_or_failed','mode':args.mode,'release_gate':'unchanged_not_evaluated','thresholds':'not_approved','variants':{}}
    try:
        from sentinel.platform_support import require_supported_host
        require_supported_host()
        with b.operation_lock(b.Paths(b.ROOT)):
            doc,meta,packs,dev=read_pack()
            refraw=b.read_bounded(args.reference.absolute(),perf.REFERENCE_LIMIT)
            if b.digest(refraw)!=REFERENCE_SHA256: raise ValueError('Original native reference byte hash differs')
            identity,detection,_=perf.validate_report(json.loads(refraw),doc)
            host={'system':platform.system(),'machine':platform.machine(),'python':platform.python_version()}
            manifest_hash=b.digest(b._read(b.runner.MANIFEST))
            if host!=identity['host'] or manifest_hash!=identity['manifest_sha256'] or identity['scanner_version']!='1.189.0':
                raise ValueError('Host or managed scanner manifest differs from native reference')
            manifest=b.runner.load_manifest()
            old={x['id'] for x in b.archived_catalog()['semgrep']['rules']}; new=set(meta['rule_ids'])
            if len(old)!=21 or old&new: raise ValueError('Unexpected active rule inventory')
            out.update(identity=identity,reference_sha256=REFERENCE_SHA256,candidate_manifest_sha256=PACK_SHA256,source_commit=SOURCE_COMMIT)
            cases=[x for x in doc['cases'] if x['scanner']=='semgrep']
            for name in (['C'] if args.mode=='fixtures' else ['A','B','C']):
                print(f'KP candidate {args.mode}: {name}',file=sys.stderr,flush=True)
                with tempfile.TemporaryDirectory(prefix='kp-candidate-') as tmp, tempfile.TemporaryDirectory(prefix='kp-candidate-report-',dir=b.Paths(b.ROOT).operation_directory) as report_tmp:
                    out['variants'][name]=execute_variant(manifest,name,packs[name],dev if args.mode=='fixtures' else cases,
                                                           old if name=='A' else new if name=='C' else old|new,Path(tmp).resolve(),Path(report_tmp).resolve())
                if name=='A': assert_reference(out['variants']['A'],detection)
            if args.mode=='fixtures':
                row=out['variants']['C']
                metrics=row['summary']['evidence_conditioned']
                passed=not (metrics['fn'] or metrics['fp'] or metrics['unmeasured'] or row['native_warnings'] or row['other_rule_records_outside_label_scope'])
                out['development_fixtures_passed']=passed
            else:
                out['comparison']=compare(*(out['variants'][x] for x in 'ABC'),old)
                passed=True # Measurement completion, not acceptance.
            if read_pack()!=(doc,meta,packs,dev) or b.digest(b._read(b.runner.MANIFEST))!=manifest_hash or b.digest(b.read_bounded(args.reference.absolute(),perf.REFERENCE_LIMIT))!=REFERENCE_SHA256:
                raise ValueError('Benchmark input changed during execution')
            out['state']='measured' if passed else 'qualification_failed'
        print(json.dumps(out,indent=2,allow_nan=False)); return 0 if passed else 2
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,KeyboardInterrupt) as e:
        out['error_type']=type(e).__name__;out['diagnostic']=str(e)[:300]
        print(json.dumps(out,indent=2,allow_nan=False));return 2


if __name__=='__main__': sys.exit(main())
