"""File purpose: Reconcile the active production pack and reporting against KP.5.1.
Version/date: SENT-KP.7.3A / 2026-12-13
Company: Black < Smith Labs
Owner: Habip.D

Synthetic targets only. No scanner config/normalizer override, no installation,
no target execution, no release-policy change. Native evidence is operator-run.
"""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import tempfile
import run_kp_comparative_performance as p
from security_report import parse_semgrep, semgrep_rule_summary

b, k = p.b, p.k


def report_contract(retained, allowed):
    findings = parse_semgrep(retained)
    summary = semgrep_rule_summary(findings)
    new = {rid for rid in allowed if rid.startswith('sentinel.kp.')}
    observed = {f['category'] for f in findings if f['category'] in new}
    if observed != new or any(f['kind'] != 'potential_weakness' for f in findings if f['category'] in new):
        raise ValueError('Production candidate reporting classification or identity differs')
    if {r['rule_id'] for r in summary if r['rule_id'] in new and r['guidance_state']=='current_shipped_reference'} != new:
        raise ValueError('Production candidate report guidance missing')
    if len(findings) != len(retained['results']):
        raise ValueError('Production report finding count differs')
    return {'normalized_findings':len(findings), 'candidate_rule_ids':sorted(observed), 'guidance_complete':True}


def run(reference, abc_reference):
    if b.active_pack_state() != 'promoted':
        raise ValueError('Production pack is not the reviewed enhanced configuration')
    identity, signatures, cases, packs, allowed, _ = p.reference_inputs(reference,abc_reference)
    p.check_host(identity)
    active = b.ROOT/'security/configs/semgrep/sentinel.yml'
    if b.read_bounded(active,512*1024) != packs['B']:
        raise ValueError('Active production configuration differs from B')
    with b.operation_lock(b.Paths(b.ROOT)):
        # Recheck after acquiring the normal managed-scanner lock.
        if b.active_pack_state() != 'promoted':
            raise ValueError('Production pack changed before execution')
        hashes = p.code_hashes()
        manifest = b.runner.load_manifest()
        with tempfile.TemporaryDirectory(prefix='kp-production-') as t, tempfile.TemporaryDirectory(prefix='kp-production-report-',dir=b.Paths(b.ROOT).operation_directory) as o:
            target, reports = Path(t).resolve(), Path(o).resolve()
            # Real production config discovery and real production normalizer.
            row = b.scanner_run(manifest,'semgrep',cases,target,reports)
            if not row['accepted']:
                raise ValueError('Native production benchmark did not return usable evidence')
            # scanner_run creates a per-scanner report root; the registry
            # then locates the scanner report within that root. Read only
            # the fresh operation evidence, not the outer directory or
            # a prior project report. Preserve the bounded no-follow read.
            retained_path = reports / 'semgrep' / b.runner.CHECKS['semgrep'].report
            try:
                retained = json.loads(b.read_bounded(retained_path,b.runner.MAX_OUTPUT_BYTES))
            except FileNotFoundError as exc:
                raise ValueError('Accepted production scan missing retained report at semgrep/semgrep/results.json') from exc
            row.update(variant='B', config_sha256=b.digest(packs['B']),
                       native_records=k.normalized_matches(retained,target/'semgrep',cases,allowed['B']))
            actual = p.validate_variant(row,'B',cases,packs['B'],allowed['B'])
            if actual != signatures['B']:
                raise ValueError('Active production detection evidence differs from KP.5.1 B')
            report = report_contract(retained,allowed['B'])
        if (b.active_pack_state() != 'promoted' or p.code_hashes()!=hashes or
            p.reference_inputs(reference,abc_reference)[:5] != (identity,signatures,cases,packs,allowed)):
            raise ValueError('Production qualification inputs changed during execution')
        p.check_host(identity)
    return {'production_config_sha256':b.digest(packs['B']), 'reference_sha256':k.REFERENCE_SHA256,
            'abc_reference_sha256':p.ABC_SHA256,'candidate_manifest_sha256':k.PACK_SHA256,
            'identity':identity,'reference_detection_match':True,'production_report':report,
            'variant':row,'code_hashes':hashes}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference',required=True,type=Path)
    parser.add_argument('--abc-reference',required=True,type=Path)
    parser.add_argument('--yes',action='store_true')
    args=parser.parse_args()
    if not args.yes: parser.error('Explicit --yes required')
    result={'schema':'sentinel-kp-production-qualification-v1','timestamp':datetime.now(timezone.utc).isoformat(),
            'state':'blocked_or_failed','release_gate':'unchanged_not_evaluated','promotion':'not_evaluated'}
    try:
        from sentinel.platform_support import require_supported_host
        require_supported_host()
        result.update(run(args.reference,args.abc_reference),state='passed')
        print(json.dumps(result,indent=2,allow_nan=False));return 0
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,KeyboardInterrupt) as exc:
        result.update(error_type=type(exc).__name__,diagnostic=str(exc)[:300])
        print(json.dumps(result,indent=2,allow_nan=False));return 2


if __name__=='__main__': sys.exit(main())
