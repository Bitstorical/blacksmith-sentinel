"""File purpose: Operator-only native scope acceptance on disposable fixtures.
Version/date: SENT-STD.3.9A.1 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

No installation or approval changes. No application scans. OSV advisory queries
are opt-in and may transmit synthetic package/version metadata. This script is
not an offline unit test and is never executed during the focused regression.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / 'security/scripts')]
import scanner_execution as execution
import security_runner as runner
from standalone_scope import Scope
from sentinel.config import Paths
from sentinel.services.locking import operation_lock


def accepted(row):
    if row.get('state') not in {'completed', 'completed_with_findings'} or not row.get('input_fingerprint'):
        raise RuntimeError(f"{row.get('tool')}: {row.get('state')} — {row.get('diagnostic', 'see local scanner status')}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--yes', action='store_true', help='Authorize native local Semgrep, Gitleaks and Zizmor fixture scans')
    parser.add_argument('--with-osv', action='store_true', help='Also authorize OSV advisory lookup on synthetic pinned dependencies')
    args = parser.parse_args()
    if not args.yes:
        parser.error('Explicit --yes required; add --with-osv only to authorize advisory lookup')
    # The runner still checks approved installations, receipts and live versions.
    # Use a disposable target outside the installation and a private temporary
    # report directory inside its existing operation directory. Never overwrite
    # an actual project report or use any real secret.
    try:
        with operation_lock(Paths(ROOT)), tempfile.TemporaryDirectory(prefix='sentinel-fixture-') as target, tempfile.TemporaryDirectory(prefix='scope-acceptance-', dir=Paths(ROOT).operation_directory) as reports:
            project = Path(target).resolve(); report_dir = Path(reports).resolve()
            def put(name, value):
                path = project / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_text(value, encoding='utf-8'); return path
            for index in range(36):
                put('src/' + 'sample_' + str(index) + '_' + 'x'*96 + '.py', 'import os\nos.system("synthetic command")\n')
            put('tests/test_sample.py', 'import os\nos.system("synthetic test command")\n')
            put('src/clean.py', 'def fixture():\n    return 42\n')
            put('.github/workflows/fixture.yml', 'name: Fixture\non: workflow_dispatch\npermissions: {}\njobs:\n  fixture:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo fixture\n')
            # These intentionally invalid generated assets must not become
            # ordinary Semgrep candidates. Gitleaks still sees the generated
            # report's synthetic credential marker.
            put('playwright-report/trace/assets/generated.js', 'const = ;\n')
            put('playwright-report/.env', 'JWT_SECRET_KEY=SYNTHETIC_FIXTURE_VALUE_ONLY_123456\n')
            put('.env', 'JWT_SECRET_KEY=SYNTHETIC_FIXTURE_VALUE_ONLY_654321\n')
            put('security/.tools/ignored.env', 'JWT_SECRET_KEY=SYNTHETIC_FIXTURE_VALUE_ONLY_999999\n')
            if args.with_osv:
                put('requirements.txt', 'requests==2.32.5 --hash=sha256:' + 'a'*64 + '\n')
                put('requirements-dev.txt', 'idna==3.11\n')
                put('requirements-ci.txt', '-r requirements.txt\n')
                put('requirements-empty.txt', '# Synthetic comment-only manifest\n')
            runner.configure_project(project)
            runner.REPORTS = report_dir
            runner.SCOPE = Scope(project, ROOT, report_dir)
            manifest = runner.load_manifest()
            discovery = runner.SCOPE.summary()
            if (len(discovery['scanner_candidates']['semgrep']) != 38
                    or 'playwright-report/.env' not in discovery['scanner_candidates']['gitleaks']
                    or 'security/.tools/ignored.env' in discovery['scanner_candidates']['gitleaks']):
                raise RuntimeError('Fixture discovery scope assertion failed')
            one = runner._run_one(manifest, 'semgrep'); accepted(one)
            original = json.loads((report_dir/'semgrep/results.json').read_text())
            if one['execution']['batches_planned'] != 1 or one['finding_count'] < 37:
                raise RuntimeError('Single-batch positive fixture baseline not established')
            natural_budget = execution.argument_budget
            with patch.object(execution, 'argument_budget', side_effect=lambda env: min(2048, natural_budget(env))):
                many = runner._run_one(manifest, 'semgrep')
            accepted(many)
            if many['execution']['batches_planned'] <= 1 or many['execution']['batches_completed'] != many['execution']['batches_planned']:
                raise RuntimeError('Multi-batch fixture baseline not established')
            combined = json.loads((report_dir/'semgrep/results.json').read_text())
            canonical = lambda rows: sorted(json.dumps(row, sort_keys=True) for row in rows)
            if canonical(original['results']) != canonical(combined['results']) or original['analysis_warnings'] != combined['analysis_warnings']:
                raise RuntimeError('Single/multi-batch Semgrep result mismatch')
            a, b = one['execution']['source_coverage'], many['execution']['source_coverage']
            if (a['state_counts'] != b['state_counts'] or a['details'] != b['details']
                    or b['native_target_reported_count'] != 38
                    or b['channels'].get('native_skip_inventory_batches') != many['execution']['batches_completed']
                    or b['actual_analysis_coverage'] != 'not_established'):
                raise RuntimeError('Native Semgrep targeting evidence differs or is incomplete')
            clean = next(row for row in b['details'] if row['path'] == 'src/clean.py')
            if clean['state'] != 'native_target_reported' or clean['finding_evidence']:
                raise RuntimeError('Clean Semgrep target was not independently reported')
            print(f"Semgrep: PASS — {many['finding_count']} matches, {many['execution']['batches_completed']} batches, equivalent to one batch; 38 native-reported targets including clean control")
            leaks = runner._run_one(manifest, 'gitleaks'); accepted(leaks)
            rows = json.loads((report_dir/'gitleaks/results.json').read_text())
            found = {row['File'] for row in rows if row['RuleID'] == 'sentinel-stripe-or-jwt-secret-assignment'}
            if not {str(project/'.env'), str(project/'playwright-report/.env')} <= found or str(project/'security/.tools/ignored.env') in found:
                raise RuntimeError('Gitleaks scope fixture assertion failed')
            leak_cov = leaks['execution']['source_coverage']
            leak_paths = {row['path']: row for row in leak_cov['details']}
            if (leak_cov['submitted_explicit'] is not None or leak_paths['.env']['state'] != 'finding_evidence_only'
                    or leak_paths['playwright-report/.env']['state'] != 'finding_evidence_only'
                    or 'security/.tools/ignored.env' in leak_paths or leak_paths['src/clean.py']['state'] != 'unknown'):
                raise RuntimeError('Native Gitleaks lower-bound evidence mismatch')
            if leak_cov['inventory']['truncated'] or leak_cov['inventory']['records'] != leak_cov['selected']:
                raise RuntimeError('Gitleaks detailed inventory is incomplete')
            print('Gitleaks: PASS — both positive markers; excluded runtime absent; clean control remains unknown; complete selected-path inventory')
            workflow = runner._run_one(manifest, 'zizmor'); accepted(workflow)
            workflow_cov = workflow['execution']['source_coverage']
            if workflow_cov['submitted_explicit'] != 1 or workflow_cov['actual_analysis_coverage'] != 'not_established':
                raise RuntimeError('Native Zizmor submission evidence mismatch')
            if (workflow_cov['evidence_kind'] != 'native_workflow_completion' or workflow_cov['native_target_reported_count'] != 1):
                raise RuntimeError('Reviewed Zizmor completion log not established; fixed diagnostics=' + json.dumps(workflow_cov['diagnostics'], sort_keys=True))
            print('Zizmor: PASS — configured audit loop completion event attributed to the explicit workflow; full rule coverage not established')
            if args.with_osv:
                osv = runner._run_one(manifest, 'osv'); accepted(osv)
                if osv['execution']['candidate_count'] != 4:
                    raise RuntimeError('OSV requirements variant candidate count mismatch')
                cov = osv['execution']['source_coverage']
                if (cov['state_counts']['native_package_source_reported'] < 2 or cov['native_packages_reported'] < 2
                        or cov['unresolved_package_records'] or cov['package_coverage'] != 'not_measured'):
                    raise RuntimeError('OSV native package inventory did not establish both fixture identities')
                deps = cov['dependency_reconciliation']
                indirect = next(r for r in cov['details'] if r['path'] == 'requirements-ci.txt')
                empty = next(r for r in cov['details'] if r['path'] == 'requirements-empty.txt')
                if (deps['expected_literal_identities'] != 2 or deps['matched_literal_identities'] != 2
                        or indirect['declaration_kinds'].get('include_selected_target') != 1
                        or deps['declaration_kinds'].get('hash_qualified_pin') != 1
                        or empty['dependency_inventory_state'] != 'no_direct_declarations'
                        or empty['expected_literal_identities'] != 0
                        or indirect['expected_literal_identities'] != 0
                        or (indirect['state'] == 'unknown' and indirect['dependency_inventory_state'] != 'include_only')):
                    raise RuntimeError('OSV literal identity / indirect reference reconciliation mismatch')
                print(f"OSV: PASS — 2/2 literal identities including a hash-qualified pin, comment-only manifest classified, indirect manifest state={indirect['state']}; full coverage not established")
            else:
                print('OSV: NOT RUN — requires explicit --with-osv')
            print('Fixture acceptance only; native evidence reconciliation, not full analysis coverage, OS isolation or security clearance.')
            return 0
    except (OSError, ValueError, RuntimeError, AssertionError, KeyboardInterrupt) as exc:
        print(f'Native scope acceptance: FAILED/BLOCKED ({type(exc).__name__}: {exc})', file=sys.stderr)
        return 2

if __name__ == '__main__':
    sys.exit(main())
