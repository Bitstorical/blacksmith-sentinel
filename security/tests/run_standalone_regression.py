"""File purpose: Consolidated standalone-only offline regression orchestration.
Version/date: v0.8.0 / 2026-12-14
Company: Black < Smith Labs
Owner: Habip.D

Run with python3 -B security/tests/run_standalone_regression.py [--json].
No native scanner installation or project selection; no network tests intended.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if __name__ == '__main__':
    sys.path.insert(0, str(ROOT))
    from sentinel.platform_support import require_supported_host
    require_supported_host()
# Explicit reviewed modules. Never discover tests in an assessed project.
GROUPS = (
    'security/tests/test_generic_discovery.py',
    'security/tests/test_native_rule_validation.py',
    'security/tests/test_offline_ai_generalization.py',
    'security/tests/test_release_cache.py',
    'security/tests/test_rule_inventory.py',
    'security/tests/test_scan_targets.py',
    'security/tests/test_scanner_applicability.py',
    'security/tests/test_scanner_execution.py',
    'security/tests/test_scanner_registry_integration.py',
    'security/tests/test_scanner_runtime.py',
    'security/tests/test_scope_boundaries.py',
    'security/tests/test_scope_completion.py',
    'security/tests/test_sec33_gitleaks_provenance.py',
    'security/tests/test_sec36_bootstrap.py',
    'security/tests/test_security_activation.py',
    'security/tests/test_security_configuration.py',
    'security/tests/test_security_consolidation.py',
    'security/tests/test_security_report.py',
    'security/tests/test_security_runner.py',
    'security/tests/test_security_semgrep_partial.py',
    'security/tests/test_semgrep_lock.py',
    'security/tests/test_semgrep_managed_resolution.py',
    'security/tests/test_semgrep_remediation.py',
    'security/tests/test_sentinel_launcher.py',
    'security/tests/test_sentinel_offline_lifecycle.py',
    'security/tests/test_standalone_scope.py',
    'sentinel/tests/test_internal_lifecycle.py',
    'sentinel/tests/test_package_integrity.py',
    'sentinel/tests/test_progress.py',
    'sentinel/tests/test_release_updates.py',
    'sentinel/tests/test_scan_profiles.py',
    'sentinel/tests/test_semgrep_partial.py',
    'sentinel/tests/test_sentinel.py',
    'sentinel/tests/test_standalone_paths.py',
    'security/tests/test_functional_parity.py',
    'security/tests/test_source_coverage.py',
    'security/tests/test_rule_compatibility.py',
    'security/tests/test_detection_benchmark.py',
    'security/tests/test_kp_candidate.py',
    'security/tests/test_kp_performance.py',
    'security/tests/test_kp_comparative_performance.py',
    'security/tests/test_kp_production.py',
    'sentinel/tests/test_platform_support.py',
    'sentinel/tests/test_assessment.py',
)


def snapshot(source: Path, dest: Path) -> None:
    """Copy the trusted distribution, excluding local settings and evidence."""
    dest.mkdir()
    excluded = shutil.ignore_patterns('__pycache__', '*.pyc', '.tools', 'reports', '.sentinel', '.venv*',
                                      '.env*', '*candidate*', '*wheelhouse*', '*.log', '.git', 'sentinel.json')
    def ignore(directory, names):
        skipped = set(excluded(directory, names))
        # Only the reviewed KP source files and benchmark pack are distribution
        # inputs. Other candidate runtime artifacts remain excluded.
        trusted = {'security/tests/run_kp_candidate.py', 'security/tests/test_kp_candidate.py',
                   'security/tests/benchmark/kp-candidate'}
        skipped.difference_update(name for name in names if (Path(directory)/name).relative_to(source).as_posix() in trusted)
        skipped.update(name for name in names if (Path(directory) / name).is_symlink())
        return skipped
    for name in ('sentinel', 'security', '.github'):
        src = source / name
        if not src.is_dir() or src.is_symlink():
            raise ValueError('Missing trusted distribution directory: ' + name)
        shutil.copytree(src, dest / name, ignore=ignore)
    def copy_required_file(name: str) -> None:
        src = source / name
        # Only explicitly reviewed file paths are copied. Reject symlinked
        # directory ancestors as well as symlinked files.
        if (src.is_symlink() or not src.is_file() or
                any(parent.is_symlink() for parent in src.parents if parent != source and source in parent.parents)):
            raise ValueError('Missing trusted distribution file: ' + name)
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)

    for name in ('sentinel.sh', 'Makefile', 'Makefile.sentinel', 'sentinel.example.json',
                 'README.md', 'LICENSE.md', 'NOTICE.md', 'THIRD_PARTY_NOTICES.md',
                 'CLA.md', 'COMMERCIAL_LICENSING.md', 'CONTRIBUTING.md', 'SECURITY.md', 'TRADEMARK.md',
                 'CHANGELOG.md'):
        copy_required_file(name)

    # v0.8.0 public documentation is located in docs/. Keep the reviewed
    # files in their canonical paths, without root-level duplicates.
    for name in ('ARCHITECTURE.md', 'CI_INTEGRATION.md', 'ENGINEERING_GUIDE.md',
                 'RELEASE_EVIDENCE.md', 'RELEASE_NOTES.md', 'ROADMAP.md',
                 'RULES.md', 'VALIDATION.md'):
        copy_required_file('docs/' + name)

    # The owner may retain a separate release checklist; the acceptance
    # requirements also live in VALIDATION.md. No additional mandatory gate.
    checklist = source / 'docs' / 'RELEASE_DOD.md'
    if checklist.exists() or checklist.is_symlink():
        copy_required_file('docs/RELEASE_DOD.md')


def execute_group(root: Path, group: str, env: dict, timeout: int) -> dict:
    path = Path(group)
    start = time.monotonic()
    if not (root / path).is_file():
        return {'group': group, 'state': 'missing', 'tests': 0, 'skipped': 0, 'passed': 0, 'seconds': 0}
    command = [sys.executable, '-B', '-m', 'unittest', 'discover', '-s', str(path.parent), '-p', path.name, '-v']
    process = subprocess.Popen(command, cwd=root, env=env, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, start_new_session=True)
    state = 'failed'
    try:
        out, _ = process.communicate(timeout=timeout)
        state = 'passed' if process.returncode == 0 else 'failed'
    except (subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        out, _ = process.communicate()
        if isinstance(exc, KeyboardInterrupt):
            raise
        state = 'timeout'
    match = re.search(r'^Ran (\d+) tests? in ', out, re.M)
    skipped = re.search(r'^OK \(skipped=(\d+)\)', out, re.M)
    count = int(match[1]) if match else 0
    skip_count = int(skipped[1]) if skipped else 0
    if (match and not count) or (state == 'passed' and (not count or not re.search(r'^OK(?: \(skipped=\d+\))?$', out, re.M))):
        state = 'invalid_result'
    if state == 'passed' and skip_count:
        state = 'partial'
    return {'group': group, 'state': state, 'tests': count, 'skipped': skip_count,
            'passed': count - skip_count if state in ('passed', 'partial') else 0,
            'seconds': round(time.monotonic() - start, 3),
            **({'diagnostic': '\n'.join(out.splitlines()[-20:])} if state not in ('passed', 'partial') else {})}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--json', action='store_true', help='Emit only machine-readable aggregate')
    parser.add_argument('--group-timeout', type=int, default=180, choices=range(10, 601), metavar='SECONDS')
    parser.add_argument('--group', choices=GROUPS, action='append', help='Run only explicitly selected reviewed groups (not full-suite acceptance)')
    args = parser.parse_args()
    selected = tuple(dict.fromkeys(args.group)) if args.group else GROUPS
    start = time.monotonic()
    rows = []
    with tempfile.TemporaryDirectory(prefix='sentinel-regression-') as temp:
        base = Path(temp)
        root = base / 'installation'
        snapshot(ROOT, root)
        home = base / 'home'; home.mkdir()
        tmp = base / 'tmp'; tmp.mkdir()
        # Avoid inherited provider credentials, CI tools and Python/pip config.
        # This is fixture isolation, not OS network/filesystem sandboxing.
        env = {'PATH': os.environ.get('PATH', os.defpath), 'HOME': str(home), 'TMPDIR': str(tmp),
               'LANG': 'C.UTF-8', 'PYTHONPATH': os.pathsep.join((str(root), str(root/'security/scripts'))),
               'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONNOUSERSITE': '1', 'PIP_CONFIG_FILE': os.devnull,
               'PIP_NO_INDEX': '1', 'NO_COLOR': '1'}
        for group in selected:
            row = execute_group(root, group, env, args.group_timeout)
            rows.append(row)
            if args.json:
                print(f"{row['state'].upper()}: {group} ({row['seconds']:.2f}s)", file=sys.stderr, flush=True)
            else:
                print(f"{row['state'].upper():14} {group}: {row['passed']}/{row['tests']} ({row['seconds']:.2f}s)", flush=True)
                if row.get('diagnostic'):
                    print(row['diagnostic'], flush=True)
    complete = all(row['state'] == 'passed' for row in rows)
    result = {'schema': 'sentinel-standalone-regression-v1', 'state': 'passed' if complete else 'incomplete',
              'scope': 'full' if selected == GROUPS else 'selected', 'groups': len(rows), 'groups_passed': sum(r['state'] == 'passed' for r in rows),
              'tests_passed': sum(r['passed'] for r in rows), 'tests_recorded': sum(r['tests'] for r in rows),
              'tests_skipped': sum(r['skipped'] for r in rows), 'elapsed_seconds': round(time.monotonic()-start, 3),
              'native_scanner_acceptance': 'not_run', 'actual_source_coverage': 'not_measured', 'results': rows}
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"{result['state'].upper()} ({result['scope']}): {result['tests_passed']}/{result['tests_recorded']} tests, "
              f"{result['groups_passed']}/{result['groups']} groups; {result['tests_skipped']} skipped; "
              f"{result['elapsed_seconds']:.2f}s. Native scanners not run.")
    return 0 if complete else 2


if __name__ == '__main__':
    raise SystemExit(main())
