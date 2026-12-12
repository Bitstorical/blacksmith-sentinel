# SENT-STD.3.4 — Scanner Applicability & Coverage Detection

File purpose: Implementation and validation handover. Version/date: SENT-STD.3.4 / 2026-12-12. Company: Blacksmith Labs. Owner: Habip.D.

## Delivered scope

Reuses the cumulative SENT-STD.3.3A workspace, existing project inventory, rule catalog, scanner registry and execution/reporting flow. No new scanner or rule pack. A current classification is separate from execution and from actual scanned-file evidence. Discovery remains read-only and does not probe installed scanners. Recognized inputs outside the existing adapter (including potential companion manifests and nested workflows) are limitations, not proof of missed vulnerabilities. Working-tree blockers preserve fail-closed behavior; history remains independent and requires a verified explicitly selected root.

- `security/scripts/standalone_scope.py`: canonical scope-aware classification, required/optional roles, relevant unselected inputs and Git state.
- `security/scripts/security_runner.py`: distinguish unsupported input from genuine absence, safe configuration diagnosis, record applicability and reject incomplete selected execution while preserving findings.
- `security/scripts/security_report.py`: recompute applicability, exclude genuinely absent checks from primary required set, invalidate stale not-applicable states, disclose check-level versus actual source coverage and incomplete required checks.
- `sentinel/cli.py`: applicability in existing discovery and pre-scan preview, no new menu, explicit no-input messaging.
- `sentinel/services/engine.py`: retain partial and no-input result semantics in console/history.
- `security/tests/test_scanner_applicability.py`: 18 focused tests.
- README, architecture, changelog, roadmap and validation documentation updated.

## Evidence and limits

250 tests passed across 22 isolated groups (18 new, 232 existing). Native rule fixture acceptance was previously reported by the operator for Semgrep 1.189.0; native scanners were not executed here. Real launcher discovery and a no-input Zizmor request passed their expected behavior. Test log is supplied. Local scanner configuration, approvals, binaries and actual project are not accessible. No complete-suite or native file coverage claim. Source coverage remains not measured and check completeness does not certify security. Existing limits on source extensions, manifest selection, workflow selection, symlinks, nested repositories and scanner output remain. Actual file-level coverage and broader detection benchmark remain mandatory.

## Local acceptance

1. Apply the delta from the repository root. Use menu 13 or `./sentinel.sh targets discover --target /absolute/path/to/project --json`. Verify source-language, manifest and workflow applicability against the selected scope. Inspect any unselected paths privately.
2. Run `./sentinel.sh verify` to confirm existing scanner readiness. Repeat the normal quick assessment: `./sentinel.sh scan quick --target /absolute/path/to/project --yes`. No automatic installs or rule changes.
3. Inspect the generated `security-summary.md` and `security-summary.json` for required incomplete checks, current applicability and `actual_source_coverage: not_measured`. If there are no root workflow candidates and no known nested workflows, Zizmor should be not applicable rather than required. Unsupported or unknown inputs must keep check completeness incomplete. History/offline fixtures are optional and separate from primary check completion. Do not expect zero findings or measured file coverage.
4. A selected no-input scanner returns exit 2/not_applicable and executes no native scanner. Limited/unknown selected inputs can also return exit 2 while valid findings remain. For an isolated temporary fixture, adding a root workflow after a prior no-input result must require a new Zizmor assessment.

Next: SENT-STD.3.5 — Scan scope, exclusions and security boundaries. Remaining phases in ROADMAP.md. Application version remains v0.7.1 until standalone release acceptance.
