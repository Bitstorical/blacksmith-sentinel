# SENT-STD.3.9 — Native Source Coverage Evidence

Black < Smith Labs | 2026-12-12 | v0.7.1 retained

## Decision and scope

Implement the native evidence contract using the accepted 3.8A source baseline. Do not confuse successful invocation, target enumeration or a finding-free report with full analysis. No new scanner, provider, install, approval, version, dependency or rule change. No project source execution. Full actual coverage remains a release blocker, not a completed claim.

## Native capability audit

| Scanner | Evidence channel | Interpretation / limitation |
| --- | --- | --- |
| Semgrep 1.189.0 | `paths.scanned`, verbose `paths.skipped`, validated analysis warnings and findings | Native target metadata, not every applicable rule executed. Pinned upstream output code itself notes possible targeting overstatement when rules are skipped. |
| Gitleaks 8.30.1 | JSON finding locations within canonical directory scope | Lower bound only. No per-file full analysis inventory established in the reviewed JSON report contract. |
| OSV 2.7.1 | `--all-packages` JSON, source groups and package identities | Reported extraction/result inventory. Overrides may exclude packages. Unknown expected denominator, package coverage and advisory-query completeness. |
| Zizmor 1.32.0 | Explicit workflow argv, local JSON finding locations | Lower bound only; no clean-workflow analysis attestation established in the current JSON contract. |

Reviewed sources: https://github.com/semgrep/semgrep/blob/v1.189.0/cli/src/semgrep/output.py ; https://github.com/google/osv-scanner/blob/v2.7.1/docs/usage.md ; https://github.com/gitleaks/gitleaks ; https://docs.zizmor.sh/usage/ . The last two are public format references; no native executable verification on the development host. No upstream code is copied into this implementation.

## Implementation

- Reuse canonical selected inventory, reviewed registry, batch planner, validation and atomic publication. Snapshot discovered regular file count and excluded entry/subtree count; the difference between discovered and selected includes unrelated input types and is not a coverage gap count. Discovery JSON retains detailed selection/exclusion provenance.
- Reconcile explicit batch membership, directory-scope selection, native target/skip records, package sources and local finding locations. Reject out-of-batch positive evidence, duplicate submission or incomplete reconciliation. Unattributed skip records are counted, not assigned to unauthorized paths. A file with a warning or conflicting skip/positive evidence is partial. Unknown skip reason is generalized. All selected states partition the denominator, not the total project inventory.
- Normalize only approved fields, bound per-path details, preserve exact aggregate counts even if details are truncated. Do not retain raw diagnostics, native source snippets or secret values. OSV normalized results may now contain non-vulnerable package identities; reports remain private. The 8 MB aggregate native-output guard still applies and can cause a larger scan to fail closed rather than truncate.
- Publish only when every accepted batch reconciles and existing pre/post fingerprint verification succeeds. Current summary requires usable state, current fingerprint and retained report digest; historical/failed evidence is not current. Coverage resides in the existing private status ledger, which is not authenticated against malicious local edits.
- Preserve finding identities and scanner process states. Known skips, partial analysis, missing Semgrep targeting metadata, skipped rules and missing OSV source results or unresolved package records make the check-level gate incomplete. The absence of Gitleaks or Zizmor findings is not proof of analysis. No fabricated percentage. Overall `actual_analysis_coverage` remains `not_established`.
- Update native harness: original 37 Semgrep positive controls plus a clean target; compare single/multi-batch path evidence, confirm Gitleaks marker controls, run a workflow fixture, and optionally verify two OSV requirements source/package identities. The native harness uses existing approval guards, disposable projects and private reports; no OS sandbox claim.

## Validation

Expected inventory 402 tests / 36 groups: 389 baseline plus 11 new coverage-contract tests and two runner integration tests. Completed distinct isolated groups: 302 + 80 + 12 = 394 tests / 35 groups. The 15-second functional-parity group limit caused an initial timeout; retry passed all 11. The internal lifecycle group (8 tests) was interrupted by the development tool execution limit; no passing result for this group is claimed. Native fixture probe blocked at approved Semgrep runtime. No native source-coverage result or post-change native finding parity is established yet.

## Local acceptance

1. `./sentinel.sh verify` and `./sentinel.sh rules validate`.
2. `python3 -B security/tests/run_standalone_regression.py` — expect 402/402, 36/36, zero skipped.
3. `python3 -B security/tests/native_scope_acceptance.py --yes --with-osv` — optional OSV queries only with explicit flag.
4. `./sentinel.sh scan quick --target /path/to/project --yes` — verify four native executions, examine `run-status.json` and `security-summary.md`; coverage may be incomplete. Compare actual archived findings against the previous accepted baseline, accounting for upstream advisory drift and output-mode differences.

## Release gate

Native target/package evidence is not full analysis coverage. Further reviewed native analysis traces, controlled scanner instrumentation, or an explicitly approved change to the release acceptance criteria is needed to close the exhaustive actual-coverage gate. Gitleaks and Zizmor clean-input coverage and OSV package lookup completeness remain particularly important unknowns. Detection effectiveness (3.10) is separate. Do not infer closure or security certification from this delta.
