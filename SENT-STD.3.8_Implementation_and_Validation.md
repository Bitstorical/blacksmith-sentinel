# BLACKSMITH SENTINEL — SENT-STD.3.8

**Functional parity, integration and regression validation**  
Purpose: implementation and verification handover | Date: 2026-12-12 | Version: v0.7.1 (unchanged) | Company: Black < Smith Labs | Owner: Habip.D

## Disposition

Implementation complete for the verification tooling and test fixture corrections. 389 distinct Sentinel-specific test cases passed in separate groups after correction. The complete consolidated harness did not finish within the development execution limit; its selected 22-case smoke passed. Final target-host full-harness and detailed native snapshot parity remain open. No actual scanner or source coverage clearance is asserted.

## Parity audit against SENT-STD.1

| Contract | Evidence / disposition |
|---|---|
| Standalone launcher, help, individual scanners, quick/full, Make automation | Existing launcher, CLI, profile and registry tests pass; native operator run reported successful primary checks. |
| Status, doctor, verify, release review, install, retry, repair, rollback, Semgrep lock and lab | Existing mocked and synthetic lifecycle tests pass, including formerly omitted groups. Real clean installation and platform matrix remain release gates. |
| Scope, Git history, scanner-specific exclusions and fail-closed behavior | Existing scope, runner, cancellation, provenance and configuration groups pass. Native history is not re-executed for this milestone. |
| Offline AI | Reference controls and report contract tests pass; target AI boundaries remain unverified. |
| Project independence and target switching | New real launcher test exercises same-named projects, registration, active selection, one-off target override and independent report/history ownership. Target files unchanged. |
| Report generation, viewing, export, legacy evidence, freshness and redaction | Existing report/engine tests pass; detailed native snapshot comparator added. Broader transactional reporting and project policy hardening remain STD.5. |
| Performance | Harness records group wall times; earlier operator quick-run durations are observations only. No CPU/RAM or comparable native performance benchmark established. |
| Full distribution confidentiality and clean-platform acceptance | Separate STD.6/7 release gates. Original audit is a reconstructed baseline; no claim of byte-for-byte parity against unavailable private source or original history. |

## Corrections and new verification tools

- Two legacy lifecycle test fixtures previously copied only three scripts. The registry and sibling adapters now form required runtime dependencies. Copy the complete Sentinel package and required Python scripts into the disposable fixture, rather than relying on inherited source paths. Runtime source unchanged.
- `security/tests/run_standalone_regression.py`: explicit reviewed inventory of 35 groups, separate processes, isolated installation snapshot, per-group timeout and diagnostics, JSON aggregate. No target application test suite, scanner installation outside disposable synthetic fixtures, or external service use intended. It is not an OS sandbox. Selected runs clearly labelled. A missing/skipped/empty/failed group cannot constitute complete acceptance.
- `security/tests/compare_assessments.py`: read-only comparison of two archived quick runs of the same target/profile. Verifies timestamp correspondence, current per-check evidence, version, fingerprint, and execution signature before comparing finding-ID sets. Different OSV results may be advisory drift. Changed inputs are inconclusive. No raw findings exported.
- `security/tests/test_functional_parity.py`: eleven new cases, including actual cross-project launcher operation and comparison/harness edge cases.

## Validation evidence

Initial full inventory executed per test file: 378 cases, 2 lifecycle fixture errors, 376 passed. Corrected lifecycle group: 8/8; corrected related offline lifecycle: 1/1. All remaining 32 original groups passed initially. New selected harness smoke: 22/22 (11 new + 11 existing registry tests). Distinct final count: **389 / 389** across **35** groups, not a single full-harness invocation. Initial empty-group test exposed a different interpreter zero-test exit; corrected and final selected smoke passed. Full consolidated attempt exceeded execution time; no completed full aggregate exists. No native scanner acceptance rerun in development. Prior 3.7 host acceptance is operator-reported. The actual latest native JSON summary pair is not available to this development run.

## Local acceptance

```sh
python3 -B security/tests/run_standalone_regression.py --json > standalone-regression.json
python3 -B security/tests/compare_assessments.py /path/to/before-quick-history /path/to/after-quick-history
```

Use saved quick-run history directories, not `latest` after another mode overwrites the run-status. Verify full scope, 35/35 groups, no skips, and expected 389 cases for this source. Review any differing fingerprints/versions or advisory drift. Do not force a match. No real scanner reinstallation or version change is needed. Repeat native quick scan only if a suitable snapshot is unavailable. Actual coverage and detection effectiveness remain mandatory STD.3.9/3.10 gates. No license, rule, scanner, approval or dependency-lock changes were made.
