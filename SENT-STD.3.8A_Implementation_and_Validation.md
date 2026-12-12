# BLACKSMITH SENTINEL — SENT-STD.3.8A

**Cross-platform regression fixture correction** | 2026-12-12 | v0.7.1 unchanged | Black < Smith Labs | Owner: Habip.D

## Acceptance disposition

Operator-reported native snapshot parity passed for all four scanners: 31 source, 133 secret, 20 dependency and zero workflow findings, all 184 finding identities unchanged. Versions, fingerprints, current evidence and execution signatures matched. Actual source coverage remains unmeasured. The target-host consolidated test harness accepted 337/389 cases across 33/35 groups; 52 cases were in two failed groups (15 failures and one error).

## Changes

1. `security/tests/test_scanner_execution.py`: replace fixed synthetic 550/450-byte budgets with the actual command overhead plus the largest target cost. Calculate using the real redirected command, including configuration and temporary output paths. Assert that a single target fits and two do not, invoke the existing real planner with the synthetic budget, and assert the returned batches remain within it. Applies to Semgrep and OSV fixture paths. Production argument limits and standalone fail-closed behavior unchanged.
2. `security/tests/test_semgrep_managed_resolution.py`: resolve the temporary root and explicitly supply an alias for the CI runtime root. Check canonical expected paths for Semgrep and native scanner resolution, retaining exact path and integrity assertions. No relaxation of runtime path verification.

## Validation

- Unmodified batch fixture under long temporary path: reproduced 13 failures and one error.
- Corrected direct tests: 31/31 batch cases and 21/21 managed-resolution cases.
- Corrected isolated long-path harness: 52/52, 2/2 groups, zero skips. Explicit filesystem aliases exercise canonicalization on the development host.
- Full development-host harness attempted again but exceeded execution time; no completed aggregate claimed. Native scanners not run.
- No production source, version, scanner approval, rule, lock, dependency or license changes. Test inventory remains 389.

## Final operator acceptance

Apply the delta on top of STD.3.8. Run `python3 -B security/tests/run_standalone_regression.py` and require 389/389 cases, 35/35 groups, zero skips. Existing native parity is accepted; no rescan needed for these test-only corrections. Actual macOS full rerun remains required before milestone closure.
