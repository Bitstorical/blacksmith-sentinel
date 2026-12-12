# SENT-STD.3.3A — Native Rule Validation & Test Integration

File purpose: Implementation handover and acceptance. Version/date: SENT-STD.3.3A / 2026-12-12. Company: Blacksmith Labs. Owner: Habip.D.

## Problem and correction

The reported Semgrep 1.189.0 `IndexError` occurs in native test-path pairing before rule matching. Rather than rely on that code path, Sentinel now runs native scan on the three existing annotated fixtures and performs strict matching by original rule ID, file and starting line. Existing configuration, fixtures, scanner manifest, approval, runtime and dependency locks remain unchanged. No new scanners or LLM integration.

## Usage

```sh
./sentinel.sh rules validate
./sentinel.sh rules validate --json
```

Exit 0 requires all three files scanned, all 26 expected positives observed, all 19 negative controls clear, no additional unexpected rule/line matches, all 17 rule/language pairs (13 IDs), no skipped files or analysis errors, and zero native exit status. Every other state exits 2. The approved version is verified before execution and rechecked afterward. The validator uses the existing lock, bounded runner and exact local snapshot. The isolated working directory is not a sandbox. Only normalized fixture evidence is saved in `security/reports/sentinel/native-rule-validation.json` and the evidence records scanner version and config/fixture/manifest/lock digests. Re-run after changing any input. The shipped inventory remains pending, not an assertion of local test state.

## Validation

232 focused tests passed: 18 new tests and 214 prior regression tests, 21 groups. The existing runner's optional isolated cwd/environment was exercised with a real Python child. The native scanner responses in tests are synthetic. The actual launcher correctly returned BLOCKED/2 with no ready approved Semgrep on this Linux host. No official native scanner was installed or run. This delivery therefore implements the acceptance mechanism but does not establish native rule matching success. Native macOS acceptance must pass before marking the rule gate complete. If the native result fails, use normalized missed/unexpected locations and native error counts/types to correct the rule or fixture deliberately, rather than weakening assertions.

## Remaining scope

SENT-STD.3.4 scanner applicability and coverage detection; 3.5 scope boundaries; 3.6 offline AI generalization; 3.7 extensible adapters; 3.8 parity; 3.9 native file coverage; 3.10 detection benchmark. No actual source coverage or wider security clearance is implied. The product remains v0.7.1 until standalone acceptance.
