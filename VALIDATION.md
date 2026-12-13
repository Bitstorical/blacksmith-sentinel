# Standalone baseline — validation and release status

## SENT-KP.8 — Internal beta v0.8.0-beta.1

Current release evidence supersedes older milestone status for the internal beta; historical entries below are unchanged. See [RELEASE_EVIDENCE.md](RELEASE_EVIDENCE.md) and [aggregate JSON](release/evidence-summary.json). Native candidate and production qualification, paired resource measurements, operator local exit-code checks, real-project smoke with limitations and UX acceptance are recorded there. The final regression pass is owner-reported; the last uploaded report had 43/44 groups and one outdated workflow assertion. Do not claim independently verified 561/561 or hosted CI. The clean source archive does not carry operator-approved runtime state. Publication, clean native host qualification and public policies remain pending.

## SENT-UX.1 — Terminal UX acceptance

67/67 focused tests across six complete groups, 0 skipped, 9.28 s; plus 2/2 scanner lifecycle menu tests and 2/2 registry menu tests individually, 71 distinct passes. Ten new UX tests; expected consolidated inventory 479/39. Linux pseudo-terminal smoke opened and returned from six submenus and exited 0 without requesting scans. The broader standalone path group had six failures and one error on the reconstructed baseline and on the UX copy (same group outcome); no path adapter is replaced by this delta. Actual macOS/Windows/WSL2 acceptance and full owner regression are pending. See SENT-UX.1_Implementation_and_Validation.md.


## SENT-REL.1 — Release closure evidence

Owner confirmed previous 467-test regression. New focused offline evidence: 38/38 in four groups, 6.89 s on the final documented snapshot, zero skipped; report failures and cancellation cannot yield CLI success. Expected full inventory 469/39. Native CI, clean release install, exact approved runtime, platform scope and owner policy approval remain pending. Reconstructed baseline uses historical manifest/locks; no local approvals were copied or changed. See RELEASE_DOD.md and CI_INTEGRATION.md.


File purpose: Delivery and test boundary. Version/date: 2026-12-12. Company: BLACK< SMITH Labs. Owner: Habip.D.

## Delivery

This is a complete cumulative source distribution, reconstructed from the existing v0.7.1 source and SENT-STD.2 overlay. It includes the initial generic scope adapter, project configuration and report isolation required for a usable standalone development baseline. The shell launcher is executable. Existing scanner management and report engines are reused; no new scanner or external LLM integration is activated. Generic rules and offline threat fixtures are retained. Proprietary application-bound rules, fixtures and source-contract tests are not distributed; application enforcement cannot be claimed without its own evidence.

## Confirmed checks

- 198 tests in 20 focused offline regression groups passed after correction of a report-path compatibility regression. These cover CLI, path separation, scanner registry, target profiles, readiness, mocked scanner execution, output parsing/redaction, report consolidation, release metadata/update behavior, cache, experimental remediation logic and launcher behavior.
- Six new generic scope tests cover input discovery, installation exclusion, escaping symlinks, nested checkouts, fingerprint isolation, dynamic Gitleaks configuration and project registration.
- Smoke checks confirmed launcher/version/provider listing, project selection, offline fixture inventory, and report generation when scanners are unavailable. Missing/unapproved scanners correctly prevent a successful quick assessment.
- The distribution excludes installed tools, local configuration, reports, credentials, caches, virtual environments and Git history. Private-project identifier patterns were checked in source and documentation.

## Open validation and release limitations

- No native third-party scanner was installed or executed during this validation. Fresh-clone native install and actual CLI/output/exclusion acceptance must be run on each supported platform. The approved Semgrep lock in the snapshot is macOS ARM64/Python 3.12; do not weaken platform approval to get around missing locks.
- The longer installation/bootstrap and offline lifecycle test groups were not rerun for this package. The 198 tests are selected groups, not the complete suite.
- Generic discovery is deliberately bounded; rule-language coverage and dependency formats are limited. A native Gitleaks exclusion check, Zizmor network/config behavior check and representative mixed-language repository tests remain required. This application is not a sandbox for hostile repositories.
- Report history snapshots record attempts; latest is the current ledger (including failures). Full transactional history/recovery, large-project performance and broader standalone integration acceptance remain follow-up work.
- A clean private development repository can be initialized from this source package. Before public release, independently review confidentiality, third-party licenses, the selected project license, and complete native acceptance. Do not label this package the finished v0.8.0 release.

## SENT-STD.2.1 / SENT-LIC.1 — 2026-12-12

- Confirmed 236 offline/synthetic regression tests passed in the final implementation: 227 tests in 23 focused groups; six management tests; one synthetic native lifecycle test; one real-Python/pip synthetic Semgrep lifecycle test; one synthetic hash-locked bootstrap/Make/rollback test. Tests were run as separate unittest groups, not against a live customer project. The synthetic lifecycle tests exercise real local virtual environments and hash-locked fixture wheels; downloads/publisher data are mocked or served from local fixture caches. No official scanner was installed or executed against a real project.
- The runtime tests simulate the reported Python 3.14 application / 3.12 approved-lock mismatch and validate that a different compatible interpreter is selected. They cover missing runtime, wrong platform, lock tampering, runtime-specific status, temporary resolver venv and fail-before-installation behavior. The actual test host was Linux AMD64 / Python 3.13.5; native macOS ARM64 Python 3.14 + 3.12 acceptance and platform-specific official wheel resolution remain pending.
- The application version remains v0.7.1 (standalone development baseline toward v0.8.0). No approved tool manifests, dependency locks, scanner pins or existing local data are included in this delta. Python installation remains an explicit user action; Sentinel discovers and uses the installed compatible runtime. Native scanners remain independent.
- Source-available license documentation is now prepared: the official PolyForm Noncommercial 1.0.0 terms, separate commercial agreements, required notice, contributor draft and third-party/brand policies. Copyright ownership, rights to distribute local rules and fixtures, exact release/transitive licenses, approved CLA and a private commercial contact workflow must be reviewed before public publication. No external sponsorship account, commercial fee, registration server or telemetry has been activated.
- The earlier baseline's incomplete verification statements are historical; this section records the newer test results. See ROADMAP.md for remaining release gates.

## SENT-STD.3.1 — 2026-12-12

- Baseline: complete standalone ZIP plus SENT-STD.2.1/SENT-LIC.1 delta, not the live GitHub checkout or locally updated scanner state.
- 137 distinct tests in 13 selected unittest groups passed (9 generic discovery tests plus 128 existing tests). The initial 8-test discovery run and the final 9-test discovery run overlap; counted once. Groups: generic discovery, standalone scope, scan targets, runner, configuration, report, Semgrep partial parsing, Gitleaks provenance, CLI profiles, standalone paths, Sentinel CLI, launcher and scanner runtime.
- Real launcher smoke: temporary non-Git backend containing two nested Python files, a requirements manifest, a root workflow, and a >10 MB unrelated asset. Both text and JSON discovery completed; the two Python files were selected, and execution coverage was explicitly not measured. This smoke did not execute a scanner.
- Regression reproduces the candidate/fingerprint mismatch with a large unrelated asset, confirms exact candidate/argument equality, detects source and ignore-policy changes, retains the oversized source fail-closed policy, and validates profile scope, mixed-language inventory, nested manifests, non-Git/root Git behavior, exclusions, symlink/nested checkout blockers, nonregular files, bounded discovery and read-only CLI/menu use.
- Native scanner execution, actual backend source counts, OSV parsing of newly discovered manifest types, Semgrep native skip/ignore reconciliation, large argument-vector handling and security detection benchmarks were not validated. No installed native scanner was used. Nested repositories and symlinks are still blockers. The existing report coverage flag is not a per-file coverage measurement; SENT-STD.3.9/3.10 remain mandatory.
- No manifest, approved scanner lock, scanner rule, licensing or local project configuration changes. The v0.7.1 development version remains unchanged. Old Semgrep fingerprints must be refreshed by rerunning Semgrep.


## SENT-STD.3.2 — 2026-12-12

- Source baseline: cumulative standalone workspace after SENT-STD.3.1. No access to the user's locally updated scanner binaries or project source. The delta changes the reviewed runner, adds an execution-contract module and targeted tests, and updates documentation. No scanner rule, pin, approval, lock, launcher, local configuration or license files changed.
- Final focused unittest run: **206 distinct tests passed across 19 groups** (21 new tests and 185 existing). Groups: generic discovery, standalone scope, scan targets, security runner, configuration, report, Semgrep partial parsing, Gitleaks provenance, security activation, consolidation, scanner runtime, launcher, managed Semgrep resolution, execution contracts, scan profiles, standalone paths, Sentinel CLI, Sentinel partial-state and progress tests. All groups exited 0; this is not a complete-suite claim. Test log supplied alongside delta.
- New checks exercise exact 10,000-path multibyte batching, environment budget, lockfile argument preservation, unsplittable whole-context execution, literal subprocess arguments, real child timeout, trusted registry parity, scoped partial warning paths, integrity gate, all-batch merge/redaction, OSV findings exit, late missing/malformed output, timeout, cumulative output limit, source mutations and pre-execution inventory changes, malformed finding entries and non-success exit when provenance is missing.
- Scanner responses in batch integration tests are synthetic. Real Python child processes verify shell-free argument handling and timeout, not native security detection. Native Semgrep/OSV batch equivalence, native Zizmor/Gitleaks scope behavior, actual target execution coverage, cross-platform argument limits, and live scanner performance remain unverified. The existing 8 MiB cumulative raw JSON limit, existing timeout, fail-closed discovery restrictions and rule coverage remain constraints. A project can change during scanning; pre/post fingerprints and a refreshed candidate list are not a transactional filesystem snapshot or sandbox. No claim of exhaustive source analysis is made. SENT-STD.3.9/3.10 remain mandatory release blockers.

## SENT-STD.3.3 — 2026-12-12

- Baseline: cumulative SENT-STD.3.2 workspace. Exact 13 existing Semgrep rule IDs retained (nine Python, four shared JS/TS); six rule categories refined. Gitleaks configuration and baseline, runner, scanner versions, locks, scope, licensing and existing application version unchanged. No new runtime Python dependency.
- **214 tests passed across 20 selected unittest groups**: eight new rule inventory tests and 206 existing tests. New tests verify configuration digests/IDs, actual TOML and optional developer PyYAML structure, fixture annotations, missing/stale/malformed and symlinked catalog inputs, read-only CLI and discovery integration. The available PyYAML parser test passed; this is not Semgrep native pattern validation. Existing groups cover discovery, scope, runner, report, partial parsing, activation, scanner runtime and execution, launcher and CLI. Test log provided.
- An initial isolated Gitleaks provenance test invocation failed to import `scanner_execution` when the scanner scripts directory was not on `sys.path`; reproduced unchanged in SENT-STD.3.2. The final selected test run explicitly used `PYTHONPATH="$PWD/security/scripts:$PWD"` and passed. No production import changes were made in this milestone.
- Semgrep executable was absent in the test environment and a package index lookup did not provide a candidate. No official scanner was installed or native fixture executed. Native matching/negative-control validation of the changed patterns remains pending. Do not claim improved detection rates, full backend coverage, or a general code-quality rule library. The local fixture suite and native acceptance command are provided in `security/docs/SENT-STD.3.3-rule-coverage.md`. Original local rule rights remain pending owner review. SENT-STD.3.9 and SENT-STD.3.10 remain mandatory release blockers.

## SENT-STD.3.3A — 2026-12-12

- Reconstructed the available SENT-STD.3.3 baseline from the existing cumulative working tree. No live repository or local user scanner state was modified.
- 232 focused tests passed across 21 selected unittest groups: 18 new native-validation contract tests and 214 existing regression tests. Invoked with `PYTHONPATH=.:security/scripts` to preserve the existing import setup. One test exercised the real bounded Python subprocess adapter with isolated cwd/environment; the scanner-result tests use synthetic native-shaped JSON.
- Verified failure for zero detections, missing expected matches, negative and unexpected hits, missing/skipped fixtures, analysis warnings, malformed schema/version, outside-scope paths, incomplete annotations, unready scanner, nonzero exit, timeout/cancellation, modified fixture, busy lock and symlinked evidence. Confirmed successful synthetic reconciliation of 26 expected matches, 19 negative controls, 17 rule/language pairs, 13 unique IDs and three fixtures.
- Real launcher smoke on Linux/Python 3.13.5 without a ready approved scanner: returned exit 2 and BLOCKED, saved local attempt evidence, did not scan/install. No official Semgrep native scanner was executed; actual CLI flag/JSON compatibility, pattern syntax and matching on the approved macOS version remain mandatory native acceptance. The actual rule and fixture contents are unchanged.
- The native fixture suite is not equivalent to a full project scan or detection benchmark. Existing legal/provenance, source coverage and broader benchmark gates remain open.


## SENT-STD.3.4 — 2026-12-12

- Baseline: available cumulative SENT-STD.3.3A source tree. No access to the operator's local project, scanner binaries, live repository or locally updated approvals. Operator reported native fixture acceptance for Semgrep 1.189.0 (26/26 positives, 19/19 negative controls, 17/17 rule/language pairs, no native errors or skips); this is separate from tests executed here.
- Final focused regression: 250 tests across 22 isolated unittest groups, 18 new applicability tests plus 232 existing. All groups passed with `PYTHONPATH="$PWD:$PWD/security/scripts" PYTHONDONTWRITEBYTECODE=1`. No complete-suite or native scanner claim. Test log accompanies delta.
- New tests cover Python backend with no workflow, unsupported/mixed source types and extension variants, manifest-only and companion metadata, nested workflow discovery, stale rule catalog, explicit profile scope, working-tree blockers, independent verified Git-root history, no-input bypass of installer checks, missing managed binary diagnosis, current required-check completion without a workflow, stale not-applicable invalidation, limited successful execution, empty project, configuration error, incomplete exit with findings retained, and read-only discovery integration.
- Real launcher smoke: temporary non-Git Python/requirements project; discovery classified Semgrep, Gitleaks and OSV applicable, Zizmor and history not applicable, offline AI independent; actual execution coverage not measured. Individual Zizmor request returned exit 2/not_applicable, generated a consolidated report, and did not invoke a scanner or install a tool. The primary required checks remained incomplete because no scan evidence existed. No actual native scanner execution was performed in this phase.
- No rule patterns, fixtures, scanner versions, locks, approvals, launcher, licensing, exclusions or local configuration changed. No proof of exhaustive source coverage, native scanner applicability equivalence, broader rule coverage or security approval. Real target-host acceptance, scope hardening, native source reconciliation and benchmark remain pending.

## SENT-STD.3.5 — 2026-12-12

Available focused run log records 273 passing tests across 23 groups, including 23 scope and evidence tests. Synthetic launcher smoke records 13,604 discovered files and 3 blockers before, versus 1,604 and zero blockers after excluding 12,000 runtime files; backend and frontend independently discover 1,203 and 401 files. These are disposable fixtures, not the operator's project. Native scanner traversal and result equivalence have not been demonstrated here. No claim of full project coverage or sandbox isolation. See implementation handover for local acceptance.


## SENT-STD.3.5A.2 — 2026-12-12

- Baseline: available cumulative 3.5A.1 diagnostic workspace. The operator-supplied native diagnostic records `Syntax error`, severity `warn`, code 3 and process exit 0 for a generated JavaScript asset. No private target paths or source copied into the delta.
- Final focused run: **282 tests across 23 groups** (273 from 3.5, two from 3.5A.1, seven new tests). Each group was executed independently with `PYTHONPATH="$PWD:$PWD/security/scripts" PYTHONDONTWRITEBYTECODE=1`. Zero failed groups; this is not a complete-suite claim.
- New tests cover a warning in batch two of a multi-batch run, zero-findings partial state, exact batch membership and invalid metadata, later fatal error with previous evidence preserved, out-of-batch findings rejected, actual runner/ledger/report integration with current fingerprints, and CLI warning presentation. Existing strict native fixture-validation contract and partial-state regression tests passed.
- Initial focused test run revealed an outdated diagnostic ordering assertion and a fixture budget that yielded only two batches; corrected both in the tests and reran. No native scanner is available in this environment. Actual native execution, broader error categories and source coverage are not validated. Generated report exclusion is intentionally deferred to 3.5A.6. No version, configuration, scope policy, scanner locks or rules changed.

## SENT-STD.3.5A completion — 2026-12-12

- **295 focused unittest cases in 24 groups passed**, including the prior 282-case baseline and 13 additional cases. Tests used `PYTHONPATH="$PWD:$PWD/security/scripts" PYTHONDONTWRITEBYTECODE=1`, one test file per process. No complete-suite claim.
- Re-executed launcher discovery smoke on a disposable fixture; generated JavaScript excluded from Semgrep, development requirements selected by OSV, generated JavaScript retained in Gitleaks discovery. No native scans.
- Native acceptance harness `--yes` was invoked in the development environment and correctly blocked before scanner execution at approved runtime verification (exit 2); no verified native executables available. Native equivalence, Gitleaks pruning, new OSV invocation compatibility and actual target assessment must be accepted on the target host.
- Existing tests were updated for intentional requirements selection and preservation of prior standalone report on changed input. An initial report fixture lacked required empty policy documents; fixed and final focused run passed. No private target files, rules, approvals or scanner dependencies changed.

## SENT-STD.3.6 validation — 2026-12-12

- 307 focused tests passed (25 groups; 295 previous + 12 new).
- Real launcher executed against a disposable independent project with 20/20 reference control groups passed, ten application boundaries unverified, exit 2 and successful report generation. No native scanner was required.
- Tests cover no-network reference evaluation (socket/DNS mocks), strict catalog and evidence validation, legacy gap IDs, operational reference failures, bounded JSON, private output, independent fingerprints, isolated child arguments/environment, changed inputs, timeout, exit mismatch, and actual launcher use.
- Initial launcher test used a nested installation target and was rejected by existing scope policy. Corrected to a disposable independent target; final regression passed.
- Operator-reported prior 3.5/3.5A acceptance: approved scanner integrity, 45/45 native rule assertions, Semgrep single/multi-batch equivalence, Gitleaks marker controls, OSV requirements acceptance, all four primary scanners completed without analysis warnings or errors. This closes the defined prior scope, not full file/package coverage.
- The new reference checks do not execute a target application or model, do not establish real AI boundary enforcement, and do not provide OS-level isolation. Native scanners were not rerun here. macOS launcher acceptance remains pending.


## SENT-STD.3.7 validation — 2026-12-12

- 307 established focused regression tests passed, plus 11 new registry/integration tests, 2 package-integrity tests and 4 selected release-update tests (324 completed passing tests total).
- New tests cover exact immutable handler registration, unknown-manifest rejection, distribution mismatch, history and independent-check boundaries, provider artifact source consistency, retained source-selection and native argument behavior, normalized output contract, CLI JSON and direct runner help without `PYTHONPATH`.
- Initial test invocation omitted `security/scripts` from the test import path. The rerun with `PYTHONPATH=.:security/scripts` passed. A subsequent full extra release-update group did not finish within the execution limit; four selected release-review/permission tests passed separately. Full release-update regression is not claimed. Package integrity passed separately.
- Native scope harness invoked with `--yes` and stopped at the approved-runtime guard (`semgrep: configuration_error — approval_or_runtime`) on the development host. No native project assessment, new installation or approval change was performed. Re-run locally before native acceptance.
- Actual file/package coverage and detection effectiveness remain separate release gates. No test proves OS sandbox isolation.


## SENT-STD.3.8 validation — 2026-12-12

- Reviewed the original functional parity audit and current source. All 34 existing test files were executed separately. Initial run: 376 passing cases and two errors in the older incomplete lifecycle fixture. After correcting the isolated installation fixture, all eight lifecycle cases passed. The related offline lifecycle fixture was also updated to copy sibling modules and passed separately. Existing inventory: 378 distinct passing cases.
- Eleven new parity/harness cases passed in a selected isolated harness run; the registry group also passed (22/22 selected). Distinct total: **389 tests across 35 groups**, no skips in the completed final per-group evidence. Do not double-count reruns.
- Initial empty-group assertion exposed the interpreter returning a nonzero status for zero tests; harness corrected to explicitly mark zero-test output invalid.
- Full consolidated harness invocation exceeded the development execution limit and did not produce a completed aggregate. Do not claim a full-harness pass. Selected smoke passed after correction. Local full harness remains pending.
- Previous target-host evidence for 3.7: operator reported 4/4 scanner integrity, 45/45 native assertions, native equivalence/marker checks, all four primary scanners completed, 20/20 offline reference controls and 12/12 release-update regression. Latest detailed quick-run JSON snapshots not supplied; exact native parity not established.
- No new actual scanner installation, approved manifest/lock change, native scan, or external service call was intentionally made for 3.8. Synthetic installer fixtures did run. Actual CPU/RAM and file/package coverage were not measured; source coverage and effectiveness remain separate release gates.


## SENT-STD.3.8A portability correction — 2026-12-12

- Operator-reported full harness on macOS: 337/389 accepted, 33/35 groups, no skips. Batch group had 13 failures and one error; managed-resolution group had two path-alias failures.
- Operator-reported archived native parity: all four scanners matched input fingerprints, versions, current evidence, execution signatures and 184 normalized finding identities (zero added/removed). Not actual source coverage.
- Reproduced the unchanged batch group under a long temporary directory: 13 failures and one error. Corrected fixture derives a single-target budget from actual argv after output redirection and invokes the real planner. The separate rejection tests remain unchanged.
- Canonicalized fixture root and introduced explicit symlink-alias inputs for CI managed-root checks. Existing executable and receipt verification assertions retained.
- Corrected groups: 31/31 and 21/21 in direct runs, and 52/52 with the isolated long-path harness, zero skips. The subsequent full development invocation timed out; no new full aggregate claimed.
- No production changes or native scanner executions. Final macOS full harness acceptance remains pending.

## SENT-STD.3.9 validation increment

Expected inventory: 402 tests in 36 groups (389 baseline plus 13 new tests). Development-host isolated group runs: 394 distinct tests passed in 35 groups; the eight-test internal lifecycle group did not complete before the development execution limit. One functional-parity attempt timed out at a 15-second group limit and passed on retry with a longer limit. Native harness correctly blocked before approved Semgrep execution because no verified native installation is available on this host. No native result is claimed. Final operator full regression and native fixture plus project assessment remain required. The previously accepted 3.8A host regression was 389/389; that does not count as execution against this new source.

## SENT-STD.3.9A validation increment

Expected inventory: 410 distinct tests across 36 groups (402 baseline plus eight new tests in the existing coverage group). Development-host isolated group execution completed 402 distinct tests across 35 groups, including 19/19 coverage tests, 33/33 scanner-execution tests and 11/11 functional-parity tests. The initial combined group invocation was interrupted after 16 passing groups; remaining groups were executed separately. The eight-test internal lifecycle group exceeded the development execution limit and is not counted as passed. Native scope acceptance was attempted but blocked on the unverified/missing approved Semgrep installation; no native result is claimed. No scanner upgrade, rule change or new service was authorized. Final full local regression and updated native fixture acceptance are required. Gitleaks full analysis coverage is not established; Zizmor completion parsing is native-unverified; OSV static inventory is a conservative subset. The release gate remains open.


## SENT-STD.3.9A.1 validation increment — 2026-12-12

- Existing 410-case inventory plus six corrective cases: **416 distinct tests, 36 groups**, each passed in completed isolated group runs. The first full invocation was interrupted after 24 passing groups; nine remaining lightweight groups (94 tests), functional parity (11), offline lifecycle (1), and internal lifecycle (8) all passed separately. No complete single-invocation result is claimed. No skips in completed groups.
- Coverage group 25/25, scanner execution 33/33. New tests exercise hash-qualified/continued pins, numeric release equality and mismatch partition, conservative candidate lock compatibility, comment-only/unsupported/include state, fixed Zizmor offline notice and unattributed event rejection, and local identity lookup with changed-manifest/corrupted-inventory rejection.
- Native scope acceptance invoked with `--yes`; blocked at approved Semgrep readiness before scanning. Native Zizmor completion, OSV hash-qualified fixture parsing, target-host full regression and new assessment parity remain unverified. No scanner download or approval change.
- Previous operator reports establish unchanged primary finding identities and complete retained coverage inventories, but not full actual native analysis coverage. The new corrective scan is required for exact unmatched identities; no prior package names or full lock provenance can be recovered from count-only reports. No Gitleaks trace/fork or per-file process fanout was introduced.


## SENT-INT.5 — controlled rule expansion validation (2026-12-12)

421 distinct automated tests passed across 36 groups, no skips in completed groups. The first combined invocation stopped after 21 recorded groups at the execution limit; two groups failed due to stale 13-rule fixture expectations, then passed after fixture correction. Remaining groups completed in separate invocations. This is not one full-harness pass. The new inventory has 39 positive and 31 negative assertions across 29 rule/language pairs. Native rule validation was attempted and blocked before executing Semgrep because the approved managed runtime is unavailable on this host. No native matching, performance or project-level detection improvement is claimed. Existing native acceptance evidence is stale for the changed config. The operator must run the full regression, verify and native rule validation before using this increment as an accepted release baseline. Rule provenance owner review, coverage gate approval and SENT-STD.3.10 remain pending.


## SENT-INT.5A — compatibility and rule-level review (2026-12-12)

Operator-reported INT.5 evidence: native rule validation 39/39 positives, 31/31 negative controls, 29/29 rule/language pairs, zero errors/skips; native scope fixtures passed 4/4. The expanded project assessment retains all 184 primary security IDs and ten prior missing-coverage IDs, adding seven quality review candidates and two partial-parsing entries. These are private assessment aggregate results, not a detection-accuracy benchmark.

Development: eight additional offline tests for pack partition, exact baseline binding, bounded source scope, multiset comparison, warning classification, native normalization integration with mocked output, rule summary, safe report display and identity preservation. 429 distinct passing tests across 37 groups, zero skips. The initial regression invocation was interrupted after 20 passing groups. Remaining groups ran separately; internal lifecycle was split into its seven-test and one-test class sets in fresh isolated snapshots, all passed. Native compatibility invocation `--fixtures --yes` blocked at approved runtime verification; no native comparison results asserted. Operator must run fixture and explicitly selected project-file differential checks and review any warnings before closing compatibility. Existing native rule validation remains applicable because production rule and existing validation fixture bytes are unchanged.


## SENT-INT.5A.1 — 2026-12-12

Operator evidence: INT.5A synthetic compatibility 4/4, zero unexpected matches; two real-source partial parsing warnings reproduced with expanded and additions-only packs but not original. Seven quality candidates from empty-catch rule; all 203 report identities preserved. Reference lookup failed for seven detected groups. Offline corrected lookup against the recorded native IDs resolved 7/7 groups (38 findings).

Development: 435/435 distinct tests passed, 37/37 groups, no skipped tests. Selected invocations 138/138, 158/158, 130/130, 1/1; combined internal lifecycle invocation exceeded the tool limit, then management 6/6, simulated native publisher 1/1 and offline installer 1/1 passed separately in isolated snapshots. Compatibility group 14/14; six new tests. Native isolation probe blocked at managed Semgrep verification. No native isolation trigger or parser correction established. Actual source minimal reproducer, local consolidated regression, regenerated report verification and native isolation remain pending. Production config/catalog unchanged.

## SENT-INT.5A.2 — 2026-12-12

Prior operator evidence: 435/435 consolidated local regression, 37 groups, no skips; synthetic isolation 8/8, exact rule reference correction accepted. Native isolation attributes both warnings to the empty-catch rule across all eight subsets containing it. Current development: 151/151 focused tests, 8/8 groups, 0 skipped; 19/19 compatibility including five new cases. Expected full inventory 440 tests in 37 groups. No full current regression invocation or native candidate acceptance claimed. Native probe blocked by managed runtime verification. Candidate configuration is temporary only and retains the previous named-catch branch; the new no-binding branch and typed/destructured fixture expectations are hypotheses to validate. All 21 production rule definitions, catalog and existing native fixture bytes are unchanged. No actual-source minimal reproducer or parser correction established.

## SENT-INT.5A.3 validation

Independent TypeScript 5.8.3 strict no-emit compilation on the four generic fixtures plus declaration helper: exit 0. Focused offline regression: 156/156, 8/8 groups, 0 skips, 25.97s; compatibility group 24/24. Expected full inventory 445 across 37 groups. Native invocation blocked before execution at managed runtime verification; no native reproduction or actual parser correction claimed. Production pack and catalog byte-identical. See implementation report for acceptance commands and distinction between core and language-only variants.

## SENT-STD.3.10 — benchmark validation (2026-12-13)

136 labels (68/68), all 21 local Semgrep rules and 29/29 rule/language pairs, exact discovery for all four scanners. Syntax checks: 52 Python AST parses, 68 JavaScript/TypeScript/JSX TypeScript 5.8.3 parse diagnostics zero (not type checking). 16/16 new tests passed; 160 distinct tests in eight complete groups plus 11 separate comparison/harness tests = 171 distinct passing tests. Cross-project lifecycle test timed out during development validation, not counted as passed. Expected consolidated inventory 461 tests/38 groups; operator rerun pending. Native local benchmark attempts blocked before execution by missing approval/runtime or managed binaries; OSV not requested. No actual accuracy values. See SENT-STD.3.10 implementation report and benchmark methodology. Native detection effectiveness and bounded coverage gates remain open.

## SENT-STD.3.10A — temporary-directory portability

Operator STD.3.10: 445/461 tests, 37/38 groups, zero skipped, 27.06s; benchmark group failed with two errors. Reproduced both errors in a Linux symlinked TMPDIR, including NotADirectoryError and inventory reconciliation rejection. Corrected only test-owned root paths. Normal selected benchmark regression 17/17 (1.75s); aliased TMPDIR selected regression 66/66 across benchmark (17), source coverage (25), rule compatibility (24), 0 skipped (4.70s). Added explicit rejection tests for noncanonical alias, symlink evidence leaf and symlink descendant. This is a POSIX alias reproduction, not a macOS execution. Expected consolidated inventory 462/38 groups; local full run and native benchmark pending. Production benchmark and no-follow reader unchanged.

### SENT-STD.3.10B — Platform qualification foundation

Linux x86_64, CPython 3.13.5: selected regression 71/71 tests in four groups, zero skipped. Separate full invocation reached 188 passing tests across the first 13 groups before the execution limit; no completed group failed. The group inventory completeness test was separately run and passed. Distinct completed total 260 across 17 complete groups plus one inventory test. Expected full inventory 467 tests, 39 groups. Full Linux regression, macOS CI, native Windows boundary CI, WSL2 and native Linux scanner acceptance have not been completed. No native scanner installation or execution was performed for this increment. Native Windows remains unsupported; do not interpret the boundary CI as qualification.
