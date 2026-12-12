# Standalone baseline — validation and release status

File purpose: Delivery and test boundary. Version/date: 2026-12-12. Company: Blacksmith Labs. Owner: Habip.D.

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
