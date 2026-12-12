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
