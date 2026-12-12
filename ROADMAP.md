# BLACKSMITH SENTINEL — Development roadmap

File purpose: Standalone release milestones and deferred roadmap. Version/date: SENT-STD.3.8 — 2026-12-12. Company: Blacksmith Labs. Owner: Habip.D.

## Current standalone milestone (toward v0.8.0)

| Phase | Scope | Status |
|---|---|---|
| SENT-STD.1 | Architecture and functional parity audit | Completed for available source baseline |
| SENT-STD.2 | Independent installation/project path architecture; scanner/provider registry | Implemented in standalone baseline |
| SENT-STD.2.1 | Automatic compatible scanner runtime discovery, isolated resolution/installation, guided missing-runtime setup | Implemented; native cross-runtime acceptance pending |
| SENT-LIC.1 | PolyForm Noncommercial, commercial participation, contribution, notices and trademarks | Documentation implemented; legal approval, exact rights inventory and contact/CLA activation pending |
| SENT-STD.3 | Generic scan targets, applicability, scanner adapters and scope/rule verification | Initial bridge implemented; native scanner behavior, neutral rule provenance, file discovery, non-Git and nested repo coverage, and fail-closed exclusions remain |
| SENT-STD.4 | Multi-project configuration, menu/CLI integration, target identity and migration | Initial implementation; config validation, migration, identity persistence, CLI/menu and invalid-path regression completion remain |
| SENT-STD.5 | Project reports, history and quick access | Initial implementation; transactional/latest-completed evidence vs latest attempt, per-project exceptions/status, profile isolation, cancellation and recovery remain |
| SENT-STD.6 | Fresh-clone setup, supported-platform compatibility, user documentation, standalone GitHub preparation | Initial setup docs available; verified install/update/repair matrix, onboarding, clean distribution audit and final legal release checks remain |
| SENT-STD.7 | Functional parity, integration, native and security regression acceptance | Pending final release validation |
| v0.8.0 | Standalone release | Pending acceptance and publication approval |

## SENT-STD.3 subphases

| Phase | Scope | Status |
|---|---|---|
| SENT-STD.3.1 | Generic project and target discovery | Implemented; local project discovery accepted for defined scope |
| SENT-STD.3.2 | Standardized scanner execution interface | Implemented; operator-reported native batch equivalence accepted |
| SENT-STD.3.3 | Generic security and code quality rules | Local refinements and inventory implemented; native fixture matching accepted on Semgrep 1.189.0 (operator-reported); provenance review and broader rule pack pending |
| SENT-STD.3.3A | Native rule validation and test integration | Implemented; native fixture acceptance reported 45/45 assertions, no errors/skips |
| SENT-STD.3.4 | Scanner applicability and coverage detection | Implemented; operator-reported applicability and selection acceptance passed |
| SENT-STD.3.5 | Scan scope, exclusions and security boundaries | Closed for defined scope; operator-reported native integration accepted |
| SENT-STD.3.5A.1 | Native analysis error diagnostics | Operator-reported native diagnostic accepted |
| SENT-STD.3.5A.2 | Recoverable vs. fatal Semgrep analysis errors | Operator-reported native recovery accepted (3/3 batches; 31 findings; partial coverage) |
| SENT-STD.3.5A.3 | Broader multi-batch execution resilience | Closed for defined scope; native harness accepted |
| SENT-STD.3.5A.4 | OSV manifest and lockfile selection | Closed for defined scope; native requirements invocation accepted |
| SENT-STD.3.5A.5 | Gitleaks exclusion transparency | Closed for defined scope; native marker controls accepted |
| SENT-STD.3.5A.6 | Generated test-report recognition | Closed for defined scope; native generated-artifact correction accepted |
| SENT-STD.3.5A.7 | Finding context classification | Implemented; report integration tests passed |
| SENT-STD.3.5A.8 | Consistent applicability presentation | Implemented; preview and discovery regression passed |
| SENT-STD.3.5A.9 | Native integration and regression acceptance | Closed for defined scope; 295 focused tests and operator-reported native harness accepted |
| SENT-STD.3.6 | Offline AI security checks generalization | Closed for defined reference scope; 307 focused tests and operator-reported 20/20 local controls passed; target application remains unverified |
| SENT-STD.3.7 | Extensible scanner integration architecture | Closed for defined scope; operator-reported native checks and 12/12 release-update tests passed |
| SENT-STD.3.8 | Functional parity, integration and regression validation | Accepted including 3.8A; operator-reported native parity matched all four scanners and 184 finding IDs; full target-host regression 389/389 (35/35 groups) |
| SENT-STD.3.9 | Source inventory and actual scan coverage verification | Native evidence contract implemented; operator confirmed baseline regression; exhaustive actual-analysis coverage remains unestablished — mandatory release gate open |
| SENT-STD.3.9A | Coverage diagnostics, scalable inventory and workflow completion evidence | Operator reports complete path inventories and stable native findings; workflow completion channel unverified, dependency mismatch diagnostics require correction |
| SENT-STD.3.9A.1 | Targeted workflow and Python dependency reconciliation corrections; bounded coverage policy | Implementation delivered; 416 tests passed in separate groups; full target-host regression and native acceptance pending. Gitleaks completion evidence and exhaustive analysis gate remain open |
| SENT-STD.3.10 | Native security detection effectiveness benchmark | Mandatory release gate |

## Deferred security intelligence roadmap (not authorized for this release)

SENT-INT.1 inventory existing sources/rules and network behavior; SENT-INT.2 controlled OSV offline database support; SENT-INT.3 CISA KEV and FIRST EPSS enrichment; SENT-INT.4 CWE and OWASP classification; SENT-INT.5 controlled security and quality rule management; SENT-INT.6 intelligence lifecycle, freshness and integrity; SENT-INT.7 advisory integration (deferred; no external AI connection now); SENT-INT.8 optional technology-specific providers. Scope, sequencing and source rights must be approved separately. Existing offline deterministic AI security checks are retained; no new LLM connectivity, new scanners, cloud, telemetry or automated source-code changes in the standalone release.
