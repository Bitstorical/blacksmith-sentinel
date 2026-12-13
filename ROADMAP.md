# BLACKSMITH SENTINEL — Development roadmap

## Current decision — SENT-KP.8 internal beta v0.8.0-beta.1

SENT-KP.1–5 and 7 integrated and qualified on the documented scope; KP.6 unnecessary on measured results. SENT-UX.1.3A accepted and frozen. KP.8.1–8.4 are version, documentation, evidence and internal source distribution; KP.8.5 publication explicitly deferred by owner for hands-on evaluation. No new functional or UX work is planned. Public gate, platform scope and legal approval remain open; historical roadmap below is deferred traceability, not an active development commitment. See [release DoD](RELEASE_DOD.md) and [release notes](RELEASE_NOTES.md).

## Release closure — SENT-REL.1 (feature freeze)

Prioritize the existing DoD in [RELEASE_DOD.md](RELEASE_DOD.md). STD.4–7 become blocker-only acceptance and distribution work; historical milestone detail below remains as traceability and future backlog. No new scanners/rules, external dashboard, custom CI integration or speculative refactors before the first beta. Native benchmark measured on the owner’s macOS host and previous 467-test regression owner-confirmed; first-release platform scope and bounded coverage/benchmark policy remain unapproved. CI/CT reuses existing commands; see [CI_INTEGRATION.md](CI_INTEGRATION.md). Native Windows remains a blocker if required on day one. Publish only after owner release approval. SENT-UX.1 is the final presentation-only polish; grouped menus and retained-report overview reuse existing services. Additional engines, signed rule packs and import/update mechanisms remain post-release backlog.


File purpose: Standalone release milestones and deferred roadmap. Version/date: SENT-STD.3.8 — 2026-12-12. Company: BLACK< SMITH Labs. Owner: Habip.D.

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
| SENT-STD.3.9A.1 | Targeted workflow and Python dependency reconciliation corrections; bounded coverage policy | Implementation delivered; operator reports 352/352 literal identities and 3/3 workflow completion events; consolidated local regression not supplied; subsequent operator native scope fixtures passed for all four scanners. Gitleaks completion evidence and exhaustive analysis gate remain open |
| SENT-STD.3.10 | Native security detection effectiveness benchmark | Initial 136-case benchmark implemented; native measurement, label review, thresholds and release acceptance pending — mandatory gate open |

## SENT-INT.5 — controlled rule expansion

First bounded increment implemented before SENT-STD.3.10: 21 local Semgrep rules (17 security review, 4 code quality); 421 offline regression tests passed in separate groups. Operator-reported native validation passed 70/70 assertions and 29/29 pairs, with zero errors/skips; native scope acceptance passed 4/4. Previous security identities preserved, seven quality findings added; two new TypeScript partial-parsing warnings require investigation. Owner provenance review and consolidated local regression remain pending. The existing coverage release gate remains open; this increment is not approval to change it. Additional rule packs, new languages and new providers require separate review.

## SENT-INT.5A — compatibility and detection validation

Diagnostic increment implemented: 13/21/8 rule comparison, representative TS/TSX controls, and rule-level reporting. Offline regression 429/429 in 37 groups. Operator confirms synthetic compatibility 4/4 and partial parsing reproduced with additions-only/expanded packs; all seven quality findings are empty-catch matches. External-project reference defect identified. No production rule changes. Keep SENT-STD.3.10 independent effectiveness benchmark and bounded coverage policy acceptance open.

## SENT-INT.5A.1 — rule isolation and reference resolution

Implementation increment: separate shipped reference ownership, 15-subset frontend isolation, bounded native execution, and six added regression tests. 435 distinct offline tests passed across 37 separately completed groups/class sets; native isolation blocked at approval verification. Operator native isolation, minimal reproducer/correction if feasible, report-only reference validation, consolidated local regression and final compatibility acceptance remain pending. No production rule changes or coverage release-gate relaxation.

## Remaining security intelligence roadmap (not authorized by this increment)

SENT-INT.1 inventory existing sources/rules and network behavior; SENT-INT.2 controlled OSV offline database support; SENT-INT.3 CISA KEV and FIRST EPSS enrichment; SENT-INT.4 CWE and OWASP classification; SENT-INT.5 first controlled local expansion native rule validation accepted, compatibility acceptance pending through INT.5A; SENT-INT.6 intelligence lifecycle, freshness and integrity; SENT-INT.7 advisory integration (deferred; no external AI connection now); SENT-INT.8 optional technology-specific providers. Scope, sequencing and source rights must be approved separately. Existing offline deterministic AI security checks are retained; no new LLM connectivity, new scanners, cloud, telemetry or automated source-code changes in the standalone release.

## SENT-INT.5A.2 — empty-catch compatibility qualification

Operator acceptance of INT.5A.1: 435/435 regression tests (37 groups, zero skips), 8/8 synthetic compatibility matches, all 15 subset comparisons completed, shipped references resolved for 7/7 observed rule groups. Both real-source warnings occur in all eight subsets containing the empty-catch rule and none of seven without it. Exact parser mechanism remains unknown. INT.5A.2 delivers opt-in optimization controls, a structural candidate and additional fixtures; 151/151 focused regression tests across eight groups passed, including 19/19 compatibility tests. Total expected regression inventory 440 (not a new full-harness pass). Native runtime unavailable on development host; candidate not activated. Minimal actual-source reproducer, native candidate qualification, review/promotion or explicit upstream limitation, full project acceptance and independent benchmark remain open. Existing release gate unchanged.

## SENT-INT.5A.3 — final bounded native parser investigation

INT.5A.2: operator confirms regression passed; native synthetic 18/18 for current and candidate with zero unexpected matches. Candidate rejected: both original real-source warnings remain in candidate normal and unoptimized scans. Keep existing production rule. INT.5A.3: four generic reproductions, declaration helper, independent TypeScript 5.8.3 compilation passed, nine-variant parser probe and five additional tests; 156/156 focused tests passed across eight groups. Full expected inventory 445, not a newly completed full regression. Native probe blocked on development host. Pending operator native reproduction/qualification; if no compatible approved correction is demonstrated, retain partial warnings and document the limitation. Owner must explicitly approve any bounded coverage release policy; original mandatory coverage and independent detection effectiveness gates are not changed. Do not indefinitely rewrite rules or modify assessed source to improve reported coverage.

## SENT-STD.3.10 — effectiveness benchmark

Operator INT.5A.3 diagnostic evidence confirmed both generic parser limitations and 8/8 retained positive controls. Two partial project warnings remain; preserve all 21 rules and disclose limitations. Benchmark delivers 136 fixed scenario labels, 16 new tests, separate output and evidence-conditioned scores and runtime/child CPU measurements. 171 distinct focused tests passed; cross-project lifecycle timed out on development host. Expected 461-test consolidated inventory. Native benchmark blocked locally by unapproved/unavailable runtimes. Native results, independent label review, quantitative release criteria and explicit bounded coverage policy approval remain pending. No release-gate relaxation.

## SENT-STD.3.10A — benchmark test portability

Operator regression identified two temporary-root alias errors in the benchmark group; all other 37 groups passed (445 tests). Both errors reproduced with a symlinked TMPDIR and corrected at the test-owned root boundary. Normal benchmark 17/17; aliased TMPDIR focused 66/66, zero skips. Full expected inventory 462 tests in 38 groups. Operator consolidation and native effectiveness measurement pending. No changes to production rules, scoring, corpus, scanner approvals, path protection or release gates.

### SENT-STD.3.10B — Platform qualification

Linux/macOS CI matrix, byte-preserving checkout policy and explicit unsupported-host boundary implemented. Windows via WSL2 is an interim route pending real-host qualification; native Windows is a required workstream of SENT-STD.6, not accepted by the Windows boundary test. Native Windows requires reviewed filesystem/reparse-point, lock, process-tree, resource, path/argv, executable/runtime and artifact-approval adapters, plus full native regression. Fresh-clone installation, native scanner scope/rule/benchmark and repair acceptance are required on each claimed platform. No coverage or effectiveness gate is relaxed.
