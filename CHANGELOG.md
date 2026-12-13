# Changelog

## v0.8.0-beta.1 — 2026-12-13 (internal beta; not published)

- SENT-KP.1–7: add eight Cloudflare-informed deterministic Semgrep rules to the original 21; exact measured B configuration, MIT provenance, updated rule inventory, native 88-assertion validation and production report-ID/remediation integration.
- Frozen synthetic detection benchmark: 30 -> 71 correct security detections; paired runtime +5.20%, CPU +5.24%, child RSS +1.45%, worker RSS +2.77%. No additional labelled false positives or existing detection losses. Historical corpus, labels and scanner policies unchanged.
- SENT-KP.7.3A/B: fix production qualification report path and restore missing platform tests. Local CI/CT 0/1/2 smoke and real-project operational smoke recorded.
- SENT-UX.1.2–1.3A: centered branding, grouped action-oriented assessment, severity/coverage/current-vs-retained evidence, deterministic recommendations and on-demand report/diagnostic views; improved contrast and alignment. Restore reviewed offline workflow and canonical test-owned temp paths without weakening production no-follow protection.
- SENT-KP.8: bump application version, refresh user/engineering/CI documentation, consolidate release evidence and prepare clean internal source distribution. Publication deferred by owner; public gates unchanged. Historical entries below describe prior milestones.

## SENT-UX.1.1 — 2026-12-13 (interactive screen lifecycle)

- Clear the visible screen and home the cursor on interactive view transitions and exit; preserve scrollback and skip clearing for redirected, CI and dumb terminals. Keep result output visible until acknowledgement; retain existing scanner and headless contracts.
- Five additional offline regression tests (41 console/CLI tests passed); expected consolidated inventory 484 tests across 39 groups. Linux pseudo-terminal launch and navigation smoke passed twice. No version bump or new dependency.

## SENT-UX.1 — 2026-12-13 (final terminal polish)

- Correct the display wordmark to BLACK< SMITH Labs; add orange brand accent, ASCII frames and dotted groups. Group the main menu into nine actions. Consistent 0 back/cancel; D selects default profile.
- Expose existing scanner lifecycle, rule validation, report, scope and diagnostic services. Upstream version checks now explicit; no probes, downloads or scans on entry. Bounded retained assessment overview is labelled as historical evidence, not clearance.
- Ten additional offline UX tests; expected consolidated inventory 479 tests / 39 groups. 67/67 selected tests in six groups and four targeted existing tests passed. Linux TTY smoke passed. Local reconstructed path-isolation group fails identically before/after; final owner regression required. No rule, scanner, approval or CLI exit changes.


## SENT-REL.1 — 2026-12-13 (release closure preparation)

- Polish public-facing README, retain historical engineering guide, add CI/CT integration and draft release notes/DoD.
- Fail closed with exit 2 if scan report generation fails, times out or is cancelled, even when raw scanner exit is 0/1. Preserve raw scanner outcome and reporting history. No scanner rules or coverage gates changed.
- Two new CLI regressions; 38/38 focused tests passed in four groups. Final consolidated 469-test inventory and native CI acceptance pending. No executable version bump or publication.


## SENT-INT.5A — 2026-12-12

- Add an operator-only original/expanded/additions-only differential Semgrep diagnostic using the existing scope and verified runtime, plus synthetic TypeScript and TSX parser controls.
- Add rule-level review summaries and native rule/advisory identities to consolidated reports; retain finding IDs and existing classifications.
- Operator-reported INT.5 native rule validation: 39/39 positive, 31/31 negative, 29/29 rule/language pairs; native scope fixtures 4/4. Earlier and expanded assessment evidence retains prior security identities and records seven quality findings and two new partial-parsing warnings.
- Eight additional offline regression tests; 429 distinct tests passed across 37 groups in separate isolated invocations. Native compatibility checks remain pending; no warnings suppressed and no rules, approval manifests or scanner versions changed.

## SENT-INT.5 — 2026-12-12

- Expand the existing local Semgrep pack from 13 to 21 rules: four security reviews and four code-quality reviews added. Preserve prior IDs, patterns, severity and other scanners.
- Classify code-quality results separately in JSON/Markdown and catalog inspection; retain stable finding identity and quality classification after manual confirmation. Include quality identities in assessment comparison.
- Extend the existing native fixtures to 39 positive and 31 negative assertions across 29 rule/language pairs; bind the updated catalog to the config digest.
- Offline regression: 421 distinct tests passed across 36 groups in separate invocations. Native rule validation blocked by unavailable approved runtime; target-host acceptance and provenance review remain pending.

## SENT-STD.3.8A — 2026-12-12

- Correct synthetic batching budgets using actual redirected argument byte costs, including long temporary and configuration paths. Retain the real execution planner and assert one target per batch.
- Canonicalize temporary fixture paths and explicitly exercise CI directory aliases for both Python-managed and native scanners.
- Reproduce the original long-path failure (13 failures, one error); corrected affected groups pass 52/52 in an isolated long-path harness. No production code, rule or approval changes.
- Operator-reported native assessment parity: all four scanners matched, 184 finding IDs unchanged; final full target-host regression pending.

## SENT-STD.3.8 — 2026-12-12

- Audit standalone functionality against the original parity contract; retain intentional public-distribution boundaries.
- Correct two legacy lifecycle fixture layouts to include the actual registry and sibling adapter modules. No runtime behavior or approved scanner configuration changed.
- Add an explicit standalone regression harness using a disposable installation snapshot, bounded group execution and separate missing/skipped/failed results.
- Add read-only quick-assessment snapshot comparison for current evidence, fingerprints, scanner versions, execution signatures and normalized finding identities.
- Verify actual launcher project registration, temporary target override, target switching and report/history isolation on two neutral same-named projects.
- 389 distinct tests passed in separate groups after corrections; consolidated selected smoke (22 tests) passed; full consolidated invocation timed out in development. Native detailed parity and target-host harness acceptance remain pending.

## SENT-STD.3.7 — 2026-12-12

- Consolidate reviewed scanner and check metadata, execution contracts, report locations, scan modes, configuration paths and upstream artifact sources in the existing registry.
- Bind standalone command builders, scope selection functions and native normalizers explicitly; validate exact handler coverage and retain existing parser and evidence contracts.
- Reject unsupported scanner identities/history combinations and mismatched manifest distribution contracts.
- Extend `scanners` with capability information and `--json`; no approval, readiness or coverage claim.
- Preserve all existing scanner versions, local approvals, rules, scope revision, offline reference behavior, and public product version. Focused validation passed; native parity and full release-update regression acceptance remain open.

## SENT-STD.3.6 — 2026-12-12

- Execute the existing ten offline AI scenarios as synthetic reference controls; separate reference results from unverified application boundaries.
- Reuse the bounded process adapter with isolated Python startup, empty environment, private output, strict versioned schema and pre/post fingerprint verification. Preserve previous evidence on failed attempts.
- Preserve legacy report parsing and gap identities; report reference failures as operational gaps, not application vulnerabilities. Optional checks remain separate from static assessment coverage.
- 307 focused tests passed across 25 groups, including 12 new offline reference and evidence tests. Real launcher smoke passed without native scanners. Target-host verification pending.

## SENT-STD.3.5A completion — 2026-12-12

- Extend shared batch diagnostics and cancellation, deduplicate exact normalized records and require matching standalone input fingerprints before atomic report-file publication.
- Select conventional requirements variants through the explicit OSV parser; validate returned sources against exact batches; distinguish matching npm lockfile declaration relationships, unresolved manifests and tooling/development context.
- Recognize generated test-report conventions, preserve Gitleaks eligibility and file-size safeguards, show exclusion reasons, separate applicability and selection, and add path-derived finding context plus advisory groups.
- 295 focused tests passed in 24 groups and launcher smoke passed. Native parity/scope harness provided; approved native scanner execution still pending. Scope revision changes and prior fingerprints require refresh.

## SENT-STD.3.5A.2 — 2026-12-12

- Accept the reviewed file-specific Semgrep syntax warning only for a verified explicit standalone batch; keep fatal and unknown errors fail closed. Preserve actual native warning types in normalized reports and CLI. Validate standalone warning/finding paths against planned batch targets before redaction.
- Reuse partial-state, batch merge, evidence and non-success exit contracts. No scanner, rules, scope exclusions or dependency changes. 282 focused tests passed across 23 groups; native target-host acceptance pending.

## SENT-STD.3.5 — 2026-12-12

- Prune conventional scanner runtime/report directories and structurally recognized virtual environments; preserve fail-closed handling of remaining links and nested repositories.
- Classify project inputs, disclose manifest selection reasons and separate applicability from candidate selection.
- Recognize parent Git context without widening static or history authorization. Align scope fingerprints and directory Gitleaks configuration; display current native rule evidence.
- 273 focused tests recorded passing; native target-host scope and exclusion acceptance remains open.

## SENT-STD.3.4 — 2026-12-12

- Add profile-aware scanner applicability to the existing discovery and pre-scan preview: distinguish genuine absence, limited/unsupported candidates, unknown rule/Git metadata, and blocked scope; keep optional history/offline checks separate.
- Persist classification alongside execution state; retain valid findings on incomplete applicability and return non-success for limited/unknown selected checks. Distinguish missing managed binary, approval/runtime, integrity and scope/configuration diagnostics.
- Recompute applicability in standalone summaries. Absent inputs no longer count as mandatory checks; a previously not-applicable check becomes incomplete when inputs appear. Explicit check-level versus actual file-level coverage and required incomplete-check count.
- No scanner pins, runtime policies, rule patterns, exclusions, licensing or project settings changed. Native fixture acceptance for the existing 13-rule bundle was reported successful on Semgrep 1.189.0; native applicability acceptance on the target host is still required.

## SENT-STD.3.3A — 2026-12-12

- Replace the documented fragile Semgrep `--test` invocation with `rules validate [--json]`, using native scan JSON and strict annotation reconciliation.
- Reuse managed integrity checks, operation lock and bounded subprocess adapter; isolate fixture/config inputs, require all 17 rule/language pairs and all expected matches, reject skips, errors, incomplete or unsuccessful results.
- Save normalized, configuration/version-bound latest-attempt evidence without modifying project reports. Native matching remains pending on the approved supported host.

## SENT-STD.3.3 — 2026-12-12

- Preserve all 13 local Semgrep IDs and refine six existing pattern categories; retain Gitleaks local/default rules, OSV and Zizmor unchanged. No upstream rule imports, new rule categories or scanner versions.
- Add local configuration-bound rule inventory, CLI `rules inspect [--json]` and discovery summary; report limitations, pending native validation and absence of a general code-quality rule pack.
- Add annotated synthetic positive and negative examples for all 13 Semgrep IDs in Python and JS/TS; offline catalog and regression tests. Native matching, broader rule coverage and rights review remain release gates.

## SENT-STD.3.2 — 2026-12-12

- Standardize output, exit-code and target argument contracts for the four existing scanners; reuse the verified execution and redaction pipeline.
- Add bounded automatic batching for explicit Semgrep/OSV candidates; keep directory/history and whole-workflow execution intact. Preserve previous results on any batch failure; enforce total timeout, raw report and warning limits.
- Record execution-plan metadata without claiming file-level coverage; reject malformed finding entries, validate in-scope absolute Semgrep warning paths and return non-success for unverifiable standalone fingerprints.
- Preserve scanner versions, dependency locks, rules, project scope policy, CLI/menu and report formats. Native scanner acceptance remains pending.

## SENT-STD.3.1 — 2026-12-12

- Integrate bounded recursive project discovery, local candidate inventory, source-type and manifest/workflow identification, and explicit exclusions/blockers. Add CLI `targets discover` and terminal option 13. Preserve existing scanner boundary policy and legacy layout.
- Align Semgrep candidate selection and source fingerprint; unrelated large assets no longer invalidate the fingerprint. Existing source fingerprint limit and scanner rule scope retained. Actual execution coverage remains unmeasured.

## SENT-STD.2.1 + SENT-LIC.1 — 2026-12-12

- Separate approved Semgrep Python runtime from application runtime, discover compatible local interpreters and expose runtime readiness in terminal status. Preserve approved pins, locks, verification and rollback. Missing runtimes block installation with guided setup.
- Add PolyForm Noncommercial 1.0.0 license, copyright notice, commercial participation, contributor draft, third-party notices and branding policy. No license server or telemetry. Legal review and native acceptance remain release gates.

## Standalone development baseline — 2026-12-12

Full cumulative source based on v0.7.1. Independent installation/project paths, provider-labeled scanner registry, initial generic scan bridge, local project registrations, temporary folder selection, isolated reports and history, neutral rule/fixture sets and updated documentation. Existing scanner lifecycle retained. No new active scanners or LLM integration. Native and public-release acceptance pending; not final v0.8.0.

## v0.7.1 baseline

Exact Semgrep version-line parsing, managed executable discovery, verified install/update/repair and rollback, individual/quick/full/offline checks, redacted findings and report consolidation.

### SENT-STD.3.9 — Native coverage evidence (implementation increment)

- Reconcile selected and submitted paths against native Semgrep targeting and skip metadata, OSV package inventories, and Gitleaks/Zizmor finding locations. Preserve unknown and partial states.
- Request Semgrep verbose JSON and OSV all-package JSON for standalone scans. Preserve existing approval, output size and fingerprint checks; no scanner version changes.
- Report bounded private per-path evidence and current aggregate coverage separately from check completion. Reject out-of-scope positive evidence and preserve prior results.
- Add 13 regression tests and extend the operator-only native acceptance harness. Target-host validation and exhaustive coverage verification remain open.

### SENT-STD.3.9A — Coverage evidence enhancement (implementation increment)

- Add private bounded content-addressed per-input JSONL inventories with digest verification and referenced-history preservation; retain bounded inline previews.
- Add conservative OSV literal identity matching and fixed unresolved-identity/manifest diagnostics; do not resolve dependency ranges or recursively follow includes.
- Recognize version-gated Zizmor informational workflow completion evidence using a narrow validated log grammar; retain unknown when unsupported.
- Keep Gitleaks directory execution and redaction; do not enable unsafe trace logging or infer coverage from findings/exit status.
- Separate current completed execution, selected-input native evidence completeness and full actual analysis. Add eight coverage regression tests and extend native acceptance.
- Scanner versions, rules, locks and licensing unchanged; native acceptance and exhaustive actual-coverage gate remain open.


## SENT-STD.3.9A.1 — 2026-12-12

- Correct literal requirements inspection for hash-qualified pins and continuations; distinguish comment-only, indirect and unsupported declarations.
- Add numeric-release equivalence and bounded opaque per-manifest mismatch diagnostics; classify conventional sibling-lock compatibility without asserting provenance or resolving versions.
- Add local opt-in identity lookup with inventory and manifest digest validation.
- Explicitly select Zizmor offline mode and controlled INFO logging; recognize the pinned default-offline notice and reject unattributed completion events.
- Extend native fixtures and six regression cases; 416 distinct tests passed across individually completed 36 groups. Full single invocation and native acceptance remain pending. No scanner version, rule, approval, lock or licensing changes.


## SENT-INT.5A.1 — 2026-12-12

- Correct shipped catalog resolution for external-project reporting without changing native finding IDs.
- Extend diagnostic comparison with all 15 frontend rule subsets, bounded native execution budget, minimal warning associations and finding multiset comparisons.
- Add a generic isolation fixture and six regression cases. 435 distinct offline tests passed in separately completed groups/class sets; native isolation blocked at runtime verification. Production rules, catalog, scanner approval and licensing unchanged. Parser root cause and native correction remain pending.

## SENT-INT.5A.2 — Empty-catch compatibility qualification (2026-12-12)

- Add an explicit bounded `--empty-catch` comparison mode to the existing differential utility, including pinned native optimization controls and a non-production structural candidate.
- Add JS, TS and TSX controls for named, optional, typed and destructured bindings, nested/async handlers, comments, string literals, nonempty handlers and promise catch calls.
- Add five offline compatibility tests, retaining prior scope, normalization, finding identity and configuration integrity checks.
- Preserve production rule configuration, catalog, scanner approvals, runtime and all historical reports. No parser correction is claimed before native reproduction/qualification; no automatic rule promotion.

## SENT-INT.5A.3 — 2026-12-12

- Add generic paired TS/TSX parser fixtures and independent TypeScript compilation evidence.
- Add bounded `--parser-probe` diagnostic to existing rule compatibility command; record before/after detection continuity and per-target native states, normal/unoptimized parity and language-only observations.
- Add five offline compatibility regressions. 156/156 focused tests passed across eight groups; native qualification blocked on development host. Preserve all 21 production rules and catalog. The rejected INT.5A.2 candidate remains inactive. No release-gate change.

### SENT-STD.3.10 — detection effectiveness benchmark (2026-12-13)

- Added separate fixed-digest 136-case scenario corpus and operator-only native benchmark runner with per-rule/language/scenario results, confusion matrices, unmeasured cases and timing/child CPU evidence.
- Reused production scanner adapters, existing scope/approval/coverage validation and private fixture isolation. Added 16 offline regression tests and documented label/measurement limitations. Native qualification and approved thresholds pending; no production rule, runtime, release-gate or licensing changes.

### SENT-STD.3.10A — benchmark test portability (2026-12-13)

Canonicalize fresh test-owned temporary roots before strict evidence reads, including changed-corpus and inventory-digest fixtures. Add a portable directory-alias regression that preserves rejection of symlink evidence leaves and descendant directories. No production scanner, benchmark scoring, corpus, evidence reader or release-gate changes. Expected consolidated inventory: 462 tests / 38 groups.

## SENT-STD.3.10B — Cross-platform qualification foundation

- Explicit fail-closed host capability checks at CLI, regression, benchmark and compatibility entry points.
- Linux/macOS offline CI matrix and native Windows boundary check; no native Windows scanning claim.
- LF checkout attributes for byte-exact fixtures/configuration and POSIX launchers.
- Documented interim WSL2 route and mandatory native Windows/platform scanner acceptance in the release roadmap.
- Five new platform tests. Existing scanner algorithms, locks, approvals and corpus unchanged.
