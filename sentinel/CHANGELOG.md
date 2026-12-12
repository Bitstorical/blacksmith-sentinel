# Changelog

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
