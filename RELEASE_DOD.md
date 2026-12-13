# BLACKSMITH SENTINEL — First Public Release Definition of Done

## Internal beta decision (SENT-KP.8) — 2026-12-13

Owner approved the final UX and reported regression tests passed; requested version/docs/distribution for internal use, and explicitly deferred publication. Version is now v0.8.0-beta.1. No public release or stable-release approval is implied. The following public DoD remains in force and is retained as a separate future decision. The internal existing-installation validation record is in [RELEASE_EVIDENCE.md](RELEASE_EVIDENCE.md); operator-confirmed results are distinguished from independently inspected reports. Clean-install and public-distribution gates are not marked complete. The supplied source archive is a reconstructed internal source candidate, not a native-runtime-qualified distribution.

**Status:** Proposed for owner approval; not a release authorization.  
**Date:** 2026-12-13  
**Company:** BLACK< SMITH Labs  
**Release target:** v0.8.0-beta.1, first public standalone release (recommended); v0.8.0 stable remains a separate qualification decision.

## 1. Release objective and scope freeze

Deliver a local, standalone CLI security and code-quality review tool with managed, verified scanners, authorized project scope, reproducible reports and clear limitations. Freeze new feature development now. Retain the existing four native scanners, 29 Semgrep rules (including the eight qualified P1 candidate definitions), offline deterministic AI reference checks, existing project configuration and reporting. Do not imply exhaustive vulnerability detection, certification, or a clean bill of health.

The first public release should be a beta, not a claim of enterprise-grade or fully cross-platform assurance. Recommended initial target is macOS ARM64 after the release-candidate checks below. Add Linux x86-64 only after its platform-specific installation and native acceptance; WSL2 only after actual WSL2 qualification. Native Windows, Linux ARM64 and Intel macOS remain mandatory targets for the previously proposed broader stable release. Moving those platforms out of the first public beta requires explicit owner approval; if all three native OS families are required on day one, native Windows implementation and real-host qualification are blockers rather than deferred features. Never advertise an unqualified platform as supported.

## 2. Recorded baseline (not release clearance)

- Previously accepted regression inventory: 467 tests / 39 groups; owner reports full pass. Expected after REL.1 and UX.1: 479 tests / 39 groups; final consolidated confirmation pending. Retain exact terminal evidence at release candidate.
- Previously accepted native rule assertions: 70/70; 29/29 rule/language pairs. Repeat against final release tag and approved runtime on each claimed platform.
- Benchmark corpus 2026-12-13.1, SHA-256 `9a7767e22378ff17800d002b31c1620966b5106b406dc962a433fa4cde7daddb`. Native macOS ARM64 report timestamp 2026-12-13T06:12:29.587744+00:00; all four scanners accepted; wall time 11.519 s. Manifest SHA-256 `08788126599c9ddc9f3617ac7c1bb4ffd7b0e96d2b4f5fd27e34be2ec0801ebf`.

| Scanner | Cases | Output TP/FP/TN/FN | Evidence-conditioned TP/FP/TN/FN | Unmeasured |
|---|---:|---|---|---:|
| Semgrep 1.189.0 | 120 | 39/19/41/21 | 37/19/39/21 | 4 |
| Gitleaks 8.30.1 | 8 | 4/0/4/0 | 4/0/0/0 | 4 |
| OSV 2.7.1 | 4 | 2/0/2/0 | 2/0/2/0 | 0 |
| Zizmor 1.32.0 | 4 | 2/0/2/0 | 2/0/2/0 | 0 |

Semgrep output precision 67.24%, recall 65.00%, F1 66.10%; conditioned precision 66.07%, recall 63.79%, F1 64.91%. Security-review F1 60%; code-quality F1 85.71% (output). Direct positives 28/29, variant positives 9/29, parser-stress positives 2/2. One direct miss B029 (structured credential logging); 20 variant misses. Fifteen contextual and four safe-alternative false positives. OSV labels refer to one advisory only; 32 additional advisory records were outside that label scope. These are author-labelled synthetic scenarios, not independently adjudicated or representative production accuracy.

## 3. Mandatory release gates (binary pass or block)

- [ ] **Scope and policy approved (owner):** Approve first-release platform scope, bounded evidence policy and benchmark acceptance below. Existing exhaustive-coverage gate remains in force until expressly superseded for the public beta. No automatic waiver.
- [ ] **Clean installation and managed runtime:** From a clean distribution on each advertised OS/architecture, install using documented commands; verify correct versions, approved publisher/hash-lock provenance and receipt integrity; exercise update/repair and rollback or documented recovery; tampered or unapproved artifacts fail closed. No private paths, credentials or local approvals embedded in distribution.
- [ ] **Functional workflow:** Fresh user can select a disposable project, run the supported scan profiles, inspect actionable reports, regenerate retained reports and access history. Smoke-test two disposable projects for isolation and persistence; invalid path, unavailable scanner, timeout/cancel and failure preserve honest status and previous valid evidence. No new project-management or history features required.
- [ ] **Regression and native qualification:** All registered offline tests pass on every advertised platform, no unexplained skips or failures. Native scope acceptance, rule validation 88/88 (48 positive, 40 negative; 38 rule/language pairs), KP.7.3 production parity against frozen 208-case benchmark, parser probe and fixed corpus benchmark executed on final tag. Keep evidence of OS, architecture, versions, digests, output and exit codes. Do not confuse a configured CI job with an executed pass.
- [ ] **Security and privacy:** No unresolved release-blocking defect in Sentinel itself (e.g. credential exposure, unauthorized target access, unverified executable installation, cross-project leakage, destructive behavior, unsafe report publication or false success). Run and review a self-assessment; findings are review candidates, not automatically confirmed defects. No application code execution, undisclosed source transfer or automatic source remediation. Explicitly disclose advisory-network behavior and residual scanner limits.
- [ ] **Bounded detection acceptance:** Review B029 and four safe-alternative matches once; correct genuine scoped defects that are essential to stated claims or record them as explicit limitations accepted by owner. Preserve existing rule-development controls and current fixed benchmark case identities; no unexplained detection losses or new false positives on unchanged cases, no worsening of evidence completeness without documented rationale and sign-off. All four requested scanner executions accepted; retain 136-case corpus and observed/evidence-conditioned results. For the beta, use this baseline as a non-regression floor, not a marketing accuracy threshold or a demand for 100% recall. Advisory changes evaluated separately. Do not alter labels or exclusions to pass. Third-party label review and broader benchmark accuracy targets belong to future commercial assurance work, not this proposed beta gate.
- [ ] **Bounded coverage acceptance:** Reconcile selected inventories and native execution evidence; report partial/unknown/skipped states explicitly. Semgrep native target/skip/warning reconciliation; Gitleaks accepted scoped execution plus positive controls, unknown no-finding paths remain unknown; OSV supported literal identities vs unresolved/native package evidence; Zizmor attributed configured audit-loop evidence. Preserve known two project parser warnings and four benchmark partial cases unless a genuine approved correction exists. No warning suppression or fabricated clean states. No claim of full analysis coverage. This is an explicit proposed change to the original release gate, requiring owner approval.
- [ ] **Distribution and legal:** Review rule provenance, third-party notices, licenses, commercial-use restrictions and distribution rights; existing PolyForm Noncommercial terms unchanged unless separately approved. Publish only clean source/release artifacts, checksum, version, release notes, quick start, supported-platform matrix, known limitations and security reporting instructions. Audit release history and artifact contents for private project/customer references. Review distribution rights before bundling third-party binaries.
- [ ] **Owner release decision:** Final release candidate tested from a clean checkout, evidence archived, open issues classified and accepted, no mandatory blockers remaining. Approve exact tag and artifact for publication. No new feature scope between release candidate and release except blocker fixes.

## 4. Stop rule and backlog discipline

P0/P1 release blockers: Sentinel safety/security or data integrity, misleading success, broken documented core workflow, unverified runtime, failure on a claimed platform, failed mandatory acceptance, or legal/distribution blocker. Fix and revalidate the affected gate. No unrelated refactor.

P2 known limitations: bounded scanner false positives/negatives, documented parser limitations, incomplete native evidence, optional UX or performance improvements, broader platform support not advertised in the beta. Document impact and workaround where available. Defer by default; owner may elevate an issue if it invalidates an explicit product claim.

P3 enhancements: new scanners, new rules/languages, expanded intelligence feeds, managed AI, dashboards, rich history, new export formats, further automation and optimizations. Backlog only. Do not initiate another development phase without a specific accepted user need or release-blocker rationale.

The release is done when all mandatory gates pass, not when the backlog is empty. No new gate after freeze unless required by a genuine safety, integrity, licensing or explicit release-claim issue. A failed gate blocks the relevant advertised scope; do not silently waive it to meet a date.

## 5. Final bounded work package

Combine the remaining SENT-STD.4–7 work into **SENT-REL.1 — Release Closure**: one existing-workflow audit and blocker-only correction pass, platform qualification for the chosen advertised scope, documentation/legal/distribution, and final candidate acceptance. Preserve the existing roadmap as a post-release backlog; do not delete existing safety requirements. Separate stable-platform completion from beta publication only with owner approval.

## 6. Post-release feedback

Use GitHub Issues for bug reports and feature requests, with a private security contact/disclosure process; no real secrets or private source in public reports. Suggested first cohort: 5–10 developers across available qualified platforms. Ask whether installation succeeds, scans are understandable, findings are useful/actionable, and what single improvement would matter most. Review feedback after the first cohort or two weeks; prioritize repeated observed problems over speculative features. Patch security, integrity and core workflow regressions first. Future releases can expand rule effectiveness, native platform coverage, advisory intelligence, UX and resource benchmarks based on evidence.

## 7. Approval record

- First release name/tag and supported platform scope: pending owner approval.
- Bounded coverage and benchmark floor replacing the original exhaustive release gate for beta: pending owner approval.
- Rule/advisory provenance and distribution/legal review: pending.
- Final release candidate and publication authorization: pending.

This proposal does not change any existing production rules, scanner approvals, code, benchmark labels, legal terms or release gates.

## 8. CI/CT release closure (SENT-REL.1)

- [ ] Verify the documented headless pipeline invocation with approved scanners on every advertised platform. Confirm exit 0/1/2, report-failure precedence, explicit target selection and no automatic installations or report uploads. Keep CI evidence private.
- [ ] Existing headless CLI is the integration boundary; no custom CI plugin, SARIF export, policy server or other automation feature is required for the beta.

The owner has requested finalization and CI/CT readiness. Scope of supported platforms, bounded-coverage policy, benchmark floor and publication still require explicit approval. This is not approval to weaken existing gates or publish a release.

### Benchmark review disposition (proposed)

Reviewed the actual fixed corpus sources and native case outcomes once. B029 logs a credential through `logging`'s `extra` mapping; the current rule matches direct `api_key`/`credential` keyword arguments, so this is a documented detection gap, not a failed execution. B027 is a fixed URL with a timeout and disabled redirects, while the outbound rule deliberately flags selected request calls for review. B031, B063 and B067 use fixed redaction markers; the current logging rules deliberately match broad credential-related call sites rather than proving sensitive content. These are real benchmark disagreements, not grounds for changing labels or hiding findings. Recommend keeping all five as documented limitations for the beta (owner acceptance required). No rule changed, no new benchmark iteration required solely to optimize this score. A public claim of comprehensive credential-logging detection would not be supported.
