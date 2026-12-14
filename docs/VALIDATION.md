# SENTINEL — Validation and release acceptance

Version: v0.8.0 | Black < Smith Labs

## Existing qualification evidence

[Release evidence](RELEASE_EVIDENCE.md) distinguishes measured native results, owner-confirmed results and pending final-tag checks. Native rule validation on macOS ARM64 / Semgrep 1.189.0 passed 48 positive and 40 negative assertions (29 rules, 38 language pairs). The owner reported the full 44-group beta regression passed after restoring the reviewed workflow. The final successful operator JSON was not supplied. Neither historical evidence nor a version bump qualifies a fresh installation.

## Reproduce checks

```sh
python3 -B security/tests/run_standalone_regression.py --json
./sentinel.sh --no-interactive verify
./sentinel.sh --no-interactive rules inspect --json
./sentinel.sh --no-interactive rules validate --json
```

Expected full offline suite: 44 groups, 561 tests from the previous recorded inventory (actual counts in the new JSON); no failed or skipped groups. Native rule fixtures are unsafe-looking by design; scan, never execute them. Run native acceptance and production parity using the [benchmark guide](security/tests/benchmark/README.md) and approved host-specific runtime. Original exact-hash reference JSONs remain private; do not substitute recreated evidence. The legacy baseline runner is not the promoted-production parity runner. OSV queries require explicit authorization. Offline success does not establish native detection or full source coverage.

## Platform and release policy

The macOS ARM64 existing installation is the native evidence baseline. Linux x86-64 offline application checks do not qualify its native scanner runtime; Intel macOS, Linux ARM64 and WSL2 require host-specific qualification. Native Windows is unsupported. The owner must approve the final public scope, detection and coverage policy; the broader stable-platform requirement is not silently waived. The historical release checklist is retained privately. The mandatory gates below remain open until supported by exact release evidence; no gate was weakened by documentation consolidation.

## 3. Mandatory release gates (binary pass or block)

- [ ] **Scope and policy approved (owner):** Approve first-release platform scope, bounded evidence policy and benchmark acceptance below. Existing exhaustive-coverage gate remains in force until expressly superseded for the public release. No automatic waiver.
- [ ] **Clean installation and managed runtime:** From a clean distribution on each advertised OS/architecture, install using documented commands; verify correct versions, approved publisher/hash-lock provenance and receipt integrity; exercise update/repair and rollback or documented recovery; tampered or unapproved artifacts fail closed. No private paths, credentials or local approvals embedded in distribution.
- [ ] **Functional workflow:** Fresh user can select a disposable project, run the supported scan profiles, inspect actionable reports, regenerate retained reports and access history. Smoke-test two disposable projects for isolation and persistence; invalid path, unavailable scanner, timeout/cancel and failure preserve honest status and previous valid evidence. No new project-management or history features required.
- [ ] **Regression and native qualification:** All registered offline tests pass on every advertised platform, no unexplained skips or failures. Native scope acceptance, rule validation 88/88 (48 positive, 40 negative; 38 rule/language pairs), KP.7.3 production parity against frozen 208-case benchmark, parser probe and fixed corpus benchmark executed on final tag. Keep evidence of OS, architecture, versions, digests, output and exit codes. Do not confuse a configured CI job with an executed pass.
- [ ] **Security and privacy:** No unresolved release-blocking defect in Sentinel itself (e.g. credential exposure, unauthorized target access, unverified executable installation, cross-project leakage, destructive behavior, unsafe report publication or false success). Run and review a self-assessment; findings are review candidates, not automatically confirmed defects. No application code execution, undisclosed source transfer or automatic source remediation. Explicitly disclose advisory-network behavior and residual scanner limits.
- [ ] **Bounded detection acceptance:** Review B029 and four safe-alternative matches once; correct genuine scoped defects that are essential to stated claims or record them as explicit limitations accepted by owner. Preserve existing rule-development controls and current fixed benchmark case identities; no unexplained detection losses or new false positives on unchanged cases, no worsening of evidence completeness without documented rationale and sign-off. All four requested scanner executions accepted; retain 136-case corpus and observed/evidence-conditioned results. For this bounded release, use this baseline as a non-regression floor, not a marketing accuracy threshold or a demand for 100% recall. Advisory changes evaluated separately. Do not alter labels or exclusions to pass. Third-party label review and broader benchmark accuracy targets belong to future commercial assurance work, not this proposed release gate.
- [ ] **Bounded coverage acceptance:** Reconcile selected inventories and native execution evidence; report partial/unknown/skipped states explicitly. Semgrep native target/skip/warning reconciliation; Gitleaks accepted scoped execution plus positive controls, unknown no-finding paths remain unknown; OSV supported literal identities vs unresolved/native package evidence; Zizmor attributed configured audit-loop evidence. Preserve known two project parser warnings and four benchmark partial cases unless a genuine approved correction exists. No warning suppression or fabricated clean states. No claim of full analysis coverage. This is an explicit proposed change to the original release gate, requiring owner approval.
- [ ] **Distribution and legal:** Review rule provenance, third-party notices, licenses, commercial-use restrictions and distribution rights; existing PolyForm Noncommercial terms unchanged unless separately approved. Publish only clean source/release artifacts, checksum, version, release notes, quick start, supported-platform matrix, known limitations and security reporting instructions. Audit release history and artifact contents for private project/customer references. Review distribution rights before bundling third-party binaries.
- [ ] **Owner release decision:** Final release candidate tested from a clean checkout, evidence archived, open issues classified and accepted, no mandatory blockers remaining. Approve exact tag and artifact for publication. No new feature scope between release candidate and release except blocker fixes.

## Stop rule

Only release-blocking defects justify source changes. Preserve strict exit semantics, integrity/authorization, private evidence, bounded coverage and detection limits. Do not publish until the owner reviews the final commit and artifacts, resolves or explicitly approves outstanding scope/policy decisions, and accepts the remaining release gates. The local Git tag and hosted publication are separate actions.
