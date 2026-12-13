# BLACKSMITH SENTINEL — first public beta release notes (draft)

Target tag: `v0.8.0-beta.1`. Status: release closure in progress, not published. Existing executable version: `v0.7.1`.

## Product

Standalone terminal security and code-quality review, developed for internal engineering at BLACK< SMITH Labs. Four managed scanners: Semgrep, Gitleaks, OSV-Scanner and Zizmor; 21 local source rules; local Markdown/JSON evidence; independent project context and retained history; synthetic offline AI reference checks. Headless commands support existing CI and continuous-testing workflows. No automatic updates, remediation, external AI service or public report uploads.

## Validation baseline

Owner confirmed all 467 previous regression tests passed. The closure increment adds two CLI exit-contract tests; 479 expected tests in 39 groups after ten additional UX tests, final consolidated confirmation pending. Previous native rule checks: 70/70. The 136-case author-labelled benchmark was measured on macOS ARM64; Semgrep observed precision 67.24%, recall 65.00%, F1 66.10% (security-review F1 60.00%, code-quality F1 85.71%); four parser-stress cases have partial native evidence. Smaller domain benchmarks are narrow; Gitleaks no-finding paths can remain unmeasured. These are synthetic results, not general product accuracy claims. The bounded coverage and benchmark acceptance policies have not been approved.

## Known limitations

Intrafile pattern-based source review; variants may be missed and review candidates can include safe contextual patterns. Native Semgrep 1.189.0 partial-parsing limitations were reproduced with raw JSX ampersands and inline TypeScript import types; retain warnings. OSV depends on advisory and supported manifest evidence. Offline reference checks do not assess the target application. Native Windows not implemented; Linux/WSL2 and additional architectures need host qualification. Do not promise support until the release matrix is signed off.

## Release closure

Final public distribution, legal/provenance review, clean install/update/repair/recovery and final tag acceptance remain pending. See [RELEASE_DOD.md](RELEASE_DOD.md). Do not publish this draft as a completed release until those criteria are satisfied.

## Feedback

Report bugs and feature requests through GitHub Issues once public, using minimal synthetic reproductions and no private reports. Follow SECURITY.md for private vulnerability disclosure. Source-available under PolyForm Noncommercial 1.0.0; commercial use outside the license requires separate written permission.

Terminal polish: BLACK< SMITH Labs wordmark, grouped assessment, scanner lifecycle, rule inventory, reporting, project scope and diagnostics menus. The retained-report overview is not a fresh security assessment. No automatic update check on menu entry.
