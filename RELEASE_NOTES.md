# BLACKSMITH SENTINEL v0.8.0-beta.1 — Internal beta

**13 December 2026 | Black < Smith Labs | Owner: Habip.D**

Feature freeze accepted. Intended for continued internal evaluation on the existing qualified development installation. No GitHub tag, public release, LinkedIn announcement or publication has been created or authorized. Public and stable-release acceptance remain separate.

## Capabilities and changes

- Four managed native scanners: Semgrep source/quality, Gitleaks working tree and explicit Git history, OSV-Scanner dependency advisories and Zizmor workflow audits. Quick/full/individual modes; offline deterministic AI reference controls only (not target AI security testing).
- Reviewed version discovery, SHA-256 and wheel-lock verification, approved install/update/repair, rollback/recovery diagnostics, independent scanner environments and explicit authorization. No automatic update or scan on menu entry.
- Canonical project scope, multi-project registration and named profiles; bounded discovery, batching, coverage evidence, retained history and private Markdown/JSON reporting. No target execution, automatic remediation, external LLM or server.
- 29 local Semgrep rules (25 security, four quality). Eight Cloudflare-informed rules extend JWT time/identity checks, TLS verification, unsafe YAML loading, dynamic DOM HTML sinks, Django autoescape, Flask debug and model remote-code trust. See [RULES.md](RULES.md) for exact IDs and limitations. All active by default for applicable Semgrep inputs. Original 21 rules and other scanner configurations unchanged.
- Production rule-ID preservation and rule-specific remediation, without weakening credential redaction. Native qualification now covers 88 assertions, 38 rule/language pairs.
- Action-oriented interactive result: severity, quality, current vs retained evidence, coverage, testing/development/administration actions and details on demand. Light/dark contrast, safe auto fallback, NO_COLOR, aligned rows and narrow-terminal wrapping. Existing non-interactive CLI, schemas and 0/1/2 exit contract unchanged.
- Offline regression workflow for manual dispatch and pull requests; POSIX CI matrix plus native Windows unsupported-host boundary. 44 registered groups. Actual hosted workflow execution not verified.

## Measured evidence

Native candidate benchmark: 30 -> 71 correct security detections (+136.67%) on 180 synthetic security scenarios, recall 33.33% -> 78.89%, no additional labelled false positives; CPU +5.24%, scanner wall +5.20%, child peak RSS +1.45%, worker peak RSS +2.77% (paired medians). Native production fixture validation passed 88/88. Operator reported production parity exit 0, local CI/CT smoke 0/1/2, UX approval and final regression pass. Exact evidence and boundaries in [RELEASE_EVIDENCE.md](RELEASE_EVIDENCE.md).

## Known limitations and supported-use boundary

Static review is not proof of exploitability or absence of vulnerabilities. Native parser limitations, unsupported languages, incomplete Gitleaks/OSV evidence, author-labelled benchmark limitations and advisory-network behavior remain. OSV may transmit package/version metadata; local source checks do not require external AI. Native Windows not implemented. macOS ARM64 existing installation exercised; Linux and other platforms require host-specific native qualification. Fresh archive contains older reviewed scanner pins and no operator runtime/approvals. Do not equate internal beta with public-release readiness or commercial-use permission. Existing [license](LICENSE.md), [notices](THIRD_PARTY_NOTICES.md) and [release gates](RELEASE_DOD.md) remain intact.

For an existing installation apply the version/docs delta only; preserve approved scanner pins and report history. For a clean install use the standalone source archive, provision trusted runtimes separately and follow the operator manual. Publication explicitly deferred.
