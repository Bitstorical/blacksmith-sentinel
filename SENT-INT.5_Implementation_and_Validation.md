# SENT-INT.5 — Controlled Security & Code Quality Rule Expansion

File purpose: Implementation handover and validation. Version/date: SENT-INT.5 / 2026-12-12. Company: Blacksmith Labs. Owner: Habip.D.

## Scope and status

First bounded expansion implemented against SENT-STD.3.9A.1. The existing 13 Semgrep definitions are preserved and eight new locally authored review patterns are appended. The existing scanner registry, managed runtime, batch planner, input fingerprint, native fixture validator and report consolidation are reused. No scanner downloads, approval changes, automatic fixes, dependency locks, new languages, project-specific rules, external rule registries or license changes are introduced. Product version remains v0.7.1. The latest operator-reported coverage correction results are recorded separately; the exhaustive actual-analysis gate remains open pending owner policy and acceptance.

## Rule inventory

| Metric | Previous | Updated |
|---|---:|---:|
| Local Semgrep rules | 13 | 21 |
| Security review rules | 13 | 17 |
| Code-quality rules | 0 | 4 |
| Python rules | 9 | 13 |
| JavaScript rules | 4 | 8 |
| TypeScript rules | 4 | 8 |
| Rule/language pairs | 17 | 29 |
| Positive assertions | 26 | 39 |
| Negative assertions | 19 | 31 |

All security additions use WARNING, all quality additions INFO. They are review candidates, not automatically confirmed vulnerabilities or defects.

| Added ID (prefix `sentinel.`) | Category | Scope and limitation |
|---|---|---|
| python-unverified-tls-context | Security | Direct ssl._create_unverified_context calls; not proof of a live insecure connection. |
| python-insecure-temp-name | Security | Direct tempfile.mktemp calls; risk depends on subsequent use. |
| frontend-inner-html-assignment | Security | Direct innerHTML assignment; trusted or sanitized content can also match. |
| frontend-wildcard-message | Security | Direct window.postMessage with literal wildcard origin; does not establish sensitive content or receiver behavior. |
| python-quality-swallowed-exception | Quality | Bare except with pass; intentional best-effort code can match. |
| python-quality-mutable-default | Quality | Function definitions with empty list/dict defaults; intentional shared state can match. |
| frontend-quality-debugger | Quality | Explicit debugger statements; development code may be intentional. |
| frontend-quality-empty-catch | Quality | Empty named catch blocks; intentional ignored errors can match. |

The JavaScript rules also apply to TypeScript. The technical references are recorded per rule in the local inventory, including Python standard-library/tutorial documentation and MDN API/JavaScript references. New patterns and fixtures were authored locally, not copied from external rule packs. Reference links explain the technical concepts, not third-party rule licenses or approval. Existing provenance review obligations remain; owner review is pending for the additions. Configuration SHA-256 binds the descriptive inventory to the exact YAML bytes but does not authenticate the entire catalog. No registry activation or automatic updates are implemented.

## Reporting and architecture

The existing reporting parser recognizes the four shipped code-quality IDs and native config-path-prefixed equivalents, rather than trusting native severity or arbitrary metadata. The original native rule identity remains intact, and security finding IDs are unchanged by the classification implementation for the same native findings. JSON `finding_counts.code_quality_issue` and Markdown `Code-quality issues` are separate from potential/confirmed security vulnerabilities. A manually confirmed quality issue stays a quality issue. Scanner execution finding counts include both. The parity utility now includes quality IDs; changed rule-pack fingerprints make cross-revision scanner parity inconclusive by design. No claims of exact unchanged production findings are made until native runs are compared with appropriate rule-version context.

## Validation

- 421 distinct tests passed across 36 reviewed groups, with zero skips in the completed groups. Five added regression tests cover catalog provenance/classification, reporting and parity; existing fixture expectations were updated. The initial multi-group invocation reached the execution limit and exposed two groups with old rule counts, which were corrected and passed in a subsequent invocation. All remaining groups passed separately. No single consolidated full-run result is claimed.
- Existing native validator snapshot identifies 39 positive and 31 negative assertions and 29 rule/language pairs. These are expected native assertions, not native passes. The mocked validator and exact catalog/fixture checks passed. Native validation was invoked but blocked before scanner execution because an approved managed runtime was not available. No new scanner was installed.
- All added rules require successful native validation under the approved scanner on the target host. No actual project scan or performance comparison was performed for this increment. The earlier 3.9A.1 coverage results remain separate evidence.

## Operator acceptance

From the existing installation directory after applying the delta, run:

```sh
python3 -B security/tests/run_standalone_regression.py
./sentinel.sh verify
./sentinel.sh rules inspect
./sentinel.sh rules validate
```

Expected: 421/421 tests across 36 groups; native 39/39 positives, 31/31 negatives and 29/29 rule/language pairs; zero errors/skips/unexpected hits. If native validation fails, retain its diagnostics and correct the rule/fixture contract before project acceptance. Use `./sentinel.sh rules validate --json` for machine-readable evidence. After passing, run `python3 -B security/tests/native_scope_acceptance.py --yes --with-osv` and an ordinary quick assessment against an operator-selected project. Compare security and quality counts separately. A higher finding count is not itself an increase in precision or recall. Do not use cross-revision fingerprint equality as a requirement for an intentionally changed rule pack.

SENT-INT.5 first increment remains open for native acceptance and owner provenance review. SENT-STD.3.9 bounded coverage policy remains owner-approved only; SENT-STD.3.10 must measure effectiveness on labeled, independent fixtures with explicit true/false positives and negatives, not merely re-count this pack's development fixtures.
