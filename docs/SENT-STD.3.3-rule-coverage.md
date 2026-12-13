# SENT-STD.3.3 — Local rule coverage and provenance

**Historical milestone only.** For the current v0.8.0-beta.1 inventory (29 rules, 88 native assertions), use [RULES.md](../../RULES.md). Counts and pending states below are intentionally preserved as history.

File purpose: Exact configured rule inventory, limitations and native acceptance. Version/date: SENT-STD.3.3 / 2026-12-12. Company: Blacksmith Labs. Owner: Habip.D.

## Scope

The inspected cumulative SENT-STD.3.2 source contains 13 local Semgrep rules, two custom Gitleaks rules (plus built-in signatures), and no dedicated general code-quality pack. This milestone retains all existing rule IDs, makes project-specific wording generic, and refines six existing categories. The existing local files are the implementation basis, not evidence of legal ownership. No external rule definitions or registry packs were imported. The refinements and fixtures were written for this update. Copyright holder and original rule/fixture provenance and redistribution rights still require owner review under SENT-LIC.1 / SENT-STD.6. Neither a matching digest nor a local file proves redistribution rights.

## Semgrep inventory

All rules are WARNING, review-oriented and intrafile. They do not prove reachability, trust-boundary violation or exploitability. The shared JS/TS rules are counted once in the 13 total. Native matching has not yet been validated for these revisions.

| Existing ID (prefix `sentinel.`) | Refinement / retained scope | Main limitation |
|---|---|---|
| python-shell-command | Add `os.system` / `os.popen` to existing shell-enabled subprocess match | No data-flow proof; other command execution APIs not established |
| python-pickle-load | Retain pickle load / loads | No input trust analysis |
| python-unsafe-yaml-load | Exclude explicit SafeLoader and CSafeLoader forms from yaml.load review | Indirect loader resolution and native negative controls pending |
| python-weak-hash | Retain MD5 and SHA-1 review | Legitimate non-security hashes may match |
| python-file-path-from-input | Add Path(...).read_text to read_bytes | Does not establish actual path traversal |
| python-sql-string | Add dynamic cursor-like execute calls to text patterns | No database API or taint proof; broad execute matches need review |
| python-unbounded-url-fetch | Add requests/httpx POST to GET review | Does not establish SSRF, redirects or missing timeout; safe requests may match |
| python-secret-log | Retain selected keyword argument patterns | Other logging forms and data flows not covered |
| python-jwt-unverified | Retain literal disabled signature verification patterns | No complete JWT authorization/configuration audit |
| frontend-dangerous-html | Retain self-closing JSX dangerous HTML property pattern | Other DOM sinks and JSX forms not established |
| frontend-token-log | Retain selected console token/API-key patterns | Other logging methods not covered |
| frontend-unsafe-window-open | Retain two-argument literal _blank navigation pattern | Other invocation forms not established |
| frontend-dynamic-eval | Add new Function to eval review | No input trust proof |

## Other scanners and gaps

- Gitleaks custom IDs `sentinel-llm-key-assignment` and `sentinel-stripe-or-jwt-secret-assignment` are unchanged. `useDefault = true` retains built-in signatures, not counted here. The baseline and exclusions are unchanged.
- OSV dependency advisories and Zizmor workflow checks are unchanged. Neither is a general source-code-quality engine.
- No dedicated detection of broad authorization/access-control errors, insecure business logic, generic Python eval/exec, TLS settings, CORS, general XSS sinks, or systematic cross-file taint analysis is established by this pack. Existing rules may flag individual related patterns; this is not full category coverage.
- No independent style, complexity, dead-code, type-checking or general maintainability rules. Broader security and quality packs need explicit source/rights review, candidate selection, native tests and a controlled lifecycle (SENT-INT.5). Rule-specific benchmark results and real file coverage are SENT-STD.3.10/3.9 release gates respectively.

## Local acceptance (SENT-STD.3.3A)

Run from the Sentinel installation root on a host with an approved managed Semgrep installed:

```sh
./sentinel.sh rules validate
```

For machine-readable evidence use `./sentinel.sh rules validate --json`. This replaces the previous direct `semgrep --test` invocation that triggered an `IndexError` in Semgrep 1.189.0's config/test path pairing. Native `semgrep scan` runs on isolated copies of the bundled config and fixtures, and Sentinel reconciles the native JSON rule IDs and start lines with the existing annotations. See the root README for expected counts, strict acceptance conditions and the evidence location. No scanner update, repair, integrity override, rule changes or additional Python dependency are required. CLI flags reference: https://semgrep.dev/docs/cli-reference .

The fixtures contain unsafe-looking source by design. **Do not execute or import them.** `ruleid` specifies an expected match and `ok` specifies a negative control for a particular rule. All 13 IDs, 17 rule/language pairs, 26 positive annotations and 19 negative annotations must be evaluated with all three fixtures present in scanned-path evidence. Keep the release gate open if any assertion or native execution check fails. Offline synthetic-output tests are not native matching tests. This suite is narrower than the full SENT-STD.3.10 benchmark.

Then run a normal Sentinel Semgrep assessment against an authorized external test project and your intended backend. Confirm the rule config fingerprint and current report state. A scan completion does not establish file-level analysis coverage; inspect discovery and later SENT-STD.3.9 reconciliation. Compare findings with prior results privately; do not commit project-specific paths or source evidence into the public repository.
