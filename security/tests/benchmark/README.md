# SENT-STD.3.10 — scenario-labelled detection corpus v2026-12-13.1

Black < Smith Labs · Owner: Habip.D · 2026-12-13

This fixed synthetic corpus is separate from the native rule-development fixtures. It is newly authored and labelled by scenario, **not** externally adjudicated, blind to the existing rules or statistically representative. JS/TS pairs intentionally reuse constructs to test portability; do not count them as independent statistical observations. The four parser-stress cases are a separate known-compatibility partition. No external executable code, real credentials or customer data are included. Never execute or install any fixture, including the dependency versions or workflow snippets.

| Domain | Positive | Negative | Total |
| --- | ---: | ---: | ---: |
| Semgrep security review (17 rules) | 46 | 46 | 92 |
| Semgrep code quality (4 rules) | 14 | 14 | 28 |
| Gitleaks (2 local assignment-marker rules) | 4 | 4 | 8 |
| OSV (one selected advisory) | 2 | 2 | 4 |
| Zizmor (template-injection audit) | 2 | 2 | 4 |
| Total labelled scenarios (not pooled accuracy) | 68 | 68 | 136 |

Each case has one target path, one designated rule/advisory, one binary label, one rationale and a scenario category. The label concerns that hazard, not all possible issues in the file. Rule definitions may deliberately match safe contextual cases for manual review; a semantic false positive is not necessarily a rule defect. A missed alternate API is a benchmark detection gap, not a contradiction of a rule's documented narrow scope. Labels require owner/independent expert review before release thresholds are adopted. The corpus and digest must not be changed in response to benchmark scores without a new reviewed version; preserve previous benchmark evidence.

- Semgrep: direct and variant positives, safe-alternative and contextual negatives, plus four known parser-stress cases. All 21 local rules and 29 catalog rule/language pairs represented. 52 Python snippets and 68 JavaScript/TypeScript/JSX snippets. A case matches if its designated rule is reported at that file; line-level localization is not measured. Other-rule matches are outside the declared label scope and counted separately, not automatically false positives. No source execution.
- Gitleaks: artificial long assignment markers and negative short/non-target assignments. Measures the two shipped custom rules, not real credential validity or the entire built-in rule set.
- OSV: PyPI `requests` 2.30.0/2.31.0 affected; 2.32.4/2.32.5 outside the affected range of **GHSA-9wx4-h78v-vm56 / CVE-2024-35195** only. Other advisory identities are outside label scope. Basis: upstream maintainer advisory, https://github.com/psf/requests/security/advisories/GHSA-9wx4-h78v-vm56 (reviewed 2026-12-13). Native responses may contain other advisories or change; no pinned database or installation. Do not interpret fixed versions as vulnerability-free.
- Zizmor: two event-title template expansion cases and two quoted environment-variable alternatives. Basis: https://docs.zizmor.sh/audits/#template-injection (reviewed 2026-12-13); offline audit only, not all CI/CD hazards.
- Offline AI and Git history not benchmarked in this increment; existing reference checks are not target-application detection metrics.

## Run

From the installation root:

```sh
python3 -B security/tests/run_detection_benchmark.py --yes > sentinel-benchmark-local.json
python3 -B security/tests/run_detection_benchmark.py --yes --with-osv > sentinel-benchmark-all.json
```

Choose one command; the second includes authorized OSV advisory queries, which may transmit the four artificial package/version declarations. `--scanner semgrep` (repeatable) restricts to a subset. No arbitrary source or corpus path is accepted. Scans run in separate private temporary synthetic targets under the existing operation lock with normal managed-runtime verification and normal production rule configuration. No project registration, installation, report history or approval changes. The JSON is emitted on stdout; shell redirection is optional and operator-controlled. Native logs and normalized temporary reports are discarded. Only explicit case IDs, labels, result states, counts, rationales, source digests, accepted runtime/config fingerprints and timing survive in the benchmark output. No raw scanner output or fixture source is emitted. Isolation is not an OS sandbox.

## Interpretation

`observed_output` evaluates the binary presence of a designated finding in an accepted report. Duplicate records are counted separately but never inflate binary TP/FP. An absent expected hit on a partial or unknown path is an output-level miss; an absent negative is a report-output TN, **not** verified clean coverage. `evidence_conditioned` excludes partial/skipped/unknown cases (except positive finding-location evidence for Gitleaks hits); OSV requires matching literal identity and no unresolved package records. The conditional metrics still do not establish full rule execution, advisory completeness or exhaustive analysis. Unmeasured positives and negatives are separately reported. A zero denominator yields `null`, never an artificial 100% or 0%. No pooled accuracy across scanner domains. Results can be reviewed by rule, language, rule/language, scenario, label domain and partition. Precision = TP/(TP+FP), recall = TP/(TP+FN), F1 = 2TP/(2TP+FP+FN), FPR = FP/(FP+TN). Compare only compatible corpus, runtime, configs, selection and advisory conditions. No fixed advisory snapshot; compare OSV separately.

Execution success (`measured`, exit 0) means requested scanner output and evidence were accepted, not that detection objectives passed. `review_required` indicates output misses, unexpected matches, unmeasured conditioned cases or failed executions. Unselected scanners are explicitly `not_selected`; failure or rejected evidence produces unmeasured cases rather than fabricated FN/TN. Incomplete execution returns exit 2. No thresholds are approved or applied, and the original mandatory coverage/effectiveness release gates remain unchanged. Native-batch time, per-scanner wall time and OS child CPU usage are measured; peak memory, cold/warm repetitions, statistical runtime distributions and cross-host equivalence are not measured in this increment.
