# SENT-STD.3.10 — scenario-labelled detection corpus v2026-12-13.1

**v0.8.0:** the 29-rule configuration is active. Historical baseline commands and references below are preserved for reproducibility; use the production parity command at the end for this configuration. Original operator reference JSON is retained privately, not shipped. See [release evidence](../../../docs/RELEASE_EVIDENCE.md). Historical milestone handovers refer to the operator archive.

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

## SENT-KP.2.1 — Frozen Cloudflare-derived P1 baseline (opt-in)

The legacy corpus `cases.json` and its digest are unchanged. `kp-p1-cases.json` adds 88 synthetic review-trigger scenarios, 44 positive and 44 negative, for KP-001 through KP-008. Combined corpus: 208 Semgrep cases (180 security review, 28 quality) and 16 unchanged other-scanner cases, 224 total. This mode selects only Semgrep so online advisory variability cannot affect the comparison. The legacy command and report remain unchanged when the opt-in flag is absent.

The new labels concern specific review triggers, not confirmed vulnerabilities or whole-file safety. Candidate `sentinel.kp.*` rule IDs are reserved mapping contracts, not implemented rules. KP-004 additionally accepts the existing `sentinel.python-unsafe-yaml-load` identity to measure relevant baseline overlap; other generic review warnings (e.g. outbound HTTP calls) are out of the new label scope. A case is binary even if multiple accepted rule IDs match. Existing evidence-conditioned scoring and selected-inventory reconciliation are preserved. The extension is separated by `kp_p1_extension`, with `legacy_semgrep_summary`, `kp_extension_summary`, and `by_kp_family` in accepted Semgrep results. These cases are not independent third-party adjudicated; JS/TS pairs are correlated. Review and freeze labels before candidate rule development; develop separate qualification fixtures, do not tune exclusively to these cases.

`kp-baseline-freeze.json` records exact corpus/config/inventory digests, with read-only archive inputs `kp-baseline-semgrep.yml.txt` and `kp-baseline-rule-inventory.json` (not production scanner configurations). The benchmark validates the active original config and inventory and the snapshots before, under the operation lock, and after the run. SHA-256 verifies consistency, not signed authenticity. The historical scanner version is reference only; the operator's current verified managed manifest, host and actual runtime are recorded when measured. Do not change hashes or revert approved scanner configuration to force a pass. If a mismatch occurs, preserve evidence and reconcile the actual local baseline before proceeding.

From the existing installation root, using the same supported Python interpreter and approved managed runtime as the previous benchmark:

```sh
./sentinel.sh verify semgrep
python3 -B security/tests/run_detection_benchmark.py --kp-baseline --yes > sentinel-kp-before.json
```

Use `.sentinel/venv/bin/python` instead of `python3` if that is the established application interpreter. Check exit status, `state`, `scanners[0].accepted`, `scanners[0].native_warnings`, `summary`, partition coverage, per-case outcomes, and recorded host/version/manifest/config/corpus hashes. Exit 0 means accepted measurement, not passing security criteria. Preserve output even on incomplete execution. No fixture source execution, downloads, LLMs, production report changes or candidate rule activation. The mode rejects `--with-osv` and non-Semgrep scanner selections. It is intentionally baseline-only: after rules change it refuses to run. A separately qualified candidate mode must use the exact same labelled corpus, stable mapping contract, and scanner/runtime conditions with a reviewed candidate catalog; do not disable the original freeze checks.

KP.2.2 must capture native results and resource evidence on the qualified operator host, including warm-up/repetitions and peak memory method. Existing timing captures wall and child CPU per run, not per-run peak RSS. Exact upstream Cloudflare commit resolution and independent label review remain prerequisites to rule engineering, not claims of completed native qualification. No upstream content is vendored.

### SENT-KP.2.3 — Repeated performance and resource baseline

Prerequisites: KP.2.1 and KP.2.1A applied; keep the original approved KP.2.2 `sentinel-kp-before.json` unchanged. Use the same interpreter, scanner version, host and approved manifest. Close other heavy workloads and keep power/thermal settings comparable. No installation or scanner update is required. Run from repository root:

```sh
./sentinel.sh verify semgrep
python3 -B security/tests/run_kp_performance.py \
  --reference sentinel-kp-before.json --runs 5 --yes \
  > sentinel-kp-performance-before.json
python3 -m json.tool sentinel-kp-performance-before.json > /dev/null
```

Do not redirect to the reference file. Check command exit status (0 = complete measurement, 2 = blocked/failed) before using the output. JSON syntax alone does not establish success: require `state: measured`, one warm-up and five measured samples (or the requested 5–20). Each invocation uses the original KP.2.1 CLI in a fresh Python process. The warm-up is saved but excluded from summary statistics. No OS cache flush or target execution; existing scanner deadlines, operation locks and approval checks remain in force. Progress is written to stderr and the structured output to stdout. No active scanner configuration or production reports are modified by the new orchestration.

Each sample records wall, child CPU, native batch, total benchmark and worker elapsed time, plus two separate OS RSS high-water marks in bytes. `waited_child_peak_rss_bytes` uses POSIX `getrusage(RUSAGE_CHILDREN).ru_maxrss`; it covers waited children, including scanner/version/setup processes and OS-accounted descendants. It is **not** scanner-exclusive or concurrent process-tree total RSS. `worker_peak_rss_bytes` uses `RUSAGE_SELF`; do not add the peaks or subtract successive high-water marks. Darwin returns bytes; Linux returns KiB, normalized to bytes. This is an explicit resource metric contract, not a claim to have measured aggregate memory. The measured host OS release and logical CPU count are recorded. Native macOS measurement is operator-only; Linux offline smoke tests verify the API and unit conversion.

The repeat report preserves reference SHA-256, frozen corpus and config hashes, scanner version, manifest identity, per-run native input fingerprint and case-evidence digest, timings, and measured-only median/min/max/mean/population standard deviation. It rejects drift in case identities, labels, matches, coverage states, counts, warnings, scanner version, manifest, host/Python or frozen inputs. Known partial TypeScript evidence is preserved as partial. Absolute temporary roots are part of the native fingerprint, so its value is recorded rather than compared across invocations; frozen source digests and case results are compared instead. If any run fails or drifts, no completed-series statistics are emitted; review the error and retained accepted prefix. The reference and manifest are checked again after the series. The new report is an empirical baseline, not a release gate. Future candidate comparison must use the same measurement contract, host and repetition protocol, and preferably alternate baseline/candidate runs using the archived pack. Aggregate process-tree memory, independent label review, real-project comparison and source revision pinning remain separate work.

### SENT-KP.3.2 — Inactive P1 candidate rules

Candidate pack is under `kp-candidate/`, not active `security/configs`. It is bound to the pinned Cloudflare source lock and exact candidate/fixture digests. No active rule, corpus or earlier runner changes. Use `run_kp_candidate.py` with the original byte-identical `sentinel-kp-before.json` and approved Semgrep 1.189.0. First run `--mode fixtures`, then (only after passing) `--mode abc`, with explicit `--yes`. See the private engineering archive for the historical implementation handover. A/B/C measurement is diagnostic only; no production promotion and no paired performance decision. This paragraph describes the historical pre-integration state; the eight rules are now in production. Do not change the frozen benchmark or original reference to make a failed candidate pass.

### SENT-KP.4.1 — JWT parameter-shadowing correction

KP.3.2A native fixture execution measured 33/34 correct, with D004 the sole false positive. The receiver/callee in a function parameter shadows its import. KP.4.1 modifies only KP-001 and KP-002 (same binding mechanism); the six other rule bodies, original 34 development fixtures, original production rules and 208-case frozen corpus are unchanged. Eight supplemental cases cover module and directly imported aliases with shadowed and unrelated parameters. Run all 42 development fixtures with the same approved Semgrep 1.189.0 before A/B/C. The proposed Semgrep scope patterns are not full Python name-resolution analysis; native qualification remains required, especially alias matching and potential over-exclusion. No benchmark-specific finding filtering or expected-label changes. Keep prior native outputs separately. See the private engineering archive for historical fixture qualification.

### SENT-KP.5.2 — Repeated comparative performance and memory (A/B)

Use the unchanged KP.2.2 and KP.5.1 native JSON reports and the qualified KP.4.1 candidate pack. The controller pins the exact uploaded report bytes, reconciles all A/B/C cases and native finding records, and validates the current frozen configuration. It invokes the existing candidate execution path for both A and B in fresh Python workers. No active configuration is written. Each worker retains the existing operation lock, native timeouts, managed runtime checks and disposable targets/report directories. The original KP.2.3 runner remains unchanged.

```sh
./sentinel.sh verify semgrep
python3 -B security/tests/run_kp_comparative_performance.py \
  --reference sentinel-kp-before.json \
  --abc-reference sentinel-kp-candidate-abc-kp41.json \
  --historical sentinel-kp-performance-before.json \
  --runs 5 --yes > sentinel-kp-performance-ab-kp52.json
echo $?
```

`--historical` is optional, and the historical statistics are context only. Do not overwrite or reformat the two pinned reference JSON files. One warm-up per variant, then five measured pairs by default (5–20 allowed), alternating AB/BA. For five pairs, A goes first three times and B twice; six pairs are an optional balanced alternative. Both variants must reproduce their own KP.5.1 case evidence, warning counts, coverage and normalized native records, not one another's detection results. Known partial cases and unadjudicated extra findings are retained. A/B output includes per-sample timings, separate OS RSS high-water marks, median/min/max/mean/population standard deviation, ratios of medians and within-pair percentage changes. Proposed limits: scanner wall and child CPU +20%, waited-child and worker peak RSS +25% relative to fresh A medians. Exit 0 means complete measurement, not promotion or threshold approval; inspect `all_within_proposed_limits`. Exit 2 retains the accepted sample prefix with no completed-series statistics. Keep failed JSON and terminal diagnostics.

Memory definition is the unchanged KP.2.3 POSIX method; waited-child RSS includes setup/version probes and OS-accounted descendants, not simultaneous process-tree aggregate memory. Python worker peak RSS is separate; do not add the two. New worker orchestration has additional reference/pack checks, so total/worker timing and worker RSS are not directly comparable to historical KP.2.3. Use fresh paired results for the decision. No cache flush, series-wide host exclusivity, or machine power/thermal control; avoid other heavy work while measuring. Report fingerprints and host metadata establish consistency, not a full machine identity or runtime attestation. See the private engineering archive for the paired measurement handover.


### SENT-KP.7.2 / 7.3 — Active production integration

The preceding sections document the historical baseline and inactive candidate phase. The active YAML is now exactly measured configuration B (SHA-256 `b4a1295c2900064f0f03bc2bb63aed60c36b0ff98c2d4000cc537ede9667162f`). The archived 21-rule YAML, archived inventory, freeze, candidate pack and all labels remain unchanged. The historical `--kp-baseline` and KP.2.3 commands intentionally refuse the promoted checkout; use the archived pre-integration checkout if that exact old runner path is required. The 13/21/8 diagnostic reads the pinned archive. Legacy benchmark mode retains its 120 Semgrep labels and now evaluates the active pack (not a frozen-before measurement); added-rule hits outside legacy labels are not credited. The A/B/C and paired runner can reconstruct A/C from verified snapshots and B from the active pack; reruns after integration have changed runner hashes and are new evidence, never replacements of historical JSON. 

For actual production parity use `run_kp_production.py --reference sentinel-kp-before.json --abc-reference sentinel-kp-candidate-abc-kp41.json --yes`. No candidate normalizer or config override is used. Native production report evidence must reproduce the B reference (111 native findings, four known warnings, identical case outcomes and coverage); all eight KP identities and current rule guidance must survive normalization and reporting. No release gate is evaluated. Use the full offline regression harness and `rules validate` separately; native operator results remain required.
