# SENT-STD.3.10 — Independent Detection Effectiveness Benchmark

Black < Smith Labs · Owner: Habip.D · 2026-12-13 · Product v0.7.1 unchanged

## Delivered scope

A separate, fixed scenario-labelled corpus and operator-only runner reuse the existing scanner registry, `_run_one` managed runtime validation, scanner contracts, scope discovery, normalized results, coverage collector, content-addressed inventories and installation operation lock. No changes to production rules, execution adapters, scanner pins, catalog, existing report policies, licensing or approvals. 136 cases, 68 positive and 68 negative; 120 Semgrep (92 security review / 28 quality), eight Gitleaks, four OSV and four Zizmor. All 21 local Semgrep rules and 29 rule/language pairs represented. Corpus hash `9a7767e22378ff17800d002b31c1620966b5106b406dc962a433fa4cde7daddb`. Labels and rationale are frozen before native measurement; no external adjudication or statistical representativeness claimed. Four known parser-stress cases separately identified. No private project content. Full methodology and scope in `security/tests/benchmark/README.md`.

| Work package | Status |
| --- | --- |
| 3.10.1 Architecture | Implemented |
| 3.10.2 Security labels | Implemented, independent owner review pending |
| 3.10.3 Quality labels | Implemented, independent owner review pending |
| 3.10.4 Per-scanner/rule/language results | Implemented, native measurement pending |
| 3.10.5 Metrics | Implemented and unit-tested |
| 3.10.6 Partial/unknown outcomes | Implemented with separate observed-output and evidence-conditioned ratios |
| 3.10.7 Performance | Wall/native batch/child CPU measurements implemented; no per-scanner peak RSS or repeated-run distribution |
| 3.10.8 Repeatable evidence and release gate | Versioned JSON and digests implemented; thresholds, independent review, native evidence and release gate acceptance pending |

## Validation

- Corpus: balanced 136 labels; 29/29 local rule/language pairs; discovery exact for all four scanners; 52 Python snippets parsed with `ast.parse`; 68 JS/TS/JSX snippets parsed with TypeScript 5.8.3 `createSourceFile`, zero syntax diagnostics (not semantic type checking, no fixture code executed).
- 16 new tests passed, including real fixture discovery and materialization, hash/sidecar integrity, malformed path refusal, mocked native integration using actual normalized evidence, explicit authorization, alias handling, duplicate hits, conditional metrics, no scoring failed/unselected scans and undefined denominator handling.
- 160 distinct tests passed across eight complete standalone regression groups (16 new + 144 existing). Another 11/11 assessment comparison/harness tests passed separately, for 171 distinct passing tests. The cross-project launcher/lifecycle test did not complete within development execution limits (combined invocation interrupted and 20-second isolated group timeout). It was not counted as passed or as a proven functional failure. No consolidated full regression claim. Expected local inventory 461 tests across 38 groups (previous expected 445 + 16).
- Development host native attempts for Semgrep, Gitleaks and Zizmor were blocked before scanner execution: approval/runtime check for Semgrep, missing managed binaries for Gitleaks and Zizmor. OSV not selected; no advisory queries. No actual precision/recall/F1 values measured here.
- Reconstruction: assembled earlier full-source archive and delivered deltas. The older STD.2 delta carried a transitional path adapter, so the standalone-enabled `sentinel/config.py` was restored from the supplied full-source archive for local validation; it is not part of this delta. Local operator checkout and verified native runtime remain authoritative. No installed scanner pins/locks copied into the delivery.

## Native acceptance

```sh
python3 -B security/tests/run_standalone_regression.py
python3 -B security/tests/run_detection_benchmark.py --yes --with-osv > sentinel-benchmark-all.json
```

Omit `--with-osv` for the three local scanners. Expected regression inventory 461/461, 38/38, zero skipped; not a claimed result. Benchmark state `measured` means successful requested executions, not accuracy acceptance; expected misses/contextual review matches and unmeasured cases need review. Provide JSON before selecting meaningful thresholds. Do not claim blanket zero false negatives, full analysis or security clearance. Release gate unchanged; explicit bounded coverage policy approval still needed. Parser limitation investigation closed for diagnostic scope: generic ampersand and inline import reproductions confirmed; eight expected empty-catch detections retained in fixtures, two project warnings unresolved. No further speculative rule rewrite.
