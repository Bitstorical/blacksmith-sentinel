# SENT-INT.5A — Rule Expansion Compatibility & Detection Validation

File purpose: Implementation handover and validation. Version/date: SENT-INT.5A / 2026-12-12. Company: Black < Smith Labs. Owner: Habip.D.

## Evidence and scope

The operator reported successful native scope acceptance for all four primary scanners and native Semgrep 1.189.0 validation: 39/39 positive matches, 31/31 negative controls, 29/29 rule/language pairs, zero native errors/skips. Comparing the two supplied consolidated Markdown reports by finding ID yielded 194 prior identities retained and nine added: seven code-quality findings and two missing-coverage entries. All 184 prior security identities remained. The seven new quality findings are review candidates, not adjudicated true positives. The two new partial-parsing warnings were in TypeScript/TSX inputs; their actual source content and native rule identities were not supplied. A shared commit ID does not establish identical source bytes. A specific parser defect or triggering rule is not established. Upstream Semgrep has documented TypeScript parser issue reports (e.g. https://github.com/semgrep/semgrep/issues/11871 and https://github.com/semgrep/semgrep/issues/12075); those are examples of limitations, not evidence that either issue caused the operator's warnings.

## Implementation

| Work item | Delivered scope |
|---|---|
| INT.5A.1 | Rule-level summary in consolidated JSON and Markdown; regenerate from retained results without a scan. Exact distribution of prior quality findings pending local regeneration. |
| INT.5A.2 | Reproduce warnings in explicit private source snapshots; root cause pending native comparison. |
| INT.5A.3 | Original 13 / expanded 21 / additions-only 8 differential test, exact SHA-256 binding of historical rule body; unchanged production pack. |
| INT.5A.4 | Two new synthetic TS/TSX compatibility fixtures exercising typed async functions, optional chaining, JSX, security and quality positive controls, with unexpected-match rejection. Not the unretrieved production source. |
| INT.5A.5 | Compare original matches and added rule matches as rule/path/line multisets; retain existing report IDs and classifications. |
| INT.5A.6 | Native rule ID/advisory per finding, current/historical counts, current catalog review purpose, limitations and local remediation guidance. |
| INT.5A.7 | Eight additional regression tests; native differential and local performance acceptance pending. |

`compare_rule_compatibility.py` reuses the approved native runtime and operation lock, existing standalone scope, bounded no-follow reading, `_command_semgrep`, `_execute_scanner`, `_normalize_semgrep`, and `CoverageCollector`. The three configurations are generated from the current catalog-bound YAML; the first 13 rule definitions are verified byte-for-byte against the historical body digest `18a00ea4c633809eb66a51c2df859b756da80987e0444a16e4c96ba09e54b690`. Rule pack size, source file size/count/aggregate size and scanner output are bounded. Config/source/manifest/approval changes and unexpected native identities/paths are rejected. All raw scanner output and source copies are temporary. The JSON emitted to stdout includes redacted relative paths, source digests, per-variant config digests, native version/approval, timings, normalized warnings, target states, counts and rule/path/line match comparisons. Treat it as private evidence. This is not an OS sandbox, complete scan of the original project, full analysis coverage, or guaranteed reproducibility of the earlier historical run. Project ignore configuration is not copied; IDs are normalized by the native flag. The test compares identical copied source bytes, not historical byte equality. Timing is a focused comparison and not a whole-project performance benchmark.

Report summary guidance is current shipped reference information, not a claim about the exact historical rule definition. The catalog is checked against current configuration; unrecognized or unavailable guidance remains explicit. Existing rule/quality classification and finding-ID generation are unchanged. No production rule changes, native fixture annotation changes, scanner upgrades, new scanner dependencies, exclusions, warning suppression, external rule downloads or target source modifications. No product version change (v0.7.1).

## Validation

429 distinct passing tests across 37 groups, zero skips in completed groups. The initial selected regression invocation hit the host execution limit after 20 passing groups. All remaining groups passed in separate invocations, with the internal lifecycle split across its seven-test and one-test class sets in fresh isolated snapshots. This is not one consolidated invocation. Eight new tests passed. The native compatibility command was invoked and blocked at runtime verification; no native acceptance of these new controls or project parser reproduction is claimed. No actual project source was available to this development host.

## Operator acceptance

From the updated installation:

```sh
python3 -B security/tests/run_standalone_regression.py
python3 -B security/tests/compare_rule_compatibility.py --fixtures --yes
./sentinel.sh report --target "/path/to/project"
python3 -B security/tests/compare_rule_compatibility.py \
  --target "/path/to/project" --file "src/example.ts" \
  --file "src/example.tsx" --yes
```

Expected full regression: 429/429 tests, 37/37 groups, zero skipped. Synthetic comparison: `state=matched`, four expected matches, zero unexpected; all selected inputs reported non-partial, original matches preserved, expanded added matches equivalent to additions-only. Native diagnostics may return `review_required` (exit 2) when warnings, incomplete targeting or mismatch exist. `blocked_or_failed` means no accepted comparison. If warnings reproduce with the original pack, investigate native parser/source compatibility; if expanded-only, investigate triggering rules or engine interaction using controlled evidence. If not reproduced, do not declare the original full-project warning fixed; compare source/config/environment and normal batch behavior. Keep findings and warnings rather than suppress them.

The original 70-assertion native validation remains relevant because its inputs are unchanged. The additional compatibility fixtures and actual source differential results are separate native acceptance gates. Regenerated reports use retained evidence and its existing freshness checks. No need for a full quick scan until the parser investigation indicates a change or an explicit new acceptance run is needed. Owner rule provenance and bounded coverage policy remain pending. SENT-STD.3.10 is the independent detection effectiveness benchmark, not replaced by these development fixtures.
