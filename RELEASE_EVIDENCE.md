# Internal beta evidence — v0.8.0-beta.1

**Date:** 2026-12-13 | **Owner:** Habip.D | **Company:** Black < Smith Labs

This report consolidates existing operator measurements and confirmations. It is not a new native execution, independent audit or approval for public distribution. Machine-readable aggregate: [release/evidence-summary.json](release/evidence-summary.json). Raw project reports, local paths, credentials, local runtime receipts and full operator evidence are deliberately not shipped.

## Detection: frozen author-labelled synthetic corpus

Configuration A = 21 rules; B = exact A + 8 new rules; C = 8 new rules only. All 180 security cases had native target evidence. The full 208-case set retains four pre-existing partial parser-stress cases. The original rule records and coverage did not regress; no new labelled false positives. Three additional out-of-label records were reviewed as legitimate review triggers without changing original labels: B010 unsafe YAML, K010 JWT identity, K022 JWT time. No independent holdout or real-project comparative baseline was measured.

| Security metric | A | B |
|---|---:|---:|
| True positives | 30 | 71 |
| False positives | 17 | 17 |
| True negatives | 73 | 73 |
| False negatives | 60 | 19 |
| Precision | 63.83% | 80.68% |
| Recall | 33.33% | 78.89% |
| F1 | 43.80% | 79.78% |
| P1 recall (44 positive, 44 negative) | 6.82% | 100% |

Correct credited detections +41 (+136.67% relative); missed scenarios -41 (-68.33% relative). P1 B = 44 TP / 44 TN; C = 41 TP / 44 TN / 3 FN (three original YAML cases). 42/42 development fixtures passed independently of the frozen benchmark; all eight candidate rules qualified on the development fixtures. These are corpus-specific results, not measured real-world accuracy.

## Performance: native macOS ARM64 / Python 3.12.13 / Semgrep 1.189.0

Five alternating measured pairs, two excluded warm-ups, 12/12 detection fingerprints matched their references. Each sample used a fresh worker. All four proposed median resource limits were met; these thresholds are diagnostic, not approved release gates.

| Metric | A median | B median | Change | Proposed limit |
|---|---:|---:|---:|---:|
| Scanner wall | 2.133 s | 2.244 s | +5.20% | +20% |
| Child CPU | 2.010018 s | 2.115268 s | +5.24% | +20% |
| Native batch | 1.230 s | 1.336 s | +8.62% | informational |
| Waited-child peak RSS | 119.67 MiB | 121.41 MiB | +1.45% | +25% |
| Worker peak RSS | 40.67 MiB | 41.80 MiB | +2.77% | +25% |

RSS measures separate OS high-water marks, not simultaneous scanner-tree RAM. Synthetic inputs, five pairs, no host exclusivity or power/thermal control. No performance optimization required by these results.

## Production and usability

| Item | Evidence and status |
|---|---|
| Active rules | Byte-exact B config SHA-256 `b4a1295c2900064f0f03bc2bb63aed60c36b0ff98c2d4000cc537ede9667162f` |
| Native fixture qualification | Operator JSON: 48/48 positive, 40/40 negative, 29/29 rules, 38/38 pairs, no native errors or skipped fixtures |
| Production parity | Operator rerun returned 0 after KP.7.3A; successful regenerated JSON not supplied, so detailed 208-case/111-record reconciliation is not independently rechecked here |
| Headless CI/CT | Local Semgrep smoke exits 0/1/2 verified by operator; finding report preserved full Flask ID and specific remediation; overall project coverage remained informational because other required checks were not run |
| Real-project smoke | 1,924 selected, 1,922 non-partial native-reported, two partial parse warnings, 23 relevant out-of-scope inputs, 31 review and seven quality records, 15.5 s, exit 2; operational behavior verified, project clearance not established |
| Assessment UX | Owner approved final UX.1.3A screenshot; no further UX development |
| Final regression | Latest uploaded JSON: 43/44 groups, 557 credited / 561 recorded tests; old workflow was sole failed group. Owner subsequently confirmed regression tests passed after exact workflow restoration. Final full JSON not supplied; do not claim independently verified 561/561 |
| Public release | Not authorized; internal evaluation only |

The two TypeScript parser warnings concern valid constructs under independent TypeScript parsing; no vulnerability identified at those lines. Preserve native coverage warnings and exit policy. Other project findings remain application-owner work, not a SENTINEL release feature.

## Distribution boundary

Operator's native Semgrep 1.189.0 evidence uses a different reviewed manifest and lock from the reconstructed source. The archive retains the original source manifest (macOS ARM64 1.187.0 lock) without inventing a new approved version. The update delta does not overwrite manifests, runtime approvals or local reports. Clean host install/repair/recovery, public platform/coverage policy, legal and provenance approval, hosted CI and public artifact approval remain open. See [RELEASE_DOD.md](RELEASE_DOD.md).
