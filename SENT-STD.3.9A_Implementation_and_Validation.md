# SENT-STD.3.9A — Coverage evidence enhancement

**Black < Smith Labs | BLACKSMITH SENTINEL | v0.7.1 | 2026-12-12**

## Scope and status

Implementation increment against SENT-STD.3.9. Preserve the existing scanner registry, execution planner, scope, fingerprints, normalized findings, approvals and report lifecycle. No scanner or rule upgrades, dependencies, external service changes or licensing changes. This does not close the actual analysis coverage release gate.

| Work package | Result |
|---|---|
| 3.9A.1 Gitleaks native evidence investigation | Reviewed v8.30.1 source. Path-start trace is emitted before opening; skips/read errors can occur later. Trace can contain sensitive finding material. |
| 3.9A.2 Gitleaks coverage enhancement | Complete bounded selected-path persistence and explicit unknown status. Native completion channel not implemented: stock reviewed output does not support safe per-file completion evidence. Remains open. |
| 3.9A.3 Missing manifest diagnostics | Identify include-only, empty, unsupported, unavailable, bounded and direct-source-missing states. Includes classified, never recursively resolved by Sentinel. Exact target causes require local rerun. |
| 3.9A.4 Unresolved identity diagnostics | Count fixed labels missing ecosystem/name/version or invalid identity; retain original finding normalization. |
| 3.9A.5 Expected identity reconciliation | Bounded literal Python pins and npm v2/v3 resolved entries compared against native per-source identities. Not a package solver or advisory attestation. |
| 3.9A.6 Zizmor completion evidence | Pinned 1.32.0 clean info-log parser with explicit path reconciliation. Native acceptance pending; unknown on unrecognized logs. |
| 3.9A.7 Scalable evidence | Private content-addressed JSONL sidecar, 32 MiB cap; 64 KiB preview; digest/size/count verification and referenced history. |
| 3.9A.8 Reporting consistency | Unknown and finding-only states keep check coverage incomplete for every scanner; execution/evidence/analysis separate. |
| 3.9A.9 Validation | 402/410 distinct tests across 35/36 groups completed; eight lifecycle tests interrupted. Native acceptance blocked before execution. Local parity/performance validation pending. |

## Native source capability review

- Gitleaks v8.30.1 `sources/files.go` and `sources/file.go`: file selection, open and fragment processing are separate. `detect/detect.go` includes trace messages containing sensitive finding material. No new trace logging, per-file process fanout, or scanner replacement.
- Zizmor v1.32.0 `crates/zizmor/src/main.rs`: emits info completion after the configured audit loop; `registry/input.rs` defines local presentation paths. The parser intentionally does not accept arbitrary diagnostic text, unreviewed versions, relative/unattributed completion records or malformed logs as proof. A valid completion does not establish all possible rules ran.
- OSV all-package output is inventory evidence; the scanner's best-effort version extraction and actual advisory coverage remain distinct. Sentinel does not create a complete dependency denominator from nonliteral declarations.

Reviewed upstream references:
- https://github.com/gitleaks/gitleaks/blob/v8.30.1/sources/files.go
- https://github.com/gitleaks/gitleaks/blob/v8.30.1/sources/file.go
- https://github.com/gitleaks/gitleaks/blob/v8.30.1/detect/detect.go
- https://github.com/zizmorcore/zizmor/blob/v1.32.0/crates/zizmor/src/main.rs
- https://github.com/zizmorcore/zizmor/blob/v1.32.0/crates/zizmor/src/registry/input.rs
- https://google.github.io/osv-scanner/output/
- https://github.com/google/osv-scanner/blob/v2.7.1/docs/supported_languages_and_lockfiles.md

## Evidence storage and limitations

New status metadata identifies a relative content-addressed inventory filename, SHA-256, bytes, record count and truncation. A private inventory is published only after accepted batches and final input fingerprint validation. Existing report writes and ledger updates remain independently atomic, not a transaction. Interrupted publication can leave unreferenced inventory files; cleanup/retention is a separate lifecycle task. No raw native diagnostics or dependency declarations are persisted by the new collector. The verifier checks a bounded file using the existing no-follow reader. Local digest matching is not authentication of the status ledger.

The per-manifest OSV subset is subject to 10,000,000 bytes per manifest and 32 MiB total inspection. Python version equality is literal; markers, ranges, options, hashes, direct references and complex declarations remain outside the comparable subset. npm v2/v3 entries with optional, link or alias semantics remain outside the subset. No new parsing is interpreted as an authoritative installed dependency inventory. An include-only source is still unknown when absent from native output. Zizmor clean-log grammar is intentionally narrow; if an approved scanner emits other informational/warning lines the channel may remain unknown until reviewed. Native fixtures are the required validation of the actual log format.

## Regression evidence

Eight new tests in `test_source_coverage.py`: literal requirements, include target classification, unresolved field reasons, npm literal subset, inspection limits, reviewed workflow logs, sidecar caps/tamper/symlink handling, Gitleaks unknown semantics and referenced history. The existing runner test also checks sidecar publication. 19/19 coverage and 33/33 scanner execution tests passed. 402 distinct tests completed in 35 groups, 0 skipped in completed groups. The full attempt was interrupted at the development time limit; separate group runs were used. The eight-test internal lifecycle group was also interrupted and must be rerun locally. Native harness blocked at approved runtime readiness; no scanner was installed or upgraded.

## Operator acceptance

From the installation root, apply the delta and run:

```sh
python3 -B security/tests/run_standalone_regression.py
./sentinel.sh verify
./sentinel.sh rules validate
python3 -B security/tests/native_scope_acceptance.py --yes --with-osv
./sentinel.sh scan quick --target /path/to/project --yes
```

Expected regression inventory: 410 tests, 36 groups. Native fixture: Semgrep equivalent targets and findings, Gitleaks positive markers and complete selected-path inventory with unknown clean files, Zizmor attributed workflow completion, OSV two literal identities and indirect manifest classification. OSV network permission is explicit through `--with-osv`. Native acceptance may fail if the actual log format or dependency extraction differs; do not waive this without review. Compare two saved quick-assessment snapshots with `security/tests/compare_assessments.py` and review durations. Provide the new status and summary, particularly OSV coverage diagnostics and workflow inventory. The full actual analysis gate is not closed by an otherwise successful regression or native fixture run.
