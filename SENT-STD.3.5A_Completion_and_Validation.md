# BLACKSMITH SENTINEL — SENT-STD.3.5A completion

Purpose: Consolidated implementation handover. Version/date: SENT-STD.3.5A — 2026-12-12. Company: Blacksmith Labs. Owner: Habip.D.

## Status and baseline

The available cumulative 3.5A.2 tree is the delta baseline. The operator previously reported native acceptance of 3.5A.1 diagnostic capture and 3.5A.2 recovery: the reviewed syntax warning did not stop later batches, three planned batches completed, 31 potential findings were retained and coverage remained incomplete. The scanner's native exit was 0 while Sentinel correctly returned 2. No private project names, paths, or source are included in this handover or the new fixtures.

3.5A.3–3.5A.8 are implemented; 3.5A.9 focused validation and a launcher smoke test passed, with operator-side native acceptance still open. This does not close later actual coverage or detection benchmark release gates.

| Work package | Implementation | Evidence |
| --- | --- | --- |
| 3.5A.3 | Existing execution plan, total timeout and private output reused; per-batch state, candidate count where explicit, elapsed time, accepted findings/warnings and failure index; exact normalized Semgrep/OSV duplicate removal; cancellation stops subsequent scanner launches; standalone final fingerprint check before atomic report replacement | Focused tests, including previous report preservation on cancellation, late fatal/timeout/invalid result and changed inputs; native parity harness provided |
| 3.5A.4 | Conventional `requirements-*.txt`, `requirements_*.txt`, `requirements.*.txt` variants selected through explicit requirements parser; source paths checked against exact authorized OSV batch; bounded npm v2/v3 root declaration/entry relationship inspection; manifest context and parser details; companion fingerprints; advisory grouping with per-manifest IDs retained | Synthetic manifest, scope, command, fingerprint and report tests. Approved native OSV must be exercised on operator host |
| 3.5A.5 | Gitleaks size-policy reason counts and exact unselected paths; disclose archive coverage not measured; preserve existing 10,000,000-byte limit, native scope configuration and redaction | Scope and exclusion tests; native Gitleaks positive/excluded-marker harness provided |
| 3.5A.6 | Classify conventional Playwright, test-results, HTML coverage, Allure and NYC outputs plus `.min.js`, `.min.css` and JS/CSS source maps as generated artifacts; exclude from source/dependency/workflow selection, not Gitleaks | Synthetic discovery tests and real launcher smoke; no modification to target files |
| 3.5A.7 | Path-derived finding context and counts in JSON/Markdown; environment/example configuration, test/fixture, generated, report/log, tooling, source, dependency context and operational categories | Report integration test; severity, identity, status and existing exception policies unchanged |
| 3.5A.8 | Pre-scan preview separates applicability and selection; discovery shows represented manifests, context and Gitleaks reason counts | CLI/discovery tests |
| 3.5A.9 | Focused regression, launcher discovery smoke, native acceptance harness | 295 tests passed in 24 selected groups; native harness blocked at local approval/runtime guard |

## Technical limitations and explicit decisions

- A selected npm lockfile is not automatically treated as representing its manifest. Root name/version (where present), dependency maps and concrete direct package entries must match. Workspaces, older formats, local/alias/URL dependencies and missing or mismatched entries stay unverified. This is a declaration relationship check, not npm resolver/semver validation, transitive completeness, package extraction attestation or proof that all dependencies are installed. Dockerfiles remain disclosed container-assessment gaps. Unsupported manifest formats remain visible. Unpinned requirements and native parsing/lookup limitations are not resolved by candidate selection. No dependency installation, container build, or additional scanner is authorized.
- OSV grouping is based on exact advisory ID, ecosystem and package/version. Unknown ecosystem entries remain separate by source. Distinct manifest findings remain available for review, status and provenance; aliases and different versions are not merged. Exact normalized duplicate records are removed, not similar-but-distinct evidence. Existing report normalization is line-oriented; it does not promise match-span-level counting.
- Generated-file recognition uses disclosed naming conventions, not provenance proof; review exceptions and explicitly select a different assessment target if appropriate. Generated files are still eligible for Gitleaks unless existing runtime, size or other reviewed policies exclude them. Tests are not suppressed. The 10 MB limit is not raised, and archive contents are not claimed to be examined.
- The scope revision changes to `sentinel-scope-v3.5a`. Old project fingerprints become stale, including unaffected scanners; rerun current checks. Native rule fixture evidence uses its own unchanged verification path.
- Standalone scanner results are written only after all batches are usable and pre/post fingerprints match. A cancelled, fatal or unverified attempt does not replace the prior result file. Report-file replacement is atomic; the separate status/ledger publication is not a cross-file transaction. Existing ledger hash/freshness checks remain controlling; transactional history work belongs to SENT-STD.5.
- The native harness uses approved scanners only and a disposable project plus temporary private output; it tests Semgrep single/multi-batch equivalence and Gitleaks marker selection, with explicitly opt-in OSV invocation. A missing approved executable is a failure/blocker, not a skipped pass. Finding-path checks and a negative marker do not establish that a native scanner never read any excluded file. Actual scanned-file inventory is SENT-STD.3.9. No OS-level sandbox is added.
- No changes to scanner pins, receipts, dependencies, rules, fixture patterns, licensing, Git history authorization, or user projects. New native analysis error categories are not silently downgraded. No new AI, network integration or external scanner installation.

## Validation

Actual execution in this development environment: 295 focused unittest cases across 24 groups, zero failed groups. The previous 282-case baseline was rerun; 13 additional tests cover batch diagnostics/cancellation, generated scope, requirements parser and batch boundaries, companion relationship/fingerprint, oversized file reasons, finding context/OSV grouping and preview. Existing expectations were updated only for intentionally changed variant selection and standalone publication on changed inputs. A report fixture initially lacked required empty policy files; corrected before final regression. The launcher smoke discovered a temporary Python project, excluded generated JS from Semgrep, selected `requirements-dev.txt`, and retained generated JS in Gitleaks selection. No live native scanner or advisory lookup was executed here; the native harness probe returned 2 at approval/runtime verification. Logs accompany the delta separately.

## Operator acceptance

From the Sentinel repository after applying the delta:

```sh
./sentinel.sh verify
./sentinel.sh rules validate
python3 -B security/tests/native_scope_acceptance.py --yes
# Optional: explicitly permit package/version advisory lookup for synthetic pins
python3 -B security/tests/native_scope_acceptance.py --yes --with-osv
./sentinel.sh targets discover --target "/absolute/project"
./sentinel.sh scan quick --target "/absolute/project" --yes
```

The optional harness is standard-library Python 3.11+, with no project or scanner installations. Use the same Sentinel interpreter if `python3` differs. Native harness expected: at least 37 positive Semgrep fixture matches with identical single/multi-batch normalized outputs; Gitleaks detects synthetic markers in root and generated report, not reserved runtime; optional OSV accepts the two requirements candidates. No assertion is made about actual package coverage. Check the real project's quick run status for every planned batch, no unexpected generated test-report parser warning, correct manifest selection and retained findings, accurate incomplete state wherever limits remain. If native invocation rejects an input or a parser emits new warnings, retain the structured diagnostics and investigate; do not weaken the gates.

After successful native acceptance, proceed to SENT-STD.3.6. Keep SENT-STD.3.9 and 3.10 as mandatory release gates.
