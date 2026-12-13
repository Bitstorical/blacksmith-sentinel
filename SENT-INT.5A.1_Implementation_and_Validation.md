# SENT-INT.5A.1 — Rule Isolation & Reference Resolution

File purpose: Implementation and validation handover. Version/date: SENT-INT.5A.1 / 2026-12-12. Company: Black < Smith Labs. Owner: Habip.D.

## Status
Diagnostic and reference-resolution increment implemented; native isolation and a genuine parser correction remain pending. Existing 21 production rules, catalog, scanner approvals and versions, findings, native warning handling and scope remain unchanged. No new scanner or source changes to assessed projects. Version remains v0.7.1.

## Evidence and decisions
Operator-reported INT.5A synthetic compatibility matched 4/4 controls, zero unexpected matches/warnings. The same private source snapshots show two `PartialParsing` warnings under the 21-rule and eight-additions packs, but zero under the original 13. This establishes an association, not which specific rule or parser mechanism triggers the warnings. All seven new quality findings are attributable to `sentinel.frontend-quality-empty-catch`; that does not establish causation of parser warnings. Report regeneration preserved 203 identities. All seven detected native rule references were unavailable.

Source inspection confirms report mode changes `security_report.ROOT` to the assessed project. The reference lookup previously used that mutable context. It now uses the separate module-local `INSTALLATION_ROOT` derived from the shipped module path. Existing project root, report policy and fingerprint semantics remain intact. Native prefixed rule IDs remain unchanged for identity stability. Unknown or unavailable installed catalog evidence still yields the generic fallback. Using the seven native IDs from the supplied retained report as lookup input, all seven groups (38 findings) resolve in offline testing; this is not a newly generated native project report.

## Isolation design
Extend the existing `compare_rule_compatibility.py` with explicit `--isolate`. Run the three existing packs (13/21/8) plus all 15 nonempty subsets of the four new frontend rules: four singles, six pairs, four triples, one four-rule subset. Subsets use exact reviewed bytes from the validated additions pack. This tests combinations without relying on a monotonic assumption. Existing input size/count limits, verified scanner runtime, lock, temporary private snapshot, scope, normalized output and post-execution integrity checks apply. Additional variants share a 180-second native-execution budget, with per-variant timeout bounded by remaining time and existing scanner timeout. Setup/verification overhead is outside this budget. No variant modifies the production config. Failure/timeouts block acceptance, not warning suppression. Output includes per-variant native warnings, match multisets, coverage state and duration; `isolation.warnings` lists exact normalized path/type/code/lines signatures, reproducing variants, minimal observed subsets and association classification. `isolation.finding_comparisons` compares expanded-pack findings restricted to each subset with its own matches. Partial/incomplete evidence never receives matched acceptance. Results are diagnostic only, not proof of full analysis or a native parser root cause.

Existing `--fixtures --yes` controls are unchanged (four positives). With `--fixtures --isolate --yes`, add `isolation.ts` (four additional expected positives, negative controls; eight total). This is an independently authored generic fixture, not a minimal reproducer of the real source warnings. Actual triggering rule and minimized reproducer require native evidence; no speculative pattern changes, scanner upgrades or exclusions are authorized.

## Validation
435 distinct offline regression tests passed across 37 groups; zero failures/skips in completed runs. Four selected harness invocations passed 138, 158, 130 and 1 tests respectively (36 groups, 427 tests). Initial internal lifecycle group exceeded the tool execution limit; separately executed its management (6), simulated native publisher (1), and offline installer (1) class sets in fresh isolated snapshots, all passed. Not a single consolidated full-suite pass. Six new regression tests bring the compatibility group to 14/14. External-project root and target catalog test covers all 21 shipped references, Markdown generation and finding-ID stability. Other added tests cover exact subset construction, singleton/combination/no-reproduction attribution, multiset differences, complete same-snapshot execution through mocked native results, and deadline enforcement. Native isolation probe blocked before execution at managed Semgrep verification; no native parser correction claimed. Production configuration and catalog bytes match the prior baseline exactly.

## Operator acceptance
From the installation directory, apply the delta, then:

```sh
python3 -B security/tests/run_standalone_regression.py
python3 -B security/tests/compare_rule_compatibility.py --fixtures --isolate --yes
./sentinel.sh report --target /path/to/project
```
Expected full regression inventory 435 tests in 37 groups. Synthetic isolation objective: state matched, 18 variants, 15 isolation subsets, 8/8 expected matches, zero unexpected matches or warnings. Regenerate the existing report without scanning: references should resolve for all seven detected rule groups; finding IDs and evidence states must remain unchanged. Use the actual authorized project path and both previously warned relative source paths for native isolation:

```sh
python3 -B security/tests/compare_rule_compatibility.py --target /path/to/project \
  --file relative/path/to/source.ts --file relative/path/to/source.tsx \
  --isolate --yes > int5a1-isolation-results.json
```
A review_required result is expected if the warning reproduces. Preserve it as diagnostic evidence. Inspect minimal subsets for both warning signatures, then minimize the relevant syntax locally and test a reviewed correction. Do not edit project source or remove a rule merely to make the warning disappear. No full quick scan necessary yet. Native rule acceptance (70/70 already operator reported for unchanged pack) and independent SENT-STD.3.10 remain separate; owner provenance and bounded coverage policy not yet approved.
