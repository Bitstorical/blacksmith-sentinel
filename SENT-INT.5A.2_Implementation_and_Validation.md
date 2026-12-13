# SENT-INT.5A.2 — Empty Catch Rule Compatibility Correction

Black < Smith Labs | Owner: Habip.D | 2026-12-12 | v0.7.1

## Status

Diagnostic and candidate qualification delivered; production correction **not established**. The accepted native isolation data attributes both warnings to the empty-catch rule under identical snapshots. All eight subsets containing it reproduced both warnings; seven without it were warning-free. This establishes the association, not the underlying parser mechanism. The source bodies at the warning locations and an approved native runtime are unavailable on the development host. No production configuration or warning policy is changed.

## Technical approach

The current structural pattern matches a full try statement with an empty named catch. An AST pattern can expose an existing source parser limitation when native prefiltering makes a file relevant. The pinned Semgrep 1.189.0 CLI offers `--optimizations none` (https://github.com/semgrep/semgrep/blob/v1.189.0/cli/src/semgrep/commands/scan.py). Compare optimized and unoptimized runs instead of interpreting disappearance of warnings alone as a fix. Semgrep documents structural and partial pattern semantics at https://semgrep.dev/docs/writing-rules/pattern-syntax. No external rules copied.

The temporary candidate retains the original named-catch branch and adds the no-binding structural branch. This is a conservative candidate to qualify, not a known fix for the actual warnings. Typed/destructured matches are explicitly tested rather than assumed. If native warnings remain even with the candidate, do not promote it; investigate upstream parser compatibility against a minimal sanitized reproducer or consider a separately approved runtime change. No regex-only fallback or native error suppression.

Nine variants: original, expanded, additions, original unoptimized, expanded unoptimized, current isolated catch, current isolated catch unoptimized, candidate expanded, candidate expanded unoptimized. Existing scope, private snapshot, managed runtime verification, 180-second native budget, integrity checks, and finding multiset reconciliation reused. The candidate must be warning/diagnostic-free with all selected targets nonpartial in both modes, preserve prior matches, retain other-rule parity, and produce identical normal/unoptimized candidate matches. Private-source new findings require review. No automatic activation, report replacement or source execution. Candidate-specific state is `empty_catch.state`; the outer state reflects production comparison too.

## Controls and acceptance

Six synthetic files, including three new JS/TS/TSX catch controls. Expected candidate matches: 18 across all six files, no unexpected matches. Existing production fixtures and their 70 assertions unchanged. Baseline-required matches are checked independently from candidate-only assertions. Candidate-only labels express expected candidate behavior, not existing native evidence.

Run from the installation:

```
python3 -B security/tests/compare_rule_compatibility.py --fixtures --empty-catch --yes
python3 -B security/tests/compare_rule_compatibility.py --target <project> --file <relative-affected-source> --file <relative-affected-source> --empty-catch --yes
```

For private parity, include the seven known matching source files as well if within the existing 16-file / 8 MiB snapshot limits. Review `empty_catch.warning_signatures_also_seen_in_unoptimized_original`, candidate parity, prior matches missing, candidate added matches and warning/target evidence. The native outcome and a generic minimal reproduction of the actual source warning are needed before promotion. If confirmed, update only the candidate rule and integrity-bound catalog, rerun native rules and project checks, and retain historical IDs where equivalent. Any additional match requires review. Do not classify a partial parse as clean.

## Validation

Focused selected harness: 151/151 tests, 8 groups, zero skips, 23.88 seconds (compatibility 19/19, native validation framework 18/18, inventory 10/10, scanner execution 33/33, coverage 25/25, report 11/11, functional parity 12/12, scope boundaries 23/23). Five new compatibility tests; previous accepted local 435-test baseline, expected current 440, not all rerun. Native probe blocked at approved runtime verification. No native candidate acceptance claimed. Production rule YAML/catalog and existing native validation fixtures are byte-identical to INT.5A.1. No licensing, scanner pin, installer or approval changes.
