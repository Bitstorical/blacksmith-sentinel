# SENT-STD.3.5A.2 — Recoverable vs. fatal analysis errors

File purpose: Implementation handover and acceptance instructions. Version/date: SENT-STD.3.5A.2 / 2026-12-12. Company: Blacksmith Labs. Owner: Habip.D.

## Scope and decision

The operator's latest diagnostic identified one file-specific `Syntax error` warning (code 3, native exit 0) during the second batch of a three-batch scan. The correction accepts that reviewed warning as partial only for explicit standalone batches and only for a verified regular file within the exact planned batch. Existing `PartialParsing` handling continues. Other native error labels are not newly accepted. Legacy non-standalone syntax warnings still fail closed. Raw messages/snippets are not retained.

## Execution and evidence

Reuse the existing batch plan, total timeout, cumulative raw-output and warning bounds, merge, before/after fingerprints, report ledger, normalized report and partial result states. A warning does not abort later batches; usable results from all accepted batches are saved, with incomplete coverage and exit 2. If any later batch is fatal, reject the current result and retain prior evidence as previous rather than publishing an incomplete set as current. Warning and finding paths are verified against explicit batch targets before retention. Path checks and fingerprints are not transactional filesystem isolation.

The JSON and Markdown summary preserve the warning type and report it as missing coverage, not a confirmed vulnerability. A syntax warning without line metadata retains an empty line list rather than inventing a line. CLI displays the actual warning label. Fixture validation remains strict and unchanged.

## Validation

282 focused tests passed in 23 groups, including seven new tests; see accompanying log. Synthetic native-shaped JSON was used for scanner results, including later fatal failures. No actual Semgrep executable was used here. Initial focused assertions were adjusted for diagnostic ordering and batch fixture size; the final run passed. Native acceptance remains open.

## Operator acceptance

1. Apply the delta on top of 3.5A.1.
2. Run `./sentinel.sh rules validate` to confirm the existing fixture suite still passes.
3. Repeat `./sentinel.sh scan semgrep --target "/absolute/project" --yes` on the same repository.
4. If the previously observed warning recurs and no other error occurs, expect `completed_partial_with_findings` or `completed_partial`, all planned batches completed, the native syntax warning and its affected path in the report, and overall exit 2. No `scanner_error` for this reviewed warning alone. If the warning no longer occurs, a normal completed state is possible; other scope limitations can still produce exit 2.
5. Inspect `run-status.json` and `security-summary.md`; report actual file coverage remains not measured.

Generated report classification, other recoverable categories, broader multi-batch resilience, dependency manifest refinements, Gitleaks diagnostics, finding context and applicability presentation remain separate work packages. No scanner versions, locks, approvals, rule patterns, fixture definitions or licensing changed.
