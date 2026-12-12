# BLACKSMITH SENTINEL — SENT-STD.3.2

**Standardized scanner execution interface**  
File purpose: Implementation handover and acceptance boundaries. Version/date: SENT-STD.3.2 / 2026-12-12. Company: Blacksmith Labs. Owner: Habip.D.

## Delivered implementation

Reuse the existing standalone project scope, provider registry, runtime manager, trusted runner and report engine. A single reviewed execution contract per scanner defines its output channel, accepted exit codes, explicit-target layout and batch eligibility. The runner retains manifest verification, installed-artifact integrity and version checks before invocation. No dynamic plugins or external AI services are introduced.

| Scanner | Execution plan | Output and result handling |
|---|---|---|
| Semgrep | Explicit source targets, split only when required by argument budget | Existing JSON file; exit 0; partial parsing remains incomplete |
| Gitleaks | Single directory or authorized Git-history invocation | Existing JSON file; exit 0 or 1 with findings |
| OSV-Scanner | Explicit reviewed lockfile arguments, split only when required | Existing JSON file; exit 0 or 1 with findings |
| Zizmor | All workflow inputs in one invocation | Existing stdout JSON; exit 0 or reviewed finding exits 11–14 |
| Offline AI | Existing independent deterministic execution unchanged | Application-specific enforcement unverified; STD.3.6 |

The planner budgets encoded arguments and environment size and preserves candidate order without silent truncation. One cumulative scanner deadline and 8 MiB raw JSON cap apply to the entire invocation plan. Reports are only replaced when every batch returns valid evidence; prior results survive later failure, missing output, malformed JSON or timeout. The check-status ledger distinguishes current attempts from retained results. The runner also verifies that the target arguments have not changed during initial fingerprinting. In-scope absolute Semgrep parsing-warning paths are normalized safely. Unknown input fingerprints yield non-success exit status in standalone mode even when findings are retained.

## Local verification

Extract the delta on top of the SENT-STD.3.1 repository. Do not replace installed tools, local approved manifests or dependency locks. Run:

```bash
./sentinel.sh verify
./sentinel.sh targets discover --target /absolute/path/to/project
./sentinel.sh scan semgrep --target /absolute/path/to/project --yes
```

Inspect the generated project-specific `run-status.json` for the `execution` object. Candidate counts refer to explicit command targets, not actual analyzed files. For the same stable source tree and rule configuration, compare findings from a large (batched) assessment with findings from native single invocations on identical disjoint target sets. Verify raw report parsing, partial warnings, limits, output count and coverage diagnostics. Repeat for multiple supported OSV manifest inputs with advisory connectivity as authorized. Keep project findings private.

## Validation

206 distinct tests in 19 selected groups passed on the local Linux host, including 21 new contract and runner tests. See `VALIDATION.md` and the accompanying test log. Synthetic scanner payloads do not validate actual pinned scanner detection behavior. No native scanner was installed or executed for this change. Native batching equivalence, skip/exclusion semantics, actual source coverage, benchmark detection effectiveness and supported-platform acceptance remain release gates. Gitleaks and Zizmor are not batched. Existing timeouts and output caps may still prevent very large scans; that is an explicit incomplete assessment, not clean evidence.

## Scope remaining

Next: SENT-STD.3.3 — Generic security and code quality rules. The current bundled rules and supported file types have not expanded. SENT-STD.3.4 through .3.10, standalone integration phases .4 through .7, and legal/native acceptance remain open. Version stays v0.7.1 until release acceptance.
