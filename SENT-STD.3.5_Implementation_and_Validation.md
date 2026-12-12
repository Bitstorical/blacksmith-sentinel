# SENT-STD.3.5 — Scan scope and security boundaries

File purpose: Implementation handover. Version/date: SENT-STD.3.5 / 2026-12-12. Company: Blacksmith Labs. Owner: Habip.D.

## Scope disposition

| Package | Implementation | Remaining acceptance |
|---|---|---|
| 3.5.1 | Canonical scanner-specific scope policy | Native equivalence |
| 3.5.2 | Runtime/report conventions and structurally recognized virtual environments | Local inventory review |
| 3.5.3 | Remaining symlinks and nested repositories fail closed; no-follow fingerprint reads | Native boundary verification; no OS sandbox |
| 3.5.4 | Application, tests/fixtures, configuration, manifests, workflows, generated artifacts | Classification is heuristic |
| 3.5.5 | Scope-versioned fingerprints; explicit targets; generated Gitleaks path allowlists and result-path verification | Native Gitleaks pruning and ignore behavior |
| 3.5.6 | File classifications, exclusions and manifest selection reasons in discovery JSON | Local review |
| 3.5.7 | Local validation evidence status matched to rules, fixtures, platform and approval/receipt | Verify existing evidence on target host |
| 3.5.8 | Parent Git recognition; static scope stays selected; history requires explicitly selected root | Root/subfolder acceptance |
| 3.5.9 | Separate applicability and selection; actual coverage not measured | SENT-STD.3.9 |
| 3.5.10 | Focused regression and synthetic launcher smoke | Native acceptance pending |

## Validation

Available run log: 273 passing tests in 23 groups, including 23 new scope tests. Synthetic launcher smoke: root before 13,604 files/3 blockers; after 1,604/0; backend 1,203/0; frontend 401/0. These are synthetic results, not a native scan of the user's project. No official native scanner execution was demonstrated. The directory Gitleaks integration relies on native path allowlist behavior, which must be confirmed locally; returned-path checking alone does not prove no excluded input was read. Exclusions based on reserved directory conventions and generated-artifact names are policy choices, not integrity attestations. No automatic source changes, scanner updates, or rule changes.

## Local acceptance

1. Extract delta over the 3.4 baseline. Run `./sentinel.sh verify` and `./sentinel.sh rules inspect`.
2. Discover the full project and its backend/frontend individually using menu 13 or `./sentinel.sh targets discover --target "/absolute/path" --json`. Check exact excluded paths and manifest reasons, zero unexpected blockers, correct containing Git root, and no static scope expansion. Do not publish private discovery JSON.
3. Run a fresh quick assessment of each selected target, review `run-status.json` and the consolidated summary. Scope fingerprint revision deliberately invalidates old scan evidence. Check native Gitleaks behavior using controlled synthetic excluded and included secret fixtures before claiming exclusion equivalence; do not use real secrets.
4. Run `./sentinel.sh rules validate` if evidence is missing/stale and confirm discovery reports validated. Remaining links/nested repos are intentionally blocked. For history select the containing root explicitly and authorize repository-wide assessment.

Implementation closure is distinct from native acceptance; SENT-STD.3.9 actual file coverage and SENT-STD.3.10 broader detection benchmark remain release gates.
