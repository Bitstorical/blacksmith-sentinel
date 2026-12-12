# SENT-STD.3.1 — Generic Project & Target Discovery

File purpose: Incremental implementation handover. Version/date: SENT-STD.3.1 / 2026-12-12. Company: Blacksmith Labs. Owner: Habip.D.

## Problem and correction

The prior standalone scope already recursively enumerated project files, but its Semgrep execution passed only Python and JavaScript/TypeScript files while its fingerprint hashed all regular discovered files. An unrelated asset larger than 10 MB could therefore produce `input_inventory_unavailable` after a successful Semgrep invocation. This failure mode is reproduced in a synthetic fixture; the cause of a particular historical report cannot be confirmed without its diagnostics and project inventory.

The existing `Scope` now owns a bounded `Inventory` (regular files, exclusions, blockers), with one profile-aware selector for scanner candidates. The same Semgrep candidate set drives the existing runner and its input fingerprint, together with reviewed rule and ignore files. The new fingerprint domain invalidates old Semgrep results deliberately; rerun Semgrep. No scanner, approved version, rule set or runtime lifecycle is replaced.

## Local verification

Select menu 13 or run `./sentinel.sh targets discover --target /path/to/backend`. Append `--json` to inspect exact relative paths, exclusion reasons and blocking paths. Use `--profile NAME` only when an existing named profile is intended. The general inventory describes the selected root; scanner candidate lists reflect the selected profile. For history, only an explicitly selected Git root is eligible. No scanners are invoked by discovery.

Then run `./sentinel.sh scan semgrep --target /path/to/backend --yes`. Compare candidate paths with any native scan evidence available locally. A discovery count is not a scanned count, and a fresh fingerprint is not proof of full execution coverage. JSON includes paths; do not commit or publicly share private inventories or reports.

## Validation

137 distinct tests passed across 13 focused groups, including nine new discovery regressions. The text and JSON launcher smoke passed with a temporary synthetic backend. See VALIDATION.md for limitations. Neither the real project nor official native scanners were available for these checks. The full scanner lifecycle suite was not rerun. Native acceptance, actual skip/parse reconciliation, broader manifest support, boundary-policy changes, rule verification and detection effectiveness remain open.

## Delivery

Overlay the delta onto the standalone repository with SENT-STD.2.1/SENT-LIC.1 already applied. No files need deletion. No approved scanner manifest or dependency lock is included, preserving local scanner upgrades. The baseline was the available ZIP archives rather than a live checkout; review `git diff` before committing. The application version stays v0.7.1 pending standalone release acceptance.

Next phase: SENT-STD.3.2 — Standardized Scanner Execution Interface. See ROADMAP.md for all subsequent phases, including the mandatory SENT-STD.3.9 and SENT-STD.3.10 gates.
