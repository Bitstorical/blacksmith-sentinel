# SENT-UX.1 — Branding, Navigation & Terminal Polish

File purpose: Release UX handover. Version/date: SENT-UX.1 / 2026-12-13. Company: BLACK< SMITH Labs. Owner: Habip.D.

## Scope

Incremental overlay on SENT-REL.1. No new scanner, rule, signature importer, runtime, package, external plugin, network provider, or CI contract. Version remains 0.7.1. Product name BLACKSMITH SENTINEL remains unchanged; the company display wordmark is BLACK< SMITH Labs. Legal notices, package identifiers, signed/configuration inputs and historical attribution are not rewritten.

Interactive-only header uses ANSI orange for the `<` character and ASCII `=`, `.`, `-` framing, capped to terminal width (20–100 columns). Text can naturally wrap in very narrow terminals. NO_COLOR and redirected streams remain plain. The existing CLI formatting functions are retained. Markdown report adds the display attribution only; JSON and finding identities are unchanged.

## Navigation

| Main | Existing service |
|---|---|
| 1 Quick | run_scan quick |
| 2 Complete | run_scan full |
| 3 Individual | registry-derived primary and history checks |
| 4 Offline AI | run_scan ai; synthetic reference only |
| 5 Scanner management | online read-only versions, one-scanner update, offline verify, one-scanner approved repair, install diagnostics, offline status |
| 6 Rules & detection inventory | rules inspect, explicitly confirmed native fixture validation, scanner capabilities |
| 7 Reports & findings | show, findings, project-wide history, regenerate, export, folder |
| 8 Projects & scope | registered projects, profile, custom directory, standalone discovery |
| 9 Diagnostics & help | doctor, paths, CLI help |
| 0 | Exit on home, back/cancel in submenus |

Profile selection uses D for default, 0 to cancel, numbered profiles without a reserved ninth slot. Project switch resets the profile only if the project context changes. Cancelling project selection preserves it. The separate Git history choice remains explicit.

Entering home or scanner management performs no native readiness probe or network lookup. A user explicitly chooses local status or online metadata. The one-scanner update action checks only the selected scanner and retains approved runtime, initial Semgrep closure, repair and verified-update pathways. Integrity verification remains independent. There are no arbitrary executable or signature plugins. The main screen may show counts from a matching existing report: a bounded 8 MiB no-follow read of the report within the selected project/profile, schema and identity checks, nonnegative integer counts, sanitized date. Missing or invalid report displays unavailable. No current freshness, readiness or exhaustive coverage claims are made. No historical report is rewritten on entry. Scan completion screen adds the actual CLI exit and explanation; existing detailed scan/report outputs remain authoritative.

## Validation

- Linux focused isolated regression: 67/67 in six groups, zero skipped (9.28 s): Sentinel 36, generic discovery 9, report 11, launcher 6, package integrity 2, progress 3.
- Two targeted internal lifecycle menu tests, both passed; two targeted registry menu tests, both passed. 71 distinct passed tests total. Ten new UX tests included in Sentinel group; expected inventory 479 tests / 39 groups.
- Actual pseudo-terminal (80 columns, NO_COLOR) smoke navigated scanner management, rules, reports, projects, diagnostics, individual scans and back; exited 0. No scanner operation selected.
- Broader standalone-path group: 16 tests, six failures and one error in reconstructed pre-UX baseline and UX copy. Reproduced same group outcome before/after; this is not a passing group. The reconstruction has a historical standalone path adapter; this overlay deliberately excludes it. User's installed source remains authoritative. Full consolidated owner regression required; no native scanners, actual macOS or Windows/WSL2 qualification performed here.
- No production rule/config, approval manifest, runtime, scanner adapter, CLI parser, headless execution or exit-contract changes. Legal files unchanged. Existing release scope and policy decisions remain open. No release authorization or version bump.

## Apply and accept

From the Sentinel repository root (after REL.1):

```sh
unzip -o ~/Downloads/BLACKSMITH_SENTINEL_SENT-UX.1_Delta.zip -d .
python3 -B security/tests/run_standalone_regression.py
./sentinel.sh
```

Expected complete inventory 479/479 across 39/39 groups (not claimed achieved here). Manually review header, menus 1–9, 0 back, scanner versions/status, rule inspection, report access and profile selection on the owner installation. Then finish existing release DoD; no feature expansion.
