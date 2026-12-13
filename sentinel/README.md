# Sentinel terminal application

File purpose: Operator guide. Version/date: v0.8.0-beta.1 / 2026-12-13. Company: BLACK< SMITH Labs. Owner: Habip.D.

Run `./sentinel.sh` on a macOS/Linux terminal with Python 3.11+. See root README.md for setup and CLI examples. The grouped menu retains the existing operations:

| Menu | Operation |
|---|---|
| 1 | Quick assessment |
| 2 | Complete assessment with Git history |
| 3 | Individual scanner |
| 4 | Offline AI reference checks |
| 5 | Scanner management: online version check, install/update one, offline verify, approved repair, installation diagnostics, local status |
| 6 | Rules & detection inventory: inspect, native fixture validation, scanner capabilities |
| 7 | Reports, findings & history: view report, findings, history, regenerate, export, folder |
| 8 | Projects & scope: select/manage registered projects, select profile, custom directory, discovery |
| 9 | Diagnostics & help: doctor, paths, CLI reference |
| 0 | Exit (main menu); back/cancel (submenus) |

The home screen reads a bounded existing report for the selected project/profile, if available; counts are retained evidence, not a current assessment. Readiness is deliberately not probed on entry. Use menu 5 then 6 for local status or 3 for explicit integrity verification. In profile selection, D selects the default and 0 cancels without changing the current profile. No new scanner or rule-pack installation mechanism is provided.

The default scope is discovered from the selected project. Optional reviewed profiles use `security/configs/scan-targets.json` within the target, following the example supplied with Sentinel. Each profile has separate evidence. The explicit `--legacy-layout` compatibility option is for controlled embedded-layout testing only, not the default standalone operation. Use `--help` for the advanced release, lock and remediation commands. CLI scans require explicit approval (`--yes` for headless use). No scanner update or scan runs merely by opening the menu.

## Interactive screen lifecycle

The visible screen is cleared on launch, on entering or returning to a menu, and on exit in a VT-compatible interactive terminal. The assessment result opens on a fresh screen after the progress output, and remains visible until the operator chooses a detail view or returns. Other diagnostic screens remain visible until you press Enter to return. Terminal scrollback is not explicitly erased. Redirected output, CI output and unsupported/dumb terminals remain append-only; `NO_COLOR` disables colors independently. Direct CLI commands and `--no-interactive` remain unchanged. Native Windows remains unsupported; use the existing WSL2/Linux path.

## Assessment result and actions (SENT-UX.1.3A)

All individual scanners, quick/full assessments, explicit Git history and offline AI references use one read-only result renderer. It shows the actual selected operation, elapsed time, existing CI/CT exit code and report generation state, followed by:

- **Findings:** security review records by severity (critical/high/medium/low/info/unknown), confirmed versus potential weaknesses, code-quality records, and leading review categories. Counts are retained finding records, not a count of unique exploitable vulnerabilities. The current operation breakdown requires matching run, report and check timestamps and current source evidence; stale or missing data is not presented as zero.
- **Execution and coverage:** selected check states, available native target/manifest evidence, partial/skipped/unknown counts and scope exclusions. Other retained project checks are summarized separately; native evidence is not full analysis. Offline AI displays synthetic control evidence only, never target security clearance.
- **Recommended actions:** deterministic existing rule remediation and scanner-specific suggestions for testing, development and administration; no LLM, automatic code changes or new release policy.

The summary uses aligned severity counts and category rows, a compact native-coverage breakdown and a separate project-assessment section. Known zero coverage exceptions are omitted; missing counts are still shown as unknown. Set `SENTINEL_TERMINAL_THEME=light` for white-background terminals, `dark` for dark terminals or `auto` (default) for a recognized `COLORFGBG` hint and a foreground-based fallback. `NO_COLOR=1` suppresses ANSI color. Custom terminal palettes may render colors differently.

From the result screen, select 1 to display the captured consolidated Markdown report, 2 for up to 25 current verified security/quality findings ordered by severity with location and remediation, or 3 for run-level diagnostics, full warning paths, outstanding checks and report location. Enter or 0 returns to the preceding menu. These views do not rerun a scanner or regenerate evidence. The consolidated report includes retained checks; the default findings view deliberately does not. Use the normal Reports & Findings menu for historical evidence and export.

The result view captures bounded local report evidence under the existing operation lock (8 MiB per evidence file; no-follow reads), without changing the report files or schemas. If the evidence is missing, oversized, stale, mismatched or report generation fails, the view states that it is unavailable. The existing reports and history remain accessible separately; an unavailable summary is not a clean result. No raw scanner snippets or credentials are added to the terminal. Direct CLI scan output and `--no-interactive` automation stay on the existing path.

## Scanner runtime compatibility

Scanner Management and `status` show the runtime requirement. Semgrep selects the Python minor version in the approved hash-locked requirements independently of Sentinel’s own Python. If unavailable, follow the displayed platform-specific installation guidance, check versions (option 1 in Scanner Management) and retry via option 2. Other scanners are native. No runtime is silently downloaded or installed. See the root README for prerequisites.

## Current rule pack

Normal Semgrep scans include all 29 local rules, including eight Cloudflare-informed security review rules. Use menu 6 or `rules inspect`; native `rules validate` expects 88 assertions. See [RULES.md](../RULES.md).
