# Sentinel terminal application

File purpose: Operator guide. Version/date: Standalone baseline / 2026-12-12. Company: BLACK< SMITH Labs. Owner: Habip.D.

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

The visible screen is cleared on launch, on entering or returning to a menu, and on exit in a VT-compatible interactive terminal. Scanner and diagnostic results remain visible until you press Enter to return. Terminal scrollback is not explicitly erased. Redirected output, CI output and unsupported/dumb terminals remain append-only; `NO_COLOR` disables colors independently. Direct CLI commands and `--no-interactive` remain unchanged. Native Windows remains unsupported; use the existing WSL2/Linux path.

## Scanner runtime compatibility

Scanner Management and `status` show the runtime requirement. Semgrep selects the Python minor version in the approved hash-locked requirements independently of Sentinel’s own Python. If unavailable, follow the displayed platform-specific installation guidance, check versions (option 1 in Scanner Management) and retry via option 2. Other scanners are native. No runtime is silently downloaded or installed. See the root README for prerequisites.
