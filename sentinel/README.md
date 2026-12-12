# Sentinel terminal application

File purpose: Operator guide. Version/date: Standalone baseline / 2026-12-12. Company: Blacksmith Labs. Owner: Habip.D.

Run `./sentinel.sh` on a macOS/Linux terminal with Python 3.11+. See root README.md for setup and CLI examples. The numbered menu retains existing operations:

| Menu | Operation |
|---|---|
| 1 | Scanner versions and status |
| 2 | Install/update scanner, verify, repair, diagnostics and retry |
| 3 | Individual scanner |
| 4 | Quick assessment |
| 5 | Complete static assessment with Git history |
| 6 | Offline AI threat fixture inventory |
| 7 | Findings |
| 8 | Generate/view/export report, history and folder access |
| 9 | Diagnostics and help |
| 10 | Optional reviewed target profile |
| 11 | Select/manage projects |
| 12 | Custom folder for current session |
| 0 | Exit |

The default scope is discovered from the selected project. Optional reviewed profiles use `security/configs/scan-targets.json` within the target, following the example supplied with Sentinel. Each profile has separate evidence. The explicit `--legacy-layout` compatibility option is for controlled embedded-layout testing only, not the default standalone operation. Use `--help` for the advanced release, lock and remediation commands. CLI scans require explicit approval (`--yes` for headless use). No scanner update or scan runs merely by opening the menu.

## Scanner runtime compatibility

Scanner Management and `status` show the runtime requirement. Semgrep selects the Python minor version in the approved hash-locked requirements independently of Sentinel’s own Python. If unavailable, follow the displayed platform-specific installation guidance, refresh (option 8) and retry. Other scanners are native. No runtime is silently downloaded or installed. See the root README for prerequisites.
