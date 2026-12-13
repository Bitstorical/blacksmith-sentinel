# SENT-UX.1.1 — Application screen lifecycle

File purpose: Incremental implementation and validation handover. Version/date: SENT-UX.1.1 / 2026-12-13. Company: BLACK< SMITH Labs. Owner: Habip.D.

## Scope

Overlay on SENT-UX.1 (SENTINEL v0.7.1). Reconstructed from the saved standalone full source and successive archived deltas through UX.1. The two changed production files were taken directly from the UX.1 archive. No launcher, scanner, rules, security policy, configuration, scanner approval, reporting engine, or CI contract changes. No new runtime dependency. No version bump.

- `sentinel/formatting.py`: one shared `clear_screen()` function emits ED 2 and CUP only on compatible interactive TTYs, never ED 3 or a terminal reset. It flushes before rendering. Both input and output must be TTYs; unset/dumb/unknown TERM and CI/GITHUB_ACTIONS skip clearing. NO_COLOR remains independent. Generic CLI formatting unchanged. The existing pause prompts for acknowledgement with both streams interactive.
- `sentinel/console.py`: shared console header starts a clean view; menu returns redraw automatically. Nested scanner selection, report export and custom directory selection get their own screen. Blocked discovery retains its diagnostics until acknowledgement. Cancelled repair selection returns without an unnecessary pause. Exit clears the visible screen and prints the branded closing message. Active scan/install/update/report output is never cleared by the screen helper; menu redraw happens after the existing completion acknowledgement.
- `sentinel/tests/test_sentinel.py`: five additional test methods cover exact clear sequence, disabled clearing, navigation, result acknowledgement and headless behavior.
- `sentinel/README.md` and `CHANGELOG.md`: operator and change documentation.

## Validation

Linux, reconstructed source; no native scanner operation or network request performed.

| Check | Result |
|---|---|
| Pre-change console/CLI baseline | 36/36 passed |
| Post-change console/CLI group | 41/41 passed |
| Progress and package integrity | 5/5 passed |
| Launcher/automation group | 6/6 passed |
| Actual pseudo-terminal launcher, two sessions | 2/2 passed |
| Explicit headless CLI help (real process) | Passed; no ANSI escapes |

52 distinct selected unit tests passed. The launcher initially failed on the reconstructed archive copy because Python ZIP extraction did not preserve its executable bit. Restoring that bit on the temporary test copy yielded 6/6 passes; launcher source is unchanged and not included in the delta.

Actual PTY smoke used NO_COLOR and TERM=xterm-256color, checked launch, diagnostics submenu, CLI help output before Enter, back navigation, clean exit, and repeated launch. Screen-clearing control sequence was verified, not a native macOS visual rendering. Five additional methods imply an expected full inventory of 484 tests across 39 groups based on UX.1's 479/39; the full consolidated regression was not run. macOS and WSL2 on-device acceptance remain pending; native Windows remains unsupported under the existing platform policy. Local checkout has not been modified by this environment.

## Apply

From the existing SENTINEL repository root with SENT-UX.1 applied:

```sh
unzip -o ~/Downloads/BLACKSMITH_SENTINEL_SENT-UX.1.1_Delta.zip -d .
python3 -B -m unittest sentinel.tests.test_sentinel -v
./sentinel.sh
```

For final release validation, run the existing consolidated regression separately:

```sh
python3 -B security/tests/run_standalone_regression.py
```
