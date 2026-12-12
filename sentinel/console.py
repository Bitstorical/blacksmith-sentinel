"""File purpose: Numbered Blacksmith Sentinel terminal menus and submenus.
Version/date: SENT-STD.3.6 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

How to use this script:
  Run `python3 -m sentinel` from an interactive macOS/Linux terminal.
  Terminal-only UX; no dashboard, web service or scheduled/background work.
"""

from __future__ import annotations

from sentinel import NAMES, SCANNERS, SINGLE_CHECKS
from sentinel.config import Paths
from sentinel.scanners import REGISTRY, label, numbered
from sentinel.targets import load_profiles
from sentinel.formatting import confirm, header, pause, section
from sentinel.services.engine import SecurityService


def choice(prompt: str, allowed: set[str]) -> str:
    while True:
        try:
            value = input(f"\n{prompt}: ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            print()
            return "0"
        if value in allowed:
            return value
        print(f"Invalid selection. Choose one of: {', '.join(sorted(allowed))}")


def _show_scanner_selection() -> None:
    header("BLACKSMITH SENTINEL — SELECT ONE SCANNER")
    for number, key in numbered(SINGLE_CHECKS, reserved=(9,)).items():
        purpose = REGISTRY[key].purpose if key in REGISTRY else "Explicit comprehensive Git history scan"
        print(f"  {number}. {label(key)} — {purpose}")
    print("  9. Back")
    print("  0. Exit Sentinel")


def _scan_detail(paths: Paths, target: str, *, profile: str | None = None) -> None:
    from sentinel.cli import _scope_ready
    if not _scope_ready(paths):
        pause()
        return
    header(f"BLACKSMITH SENTINEL — {target.upper()}")
    print(f"Selected operation: {NAMES[target]}")
    print(f"Selected scan scope: {profile or ('project-default' if paths.standalone else 'legacy-default')}")
    if target == "quick":
        print("Scope: " + ", ".join(label(key) for key in SCANNERS) + ". No Git history or LLM calls; dependency advisory lookups may use the network.")
    elif target == "full":
        print("Scope: " + ", ".join(label(key) for key in SINGLE_CHECKS))
        print("The full static assessment can take considerably longer.")
    else:
        print("Exactly one selected scanner will execute." if target != "ai" else "Synthetic reference controls only; no model, provider or target application execution.")
    print("A report will be attempted after success, findings, scanner error or cancellation.")
    if not confirm("Start this operation?"):
        print("Operation cancelled before execution.")
        return
    from sentinel.cli import run_scan
    result = run_scan(paths, target, yes=True, no_interactive=False, profile=profile if target != "ai" else None)
    if result == 1:
        print("Findings require review. This does not automatically mean an exploitable vulnerability.")
    elif result == 2:
        print("Application coverage not established; review reference results or execution diagnostics." if target == "ai" else "Assessment incomplete or operation failed. Review the diagnostic report.")
    pause()


def _scanner_menu(paths: Paths, *, profile: str | None = None) -> bool:
    options = numbered(SINGLE_CHECKS, reserved=(9,))
    while True:
        _show_scanner_selection()
        selected = choice("Select exactly one scanner", set(options) | {"0", "9"})
        if selected == "9":
            return False
        if selected == "0":
            return True
        if profile is None:
            _scan_detail(paths, options[selected])
        else:
            _scan_detail(paths, options[selected], profile=profile)


def _updates_menu(paths: Paths) -> bool:
    """One selection authorizes the chosen lifecycle action; all verification is internal."""
    from sentinel.services.versions import VersionService
    from sentinel.services.simple_updates import update_selected, approve_initial_semgrep
    from sentinel.services.release_updates import ReleaseError
    from sentinel.services.locking import OperationBusy
    from sentinel.services.updates import UpdateService
    from sentinel.formatting import table
    from sentinel.cli import verify_scanners, scanner_diagnostics

    def select_scanner(prompt):
        options = numbered(SCANNERS, reserved=(9,))
        table(["#", "Scanner"], [[number, label(key)] for number, key in options.items()])
        selected = choice(prompt, set(options) | {"9", "0"})
        return options.get(selected)

    while True:
        header("BLACKSMITH SENTINEL — SCANNER MANAGEMENT")
        print("Select a scanner to verify and install its available official update.")
        print("Selection authorizes verification, downloads and installation of that scanner only.")
        print("No hashes to enter. Failed integrity checks always block activation.")
        print("For an unready scanner, selection installs/repairs the pinned version first.")
        try:
            service = VersionService(paths)
            rows = service.latest(service.local())
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"Update metadata unavailable: {type(exc).__name__}. No changes made.")
            rows = []
        scanner_choices = numbered(SCANNERS, reserved=(5, 6, 7, 8, 9))
        records = {row.scanner: row for row in rows}
        if rows:
            table(["#", "Scanner", "Installed", "Approved", "Latest", "Runtime", "Availability"],
                  [[number, label(key), records[key].installed, records[key].approved, records[key].latest, records[key].runtime, records[key].update] for number, key in scanner_choices.items() if key in records],
                  [3, 34, 20, 12, 12, 23, 25])
            for row in rows:
                if row.runtime_detail:
                    print(f"  {row.scanner}: {row.runtime_detail}")
        print("  5. Verify installed scanner integrity (offline)")
        print("  6. Repair / install approved scanner (one scanner)")
        print("  7. View last installation diagnostics")
        print("  8. Refresh available updates / retry")
        print("  9. Back\n  0. Exit Sentinel")
        selected = choice("Select action", set(scanner_choices) | {"5", "6", "7", "8", "9", "0"})
        if selected == "9":
            return False
        if selected == "0":
            return True
        if selected == "8":
            continue
        try:
            if selected == "5":
                verify_scanners(paths)
            elif selected == "7":
                scanner_diagnostics(paths)
            elif selected == "6":
                scanner = select_scanner("Select one scanner to repair (authorizes approved artifact downloads)")
                if scanner:
                    print(f"Reinstalling the approved {scanner} release; no version or pin change ...")
                    result = UpdateService(paths).install(scanner, repair=True)
                    print(f"{scanner}: {result.state} — {result.message}")
            elif scanner_choices.get(selected) not in records:
                print("No verified update metadata available; nothing installed. Offline verification and approved repair remain available.")
            else:
                record = records[scanner_choices[selected]]
                if record.runtime_available is False:
                    print(f"{record.scanner}: {record.runtime_detail}")
                elif not record.ready and record.scanner == "semgrep" and not record.pin_verified:
                    # Only a genuinely unapproved platform with a pre-existing
                    # publisher wheel pin can enter this initial approval path.
                    print(f"Verifying and approving the pinned Semgrep {record.approved} dependency closure ...")
                    result = approve_initial_semgrep(paths, owner_confirmed=True, allow_network=True, expected_version=record.approved, progress=print)
                    print(f"semgrep: {result.state} — {result.detail}")
                elif not record.ready:
                    print(f"Installing/repairing approved {record.scanner} {record.approved} ...")
                    result = UpdateService(paths).install(record.scanner, repair=True)
                    print(f"{record.scanner}: {result.state} — {result.message}")
                elif record.update not in {"review required", "update available"}:
                    print(f"{record.scanner}: {record.update}. No update required.")
                else:
                    if record.scanner == 'semgrep':
                        print("Note: a newer Semgrep version may retain upstream dependency vulnerabilities; updating is not remediation.")
                    print(f"Checking and installing verified {record.scanner} {record.latest} ...")
                    result = update_selected(paths, record.scanner, expected_version=record.latest,
                                             owner_confirmed=True, allow_network=True, progress=print)
                    print(f"{record.scanner}: {result.state} — {result.detail}")
                    if record.scanner == 'semgrep' and result.state == 'installed':
                        print("Semgrep scanner-version updates do not imply unresolved dependency advisories are fixed.")
        except (ReleaseError, OperationBusy, OSError, ValueError, TimeoutError, RuntimeError, KeyboardInterrupt) as exc:
            # ReleaseError is produced by Sentinel's own bounded validation
            # paths. Other exceptions may contain arbitrary subprocess output.
            detail = str(exc) if isinstance(exc, (ReleaseError, OperationBusy)) else type(exc).__name__
            print(f"OPERATION BLOCKED: {detail}")
            print("Use Verify (5), approved Repair (6), Diagnostics (7), or Refresh/Retry (8). No integrity bypass is available.")
        pause()


def _report_menu(paths: Paths, *, profile: str | None = None) -> bool:
    from sentinel.cli import list_findings, history, report
    while True:
        header("BLACKSMITH SENTINEL — REPORTS")
        print("  1. Generate report from existing scanner results")
        print("  2. View Markdown report")
        print("  3. View findings (first 25)")
        print("  4. View run history")
        print("  5. Export Markdown / JSON report")
        print("  6. Show / open project report folder")
        print("  9. Back\n  0. Exit Sentinel")
        selected = choice("Select report action", {"1", "2", "3", "4", "5", "6", "9", "0"})
        if selected == "9":
            return False
        if selected == "0":
            return True
        if selected == "1":
            report(paths, None, profile=profile)
        elif selected == "2":
            report(paths, "show", profile=profile)
        elif selected == "3":
            list_findings(paths, profile=profile)
        elif selected == "4":
            history(paths)
        elif selected == "6":
            from pathlib import Path
            import os, subprocess, sys, shutil
            folder = paths.profile_reports(profile)
            print(f"Report folder: {folder}")
            if folder.is_dir() and confirm("Open folder in file manager?"):
                opener = "open" if sys.platform == "darwin" else "xdg-open" if (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")) else None
                if opener and shutil.which(opener): subprocess.run([opener, str(folder)], check=False)
        elif selected == "5":
            fmt = choice("Format: 1 Markdown, 2 JSON", {"1", "2", "0"})
            if fmt == "0":
                continue
            try:
                name = input("Enter destination file path (existing parent directory): ").strip()
            except (KeyboardInterrupt, EOFError):
                print()
                continue
            if not name:
                continue
            from pathlib import Path
            report(paths, "export", fmt="markdown" if fmt == "1" else "json", output=Path(name).expanduser(), no_interactive=False, profile=profile)
        pause()


def _choose_profile(paths: Paths, current: str | None) -> str | None:
    """In-memory per-session profile selection; never silently persist changes."""
    from sentinel.cli import _scope_ready
    if not _scope_ready(paths):
        pause()
        return current
    profiles = load_profiles(paths.scan_root)
    section("SELECT SCAN PROFILE — no scan runs during selection")
    print("  0. Default discovered targets" if paths.standalone else "  0. Legacy default targets")
    numbers = {str(index): name for index, name in enumerate(profiles, start=1)}
    for number, name in numbers.items():
        print(f"  {number}. {name} — {profiles[name]['description']}")
        for scanner, roots in profiles[name]["targets"].items():
            print(f"       {label(scanner)}: {', '.join(roots)}")
    print("  9. Cancel selection")
    selection = choice("Select approved scope", set(numbers) | {"0", "9"})
    if selection == "9":
        return current
    return numbers.get(selection)


def _projects_menu(paths: Paths) -> Paths:
    from pathlib import Path
    from sentinel.projects import load, save, select, add
    from sentinel.services.locking import operation_lock
    try:
        data = load(paths.root)
        print("  0. Return without changes")
        print("  1. Default parent/configured project")
        for i, item in enumerate(data['projects'], 2):
            print(f"  {i}. {item['name']} — {item['path']}")
        print("  A. Add project")
        print("  R. Remove registration (reports preserved)")
        picked = choice("Select project", {str(i) for i in range(len(data['projects'])+2)} | {'a','r'})
        if picked == '0': return paths
        with operation_lock(paths):
            if picked == 'a':
                name = input("Project name: ").strip(); path = input("Folder path: ").strip()
                add(paths.root, name, path, base=Path.cwd()); data = load(paths.root)
            elif picked == 'r':
                name = input("Exact registered name to remove: ").strip()
                if name not in {item['name'] for item in data['projects']}: raise ValueError("Unknown project")
                data['projects'] = [item for item in data['projects'] if item['name'] != name]
                if data.get('active_project') == name: data['active_project'] = None
                save(paths.root, data); return paths
            else:
                name = 'default' if picked == '1' else data['projects'][int(picked)-2]['name']
            chosen = select(paths.root, name)
            data['active_project'] = None if name == 'default' else name
            save(paths.root, data)
            return chosen
    except (OSError, ValueError, RuntimeError, EOFError, KeyboardInterrupt) as exc:
        print(f"Project selection stopped: {exc}"); pause(); return paths


def interactive(paths: Paths) -> int:
    from sentinel import __version__
    from sentinel.cli import doctor, history, local_status, parser_factory
    selected_profile: str | None = None
    while True:
        header(f"BLACKSMITH SENTINEL   v{__version__}")
        print(f"  Scan directory: {paths.target_display}")
        print(f"  Scan target profile: {selected_profile or ('project-default' if paths.standalone else 'legacy-default')}")
        print("  1. Check Scanner Versions & Status     (read-only, checks official latest)")
        print("  2. Install / Update Scanner            (one at a time)")
        print("  3. Run Individual Security Check       (opens scanner submenu)")
        print(f"  4. Run Quick Security Check            ({len(SCANNERS)} scanners, no Git history)")
        print("  5. Run Complete Static Assessment      (includes Git history)")
        print("  6. Run Offline AI Security Checks")
        print("  7. View Security Findings")
        print("  8. Generate / View / Export Report")
        print("  9. Diagnostics & Command Help")
        print(" 10. Select Scan Target Profile")
        print(" 11. Select / Manage Projects")
        print(" 12. Select Custom Folder (this session)")
        if paths.standalone:
            print("  13. Inspect Project Discovery           (read-only, no scan)")
        print("  0. Exit")
        selected = choice("Select option [0–13]" if paths.standalone else "Select option [0–12]", set("0123456789") | {"10", "11", "12"} | ({"13"} if paths.standalone else set()))
        if selected == "0":
            print("Blacksmith Sentinel closed. No background jobs were started.")
            return 0
        if selected == "1":
            local_status(paths, latest=True)
        elif selected == "2":
            if _updates_menu(paths):
                return 0
        elif selected == "3":
            if _scanner_menu(paths, profile=selected_profile):
                return 0
        elif selected == "4":
            _scan_detail(paths, "quick", profile=selected_profile)
            continue
        elif selected == "5":
            _scan_detail(paths, "full", profile=selected_profile)
            continue
        elif selected == "6":
            _scan_detail(paths, "ai")
            continue
        elif selected == "7":
            from sentinel.cli import list_findings
            list_findings(paths, profile=selected_profile)
        elif selected == "8":
            if _report_menu(paths, profile=selected_profile):
                return 0
        elif selected == "10":
            selected_profile = _choose_profile(paths, selected_profile)
            continue
        elif selected == "11":
            paths = _projects_menu(paths)
            selected_profile = None
            continue
        elif selected == "12":
            try:
                from pathlib import Path
                raw = input("Folder path (empty cancels): ").strip()
                if raw:
                    paths = paths.with_project(raw, base=Path.cwd()); selected_profile = None
            except (OSError, ValueError) as exc:
                print(f"Selection blocked: {exc}"); pause()
            continue
        elif selected == "13":
            from sentinel.cli import _scope_ready, show_discovery
            if _scope_ready(paths):
                try:
                    show_discovery(paths, profile=selected_profile)
                except (OSError, ValueError) as exc:
                    print(f"Discovery blocked: {exc}")
        elif selected == "9":
            doctor(paths)
            section("DIRECT TERMINAL COMMANDS")
            parser_factory().print_help()
        pause()
