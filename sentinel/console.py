"""File purpose: Numbered Blacksmith Sentinel terminal menus and submenus.
Version/date: SENT-UX.1.3A / 2026-12-13
Company: BLACK< SMITH Labs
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
from sentinel.formatting import (confirm, pause, console_header, console_group,
                                 console_footer, display_text, clear_screen, COMPANY_WORDMARK)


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
    console_header("INDIVIDUAL ASSESSMENT")
    console_group("PRIMARY SCANNERS")
    for number, key in numbered(SINGLE_CHECKS).items():
        if key not in REGISTRY:
            continue
        print(f"  {number}. {label(key)} - {REGISTRY[key].purpose}")
    console_group("EXTENDED ASSESSMENT")
    for number, key in numbered(SINGLE_CHECKS).items():
        if key not in REGISTRY:
            print(f"  {number}. {label(key)} - Entire repository history")
    console_footer()


def _scan_detail(paths: Paths, target: str, *, profile: str | None = None) -> None:
    from sentinel.cli import _scope_ready
    if not _scope_ready(paths):
        pause()
        return
    console_header(f"{target.upper()} ASSESSMENT")
    print(f"Selected operation: {NAMES[target]}")
    print(f"Scan directory: {display_text(paths.target_display)}")
    print(f"Selected scan scope: {profile or ('project-default' if paths.standalone else 'legacy-default')}")
    if target == "quick":
        print("Scope: " + ", ".join(label(key) for key in SCANNERS) + ". No Git history or LLM calls; dependency advisory lookups may use the network.")
    elif target == "full":
        print("Scope: " + ", ".join(label(key) for key in SINGLE_CHECKS))
        print("The full static assessment can take considerably longer.")
    else:
        print("Exactly one selected scanner will execute." if target != "ai" else "Synthetic reference controls only; no model, provider or target application execution.")
    if target in {"full", "gitleaks-history"}:
        print("Git history assessment is repository-wide and requires the explicitly selected repository root.")
    if target in {"quick", "full", "osv"}:
        print("OSV may transmit dependency package/version metadata; reports remain local.")
    print("A report will be attempted after success, findings, scanner error or cancellation.")
    if not confirm("Start this operation?"):
        print("Operation cancelled before execution.")
        return
    from sentinel.cli import run_scan
    # The shared CLI still owns execution and exit-code policy. The menu owns
    # presentation only, and receives the evidence captured under its scan lock.
    shown = False
    def present(result, code):
        nonlocal shown
        shown = True
        _assessment_result_menu(paths, result, code, profile=profile if target != "ai" else None)
    result = run_scan(paths, target, yes=True, no_interactive=False,
                      profile=profile if target != "ai" else None, on_assessment=present)
    if not shown:
        console_group("ASSESSMENT RESULT")
        print(f"  Assessment did not produce a result view (exit {result}). Review the preceding diagnostic.")
        pause()


def _assessment_result_menu(paths, result, code, *, profile=None):
    import sys
    from sentinel.assessment import Assessment
    from sentinel.formatting import assessment_group
    view = Assessment(result, exit_code=code,
                      project=paths.project.display_name if paths.project else str(paths.scan_root.name),
                      profile=profile or ("project-default" if paths.standalone else "legacy-default"))
    while True:
        console_header("ASSESSMENT RESULT", assessment=True)
        view.render()
        assessment_group("DETAILS ON DEMAND")
        print("  1. View detailed security report")
        print("  2. View current findings & remediation")
        print("  3. View technical diagnostics")
        print("  0. Return to previous menu")
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            return
        try:
            selected = input("\nSelect 1–3, or press Enter to return: ").strip()
        except (EOFError, KeyboardInterrupt):
            return
        if selected in {"", "0"}:
            return
        if selected not in {"1", "2", "3"}:
            print("Invalid selection. Choose 1, 2, 3 or 0.")
            continue
        console_header({"1": "DETAILED SECURITY REPORT", "2": "FINDINGS & REMEDIATION", "3": "ASSESSMENT DIAGNOSTICS"}[selected], assessment=True)
        {"1": view.show_report, "2": view.show_findings, "3": view.show_diagnostics}[selected]()
        pause()


def _scanner_menu(paths: Paths, *, profile: str | None = None) -> bool:
    options = numbered(SINGLE_CHECKS)
    while True:
        _show_scanner_selection()
        selected = choice("Select exactly one scanner", set(options) | {"0"})
        if selected == "0":
            return False
        if profile is None:
            _scan_detail(paths, options[selected])
        else:
            _scan_detail(paths, options[selected], profile=profile)


def _updates_menu(paths: Paths) -> bool:
    """Read-only entry; network or mutation only after explicit action."""
    from sentinel.services.versions import VersionService
    from sentinel.services.simple_updates import update_selected, approve_initial_semgrep
    from sentinel.services.release_updates import ReleaseError
    from sentinel.services.locking import OperationBusy
    from sentinel.services.updates import UpdateService
    from sentinel.cli import verify_scanners, scanner_diagnostics, local_status

    def select_scanner(prompt):
        console_header("SELECT SCANNER")
        options = numbered(SCANNERS)
        for number, key in options.items():
            print(f"  {number}. {label(key)}")
        print("  0. Cancel")
        return options.get(choice(prompt, set(options) | {"0"}))

    while True:
        console_header("SCANNER MANAGEMENT")
        print("  Managed engines: " + ", ".join(REGISTRY[key].name for key in SCANNERS))
        print("  Local integrity checks and approved scanner lifecycle.")
        print("  No hashes to enter. Failed integrity checks block activation.")
        console_group("VERSION MANAGEMENT")
        print("  1. Check installed versions & available updates (online, read-only)")
        print("  2. Install / update one scanner")
        console_group("INTEGRITY & MAINTENANCE")
        print("  3. Verify installed scanner integrity (offline)")
        print("  4. Repair / install one approved scanner")
        print("  5. View last installation diagnostics")
        print("  6. View local scanner status (offline)")
        console_footer()
        selected = choice("Select action", set("0123456"))
        if selected == "0":
            return False
        try:
            if selected == "1":
                local_status(paths, latest=True)
            elif selected == "3":
                verify_scanners(paths)
            elif selected == "5":
                scanner_diagnostics(paths)
            elif selected == "6":
                local_status(paths)
            elif selected == "4":
                scanner = select_scanner("Select scanner (authorizes approved artifact downloads)")
                if not scanner:
                    continue
                print(f"Reinstalling the approved {scanner} release; no version or pin change ...")
                result = UpdateService(paths).install(scanner, repair=True)
                print(f"{scanner}: {result.state} — {result.message}")
            elif selected == "2":
                scanner = select_scanner("Select scanner (authorizes verification, downloads and installation)")
                if not scanner:
                    continue
                service = VersionService(paths)
                records = [row for row in service.latest(service.local((scanner,))) if row.scanner == scanner]
                if len(records) != 1:
                    print("No verified update metadata available; nothing installed.")
                    pause()
                    continue
                record = records[0]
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
            detail = str(exc) if isinstance(exc, (ReleaseError, OperationBusy)) else type(exc).__name__
            print(f"OPERATION BLOCKED: {detail}")
            print("Use Verify (3), approved Repair (4), Diagnostics (5), or Check versions (1). No integrity bypass is available.")
        pause()


def _report_menu(paths: Paths, *, profile: str | None = None) -> bool:
    from sentinel.cli import list_findings, history, report
    while True:
        console_header("REPORTS & FINDINGS")
        print(f"  Directory: {display_text(paths.target_display)}")
        print(f"  Profile: {profile or ('project-default' if paths.standalone else 'legacy-default')}")
        console_group("ASSESSMENT RESULTS")
        print("  1. View latest Markdown report")
        print("  2. View findings (first 25)")
        print("  3. View run history (project-wide)")
        console_group("REPORT MANAGEMENT")
        print("  4. Regenerate report from existing results (no scan)")
        print("  5. Export Markdown / JSON report")
        print("  6. Show / open project report folder")
        console_footer()
        selected = choice("Select report action", set("0123456"))
        if selected == "0":
            return False
        if selected == "1":
            report(paths, "show", profile=profile)
        elif selected == "2":
            list_findings(paths, profile=profile)
        elif selected == "3":
            history(paths)
        elif selected == "4":
            report(paths, None, profile=profile)
        elif selected == "6":
            from pathlib import Path
            import os, subprocess, sys, shutil
            from sentinel.cli import _scope_ready
            if not _scope_ready(paths):
                pause()
                continue
            folder = paths.profile_reports(profile)
            print(f"Report folder: {folder}")
            if folder.is_dir() and confirm("Open folder in file manager?"):
                opener = "open" if sys.platform == "darwin" else "xdg-open" if (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")) else None
                if opener and shutil.which(opener): subprocess.run([opener, str(folder)], check=False)
        elif selected == "5":
            console_header("EXPORT REPORT")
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
    console_header("SELECT SCAN PROFILE - no scan runs during selection")
    print("  D. Default discovered targets" if paths.standalone else "  D. Legacy default targets")
    numbers = numbered(profiles)
    for number, name in numbers.items():
        print(f"  {number}. {name} — {profiles[name]['description']}")
        for scanner, roots in profiles[name]["targets"].items():
            print(f"       {label(scanner)}: {', '.join(roots)}")
    print("  0. Cancel selection")
    selection = choice("Select approved scope", set(numbers) | {"0", "d"})
    if selection == "0":
        return current
    return numbers.get(selection)


def _projects_menu(paths: Paths) -> Paths:
    from pathlib import Path
    from sentinel.projects import load, save, select, add
    from sentinel.services.locking import operation_lock
    try:
        data = load(paths.root)
        console_header("SELECT / MANAGE PROJECTS")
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


def _rules_menu(paths: Paths) -> None:
    from sentinel.cli import show_rules, show_rule_validation, show_scanners
    while True:
        console_header("RULES & DETECTION INVENTORY")
        console_group("EXISTING DETECTION CAPABILITIES")
        print("  1. Inspect local rules and provenance")
        print("  2. Validate native rules (bundled synthetic fixtures)")
        print("  3. View scanner capabilities and intelligence sources")
        console_footer()
        selected = choice("Select action", set("0123"))
        if selected == "0":
            return
        if selected == "1":
            show_rules(paths)
        elif selected == "2":
            if not confirm("Run bundled native validation (no project scan)?"):
                continue
            show_rule_validation(paths)
        else:
            show_scanners()
        pause()


def _workspace_menu(paths: Paths, profile: str | None) -> tuple[Paths, str | None]:
    from pathlib import Path
    from sentinel.cli import _scope_ready, show_discovery
    while True:
        console_header("PROJECTS & SCAN SCOPE")
        print(f"  Directory: {display_text(paths.target_display)}")
        print(f"  Profile: {profile or ('project-default' if paths.standalone else 'legacy-default')}")
        console_group("PROJECT CONFIGURATION")
        print("  1. Select / manage registered projects")
        print("  2. Select scan profile")
        print("  3. Select custom directory (this session)")
        if paths.standalone:
            print("  4. Inspect project discovery (read-only, no scan)")
        console_footer()
        selected = choice("Select action", set("01234" if paths.standalone else "0123"))
        if selected == "0":
            return paths, profile
        if selected == "1":
            chosen = _projects_menu(paths)
            if chosen != paths:
                paths, profile = chosen, None
        elif selected == "2":
            profile = _choose_profile(paths, profile)
        elif selected == "3":
            console_header("SELECT CUSTOM DIRECTORY")
            try:
                raw = input("Folder path (empty cancels): ").strip()
                if raw:
                    chosen = paths.with_project(raw, base=Path.cwd())
                    if chosen != paths:
                        paths, profile = chosen, None
            except (OSError, ValueError, EOFError, KeyboardInterrupt) as exc:
                print(f"Selection blocked: {type(exc).__name__}")
                pause()
        elif selected == "4":
            if not _scope_ready(paths):
                pause()
                continue
            try:
                show_discovery(paths, profile=profile)
            except (OSError, ValueError) as exc:
                print(f"Discovery blocked: {exc}")
            pause()


def _diagnostics_menu(paths: Paths) -> None:
    from sentinel.cli import doctor, parser_factory, show_paths
    while True:
        console_header("SYSTEM & SUPPORT")
        console_group("DIAGNOSTICS")
        print("  1. System diagnostics")
        print("  2. Show installation and project paths")
        console_group("SUPPORT")
        print("  3. CLI command reference")
        console_footer()
        selected = choice("Select action", set("0123"))
        if selected == "0":
            return
        if selected == "1":
            doctor(paths)
        elif selected == "2":
            show_paths(paths)
        else:
            parser_factory().print_help()
        pause()


def _retained_overview(paths: Paths, profile: str | None) -> None:
    """Bounded, no-follow read of existing report; never a freshness verdict."""
    import json
    from security.scripts.standalone_scope import _open_regular_nofollow
    try:
        if not paths.standalone or paths.project is None:
            raise ValueError("No standalone project")
        with _open_regular_nofollow(paths.profile_reports(profile) / "security-summary.json") as stream:
            raw = stream.read(8 * 1024 * 1024 + 1)
        if len(raw) > 8 * 1024 * 1024:
            raise ValueError("Report exceeds overview limit")
        data = json.loads(raw)
        if (not isinstance(data, dict) or data.get("schema") != "SEC-3.0-summary-v1"
                or data.get("project_root") != str(paths.scan_root)
                or data.get("scan_profile") != (profile or "project-default")
                or data.get("report_status") != "generated"):
            raise ValueError("Unmatched retained report")
        counts = data["finding_counts"]
        keys = ("potential_weakness", "confirmed_vulnerability", "code_quality_issue", "missing_coverage")
        if any(type(counts[k]) is not int or counts[k] < 0 for k in keys):
            raise ValueError("Invalid retained counts")
        coverage = data.get("coverage")
        if coverage not in ("complete", "incomplete"):
            coverage = "unknown"
        print(f"  Retained findings: {counts['potential_weakness'] + counts['confirmed_vulnerability']} security | {counts['code_quality_issue']} quality | {counts['missing_coverage']} missing coverage")
        print(f"  Retained check coverage: {coverage} (not a current clearance)")
        print(f"  Report generated: {display_text(str(data.get('generated_at', 'unknown'))[:40])}")
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        print("  Retained assessment: unavailable for this project/profile")


def interactive(paths: Paths) -> int:
    from sentinel import __version__
    selected_profile: str | None = None
    while True:
        console_header("Software Security & Code Quality Assurance", version=__version__)
        print(f"  Project: {display_text(paths.project.display_name if paths.project else 'Not selected' if paths.standalone else 'Legacy layout')}")
        print(f"  Directory: {display_text(paths.target_display)}")
        print(f"  Profile: {selected_profile or ('project-default' if paths.standalone else 'legacy-default')}")
        print("  Scanner readiness: not checked here (see Scanner management)")
        _retained_overview(paths, selected_profile)
        console_group("ASSESSMENT")
        print(f"  1. Quick assessment ({len(SCANNERS)} scanners, no Git history)")
        print("  2. Complete assessment (includes Git history)")
        print("  3. Run individual scanner")
        print("  4. Offline AI reference checks")
        console_group("SCANNERS & INTELLIGENCE")
        print("  5. Scanner management")
        print("  6. Rules & detection inventory")
        console_group("WORKSPACE")
        print("  7. Reports, findings & history")
        print("  8. Projects & scan scope")
        console_group("SYSTEM")
        print("  9. Diagnostics & help")
        console_footer("Exit Sentinel")
        selected = choice("Select option [0-9]", set("0123456789"))
        if selected == "0":
            clear_screen()
            print(f"{COMPANY_WORDMARK} | SENTINEL")
            print("Sentinel closed. No background jobs were started.")
            return 0
        if selected in {"1", "2"}:
            _scan_detail(paths, "quick" if selected == "1" else "full", profile=selected_profile)
        elif selected == "3":
            _scanner_menu(paths, profile=selected_profile)
        elif selected == "4":
            _scan_detail(paths, "ai")
        elif selected == "5":
            _updates_menu(paths)
        elif selected == "6":
            _rules_menu(paths)
        elif selected == "7":
            _report_menu(paths, profile=selected_profile)
        elif selected == "8":
            paths, selected_profile = _workspace_menu(paths, selected_profile)
        elif selected == "9":
            _diagnostics_menu(paths)
