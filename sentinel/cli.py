"""File purpose: Direct headless CLI matching Blacksmith Sentinel console operations.
Version/date: SENT-UX.1.3 / 2026-12-13
Company: Blacksmith Labs
Owner: Habip.D

How to use this script:
  `python3 -m sentinel --help` and `python3 -m sentinel scan semgrep`.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from sentinel import NAMES, PROFILES, SCANNERS, SINGLE_CHECKS, __version__
from sentinel.config import Paths, ProjectPathError
from sentinel.scanners import NATIVE_SCANNERS, REGISTRY, label, scanner_inventory
from sentinel.targets import load_profiles, resolve_profile
from sentinel.formatting import confirm, header, section, status, table
from sentinel.services.engine import SecurityService
from sentinel.services.locking import OperationBusy, operation_lock
from sentinel.services.process import safe_diagnostic
from sentinel.services.updates import UpdateService
from sentinel.services.release_updates import ReleaseUpdateService, ReleaseError
from sentinel.services.versions import VersionService


def parser_factory() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m sentinel",
        description="Blacksmith Sentinel — Software Security & Code Quality Assurance",
        epilog="""No command opens the numbered terminal menu (interactive TTY only).

COMMAND LINE REFERENCE (from repository root)
  python -m sentinel                           Interactive terminal menu
  python -m sentinel --help                    Full help and commands
  python -m sentinel status                    Installed/approved status (offline)
  python -m sentinel doctor                    Offline readiness diagnostics
  python -m sentinel verify [scanner]          Verify installed integrity/readiness
  python -m sentinel repair semgrep --yes      Reinstall only the approved release
  python -m sentinel approve-semgrep --allow-network --yes  Approve/install initial pinned release
  python -m sentinel versions check            Check latest official releases (read-only)
  python -m sentinel versions check semgrep    One scanner's upstream/installed version
  python -m sentinel releases update gitleaks --allow-network --yes   Verified one-step update
  python -m sentinel install gitleaks          Install ONE approved scanner (confirm)
  python -m sentinel update osv                Update ONE approved scanner (confirm)
  python -m sentinel update zizmor --yes       Install an ALREADY-approved release
  python -m sentinel releases prepare gitleaks --allow-network   Stage official release
  python -m sentinel releases verify gitleaks   Offline publisher-digest verification
  python -m sentinel releases activate gitleaks --sha256 <digest> --yes
  python -m sentinel semgrep-lock inspect       Read-only Semgrep lock verification
  python -m sentinel semgrep-remediation status   SEC-3.4 read-only status
  python -m sentinel semgrep-remediation prepare --allow-network   Experimental wheelhouse
  python -m sentinel semgrep-remediation verify   Validate isolated candidate
  python -m sentinel semgrep-remediation test     Ephemeral isolated smoke tests
  python -m sentinel semgrep-remediation approve --sha256 <digest> --yes   Lab-only approval
  python -m sentinel semgrep-lock prepare --allow-network    Prepare wheel-only lock candidate
  python -m sentinel semgrep-lock approve --sha256 <reviewed-digest> --yes
  python -m sentinel rules inspect            Inspect local rule inventory (offline, no scan)
  python -m sentinel rules validate           Test local Semgrep rules against bundled fixtures
  python -m sentinel targets discover         Inspect discovered inputs (offline, no scan)
  python -m sentinel targets list             Show approved scan profiles (offline)
  python -m sentinel targets show backend     Inspect effective scanner targets
  python -m sentinel scan semgrep --profile backend  Target backend profile
  python -m sentinel report --profile backend     Generate backend-profile summary
  python -m sentinel scan semgrep              Scan source code only
  python -m sentinel scan gitleaks             Scan working-tree secrets only
  python -m sentinel scan osv                  Scan dependency lockfiles only
  python -m sentinel scan zizmor               Scan GitHub workflows only
  python -m sentinel scan gitleaks-history --yes   Explicit Git history secret scan
  python -m sentinel scan quick --yes          Four-scanner quick profile
  python -m sentinel scan full --yes           Four scanners plus Git history
  python -m sentinel scan ai                   Offline AI security fixtures
  python -m sentinel report                    Generate consolidated SEC-3.x report
  python -m sentinel report show               Show existing Markdown report
  python -m sentinel report show --format operation  Latest Sentinel run report
  python -m sentinel report export --output ./scan-report.md  Export report
  python -m sentinel findings                  Show normalized findings
  python -m sentinel history                   Show recent Sentinel operations

Use COMMAND --help for command-specific arguments. Version checks never
install tools; update/install only approved pins. Scan commands attempt report
generation even after findings, failure or cancellation. No automatic scanning,
updates, background jobs or production access is built into Sentinel.
""",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"Blacksmith Sentinel {__version__}")
    parser.add_argument("--project-root", "--target", dest="project_root", help="Select a project directory for this invocation; relative to caller directory")
    parser.add_argument("--legacy-layout", action="store_true", help="Transitional compatibility: explicitly use the original embedded layout")
    parser.add_argument("--no-interactive", action="store_true", help="Disable prompting and use plain terminal output")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    sub.add_parser("help", help="Show complete command reference")
    sub.add_parser("paths", help="Show independent installation and project paths (no scan)")
    catalogue = sub.add_parser("scanners", help="Show reviewed scanner capabilities and providers (offline)")
    catalogue.add_argument("--json", action="store_true", help="Print reviewed capability inventory, not readiness")
    rules = sub.add_parser("rules", help="Inspect and validate bundled local rules")
    rule_sub = rules.add_subparsers(dest="rules_action", required=True)
    ri = rule_sub.add_parser("inspect", help="List local rules, languages and limitations")
    ri.add_argument("--json", action="store_true", help="Machine-readable rule inventory")
    rv = rule_sub.add_parser("validate", help="Validate bundled Semgrep fixtures with the approved managed scanner")
    rv.add_argument("--json", action="store_true", help="Machine-readable native validation evidence")
    projects = sub.add_parser("projects", help="Manage local project registrations")
    psub = projects.add_subparsers(dest="project_action", required=True)
    psub.add_parser("list", help="List registered projects")
    padd = psub.add_parser("add", help="Register a project folder")
    padd.add_argument("name"); padd.add_argument("path")
    for action in ("select", "remove"):
        item = psub.add_parser(action)
        item.add_argument("name")
    psub.add_parser("init", help="Create a local default configuration if absent")
    sub.add_parser("status", help="Read local installed/approved scanner status (no network)")
    sub.add_parser("doctor", help="Diagnose local files and scanner integrity (no network)")
    verify = sub.add_parser("verify", help="Verify installed scanner integrity and readiness (offline)")
    verify.add_argument("scanner", choices=SCANNERS, nargs="?")
    approval = sub.add_parser("approve-semgrep", help="Verify and install initially unapproved, publisher-wheel-pinned Semgrep")
    approval.add_argument("--allow-network", action="store_true")
    approval.add_argument("--yes", action="store_true")
    v = sub.add_parser("versions", help="Read-only latest official scanner release check (network)")
    vs = v.add_subparsers(dest="version_action", required=True)
    vc = vs.add_parser("check", help="Compare installed, approved and latest stable versions")
    vc.add_argument("scanner", choices=SCANNERS, nargs="?", help="Limit query to exactly one scanner")
    for cmd in ("install", "update", "repair"):
        p = sub.add_parser(cmd, help=f"{cmd.title()} one pinned, integrity-approved scanner")
        p.add_argument("scanner", choices=SCANNERS, help="Install exactly one scanner")
        p.add_argument("--yes", action="store_true", help="Acknowledge the single-scanner installation/update")
    releases = sub.add_parser("releases", help="SEC-3.5 controlled official update review, caching and activation")
    rs = releases.add_subparsers(dest="release_action", required=True)
    rupdate = rs.add_parser("update", help="SEC-3.6: verify/approve/install ONE selected official release, no typed digest")
    rupdate.add_argument("scanner", choices=SCANNERS)
    rupdate.add_argument("--allow-network", action="store_true", help="Authorize official release downloads for the selected scanner")
    rupdate.add_argument("--yes", action="store_true", help="Explicitly approve this selected scanner's verified release")
    rprep = rs.add_parser("prepare", help="Review and stage newer stable official release")
    rprep.add_argument("scanner", choices=SCANNERS)
    rprep.add_argument("--allow-network", action="store_true", help="Explicitly authorize release metadata and artifact downloads")
    rprep.add_argument("--replace-candidate", action="store_true", help="Replace prior unapproved native candidate")
    rverify = rs.add_parser("verify", help="Verify staged release SHA-256 and executable offline")
    rverify.add_argument("scanner", choices=NATIVE_SCANNERS)
    ractivate = rs.add_parser("activate", help="Explicitly approve and install verified release atomically")
    ractivate.add_argument("scanner", choices=NATIVE_SCANNERS)
    ractivate.add_argument("--sha256", required=True, help="Exact candidate SHA-256 displayed by verify")
    ractivate.add_argument("--yes", action="store_true", help="Explicit operator approval and installation")
    sem = sub.add_parser("semgrep-lock", help="Prepare, inspect or approve the Semgrep platform dependency lock")
    smenu = sem.add_subparsers(dest="semgrep_lock_action", required=True)
    smenu.add_parser("inspect", help="Read-only inspection of Semgrep's lock and approval state")
    sprep = smenu.add_parser("prepare", help="Prepare a hash-checked candidate from PyPI (not approved)")
    sprep.add_argument("--allow-network", action="store_true", help="Explicitly allow PyPI wheel and metadata retrieval")
    sprep.add_argument("--replace-candidate", action="store_true", help="Overwrite an existing unapproved candidate")
    sapp = smenu.add_parser("approve", help="Approve reviewed lock using its full SHA-256 digest")
    sapp.add_argument("--sha256", required=True, help="64-character lock digest reviewed by the owner")
    sapp.add_argument("--yes", action="store_true", help="Explicitly approve this exact platform/Python lock")
    rem = sub.add_parser("semgrep-remediation", help="SEC-3.4 isolated experimental Semgrep dependency remediation")
    rmenu = rem.add_subparsers(dest="remediation_action", required=True)
    rmenu.add_parser("status", help="Read approved scanner identity and local candidate status")
    rprep = rmenu.add_parser("prepare", help="Build isolated candidate; never alters tools.json or approved scanner")
    rprep.add_argument("--allow-network", action="store_true", help="Authorize PyPI wheel downloads only for candidate")
    rprep.add_argument("--replace-candidate", action="store_true", help="Replace only a previously unapproved candidate")
    rmenu.add_parser("verify", help="Verify local candidate wheelhouse and SHA-256 evidence offline")
    rmenu.add_parser("test", help="Run isolated offline installer and Semgrep detection fixture")
    rapp = rmenu.add_parser("approve", help="Approve lab candidate only; NEVER installs the operational scanner")
    rapp.add_argument("--sha256", required=True, help="Complete reviewed candidate evidence digest")
    rapp.add_argument("--yes", action="store_true", help="Explicit acknowledgment of lab-only approval")
    targets = sub.add_parser("targets", help="Read approved repository-relative scan target profiles")
    tsub = targets.add_subparsers(dest="targets_action", required=True)
    tsub.add_parser("list", help="List configured profiles; does not scan")
    td = tsub.add_parser("discover", help="Preview standalone candidate files, manifests, workflows and blockers; no scan")
    td.add_argument("--profile", help="Apply an explicitly selected target profile")
    td.add_argument("--json", action="store_true", help="Print local machine-readable candidate paths and reasons")
    tshow = tsub.add_parser("show", help="Show exactly which directories each scanner will analyze")
    tshow.add_argument("profile", help="Named profile from security/configs/scan-targets.json")
    scan = sub.add_parser("scan", help="Run exactly one scanner or an explicit profile; report after any attempt")
    scan.add_argument("target", choices=(*SINGLE_CHECKS, *PROFILES))
    scan.add_argument("--yes", action="store_true", help="Confirm a quick/full/history assessment in a headless terminal")
    scan.add_argument("--report", action="store_true", help="Compatibility flag; reports are always generated")
    scan.add_argument("--profile", help="Select a validated scan scope; omitted preserves legacy scan behavior")
    report = sub.add_parser("report", help="Generate or view existing security reports")
    report.add_argument("--profile", help="Report scope; omitted reads legacy default reports")
    rsub = report.add_subparsers(dest="report_action")
    show = rsub.add_parser("show", help="View existing report without running scans")
    show.add_argument("--profile", default=argparse.SUPPRESS, help="Read this profile's report")
    show.add_argument("--format", choices=("markdown", "json", "operation"), default="markdown")
    export = rsub.add_parser("export", help="Export existing report with restrictive file permissions")
    export.add_argument("--profile", default=argparse.SUPPRESS, help="Export this profile's report")
    export.add_argument("--format", choices=("markdown", "json", "operation"), default="markdown")
    export.add_argument("--output", type=Path, required=True)
    export.add_argument("--yes", action="store_true", help="Allow replacing an existing report export")
    findings = sub.add_parser("findings", help="List latest normalized findings without running scanners")
    findings.add_argument("--profile", help="Read findings from this scan profile")
    findings.add_argument("--limit", type=int, default=25)
    findings.add_argument("--severity", choices=("critical", "high", "medium", "low", "info", "unknown"))
    hist = sub.add_parser("history", help="Show per-operation Sentinel history (not an assessment gate)")
    hist.add_argument("--limit", type=int, default=20)
    return parser


def _print_records(rows) -> None:
    table(["Scanner", "Installed", "Approved", "Latest", "Integrity", "Runtime", "Availability"],
          [[label(row.scanner), row.installed, row.approved, row.latest, row.integrity, row.runtime, row.update] for row in rows],
          [34, 20, 10, 14, 11, 23, 25])
    for row in rows:
        if row.runtime_detail:
            print(f"  {row.scanner}: {row.runtime_detail}")
        if row.error:
            print(f"  {row.scanner}: {row.error}")


def local_status(paths: Paths, *, latest: bool = False, selected: tuple[str, ...] = SCANNERS) -> int:
    header("BLACKSMITH SENTINEL — SCANNER VERSIONS & STATUS")
    try:
        service = VersionService(paths)
        rows = service.local(selected)
        if latest:
            print("Checking published stable release metadata (read-only; no downloads or updates)…")
            service.latest(rows)
        _print_records(rows)
        print("\nVersion checking never installs, updates or scans anything.")
        if latest and any(r.latest == "unavailable" for r in rows):
            return 1
        return 0
    except (OSError, ValueError, ImportError) as exc:
        print(f"Status unavailable: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


def verify_scanners(paths: Paths, selected: tuple[str, ...] = SCANNERS) -> int:
    header("BLACKSMITH SENTINEL — INTEGRITY VERIFICATION")
    try:
        with operation_lock(paths):
            rows = VersionService(paths).local(selected)
        table(["Scanner", "Approved", "Installed", "Integrity", "Ready"],
              [[label(r.scanner), r.approved, r.installed, r.integrity, "yes" if r.ready else "no"] for r in rows],
              [34, 12, 22, 12, 8])
        print("Checks existing approved artifact/lock, installation receipt and version. No scans or downloads.")
        print("Semgrep lock/receipt verification is not a full runtime-file attestation or vulnerability clearance.")
        return 0 if len(rows) == len(selected) and all(r.ready for r in rows) else 2
    except (OSError, ValueError, OperationBusy, RuntimeError) as exc:
        print(f"Verification blocked: {type(exc).__name__}")
        return 2


def scanner_diagnostics(paths: Paths) -> None:
    header("BLACKSMITH SENTINEL — LAST INSTALLATION DIAGNOSTICS")
    service = UpdateService(paths)
    for scanner in SCANNERS:
        diagnostic = service.bootstrap_diagnostic(scanner)
        print(f"{label(scanner)}: {diagnostic or 'No recorded bootstrap diagnostic'}")
    print("These are historical attempt records, not current approval or readiness. Use Verify for current state.")
    print("Hash mismatch: refresh/retry only against the official publisher. Never approve a mismatched digest.")
    print("Dependency/version failure: keep the previous approved scanner; retry after a compatible release is available.")
    print("Missing/corrupt approved installation: choose Repair; exact approved cached bytes are reused when available.")


def doctor(paths: Paths) -> int:
    header("BLACKSMITH SENTINEL — DIAGNOSTICS")
    missing = paths.validate()
    print(f"Installation: {paths.installation_root}")
    print(f"Scan target:  {paths.target_display}")
    print(f"Python:     {sys.version.split()[0]}")
    print(f"Security:   {'available' if not missing else 'incomplete'}")
    if missing:
        print("Missing SEC-3.x files: " + ", ".join(missing))
        return 2
    result = verify_scanners(paths)
    scanner_diagnostics(paths)
    print("\nDiagnostic checks do not launch any security scans, installs or network requests.")
    return result


def _approve(phrase: str, *, yes: bool, no_interactive: bool) -> bool:
    return bool(yes) or (not no_interactive and confirm(phrase))


def install(paths: Paths, scanner: str, *, update: bool, yes: bool, no_interactive: bool, repair: bool = False) -> int:
    header(f"BLACKSMITH SENTINEL — {'REPAIR' if repair else 'UPDATE' if update else 'INSTALL'} {scanner.upper()}")
    print("Only the one selected scanner will be touched. Release pins must already be approved.")
    print("Checking versions does NOT approve a newer upstream release.")
    if not _approve(f"Install the approved {scanner} version?", yes=yes, no_interactive=no_interactive):
        print("No changes made. Supply --yes for headless/automation use.")
        return 2
    result = UpdateService(paths).install(scanner, update=update, repair=repair)
    print(f"{scanner}: {status(result.state)} — {result.message}")
    return 0 if result.state in {"installed", "already ready"} else 2


def run_scan(paths: Paths, target: str, *, yes: bool, no_interactive: bool, profile: str | None = None, on_assessment=None) -> int:
    if not _scope_ready(paths):
        return 2
    # Menu callers already showed the operation, project, authorization and
    # network disclosure. Keep the established headless output byte-compatible.
    compact = on_assessment is not None and not no_interactive
    if compact:
        if profile and target == "ai":
            print("Offline AI checks are independent of source-code profiles", file=sys.stderr)
            return 2
        if profile:
            resolve_profile(paths.scan_root, profile)
    else:
        header("BLACKSMITH SENTINEL — SECURITY CHECK")
        print(f"Scan target: {paths.target_display}")
        print(f"Selected: {NAMES[target]}")
        if profile:
            if target == "ai":
                print("Offline AI checks are independent of source-code profiles", file=sys.stderr)
                return 2
            selected = resolve_profile(paths.scan_root, profile)
            print(f"Scan profile: {profile} — {selected['description']}")
            for scanner, roots in selected["targets"].items():
                print(f"  {label(scanner)}: {', '.join(roots)}")
            print("  gitleaks-history (if selected): entire repository Git history")
        else:
            print("Scope: bundled synthetic references only; selected project is report context" if target == "ai" else "Scan profile: project-default (discovered project inputs)" if paths.standalone else "Scan profile: legacy-default")
        if paths.standalone and target != "ai":
            from security.scripts.standalone_scope import Scope
            scope = Scope(paths.scan_root, paths.root, paths.profile_reports(profile))
            if profile:
                scope.profile = selected["targets"]
            applicability = scope.applicability()
            if target in {"full", "gitleaks-history"} and applicability["gitleaks-history"]["state"] == "conditional":
                print("Git history is not authorized for this subdirectory. Select the containing repository root explicitly for history assessment.")
            checks = SCANNERS if target == "quick" else SINGLE_CHECKS if target == "full" else (target,)
            print("Current applicability (discovery only):")
            for key in checks:
                row = applicability[key]
                print(f"  {label(key)}: applicability={row['applicability']} | selection={row['selection']} — {row['reason']}")
            print("Scanner readiness is not checked in this preview; actual file coverage is not measured by discovery.")
        if target == "quick":
            print("Selected checks: " + ", ".join(label(key) for key in SCANNERS) + ". No Git history.")
        elif target == "full":
            print("Selected checks: " + ", ".join(label(key) for key in SINGLE_CHECKS))
        else:
            print(f"Selected check: {label(target)}." if target != "ai" else "Will run deterministic synthetic reference controls; no model or target application execution.")
        if paths.standalone and target in {"quick", "full", "osv"}:
            print("Dependency advisory lookup may transmit package/version metadata to advisory services. Reports remain local.")
    if (paths.standalone or target in {"quick", "full", "gitleaks-history"}) and not _approve("Start this broader security check?", yes=yes, no_interactive=no_interactive):
        print("Not started. Use --yes for headless execution.")
        return 2
    if compact:
        result = SecurityService(paths).scan(target, profile=profile, capture_assessment=True)
        report_ok = (result.report_outcome.exit_code == 0 and not result.report_outcome.cancelled and not result.report_outcome.timed_out)
        code = _assessment_exit(result, report_ok)
        on_assessment(result, code)
        return code
    result = SecurityService(paths).scan(target, profile=profile)
    print(f"Security check: {status(result.state)} (exit {result.outcome.exit_code}; {result.outcome.elapsed:.1f}s)")
    report_ok = (result.report_outcome.exit_code == 0 and
                 not result.report_outcome.cancelled and not result.report_outcome.timed_out)
    print(f"Report generation: {status('completed' if report_ok else 'failed')}")
    if report_ok:
        print(f"Report: {result.report_path}")
        summary = SecurityService(paths).summary(profile=profile)
        if summary:
            print(f"Report check coverage: {summary.get('coverage', 'unknown')} · Gate: {summary.get('gate', 'unknown')}")
            if paths.standalone and target != "ai":
                print("Native source evidence (current retained checks; full analysis not established):")
                for scanner in SCANNERS:
                    cov = summary.get("check_states", {}).get(scanner, {}).get("source_coverage")
                    if not cov:
                        continue
                    counts = cov["state_counts"]
                    reported = counts["native_target_reported"] + counts["native_package_source_reported"]
                    submitted = cov["submitted_explicit"] if cov["submitted_explicit"] is not None else "directory scope"
                    print(f"  {scanner}: selected={cov['selected']} | submitted={submitted} | native reported={reported} | finding-only={counts['finding_evidence_only']} | partial={counts['partial']} | skipped={counts['native_skipped']} | unknown={counts['unknown']}")
                    if cov.get("inventory_state"):
                        inv = cov.get("inventory") or {}
                        print(f"    Coverage inventory: {cov['inventory_state']} ({inv.get('records', 0)}/{cov['selected']} records)")
                    if scanner == "osv":
                        print(f"    Reported package identities (per manifest): {cov['native_packages_reported']}; full package coverage not established.")
                        dep = cov.get("dependency_reconciliation")
                        if dep:
                            print(f"    Literal identities matched: {dep['matched_literal_identities']}/{dep['expected_literal_identities']} (supported declarations only); unresolved: {cov['unresolved_package_records']}")
            if "semgrep" in summary.get("partial_checks", []):
                check = summary.get("check_states", {}).get("semgrep", {})
                warning_label = "partial-analysis" if any(w.get("type") == "Syntax error" for w in check.get("analysis_warnings", [])) else "partial-parsing"
                print(f"Semgrep: {check.get('finding_count', '?')} potential findings retained; "
                      f"{check.get('warning_count', 0)} {warning_label} warnings. Coverage is INCOMPLETE.")
                for warning in check.get("analysis_warnings", [])[:20]:
                    location = warning.get("path", "unknown")
                    lines = ",".join(str(line) for line in warning.get("lines", [])[:20])
                    print(f"  {warning.get('type', 'PartialParsing')}: {location}" + (f":{lines}" if lines else ""))
            if target == "ai":
                check = summary.get("check_states", {}).get("offline-ai", {})
                reference = check.get("offline_reference")
                if reference and check.get("reference_current"):
                    print(f"Offline reference controls: {reference['controls_passed']}/{reference['controls_total']} passed; {reference['reference_failed']} scenarios failed.")
                    print(f"Target application NOT ASSESSED; {reference['target_unverified']} boundaries unverified.")
            print("SEC-3.2 summary merges independently recorded checks; stale, failed and missing remain visible.")
    note = safe_diagnostic(result.outcome.captured)
    if note:
        print("SEC-3.x result: " + note)
    if result.state == "not_applicable":
        print("No matching inputs for the selected check; no scanner assessment was performed.")
    elif target == "ai" and result.state == "completed_partial":
        print("Reference evidence only; exit 2 preserves unverified application coverage. Review reference results.")
    elif result.outcome.exit_code not in {0, 1}:
        print("Review the project run-status.json and scanner management diagnostics.")
    # A scan and its report are both required for a successful CLI invocation.
    # Keep raw scanner outcome in history; never mask incomplete evidence as CI success.
    if not report_ok:
        print("Assessment incomplete: report generation failed; do not use a retained report as evidence of this invocation.", file=sys.stderr)
        return 2
    return _assessment_exit(result, report_ok)


def _assessment_exit(result, report_ok: bool) -> int:
    """Existing exit contract, shared by text CLI and interactive renderer."""
    if not report_ok or result.outcome.cancelled or result.outcome.timed_out:
        return 2
    return result.outcome.exit_code if result.outcome.exit_code in (0, 1) else 2


def report(paths: Paths, action: str | None, *, fmt: str = "markdown", output: Path | None = None, yes: bool = False, no_interactive: bool = False, profile: str | None = None) -> int:
    if not _scope_ready(paths):
        return 2
    service = SecurityService(paths)
    if action is None:
        with operation_lock(paths):
            outcome = service.report(profile=profile)
        if outcome.exit_code != 0:
            print("Report generation failed; see SEC-3.x report configuration.", file=sys.stderr)
            return 2
        print(f"Report generated: {paths.profile_reports(profile) / 'security-summary.md'}")
        return 0
    source_root = (paths.project_report_root if paths.standalone else paths.reports) if fmt == "operation" else paths.profile_reports(profile)
    source = source_root / ("sentinel/last-operation.md" if fmt == "operation" else "security-summary.md" if fmt == "markdown" else "security-summary.json")
    if source.is_symlink() or not source.is_file():
        print("No existing consolidated report; run `python -m sentinel report` first.", file=sys.stderr)
        return 2
    if action == "show":
        print(source.read_text(encoding="utf-8"))
        return 0
    if action == "export":
        if output is None:
            return 2
        try:
            if output.is_symlink() or output.resolve() == source.resolve():
                raise ValueError("Refusing symlinked or identical export destination")
            if output.exists() and not _approve(f"Overwrite {output}?", yes=yes, no_interactive=no_interactive):
                print("Export cancelled.")
                return 2
            if not output.parent.is_dir():
                raise FileNotFoundError("Export parent directory does not exist")
            fd, temp = tempfile.mkstemp(prefix=".sentinel-export-", dir=output.parent)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(source.read_bytes())
                os.chmod(temp, 0o600)
                os.replace(temp, output)
            finally:
                if os.path.exists(temp):
                    os.unlink(temp)
            print(f"Exported {fmt} report to {output} (mode 0600). Treat as sensitive.")
            return 0
        except (OSError, ValueError) as exc:
            print(f"Export blocked: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 2
    return 2


def list_findings(paths: Paths, *, limit: int = 25, severity: str | None = None, profile: str | None = None) -> int:
    if not _scope_ready(paths):
        return 2
    header("BLACKSMITH SENTINEL — FINDINGS")
    summary = SecurityService(paths).summary(profile=profile)
    if not summary:
        print("No consolidated findings available; generate a report first.")
        return 2
    print(f"Coverage: {summary.get('coverage', 'unknown')} | Source profile: {summary.get('mode', 'unknown')}")
    rows = [row for row in summary.get("findings", []) if isinstance(row, dict) and (not severity or str(row.get("severity", "")).lower() == severity)]
    rows = rows[:max(1, min(limit, 100))]
    table(["Severity", "Kind", "Tool", "Location", "Finding ID"],
          [[row.get("severity", "—"), row.get("kind", "—"), label(row.get("tool", "—")), row.get("location", "—"), row.get("finding_id", "—")] for row in rows],
          [8, 21, 34, 41, 20])
    print(f"Shown: {len(rows)}. Findings require triage; counts do not establish exploitable vulnerabilities.")
    return 0


def history(paths: Paths, limit: int = 20) -> int:
    if not _scope_ready(paths):
        return 2
    header("BLACKSMITH SENTINEL — OPERATION HISTORY")
    rows = SecurityService(paths).history(limit)
    table(["Run time (UTC)", "Check", "State", "Exit", "Report"],
          [[row.get("timestamp", "")[:19], row.get("target", ""), row.get("state", ""), row.get("exit_code", ""), "yes" if row.get("report_generated") else "no"] for row in rows],
          [19, 18, 25, 4, 6])
    print("History contains metadata only. SEC-3.x owns the full findings and report policy.")
    return 0


def semgrep_lock_command(paths: Paths, action: str, *, allow_network: bool = False, replace_candidate: bool = False, sha256: str = "", yes: bool = False) -> int:
    """Invoke the existing root-level SEC-3.x dependency-lock helper, without shell interpolation."""
    import subprocess
    script = paths.security / "scripts" / "semgrep_lock.py"
    if not script.is_file():
        print("Semgrep lock helper is missing from security/scripts", file=sys.stderr)
        return 2
    try:
        from sentinel.services.semgrep_updates import _lock_helper
        helper = _lock_helper(paths)
        manifest = helper.load_manifest()
        selected, entry = helper.platform_config(manifest)
        item = {**selected, **entry}
        runtime = helper.runtime_version(item, initial=entry.get("verification_state") == "unverified")
        executable = helper.resolve_runtime(runtime)
    except (OSError, ValueError, KeyError) as exc:
        print(f"Semgrep runtime/approval blocked: {exc}", file=sys.stderr)
        return 2
    argv = [executable, str(script), action]
    if action == "prepare":
        if allow_network:
            argv.append("--allow-network")
        if replace_candidate:
            argv.append("--replace-candidate")
    if action == "approve":
        argv.extend(["--sha256", sha256])
        if yes:
            argv.append("--yes")
    return subprocess.run(argv, cwd=paths.root, env=paths.environment(), check=False).returncode



def semgrep_remediation_command(paths: Paths, action: str, *, allow_network: bool = False,
                                 replace_candidate: bool = False, sha256: str = "", yes: bool = False) -> int:
    """Launch SEC-3.4 isolated lab; cannot call SEC-3.x operational installer."""
    import subprocess
    script = paths.security / "scripts" / "semgrep_remediation.py"
    if not script.is_file() or script.is_symlink():
        print("SEC-3.4 helper is missing or unsafe", file=sys.stderr)
        return 2
    argv = [sys.executable, str(script), action]
    if action == "prepare":
        if allow_network:
            argv.append("--allow-network")
        if replace_candidate:
            argv.append("--replace-candidate")
    elif action == "approve":
        argv.extend(["--sha256", sha256])
        if yes:
            argv.append("--yes")
    return subprocess.run(argv, cwd=paths.root, env=paths.environment(), check=False).returncode


def _scope_ready(paths: Paths) -> bool:
    try:
        paths.require_legacy_execution()
        return True
    except ProjectPathError as exc:
        print(f"Target: {paths.target_display}\nOperation blocked: {exc}", file=sys.stderr)
        return False


def show_paths(paths: Paths) -> int:
    header("BLACKSMITH SENTINEL — PATH CONTEXT")
    print(f"Installation: {paths.installation_root}")
    print(f"Scan target:  {paths.target_display}")
    print(f"Scanner tools: {paths.tools}")
    print(f"Tool manifest: {paths.manifest}")
    print(f"Shared operation lock: {paths.operation_directory}")
    if paths.project is not None or not paths.standalone:
        print(f"Project report location: {paths.project_report_root}")
    if paths.standalone:
        print("Standalone project context; no scan or report executed.")
    else:
        print("Explicit embedded-layout compatibility mode.")
    return 0 if paths.project is not None or not paths.standalone else 2


def show_discovery(paths: Paths, *, profile: str | None = None, as_json: bool = False) -> int:
    if not paths.standalone:
        print("Discovery preview requires standalone mode", file=sys.stderr)
        return 2
    from security.scripts.standalone_scope import Scope
    scope = Scope(paths.scan_root, paths.root, paths.profile_reports(profile))
    if profile:
        scope.profile = resolve_profile(paths.scan_root, profile)["targets"]
    report = scope.summary()
    report["profile"] = profile or "project-default"
    from sentinel.rule_inventory import RuleInventoryError, inspect_rules
    from sentinel.rule_validation import current_validation_status
    validation = current_validation_status(paths)
    try:
        catalog = inspect_rules(paths.root)
        report["rule_inventory"] = {"state": catalog["state"], "semgrep_local_rules": catalog["semgrep"]["local_rule_count"], "language_rule_counts": catalog["semgrep"]["language_rule_counts"], "native_validation": validation["state"], "native_validation_detail": validation}
    except RuleInventoryError:
        report["rule_inventory"] = {"state": "unavailable", "native_validation": validation["state"], "native_validation_detail": validation}
    if as_json:
        print(json.dumps(report, indent=2, ensure_ascii=True))
    else:
        header("BLACKSMITH SENTINEL — PROJECT DISCOVERY")
        print(f"Target: {paths.target_display} | Profile: {report['profile']}")
        print(f"Discovery: {report['state']} | Git: {report['git']}")
        if report["git_repository_root"]:
            print(f"Containing Git repository: {report['git_repository_root']}")
        print(f"Discovered regular files: {report['discovered_files']}")
        print("File classification: " + (", ".join(f"{k} ({v})" for k, v in report["file_classification"].items()) or "none"))
        print("Detected source types: " + (", ".join(f"{k} ({v})" for k, v in report['languages'].items()) or "none"))
        print(f"Manifest candidates: {len(report['manifests'])} | Workflow candidates: {len(report['workflow_candidates'])}")
        table(["Scanner", "Applicability", "Selection", "Candidates", "Unselected"],
              [[label(k), v["applicability"], v["selection"], str(v["candidate_count"]) if v["candidate_count"] is not None else "—", str(v.get("unselected_relevant_count", "—"))] for k, v in report["applicability"].items()], [35, 16, 13, 10, 10])
        for key, row in report["applicability"].items():
            if row["state"] in {"limited", "unsupported", "unknown", "blocked", "conditional"}:
                print(f"  {key}: {row['reason']}")
            for note in row.get("policy_notes", []):
                if note != row["reason"]:
                    print(f"  {key}: {note}")
        languages = report["applicability"]["semgrep"]["unselected_languages"]
        if languages:
            print("Source types outside Semgrep adapter/rule scope: " + ", ".join(f"{k} ({v})" for k, v in languages.items()))
        print("OSV manifest selection:")
        for row in report["manifest_details"][:20]:
            status = 'SELECTED' if row['selected'] else 'REPRESENTED' if row.get('represented_by') else 'UNSELECTED'
            print(f"  {status}: {row['path']!r} — {row['reason']} ({row['context']})" + (f" via {row['represented_by']!r}" if row.get('represented_by') else ''))
        if len(report["manifest_details"]) > 20:
            print("  Additional manifest details: targets discover --json")
        gitleaks = report['applicability']['gitleaks']
        if gitleaks.get('unselected_reason_counts'):
            print('Gitleaks selection exclusions: ' + ', '.join(f'{reason} ({count})' for reason, count in sorted(gitleaks['unselected_reason_counts'].items())))
            for row in gitleaks['unselected_details'][:20]:
                print(f"  {row['path']!r} — {row['reason']}")
            print('  Excluded archive contents are not measured; native scan coverage remains unknown.')
        print(f"Excluded entries/subtrees: {len(report['excluded_entries'])} | Blockers: {len(report['blockers'])}")
        from collections import Counter
        reasons = Counter(row['reason'] for row in report['excluded_entries'])
        if reasons:
            print("  Exclusion reasons: " + ", ".join(f"{k} ({v})" for k,v in sorted(reasons.items())))
        for name, rows in report["scanner_policy_exclusions"].items():
            if rows:
                print(f"  {name}: {len(rows)} generated artifact files excluded by scanner policy")
        for row in report["blockers"][:20]:
            print(f"  BLOCKED: {row['path']!r}: {row['reason']}")
        info = report["rule_inventory"]
        if info["state"] == "configuration_matched":
            print(f"Semgrep configured local rules: {info['semgrep_local_rules']} | Native validation: {info['native_validation']}")
            print("  " + info["native_validation_detail"]["reason"])
        else:
            print(f"Local rule inventory: unavailable | Native validation: {info['native_validation']}")
            print("  " + info["native_validation_detail"]["reason"])
        print("Use rules inspect for rule details and limitations.")
        print("Use targets discover --json for exact paths, exclusions and blockers.")
        print("No scanner executed; candidate counts are not measured scan coverage. Excluded subtree contents are not counted.")
    return 2 if report["state"] == "blocked" else 0


def show_rules(paths: Paths, *, as_json: bool = False) -> int:
    from sentinel.rule_inventory import RuleInventoryError, inspect_rules
    from sentinel.rule_validation import current_validation_status
    validation = current_validation_status(paths)
    try:
        data = inspect_rules(paths.root)
    except RuleInventoryError as exc:
        if as_json:
            print(json.dumps({"state": "unavailable", "error": str(exc), "execution_coverage": "not_measured", "native_validation": validation["state"], "native_validation_detail": validation}))
        else:
            print(f"Rule inventory unavailable: {exc} | Native validation: {validation['state']}", file=sys.stderr)
        return 2
    data["native_validation"] = validation["state"]
    data["native_validation_detail"] = validation
    if as_json:
        print(json.dumps(data, indent=2, ensure_ascii=True))
        return 0
    header("BLACKSMITH SENTINEL — LOCAL RULE INVENTORY")
    for scanner in ("semgrep", "gitleaks"):
        entry = data[scanner]
        print(f"{label(scanner)}: {entry['local_rule_count']} configured local rules")
        if scanner == "semgrep":
            print(f"  Security review: {entry['security_review_rule_count']} | Code quality: {entry['general_quality_rule_count']}")
        for rule in entry["rules"]:
            print(f"  {rule['id']} — {rule['message']}")
            if scanner == "semgrep":
                print(f"    {', '.join(rule['languages'])} | {rule['severity']} | {rule['classification']} | {rule['limitations']}")
        print(f"  Config SHA-256: {entry['sha256']}")
    print("Gitleaks upstream defaults configured: " + str(data["gitleaks"]["upstream_defaults"]))
    print("Native rule validation: " + data["native_validation"] + " — " + validation["reason"])
    for limitation in data["limitations"]:
        print("  - " + limitation)
    return 0


def show_rule_validation(paths: Paths, *, as_json: bool = False) -> int:
    from sentinel.rule_validation import validate_rules
    if not as_json:
        header("BLACKSMITH SENTINEL — NATIVE RULE VALIDATION")
        print("Testing bundled synthetic fixtures only; no project scan or installation.", flush=True)
    data = validate_rules(paths)
    if as_json:
        print(json.dumps(data, indent=2))
    else:
        print(f"State: {data['state'].upper()}")
        if 'scanner_version' in data:
            print(f"Semgrep: {data['scanner_version']}")
        if 'positive_matched' in data:
            print(f"Positive matches: {data['positive_matched']}/{data['positive_expected']}")
            negative = data["negative_passed"]
            print(f"Negative controls passed: {negative if negative is not None else 'unverified'}/{data['negative_expected']}")
            print(f"Rule/language pairs matched: {data['rule_language_pairs_matched']}/{data['expected_rule_language_pairs']}")
            print(f"Native errors: {data['native_errors']} | Skipped: {data['native_skipped']}")
            if data["missing_fixtures"]:
                print("Missing fixtures: " + ", ".join(data["missing_fixtures"]))
            if data["native_error_types"]:
                print("Native error types: " + ", ".join(data["native_error_types"]))
            for key in ('missed', 'unexpected'):
                for finding in data[key]:
                    print(f"  {key}: {finding['fixture']}:{finding['line']} — {finding['rule']}")
        if 'error' in data:
            print(data['error'])
        if 'evidence' in data:
            print(f"Evidence: {data['evidence']}")
        print("Fixture acceptance only; not project coverage or a security clearance.")
    return 0 if data['state'] == 'passed' else 2


def show_scanners(*, as_json: bool = False) -> int:
    if as_json:
        print(json.dumps(scanner_inventory(), indent=2))
        return 0
    header("BLACKSMITH SENTINEL — SCANNER PROVIDERS")
    for spec in REGISTRY.values():
        print(f"  {spec.label} — {spec.purpose}")
        print(f"    Intelligence: {spec.intelligence}")
        print(f"    Release channel: {spec.release_channel}")
        print(f"    Runtime policy: {spec.runtime_policy}")
        print(f"    Target layout: {spec.execution.target_layout} | batching: {spec.execution.batch_safe} | advisory network: {spec.network_advisories}")
    print("Provider names identify upstream projects and data sources, not partnerships.")
    return 0


def _discover(target=None, legacy_layout=False):
    # The shell launcher captures caller cwd before changing into the trusted installation.
    caller = Path(os.environ.get("SENTINEL_CALLER_CWD", str(Path.cwd())))
    return Paths.discover(target=target, legacy_layout=legacy_layout, base=caller)


def run(args: argparse.Namespace, paths: Paths | None = None) -> int:
    paths = paths or _discover(getattr(args, "project_root", None), getattr(args, "legacy_layout", False))
    no_interactive = bool(getattr(args, "no_interactive", False) or not sys.stdin.isatty())
    command = args.command
    if command == "help":
        parser_factory().print_help()
        return 0
    if command == "paths":
        return show_paths(paths)
    if command == "scanners":
        return show_scanners(as_json=getattr(args, "json", False))
    if command == "rules":
        if args.rules_action == "validate":
            return show_rule_validation(paths, as_json=args.json)
        return show_rules(paths, as_json=args.json)
    if command == "projects":
        from sentinel.projects import load, save, select, add
        with operation_lock(paths):
            data = load(paths.root)
            action = args.project_action
            if action == "list":
                print(f"Default: {data.get('default_target', '..')}")
                for item in data['projects']:
                    print(f"{'*' if data.get('active_project') == item['name'] else ' '} {item['name']}: {item['path']}")
                return 0
            if action == "add":
                add(paths.root, args.name, args.path, base=Path(os.environ.get("SENTINEL_CALLER_CWD", str(Path.cwd()))))
            elif action == "select":
                select(paths.root, args.name)
                data['active_project'] = None if args.name == 'default' else args.name
                save(paths.root, data)
            elif action == "remove":
                if args.name not in {x['name'] for x in data['projects']}: raise ValueError("Unknown project")
                data['projects'] = [x for x in data['projects'] if x['name'] != args.name]
                if data.get('active_project') == args.name: data['active_project'] = None
                save(paths.root, data)
            elif not (paths.root / 'sentinel.json').exists():
                save(paths.root, data)
            print("Project configuration saved; project source and reports unchanged.")
            return 0
    if command == "targets":
        if not _scope_ready(paths):
            return 2
        if args.targets_action == "discover":
            return show_discovery(paths, profile=args.profile, as_json=args.json)
        profiles = load_profiles(paths.scan_root)
        if args.targets_action == "list":
            table(["Profile", "Purpose"], [[name, item["description"]] for name, item in profiles.items()], [18, 90])
        else:
            item = resolve_profile(paths.scan_root, args.profile)
            print(f"Profile: {args.profile} — {item['description']}")
            table(["Scanner", "Actual target paths"],
                  [[label(name), ", ".join(roots)] for name, roots in item["targets"].items()], [34, 92])
            print("Note: Git-history analysis always examines repository-wide history.")
        return 0
    if command == "status":
        return local_status(paths)
    if command == "doctor":
        return doctor(paths)
    if command == "verify":
        return verify_scanners(paths, (args.scanner,) if args.scanner else SCANNERS)
    if command == "approve-semgrep":
        from sentinel.services.simple_updates import approve_initial_semgrep
        result = approve_initial_semgrep(paths, owner_confirmed=args.yes, allow_network=args.allow_network, progress=print)
        print(f"{result.scanner}: {result.state} — {result.detail}")
        return 0 if result.state == "installed" else 2
    if command == "versions":
        selection = (args.scanner,) if args.scanner else SCANNERS
        return local_status(paths, latest=True, selected=selection)
    if command == "releases":
        service = ReleaseUpdateService(paths)
        try:
            if args.release_action == "update":
                if not args.yes or not args.allow_network:
                    print("Choose --allow-network --yes to authorize one verified scanner update", file=sys.stderr)
                    return 2
                from sentinel.services.versions import VersionService
                from sentinel.services.simple_updates import update_selected
                records = VersionService(paths).latest(VersionService(paths).local((args.scanner,)))
                record = records[0]
                if record.update not in {"review required", "update available"}:
                    print(f"{args.scanner}: {record.update} — no upgrade performed")
                    return 0 if record.update == "up to date" else 2
                value = update_selected(paths, args.scanner, expected_version=record.latest,
                                        owner_confirmed=True, allow_network=True, progress=print)
            elif args.release_action == "prepare":
                value = service.prepare(args.scanner, allow_network=args.allow_network,
                                        replace=args.replace_candidate)
            elif args.release_action == "verify":
                value = service.verify(args.scanner)
            else:
                value = service.activate(args.scanner, sha256=args.sha256, yes=args.yes)
            print(f"{value.scanner}: {value.state} — {value.detail}")
            if value.artifact_digest:
                print(f"Official publisher artifact SHA-256: {value.artifact_digest}")
            if value.digest:
                print(f"Reviewed candidate SHA-256: {value.digest}")
            return 0 if value.state in {"prepared", "verified", "installed", "up-to-date"} else 2
        except (ReleaseError, OSError, ValueError) as exc:
            print(f"SEC-3.5 release update blocked: {exc}", file=sys.stderr)
            return 2
    if command == "semgrep-lock":
        return semgrep_lock_command(paths, args.semgrep_lock_action,
                                    allow_network=getattr(args, "allow_network", False),
                                    replace_candidate=getattr(args, "replace_candidate", False),
                                    sha256=getattr(args, "sha256", ""), yes=getattr(args, "yes", False))
    if command == "semgrep-remediation":
        return semgrep_remediation_command(paths, args.remediation_action,
                                           allow_network=getattr(args, "allow_network", False),
                                           replace_candidate=getattr(args, "replace_candidate", False),
                                           sha256=getattr(args, "sha256", ""), yes=getattr(args, "yes", False))
    if command in ("install", "update", "repair"):
        return install(paths, args.scanner, update=command == "update", repair=command == "repair", yes=args.yes, no_interactive=no_interactive)
    if command == "scan":
        return run_scan(paths, args.target, yes=args.yes, no_interactive=no_interactive, profile=getattr(args, "profile", None))
    if command == "report":
        return report(paths, args.report_action, fmt=getattr(args, "format", "markdown"), output=getattr(args, "output", None), yes=getattr(args, "yes", False), no_interactive=no_interactive, profile=getattr(args, "profile", None))
    if command == "findings":
        return list_findings(paths, limit=args.limit, severity=args.severity, profile=getattr(args, "profile", None))
    if command == "history":
        return history(paths, limit=args.limit)
    from sentinel.console import interactive
    if no_interactive or not sys.stdout.isatty():
        parser_factory().print_help()
        print("\nInteractive console requires a TTY. Use an explicit CLI command in headless mode.", file=sys.stderr)
        return 2
    return interactive(paths)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # Parse only the shared context options here. Preserve original command syntax.
    context_parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    context_parser.add_argument("--project-root", "--target", dest="project_root", action="append")
    context_parser.add_argument("--legacy-layout", action="store_true")
    context_parser.add_argument("--no-interactive", action="store_true")
    context, argv = context_parser.parse_known_args(argv)
    if context.project_root and len(context.project_root) != 1:
        print("Specify exactly one project target", file=sys.stderr)
        return 2
    if context.project_root and context.legacy_layout:
        print("Cannot combine an explicit project with legacy layout", file=sys.stderr)
        return 2
    try:
        if argv[:1] == ["--runner"]:
            paths = _discover(context.project_root[0] if context.project_root else None, context.legacy_layout)
            allowed = {"help", "preflight", "report", "secrets", *SINGLE_CHECKS, *PROFILES}
            if len(argv) < 2 or argv[1] not in allowed:
                print("Invalid Sentinel runner mode", file=sys.stderr)
                return 2
            if argv[1] not in {"help", "preflight"} and not _scope_ready(paths):
                return 2
            with operation_lock(paths):
                runner_args = [*argv[1:]]
                if paths.standalone and argv[1] not in {"help", "preflight"}:
                    runner_args += ["--project-root", str(paths.scan_root)]
                result = subprocess.run([sys.executable, "-B", str(paths.runner), *runner_args],
                                        cwd=paths.installation_root, env=paths.environment(), check=False)
            return result.returncode if result.returncode >= 0 else 2
        parser = parser_factory()
        args = parser.parse_args(argv)
        args.no_interactive = context.no_interactive
        args.project_root = context.project_root[0] if context.project_root else None
        args.legacy_layout = context.legacy_layout
        return run(args)
    except (OSError, ValueError, RuntimeError, KeyboardInterrupt) as exc:
        print(f"Sentinel operation stopped: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
