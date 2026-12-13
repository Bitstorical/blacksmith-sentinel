"""File purpose: Adapt Sentinel CLI and menu to existing SEC-3.x runner and reports.
Version/date: SENT-UX.1.3 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

How to use this script:
  Call SecurityService.scan('semgrep') or .report(); no duplicate scan logic.
"""

from __future__ import annotations

import json
import os
import re
import sys
import uuid
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, TYPE_CHECKING

if TYPE_CHECKING:
    from sentinel.assessment import Evidence

from sentinel import NAMES, PROFILES, SINGLE_CHECKS
from sentinel.config import Paths
from sentinel.services.process import Outcome, execute, safe_diagnostic
from sentinel.services.locking import operation_lock


@dataclass
class ScanResult:
    target: str
    outcome: Outcome
    report_outcome: Outcome
    run_id: str
    state: str
    report_path: Path
    evidence: Evidence | None = None


class SecurityService:
    def __init__(self, paths: Paths, *, executor: Callable = execute):
        self.paths = paths
        self.executor = executor

    def _run(self, script: Path, args: list[str], title: str, timeout: int) -> Outcome:
        if not script.is_file():
            return Outcome(2, 0, captured="Required SEC-3.x script is missing")
        args = [*args, "--project-root", str(self.paths.scan_root)] if self.paths.standalone else args
        return self.executor([sys.executable, str(script), *args], cwd=self.paths.root,
                             env=self.paths.environment(), title=title, max_seconds=timeout)

    def report(self, *, profile: str | None = None) -> Outcome:
        self.paths.require_legacy_execution()
        args = ["report"] + (["--profile", profile] if profile else [])
        return self._run(self.paths.runner, args, "Generating security report", 45)

    @staticmethod
    def _status_identity(path: Path) -> tuple[int, int, int, int] | None:
        """Filesystem change token independent of wall-clock timestamps.

        A stored result is authoritative for this operation only when the
        runner actually rewrites run-status.json. Prevents treating a stale
        partial status from a previous invocation as this run's result.
        """
        try:
            stat = path.stat()
            return (stat.st_ino, stat.st_mtime_ns, stat.st_ctime_ns, stat.st_size)
        except OSError:
            return None

    def _mark_attempt(self, target: str, state: str, *, profile: str | None = None) -> None:
        """Record starts/cancellations so an interrupted run cannot be PASS.

        The SEC-3.2 runner remains the source of truth for the status ledger.
        Older SEC-3.1 repositories without this hook simply keep Sentinel's
        per-attempt metadata, never a fabricated scanner result.
        """
        try:
            from sentinel.services.versions import _load_runner
            runner = _load_runner(self.paths)
            if self.paths.standalone:
                runner.configure_project(self.paths.scan_root, profile)
            if not hasattr(runner, "_merge_check_status"):
                return
            selected = runner.MODES.get(target, ("offline-ai",) if target == "ai" else ())
            if not selected:
                return
            now = datetime.now(timezone.utc).isoformat()
            runner._merge_check_status(
                [{"tool": name, "state": state, "exit_code": None, "report": None} for name in selected],
                mode=target, timestamp=now, revision=runner._revision(), profile=profile)
        except (OSError, ValueError, ImportError, AttributeError, RuntimeError) as exc:
            # Reporting remains attempted even when metadata cannot be saved.
            print(f"Sentinel: could not mark run {state} ({type(exc).__name__})", file=sys.stderr)

    def scan(self, target: str, *, profile: str | None = None, capture_assessment: bool = False) -> ScanResult:
        self.paths.require_legacy_execution()
        if target not in SINGLE_CHECKS + PROFILES:
            raise ValueError(f"Unsupported security check: {target}")
        if profile and target == "ai":
            raise ValueError("Offline AI checks have no source-code scan profile")
        report_root = self.paths.profile_reports(profile)
        limits = {"full": 2400, "quick": 1450, "gitleaks-history": 720, "ai": 120}
        run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
        name = NAMES[target]
        with operation_lock(self.paths):
            status_path = report_root / "run-status.json"
            before_status = self._status_identity(status_path)
            self._mark_attempt(target, "running", profile=profile)
            args = [target] + (["--profile", profile] if profile else [])
            outcome = self._run(self.paths.runner, args, f"Scanning: {name}", limits.get(target, 660))
            if outcome.cancelled or outcome.timed_out:
                self._mark_attempt(target, "cancelled" if outcome.cancelled else "timeout", profile=profile)
            # SEC-3.x report generation remains independent of scan coverage/status.
            summary_path = report_root / "security-summary.json"
            markdown_path = report_root / "security-summary.md"
            before_summary = self._status_identity(summary_path) if capture_assessment else None
            before_markdown = self._status_identity(markdown_path) if capture_assessment else None
            report_outcome = self.report(profile=profile)
            status_changed = (after_status := self._status_identity(status_path)) is not None and after_status != before_status
            state = "cancelled" if outcome.cancelled else "timeout" if outcome.timed_out else {0: "completed", 1: "completed_with_findings"}.get(outcome.exit_code, "failed")
            # A partially parsed Semgrep scan intentionally returns exit 2 so
            # it cannot be mistaken for a clean/complete assessment. Preserve
            # the precise state in Sentinel's operation history and console.
            if not outcome.cancelled and not outcome.timed_out and outcome.exit_code == 2:
                try:
                    current = json.loads(status_path.read_text(encoding="utf-8"))
                    rows = current.get("tools", [])
                    allowed = {"completed", "completed_with_findings", "completed_partial", "completed_partial_with_findings", "not_applicable"}
                    if (status_changed and current.get("mode") == target and current.get("scan_profile") == profile and isinstance(rows, list)
                            and rows and all(isinstance(row, dict) and row.get("state") in allowed and isinstance(row.get("applicability", {}), dict) for row in rows)
                            and any(str(row["state"]).startswith("completed_partial") or
                                    row.get("applicability", {}).get("state") in {"limited", "unknown", "unsupported", "blocked"}
                                    or (row["state"] == "not_applicable" and row.get("applicability", {}).get("state") not in {None, "not_applicable"})
                                    for row in rows)):
                        state = "completed_partial_with_findings" if any((row.get("finding_count") or 0) > 0 for row in rows) else "completed_partial"
                    elif (status_changed and current.get("mode") == target and current.get("scan_profile") == profile
                          and rows and all(isinstance(row, dict) and row.get("state") == "not_applicable" and isinstance(row.get("applicability"), dict) and row["applicability"].get("state") == "not_applicable" for row in rows)):
                        state = "not_applicable"
                except (OSError, ValueError, TypeError):
                    pass
            result = ScanResult(target, outcome, report_outcome, run_id, state, report_root / "security-summary.md")
            if capture_assessment:
                from sentinel.assessment import capture
                report_ok = (report_outcome.exit_code == 0 and not report_outcome.cancelled and not report_outcome.timed_out)
                result.evidence = capture(self.paths, target, profile, report_root,
                    status_changed=status_changed,
                    summary_changed=self._status_identity(summary_path) != before_summary,
                    markdown_changed=self._status_identity(markdown_path) != before_markdown,
                    report_ok=report_ok, interrupted=outcome.cancelled or outcome.timed_out)
            self._remember(result, status_changed=status_changed, profile=profile)
            if self.paths.standalone:
                try:
                    if capture_assessment:
                        self._archive(result, report_root, announce=False)
                        result.evidence = replace(result.evidence, archive_path=self.paths.project_report_root / "history" / result.run_id)
                    else:
                        self._archive(result, report_root)
                except (OSError, ValueError) as exc:
                    print(f"Assessment history could not be archived: {type(exc).__name__}", file=sys.stderr)
            return result

    def _archive(self, result: ScanResult, source: Path, *, announce: bool = True) -> None:
        # Snapshot sanitized evidence only. Latest is an active ledger, history is immutable by convention.
        import shutil
        dest = self.paths.project_report_root / "history" / result.run_id
        if dest.parent.is_symlink() or dest.is_symlink():
            raise ValueError("Refusing symlinked history directory")
        dest.mkdir(parents=True, mode=0o700, exist_ok=False)
        # Archive only inventory files referenced by current/last-good evidence;
        # never treat arbitrary target-supplied .jsonl files as report material.
        inventories = set()
        for filename in ("run-status.json", "check-status.json"):
            path = source / filename
            if path.is_symlink() or not path.is_file():
                continue
            try:
                value = json.loads(path.read_text(encoding="utf-8"))
                entries = value.get("tools", []) if filename == "run-status.json" else value.get("checks", {}).values()
                for entry in entries:
                    if not isinstance(entry, dict):
                        continue
                    for row in (entry, entry.get("last_success") or {}):
                        cov = row.get("execution", {}).get("source_coverage", {})
                        inv = cov.get("inventory") or {}
                        name, scanner = inv.get("file"), cov.get("scanner")
                        if scanner in NAMES and isinstance(name, str) and re.fullmatch(r"coverage-[0-9a-f]{64}\.jsonl", name):
                            inventories.add(source / scanner / name)
            except (OSError, ValueError, TypeError, AttributeError):
                continue
        for p in source.rglob("*"):
            if p.is_symlink():
                continue
            if p.is_file() and (p.suffix in {".json", ".md"} or p in inventories):
                out = dest / p.relative_to(source)
                out.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                shutil.copyfile(p, out); out.chmod(0o600)
        if announce:
            print(f"Assessment history: {dest}")

    def _remember(self, result: ScanResult, *, status_changed: bool, profile: str | None = None) -> None:
        """Retain per-invocation metadata because SEC-3.1 run-status is last-run only."""
        entry = {
            "schema": "sentinel-run-v1", "id": result.run_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "target": result.target, "scan_profile": profile or ("project-default" if self.paths.standalone else "legacy-default"), "state": result.state,
            "exit_code": result.outcome.exit_code,
            "elapsed_seconds": round(result.outcome.elapsed, 2),
            "report_generated": result.report_outcome.exit_code == 0,
        }
        # Use the SEC-3.x run-status only when it represents this completed mode.
        if result.outcome.exit_code in {0, 1, 2} and not result.outcome.cancelled and not result.outcome.timed_out:
            run_status = self.paths.profile_reports(profile) / "run-status.json"
            try:
                current = json.loads(run_status.read_text(encoding="utf-8"))
                if status_changed and current.get("mode") == result.target and current.get("scan_profile") == profile and isinstance(current.get("tools"), list):
                    entry["tools"] = [{"tool": row.get("tool"), "state": row.get("state"),
                                       "finding_count": row.get("finding_count"), "warning_count": row.get("warning_count", 0)}
                                      for row in current["tools"] if isinstance(row, dict)]
                    entry["commit"] = current.get("commit")
                    entry["working_tree_dirty"] = current.get("working_tree_dirty")
            except (OSError, ValueError, TypeError):
                pass
        destination = self.paths.sentinel_history
        try:
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            destination.parent.chmod(0o700)
            if destination.is_symlink():
                raise OSError("Refusing symlinked history file")
            fd = os.open(destination, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as writer:
                writer.write(json.dumps(entry, separators=(",", ":")) + "\n")
            destination.chmod(0o600)
            # Preserve a standalone, redacted per-attempt report even when the
            # SEC-3.x runner failed before writing run-status.json.
            runs = destination.parent / "runs"
            if runs.is_symlink(): raise OSError("Refusing symlinked run history")
            runs.mkdir(mode=0o700, exist_ok=True)
            json_path = runs / f"{result.run_id}.json"
            json_path.write_text(json.dumps(entry, indent=2) + "\n", encoding="utf-8")
            json_path.chmod(0o600)
            md_path = destination.parent / "last-operation.md"
            lines = ["# Blacksmith Sentinel — Latest Operation", "",
                     f"Run ID: `{result.run_id}`", f"Time (UTC): {entry['timestamp']}",
                     f"Selected check: **{result.target}**", f"Scan profile: **{profile or ('project-default' if self.paths.standalone else 'legacy-default')}**", f"Execution status: **{result.state}**",
                     f"Execution exit: **{result.outcome.exit_code}**", f"Elapsed: **{result.outcome.elapsed:.1f}s**",
                     f"SEC-3.x report generated: **{'yes' if entry['report_generated'] else 'no'}**", "",
                     "This operation record reports scanner execution, not application security approval.",
                     "SEC-3.2 reporting aggregates latest attempts per scanner and flags stale results."]
            if entry.get("tools"):
                lines.extend(["", "| Tool | State | Findings count | Partial warnings |", "| --- | --- | --- | --- |"])
                lines.extend(f"| {row['tool']} | {row['state']} | {row.get('finding_count', '—')} | {row.get('warning_count', 0)} |" for row in entry['tools'])
            if md_path.is_symlink(): raise OSError("Refusing symlinked operation report")
            md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            md_path.chmod(0o600)
        except OSError as exc:
            print(f"Warning: Sentinel run history not recorded ({type(exc).__name__})", file=sys.stderr)

    def history(self, count: int = 20) -> list[dict]:
        path = self.paths.sentinel_history
        if not path.exists():
            return []
        try:
            # Tail the bounded local history only; full findings remain with SEC-3.x.
            with path.open(encoding="utf-8") as source:
                rows = source.readlines()[-min(100, max(1, count)):]
            return [json.loads(line) for line in reversed(rows) if line.strip()]
        except (ValueError, OSError):
            return []

    def summary(self, *, profile: str | None = None) -> dict | None:
        path = self.paths.profile_reports(profile) / "security-summary.json"
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def markdown(self, *, profile: str | None = None) -> str | None:
        try:
            return (self.paths.profile_reports(profile) / "security-summary.md").read_text(encoding="utf-8")
        except OSError:
            return None
