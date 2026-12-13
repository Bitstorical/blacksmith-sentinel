"""File purpose: Read-only assessment view, evidence correlation and action-oriented terminal presentation.
Version/date: SENT-UX.1.3A / 2026-12-13
Company: Black < Smith Labs
Owner: Habip.D

No scanner execution, report mutation, AI, or release decision. The scanner and
report contracts remain authoritative. Read bounded, current-operation evidence
while the existing operation lock is held; never reuse a stale report as a result.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import json
from pathlib import Path
import re
import textwrap

from sentinel import NAMES
from sentinel.formatting import (assessment_color, assessment_group,
                                 display_text, terminal_width)
from sentinel.scanners import REGISTRY, REPORT_MODES

LIMIT = 8 * 1024 * 1024
SECURITY = {"potential_weakness", "confirmed_vulnerability"}
FINDING_KINDS = SECURITY | {"code_quality_issue"}
SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
USABLE = {"completed", "completed_with_findings", "completed_partial", "completed_partial_with_findings"}
READINESS = {"managed_binary_missing", "approval_or_runtime", "integrity_verification", "runtime_or_version"}
STATE_LABELS = {
    "completed": "Completed — no reported findings",
    "completed_with_findings": "Completed — review required",
    "completed_partial": "Completed with limitations",
    "completed_partial_with_findings": "Completed with findings and limitations",
    "not_applicable": "No applicable inputs",
    "failed": "Scanner execution failed or blocked",
    "scanner_error": "Scanner execution failed",
    "configuration_error": "Scanner configuration blocked",
    "cancelled": "Assessment cancelled",
    "timeout": "Execution timed out",
    "disabled": "Scanner disabled", "skipped": "Check skipped",
}
CATEGORY_NAMES = {
    "python-sql-string": "Dynamic SQL", "python-unbounded-url-fetch": "Outbound URL requests",
    "python-weak-hash": "Weak hashing", "python-file-path-from-input": "File access paths",
    "frontend-dynamic-eval": "Dynamic code evaluation", "frontend-unsafe-window-open": "Window opener isolation",
    "frontend-quality-empty-catch": "Empty exception handlers",
    "kp.jwt-time-validation-disabled": "JWT time validation", "kp.jwt-identity-validation-disabled": "JWT identity validation",
    "kp.http-tls-verification-disabled": "TLS verification", "kp.yaml-explicit-unsafe-load": "Unsafe YAML loading",
    "kp.dom-html-sink": "DOM HTML injection", "kp.django-autoescape-disabled": "Django autoescape",
    "kp.flask-debug-enabled": "Flask debug mode", "kp.model-remote-code-trust": "Model remote-code trust",
}


def _dict(value):
    return value if isinstance(value, dict) else {}


def _rows(value):
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def token(value):
    return value if isinstance(value, str) else ""


def count(value):
    return value if type(value) is int and value >= 0 else None


def number(value):
    n = count(value)
    return f"{n:,}" if n is not None else "unknown"


def safe(value, limit=240):
    return display_text(str(value))[:limit]


def line(value, style=None):
    # Wrap to the current terminal instead of dumping long machine paths.
    wrapped = textwrap.fill(safe(value, 800), width=max(20, terminal_width()),
                            initial_indent="  ", subsequent_indent="    ")
    print(assessment_color(wrapped, style) if style else wrapped)


def scanner_name(key):
    if key == "offline-ai":
        return "Offline AI references"
    if key == "gitleaks-history":
        return "Gitleaks history"
    return REGISTRY[key].name if key in REGISTRY else "Unknown check"


def read_local(path: Path, *, as_json=True):
    from security.scripts.standalone_scope import _open_regular_nofollow
    try:
        with _open_regular_nofollow(path) as stream:
            raw = stream.read(LIMIT + 1)
        if len(raw) > LIMIT:
            return None
        return json.loads(raw) if as_json else raw.decode("utf-8")
    except (OSError, ValueError, TypeError, RuntimeError, RecursionError):
        return None


@dataclass(frozen=True)
class Evidence:
    run: dict | None = None
    summary: dict | None = None
    markdown: str | None = None
    archive_path: Path | None = None


def capture(paths, target, profile, report_root, *, status_changed, summary_changed,
            markdown_changed, report_ok, interrupted):
    """Capture only matching evidence, under the same lock as scan and report."""
    run = _dict(read_local(report_root / "run-status.json")) if status_changed and not interrupted else {}
    expected = set(REPORT_MODES.get(target, ()))
    tools = _rows(run.get("tools"))
    ts = run.get("timestamp")
    if (run.get("schema") != "SEC-3.0-run-v1" or run.get("mode") != target
            or run.get("scan_profile") != profile or not isinstance(ts, str) or not ts
            or not tools or len(tools) != len(run.get("tools", []))
            or any(not isinstance(r.get("tool"), str) or r["tool"] not in expected for r in tools)
            or len({r["tool"] for r in tools}) != len(tools)):
        return Evidence()
    summary = _dict(read_local(report_root / "security-summary.json")) if report_ok and summary_changed else {}
    if (summary.get("schema") != "SEC-3.0-summary-v1" or summary.get("report_status") != "generated"
            or summary.get("scan_timestamp") != ts
            or summary.get("scan_profile") != (profile or ("project-default" if paths.standalone else "legacy-default"))
            or (paths.standalone and summary.get("project_root") != str(paths.scan_root))
            or not isinstance(summary.get("findings"), list) or not isinstance(summary.get("check_states"), dict)):
        return Evidence(run=run)
    markdown = read_local(report_root / "security-summary.md", as_json=False) if markdown_changed else None
    return Evidence(run, summary, markdown)


class Assessment:
    """Current operation view. Counts are report records, not unique vulnerabilities."""
    def __init__(self, result, *, exit_code: int, project: str, profile: str):
        self.result = result
        self.exit = exit_code
        self.project = project
        self.profile = profile
        self.evidence = result.evidence or Evidence()
        self.run = _dict(self.evidence.run)
        self.summary = _dict(self.evidence.summary)
        self.tools = _rows(self.run.get("tools"))
        self.checks = _dict(self.summary.get("check_states"))
        self.ts = self.run.get("timestamp")
        self.keys = {r["tool"] for r in self.tools}
        self.report_ok = (result.report_outcome.exit_code == 0 and not result.report_outcome.cancelled
                          and not result.report_outcome.timed_out)
        self.state = ("cancelled" if result.outcome.cancelled else "timeout" if result.outcome.timed_out else result.state)
        self.unready = any(token(r.get("diagnostic")) in READINESS for r in self.tools)
        self.verified = {r["tool"] for r in self.tools if token(r.get("state")) in USABLE
                         and self.ts and _dict(self.checks.get(r["tool"])).get("timestamp") == self.ts
                         and _dict(self.checks.get(r["tool"])).get("current") is True
                         and _dict(self.checks.get(r["tool"])).get("state") == r.get("state")}
        self.current = [r for r in _rows(self.summary.get("findings"))
                        if token(r.get("tool")) in self.verified and r.get("scan_current") is True
                        and r.get("scan_timestamp") == self.ts and token(r.get("kind")) in FINDING_KINDS]
        self.security = [r for r in self.current if r["kind"] in SECURITY]
        self.quality = [r for r in self.current if r["kind"] == "code_quality_issue"]
        self.retained = [r for r in _rows(self.summary.get("findings")) if token(r.get("kind")) in FINDING_KINDS
                         and not (token(r.get("tool")) in self.verified and r.get("scan_current") is True
                                  and r.get("scan_timestamp") == self.ts)]
        self.severity = Counter(r.get("severity") if r.get("severity") in SEVERITIES else "unknown" for r in self.security)
        self.guidance = {r.get("native_rule_id"): r for r in _rows(self.summary.get("semgrep_rule_summary"))
                         if isinstance(r.get("native_rule_id"), str)}
        self.expected = set(REPORT_MODES.get(result.target, ()))
        self.complete_breakdown = bool(self.summary and self.keys == self.expected and all(
            r.get("state") == "not_applicable" or r["tool"] in self.verified for r in self.tools))
        # A native positive count without matching report findings cannot be
        # summarized as zero severity. Native and normalized counts need not
        # be equal (deduplication and advisory grouping), so check presence.
        self.unrepresented = {r["tool"] for r in self.tools if r["tool"] in self.verified
                              and r["tool"] != "offline-ai" and (count(r.get("finding_count")) or 0) > 0
                              and not any(f["tool"] == r["tool"] for f in self.current)}
        if self.unrepresented:
            self.complete_breakdown = False
        self.coverage_gaps = [r for r in self.tools if str(r.get("state")).startswith("completed_partial")
                              or token(_dict(r.get("applicability")).get("state")) in {"limited", "unknown", "unsupported", "blocked", "conditional"}
                              or (r["tool"] in self.verified and not _dict(self.checks.get(r["tool"])).get("coverage_complete"))]

    def title(self):
        if self.state in {"cancelled", "timeout"}:
            return STATE_LABELS[self.state]
        if not self.report_ok:
            return "Assessment incomplete — report generation failed"
        if self.unready:
            return "Scanner not ready — verify approved installation"
        if self.state == "completed" and not self.run:
            return "Execution completed — evidence unavailable"
        return STATE_LABELS.get(self.state, "Assessment status unavailable — inspect diagnostics")

    def category(self, row):
        key = row.get("tool")
        if key in {"gitleaks", "gitleaks-history"}:
            return "Potential credential exposure"
        if key == "osv":
            return "Dependency advisories"
        if key == "zizmor":
            return "Workflow security"
        if key == "semgrep":
            raw = row.get("category")
            if isinstance(raw, str):
                known = _dict(self.guidance.get(raw)).get("rule_id")
                rule = known if isinstance(known, str) else raw
                suffix = rule.rsplit("sentinel.", 1)[-1]
                if suffix in CATEGORY_NAMES:
                    return CATEGORY_NAMES[suffix]
                if isinstance(known, str) and known.startswith("sentinel.") and re.fullmatch(r"[a-z0-9.-]{1,90}", known):
                    return suffix.replace("-", " ").replace(".", " ").title()
                # Don't display arbitrary native rule IDs or filesystem prefixes in overview.
                return "Other source reviews"
        return "Other review findings"

    def remediation(self, row):
        tool = row.get("tool")
        if tool in {"gitleaks", "gitleaks-history"}:
            return "Verify credentials privately; revoke or rotate genuine exposures. Never paste secret values."
        if tool == "osv":
            return "Review advisory, affected version and dependency usage; update to a verified fixed version where available."
        if tool == "zizmor":
            return "Review workflow trust boundaries, permissions and action references."
        if tool == "semgrep":
            text = _dict(self.guidance.get(token(row.get("category")))).get("remediation")
            if isinstance(text, str) and text:
                return text
        return row.get("recommended_remediation") or "Review the finding and its detailed evidence."

    def actions(self):
        test = "Review assessment evidence; do not infer security clearance."
        if self.state in {"cancelled", "timeout"}:
            test = "Review interruption and rerun the selected assessment."
        elif not self.report_ok:
            test = "Report generation failed; regenerate evidence and rerun before acceptance."
        elif self.result.target == "ai":
            test = "Reference controls only; assess the target application separately."
        elif self.state == "not_applicable":
            test = "Review scope; no applicable inputs were assessed."
        elif self.coverage_gaps or self.exit == 2:
            warnings = sum(len(_rows(_dict(self.checks.get(r["tool"])).get("analysis_warnings"))) for r in self.tools if r["tool"] in self.verified)
            test = (f"Investigate {warnings} analysis warning(s) and repeat affected checks." if warnings else
                    "Investigate coverage or execution limitations and repeat affected checks.")
        elif self.exit == 1:
            test = "Retest after finding triage or remediation."
        elif self.exit == 0:
            test = "Review scope and outstanding checks before release acceptance."
        if self.result.target == "ai":
            dev = "Review any failed reference controls; application findings were not assessed."
        elif self.severity["critical"] or self.severity["high"]:
            dev = "Prioritize critical/high records before release; verify applicability and exploitability."
        elif self.security:
            dev = f"Review {len(self.security):,} current security records for exploitability; start with the leading category."
        elif self.quality:
            dev = "Review code-quality issues during maintenance."
        elif not self.complete_breakdown:
            dev = "Finding severity unavailable or incomplete; inspect the detailed evidence."
        else:
            dev = "No current security or quality records to triage in the selected check(s)."
        if self.unready:
            admin = "Use Scanner management → Verify or approved Repair; no integrity bypass."
        elif not self.report_ok:
            admin = "Inspect report generation diagnostics; do not use retained evidence as this result."
        elif not self.summary:
            admin = "Inspect run-status and report availability; current report evidence is unavailable."
        elif self.coverage_gaps or self.summary.get("required_checks_incomplete"):
            excluded = sum(count(_dict(r.get("applicability")).get("unselected_relevant_count")) or 0 for r in self.tools)
            admin = (f"Review {excluded:,} out-of-scope input records and outstanding required checks." if excluded else
                     "Review scope exclusions and outstanding required checks in the project report.")
        else:
            admin = "Retain reports and review the existing CI/CT exit contract."
        return test, dev, admin

    def render(self):
        result = self.result
        line(f"Project: {self.project}  |  Profile: {self.profile}")
        operation = scanner_name(self.tools[0]["tool"]) if len(self.tools) == 1 else NAMES[result.target]
        if len(self.tools) == 1:
            version = token(self.tools[0].get("version"))
            if re.fullmatch(r"[0-9A-Za-z.+_-]{1,40}", version):
                operation += " " + version
        line(f"Operation: {operation}  |  Duration: {result.outcome.elapsed:.1f}s")
        style = "critical" if self.unready or self.state in {"failed", "scanner_error", "configuration_error", "timeout"} or not self.report_ok else "success" if self.exit == 0 and self.state == "completed" else "warning"
        line(self.title(), style)
        line(f"CI/CT exit: {self.exit}  |  Report generation: {'completed' if self.report_ok else 'failed'}")
        assessment_group("01 · SECURITY & QUALITY FINDINGS")
        if self.result.target == "ai":
            ai = _dict(self.checks.get("offline-ai"))
            ref = _dict(ai.get("offline_reference")) if "offline-ai" in self.verified and ai.get("reference_current") is True else {}
            if ref:
                line(f"Synthetic controls: {number(ref.get('controls_passed'))}/{number(ref.get('controls_total'))} passed; {number(ref.get('reference_failed'))} scenarios failed.")
            else:
                line("Synthetic reference evidence unavailable or unverified.")
            line("Target application NOT ASSESSED. These are not project vulnerabilities.")
        elif self.verified and (self.current or self.complete_breakdown):
            line(f"Security: {len(self.security)} ({sum(r['kind'] == 'confirmed_vulnerability' for r in self.security)} confirmed, {sum(r['kind'] == 'potential_weakness' for r in self.security)} potential)  |  Quality: {len(self.quality)}")
            line("Security severity (current operation):")
            cells = [(f"{severity.title()} {self.severity[severity]:,}",
                      severity if severity in ("critical", "high") else "warning" if severity == "medium" else None,
                      self.severity[severity]) for severity in SEVERITIES]
            # Align visible cells before introducing ANSI escape sequences.
            width = terminal_width()
            cell_width = max(14, max(len(cell[0]) for cell in cells) + 3)
            columns = max(1, min(3, (width - 2) // cell_width))
            for start in range(0, len(cells), columns):
                group = cells[start:start + columns]
                if columns == 1:
                    value, role, n = group[0]
                    line(value, role if n else None)
                else:
                    print("  " + "".join(assessment_color(value.ljust(cell_width), role) if role and n else value.ljust(cell_width) for value, role, n in group).rstrip())
            groups = Counter(self.category(r) for r in self.security)
            if groups:
                line("Review categories:")
                ranked = sorted(groups.items(), key=lambda p: (-p[1], p[0]))
                for name, n in ranked[:6]:
                    line(f"  {name:<28} {n:>5,}" if terminal_width() >= 40 else f"{name}: {n:,}")
                if len(ranked) > 6:
                    line(f"{len(ranked)-6} further categories in report.")
            if not self.complete_breakdown:
                line("Breakdown covers verified current checks only; other findings may be unavailable.")
            line("Potential weaknesses require contextual review; counts are report records.")
        else:
            line("Current severity breakdown unavailable; do not interpret as zero findings.")
        assessment_group("02 · COVERAGE & RELIABILITY")
        for r in self.tools:
            key = r["tool"]
            check = _dict(self.checks.get(key))
            cov = _dict(check.get("source_coverage")) if key in self.verified else {}
            counts = _dict(cov.get("state_counts"))
            label = STATE_LABELS.get(token(r.get("state")), "Status unavailable")
            v = r.get("version")
            version = f" {v}" if isinstance(v, str) and re.fullmatch(r"[0-9A-Za-z.+_-]{1,40}", v) else ""
            if token(r.get("diagnostic")) in READINESS:
                label = "Not ready"
            if len(self.tools) > 1 or key not in self.verified:
                line(f"{scanner_name(key)}{version}: {label}")
            if key != "offline-ai" and key not in self.verified and count(r.get("finding_count")) is not None:
                line(f"Native findings: {number(r.get('finding_count'))} (breakdown unverified)")
            if cov:
                a, b = count(counts.get("native_target_reported")), count(counts.get("native_package_source_reported"))
                reported = a + b if a is not None and b is not None else None
                line(f"Non-partial native targets: {number(reported)} / {number(cov.get('selected'))} selected")
                limits = [("Partial", "partial"), ("Unknown", "unknown"), ("Skipped", "native_skipped"), ("Finding only", "finding_evidence_only")]
                # Suppress known zero counters only; missing counters remain unknown.
                notes = [f"{label}: {number(counts.get(field))}" for label, field in limits if count(counts.get(field)) != 0]
                if notes:
                    line(" · ".join(notes), "warning")
            elif token(r.get("state")) in USABLE and key != "offline-ai":
                line("  Native coverage evidence unavailable or unverified.")
            excluded = count(_dict(r.get("applicability")).get("unselected_relevant_count"))
            if excluded:
                line(f"  Outside selected/supported scope: {excluded} relevant inputs")
            warnings = _rows(check.get("analysis_warnings")) if key in self.verified else []
            if warnings:
                # Short names only on the overview. Full paths on demand.
                for w in warnings[:2]:
                    location = str(w.get("path", "unknown")).rsplit("/", 1)[-1]
                    lines = w.get("lines", [])
                    loc = f":{lines[0]}" if isinstance(lines, list) and lines and type(lines[0]) is int else ""
                    line(f"  {safe(w.get('type') or 'Analysis warning', 60)}: {location}{loc}", "warning")
                if len(warnings) > 2:
                    line(f"  {len(warnings)-2} more warnings in diagnostics.")
        if not self.tools:
            line("No matched current run-status evidence; inspect diagnostics.")
        if self.result.target != "ai":
            line("Native target evidence does not establish full analysis.")
        assessment_group("03 · RECOMMENDED ACTIONS")
        for role, action in zip(("Testing", "Development", "Administration"), self.actions()):
            line(f"{role}: {action}")
            if role == "Development" and self.security:
                # Highest severity first, then stable category frequency. One
                # concrete action in the overview; all others on demand.
                frequencies = Counter(self.category(r) for r in self.security)
                first = min(self.security, key=lambda r: (
                    SEVERITIES.index(r.get("severity")) if r.get("severity") in SEVERITIES else 5,
                    -frequencies[self.category(r)], self.category(r)))
                line(f"  {self.category(first)}: {self.remediation(first)}")

        assessment_group("04 · PROJECT ASSESSMENT")
        if self.summary:
            line(f"Project report (all retained checks): {self.summary.get('coverage', 'unknown')} · Gate: {self.summary.get('gate', 'unknown')}")
            required = self.summary.get("required_checks_incomplete", [])
            if isinstance(required, list) and required:
                line("Outstanding required checks: " + ", ".join(scanner_name(k) for k in required if isinstance(k, str)))
            if self.retained:
                line(f"Other retained or unverified security/quality records: {len(self.retained)} (not counted above).")
        else:
            line("Consolidated report evidence unavailable for this invocation.")

    def show_findings(self):
        line("Current verified operation records — up to 25, ordered by security severity then quality.")
        rows = sorted(self.current, key=lambda r: (r.get("kind") == "code_quality_issue", SEVERITIES.index(r.get("severity")) if r.get("severity") in SEVERITIES else 5, str(r.get("finding_id"))))
        if not rows:
            line("No verified records available in this view. See report and coverage status.")
        for row in rows[:25]:
            line(f"{row.get('severity', 'unknown')} | {row.get('kind')} | {scanner_name(row.get('tool'))} | {row.get('status', 'unknown')}")
            line(f"{row.get('finding_id', 'unknown')} · {self.category(row)} · {row.get('location', 'unknown')}")
            line(f"Action: {self.remediation(row)}")
        if len(rows) > 25:
            line(f"{len(rows)-25} more current records in the full report.")
        line("Retained or unverified records are available separately in the consolidated report.")

    def show_diagnostics(self):
        from sentinel.services.process import safe_diagnostic
        line(f"Run ID: {self.result.run_id} · Raw operation exit: {self.result.outcome.exit_code} · Report exit: {self.result.report_outcome.exit_code}")
        note = safe_diagnostic(self.result.outcome.captured)
        if note:
            line(f"Runner status: {note}")
        for row in self.tools:
            line(f"{scanner_name(row['tool'])}: {row.get('state')} · Native exit {row.get('exit_code')} · Diagnostic {row.get('diagnostic', 'none')}")
            execution = _dict(row.get("execution"))
            line(f"Batches: {number(execution.get('batches_completed'))}/{number(execution.get('batches_planned'))}")
            check = _dict(self.checks.get(row["tool"]))
            if row["tool"] in self.verified:
                for warning in _rows(check.get("analysis_warnings"))[:20]:
                    line(f"{warning.get('type', 'Warning')}: {warning.get('path', 'unknown')} · lines {warning.get('lines', [])}")
        if self.summary:
            if isinstance(self.summary.get("project_root"), str):
                line(f"Target directory: {self.summary['project_root']}")
            required = self.summary.get("required_checks_incomplete", [])
            if isinstance(required, list) and required:
                line("Outstanding required checks: " + ", ".join(scanner_name(k) for k in required if isinstance(k, str)))
        if self.evidence.archive_path:
            line(f"Archived operation: {self.evidence.archive_path}")
        line(f"Latest report location (may change after another scan): {self.result.report_path}")
        line("See run-status.json and scanner management for private technical diagnostics.")

    def show_report(self):
        if not self.evidence.markdown:
            line("A matching report snapshot is unavailable. Do not use an older report as evidence of this operation.")
            line("Use Reports & Findings for retained reports and history.")
            return
        line("Consolidated report snapshot — includes retained checks, not just this operation.")
        if self.evidence.archive_path:
            line(f"Archived report: {self.evidence.archive_path / 'security-summary.md'}")
        else:
            line(f"Latest report location (may change): {self.result.report_path}")
        # Preserve line structure, but strip terminal control sequences. Only
        # existing redacted report data is displayed; no raw scanner snippets.
        for row in self.evidence.markdown.splitlines():
            print(display_text(row))
