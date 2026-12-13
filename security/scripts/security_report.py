"""File purpose: SEC-3.1 normalized, redacted, report-only security summary.
Version/date: SENT-KP.7.2 / 2026-12-13
Company: BLACK< SMITH Labs
Owner: Habip.D

How to use this script:
  Run `make security-report` from the repository root after operator-run checks.
  This script reads existing reports; it does not execute scanners.
"""

from __future__ import annotations

import hashlib
import tempfile
import json
import os
import re
import subprocess
import sys
from datetime import date, datetime, timezone
from pathlib import Path


INSTALLATION_ROOT = Path(__file__).resolve().parents[2]
# ROOT remains the legacy/project report context; never use it for shipped rules.
ROOT = INSTALLATION_ROOT
if str(INSTALLATION_ROOT) not in sys.path:
    sys.path.insert(0, str(INSTALLATION_ROOT))
REPORTS = ROOT / "security" / "reports"
EXCEPTIONS = ROOT / "security" / "configs" / "exceptions.json"
FINDING_STATUS = ROOT / "security" / "configs" / "finding-status.json"
from sentinel.scanners import REPORT_PATHS as EXPECTED, REPORT_MODES, SCANNERS, CHECKS, require_bindings

from sentinel.rule_inventory import is_quality_rule, inspect_rules, RuleInventoryError

SEMGREP_RECOVERABLE_TYPES = frozenset({"PartialParsing", "Syntax error"})
SEVERITY = {"ERROR": "high", "HIGH": "high", "CRITICAL": "critical", "WARNING": "medium", "MEDIUM": "medium", "LOW": "low", "INFO": "info", "INFORMATIONAL": "info"}
SECRET_PATTERNS = (
    re.compile(r"(?i)(?:sk-[A-Za-z0-9_-]{12,}|whsec_[A-Za-z0-9_-]+|sk_live_[A-Za-z0-9_-]+)"),
    re.compile(r"(?i)(?:bearer\s+)[A-Za-z0-9._-]+"),
    re.compile(r"(?i)(?:password|api[_-]?key|secret|token)\s*[=:]\s*[^\s,;]+"),
)


def redact(value: object) -> str:
    text = str(value or "")[:1200]
    for pattern in SECRET_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text


def normalize_severity(value: object) -> str:
    return SEVERITY.get(str(value or "").upper(), "unknown")


def _finding(tool: str, category: str, severity: object, confidence: str, component: str, location: str, evidence: str, impact: str, remediation: str, kind: str = "potential_weakness") -> dict:
    identity = "|".join((tool, category, component, location, evidence))
    return {
        "finding_id": "SEC3-" + hashlib.sha256(identity.encode()).hexdigest()[:12].upper(),
        "tool": tool, "category": category, "severity": normalize_severity(severity),
        "confidence": confidence, "kind": kind, "component": redact(component),
        "location": redact(location), "evidence": redact(evidence),
        "potential_impact": redact(impact), "recommended_remediation": redact(remediation),
        "status": "Open", "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def parse_semgrep(data: dict) -> list[dict]:
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ValueError("Semgrep results array is missing")
    if data.get("errors"):
        raise ValueError("Semgrep raw errors are not an approved retained-report format")
    warnings = data.get("analysis_warnings", [])
    if not isinstance(warnings, list) or len(warnings) > 256:
        raise ValueError("Semgrep retained warning count or structure is invalid")
    for warning in warnings:
        if (not isinstance(warning, dict) or not isinstance(warning.get("type"), str) or warning["type"] not in SEMGREP_RECOVERABLE_TYPES
                or warning.get("level") != "warn" or type(warning.get("code")) is not int or warning["code"] != 3
                or not isinstance(warning.get("path"), str) or not warning["path"]
                or not isinstance(warning.get("lines"), list)
                or any(type(line) is not int or line <= 0 for line in warning["lines"])):
            raise ValueError("Semgrep retained warning metadata is invalid")
    findings = []
    for row in data["results"]:
        extra = row.get("extra") or {}
        location = f"{row.get('path', '')}:{(row.get('start') or {}).get('line', '')}"
        rule_id = row.get("check_id", "static-analysis")
        quality = is_quality_rule(rule_id)
        findings.append(_finding("semgrep", rule_id, extra.get("severity"), "medium", row.get("path", "source"), location, extra.get("message", "Static-analysis match"),
                                 "Potential correctness, reliability or maintainability issue." if quality else "Review code path and trust boundary.",
                                 "Review behavior and correct if appropriate." if quality else "Validate and fix if exploitable.",
                                 "code_quality_issue" if quality else "potential_weakness"))
    return findings


# Guidance is maintained locally and never interpolated from source snippets or
# arbitrary scanner metadata. It is current reference guidance, not a historical
# rule-definition attestation or a conclusion about exploitability.
_RULE_ACTIONS = {
    'kp.jwt-time-validation-disabled': 'Review token expiry and not-before verification; require the applicable claims.',
    'kp.jwt-identity-validation-disabled': 'Review issuer and audience requirements for this token role.',
    'kp.http-tls-verification-disabled': 'Enable certificate verification and configure the appropriate CA trust.',
    'kp.yaml-explicit-unsafe-load': 'Use safe YAML loading for untrusted content.',
    'kp.dom-html-sink': 'Prefer text rendering or a reviewed context-appropriate sanitization boundary.',
    'kp.django-autoescape-disabled': 'Enable autoescaping; review explicit trusted HTML boundaries.',
    'kp.flask-debug-enabled': 'Disable debug mode in production and review deployment configuration.',
    'kp.model-remote-code-trust': 'Review model provenance, pin a trusted revision and avoid unnecessary custom code execution.',

    'python-shell-command': 'Prefer argument arrays without a shell; validate untrusted inputs.',
    'python-pickle-load': 'Avoid deserializing untrusted pickle data; use a constrained data format.',
    'python-unsafe-yaml-load': 'Use safe YAML loading for untrusted content.',
    'python-weak-hash': 'Use an appropriate modern cryptographic algorithm for security-sensitive hashing.',
    'python-file-path-from-input': 'Validate canonical paths against the authorized directory before access.',
    'python-sql-string': 'Use bound SQL parameters; review dynamically constructed identifiers separately.',
    'python-unbounded-url-fetch': 'Verify destination, redirects, timeouts and authorization for outbound requests.',
    'python-secret-log': 'Remove credentials from logs and review exposed values privately.',
    'python-jwt-unverified': 'Require signature verification, explicit algorithms and appropriate claim validation.',
    'frontend-dangerous-html': 'Prefer text rendering; review sanitization and trusted HTML boundaries.',
    'frontend-token-log': 'Remove sensitive token logging and review retained logs privately.',
    'frontend-unsafe-window-open': 'Review navigation destinations and use opener isolation where appropriate.',
    'frontend-dynamic-eval': 'Avoid dynamic evaluation of untrusted input; prefer explicit parsing or dispatch.',
    'python-unverified-tls-context': 'Use a certificate-verifying TLS context and correct trust configuration.',
    'python-insecure-temp-name': 'Use atomic temporary-file creation with appropriate permissions.',
    'frontend-inner-html-assignment': 'Prefer textContent or a reviewed HTML sanitization boundary.',
    'frontend-wildcard-message': 'Use a verified recipient origin for sensitive cross-window messages.',
    'python-quality-swallowed-exception': 'Handle expected exceptions explicitly or document intentional best-effort behavior.',
    'python-quality-mutable-default': 'Use a fresh default object per call unless shared state is intentional.',
    'frontend-quality-debugger': 'Remove unintended debugger statements before distribution.',
    'frontend-quality-empty-catch': 'Handle or document expected failures; avoid silently discarding unexpected errors.',
}


def semgrep_rule_summary(findings):
    """Group retained findings by native identity; do not relabel historical evidence."""
    try:
        catalog = inspect_rules(INSTALLATION_ROOT)
        rules = {r['id']: r for r in catalog['semgrep']['rules']}
    except RuleInventoryError:
        rules = {}
    groups = {}
    for item in findings:
        if item.get('tool') != 'semgrep' or item.get('kind') not in {
                'potential_weakness', 'confirmed_vulnerability', 'code_quality_issue'}:
            continue
        native_id = item['category']
        known = next((r for r in rules if native_id == r or native_id.endswith('.' + r)), None)
        key = (native_id, item['kind'])
        row = groups.setdefault(key, {'native_rule_id': native_id, 'rule_id': known,
            'kind': item['kind'], 'current': 0, 'historical_or_unverified': 0,
            'guidance_state': 'current_shipped_reference' if known else 'unavailable'})
        row['current' if item.get('scan_current') is True else 'historical_or_unverified'] += 1
        if known:
            rule = rules[known]
            row.update(message=redact(rule.get('message')), limitations=redact(rule.get('limitations')),
                       remediation=_RULE_ACTIONS.get(known.removeprefix('sentinel.'), 'Review the rule and source privately.'))
    return [groups[k] for k in sorted(groups)]


def _markdown_cell(value):
    # Prevent native strings from injecting Markdown table rows or HTML.
    import html
    return html.escape(str(value), quote=False).replace('|', '\\|').replace('\n', ' ').replace('\r', ' ').replace('`', "'")


def parse_gitleaks(data: list) -> list[dict]:
    if not isinstance(data, list):
        raise ValueError("Gitleaks report must be an array")
    return [_finding("gitleaks", row.get("RuleID", "secret"), "high", "medium", row.get("File", "repository"), f"{row.get('File', '')}:{row.get('StartLine', '')}", "Potential credential; value omitted", "Credential exposure if genuine.", "Verify privately, rotate if live, and remove from history where required.") for row in data]


def parse_osv(data: dict) -> list[dict]:
    if not isinstance(data.get("results"), list):
        raise ValueError("OSV results array is missing")
    findings = []
    for group in data["results"]:
        source = (group.get("source") or {}).get("path", "lockfile")
        for package in group.get("packages", []):
            info = package.get("package") or {}
            name, version = info.get("name", "unknown"), info.get("version", "unknown")
            for vulnerability in package.get("vulnerabilities", []):
                fixed = sorted({event["fixed"] for affected in vulnerability.get("affected", []) for item in affected.get("ranges", []) for event in item.get("events", []) if isinstance(event, dict) and event.get("fixed")} | set(vulnerability.get("fixed_versions", [])))
                finding = _finding("osv", vulnerability.get("id", "advisory"), vulnerability.get("severity", "unknown"), "high", f"{name}@{version}", source, vulnerability.get("id", "Advisory"), "Affected dependency may be vulnerable.", "Review advisory and available fixed version; determine runtime or development exposure.")
                finding.update(installed_version=redact(version), fixed_versions=[redact(item) for item in fixed], dependency_scope=package.get("dependency_scope", "unknown"), dependency_ecosystem=redact(info.get("ecosystem") or "unknown"))
                findings.append(finding)
    return findings


def parse_zizmor(data: object) -> list[dict]:
    rows = data.get("findings") if isinstance(data, dict) else data
    if not isinstance(rows, list):
        raise ValueError("Zizmor findings array is missing")
    return [_finding("zizmor", row.get("ident", row.get("rule", "workflow")), row.get("severity"), str(row.get("confidence", "medium")).lower(), row.get("path", "workflow"), row.get("location", row.get("path", "workflow")), row.get("message", "Workflow finding"), "CI permission or input boundary may be unsafe.", "Review workflow and apply a focused correction.") for row in rows]


def parse_ai(data: dict) -> list[dict]:
    from offline_ai_contract import SCHEMA, SCENARIOS, validate_report
    if data.get("schema") == SCHEMA:
        validate_report(data)
        # Preserve the historical gap identity; reference controls never
        # establish a target application's boundary or a target weakness.
        legacy = {"schema": "SEC-3.0-ai-v1", "cases": [
            {"id": row["id"], "surface": SCENARIOS[row["id"]], "state": "not_implemented",
             "reason": "Threat fixture prepared; focused application boundary test requires owner execution."}
            for row in data["cases"]]}
        findings = parse_ai(legacy)
        for finding in findings:
            finding["scenario_state"] = "unverified"
        for row in data["cases"]:
            if row["reference_state"] == "failed":
                findings.append(_finding("offline-ai", row["id"], "info", "high", "Synthetic reference control", row["id"],
                    "Synthetic reference control failed", "Reference contract failed; target behavior is not assessed.",
                    "Review the bundled reference implementation.", "operational_gap"))
        return findings
    if data.get("schema") != "SEC-3.0-ai-v1" or not isinstance(data.get("cases"), list):
        raise ValueError("Offline AI report has an unsupported shape")
    findings = []
    for row in data["cases"]:
        state = row.get("state")
        if state == "passed":
            continue
        if state in {"not_implemented", "unverified"}:
            kind, severity, scenario_state = "missing_coverage", "info", "unimplemented" if state == "not_implemented" else "unverified"
            impact = "Application behavior has not been established by this offline scenario."
            remediation = "Implement and execute a focused application-boundary test with fake providers."
        elif state == "skipped":
            kind, severity, scenario_state = "skipped_check", "info", "skipped"
            impact = "This scenario was not assessed."
            remediation = "Review the skip reason and run the focused check when applicable."
        elif state == "failed":
            kind, severity, scenario_state = "potential_weakness", "medium", "failed"
            impact = "A deterministic boundary check failed; review impact before confirming a vulnerability."
            remediation = "Inspect the application boundary and reproduce the failure safely."
        else:
            raise ValueError(f"Unsupported offline AI case state: {state}")
        # Keep the original identity inputs, including evidence text, stable.
        finding = _finding("offline-ai", row.get("id", "ai-case"), severity, "high", row.get("surface", "AI boundary"), row.get("id", "ai-case"), row.get("reason", "Offline case failed"), impact, remediation, kind)
        finding["scenario_state"] = scenario_state
        findings.append(finding)
    return findings


_PRIMARY_PARSERS = require_bindings({"semgrep": parse_semgrep, "gitleaks": parse_gitleaks, "osv": parse_osv, "zizmor": parse_zizmor}, SCANNERS, stage="report parsers")
_INDEPENDENT_PARSERS = require_bindings({"offline-ai": parse_ai}, (key for key, check in CHECKS.items() if check.scanner is None), stage="independent parsers")
PARSERS = require_bindings({key: _PRIMARY_PARSERS[check.scanner] if check.scanner else _INDEPENDENT_PARSERS[key] for key, check in CHECKS.items()}, CHECKS, stage="check parsers")


def _load_exceptions(path: Path = EXCEPTIONS) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != "SEC-3.0-exceptions-v1" or not isinstance(data.get("exceptions"), list):
        raise ValueError("Invalid exception policy")
    for row in data["exceptions"]:
        if not all(row.get(key) for key in ("finding_id", "rationale", "owner", "review_date")):
            raise ValueError("Exception requires finding_id, rationale, owner and review_date")
        date.fromisoformat(row["review_date"])
    return data["exceptions"]


def _load_statuses(path: Path = FINDING_STATUS) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != "SEC-3.0-finding-status-v1" or not isinstance(data.get("statuses"), list):
        raise ValueError("Invalid finding-status policy")
    allowed = {"Open", "Investigating", "Confirmed", "False positive", "Accepted risk", "Resolved", "Reverification required"}
    for row in data["statuses"]:
        if row.get("status") not in allowed or not all(row.get(key) for key in ("finding_id", "rationale", "owner", "updated_at")):
            raise ValueError("Finding status requires ID, allowed state, rationale, owner and update date")
        date.fromisoformat(row["updated_at"])
    return data["statuses"]


def _read_json(path: Path) -> object:
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError("Refusing symlinked report input")
    return json.loads(path.read_text(encoding="utf-8"))


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _persist(path: Path, body: str) -> None:
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError(f"Refusing symlinked report or report directory: {path.name}")
    fd, temporary = tempfile.mkstemp(prefix=".security-summary-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(body)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _revision() -> dict:
    result = {"commit": None, "working_tree_dirty": None}
    try:
        cmd = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, timeout=5, check=False)
        if cmd.returncode == 0:
            result["commit"] = cmd.stdout.strip()
        cmd = subprocess.run(["git", "status", "--porcelain", "--untracked-files=normal"], cwd=ROOT, capture_output=True, text=True, timeout=5, check=False)
        if cmd.returncode == 0:
            result["working_tree_dirty"] = bool(cmd.stdout.strip())
    except (OSError, subprocess.TimeoutExpired):
        pass
    return result


def _current_fingerprint(tool: str, *, comprehensive: bool = False, profile: str | None = None) -> str | None:
    try:
        # Imported only for report generation, not scanner execution.
        from security_runner import input_fingerprint
        return input_fingerprint(tool, comprehensive=comprehensive, profile=profile)
    except (OSError, ValueError, ImportError):
        return None


def _state_finding(tool: str, kind: str, evidence: str) -> dict:
    return _finding(tool, "operational_verification" if kind == "operational_gap" else "scanner_execution",
                    "unknown", "high", tool, EXPECTED.get(tool, tool), evidence,
                    "Coverage cannot be established from this check.",
                    "Review the local run status and rerun this selected check after correcting the cause.", kind)


def finding_context(item: dict, root: Path) -> str:
    """Path-derived context only; never suppress or lower a finding's severity."""
    from standalone_scope import Scope, dependency_context
    if item.get('kind') not in {'potential_weakness', 'confirmed_vulnerability', 'missing_coverage', 'code_quality_issue'}:
        return 'operational'
    if item.get('tool') == 'offline-ai':
        return 'synthetic_fixture'
    if item.get('tool') == 'gitleaks-history':
        return 'repository_history'
    value = item.get('location') if item.get('tool') == 'osv' else item.get('component')
    if not isinstance(value, str) or not value or '[REDACTED]' in value:
        return 'unknown'
    path = Path(value)
    if path.is_absolute():
        if not path.is_relative_to(root):
            return 'unknown'
        path = path.relative_to(root)
    if '..' in path.parts or path == Path('.'):
        return 'unknown'
    if item.get('tool') == 'osv':
        return 'dependency_' + dependency_context(path)
    if path.name.startswith('.env'):
        return 'example_configuration' if re.search(r'(?:^|[._-])(example|sample|template)(?:$|[._-])', path.name) else 'environment_configuration'
    category = Scope.classify_relative(path)
    if category == 'generated_artifact':
        return category
    if any(part in {'reports', 'logs', 'test-reports', 'test-results'} for part in path.parts[:-1]) or path.suffix.lower() == '.log' or (re.search(r'(?:^|[._-])audit(?:[._-]|$)', path.stem.lower()) and path.suffix.lower() == '.json'):
        return 'report_or_log'
    if category == 'test_source_or_fixture':
        return category
    if any(part in {'.agents', '.codex', 'tools', 'tooling', 'security'} for part in path.parts[:-1]):
        return 'tooling'
    return category


def generate_report(report_dir: Path | None = None, exception_path: Path = EXCEPTIONS, *, profile: str | None = None, status_path: Path = FINDING_STATUS, project_root: Path | None = None, applicability: dict | None = None, project_revision: dict | None = None) -> dict:
    """Merge independently run scanners; report errors without erasing old findings.

    `check-status.json` is SEC-3.2's per-check ledger. A legacy single-run
    `run-status.json` remains supported for existing SEC-3.0/3.1 test fixtures.
    """
    import sys

    # Prevent the read-only summary process from changing its own input tree
    # when lazily importing the fingerprint helper.
    sys.dont_write_bytecode = True
    if profile is not None and project_root is None:
        from security_runner import profile_report_directory
        destination = profile_report_directory(profile)
        if report_dir is not None and report_dir.resolve() != destination.resolve():
            raise ValueError("Scan profile and report directory disagree")
        report_dir = destination
    elif report_dir is None:
        report_dir = REPORTS
    if profile and project_root is None:
        root_reports = ROOT / "security" / "reports"
        for directory in (root_reports, root_reports / "profiles", report_dir):
            if directory.is_symlink():
                raise ValueError("Refusing symlinked report directory")
            directory.mkdir(parents=True, mode=0o700, exist_ok=True)
            os.chmod(directory, 0o700)
    else:
        report_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(report_dir, 0o700)
    findings: dict[str, dict] = {}
    inputs: dict[str, str] = {}
    revision = (project_revision or {"commit": None, "working_tree_dirty": None}) if project_root is not None else _revision()
    last_run_path = report_dir / "run-status.json"
    mode, last_run = "unknown", None
    if last_run_path.exists():
        try:
            last_run = _read_json(last_run_path)
            if not isinstance(last_run, dict):
                raise ValueError("Malformed run status")
            mode = str(last_run.get("mode", "unknown"))
        except (ValueError, TypeError):
            inputs["run-status"] = "malformed"
            findings["malformed-status"] = _state_finding("run-status", "scanner_error", "Malformed last-run status metadata")
            last_run = None
    modes = REPORT_MODES
    ledger_path = report_dir / "check-status.json"
    ledger_mode = ledger_path.exists()
    if ledger_mode:
        ledger = _read_json(ledger_path)
        if not isinstance(ledger, dict) or ledger.get("schema") != "SEC-3.2-check-status-v1" or not isinstance(ledger.get("checks"), dict):
            raise ValueError("Invalid SEC-3.2 check status ledger")
        checks = ledger["checks"]
        if ledger.get("scan_profile") not in {None, profile}:
            raise ValueError("Security check status belongs to another scan profile")
        required = SCANNERS
        expected = tuple(dict.fromkeys((*required, *(name for name in EXPECTED if name in checks))))
        mode = "combined"
    else:
        expected = modes.get(mode, tuple(EXPECTED))
        checks = {row.get("tool"): row for row in last_run.get("tools", []) if isinstance(row, dict)} if isinstance(last_run, dict) and isinstance(last_run.get("tools"), list) else {}

    # Standalone reports use a fresh discovery snapshot, never a historical
    # not-applicable verdict as evidence about today's project.
    if applicability is not None:
        expected = tuple(EXPECTED)
    versions: dict[str, str] = {}
    executed: list[str] = []
    not_run: list[str] = []
    errors: list[str] = []
    partial_checks: list[str] = []
    analysis_warnings: list[dict] = []
    check_states: dict[str, dict] = {}
    for tool in expected:
        meta = checks.get(tool) or {}
        if not isinstance(meta, dict):
            meta = {}
        state = str(meta.get("state", "not_run"))
        partial = state in {"completed_partial", "completed_partial_with_findings"}
        usable = state in {"completed", "completed_with_findings", "completed_partial", "completed_partial_with_findings"}
        report_location = report_dir / EXPECTED[tool]
        retained = meta.get("last_success") if ledger_mode else None
        evidence = meta if usable else retained if isinstance(retained, dict) else None
        if partial:
            partial_checks.append(tool)
        if meta.get("version"):
            versions[tool] = str(meta["version"])
        elif isinstance(evidence, dict) and evidence.get("version"):
            versions[tool] = str(evidence["version"])
        if usable:
            executed.append(tool)
        elif state in {"not_applicable", "not_run"} and applicability is not None and applicability[tool]["state"] == "not_applicable":
            inputs[tool] = "not_applicable"
            check_states[tool] = {"state": state, "result": "not_applicable", "current": False, "coverage_complete": False, "timestamp": meta.get("timestamp")}
            continue
        elif state == "not_applicable":
            result = "applicability_changed" if applicability is not None else state
            inputs[tool] = result
            check_states[tool] = {"state": state, "result": result, "current": False, "coverage_complete": False, "timestamp": meta.get("timestamp")}
            if applicability is not None:
                not_run.append(tool)
            continue
        elif state == "not_run":
            not_run.append(tool)
        else:
            errors.append(tool)
            kind = "skipped_check" if state in {"disabled", "skipped"} else "operational_gap" if state == "configuration_error" else "scanner_error"
            finding = _state_finding(tool, kind, f"Latest attempted execution: {state}")
            findings[finding["finding_id"]] = finding
        if not report_location.is_file():
            inputs[tool] = "not_run" if state == "not_run" else state if not usable else "missing"
            if usable or (not ledger_mode and state != "not_run"):
                finding = _state_finding(tool, "operational_gap", "Expected scanner report is missing")
                findings[finding["finding_id"]] = finding
            check_states[tool] = {"state": state, "result": inputs[tool], "current": False,
                                  "coverage_complete": False, "timestamp": meta.get("timestamp")}
            continue
        try:
            if tool == "offline-ai":
                from offline_ai_contract import read_bounded
                if report_location.parent.is_symlink():
                    raise ValueError("Refusing symlinked offline evidence directory")
                saved_report = read_bounded(report_location)
            else:
                saved_report = _read_json(report_location)
            rows = PARSERS[tool](saved_report)
        except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError) as exc:
            inputs[tool] = "malformed"
            finding = _state_finding(tool, "scanner_error", f"Unparseable retained report: {type(exc).__name__}")
            findings[finding["finding_id"]] = finding
            check_states[tool] = {"state": state, "result": "malformed", "current": False}
            continue
        # A report without matching check metadata is historical evidence, not
        # evidence of clean current coverage. A dirty working tree is not by
        # itself stale; compare the actual scanned file-content fingerprint.
        fingerprint = evidence.get("input_fingerprint") if isinstance(evidence, dict) else None
        current_fingerprint = _current_fingerprint(tool, comprehensive=(tool == "semgrep" and isinstance(evidence, dict) and evidence.get("mode") == "full"), profile=profile) if fingerprint else None
        if tool == "offline-ai" and usable and not ledger_mode and saved_report.get("schema") == "SEC-3.0-ai-v1":
            freshness, fresh = "parsed", True
        elif fingerprint and current_fingerprint:
            fresh = fingerprint == current_fingerprint
            freshness = ("partial" if partial else "parsed") if fresh and usable else "previous" if fresh else "stale"
        elif isinstance(evidence, dict) and evidence.get("commit") and revision["commit"] and evidence["commit"] != revision["commit"]:
            freshness = "stale"
            fresh = False
        else:
            freshness, fresh = "unverified", False
        if isinstance(evidence, dict) and evidence.get("report_sha256") and evidence["report_sha256"] != _sha256(report_location):
            freshness, fresh = "stale", False
        if not usable and state != "not_run":
            freshness = "previous" if freshness in {"parsed", "partial"} else freshness
            fresh = False
        inputs[tool] = freshness
        if freshness in ("stale", "unverified"):
            explanation = "Scanned input files have changed since this check" if freshness == "stale" else "No reliable source fingerprint for this retained report"
            # Fixed-category diagnostics only; never include raw paths, file
            # contents or secret values in the consolidated security report.
            issue = evidence.get("fingerprint_issue") if isinstance(evidence, dict) else None
            if freshness == "unverified" and issue in {
                "input_inventory_unavailable", "input_inventory_too_large",
                "input_mutated_during_hash", "inputs_changed_during_scan",
                "scanner_outputs_not_excluded", "input_permission_denied",
                "input_disappeared_during_hash", "input_unsupported_type",
            }:
                explanation += f" ({issue})"
            finding = _state_finding(tool, "operational_gap", explanation)
            findings[finding["finding_id"]] = finding
        if tool == "semgrep":
            warnings = saved_report.get("analysis_warnings", [])
            # Only the runner's normalized warning metadata is accepted; no raw
            # parser messages or code excerpts enter the consolidated report.
            for warning in warnings:
                path = redact(warning["path"])
                lines = warning["lines"]
                location = path + (":" + ",".join(str(line) for line in lines[:20]) if lines else "")
                current_warning = bool(fresh and usable)
                analysis_warnings.append({"tool": tool, "type": warning["type"], "path": path,
                                          "lines": lines[:20], "scan_current": current_warning})
                finding = _finding(tool, "partial_parsing" if warning["type"] == "PartialParsing" else "syntax_error", "info", "high", path, location,
                                   "Semgrep could not fully parse this source file" if warning["type"] == "PartialParsing" else "Semgrep reported a file-level syntax error",
                                   "Unparsed source sections are not covered by this scan." if warning["type"] == "PartialParsing" else "Analysis coverage of this file is unverified.",
                                   "Review the parser warning locally and rerun the affected source scan.",
                                   "missing_coverage")
                finding["scan_current"] = current_warning
                finding["scan_commit"] = evidence.get("commit") if isinstance(evidence, dict) else None
                finding["scan_timestamp"] = evidence.get("timestamp") if isinstance(evidence, dict) else None
                findings[finding["finding_id"]] = finding
            if warnings and usable and not partial:
                # Historical/mismatched status must never certify a partial
                # report as fully covered.
                freshness = "partial" if freshness == "parsed" else freshness
                partial = True
                if tool not in partial_checks:
                    partial_checks.append(tool)
        inputs[tool] = freshness
        for row in rows:
            row["scan_current"] = bool(fresh and usable)
            row["scan_commit"] = evidence.get("commit") if isinstance(evidence, dict) else None
            row["scan_timestamp"] = evidence.get("timestamp") if isinstance(evidence, dict) else None
            findings[row["finding_id"]] = row
        check_states[tool] = {"state": state, "result": freshness, "current": bool(fresh and usable),
                              "coverage_complete": bool(fresh and usable and not partial),
                              "timestamp": meta.get("timestamp"), "version": meta.get("version"),
                              "finding_count": meta.get("finding_count"),
                              "warning_count": len([w for w in analysis_warnings if w["tool"] == tool]),
                              "analysis_warnings": [w for w in analysis_warnings if w["tool"] == tool]}
        if project_root is not None and tool in SCANNERS:
            from coverage_evidence import current_evidence, has_known_gap
            # Only the current usable check and matching retained-report digest
            # may contribute native coverage, never stale historical results.
            execution = meta.get("execution")
            check_states[tool]["execution_complete"] = bool(fresh and usable and isinstance(execution, dict)
                and type(execution.get("batches_planned")) is int and execution["batches_planned"] > 0
                and execution.get("batches_completed") == execution["batches_planned"])
            coverage = current_evidence(execution, tool,
                                        current=bool(fresh and usable and meta.get("report_sha256")),
                                        inventory_directory=report_dir / tool)
            if coverage is not None:
                check_states[tool]["source_coverage"] = coverage
                check_states[tool]["native_evidence_complete"] = coverage["native_evidence_complete"]
                check_states[tool]["actual_analysis_coverage"] = "not_established"
                if has_known_gap(coverage):
                    check_states[tool]["coverage_complete"] = False
        if tool == "offline-ai":
            check_states[tool]["coverage_complete"] = False
            check_states[tool]["target_assessment"] = "not_assessed"
            from offline_ai_contract import SCHEMA, validate_report
            if saved_report.get("schema") == SCHEMA:
                check_states[tool]["offline_reference"] = validate_report(saved_report)
                check_states[tool]["reference_current"] = bool(fresh and usable)

    # In ledger mode, always disclose checks that have not run; history/AI are
    # optional and do not become mandatory simply because they exist.
    if ledger_mode:
        for tool in EXPECTED:
            if tool not in inputs:
                inputs[tool] = "not_run"
                not_run.append(tool)
                check_states[tool] = {"state": "not_run", "result": "not_run", "current": False}

    for exception in _load_exceptions(exception_path):
        finding = findings.get(exception["finding_id"])
        if finding and date.fromisoformat(exception["review_date"]) >= date.today():
            finding["status"] = "Accepted risk"
            finding["exception"] = {key: exception[key] for key in ("rationale", "owner", "review_date")}
    for review in _load_statuses(status_path):
        finding = findings.get(review["finding_id"])
        if finding:
            finding["status"] = review["status"]
            finding["review"] = {key: review[key] for key in ("rationale", "owner", "updated_at")}
            if review["status"] == "Confirmed" and finding["kind"] != "code_quality_issue":
                if finding["kind"] not in {"potential_weakness", "confirmed_vulnerability"}:
                    raise ValueError("Only a potential security weakness can be confirmed as a vulnerability")
                finding["kind"] = "confirmed_vulnerability"
    if project_root is not None:
        for item in findings.values():
            item['context'] = finding_context(item, project_root)
    mandatory = SCANNERS if ledger_mode else expected
    if applicability is not None:
        from coverage_evidence import native_evidence_available
        mandatory = tuple(tool for tool, row in applicability.items() if row["required"] and row["state"] != "not_applicable")
        for tool, row in applicability.items():
            check = check_states[tool]
            check["applicability"] = row["state"]
            check["required"] = row["required"]
            check["actual_coverage"] = "limited_native_evidence" if native_evidence_available(check.get("source_coverage")) else "not_measured"
            if row["state"] not in {"applicable", "independent"}:
                check["coverage_complete"] = False
            if isinstance(checks.get(tool), dict) and isinstance(checks[tool].get("diagnostic"), str) and checks[tool]["diagnostic"] in {"managed_binary_missing", "integrity_verification", "approval_or_runtime", "runtime_or_version", "scope_or_configuration"}:
                check["diagnostic"] = checks[tool]["diagnostic"]
        complete = bool(mandatory) and all(applicability[tool]["state"] == "applicable" and check_states[tool].get("coverage_complete") for tool in mandatory)
    else:
        complete = all(inputs.get(tool) == "parsed" and check_states.get(tool, {}).get("current") for tool in mandatory)
    complete = complete and not any(row["kind"] in {"scanner_error", "missing_coverage", "skipped_check", "operational_gap"} and row["tool"] in mandatory for row in findings.values())
    kinds = ("confirmed_vulnerability", "potential_weakness", "code_quality_issue", "missing_coverage", "skipped_check", "scanner_error", "operational_gap")
    counts = {kind: sum(row["kind"] == kind for row in findings.values()) for kind in kinds}
    configured_scope_paths: dict[str, list[str]] = {}
    if profile and project_root is None:
        from security_runner import profile_targets
        for scanner in SCANNERS:
            configured_scope_paths[scanner] = list(profile_targets(profile, scanner))
        configured_scope_paths["gitleaks-history"] = ["."]  # Git history cannot be narrowed by this profile.

    summary = {
        "schema": "SEC-3.0-summary-v1", "aggregation_schema": "SEC-3.2-checks-v1", "generated_at": datetime.now(timezone.utc).isoformat(),
        "scan_timestamp": last_run.get("timestamp") if isinstance(last_run, dict) else None,
        "scan_commit": last_run.get("commit") if isinstance(last_run, dict) else None,
        "working_tree_dirty": revision["working_tree_dirty"], "mode": mode, "scan_profile": profile or ("project-default" if project_root is not None else "legacy-default"), "project_root": str(project_root) if project_root is not None else None, "gate": "informational",
        "report_status": "generated", "coverage": "complete" if complete else "incomplete",
        "executed_checks": executed, "not_run_checks": sorted(set(not_run)),
        "failed_or_skipped_checks": errors, "partial_checks": partial_checks,
        "analysis_warning_count": len(analysis_warnings), "analysis_warnings": analysis_warnings,
        "scanner_versions": versions, "configured_scope_paths": configured_scope_paths,
        "check_states": check_states, "finding_counts": counts, "inputs": inputs,
        "findings": list(findings.values()),
    }
    if project_root is not None:
        from collections import Counter
        summary['finding_context_counts'] = dict(sorted(Counter(item['context'] for item in findings.values() if item.get('context')).items()))
        groups = {}
        for item in findings.values():
            if item.get('tool') != 'osv' or item.get('kind') not in {'potential_weakness', 'confirmed_vulnerability'}:
                continue
            key = (item.get('dependency_ecosystem', 'unknown'), item['category'], item['component'])
            # Unknown ecosystems stay separate to avoid merging unrelated packages.
            if key[0] == 'unknown':
                key += (item['location'],)
            group = groups.setdefault(key, {'ecosystem': key[0], 'advisory': key[1], 'package_version': key[2], 'finding_ids': [], 'locations': []})
            group['finding_ids'].append(item['finding_id'])
            if item['location'] not in group['locations']:
                group['locations'].append(item['location'])
        summary['dependency_advisory_groups'] = list(groups.values())
    if applicability is not None:
        summary["applicability"] = applicability
        summary["actual_source_coverage"] = "limited_native_evidence" if any(native_evidence_available(row.get("source_coverage")) for row in check_states.values()) else "not_measured"
        summary["actual_analysis_coverage"] = "not_established"
        summary["check_coverage"] = summary["coverage"]
        summary["required_checks"] = list(mandatory)
        summary["required_checks_incomplete"] = [tool for tool in mandatory if not check_states[tool].get("coverage_complete")]
        summary["not_applicable_checks"] = [tool for tool, row in applicability.items() if row["state"] == "not_applicable"]
    summary["semgrep_rule_summary"] = semgrep_rule_summary(summary["findings"])
    _persist(report_dir / "security-summary.json", json.dumps(summary, indent=2) + "\n")
    lines = ["# Security Assurance summary", "",
             f"Report: **generated**. Coverage: **{summary['coverage']}**. Gate: **informational/manual**.",
             f"Scope: **{profile or ('project-default' if project_root is not None else 'legacy-default')}**. Git-history checks always assess repository-wide history.", "",
             f"Last scan: {summary['scan_timestamp'] or 'not available'}. Commit: {summary['scan_commit'] or 'not available'}. Dirty worktree: {summary['working_tree_dirty'] if summary['working_tree_dirty'] is not None else 'unknown'}.", "",
             f"Executed checks: {', '.join(executed) or 'none'}. Partial: {', '.join(partial_checks) or 'none'}. Not run: {', '.join(summary['not_run_checks']) or 'none'}. Failed/skipped: {', '.join(errors) or 'none'}.", "",
             f"Scanner versions: {', '.join(f'{tool} {version}' for tool, version in sorted(versions.items())) or 'not available'}.", "",
             f"Confirmed vulnerabilities: **{counts['confirmed_vulnerability']}**. Possible weaknesses: **{counts['potential_weakness']}**. Code-quality issues: **{counts['code_quality_issue']}**. Missing coverage: **{counts['missing_coverage']}**. Skipped checks: **{counts['skipped_check']}**. Scanner errors: **{counts['scanner_error']}**. Partial analysis warnings: **{len(analysis_warnings)}**.", "",
             "| Check | Last execution | Report state | Current inputs? | Complete coverage? |",
             "| --- | --- | --- | --- | --- |"]
    if applicability is not None:
        lines[2] = f"Report: **generated**. Check-level coverage: **{summary['coverage']}**. Actual file-level coverage: **{summary['actual_source_coverage'].replace('_', ' ')}**. Gate: **informational/manual**."
        lines = [line.replace("Missing coverage: **", "Missing coverage findings: **") for line in lines]
        lines[-2:] = ["| Check | Last execution | Report state | Current inputs? | Check evidence complete? |", "| --- | --- | --- | --- | --- |"]
    for tool, row in sorted(check_states.items()):
        current = 'yes' if row.get('current') else 'no'
        complete_cell = 'yes' if row.get('coverage_complete') else 'no'
        if row.get('result') == 'not_applicable' and applicability is not None:
            current = complete_cell = '—'
        lines.append(f"| {tool} | {row.get('state', 'not_run')} | {row.get('result', 'not_run')} | {current} | {complete_cell} |")
    if applicability is not None:
        lines.extend(["", "## Current scanner applicability", "",
                      "Candidates are not proof of scanned files. History and offline fixtures are optional; offline fixtures do not assess the target application.", "",
                      f"Required checks incomplete: **{len(summary['required_checks_incomplete'])}**. Not applicable: **{len(summary['not_applicable_checks'])}**.", "",
                      "| Check | Applicability | Selection | Candidates | Unselected relevant inputs | Required? | Reason |", "| --- | --- | --- | ---: | ---: | --- | --- |"])
        for tool, row in sorted(applicability.items()):
            lines.append(f"| {tool} | {row.get('applicability', row['state'])} | {row.get('selection', '—')} | {row.get('candidate_count') if row.get('candidate_count') is not None else '—'} | {row.get('unselected_relevant_count', '—')} | {'yes' if row['required'] else 'optional' if row['role'] == 'optional' else 'no'} | {row['reason']} |")
        if not mandatory:
            lines.extend(["", "No applicable primary checks established; this is not a successful security assessment."])
        diagnostics = [(tool, row["diagnostic"]) for tool, row in sorted(check_states.items()) if row.get("diagnostic")]
        if diagnostics:
            lines.extend(["", "Execution diagnostics: " + "; ".join(f"{tool}: {reason}" for tool, reason in diagnostics) + "."])
        for tool, row in sorted(applicability.items()):
            if row.get('unselected_reason_counts'):
                lines.append(f"\n{tool} exclusions: " + ', '.join(f'{reason} ({count})' for reason, count in sorted(row['unselected_reason_counts'].items())) + '. Archive contents are not measured.')
            if row.get('represented_manifest_count'):
                lines.append(f"\n{tool}: {row['represented_manifest_count']} npm manifests represented by matching selected lockfile declarations; native package coverage not measured.")
        lines.extend(["", "Inspect project discovery for unselected paths. Rule coverage and actual file-level coverage are separate from check completion."])
        lines.extend(["", "## Native source coverage evidence", "",
                      "Native-reported targets, workflow completion events and package inventories do not prove full analysis. Finding locations are lower-bound evidence only. Unknown does not mean clean or skipped. Counts concern the selected inventory at execution time; excluded subtree contents are not counted.", "",
                      "| Scanner | Selected | Explicitly submitted | Native target / package source reported (non-partial) | Finding only | Partial | Native skipped | Unknown |",
                      "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"])
        for tool in SCANNERS:
            cov = check_states.get(tool, {}).get("source_coverage")
            if not cov:
                lines.append(f"| {tool} | — | — | — | — | — | — | — |")
                continue
            c = cov["state_counts"]
            reported = c["native_target_reported"] + c["native_package_source_reported"]
            submitted = cov["submitted_explicit"] if cov["submitted_explicit"] is not None else "directory scope"
            lines.append(f"| {tool} | {cov['selected']} | {submitted} | {reported} | {c['finding_evidence_only']} | {c['partial']} | {c['native_skipped']} | {c['unknown']} |")
        for tool in SCANNERS:
            cov = check_states.get(tool, {}).get("source_coverage")
            if not cov:
                continue
            if tool == "osv":
                lines.append(f"\nOSV: {cov['native_packages_reported']} distinct reported package identities across manifests (duplicates across manifests retained); {cov['unresolved_package_records']} unresolved package records. Advisory-query completeness and expected package denominator are not established.")
            if cov['skip_reason_counts']:
                lines.append(f"\n{tool} native skip reasons: " + ', '.join(f'{reason} ({count})' for reason, count in sorted(cov['skip_reason_counts'].items())) + '.')
            if cov['diagnostics']:
                lines.append(f"\n{tool} evidence diagnostics: " + ', '.join(f'{reason} ({count})' for reason, count in sorted(cov['diagnostics'].items())) + '.')
            if tool == "osv" and cov.get("dependency_reconciliation"):
                dep = cov["dependency_reconciliation"]
                lines.append(f"\nOSV literal identity reconciliation: {dep['matched_literal_identities']}/{dep['expected_literal_identities']} matched (supported literal declarations only, not a complete dependency denominator).")
                for title, key in [("Unresolved identity reasons", "unresolved_reasons"), ("Manifest declaration types", "declaration_kinds"), ("Manifest inventory states", "manifest_states"), ("Literal match modes", "literal_match_modes"), ("Literal mismatch reasons", "literal_mismatch_reasons"), ("Conventional sibling lock compatibility (candidate only)", "candidate_lock_compatibility")]:
                    if dep.get(key):
                        lines.append(f"\n{title}: " + ', '.join(f'{k} ({v})' for k, v in sorted(dep[key].items())) + '.')
            if tool == "zizmor" and cov["evidence_kind"] == "native_workflow_completion":
                lines.append("\nZizmor: native info events report completion of the configured audit loop; individual rule execution is not established.")
            if tool == "gitleaks":
                lines.append("\nGitleaks: directory submission and finding locations only; trace logging is disabled because it can expose secret material. Unknown files are not classified as clean.")
            if cov.get("inventory_state"):
                inv = cov.get("inventory")
                suffix = f" ({inv['records']}/{cov['selected']} records; `{tool}/{inv['file']}`)" if inv else ""
                lines.append(f"\n{tool}: private coverage inventory {cov['inventory_state']}{suffix}.")
            if cov["details_truncated"]:
                lines.append(f"\n{tool}: inline path preview bounded; aggregate counts include all selected candidates.")
        lines.extend(["", "| Scanner | Current accepted execution | Selected-input native evidence complete | Full actual analysis |", "| --- | --- | --- | --- |"])
        for tool in SCANNERS:
            check = check_states.get(tool, {})
            cov = check.get("source_coverage")
            lines.append(f"| {tool} | {'yes' if check.get('execution_complete') else 'not established'} | {'yes' if cov and cov.get('native_evidence_complete') else 'not established'} | not established |")
        lines.extend(["", "Private run-status/check-status JSON contains bounded previews and, for new runs, digest-checked coverage inventory references. Old, failed or stale checks do not establish current native coverage."])

    if profile:
        lines.extend(["", "## Configured scanner targets", "",
                      "These are approved requested targets; check the state table above for verified current coverage.", "",
                      "| Scanner | Repository-relative targets |", "| --- | --- |"])
        for scanner, roots in configured_scope_paths.items():
            lines.append(f"| {scanner} | {', '.join(roots)} |")
    reference = check_states.get("offline-ai", {}).get("offline_reference")
    if reference:
        current = check_states["offline-ai"]["reference_current"]
        lines.extend(["", "## Offline AI synthetic reference checks", "",
                      f"Reference evidence: {'current' if current else 'historical/unverified'}; {reference['reference_passed']} passed, {reference['reference_failed']} failed; {reference['controls_passed']}/{reference['controls_total']} controls passed.",
                      f"Target application: **NOT ASSESSED**. {reference['target_unverified']} scenario boundaries remain unverified. No model, provider, target execution or application security clearance."])
    if analysis_warnings:
        lines.extend(["", "## Semgrep partial-analysis warnings", "",
                      "These files were not fully analyzed or have unverified analysis coverage. Retained findings are potential weaknesses; coverage is incomplete.", "",
                      "| File | Native warning | Lines | Current source? |", "| --- | --- | --- | --- |"])
        for warning in analysis_warnings:
            path = warning["path"].replace("|", "\\|").replace("\n", " ")
            lines.append(f"| {path} | {warning['type']} | {', '.join(map(str, warning['lines'])) or 'unknown'} | {'yes' if warning['scan_current'] else 'no'} |")
    if project_root is not None:
        lines.extend(['', '## Finding context (path-derived)', '', 'Context is not a severity adjustment or a false-positive decision. Review credentials privately, including in fixtures and logs.', '', '| Context | Findings |', '| --- | ---: |'])
        for key, count in summary['finding_context_counts'].items():
            lines.append(f'| {key} | {count} |')
        lines.extend(['', f"Dependency advisory groups: {len(summary['dependency_advisory_groups'])} (per-manifest findings retained; see JSON)."])
    if summary['semgrep_rule_summary']:
        lines.extend(['', '## Semgrep rule-level review', '',
            'Counts describe retained findings, not rule execution coverage or detection accuracy. Guidance is from the current shipped catalog, not historical rule-definition evidence.', '',
            '| Native rule ID | Kind | Current | Historical / unverified | Review purpose | Limitations | Recommended review |',
            '| --- | --- | ---: | ---: | --- | --- | --- |'])
        for rule in summary['semgrep_rule_summary']:
            cells = [rule['native_rule_id'], rule['kind'], rule['current'], rule['historical_or_unverified'],
                     rule.get('message', 'Reference unavailable'), rule.get('limitations', 'Inspect local rule privately'),
                     rule.get('remediation', 'Review the original rule and source privately.')]
            lines.append('| ' + ' | '.join(_markdown_cell(v) for v in cells) + ' |')
    lines += ["", f"Findings: {len(findings)}", "",
              "| ID | Tool | Kind | Scenario state | Current scan? | Severity | Confidence | Status | Location | Evidence | Rule / advisory |",
              "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    if project_root is not None:
        lines[-2] = lines[-2].replace(' | Evidence |', ' | Context | Evidence |')
        lines[-1] += ' --- |'
    for item in summary["findings"]:
        cells = [item.get(key, "—") for key in ("finding_id", "tool", "kind")] + [item.get("scenario_state", "—"), item.get("scan_current", "—")] + [item.get(key, "—") for key in ("severity", "confidence", "status", "location", "evidence")]
        if project_root is not None:
            cells.insert(-1, item.get("context", "unknown"))
        cells.append(item.get("category", "—") if item.get("kind") in {"potential_weakness", "confirmed_vulnerability", "code_quality_issue"} else "—")
        lines.append("| " + " | ".join(_markdown_cell(v) for v in cells) + " |")
    lines.extend(["", "A successful report is not security approval; missing, stale, or failed checks are never PASS."])
    lines[1:1] = ["", "BLACKSMITH SENTINEL | BLACK< SMITH Labs"]
    _persist(report_dir / "security-summary.md", "\n".join(lines) + "\n")
    return summary


if __name__ == "__main__":
    import sys

    # A report-only run must not create pycache files that change the source
    # snapshot being verified.
    sys.dont_write_bytecode = True
    generate_report()
