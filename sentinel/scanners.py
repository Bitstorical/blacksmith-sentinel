"""File purpose: Trusted scanner catalogue and provider attribution.
Version/date: SENT-STD.3.7 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

Static, code-reviewed metadata only; adding an entry is not authorization to
execute a new tool. Every integration needs a trusted installer, pin, runner,
normalizer, scope policy and regression tests before activation.
"""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True)
class ExecutionContract:
    output: str
    valid_exit: frozenset[int]
    target_layout: str
    batch_safe: bool = False
    target_marker: str | None = None
    result_layout: str = "array"
    warnings: bool = False


@dataclass(frozen=True)
class ScannerSpec:
    key: str
    name: str
    provider: str
    intelligence: str
    purpose: str
    release_channel: str
    release_url: str
    distribution: str
    execution: ExecutionContract
    configs: tuple[str, ...] = ()
    include_generated: bool = False
    network_advisories: bool = False
    artifact_prefix: str | None = None
    history: bool = False
    runtime_policy: str = "native"

    @property
    def label(self) -> str:
        return f"{self.name} ({self.provider})"


SPECS = (
    ScannerSpec("semgrep", "Semgrep", "Semgrep, Inc.", "Configured local security rules", "Source-code security", "PyPI", "https://pypi.org/pypi/semgrep/json", "pypi-locked", ExecutionContract("--output", frozenset({0}), "paths", True, "--no-git-ignore", "results", True), ("configs/semgrep/sentinel.yml",), runtime_policy="approved-python-lock"),
    ScannerSpec("gitleaks", "Gitleaks", "Gitleaks project", "Built-in and configured secret-detection patterns", "Working-tree secrets", "GitHub", "https://api.github.com/repos/gitleaks/gitleaks/releases/latest", "release-archive", ExecutionContract("--report-path", frozenset({0, 1}), "single"), ("configs/gitleaks/gitleaks.toml", "configs/gitleaks/baseline.json"), include_generated=True, artifact_prefix="github.com/gitleaks/gitleaks/releases/download/", history=True),
    ScannerSpec("osv", "OSV-Scanner", "Google / OSV.dev", "Open Source Vulnerabilities (OSV) database and upstream advisories", "Dependency vulnerabilities", "GitHub", "https://api.github.com/repos/google/osv-scanner/releases/latest", "release-archive", ExecutionContract("--output-file", frozenset({0, 1}), "lockfiles", True, result_layout="packages"), network_advisories=True, artifact_prefix="github.com/google/osv-scanner/releases/download/"),
    ScannerSpec("zizmor", "Zizmor", "zizmor project", "Built-in CI/CD audit rules", "GitHub Actions security", "GitHub", "https://api.github.com/repos/zizmorcore/zizmor/releases/latest", "release-archive", ExecutionContract("stdout", frozenset({0, 11, 12, 13, 14}), "paths", target_marker="--format=json-v1"), artifact_prefix="github.com/zizmorcore/zizmor/releases/download/"),
)
REGISTRY = MappingProxyType({spec.key: spec for spec in SPECS})
if len(REGISTRY) != len(SPECS):
    raise RuntimeError("Duplicate scanner identity")
SCANNERS = tuple(REGISTRY)
NATIVE_SCANNERS = tuple(spec.key for spec in SPECS if spec.distribution == "release-archive")
HISTORY_CHECKS = tuple(f"{spec.key}-history" for spec in SPECS if spec.history)
SINGLE_CHECKS = (*SCANNERS, *HISTORY_CHECKS)
RELEASE_SOURCES = MappingProxyType({spec.key: (spec.release_channel, spec.release_url) for spec in SPECS})


@dataclass(frozen=True)
class CheckSpec:
    key: str
    scanner: str | None
    report: str
    role: str
    historical: bool = False
    configs: tuple[str, ...] = ()


# Preserve the established report ordering and filenames. AI is a reference
# check, not an installable scanner or a primary application assessment.
_checks = []
for spec in SPECS:
    _checks.append(CheckSpec(spec.key, spec.key, f"{spec.key}/results.json", "primary", configs=spec.configs))
    if spec.history:
        _checks.append(CheckSpec(f"{spec.key}-history", spec.key, f"{spec.key}/history.json", "optional", True, spec.configs))
_checks.append(CheckSpec("offline-ai", None, "ai/results.json", "optional", configs=("ai/offline_cases.py", "ai/test_cases/generic_threats.json", "scripts/offline_ai_contract.py")))
CHECKS = MappingProxyType({check.key: check for check in _checks})
SCAN_MODES = MappingProxyType({"quick": SCANNERS, "full": SINGLE_CHECKS, **{key: (key,) for key in SINGLE_CHECKS}, "secrets": ("gitleaks",)})
REPORT_MODES = MappingProxyType({**SCAN_MODES, "full": tuple(key for key in CHECKS if key != "offline-ai"), "ai": ("offline-ai",)})
REPORT_PATHS = MappingProxyType({key: check.report for key, check in CHECKS.items()})
EXECUTION_CONTRACTS = MappingProxyType({key: spec.execution for key, spec in REGISTRY.items()})
ARTIFACT_SOURCES = MappingProxyType({key: spec.artifact_prefix for key, spec in REGISTRY.items() if spec.artifact_prefix})


def require_bindings(bindings, expected, *, stage):
    """Require exact reviewed identities and callable handlers, never dynamic loading."""
    if set(bindings) != set(expected) or any(not callable(handler) for handler in bindings.values()):
        raise RuntimeError(f"Incomplete reviewed scanner bindings: {stage}")
    return MappingProxyType(dict(bindings))


def scanner_inventory():
    """Read-only capabilities; not an approval or installed-readiness verdict."""
    return {"schema": "sentinel-scanner-registry-v1", "scanners": [
        {"key": spec.key, "label": spec.label, "purpose": spec.purpose,
         "distribution": spec.distribution, "runtime_policy": spec.runtime_policy,
         "target_layout": spec.execution.target_layout, "batch_safe": spec.execution.batch_safe,
         "include_generated": spec.include_generated,
         "valid_exit_codes": sorted(spec.execution.valid_exit), "network_advisories": spec.network_advisories,
         "checks": [key for key, check in CHECKS.items() if check.scanner == spec.key]}
        for spec in SPECS], "checks": [
        {"key": check.key, "scanner": check.scanner, "role": check.role,
         "historical": check.historical, "report": check.report} for check in CHECKS.values()],
        "quick": list(SCAN_MODES["quick"]), "full": list(SCAN_MODES["full"]),
        "authorization": "separate_approved_manifest_and_runtime_verification_required"}


def label(key: str) -> str:
    """Display supplier, not the hosting platform or a presumed partnership."""
    if key in REGISTRY:
        return REGISTRY[key].label
    if key in HISTORY_CHECKS:
        return REGISTRY[key.removesuffix("-history")].label + " — Git history"
    return key


def numbered(items, *, reserved=()):
    """Stable numbered selections with action/navigation slots reserved."""
    blocked = {str(n) for n in reserved} | {"0"}
    result = {}
    number = 1
    for item in items:
        while str(number) in blocked:
            number += 1
        result[str(number)] = item
        number += 1
    return result
