"""File purpose: Trusted scanner catalogue and provider attribution.
Version/date: SENT-STD.2.1 / 2026-12-12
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
class ScannerSpec:
    key: str
    name: str
    provider: str
    intelligence: str
    purpose: str
    release_channel: str
    release_url: str
    distribution: str
    history: bool = False
    runtime_policy: str = "native"

    @property
    def label(self) -> str:
        return f"{self.name} ({self.provider})"


SPECS = (
    ScannerSpec("semgrep", "Semgrep", "Semgrep, Inc.", "Configured local security rules", "Source-code security", "PyPI", "https://pypi.org/pypi/semgrep/json", "pypi-locked", runtime_policy="approved-python-lock"),
    ScannerSpec("gitleaks", "Gitleaks", "Gitleaks project", "Built-in and configured secret-detection patterns", "Working-tree secrets", "GitHub", "https://api.github.com/repos/gitleaks/gitleaks/releases/latest", "release-archive", history=True),
    ScannerSpec("osv", "OSV-Scanner", "Google / OSV.dev", "Open Source Vulnerabilities (OSV) database and upstream advisories", "Dependency vulnerabilities", "GitHub", "https://api.github.com/repos/google/osv-scanner/releases/latest", "release-archive"),
    ScannerSpec("zizmor", "Zizmor", "zizmor project", "Built-in CI/CD audit rules", "GitHub Actions security", "GitHub", "https://api.github.com/repos/zizmorcore/zizmor/releases/latest", "release-archive"),
)
REGISTRY = MappingProxyType({spec.key: spec for spec in SPECS})
if len(REGISTRY) != len(SPECS):
    raise RuntimeError("Duplicate scanner identity")
SCANNERS = tuple(REGISTRY)
NATIVE_SCANNERS = tuple(spec.key for spec in SPECS if spec.distribution == "release-archive")
HISTORY_CHECKS = tuple(f"{spec.key}-history" for spec in SPECS if spec.history)
SINGLE_CHECKS = (*SCANNERS, *HISTORY_CHECKS)
RELEASE_SOURCES = MappingProxyType({spec.key: (spec.release_channel, spec.release_url) for spec in SPECS})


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
