"""Purpose: Fail-closed, repository-relative scan-profile configuration for Sentinel.
Version/date: v1.0.1 / 2026-11-14
Company: Blacksmith Labs
Owner: Habip.D

Profiles are explicit selections only; None retains the SEC-3.x legacy scan scope.
No path can escape the repository, and scanner-specific scope limitations
remain visible in the caller's output.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

SCHEMA = "sentinel-scan-targets-v1"
IDENTIFIER = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
SCANNERS = ("semgrep", "gitleaks", "osv", "zizmor")
OSV_LOCKS = {"requirements.lock", "requirements.txt", "package-lock.json", "poetry.lock", "uv.lock", "Pipfile.lock", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "go.mod", "go.sum", "Cargo.lock", "Gemfile.lock", "composer.lock", "packages.lock.json", "pubspec.lock"}
ZIZMOR_PATHS = {".github/workflows"}


class TargetConfigurationError(ValueError):
    """A selected profile must not be used until its paths have been verified."""


def _checked_relative(value: str, root: Path, *, kind: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 160 or "\\" in value or "\x00" in value:
        raise TargetConfigurationError(f"Invalid {kind} target")
    path = Path(value)
    if any(ord(character) < 32 for character in value) or value.startswith("-") or path.as_posix() != value:
        raise TargetConfigurationError(f"Noncanonical {kind} target: {value}")
    if path.is_absolute() or any(p in {"..", ""} for p in path.parts) or value.startswith(("~/", "//")):
        raise TargetConfigurationError(f"Unapproved {kind} target: {value}")
    # Allow '.' exclusively for repository-wide Gitleaks directory scanning.
    if value == "." and kind != "gitleaks":
        raise TargetConfigurationError("Repository-wide '.' is only supported by Gitleaks; list explicit Semgrep roots")
    if value != "." and (path.parts[0] in {".git", "security"} and (value.startswith("security/reports") or value.startswith("security/.tools") or path.parts[0] == ".git")):
        raise TargetConfigurationError("Scanner outputs, tool installations and Git internals cannot be selected")
    # Canonicalize only the trusted repository root: on macOS /var resolves
    # to /private/var. All profile-relative child symlinks remain disallowed.
    real_root = root.resolve(strict=True)
    candidate = real_root / value
    resolved = candidate.resolve(strict=False)
    if resolved != real_root and not resolved.is_relative_to(real_root):
        raise TargetConfigurationError(f"Target escapes repository: {value}")
    if not candidate.exists():
        raise TargetConfigurationError(f"Selected {kind} target is missing: {value}")
    if candidate.is_symlink():
        raise TargetConfigurationError(f"Symlink targets are not permitted: {value}")
    if kind == "osv" and (candidate.name not in OSV_LOCKS or not candidate.is_file()):
        raise TargetConfigurationError("OSV requires a supported dependency manifest or lockfile")
    if kind == "zizmor" and (value not in ZIZMOR_PATHS or not candidate.is_dir()):
        raise TargetConfigurationError("Zizmor currently supports only .github/workflows")
    if kind in {"semgrep", "gitleaks", "zizmor"} and not candidate.is_dir():
        raise TargetConfigurationError(f"{kind} target must be a directory: {value}")
    return value


def load_profiles(root: Path, path: Path | None = None) -> dict[str, dict]:
    """Read an operator-reviewed, bounded JSON file. Never create or modify it."""
    path = path or (root / "security" / "configs" / "scan-targets.json")
    if not path.exists() and not path.is_symlink():
        return {}
    if (path.is_symlink() or path.parent.is_symlink() or not path.resolve(strict=False).is_relative_to(root.resolve())
            or not path.is_file() or path.stat().st_size > 32 * 1024):
        raise TargetConfigurationError("Missing or unsafe security/configs/scan-targets.json")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise TargetConfigurationError("Unable to read scan-profile configuration") from exc
    if (not isinstance(document, dict) or set(document) != {"schema", "metadata", "profiles"}
            or document.get("schema") != SCHEMA
            or not isinstance(document.get("metadata"), dict)
            or document["metadata"].get("company") != "Blacksmith Labs"
            or document["metadata"].get("owner") != "Habip.D"
            or not isinstance(document.get("profiles"), dict)
            or not 1 <= len(document["profiles"]) <= 16):
        raise TargetConfigurationError("Invalid scan-profile schema or profile count")
    selected: dict[str, dict] = {}
    for name, entry in document["profiles"].items():
        if not isinstance(name, str) or not IDENTIFIER.fullmatch(name) or name == "default":
            raise TargetConfigurationError("Invalid or reserved scan-profile name")
        if (not isinstance(entry, dict) or set(entry) != {"description", "targets"}
                or not isinstance(entry["description"], str) or not 1 <= len(entry["description"]) <= 180
                or not isinstance(entry["targets"], dict) or set(entry["targets"]) != set(SCANNERS)):
            raise TargetConfigurationError(f"Invalid profile definition: {name}")
        targets: dict[str, tuple[str, ...]] = {}
        for scanner, values in entry["targets"].items():
            if not isinstance(values, list) or not 1 <= len(values) <= 12 or len(set(map(str, values))) != len(values):
                raise TargetConfigurationError(f"Invalid or empty {scanner} targets in {name}")
            targets[scanner] = tuple(_checked_relative(value, root, kind=scanner) for value in values)
        if len(targets["gitleaks"]) != 1:
            raise TargetConfigurationError("Gitleaks directory scans currently require one enclosing root")
        selected[name] = {"description": entry["description"], "targets": targets}
    return selected


def resolve_profile(root: Path, name: str) -> dict:
    if not IDENTIFIER.fullmatch(name or "") or name == "default":
        raise TargetConfigurationError("Invalid scan profile name")
    profiles = load_profiles(root)
    if name not in profiles:
        raise TargetConfigurationError(f"Unknown scan profile: {name}")
    return profiles[name]


def report_directory(root: Path, name: str | None = None) -> Path:
    if name is None:
        return root / "security" / "reports"
    resolve_profile(root, name)
    directory = root / "security" / "reports" / "profiles" / name
    parent = root / "security" / "reports" / "profiles"
    for path in (directory, parent, root / "security" / "reports"):
        if path.is_symlink():
            raise TargetConfigurationError("Refusing symlinked profile report directory")
    return directory
