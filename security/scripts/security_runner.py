"""File purpose: Operator-invoked SEC-3.1 scanner orchestration with fail-closed pins.
Version/date: SENT-STD.2.1 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

How to use this script:
  From the repository root, run the documented Makefile security targets.
  This script never installs tools or starts application services.
"""

from __future__ import annotations

import argparse
import errno
import uuid
import hashlib
import importlib.util
import json
import os
import platform
import re
import resource
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SECURITY = ROOT / "security"
REPORTS = SECURITY / "reports"
SCOPE = None
PROJECT_REPORT_BASE = None
PROJECT_PROFILE = None
CHECK_STATUS_NAME = "check-status.json"
MANIFEST = SECURITY / "configs" / "tools.json"
HEX_SHA256 = re.compile(r"^[0-9a-f]{64}$")
VERSION = re.compile(r"^[0-9][A-Za-z0-9._+-]*$")
SCOPES = {
    "semgrep": ("backend/app", "frontend/src", "security/configs/semgrep"),
    "gitleaks": (".",),
    "osv": ("backend/requirements.lock", "frontend/package-lock.json"),
    "zizmor": (".github/workflows",),
}
SCANNERS = ("semgrep", "gitleaks", "osv", "zizmor")
MODES = {"quick": SCANNERS, "full": (*SCANNERS, "gitleaks-history"), "semgrep": ("semgrep",), "gitleaks": ("gitleaks",), "gitleaks-history": ("gitleaks-history",), "osv": ("osv",), "zizmor": ("zizmor",), "secrets": ("gitleaks",)}
MAX_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_SEMGREP_WARNINGS = 256
PARTIAL_STATES = frozenset({"completed_partial", "completed_partial_with_findings"})
USABLE_STATES = frozenset({"completed", "completed_with_findings", *PARTIAL_STATES})
SENSITIVE_ENV = re.compile(r"(?i)(?:SECRET|TOKEN|PASSWORD|API_KEY|DATABASE_URL|CREDENTIAL|PRIVATE_KEY)")
# Gitleaks 8.30.0: --max-target-megabytes=10 skips files larger than
# 10,000,000 bytes. These files must not invalidate the fingerprint, but
# their path and skipped status must remain part of the inventory.
GITLEAKS_MAX_TARGET_BYTES = 10 * 1_000_000
GITLEAKS_MAX_INVENTORY_ENTRIES = 250_000
FINGERPRINT_FAILURE_CODES = frozenset({
    "input_inventory_unavailable", "input_inventory_too_large",
    "input_mutated_during_hash", "inputs_changed_during_scan",
    "scanner_outputs_not_excluded", "input_permission_denied",
    "input_disappeared_during_hash", "input_unsupported_type",
})


class NotApplicable(ValueError):
    pass


class ConfigurationError(ValueError):
    """An unsafe or incomplete local scanner configuration."""


class SemgrepAnalysisError(ValueError):
    """A Semgrep analysis error that cannot be safely treated as partial coverage."""


def configure_project(target: Path, profile: str | None = None) -> None:
    """Bind a validated project without changing trusted installation paths."""
    global SCOPE, REPORTS, PROJECT_REPORT_BASE, PROJECT_PROFILE
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from sentinel.config import Paths
    if str(SECURITY / "scripts") not in sys.path:
        sys.path.insert(0, str(SECURITY / "scripts"))
    from standalone_scope import Scope
    paths = Paths(ROOT).with_project(target, base=ROOT)
    PROJECT_REPORT_BASE = paths.project_report_root
    PROJECT_PROFILE = profile
    REPORTS = paths.profile_reports(profile)
    for p in (PROJECT_REPORT_BASE.parent, PROJECT_REPORT_BASE, REPORTS.parent, REPORTS):
        if p.is_symlink():
            raise ConfigurationError("Refusing symlinked project report directory")
    SCOPE = Scope(paths.scan_root, ROOT, REPORTS)
    if profile:
        SCOPE.profile = _profile_module().resolve_profile(paths.scan_root, profile)["targets"]


def _scan_root() -> Path:
    return SCOPE.root if SCOPE is not None else ROOT


def _standalone_configs(name: str) -> list[Path]:
    if name == "semgrep": return [SECURITY / "configs/semgrep/sentinel.yml"]
    if name.startswith("gitleaks"): return [SECURITY / "configs/gitleaks/gitleaks.toml", SECURITY / "configs/gitleaks/baseline.json"]
    if name == "offline-ai": return [SECURITY / "ai/offline_cases.py", SECURITY / "ai/test_cases/generic_threats.json"]
    return []


def _profile_module():
    """Load shared target-policy validation without changing runner import paths."""
    spec = importlib.util.spec_from_file_location("sentinel_scan_targets", ROOT / "sentinel" / "targets.py")
    if spec is None or spec.loader is None:
        raise ConfigurationError("Sentinel scan-target validator is missing")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def profile_report_directory(profile: str | None = None) -> Path:
    # The legacy report directory is intentionally configurable by the caller
    # (notably isolated SEC-3.x test repositories). Resolve only explicit
    # SCAN-1.0 profiles from the trusted repository configuration.
    if SCOPE is not None or profile is None:
        return REPORTS
    return _profile_module().report_directory(ROOT, profile)


def profile_targets(profile: str | None, scanner: str) -> tuple[str, ...] | None:
    if profile is None:
        return None
    return _profile_module().resolve_profile(_scan_root(), profile)["targets"][scanner]


def _profile_digest(profile: str | None) -> bytes:
    if profile is None:
        return b""
    config = SECURITY / "configs" / "scan-targets.json"
    return hashlib.sha256(config.read_bytes()).digest() + profile.encode("ascii")


def _within_root(relative: str) -> Path:
    # macOS /var is an alias of /private/var. A scanner fixture or a checkout
    # accessed through an alias must be compared with a canonical root, not
    # with the unresolved path as spelled by the caller. This does NOT permit
    # an actual nested symlink to escape the physical repository boundary.
    root = ROOT.resolve(strict=True)
    candidate = (ROOT / relative).resolve(strict=False)
    if not candidate.is_relative_to(root):
        raise ConfigurationError(f"Scan path escapes repository: {relative}")
    if not candidate.exists():
        raise ConfigurationError(f"Scan path is missing: {relative}")
    return candidate


def load_manifest(path: Path = MANIFEST) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != "SEC-3.0-tool-manifest-v1":
        raise ConfigurationError("Unsupported tool manifest schema")
    return data


def _semgrep_lock_helper():
    """Use the repository-local strict lock validator, including when imported by Sentinel."""
    helper = SECURITY / "scripts" / "semgrep_lock.py"
    spec = importlib.util.spec_from_file_location("sec322_semgrep_lock", helper)
    if spec is None or spec.loader is None:
        raise ConfigurationError("Semgrep: SEC-3.2.2 dependency-lock validator is missing")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
        module.ROOT = ROOT
        module.LOCK_DIR = SECURITY / "configs" / "semgrep"
        return module
    except (OSError, ValueError, KeyError) as exc:
        raise ConfigurationError(f"Semgrep lock helper unavailable: {exc}") from exc


def validate_semgrep_dependency_lock(item: dict) -> str:
    """Validate the authenticated lock for its approved Python, not app Python."""
    try:
        module = _semgrep_lock_helper()
        runtime = module.runtime_version(item)
        _, digest = module.validate_lock(ROOT / item["requirements_ci"], item, item, python_version=runtime)
        return digest
    except (OSError, ValueError, KeyError) as exc:
        raise ConfigurationError(f"Semgrep: reviewed platform/Python dependency lock is invalid: {exc}") from exc


def semgrep_runtime(item: dict, *, initial: bool = False) -> tuple[str, str]:
    """Read-only compatibility check, no scanner installation or network."""
    helper = _semgrep_lock_helper()
    version = helper.runtime_version(item, initial=initial)
    return version, helper.resolve_runtime(version)



def verified_tool(manifest: dict, name: str) -> dict:
    item = manifest.get("tools", {}).get(name)
    if not isinstance(item, dict):
        raise ConfigurationError(f"Missing scanner definition: {name}")
    item = _platform_item(item)
    version, digest, binary_digest = item.get("version"), item.get("artifact_sha256"), item.get("binary_sha256")
    distribution = item.get("distribution")
    if item.get("verification_state", manifest.get("verification_state")) != "verified" or not isinstance(version, str) or not VERSION.fullmatch(version) or not isinstance(digest, str) or not HEX_SHA256.fullmatch(digest) or distribution not in {"pypi-locked", "release-archive"} or binary_digest is not None and (not isinstance(binary_digest, str) or not HEX_SHA256.fullmatch(binary_digest)):
        raise ConfigurationError(f"{name}: immutable version and distribution integrity are not verified")
    if distribution == "pypi-locked":
        lock = item.get("requirements_ci")
        if (not isinstance(lock, str) or not lock.startswith("security/configs/semgrep/")
                or not lock.endswith(".txt") or not (ROOT / lock).resolve().is_relative_to((SECURITY / "configs" / "semgrep").resolve())):
            raise ConfigurationError(f"{name}: approved local hash-lock path is missing")
        reviewed_digest = validate_semgrep_dependency_lock(item)
        if reviewed_digest != digest:
            raise ConfigurationError(f"{name}: reviewed dependency lock digest mismatches manifest")
    if distribution == "release-archive" and binary_digest is None and not (item.get("artifact_url") or "").endswith((".tar.gz", ".zip")):
        raise ConfigurationError(f"{name}: an approved archive is required when the executable digest is receipt-bound")
    binary = item.get("binary")
    if not isinstance(binary, str) or Path(binary).name != binary or not binary:
        raise ConfigurationError(f"{name}: invalid binary name")
    timeout = item.get("timeout_seconds")
    if type(timeout) is not int or not 1 <= timeout <= 600:
        raise ConfigurationError(f"{name}: timeout must be 1–600 seconds")
    history_timeout = item.get("history_timeout_seconds", timeout)
    if type(history_timeout) is not int or not 1 <= history_timeout <= 600:
        raise ConfigurationError(f"{name}: history timeout must be 1–600 seconds")
    if not isinstance(item.get("version_argument"), str) or not item["version_argument"].startswith("-") and item["version_argument"] != "version":
        raise ConfigurationError(f"{name}: invalid version argument")
    return item


def _platform_item(item: dict) -> dict:
    if "platforms" not in item:
        return item
    if not isinstance(item["platforms"], dict):
        raise ConfigurationError("Scanner platform manifest must be an object")
    machine = platform.machine().lower()
    architecture = "arm64" if machine in {"arm64", "aarch64"} else "amd64" if machine in {"x86_64", "amd64"} else machine
    system = platform.system().lower()
    selected = item["platforms"].get(f"{system}-{architecture}")
    if not isinstance(selected, dict):
        raise ConfigurationError(f"No approved scanner artifact for {system}-{architecture}")
    return {**item, **selected}


# Semgrep's native CLI can format version output (e.g. Cmdliner SGR colors).
# Never match a requested version mentioned only in an update warning or as a
# substring of a different version. These helpers serve bootstrap and preflight.
_SEMGREP_VERSION_LINE = re.compile(
    r"(?:(?:osemgrep|semgrep)(?:[ \t]+cli)?(?:[ \t]+version)?"
    r"(?:[ \t]*:[ \t]*|[ \t]+))?v?([0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}"
    r"[A-Za-z0-9._+~-]{0,40})", re.IGNORECASE)
_SEMGREP_STABLE_VERSION = re.compile(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}")
_SEMGREP_SGR = re.compile(r"\x1b\[[0-9;:]{0,64}m")


def semgrep_version_evidence(stdout: str, stderr: str) -> dict[str, str]:
    """Return bounded, non-secret evidence of the CLI's actual version.

    Strip only ANSI SGR formatting; do not strip arbitrary control sequences.
    Accept complete version lines, not version mentions in arbitrary prose.
    Conflicting versions, empty output and unknown formats remain unverified.
    """
    if len(stdout) + len(stderr) > 65536:
        return {"status": "oversized_output"}
    candidates = set()
    for stream in (stdout, stderr):
        for line in stream.splitlines():
            match = _SEMGREP_VERSION_LINE.fullmatch(_SEMGREP_SGR.sub("", line).strip(" \t\r"))
            if match:
                candidates.add(match.group(1))
    if not candidates:
        return {"status": "unrecognized_output" if stdout.strip() or stderr.strip() else "empty_output"}
    if len(candidates) != 1:
        return {"status": "ambiguous_output"}
    observed = candidates.pop()
    if not _SEMGREP_STABLE_VERSION.fullmatch(observed):
        # Do not echo arbitrary suffixes from subprocess output.
        return {"status": "nonstable_version"}
    return {"status": "recognized", "reported_version": observed}


def _version_matches(name: str, expected: str, result: subprocess.CompletedProcess) -> bool:
    if result.returncode != 0:
        return False
    if name == "semgrep":
        return semgrep_version_evidence(result.stdout, result.stderr).get("reported_version") == expected
    # Preserve the existing native-scanner format checks.
    return bool(re.search(r"(?<![0-9A-Za-z])" + re.escape(expected) + r"(?![0-9A-Za-z])",
                          result.stdout + result.stderr))


def semgrep_runtime_env(binary: str | Path, environment: dict[str, str] | None = None) -> dict[str, str]:
    """Prefer the managed environment for Semgrep's child processes too.

    The upstream wrapper can dispatch to pysemgrep; prepend its own scripts
    directory instead of relying on the caller's activated environment. Disable
    color formatting for captured output without changing the approved version.
    """
    result = dict(_scanner_env() if environment is None else environment)
    for key in ("FORCE_COLOR", "SEMGREP_FORCE_COLOR", "CLICOLOR_FORCE", "CLICOLOR"):
        result.pop(key, None)
    result.update(NO_COLOR="1", TERM="dumb")
    result["PATH"] = str(Path(binary).parent) + os.pathsep + (result.get("PATH") or os.defpath)
    return result


def tool_readiness(manifest: dict, name: str, *, probe: bool = False) -> dict:
    """Distinguish presence, version, provenance and readiness.

    The default is read-only; probe=True invokes only the binary's version flag.
    """
    item = _platform_item(manifest.get("tools", {}).get(name, {}))
    binary = _scanner_binary(name, item)
    pinned = isinstance(item.get("version"), str) and bool(VERSION.fullmatch(item["version"]))
    digest = item.get("artifact_sha256")
    binary_digest = item.get("binary_sha256")
    integrity_pin = item.get("verification_state", manifest.get("verification_state")) == "verified" and isinstance(digest, str) and bool(HEX_SHA256.fullmatch(digest)) and (item.get("distribution") == "pypi-locked" or isinstance(binary_digest, str) and bool(HEX_SHA256.fullmatch(binary_digest)) or item.get("distribution") == "release-archive" and binary_digest is None and isinstance(item.get("artifact_url"), str) and item["artifact_url"].endswith((".tar.gz", ".zip")))
    version_matched = False
    integrity_verified = False
    if probe and binary and pinned and integrity_pin:
        try:
            integrity_verified = _verified_semgrep_install(Path(binary), item) if item.get("distribution") == "pypi-locked" else _verified_native_install(Path(binary), item)
            # Never execute a scanner, even for its version, before integrity verification.
            if integrity_verified:
                if name == "semgrep":
                    verified_tool(manifest, name)
                environment = semgrep_runtime_env(binary) if name == "semgrep" else _scanner_env()
                check = subprocess.run([binary, item["version_argument"]], cwd=ROOT, capture_output=True, text=True, timeout=10, check=False, env=environment)
                version_matched = _version_matches(name, item["version"], check)
        except (OSError, subprocess.TimeoutExpired, KeyError, ConfigurationError):
            if name == "semgrep":
                integrity_verified = False
    return {"installed": bool(binary), "version_pinned": pinned, "version_matched": version_matched, "integrity_pin_verified": integrity_pin, "integrity_verified": integrity_verified, "execution_ready": bool(version_matched and integrity_verified)}


def _sha256(path: Path) -> str:
    with path.open("rb") as stream:
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _semgrep_install_root() -> Path:
    """Use the same managed local/CI installation root as scanner_bootstrap.

    Retain the historical function name for existing callers.
    """
    if "RUNNER_TEMP" in os.environ:
        return Path(os.environ["RUNNER_TEMP"]).resolve() / "sec31-tools"
    return SECURITY / ".tools"


def _scanner_binary(name: str, config: dict) -> str | None:
    """Prefer the managed installation shared by Sentinel and direct runner calls.

    Semgrep has no PATH fallback. Native scanners retain their existing PATH
    fallback only when no managed entry exists; all candidates must still pass
    the existing digest/receipt and version checks before execution.
    """
    if name == "semgrep" and config.get("distribution") == "pypi-locked":
        binary = _semgrep_install_root() / "semgrep-venv" / "bin" / "semgrep"
        return str(binary) if binary.is_file() and os.access(binary, os.X_OK) else None
    executable = config.get("binary")
    if not isinstance(executable, str) or not executable or Path(executable).name != executable or executable in {".", ".."}:
        return None
    if name in {"gitleaks", "osv", "zizmor"}:
        binary = _semgrep_install_root() / "bin" / executable
        if binary.exists() or binary.is_symlink():
            # Native bootstrap installs a regular executable. A damaged managed
            # entry must not silently switch to a different PATH installation.
            return str(binary) if not binary.is_symlink() and binary.is_file() and os.access(binary, os.X_OK) else None
    return shutil.which(executable)


def _verified_semgrep_install(binary: Path, config: dict) -> bool:
    """Require the existing hash-locked installer receipt in the managed root.

    Never infer the receipt location from an arbitrary PATH entry, accept a
    separate validation lab, or issue/refresh a receipt in the scan runner.
    """
    try:
        destination = _semgrep_install_root()
        venv = destination / "semgrep-venv"
        expected = venv / "bin" / "semgrep"
        receipt_path = destination / "semgrep-receipt.json"
        if (venv.is_symlink() or expected.is_symlink() or receipt_path.is_symlink()
                or not expected.is_file() or not os.access(expected, os.X_OK)
                or not receipt_path.is_file()):
            return False
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        return (binary.resolve(strict=True) == expected.resolve(strict=True)
                and receipt == {"version": config["version"], "lock_sha256": config["artifact_sha256"]}
                and _sha256(ROOT / config["requirements_ci"]) == config["artifact_sha256"])
    except (OSError, ValueError, KeyError):
        return False


def _verified_native_install(binary: Path, config: dict) -> bool:
    """Bind an extracted executable to a publisher-digest-checked archive."""
    if config.get("binary_sha256") is not None:
        return _sha256(binary) == config["binary_sha256"]
    try:
        receipt = json.loads((binary.parent.parent / f"{binary.name}-receipt.json").read_text(encoding="utf-8"))
        return binary.resolve() == (binary.parent.parent / "bin" / config["binary"]).resolve() and receipt == {
            "version": config["version"],
            "artifact_sha256": config["artifact_sha256"],
            "artifact_url": config["artifact_url"],
            "binary_sha256": _sha256(binary),
        }
    except (OSError, ValueError, KeyError):
        return False



def _hash_file(digest: "hashlib._Hash", path: Path, *, gitleaks: bool = False) -> None:
    """Hash input bytes, or a skip marker for files the scanner cannot read.

    Gitleaks dir has symlink traversal disabled by default, and its configured
    10-MB limit skips oversized files. We must not follow symlinks or reject
    files that Gitleaks itself skips. Non-Gitleaks callers retain their
    original conservative content-hashing behavior.
    """
    if path.is_symlink():
        if gitleaks:
            digest.update(b"gitleaks-skipped-symlink\0")
            digest.update(os.fsencode(os.readlink(path)))
            return
        target = path.resolve()
        if not target.is_relative_to(ROOT.resolve(strict=True)) or not target.is_file():
            raise ValueError("Scanned input symlink has an unverified target")
        digest.update(b"symlink:")
        digest.update(os.readlink(path).encode("utf-8", "surrogateescape"))
        path = target
    before = path.stat()
    if not stat.S_ISREG(before.st_mode):
        raise ValueError("Unsupported scanned input type")
    if gitleaks and before.st_size > GITLEAKS_MAX_TARGET_BYTES:
        digest.update(b"gitleaks-skipped-oversize\0")
        return
    if not gitleaks and before.st_size > 10 * 1024 * 1024:
        raise ValueError("Scanned input exceeds fingerprint limit")
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(256 * 1024), b""):
            digest.update(chunk)
    after = path.stat()
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns
    ):
        raise ValueError("Scanned input changed while fingerprinting")


# Known directory-prefix path expressions from reviewed Gitleaks 8.30.0
# repository configuration. We only prune using these exact, globally
# allowlisted patterns; arbitrary regexes may match selected filenames but
# cannot be assumed to exclude all descendants of a directory.
_GITLEAKS_DIRECTORY_PREFIX_RULES = frozenset({
    r"(^|/)\.git/",
    r"(^|/)\.venv[^/]*/",
    r"(^|/)node_modules/",
    r"(^|/)(dist|build|coverage)/",
    r"^security/(reports|\.tools)/",
    r"(^|/)security/reports/",
    r"^security/reports/",
})


def _gitleaks_global_path_allowlists() -> tuple[str, ...]:
    """Return only unconditional global OR path exclusions, not rule-local ones."""
    config = SECURITY / "configs" / "gitleaks" / "gitleaks.toml"
    data = tomllib.loads(config.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Invalid Gitleaks configuration")
    patterns: list[str] = []
    for entry in data.get("allowlists", []):
        if not isinstance(entry, dict) or entry.get("targetRules"):
            continue
        if str(entry.get("condition", "OR")).upper() not in {"OR", "||"}:
            continue
        for pattern in entry.get("paths", []):
            if isinstance(pattern, str):
                re.compile(pattern)  # invalid patterns must fail closed
                patterns.append(pattern)
    return tuple(patterns)


def _gitleaks_reports_excluded() -> bool:
    """Require a reviewed global prefix exclusion for mutable report outputs."""
    patterns = set(_gitleaks_global_path_allowlists())
    return bool(patterns & {
        r"^security/(reports|\.tools)/",
        r"(^|/)security/reports/",
        r"^security/reports/",
    })


def _gitleaks_directory_inputs(*, profile: str | None = None) -> list[Path]:
    """Inventory eligible filesystem files in the actual Gitleaks dir scan.

    Explicit globally allowlisted paths cannot produce findings. Prune only
    reviewed directory-prefix regexes that are present in the active config.
    Do not use gitignore: ignored files, including backend/.env, remain in scope.
    Nonregular files, denied permissions and races still fail closed.
    """
    patterns = _gitleaks_global_path_allowlists()
    prefix_exclusions = [re.compile(p) for p in patterns if p in _GITLEAKS_DIRECTORY_PREFIX_RULES]
    # A global allowlist path pattern excludes that exact file from findings;
    # source bytes of excluded files cannot affect the retained result.
    all_exclusions = [re.compile(p) for p in patterns]

    scan_roots = profile_targets(profile, "gitleaks")
    conservative_inventory = bool(scan_roots and scan_roots[0] != ".")

    def excluded(path: Path, *, directory: bool = False) -> bool:
        # Scoped Gitleaks may report paths relative to its selected root. Never
        # prune a potentially scanned input using repository-anchored regexes.
        # Overcounting inputs can mark an old report stale but cannot certify
        # unscanned changes as current.
        if conservative_inventory:
            return False
        relative = path.relative_to(ROOT).as_posix()
        if directory:
            return any(p.search(relative + "/") for p in prefix_exclusions)
        return any(p.search(relative) for p in all_exclusions)

    files: list[Path] = []

    def on_error(exc: OSError) -> None:
        raise exc

    paths = scan_roots
    scan_root = ROOT / paths[0] if paths else ROOT
    for directory, children, names in os.walk(scan_root, topdown=True, followlinks=False, onerror=on_error):
        parent = Path(directory)
        children.sort()
        names.sort()
        retained_children: list[str] = []
        for child in children:
            candidate = parent / child
            if excluded(candidate, directory=True):
                continue
            if candidate.is_symlink():
                if not excluded(candidate):
                    files.append(candidate)
            else:
                retained_children.append(child)
        children[:] = retained_children
        for name in names:
            candidate = parent / name
            if not excluded(candidate):
                files.append(candidate)
        if len(files) > GITLEAKS_MAX_INVENTORY_ENTRIES:
            raise ValueError("Too many scanned input files")
    return files


def _fingerprint_with_reason(name: str, *, comprehensive: bool = False, profile: str | None = None) -> tuple[str | None, str | None]:
    """Return a content digest and a fixed, secret-safe failure classification."""
    try:
        if SCOPE is not None:
            return SCOPE.fingerprint(name, _standalone_configs(name)), None
        if name == "gitleaks-history":
            head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True,
                                  text=True, timeout=5, check=False)
            if head.returncode != 0 or not re.fullmatch(r"[0-9a-f]{40,64}", head.stdout.strip()):
                return None, "input_inventory_unavailable"
            files = [SECURITY / "configs" / "gitleaks" / "gitleaks.toml",
                     SECURITY / "configs" / "gitleaks" / "baseline.json"]
            digest = hashlib.sha256(("history:" + head.stdout.strip()).encode() + _profile_digest(profile))
        elif name == "gitleaks":
            if not _gitleaks_reports_excluded():
                return None, "scanner_outputs_not_excluded"
            files = _gitleaks_directory_inputs(profile=profile)
            # Domain separation from legacy Git-index fingerprints.
            digest = hashlib.sha256(b"gitleaks-dir-tree-v2\0" + _profile_digest(profile))
            # The scan uses this configuration and baseline for finding rules.
            files.extend((SECURITY / "configs" / "gitleaks" / "gitleaks.toml",
                          SECURITY / "configs" / "gitleaks" / "baseline.json"))
        else:
            if profile and name in SCANNERS:
                roots = profile_targets(profile, name)
                dirs = tuple(ROOT / path for path in roots)
                if name == "semgrep":
                    dirs += (SECURITY / "configs" / "semgrep",)
            else:
                dirs = {
                    "semgrep": ((ROOT / "backend", ROOT / "frontend" / "src", SECURITY) if comprehensive else
                                (ROOT / "backend" / "app", ROOT / "frontend" / "src", SECURITY / "scripts", SECURITY / "configs" / "semgrep")),
                    "osv": (ROOT / "backend" / "requirements.lock", ROOT / "frontend" / "package-lock.json"),
                    "zizmor": (ROOT / ".github" / "workflows",),
                    "offline-ai": (SECURITY / "ai" / "offline_cases.py", SECURITY / "ai" / "test_cases"),
                }.get(name)
            if dirs is None:
                return None, "input_inventory_unavailable"
            digest = hashlib.sha256(name.encode() + _profile_digest(profile))
            files = []
            for entry in dirs:
                if entry.is_file():
                    files.append(entry)
                elif entry.is_dir():
                    files.extend(x for x in entry.rglob("*") if x.is_file() and "__pycache__" not in x.parts
                                 and (profile is None or (not x.is_relative_to(SECURITY / "reports")
                                 and not x.is_relative_to(SECURITY / ".tools")
                                 and not x.is_relative_to(ROOT / ".git"))))
                else:
                    return None, "input_inventory_unavailable"
        for path in sorted(set(files), key=lambda p: str(p)):
            if not path.is_relative_to(ROOT):
                return None, "input_inventory_unavailable"
            digest.update(os.fsencode(path.relative_to(ROOT)))
            digest.update(b"\0")
            _hash_file(digest, path, gitleaks=name == "gitleaks")
        return digest.hexdigest(), None
    except ValueError as exc:
        if str(exc) == "Too many scanned input files":
            return None, "input_inventory_too_large"
        if str(exc) == "Scanned input changed while fingerprinting":
            return None, "input_mutated_during_hash"
        if str(exc) == "Unsupported scanned input type":
            return None, "input_unsupported_type"
        return None, "input_inventory_unavailable"
    except PermissionError:
        return None, "input_permission_denied"
    except FileNotFoundError:
        return None, "input_disappeared_during_hash"
    except OSError as exc:
        if exc.errno in {errno.EACCES, errno.EPERM}:
            return None, "input_permission_denied"
        if exc.errno in {errno.ENOENT, errno.ENOTDIR}:
            return None, "input_disappeared_during_hash"
        return None, "input_inventory_unavailable"
    except (tomllib.TOMLDecodeError, re.error, subprocess.TimeoutExpired):
        return None, "input_inventory_unavailable"


def input_fingerprint(name: str, *, comprehensive: bool = False, profile: str | None = None) -> str | None:
    """Fingerprint scanned input bytes. None always means *unverified* coverage."""
    return _fingerprint_with_reason(name, comprehensive=comprehensive, profile=profile)[0]


def _write_private_json(path: Path, data: dict) -> None:
    """Atomically update private status; never follow a symlink at the target."""
    if (SCOPE is not None and path.is_relative_to(REPORTS)) or path.is_relative_to(SECURITY / "reports"):
        root = REPORTS if SCOPE is not None else SECURITY / "reports"
        chain = [root]
        current = root
        for component in path.parent.relative_to(root).parts:
            current = current / component
            chain.append(current)
        for directory in chain:
            if directory.is_symlink():
                raise ConfigurationError("Refusing symlinked report directory")
            directory.mkdir(exist_ok=True, mode=0o700, parents=True)
            directory.chmod(0o700)
    if path.parent.is_symlink():
        raise ConfigurationError("Refusing symlinked status directory")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        raise ConfigurationError(f"Refusing symlinked report file: {path.name}")
    fd, temp_name = tempfile.mkstemp(prefix=".sentinel-status-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            os.fchmod(output.fileno(), 0o600)
            json.dump(data, output, indent=2)
            output.write("\n")
        os.replace(temp_name, path)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def _merge_check_status(results: list[dict], *, mode: str, timestamp: str, revision: dict, profile: str | None = None) -> None:
    """Track every selected scanner independently; old results are never a PASS."""
    destination = profile_report_directory(profile) / CHECK_STATUS_NAME
    if destination.exists():
        ledger = json.loads(destination.read_text(encoding="utf-8"))
        if ledger.get("schema") != "SEC-3.2-check-status-v1" or not isinstance(ledger.get("checks"), dict):
            raise ConfigurationError("Existing check-status ledger is malformed; inspect it before retrying")
    else:
        ledger = {"schema": "SEC-3.2-check-status-v1", "checks": {}}
    for row in results:
        name = row["tool"]
        previous = ledger["checks"].get(name, {})
        # A Gitleaks scan captures its input digest before execution and verifies
        # it again afterward. Never replace a missing/mismatched digest with a
        # post-hoc hash that could falsely certify a different source snapshot.
        if row.get("state") in USABLE_STATES:
            # Explicit profiles require pre/post scan attestation for ALL scanners.
            # Rehashing only after a scan could certify an altered target set.
            fingerprint = (row.get("input_fingerprint") if SCOPE is not None or profile or name == "gitleaks" else
                           input_fingerprint(name, comprehensive=(mode == "full" and name == "semgrep"), profile=profile))
        else:
            fingerprint = None
        entry = {**row, "timestamp": timestamp, "mode": mode, "scan_profile": profile,
                 "commit": revision.get("commit"),
                 "working_tree_dirty": revision.get("working_tree_dirty"),
                 "input_fingerprint": fingerprint}
        if row.get("state") in USABLE_STATES and row.get("report"):
            path = ROOT / row["report"]
            if path.is_file():
                entry["report_sha256"] = _sha256(path)
                entry["last_success"] = {key: entry.get(key) for key in
                    ("timestamp", "state", "mode", "scan_profile", "commit", "working_tree_dirty", "input_fingerprint", "report_sha256", "report", "version", "finding_count", "warning_count")}
        elif isinstance(previous, dict) and previous.get("last_success"):
            entry["last_success"] = previous["last_success"]
        ledger["checks"][name] = entry
    ledger["updated_at"] = timestamp
    ledger["scan_profile"] = profile
    _write_private_json(destination, ledger)


def _revision() -> dict:
    try:
        if SCOPE is not None and not SCOPE.git_root():
            return {"commit": None, "working_tree_dirty": None}
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=_scan_root(), capture_output=True, text=True, timeout=5, check=False, env=_scanner_env())
        dirty = subprocess.run(["git", "status", "--porcelain", "--untracked-files=normal"], cwd=_scan_root(), capture_output=True, text=True, timeout=5, check=False, env=_scanner_env())
        if head.returncode == dirty.returncode == 0:
            return {"commit": head.stdout.strip(), "working_tree_dirty": bool(dirty.stdout.strip())}
    except (OSError, subprocess.TimeoutExpired):
        pass
    return {"commit": None, "working_tree_dirty": None}


def _scanner_env() -> dict[str, str]:
    environment = {key: value for key, value in os.environ.items() if not SENSITIVE_ENV.search(key)
                   and key not in {"PYTHONPATH", "PYTHONHOME", "PYTHONUSERBASE", "VIRTUAL_ENV"}
                   and not key.startswith("GIT_")}
    environment.update(SEMGREP_SEND_METRICS="off", SEMGREP_ENABLE_VERSION_CHECK="0", PYTHONNOUSERSITE="1", GIT_OPTIONAL_LOCKS="0")
    return environment


def _limit_scanner_output() -> None:
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_OUTPUT_BYTES, MAX_OUTPUT_BYTES))


def _execute_scanner(command: list[str], stdout_path: Path, stderr_path: Path, timeout: int) -> int:
    with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
        environment = semgrep_runtime_env(command[0]) if Path(command[0]).name == "semgrep" else _scanner_env()
        process = subprocess.Popen(command, cwd=_scan_root(), stdout=stdout, stderr=stderr, env=environment, start_new_session=True, preexec_fn=_limit_scanner_output)
        try:
            return process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=5)
            raise


def _safe_report(name: str, data: object) -> object:
    """Persist only parser-required fields; never retain scanner source snippets or secrets."""
    from security_report import redact

    if name == "gitleaks":
        if not isinstance(data, list):
            raise ValueError("Gitleaks JSON array is missing")
        return [{key: redact(row.get(key, "")) for key in ("RuleID", "File", "StartLine", "Fingerprint")} for row in data if isinstance(row, dict)]
    if name == "semgrep":
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise ValueError("Semgrep results array is missing")
        errors = data.get("errors", [])
        if not isinstance(errors, list):
            raise ValueError("Semgrep errors array has an unexpected structure")
        if len(errors) > MAX_SEMGREP_WARNINGS:
            raise SemgrepAnalysisError("Semgrep warning count exceeds the reviewed limit")
        warnings = []
        for error in errors:
            if not isinstance(error, dict):
                raise SemgrepAnalysisError("Semgrep contains an unrecognized analysis error")
            kind = error.get("type")
            if isinstance(kind, list):
                kind = kind[0] if kind and isinstance(kind[0], str) else None
            if kind != "PartialParsing" or error.get("level") != "warn" or error.get("code") != 3:
                # Fail closed for fatal, unknown, or future Semgrep error types.
                # Never persist the raw error message, which can contain source.
                raise SemgrepAnalysisError("Semgrep contains a non-partial analysis error")
            path = error.get("path")
            spans = error.get("spans", [])
            if not isinstance(path, str) or not path or not isinstance(spans, list):
                raise SemgrepAnalysisError("Semgrep partial-analysis warning metadata is malformed")
            if path.startswith("/") or ".." in Path(path).parts or any(c in path for c in ("\r", "\n", "\0")):
                raise SemgrepAnalysisError("Semgrep partial-analysis warning path is invalid")
            lines = []
            for span in spans[:20]:
                if not isinstance(span, dict) or not isinstance(span.get("start"), dict):
                    raise SemgrepAnalysisError("Semgrep partial-analysis warning span is malformed")
                line = span["start"].get("line")
                if type(line) is int and line > 0:
                    lines.append(line)
            warnings.append({"type": "PartialParsing", "level": "warn", "code": 3,
                             "path": redact(path), "lines": sorted(set(lines))})
        findings = []
        for row in data["results"]:
            if not isinstance(row, dict) or not isinstance(row.get("extra"), dict) or not isinstance(row.get("start"), dict):
                raise ValueError("Semgrep finding has an unexpected structure")
            line = row["start"].get("line")
            if type(line) is not int or line < 1:
                raise ValueError("Semgrep finding location is invalid")
            findings.append({"check_id": redact(row.get("check_id", "")),
                             "path": redact(row.get("path", "")),
                             "start": {"line": line},
                             "extra": {"severity": row["extra"].get("severity"),
                                       "message": "Static-analysis match; inspect rule and source privately"}})
        return {"results": findings, "analysis_warnings": warnings}
    if name == "osv":
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise ValueError("OSV results array is missing")
        if data.get("errors"):
            raise ValueError("OSV reported dependency analysis errors")
        groups = []
        for group in data["results"]:
            if not isinstance(group, dict):
                continue
            packages = []
            for package in group.get("packages", []):
                if not isinstance(package, dict):
                    continue
                vulnerabilities = []
                for vuln in package.get("vulnerabilities", []):
                    if not isinstance(vuln, dict):
                        continue
                    fixed = sorted({redact(event["fixed"]) for affected in vuln.get("affected", []) if isinstance(affected, dict) for range_row in affected.get("ranges", []) if isinstance(range_row, dict) for event in range_row.get("events", []) if isinstance(event, dict) and event.get("fixed")})
                    declared_severity = (vuln.get("database_specific") or {}).get("severity") or vuln.get("severity")
                    vulnerabilities.append({"id": redact(vuln.get("id", "")), "severity": declared_severity if isinstance(declared_severity, str) else "unknown", "fixed_versions": fixed})
                info = package.get("package") or {}
                packages.append({"package": {"name": redact(info.get("name", "")), "version": redact(info.get("version", ""))}, "vulnerabilities": vulnerabilities})
            groups.append({"source": {"path": redact((group.get("source") or {}).get("path", ""))}, "packages": packages})
        return {"results": groups}
    if name == "zizmor":
        rows = data.get("findings") if isinstance(data, dict) else data
        if not isinstance(rows, list):
            raise ValueError("Zizmor findings array is missing")
        result = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            location = next((item for item in row.get("locations", []) if isinstance(item, dict)), {})
            path = (((location.get("symbolic") or {}).get("key") or {}).get("Local") or {}).get("verbatim_path", "")
            point = (((location.get("concrete") or {}).get("location") or {}).get("start_point") or {})
            line = point.get("row") + 1 if isinstance(point.get("row"), int) else ""
            result.append({"ident": redact(row.get("ident", "")), "severity": (row.get("determinations") or {}).get("severity", "unknown"), "confidence": (row.get("determinations") or {}).get("confidence", "unknown"), "path": redact(path), "location": f"{redact(path)}:{line}", "message": redact(row.get("desc", "Workflow finding"))})
        return result
    raise ConfigurationError(f"Unsupported scanner: {name}")


def _verify_scoped_symlinks(paths: tuple[str, ...]) -> None:
    """Reject escaping symlinks before a configurable Semgrep scope is scanned.

    Legacy scope handling is unchanged; GitLeaks already uses no-follow
    directory traversal. Only operator-selected Semgrep directories use this
    more restrictive validation.
    """
    root = ROOT.resolve(strict=True)
    reports = (SECURITY / "reports").resolve(strict=False)
    tools = (SECURITY / ".tools").resolve(strict=False)
    for path in paths:
        selected = ROOT / path
        for folder, dirs, files in os.walk(selected, topdown=True, followlinks=False):
            for name in dirs + files:
                child = Path(folder) / name
                if not child.is_symlink():
                    continue
                target = child.resolve(strict=False)
                if (not target.is_relative_to(root) or target.is_relative_to(reports)
                        or target.is_relative_to(tools)):
                    raise ConfigurationError("Selected Semgrep scope contains a symlink to an unapproved location")


def _scanner_command(name: str, *, historical: bool = False, comprehensive: bool = False, profile: str | None = None) -> tuple[list[str], Path]:
    """Arguments are static; no user input is interpolated into a shell."""
    if SCOPE is not None:
        return _standalone_command(name, historical=historical)
    for scope in (profile_targets(profile, name) or SCOPES[name]):
        _within_root(scope)
    config_paths = {"semgrep": "security/configs/semgrep/sentinel.yml", "gitleaks": "security/configs/gitleaks/gitleaks.toml", "osv": "security/configs/osv/README.md", "zizmor": "security/configs/zizmor/README.md"}
    _within_root(config_paths[name])
    if name == "gitleaks":
        _within_root("security/configs/gitleaks/baseline.json")
    destination = REPORTS / name
    output = destination / ("history.json" if historical else "results.json")
    if name == "semgrep":
        paths = list(profile_targets(profile, name) or (["backend", "frontend/src", "security"] if comprehensive else ["backend/app", "frontend/src", "security/scripts"]))
        if profile:
            _verify_scoped_symlinks(tuple(paths))
        excludes = ["--exclude", "security/reports", "--exclude", "security/.tools"] if profile else []
        return (["semgrep", "scan", "--config", "security/configs/semgrep/sentinel.yml", "--metrics", "off", "--json", "--output", str(output), *excludes, *paths], output)
    if name == "gitleaks":
        mode = "git" if historical else "dir"
        target = "." if historical else (profile_targets(profile, name) or (".",))[0]
        return (["gitleaks", mode, target, "--config", "security/configs/gitleaks/gitleaks.toml", "--baseline-path", "security/configs/gitleaks/baseline.json", "--max-target-megabytes", "10", "--redact=100", "--report-format", "json", "--report-path", str(output)], output)
    if name == "osv":
        paths = profile_targets(profile, name) or ("backend/requirements.lock", "frontend/package-lock.json")
        lock_args = ["--lockfile=" + ("requirements.txt:" + item if item == "backend/requirements.lock" else item) for item in paths]
        return (["osv-scanner", "scan", "source", *lock_args, "--format=json", "--output-file", str(output)], output)
    if name == "zizmor":
        paths = profile_targets(profile, name) or (".github/workflows",)
        return (["zizmor", "--format=json-v1", *paths], output)
    raise ConfigurationError(f"Unsupported scanner: {name}")


def _standalone_command(name: str, *, historical: bool = False) -> tuple[list[str], Path]:
    """Reuse pinned scanner CLI contracts against discovered project inputs."""
    from standalone_scope import SKIP_DIRS
    output = REPORTS / name / ("history.json" if historical else "results.json")
    if historical:
        if not SCOPE.git_root(): raise NotApplicable("Selected directory is not a Git repository root")
        targets = []
    else:
        targets = SCOPE.targets(name)
        if not targets: raise NotApplicable("No supported inputs discovered")
    if name == "semgrep":
        # Restrict source arguments to reviewed files; never hand the scanner the installation.
        targets = [p for p in targets if p.suffix.lower() in {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}]
        if not targets: raise NotApplicable("No source files matching the bundled rule languages")
        return ["semgrep", "scan", "--config", str(_standalone_configs(name)[0]), "--metrics", "off", "--json", "--output", str(output), "--no-git-ignore", *[str(p) for p in targets]], output
    if name == "gitleaks":
        root = SCOPE.root if historical else SCOPE.gitleaks_root()
        return ["gitleaks", "git" if historical else "dir", str(root), "--config", str(_standalone_configs(name)[0]), "--baseline-path", str(_standalone_configs(name)[1]), "--max-target-megabytes", "10", "--redact=100", "--report-format", "json", "--report-path", str(output)], output
    if name == "osv":
        args = ["--lockfile=" + ("requirements.txt:" if p.name == "requirements.lock" else ":" if ":" in str(p) else "") + str(p) for p in targets]
        return ["osv-scanner", "scan", "source", *args, "--format=json", "--output-file", str(output)], output
    if name == "zizmor":
        return ["zizmor", "--format=json-v1", *[str(p) for p in targets]], output
    raise ConfigurationError("Unsupported scanner")


def _prepare_report_directory(name: str, output: Path) -> None:
    try:
        if output.is_symlink() or output.parent.is_symlink():
            raise ConfigurationError("Refusing symlinked scanner output")
        output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        output.parent.chmod(0o700)
    except OSError as exc:
        raise ConfigurationError(f"{name}: cannot prepare report directory {output.parent}: {exc}") from exc


def _run_one(manifest: dict, name: str, *, historical: bool = False, comprehensive: bool = False, profile: str | None = None) -> dict:
    label = f"{name}-history" if historical else name
    if name == "gitleaks" and not historical:
        # Gitleaks scans the source tree, including any Python bytecode cache.
        # Lazy imports in this CLI must not create newly scanned inputs.
        sys.dont_write_bytecode = True
    try:
        if SCOPE is not None:
            # Check applicability and scope before looking up scanner installation.
            _standalone_command(name, historical=historical)
        declared = manifest.get("tools", {}).get(name, {})
        if isinstance(declared, dict) and declared.get("enabled") is False:
            return {"tool": label, "state": "disabled", "exit_code": None, "report": None}
        config = verified_tool(manifest, name)
        if config.get("enabled") is False:
            return {"tool": label, "state": "disabled", "exit_code": None, "report": None}
        binary = _scanner_binary(name, config)
        if binary is None:
            if name == "semgrep":
                raise ConfigurationError("semgrep: managed executable missing; inspect the approved lock and install through Sentinel")
            raise ConfigurationError(f"{name}: binary is missing; restore the approved scanner through Sentinel")
        if config.get("distribution") == "pypi-locked":
            if not _verified_semgrep_install(Path(binary), config):
                raise ConfigurationError(f"{name}: approved hash-locked installation receipt is missing or stale in the managed installation; inspect the approved lock and restore via Sentinel bootstrap")
        elif not _verified_native_install(Path(binary), config):
            raise ConfigurationError(f"{name}: installed executable digest or verified-archive receipt does not match approved pin")
        environment = semgrep_runtime_env(binary) if name == "semgrep" else _scanner_env()
        version_check = subprocess.run([binary, config["version_argument"]], cwd=ROOT, capture_output=True, text=True, timeout=10, check=False, env=environment)
        if not _version_matches(name, config["version"], version_check):
            raise ConfigurationError(f"{name}: installed binary does not report the verified version")
        command, output = _scanner_command(name, historical=historical, comprehensive=comprehensive, profile=profile)
        _prepare_report_directory(name, output)
        command[0] = binary
        attest = SCOPE is not None or bool(profile) or (name == "gitleaks" and not historical)
        before_fingerprint, fingerprint_issue = (
            _fingerprint_with_reason(label, profile=profile, comprehensive=comprehensive) if attest else (None, None)
        )
        # Scanner output is first written to a private temporary file. Only a
        # minimal, redacted representation is retained under security/reports.
        with tempfile.TemporaryDirectory(prefix="sec31-") as temporary:
            raw = Path(temporary) / "scanner.json"
            stdout_path = Path(temporary) / "stdout.txt"
            stderr_path = Path(temporary) / "stderr.txt"
            if SCOPE is not None and name == "gitleaks":
                # Match either a relative or absolute report path for the installation subtree.
                scoped_config = Path(temporary) / "gitleaks.toml"
                scoped_config.write_text(SCOPE.gitleaks_config(_standalone_configs(name)[0]), encoding="utf-8")
                command[command.index("--config") + 1] = str(scoped_config)
            if name in {"semgrep", "gitleaks", "osv"}:
                command = [str(raw) if arg == str(output) else arg for arg in command]
            timeout = config.get("history_timeout_seconds", config["timeout_seconds"]) if historical else config["timeout_seconds"]
            exit_code = _execute_scanner(command, stdout_path, stderr_path, timeout)
            if name == "zizmor" and stdout_path.stat().st_size <= MAX_OUTPUT_BYTES:
                raw.write_bytes(stdout_path.read_bytes())
            # A scanner failure never replaces the preceding successful result.
            valid_exit = {0, 11, 12, 13, 14} if name == "zizmor" else {0} if name == "semgrep" else {0, 1}
            if exit_code not in valid_exit or not raw.exists() or raw.stat().st_size > MAX_OUTPUT_BYTES:
                # Keep only a fixed-category diagnostic: raw output may contain
                # dependency URLs, tokens or snippets from scanned files.
                if name == "osv" and exit_code not in valid_exit:
                    reason = ("OSV found no readable packages (exit 128); review supported manifest formats and paths" if exit_code == 128 else
                              "OSV returned a general execution error (exit 127); check advisory connectivity and CLI diagnostics privately" if exit_code == 127 else
                              "OSV returned an execution error; check network, lockfile format and supported flags locally")
                elif not raw.exists():
                    reason = "Scanner did not produce a JSON report; verify selected CLI flags"
                elif raw.stat().st_size > MAX_OUTPUT_BYTES:
                    reason = "Scanner report exceeded size limit"
                else:
                    reason = "Scanner returned an unexpected exit code"
                return {"tool": label, "state": "scanner_error", "exit_code": exit_code, "report": None, "message": reason}
            try:
                safe = _safe_report(name, json.loads(raw.read_text(encoding="utf-8")))
            except SemgrepAnalysisError as exc:
                return {"tool": label, "state": "scanner_error", "exit_code": exit_code, "report": None,
                        "message": str(exc)}
            except (ValueError, TypeError, KeyError, json.JSONDecodeError):
                return {"tool": label, "state": "scanner_error", "exit_code": exit_code, "report": None, "message": "Scanner JSON could not be validated"}
            count = sum(len(package.get("vulnerabilities", [])) for group in safe["results"] for package in group.get("packages", [])) if name == "osv" else len(safe["results"]) if isinstance(safe, dict) else len(safe)
            if exit_code != 0 and count == 0:
                return {"tool": label, "state": "scanner_error", "exit_code": exit_code, "report": None, "message": "Scanner returned nonzero without findings"}
            warnings = safe.get("analysis_warnings", []) if name == "semgrep" else []
            state = ("completed_partial_with_findings" if count else "completed_partial") if warnings else "completed_with_findings" if count else "completed"
            _write_private_json(output, safe)
            provenance = {}
            if attest:
                after_fingerprint, after_issue = _fingerprint_with_reason(label, profile=profile, comprehensive=comprehensive)
                if not before_fingerprint or not after_fingerprint:
                    provenance = {"input_fingerprint": None,
                                  "fingerprint_issue": fingerprint_issue or after_issue or "input_inventory_unavailable"}
                elif before_fingerprint != after_fingerprint:
                    provenance = {"input_fingerprint": None,
                                  "fingerprint_issue": "inputs_changed_during_scan"}
                else:
                    provenance = {"input_fingerprint": before_fingerprint,
                                  "fingerprint_issue": None}
            return {"tool": label, "state": state, "exit_code": exit_code,
                    "report": str(output.relative_to(ROOT)), "finding_count": count,
                    "warning_count": len(warnings), "version": config["version"], **_revision(), **provenance}
    except NotApplicable as exc:
        return {"tool": label, "state": "not_applicable", "exit_code": None, "report": None, "message": str(exc)}
    except subprocess.TimeoutExpired:
        return {"tool": label, "state": "timeout", "exit_code": None, "report": None}
    except (ConfigurationError, OSError, ValueError) as exc:
        return {"tool": label, "state": "configuration_error", "exit_code": None, "report": None, "message": str(exc)}


def _offline_ai() -> dict:
    # This invokes only SEC-3.0's deterministic standard-library cases.
    command = [sys.executable, str(SECURITY / "ai" / "offline_cases.py")]
    if SCOPE is not None:
        command += ["--output", str(REPORTS / "ai" / "results.json")]
    try:
        output = REPORTS / "ai" / "results.json"
        if output.is_symlink() or output.parent.is_symlink():
            raise ConfigurationError("Refusing symlinked offline evidence")
        output.unlink(missing_ok=True)
        process = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=60, check=False)
        return {"tool": "offline-ai", "state": "completed_partial" if SCOPE is not None and process.returncode == 0 and output.exists() else "completed" if process.returncode == 0 and output.exists() else "scanner_error", "exit_code": process.returncode, "report": str(output.relative_to(ROOT)) if output.exists() else None, "input_fingerprint": input_fingerprint("offline-ai") if output.exists() else None}
    except subprocess.TimeoutExpired:
        return {"tool": "offline-ai", "state": "timeout", "exit_code": None, "report": None}


def run_optional_tool(name: str, replacements: dict[str, str], *, timeout_override: int | None = None) -> int:
    """Execute only an owner-reviewed, bounded argument template without shell."""
    config = verified_tool(load_manifest(), name)
    template = config.get("arguments")
    if not isinstance(template, list) or not template or any(not isinstance(arg, str) or not arg or len(arg) > 500 for arg in template):
        raise ConfigurationError(f"{name}: reviewed CLI argument template is missing")
    required = {"skillspector": ("{skill_path}",), "garak": ("{case_file}", "{max_requests}", "{max_total_tokens}"), "nuclei": ("{target}", "{max_requests}"), "strix": ("{target}", "{max_requests}")}.get(name, ())
    if any(not any(placeholder in arg for arg in template) for placeholder in required):
        raise ConfigurationError(f"{name}: required scope or budget placeholder is missing")
    binary = shutil.which(config["binary"])
    if binary is None:
        raise ConfigurationError(f"{name}: verified binary is missing")
    check = subprocess.run([binary, config["version_argument"]], cwd=ROOT, capture_output=True, text=True, timeout=10, check=False)
    if check.returncode != 0 or not re.search(r"(?<![0-9A-Za-z])" + re.escape(config["version"]) + r"(?![0-9A-Za-z])", check.stdout + check.stderr):
        raise ConfigurationError(f"{name}: installed binary version differs from verified pin")
    args = []
    for arg in template:
        for placeholder, value in replacements.items():
            arg = arg.replace("{" + placeholder + "}", value)
        if "{" in arg or "}" in arg:
            raise ConfigurationError(f"{name}: unresolved CLI placeholder")
        args.append(arg)
    timeout = min(config["timeout_seconds"], timeout_override) if timeout_override else config["timeout_seconds"]
    result = subprocess.run([binary, *args], cwd=ROOT, capture_output=True, text=True, timeout=timeout, check=False)
    return result.returncode


def run(mode: str, *, profile: str | None = None) -> int:
    """Execute in the active report directory; restore it after profile scans.

    SEC-3.x callers may override REPORTS to isolate test evidence. A profile
    is a temporary selection, never a persistent mutation of legacy output.
    """
    if SCOPE is not None or profile is None:
        return _run_selected_mode(mode, profile=profile)
    if mode in {"help", "preflight", "ai"}:
        print("This command does not accept scan profiles", file=sys.stderr)
        return 2
    try:
        selected_reports = profile_report_directory(profile)
    except (OSError, ValueError) as exc:
        print(f"Invalid scan profile: {exc}", file=sys.stderr)
        return 2
    global REPORTS
    original_reports = REPORTS
    try:
        REPORTS = selected_reports
        return _run_selected_mode(mode, profile=profile)
    finally:
        REPORTS = original_reports


def _run_selected_mode(mode: str, *, profile: str | None) -> int:
    if mode == "help":
        print("SEC-3.1: preflight (version/integrity only), semgrep, gitleaks, gitleaks-history, osv, zizmor; quick (four scanners), full (+ history), ai (offline), report (existing outputs only).")
        print("Prerequisites: repository Python and the current host-approved Semgrep, Gitleaks, OSV-Scanner and Zizmor releases. See Sentinel Scanner Management and security/configs/tools.json.")
        print("Dependency advisory queries may use the network. No active testing, providers, or application suites are included.")
        return 0
    if mode == "preflight":
        try:
            manifest = load_manifest()
            states = {name: tool_readiness(manifest, name, probe=True) for name in SCANNERS}
        except (OSError, ValueError) as exc:
            print(f"SEC-3.1 preflight failed: {exc}", file=sys.stderr)
            return 2
        for name, state in states.items():
            print(f"{name}: installed={state['installed']} version_matched={state['version_matched']} integrity_verified={state['integrity_verified']} execution_ready={state['execution_ready']}")
        return 0 if all(state["execution_ready"] for state in states.values()) else 2
    if mode == "report":
        import security_report
        try:
            if SCOPE is not None:
                security_report.ROOT = SCOPE.root
                security_report.REPORTS = REPORTS
                security_report._revision = _revision
                security_report._current_fingerprint = lambda tool, **kw: input_fingerprint(tool, **kw)
                # Per-project policy, never global cross-project exceptions.
                for file, schema, key in (("exceptions.json", "SEC-3.0-exceptions-v1", "exceptions"), ("finding-status.json", "SEC-3.0-finding-status-v1", "statuses")):
                    policy = PROJECT_REPORT_BASE / file
                    if policy.is_symlink(): raise ConfigurationError("Refusing symlinked report policy")
                    if not policy.exists(): _write_private_json(policy, {"schema": schema, key: []})
                security_report.generate_report(report_dir=REPORTS, exception_path=PROJECT_REPORT_BASE / "exceptions.json", profile=profile, status_path=PROJECT_REPORT_BASE / "finding-status.json", project_root=SCOPE.root)
            else:
                security_report.generate_report(profile=profile)
        except (OSError, ValueError, TypeError) as exc:
            print(f"SEC-3.0 report generation failed: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 2
        return 0
    REPORTS.mkdir(parents=True, exist_ok=True)
    REPORTS.chmod(0o700)
    try:
        manifest = load_manifest()
    except (OSError, ValueError) as exc:
        print(f"SEC-3.1 configuration error: {exc}", file=sys.stderr)
        return 2
    if mode != "ai" and mode not in MODES:
        raise ConfigurationError(f"Unsupported mode: {mode}")
    results = [_offline_ai()] if mode == "ai" else [_run_one(manifest, name.removesuffix("-history"), historical=name.endswith("-history"), comprehensive=mode == "full", profile=profile) for name in MODES[mode]]
    if profile and mode != "ai":
        for row in results:
            name = row["tool"]
            row["scope_paths"] = ["."] if name == "gitleaks-history" else list(profile_targets(profile, name))
            row["scope_type"] = "git-history" if name == "gitleaks-history" else "repository-relative"
    status = {"schema": "SEC-3.0-run-v1", "mode": mode, "scan_profile": profile, "timestamp": datetime.now(timezone.utc).isoformat(), "tools": results}
    status.update(_revision())
    status_path = REPORTS / "run-status.json"
    try:
        _write_private_json(status_path, status)
        _merge_check_status(results, mode=mode, timestamp=status["timestamp"], revision=_revision(), profile=profile)
    except (OSError, ValueError) as exc:
        print(f"SEC-3.2 status persistence failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    for result in results:
        print(f"{result['tool']}: {result['state']}")
    # Partial analysis is useful evidence but cannot satisfy the scan gate.
    if any(item["state"] in PARTIAL_STATES for item in results):
        return 2
    if all(item["state"] == "not_applicable" for item in results):
        return 2
    if all(item["state"] in {"completed", "not_applicable"} for item in results):
        return 0
    if all(item["state"] in USABLE_STATES | {"not_applicable"} for item in results):
        return 1
    return 2


def main() -> int:
    parser = argparse.ArgumentParser(description="Operator-controlled Blacksmith Sentinel security assurance")
    parser.add_argument("mode", choices=("help", "preflight", "quick", "full", "ai", "report", *MODES))
    parser.add_argument("--profile", help="Explicit approved scan profile (omitted uses legacy default)")
    parser.add_argument("--project-root", type=Path, help="Validated standalone project")
    args = parser.parse_args()
    if args.project_root is not None and args.mode not in {"help", "preflight"}:
        try:
            configure_project(args.project_root, args.profile)
        except (OSError, ValueError) as exc:
            print(f"Project scope blocked: {exc}", file=sys.stderr); return 2
    return run(args.mode, profile=args.profile)


if __name__ == "__main__":
    # Keep Sentinel's own Python import caches from modifying the input tree
    # between the Gitleaks scan and the subsequent read-only report.
    sys.dont_write_bytecode = True
    raise SystemExit(main())
