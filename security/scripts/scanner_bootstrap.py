"""File purpose: Manual CI bootstrap of approved SEC-3.1 scanner artifacts.
Version/date: SENT-STD.2.1 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

How to use this script:
  The workflow calls `python3 security/scripts/scanner_bootstrap.py PROFILE`.
  It downloads only manifest-approved artifacts after a fail-closed preflight.
  It may also be invoked with --local after platform pins are approved.
"""

from __future__ import annotations

import hashlib
import errno
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from security_runner import MANIFEST, MODES, ROOT, ConfigurationError, verified_tool, validate_semgrep_dependency_lock, semgrep_runtime


SOURCES = {
    "gitleaks": "github.com/gitleaks/gitleaks/releases/download/",
    "osv": "github.com/google/osv-scanner/releases/download/",
    "zizmor": "github.com/zizmorcore/zizmor/releases/download/",
}
ACTIONS = {"actions/checkout": "3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/upload-artifact": "ea165f8d65b6e75b540449e92b4886f43607fa02"}


def _sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def preflight(manifest: dict, profile: str) -> list[str]:
    if profile not in MODES or profile == "secrets":
        raise ConfigurationError("Unsupported CI profile")
    if any(manifest.get("github_actions", {}).get(name) != revision for name, revision in ACTIONS.items()):
        raise ConfigurationError("CI action references differ from the reviewed immutable pins")
    names = list(dict.fromkeys(name.removesuffix("-history") for name in MODES[profile]))
    for name in names:
        item = verified_tool(manifest, name)
        if name == "semgrep":
            lock = item.get("requirements_ci")
            if not isinstance(lock, str) or not lock.startswith("security/configs/semgrep/") or not lock.endswith(".txt") or not (ROOT / lock).resolve().is_relative_to((ROOT / "security" / "configs" / "semgrep").resolve()):
                raise ConfigurationError("Semgrep: reviewed platform-specific hash-locked requirements path is missing")
            lock_digest = validate_semgrep_dependency_lock(item)
            if lock_digest != item["artifact_sha256"]:
                raise ConfigurationError("Semgrep: reviewed dependency lock digest differs from approved manifest pin")
        else:
            url = item.get("artifact_url")
            parsed = urllib.parse.urlparse(url or "")
            if parsed.scheme != "https" or parsed.netloc != "github.com" or not parsed.path.lstrip("/").startswith(SOURCES[name].removeprefix("github.com/")) or f"/{item['version']}/" not in parsed.path and f"/v{item['version']}/" not in parsed.path:
                raise ConfigurationError(f"{name}: exact official release artifact URL is missing")
            member = item.get("archive_member")
            if member is not None and (not isinstance(member, str) or not member or Path(member).is_absolute() or ".." in Path(member).parts):
                raise ConfigurationError(f"{name}: invalid archive binary member")
    return names


def _download(item: dict, destination: Path, *, progress: bool = False) -> None:
    # SEC-3.5: validated local native release cache. Never use a cached object
    # until its full content matches the immutable manifest approval digest.
    # In CI, keep cache confined to RUNNER_TEMP, never reuse a developer cache.
    cache_root = (Path(os.environ["RUNNER_TEMP"]) / "sec31-tools" if "RUNNER_TEMP" in os.environ
                  else ROOT / "security" / ".tools") / "artifact-cache"
    cached = cache_root / item["artifact_sha256"]
    if not cache_root.is_symlink() and cached.is_file() and not cached.is_symlink():
        if cached.stat().st_size <= 200 * 1024 * 1024 and _sha(cached) == item["artifact_sha256"]:
            if progress:
                print("SENTINEL_STAGE verified-cache", flush=True)
            shutil.copyfile(cached, destination)
            if _sha(destination) != item["artifact_sha256"]:
                raise ConfigurationError("Cached scanner artifact changed during copy")
            return
    request = urllib.request.Request(item["artifact_url"], headers={"User-Agent": "SENTINEL-SEC-3.1"})
    with urllib.request.urlopen(request, timeout=30) as response, destination.open("wb") as output:
        if response.geturl().split("?", 1)[0].startswith("http://"):
            raise ConfigurationError("Artifact redirect downgraded TLS")
        declared = response.headers.get("Content-Length", "")
        total = int(declared) if declared.isdigit() and 0 < int(declared) <= 200 * 1024 * 1024 else 0
        if progress:
            print("SENTINEL_STAGE download", flush=True)
        while chunk := response.read(1024 * 1024):
            output.write(chunk)
            if output.tell() > 200 * 1024 * 1024:
                raise ConfigurationError("Artifact exceeds bounded download limit")
            if progress and total:
                print(f"SENTINEL_PROGRESS {output.tell()} {total}", flush=True)
    if progress:
        print("SENTINEL_STAGE verify", flush=True)
    if _sha(destination) != item["artifact_sha256"]:
        raise ConfigurationError("Downloaded artifact digest differs from approved pin")


def _extract_binary(archive: Path, member: str | None, destination: Path) -> None:
    def approved_name(name: str) -> bool:
        path = Path(name)
        return not path.is_absolute() and ".." not in path.parts and (name == member if member else path.name == destination.name)

    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as bundle:
            matches = [row for row in bundle.infolist() if approved_name(row.filename) and not row.is_dir()]
            if len(matches) != 1:
                raise ConfigurationError("Approved binary member is absent or ambiguous")
            with bundle.open(matches[0]) as source, destination.open("wb") as output:
                output.write(source.read(100 * 1024 * 1024 + 1))
    elif tarfile.is_tarfile(archive):
        with tarfile.open(archive) as bundle:
            matches = [row for row in bundle.getmembers() if approved_name(row.name) and row.isfile()]
            if len(matches) != 1:
                raise ConfigurationError("Approved binary member is absent or ambiguous")
            source = bundle.extractfile(matches[0])
            if source is None:
                raise ConfigurationError("Approved binary member is unreadable")
            with source, destination.open("wb") as output:
                output.write(source.read(100 * 1024 * 1024 + 1))
    else:
        with archive.open("rb") as source, destination.open("wb") as output:
            output.write(source.read(100 * 1024 * 1024 + 1))
    if destination.stat().st_size > 100 * 1024 * 1024:
        raise ConfigurationError("Extracted binary exceeds bounded size")


class BootstrapFailure(ConfigurationError):
    """Fixed-category diagnostics; never include subprocess output or credentials."""

    def __init__(self, stage: str, code: str):
        self.stage = stage
        self.code = code
        super().__init__(f"Semgrep: {stage}: {code}")


def _failure_code(exc: BaseException) -> str:
    if isinstance(exc, BootstrapFailure):
        return exc.code
    if isinstance(exc, subprocess.TimeoutExpired):
        return "timeout"
    if isinstance(exc, subprocess.CalledProcessError):
        # Only classify known failure signatures, never retain or print raw pip output.
        detail = (str(exc.stderr or "") + " " + str(exc.stdout or "")).lower()
        for signatures, code in (
            (("do not match the hashes", "hash mismatch"), "dependency_hash_mismatch"),
            (("no matching distribution", "could not find a version"), "wheel_unavailable"),
            (("resolutionimpossible", "conflicting dependencies"), "dependency_conflict"),
            (("no space left on device",), "disk_full"),
            (("permission denied",), "permission_denied"),
        ):
            if any(signature in detail for signature in signatures):
                return code
        return f"process_exit_{exc.returncode}"
    if isinstance(exc, OSError):
        if exc.errno == errno.ENOSPC:
            return "disk_full"
        if exc.errno in {errno.EACCES, errno.EPERM}:
            return "permission_denied"
        return f"filesystem_errno_{exc.errno}" if exc.errno is not None else "filesystem_error"
    if isinstance(exc, KeyboardInterrupt):
        return "cancelled"
    return "verification_failed"


def _atomic_json(path: Path, payload: dict) -> None:
    # The containing directory is private. Atomic replacement does not follow a
    # pre-existing symlink. No raw installer output is written to these files.
    fd, filename = tempfile.mkstemp(prefix=f".{path.name}-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(filename, path)
    finally:
        Path(filename).unlink(missing_ok=True)


def _bootstrap_diagnostic(destination: Path, item: dict, *, stage: str,
                          code: str, state: str, rollback: str, scanner: str = "semgrep",
                          version_probe: dict[str, str] | None = None) -> None:
    """Read-only evidence for the existing Sentinel console; not an approval receipt."""
    try:
        _atomic_json(destination / f"last-bootstrap-{scanner}.json", {
            "schema": "sentinel-bootstrap-diagnostic-v1", "scanner": scanner,
            "version": item["version"], "stage": stage, "code": code,
            "state": state, "rollback": rollback,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            **({"version_probe": version_probe} if version_probe is not None else {}),
        })
    except OSError:
        # Diagnostic persistence must never mask the actual installation result.
        print(f"{scanner}: bootstrap diagnostic could not be persisted", file=sys.stderr)


def _install_semgrep(item: dict, destination: Path, bin_dir: Path) -> None:
    """Consume an already approved lock; the release orchestrator owns manifest approval.

    Always build a clean venv at its final path (entry-point shebangs embed that
    path). Keep old files in a private rollback directory until every check
    succeeds. This also works when the outer Sentinel transaction has already
    moved the old installation away. Never write a success receipt on failure.
    """
    venv = destination / "semgrep-venv"
    link = bin_dir / item["binary"]
    receipt = destination / "semgrep-receipt.json"
    stage = "validate-inputs"
    backup = None
    moved: list[tuple[Path, Path]] = []
    prepared = False
    version_probe = None
    try:
        # Reuse the runner's secret filtering. Do not let an active app venv,
        # Python import overrides or global pip configuration affect approval.
        from security_runner import _scanner_env, semgrep_runtime_env, semgrep_version_evidence
        environment = {key: value for key, value in _scanner_env().items()
                       if key not in {"PYTHONPATH", "PYTHONHOME", "PYTHONUSERBASE", "VIRTUAL_ENV"}
                       and not key.startswith("PIP_")}
        environment.update(PIP_CONFIG_FILE=os.devnull, PYTHONNOUSERSITE="1")
        if (venv.is_symlink() or (venv.exists() and not venv.is_dir())
                or receipt.is_symlink() or (receipt.exists() and not receipt.is_file())
                or (link.exists() and not link.is_file() and not link.is_symlink())):
            raise BootstrapFailure(stage, "unsafe_managed_installation")
        wheelhouse = os.environ.get("SENTINEL_APPROVED_WHEELHOUSE")
        wheels = None
        if wheelhouse:
            wheels = Path(wheelhouse)
            trusted = (ROOT / "security" / ".tools" / "release-candidates").resolve()
            if wheels.is_symlink() or not wheels.is_dir() or not wheels.resolve().is_relative_to(trusted):
                raise BootstrapFailure(stage, "unsafe_approved_wheelhouse")
        with tempfile.TemporaryDirectory(prefix="semgrep-reviewed-lock-", dir=destination) as lock_tmp:
            staged_lock = Path(lock_tmp) / "requirements.txt"
            staged_lock.write_bytes((ROOT / item["requirements_ci"]).read_bytes())
            staged_lock.chmod(0o600)
            if _sha(staged_lock) != item["artifact_sha256"]:
                raise BootstrapFailure("validate-lock", "lock_digest_mismatch")
            stage = "resolve-compatible-runtime"
            _, python = semgrep_runtime(item)
            stage = "prepare-clean-environment"
            backup = Path(tempfile.mkdtemp(prefix="semgrep-bootstrap-rollback-", dir=destination))
            for path, name in ((venv, "venv"), (link, "launcher"), (receipt, "receipt")):
                if path.exists() or path.is_symlink():
                    saved = backup / name
                    os.replace(path, saved)
                    moved.append((path, saved))
            prepared = True
            # No environment packages are reused. The application venv is not modified.
            subprocess.run([python, "-I", "-m", "venv", str(venv)], cwd=ROOT,
                           check=True, timeout=60, capture_output=True, text=True, env=environment)
            stage = "install-locked-dependencies"
            command = [str(venv / "bin" / "python"), "-I", "-m", "pip", "--isolated", "install",
                       "--require-hashes", "--only-binary=:all:", "--disable-pip-version-check"]
            if wheels is not None:
                command.extend(["--no-index", "--find-links", str(wheels.resolve())])
            else:
                command.extend(["--index-url", "https://pypi.org/simple"])
            command.extend(["-r", str(staged_lock)])
            subprocess.run(command, cwd=ROOT, check=True, timeout=600, capture_output=True, text=True, env=environment)
            stage = "validate-dependencies"
            subprocess.run([str(venv / "bin" / "python"), "-I", "-m", "pip", "--isolated", "check"],
                           cwd=ROOT, check=True, timeout=60, capture_output=True, text=True, env=environment)
            stage = "verify-installed-version"
            source = venv / "bin" / item["binary"]
            if not source.is_file() or source.is_symlink() or not os.access(source, os.X_OK):
                raise BootstrapFailure(stage, "entry_point_missing_or_unsafe")
            checked = subprocess.run([str(source), item.get("version_argument", "--version")], cwd=ROOT, text=True,
                                     capture_output=True, timeout=30, check=False,
                                     env=semgrep_runtime_env(source, environment))
            version_probe = semgrep_version_evidence(checked.stdout, checked.stderr)
            if checked.returncode != 0:
                raise BootstrapFailure(stage, f"version_probe_exit_{checked.returncode}")
            if version_probe.get("reported_version") != item["version"]:
                raise BootstrapFailure(stage, "version_mismatch")
            stage = "record-approved-installation"
            if _sha(ROOT / item["requirements_ci"]) != item["artifact_sha256"]:
                raise BootstrapFailure(stage, "approved_lock_changed")
            link.symlink_to(source)
            _atomic_json(receipt, {"version": item["version"], "lock_sha256": item["artifact_sha256"]})
    except (ConfigurationError, OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
        rollback = "not_needed"
        try:
            if prepared:
                # Delete only the candidate we created, not paths that failed to move.
                for path in (receipt, link, venv):
                    if path.is_symlink() or path.is_file():
                        path.unlink()
                    elif path.exists():
                        shutil.rmtree(path)
            for path, saved in reversed(moved):
                os.replace(saved, path)
            rollback = "restored" if moved else "candidate_removed" if prepared else "not_needed"
            if backup is not None:
                shutil.rmtree(backup)
        except OSError:
            # Preserve the remaining recovery files; never announce a successful rollback.
            rollback = "recovery_required"
        failed_stage = exc.stage if isinstance(exc, BootstrapFailure) else stage
        code = _failure_code(exc)
        if failed_stage == "validate-dependencies" and code.startswith("process_exit_"):
            code = "dependency_conflict"
        _bootstrap_diagnostic(destination, item, stage=failed_stage, code=code,
                              state="failed", rollback=rollback, version_probe=version_probe)
        if rollback == "recovery_required":
            raise BootstrapFailure(failed_stage, f"{code}; rollback_recovery_required") from None
        raise BootstrapFailure(failed_stage, code) from None
    if backup is not None:
        # Installation is already verified; cleanup failure is not an approval failure.
        try:
            shutil.rmtree(backup)
        except OSError:
            print("Semgrep: old installation cleanup incomplete", file=sys.stderr)
    _bootstrap_diagnostic(destination, item, stage="complete", code="verified_installation",
                          state="completed", rollback="not_needed", version_probe=version_probe)


def bootstrap(profile: str, *, progress: bool = False) -> Path:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    names = preflight(manifest, profile)
    destination = Path(os.environ["RUNNER_TEMP"]) / "sec31-tools" if "RUNNER_TEMP" in os.environ else ROOT / "security" / ".tools"
    if destination.is_symlink() or (destination / "bin").is_symlink():
        raise ConfigurationError("Unsafe managed scanner installation directory")
    destination = destination.resolve()
    bin_dir = destination / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    destination.chmod(0o700)
    for name in names:
        item = verified_tool(manifest, name)
        if name == "semgrep":
            if progress:
                print("SENTINEL_STAGE install", flush=True)
            _install_semgrep(item, destination, bin_dir)
            continue
        stage = "download-approved-artifact"
        try:
            with tempfile.TemporaryDirectory(prefix="sec31-artifact-", dir=destination) as temporary:
                archive = Path(temporary) / "download"
                binary = bin_dir / item["binary"]
                candidate = Path(temporary) / item["binary"]
                _download(item, archive, progress=progress)
                stage = "extract-approved-artifact"
                if progress:
                    print("SENTINEL_STAGE extract", flush=True)
                _extract_binary(archive, item["archive_member"], candidate)
                stage = "verify-executable-digest"
                binary_digest = _sha(candidate)
                if item.get("binary_sha256") is not None and binary_digest != item["binary_sha256"]:
                    raise ConfigurationError(f"{name}: executable digest differs from approved pin")
                stage = "install-approved-artifact"
                if progress:
                    print("SENTINEL_STAGE install", flush=True)
                candidate.chmod(0o700)
                candidate.replace(binary)
                if item.get("binary_sha256") is None:
                    receipt = destination / f"{item['binary']}-receipt.json"
                    _atomic_json(receipt, {"version": item["version"], "artifact_sha256": item["artifact_sha256"], "artifact_url": item["artifact_url"], "binary_sha256": binary_digest})
        except (ConfigurationError, OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as exc:
            code = _failure_code(exc)
            if isinstance(exc, ConfigurationError) and "digest" in str(exc).lower():
                code = "artifact_hash_mismatch" if stage == "download-approved-artifact" else "executable_hash_mismatch"
            _bootstrap_diagnostic(destination, item, stage=stage, code=code, state="failed", rollback="outer_transaction", scanner=name)
            raise ConfigurationError(f"{name}: {stage}: {code}") from None
        _bootstrap_diagnostic(destination, item, stage="complete", code="verified_artifact", state="completed", rollback="not_needed", scanner=name)
    if progress:
        print("SENTINEL_STAGE done", flush=True)
    return bin_dir


def main() -> int:
    arguments = sys.argv[1:]
    if not arguments or len(arguments) > 3 or any(arg not in {"--local", "--progress"} for arg in arguments[1:]) or len(set(arguments[1:])) != len(arguments[1:]):
        print("Provide one reviewed profile and optional --local / --progress", file=sys.stderr)
        return 2
    try:
        bin_dir = bootstrap(arguments[0], progress="--progress" in arguments[1:])
    except (ConfigurationError, OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"SEC-3.1 CI bootstrap stopped: {exc}", file=sys.stderr)
        return 2
    if "--local" in arguments[1:]:
        print(f"Verified scanners installed in {bin_dir}; Sentinel resolves managed scanners directly.")
    else:
        with (Path(os.environ["GITHUB_PATH"])).open("a", encoding="utf-8") as output:
            output.write(str(bin_dir) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
