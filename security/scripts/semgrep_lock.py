"""File purpose: Prepare, inspect and explicitly approve platform-specific Semgrep wheel locks.
Version/date: SENT-STD.2.1 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

How to use this script:
  python security/scripts/semgrep_lock.py inspect
  python security/scripts/semgrep_lock.py prepare --allow-network
  python security/scripts/semgrep_lock.py approve --sha256 <reviewed-lock-sha> --yes

Preparing requires explicit network permission. Approval is separate, operator-controlled,
and never installs software. Only Sentinel/bootstrap can install an approved lock.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile
from email.parser import Parser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "security" / "configs" / "tools.json"
LOCK_DIR = ROOT / "security" / "configs" / "semgrep"
HASH = re.compile(r"^[0-9a-f]{64}$")
REQUIREMENT = re.compile(r"^([a-zA-Z0-9][a-zA-Z0-9_.-]*)==([a-zA-Z0-9][a-zA-Z0-9_.!+\-]*)\s+--hash=sha256:([0-9a-f]{64})$")
PLATFORM_IDS = {("Darwin", "arm64"): "darwin-arm64", ("Darwin", "x86_64"): "darwin-amd64", ("Linux", "x86_64"): "linux-amd64", ("Linux", "aarch64"): "linux-arm64"}
MAX_METADATA_BYTES = 4 * 1024 * 1024


class LockError(ValueError):
    pass


def platform_id() -> str:
    value = PLATFORM_IDS.get((platform.system(), platform.machine()))
    if not value:
        raise LockError(f"Unsupported host {platform.system()}/{platform.machine()}; only manifest-supported platforms can prepare a lock")
    return value


def python_tag() -> str:
    return f"py{sys.version_info.major}{sys.version_info.minor}"


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def lock_path(pid: str | None = None) -> Path:
    """Resolve the active approved platform lock, including versioned SEC-3.6 locks."""
    platform_name = pid or platform_id()
    fallback = LOCK_DIR / f"requirements-{platform_name}-{python_tag()}.txt"
    try:
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        selected = manifest.get("tools", {}).get("semgrep", {}).get("platforms", {}).get(platform_name, {})
        relative = selected.get("requirements_ci")
        if isinstance(relative, str) and relative.startswith("security/configs/semgrep/") and relative.endswith(".txt"):
            target = ROOT / relative
            if not target.is_symlink() and target.resolve().parent == LOCK_DIR.resolve():
                return target
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return fallback


def load_manifest() -> dict:
    result = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if result.get("schema") != "SEC-3.0-tool-manifest-v1":
        raise LockError("Unsupported scanner manifest schema")
    return result


def platform_config(manifest: dict, pid: str | None = None) -> dict:
    selected = manifest["tools"]["semgrep"]
    item = selected["platforms"].get(pid or platform_id())
    if not isinstance(item, dict) or not HASH.fullmatch(str(item.get("wheel_sha256", ""))):
        raise LockError("Missing official Semgrep wheel SHA-256 for this platform")
    # A verified update can target only the current platform. Keep the
    # global fallback version for other platforms until separately approved.
    return {**selected, "version": item.get("version", selected["version"])}, item


def _sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# Runtime resolution is independent of the Sentinel application interpreter.
# Only an approved digest-bound lock can choose the runtime for an approved pin.
# This is discovery of locally installed interpreters, not a runtime downloader.
INITIAL_PYTHON = "3.12"


def current_python() -> str:
    return f"{sys.version_info.major}.{sys.version_info.minor}"


def approved_python(path: Path, digest: str) -> str:
    if (not path.is_file() or path.is_symlink() or path.stat().st_size > 512 * 1024
            or not path.resolve().is_relative_to(LOCK_DIR.resolve())
            or not HASH.fullmatch(str(digest)) or _sha(path) != digest):
        raise LockError("Approved Semgrep dependency lock digest/path is invalid")
    lines = [line.removeprefix("# Python: ") for line in path.read_text(encoding="utf-8").splitlines()
             if line.startswith("# Python: ")]
    if len(lines) != 1 or not re.fullmatch(r"3\.(?:1[1-9]|[2-9][0-9])", lines[0]):
        raise LockError("Approved Semgrep lock has an invalid Python runtime header")
    return lines[0]


def runtime_guidance(version: str) -> str:
    return (f"Python {version} with pip, venv and ensurepip is required for Semgrep. "
            f"On macOS with Homebrew: brew install python@{version}. "
            f"On Linux install Python {version} and its venv/pip packages from your trusted distributor. "
            "Then refresh Scanner Management (option 8). Sentinel itself need not change Python. "
            "No lock or integrity override is permitted.")


def _runtime_environment() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "PIP_", "DYLD_", "LD_"))
           and k != "VIRTUAL_ENV" and not re.search(r"SECRET|TOKEN|PASSWORD|API_KEY|DATABASE_URL|CREDENTIAL|PRIVATE_KEY", k, re.I)}
    env.update(PYTHONNOUSERSITE="1", PIP_CONFIG_FILE=os.devnull)
    return env


def resolve_runtime(version: str) -> str:
    """Select a locally installed matching CPython without searching the scan target.

    The operator's installed system/absolute PATH interpreters are the trust
    boundary. Never search cwd, target-relative PATH, or managed scanner venvs.
    Preserve executable spelling (resolving venv symlinks changes semantics).
    """
    if not re.fullmatch(r"3\.(?:1[1-9]|[2-9][0-9])", version):
        raise LockError("Unsupported Python runtime version")
    if (current_python() == version and sys.implementation.name == "cpython"
            and all(importlib.util.find_spec(m) is not None for m in ("venv", "ensurepip"))
            and Path(sys.executable).is_absolute()
            and not Path(sys.executable).resolve().is_relative_to((ROOT / "security/.tools").resolve())
            and not Path(sys.executable).is_relative_to(ROOT / "security/.tools")):
        return sys.executable
    name = "python" + version
    dirs = [Path(f"/opt/homebrew/opt/python@{version}/bin"), Path(f"/usr/local/opt/python@{version}/bin"),
            Path("/opt/homebrew/bin"), Path("/usr/local/bin"), Path("/usr/bin"),
            Path(f"/Library/Frameworks/Python.framework/Versions/{version}/bin")]
    dirs.extend(Path(x) for x in os.environ.get("PATH", "").split(os.pathsep) if x and Path(x).is_absolute())
    candidates = [Path(getattr(sys, "_base_executable", sys.executable)), *(d / name for d in dirs)]
    # Known application venv is acceptable; arbitrary project venvs are not searched.
    candidates.insert(0, ROOT / ".sentinel/venv/bin/python")
    seen = set()
    probe = ("import sys,platform,json,importlib.util; print(json.dumps([sys.implementation.name,"
             "list(sys.version_info[:2]),platform.system(),platform.machine(),"
             "all(importlib.util.find_spec(m) is not None for m in ('venv','ensurepip'))]))")
    for path in candidates:
        try:
            if not path.is_absolute() or path in seen or not path.is_file() or not os.access(path, os.X_OK):
                continue
            seen.add(path)
            if path.is_relative_to(ROOT / "security/.tools") or path.resolve().is_relative_to((ROOT / "security/.tools").resolve()):
                continue
            result = subprocess.run([str(path), "-I", "-c", probe], cwd=ROOT, env=_runtime_environment(),
                                    capture_output=True, text=True, timeout=5, check=False)
            if result.returncode == 0 and len(result.stdout) < 2048 and json.loads(result.stdout) == ["cpython", list(map(int, version.split("."))), platform.system(), platform.machine(), True]:
                return str(path)
        except (OSError, ValueError, subprocess.SubprocessError):
            continue
    raise LockError(runtime_guidance(version))


def resolution_python(python: str, destination: Path, *, runner=None, environment=None) -> str:
    """Create a disposable pip environment for wheel resolution (no global pip writes)."""
    run = runner or subprocess.run
    try:
        result = run([python, "-I", "-m", "venv", str(destination)], cwd=ROOT,
                     env=environment if environment is not None else _runtime_environment(),
                     capture_output=True, text=True, timeout=90, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise LockError("Unable to create temporary scanner resolution venv; check Python venv/ensurepip support") from exc
    executable = destination / "bin" / "python"
    if result.returncode or not executable.is_file() or not os.access(executable, os.X_OK):
        raise LockError("Unable to create temporary scanner resolution venv; check Python venv/ensurepip support")
    return str(executable)


def runtime_version(item: dict, *, initial: bool = False) -> str:
    if initial:
        # Preserve existing initial approval on 3.11–3.13; newer
        # application interpreters do not automatically select new dependency pins.
        return current_python() if current_python() in ("3.11", "3.12", "3.13") else INITIAL_PYTHON
    return approved_python(ROOT / item["requirements_ci"], item["artifact_sha256"])


def validate_lock(path: Path, selected: dict, platform_entry: dict, pid: str | None = None, *, python_version: str | None = None) -> tuple[int, str]:
    """Strict offline syntax/platform/publisher-wheel-pin validation; no package resolution."""
    if not path.is_file() or path.is_symlink() or not path.resolve().is_relative_to(LOCK_DIR.resolve()):
        raise LockError("Reviewed lock must be a regular file under security/configs/semgrep")
    if path.stat().st_size > 512 * 1024:
        raise LockError("Semgrep lock unexpectedly large")
    contents = path.read_text(encoding="utf-8")
    header = {line.split(":", 1)[0][2:]: line.split(":", 1)[1].strip() for line in contents.splitlines() if line.startswith("# ") and ":" in line}
    expected_platform = pid or platform_id()
    expected_python = python_version or current_python()
    if header.get("Semgrep-Lock-Version") != "1" or header.get("Platform") != expected_platform or header.get("Python") != expected_python or header.get("Semgrep") != selected["version"]:
        raise LockError(f"Lock header incompatible with current Semgrep {selected['version']}, Python {expected_python}, {expected_platform}")
    observed = {}
    for line in contents.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = REQUIREMENT.fullmatch(line)
        if not match:
            raise LockError("Every package must use exact version == and one SHA-256 --hash; options, URLs and unpinned packages are prohibited")
        name, version, sha = match.groups()
        key = normalize(name)
        if key in observed:
            raise LockError(f"Duplicate package in lock: {key}")
        observed[key] = (version, sha)
    if len(observed) < 2:
        raise LockError("Semgrep's transitive dependency lock is incomplete")
    if observed.get("semgrep") != (selected["version"], platform_entry["wheel_sha256"]):
        raise LockError("Locked Semgrep wheel hash does not match the official platform wheel SHA-256 recorded in tools.json")
    return len(observed), _sha(path)


def _pypi_sha(project: str, version: str, filename: str) -> str:
    """Check the downloaded wheel digest against the HTTPS PyPI release metadata."""
    url = f"https://pypi.org/pypi/{urllib.parse.quote(project, safe='')}/{urllib.parse.quote(version, safe='')}/json"
    req = urllib.request.Request(url, headers={"User-Agent": "Blacksmith-Sentinel-SEC-3.2.2"})
    with urllib.request.urlopen(req, timeout=25) as response:
        if urllib.parse.urlparse(response.geturl()).hostname != "pypi.org" or urllib.parse.urlparse(response.geturl()).scheme != "https":
            raise LockError("PyPI metadata must be retrieved directly over HTTPS")
        payload = response.read(MAX_METADATA_BYTES + 1)
    if len(payload) > MAX_METADATA_BYTES:
        raise LockError("PyPI metadata exceeds safety limit")
    release = json.loads(payload)
    matches = [row for row in release.get("urls", []) if row.get("filename") == filename and row.get("packagetype") == "bdist_wheel"]
    if len(matches) != 1:
        raise LockError(f"Wheel {filename} not found in official PyPI metadata")
    sha = matches[0].get("digests", {}).get("sha256")
    if not isinstance(sha, str) or not HASH.fullmatch(sha):
        raise LockError(f"PyPI did not supply SHA-256 for {filename}")
    return sha


def _wheel_metadata(path: Path) -> tuple[str, str]:
    if not zipfile.is_zipfile(path) or path.stat().st_size > 110 * 1024 * 1024:
        raise LockError(f"Unexpected wheel file/size: {path.name}")
    with zipfile.ZipFile(path) as wheel:
        candidates = [name for name in wheel.namelist() if name.endswith(".dist-info/METADATA")]
        if len(candidates) != 1:
            raise LockError("Wheel must have one distribution METADATA file")
        with wheel.open(candidates[0]) as source:
            metadata = source.read(1024 * 1024 + 1)
        if len(metadata) > 1024 * 1024:
            raise LockError("Wheel METADATA exceeds size bound")
    item = Parser().parsestr(metadata.decode("utf-8"))
    name, version = item.get("Name"), item.get("Version")
    if not name or not version or not re.fullmatch(r"[a-zA-Z0-9_.-]+", name) or not re.fullmatch(r"[a-zA-Z0-9_.!+\-]+", version):
        raise LockError("Wheel Name/Version are invalid")
    return name, version


def prepare(*, allow_network: bool, overwrite: bool = False) -> Path:
    if not allow_network:
        raise LockError("Network access is disabled by default. Supply --allow-network to resolve/download wheels and fetch PyPI checksums")
    manifest = load_manifest()
    selected, entry = platform_config(manifest)
    target = lock_path()
    if target.exists() and not overwrite:
        raise LockError(f"Candidate lock already exists: {target}. Inspect it or explicitly use --replace-candidate")
    if entry.get("verification_state") == "verified":
        raise LockError("An approved Semgrep pin already exists. Upgrading it requires a separate reviewed change")
    LOCK_DIR.mkdir(parents=True, exist_ok=True)
    # Wheel files are temporary and never committed; only package name/version/hash remain in the lock.
    with tempfile.TemporaryDirectory(prefix="semgrep-lock-", dir=LOCK_DIR) as tmp:
        wheel_dir = Path(tmp) / "wheels"
        wheel_dir.mkdir(mode=0o700)
        python = resolution_python(sys.executable, Path(tmp) / "resolve-venv")
        cmd = [python, "-I", "-m", "pip", "--isolated", "download", "--only-binary=:all:", "--no-cache-dir", "--disable-pip-version-check", "--index-url", "https://pypi.org/simple", "--dest", str(wheel_dir), f"semgrep=={selected['version']}"]
        result = subprocess.run(cmd, cwd=ROOT, env=_runtime_environment(), check=False, timeout=900)
        if result.returncode:
            raise LockError("Pip wheel-only dependency resolution/download failed (candidate lock not written)")
        rows = []
        seen = set()
        files = sorted(wheel_dir.glob("*.whl"))
        if not files or any(f.suffix != ".whl" for f in wheel_dir.iterdir()):
            raise LockError("Dependency resolution did not produce a wheel-only distribution set")
        for file in files:
            name, version = _wheel_metadata(file)
            key = normalize(name)
            if key in seen:
                raise LockError(f"More than one resolved wheel for {key}")
            seen.add(key)
            sha = _sha(file)
            official = _pypi_sha(name, version, file.name)
            if sha != official:
                raise LockError(f"Wheel does not match PyPI-published SHA-256: {key}")
            if key == "semgrep" and (version != selected["version"] or sha != entry["wheel_sha256"]):
                raise LockError("Semgrep platform wheel does not match pinned publisher digest")
            rows.append((key, version, sha))
        if "semgrep" not in seen or len(rows) < 2:
            raise LockError("Downloaded dependency closure is incomplete")
        header = (f"# Semgrep-Lock-Version: 1\n# Platform: {platform_id()}\n"
                  f"# Python: {sys.version_info.major}.{sys.version_info.minor}\n# Semgrep: {selected['version']}\n"
                  "# Source: HTTPS PyPI release JSON SHA-256; operator approval is still required.\n"
                  "# File purpose: Candidate wheel-only Semgrep dependency lock for SEC-3.2.2.\n"
                  "# Version/date: v0.1.0 / 2026-11-12\n# Company: Blacksmith Labs\n# Owner: Habip.D\n")
        lines = [f"{name}=={version} --hash=sha256:{sha}" for name, version, sha in sorted(rows)]
        draft = wheel_dir / "requirements-draft.txt"
        draft.write_text(header + "\n".join(lines) + "\n", encoding="utf-8")
        validate_lock(draft, selected, entry)
        # Validate the full pinned wheel dependency graph offline against the resolved wheelhouse.
        trial = subprocess.run([python, "-I", "-m", "pip", "--isolated", "install", "--dry-run", "--ignore-installed", "--require-hashes", "--only-binary=:all:", "--no-index", "--find-links", str(wheel_dir), "-r", str(draft)], cwd=ROOT, env=_runtime_environment(), check=False, timeout=300)
        if trial.returncode:
            raise LockError("Candidate lock failed offline dependency-closure validation")
        # Never silently replace an approved file; this is a candidate, not installation approval.
        if target.is_symlink():
            raise LockError("Refusing to overwrite a symlinked candidate lock")
        os.replace(draft, target)
        target.chmod(0o644)
    validate_lock(target, selected, entry)
    print(f"CANDIDATE: {target.relative_to(ROOT)}")
    print(f"PACKAGES: {len(rows)}; exact Semgrep wheel hash and PyPI JSON wheel digests matched")
    print(f"LOCK SHA-256: {_sha(target)}")
    print("UNAPPROVED: review dependency versions/hashes and official provenance, then run approve with the exact displayed digest")
    return target


def approve(digest: str, *, yes: bool) -> Path:
    if not yes or not HASH.fullmatch(digest):
        raise LockError("Approval requires --yes and the complete, independently reviewed --sha256 digest")
    manifest = load_manifest()
    selected, entry = platform_config(manifest)
    target = lock_path()
    packages, actual = validate_lock(target, selected, entry)
    if actual != digest:
        raise LockError("Submitted reviewed lock digest does not match the candidate lock")
    if entry.get("verification_state") == "verified":
        raise LockError("Platform is already approved; changing approval requires an explicit reviewed release change")
    entry.update({"requirements_ci": str(target.relative_to(ROOT)), "artifact_sha256": actual, "verification_state": "verified"})
    if MANIFEST.is_symlink():
        raise LockError("Refusing to modify a symlinked manifest")
    # Atomic manifest update after explicit approval and full offline structural validation.
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=MANIFEST.parent, prefix=".semgrep-pin-", suffix=".json", delete=False) as temp:
        temporary = Path(temp.name)
        json.dump(manifest, temp, indent=2)
        temp.write("\n")
    try:
        temporary.chmod(0o644)
        os.replace(temporary, MANIFEST)
    finally:
        if temporary.exists():
            temporary.unlink()
    print(f"APPROVED: Semgrep {selected['version']} for {platform_id()} / Python {sys.version_info.major}.{sys.version_info.minor}")
    print(f"Manifest updated for this platform only. {packages} pinned wheel distributions. No installation performed.")
    return target


def inspect() -> int:
    manifest = load_manifest()
    selected, entry = platform_config(manifest)
    target = lock_path()
    print(f"Semgrep {selected['version']} / {platform_id()} / Python {sys.version_info.major}.{sys.version_info.minor}")
    print(f"Published Semgrep wheel SHA-256: {entry['wheel_sha256']}")
    print(f"Manifest verification state: {entry.get('verification_state', 'unverified')}")
    print(f"Candidate lock: {target.relative_to(ROOT)}")
    if not target.is_file():
        print("Candidate lock not yet prepared. Use prepare --allow-network (read-only to scanner installations).")
        return 2
    count, digest = validate_lock(target, selected, entry)
    print(f"Candidate packages: {count}; file SHA-256: {digest}")
    print(f"Approved lock digest: {entry.get('artifact_sha256') or 'NONE'}")
    if entry.get('verification_state') == 'verified' and entry.get('artifact_sha256') == digest and entry.get('requirements_ci') == str(target.relative_to(ROOT)):
        print("Pin ready for the existing SEC-3.x bootstrap. Installation still requires an explicit owner action.")
        return 0
    print("Not approved: inspect candidate and verify package metadata before entering the digest and running approve.")
    return 2


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Prepare/review/approve Semgrep 1.182.0 hash-locked platform wheel dependencies")
    sub = p.add_subparsers(dest="command", required=True)
    prep = sub.add_parser("prepare", help="Explicitly download wheel-only dependencies and check all SHA-256 against PyPI")
    prep.add_argument("--allow-network", action="store_true", help="Authorize PyPI metadata and dependency wheel downloads")
    prep.add_argument("--replace-candidate", action="store_true", help="Replace an existing unapproved candidate lock")
    sub.add_parser("inspect", help="Inspect candidate lock and manifest without network or install")
    app = sub.add_parser("approve", help="Manually approve a reviewed candidate lock for this host platform")
    app.add_argument("--sha256", required=True, help="Exactly the 64-character hash displayed by inspect/prepare")
    app.add_argument("--yes", action="store_true", help="Explicit acknowledgement of owner's independent review")
    args = p.parse_args(argv)
    try:
        if args.command == "prepare":
            prepare(allow_network=args.allow_network, overwrite=args.replace_candidate)
            return 0
        if args.command == "approve":
            approve(args.sha256, yes=args.yes)
            return 0
        return inspect()
    except (LockError, OSError, KeyError, ValueError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        print(f"Semgrep lock: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
