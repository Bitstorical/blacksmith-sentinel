"""File purpose: SEC-3.4 controlled, isolated Semgrep dependency remediation laboratory.
Version/date: SEC-3.7 + SEC-3.4.1 wheel-validation + lab-venv relocation fix / 2026-11-24
Company: Blacksmith Labs
Owner: Habip.D

How to use this script:
  ./sentinel.sh semgrep-remediation status
  ./sentinel.sh semgrep-remediation prepare --allow-network
  ./sentinel.sh semgrep-remediation verify
  ./sentinel.sh semgrep-remediation test
  ./sentinel.sh semgrep-remediation repair-lab  # only if an existing lab venv is broken
  ./sentinel.sh semgrep-remediation approve --sha256 <candidate-digest> --yes

SEC-3.4 creates a locally patched *experimental* wheel. It never modifies the
publisher-approved wheel hash, tools.json, approved lock or operational scanner.
Approving a candidate is NOT authorizing installation into Sentinel. The
standard SEC-3.x installer MUST continue to enforce official approved pins.
"""
from __future__ import annotations

import argparse
import contextlib
import copy
import fcntl
import base64
import csv
import hashlib
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import semgrep_lock as trusted

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "security" / ".tools" / "sec34"
CANDIDATE = LAB / "candidate"
WHEELS = CANDIDATE / "wheelhouse"
CANDIDATE_SCHEMA = "SEC-3.4-experimental-candidate-v1"
ALLOWED_PY = (3, 12)
MAX_WHEEL_BYTES = 110 * 1024 * 1024  # Compressed wheel archive
MAX_WHEEL_MEMBER_BYTES = 512 * 1024 * 1024  # Expanded individual member
MAX_WHEEL_EXPANDED_BYTES = 1024 * 1024 * 1024  # Expanded archive total
MAX_WHEEL_METADATA_BYTES = 1024 * 1024
MAX_WHEEL_RECORD_BYTES = 16 * 1024 * 1024
WHEEL_COPY_CHUNK_BYTES = 1024 * 1024
TARGETS = {
    "mcp": "==1.30.0",
    "opentelemetry-api": "==1.45.2",
    "opentelemetry-sdk": "==1.45.2",
    "opentelemetry-exporter-otlp-proto-http": "==1.45.2",
    "opentelemetry-instrumentation-requests": "==0.66b2",
    "opentelemetry-instrumentation-threading": "==0.66b2",
    "wcmatch": "==11.2",
}
# MCP, OpenTelemetry and wcmatch are direct advisory targets; the other
# OpenTelemetry pins keep the instrumentation family aligned.
ALERT_TARGETS = {"mcp": "1.30.0", "opentelemetry-api": "1.45.2", "opentelemetry-sdk": "1.45.2", "wcmatch": "11.2"}
SHA = re.compile(r"^[a-f0-9]{64}$")


class RemediationError(ValueError):
    pass


def _sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _json_bytes(payload: dict) -> bytes:
    return (json.dumps(payload, sort_keys=True, indent=2) + "\n").encode("utf-8")


def _save(path: Path, payload: dict) -> None:
    if path.is_symlink():
        raise RemediationError(f"Refusing a symlinked evidence file: {path.name}")
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    if temporary.exists() or temporary.is_symlink():
        raise RemediationError("Evidence temporary path already exists")
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as writer:
            writer.write(_json_bytes(payload))
        os.replace(temporary, path)
        path.chmod(0o600)
    finally:
        if temporary.exists():
            temporary.unlink()


def _load(path: Path) -> dict:
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 1024 * 1024:
        raise RemediationError(f"Missing/unsafe SEC-3.4 evidence: {path.name}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise RemediationError("Malformed candidate evidence")
    return data


def _safe_dir(path: Path) -> None:
    if path.is_symlink() or (path.exists() and not path.is_dir()):
        raise RemediationError(f"Unsafe SEC-3.4 directory: {path}")
    if path.exists() and path.resolve() != path.absolute():
        raise RemediationError("SEC-3.4 working directory must not be redirected")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.chmod(0o700)


@contextlib.contextmanager
def _mutation_lock():
    """Prevent concurrent candidate creation, tests and approval."""
    _safe_dir(LAB)
    path = LAB / ".operation.lock"
    if path.is_symlink():
        raise RemediationError("SEC-3.4 operation lock is a symlink")
    fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RemediationError("Another SEC-3.4 operation is running") from exc
        yield
    finally:
        os.close(fd)


def _approved_baseline() -> dict:
    """Capture official approved identity. Nothing is installed or modified."""
    if sys.version_info[:2] != ALLOWED_PY:
        raise RemediationError("SEC-3.4 candidate creation requires the approved Python 3.12 interpreter")
    if trusted.platform_id() != "darwin-arm64":
        raise RemediationError("SEC-3.4 experiment currently supports approved darwin-arm64 only")
    manifest = trusted.load_manifest()
    selected, entry = trusted.platform_config(manifest)
    lock = trusted.lock_path()
    if entry.get("verification_state") != "verified":
        raise RemediationError("Approved Semgrep platform lock is not verified")
    count, digest = trusted.validate_lock(lock, selected, entry)
    if digest != entry.get("artifact_sha256") or entry.get("requirements_ci") != str(lock.relative_to(ROOT)):
        raise RemediationError("Approved Semgrep dependency lock has changed or is inconsistent")
    if selected.get("version") != "1.187.0":
        raise RemediationError("SEC-3.7 supports only the approved Semgrep 1.186.0 release")
    if not SHA.fullmatch(str(entry.get("wheel_sha256", ""))):
        raise RemediationError("Approved upstream Semgrep wheel pin is missing or malformed")
    return {"semgrep": selected["version"], "platform": trusted.platform_id(),
            "python": f"{sys.version_info.major}.{sys.version_info.minor}",
            "original_wheel_sha256": entry["wheel_sha256"],
            "approved_lock_sha256": digest, "approved_package_count": count,
            "manifest_sha256": _sha(trusted.MANIFEST)}


def _split_wheel_metadata(blob: bytes) -> tuple[bytes, bytes]:
    if len(blob) > 1024 * 1024:
        raise RemediationError("Wheel metadata exceeds safety limit")
    separator = b"\r\n\r\n" if b"\r\n\r\n" in blob else b"\n\n"
    if separator not in blob:
        raise RemediationError("Wheel metadata lacks header separator")
    return tuple(blob.split(separator, 1))


def rewrite_metadata(blob: bytes) -> tuple[bytes, dict]:
    """Replace only seven reviewed dependency metadata headers, not code."""
    header, body = _split_wheel_metadata(blob)
    newline = b"\r\n" if b"\r\n" in header else b"\n"
    seen: dict[str, str] = {}
    result: list[bytes] = []
    for line in header.split(newline):
        if line.lower().startswith(b"requires-dist:"):
            raw = line.decode("utf-8")
            match = re.fullmatch(r"Requires-Dist:\s*([A-Za-z0-9_.-]+)\s*([^;]*)(?:;\s*(.*))?", raw, re.I)
            if match:
                key = trusted.normalize(match.group(1))
                if key in TARGETS:
                    if key in seen or match.group(3):
                        raise RemediationError(f"Unexpected duplicate or marked dependency for {key}")
                    seen[key] = raw
                    line = f"Requires-Dist: {key}{TARGETS[key]}".encode("utf-8")
        elif line.startswith((b" ", b"\t")) and any(x.startswith(b"Requires-Dist:") for x in result[-1:]):
            # Require single-line modified dependency headers: metadata folding
            # could otherwise silently preserve an old constraint.
            raise RemediationError("Folded Requires-Dist metadata requires manual review")
        result.append(line)
    if set(seen) != set(TARGETS):
        raise RemediationError(f"Expected seven upstream Semgrep dependencies; found {sorted(seen)}")
    changed = newline.join(result) + (b"\r\n\r\n" if newline == b"\r\n" else b"\n\n") + body
    return changed, seen


def _validate_wheel_member(item: zipfile.ZipInfo) -> None:
    """Reject unsafe ZIP members before reading/writing any expanded data."""
    name = item.filename
    # ZIP names are POSIX paths, independent of host OS. Also reject Windows
    # separators/drive paths so these wheels cannot become unsafe elsewhere.
    parts = name.split("/")
    if (not name or name.startswith("/") or "\\" in name or "\x00" in name
            or any(part in ("", ".", "..") for part in parts[:-1])
            or parts[-1] in (".", "..")
            or (parts[-1] == "" and not item.is_dir())
            or re.match(r"^[A-Za-z]:", name)):
        raise RemediationError(f"Unsafe wheel member path: {name!r}")
    # In Unix-origin ZIPs, high 16 external-attribute bits carry file mode.
    # Allow regular files and directories only (and unset file types).
    mode_type = ((item.external_attr >> 16) & 0o170000) if item.create_system == 3 else 0
    if mode_type not in (0, 0o100000, 0o040000):
        raise RemediationError(f"Unsupported wheel member type: {name!r}")
    if mode_type == 0o040000 and not item.is_dir():
        raise RemediationError(f"Inconsistent wheel directory entry: {name!r}")
    if mode_type == 0o100000 and item.is_dir():
        raise RemediationError(f"Inconsistent wheel file entry: {name!r}")
    if item.flag_bits & 0x1:
        raise RemediationError(f"Encrypted wheel member: {name!r}")
    if item.file_size < 0 or item.file_size > MAX_WHEEL_MEMBER_BYTES:
        raise RemediationError(
            f"Expanded wheel member exceeds {MAX_WHEEL_MEMBER_BYTES} bytes: "
            f"{name!r} ({item.file_size} bytes)")


def _read_small_wheel_member(wheel: zipfile.ZipFile, item: zipfile.ZipInfo,
                             bound: int, description: str) -> bytes:
    if item.file_size > bound:
        raise RemediationError(f"{description} exceeds {bound} bytes: {item.filename!r}")
    with wheel.open(item, "r") as reader:
        data = reader.read(bound + 1)
    if len(data) > bound or len(data) != item.file_size:
        raise RemediationError(f"{description} has invalid expanded length: {item.filename!r}")
    return data


def patch_wheel(source: Path, destination: Path) -> dict:
    """Stream-copy trusted wheel files; modify only METADATA and RECORD."""
    if (not source.is_file() or source.is_symlink()
            or source.stat().st_size > MAX_WHEEL_BYTES):
        raise RemediationError("Original Semgrep wheel is missing or exceeds 110 MiB compressed limit")
    if destination.exists() or destination.is_symlink():
        raise RemediationError("Refusing to overwrite a candidate wheel")
    if not zipfile.is_zipfile(source):
        raise RemediationError("Original Semgrep wheel is not a ZIP wheel")
    try:
        with zipfile.ZipFile(source) as wheel:
            entries = wheel.infolist()
            metadata_files = [e for e in entries if e.filename.endswith(".dist-info/METADATA")]
            record_files = [e for e in entries if e.filename.endswith(".dist-info/RECORD")]
            if len(metadata_files) != 1 or len(record_files) != 1:
                raise RemediationError("Semgrep wheel has ambiguous metadata/record entries")
            metadata_info, record_info = metadata_files[0], record_files[0]
            metadata_name, record_name = metadata_info.filename, record_info.filename
            if not metadata_name.startswith("semgrep-") or not record_name.startswith("semgrep-"):
                raise RemediationError("Wheel distribution identity differs from Semgrep")
            if len(set(e.filename for e in entries)) != len(entries):
                raise RemediationError("Wheel has duplicate ZIP members")
            expanded_total = 0
            for item in entries:
                _validate_wheel_member(item)
                expanded_total += item.file_size
                if expanded_total > MAX_WHEEL_EXPANDED_BYTES:
                    raise RemediationError(
                        f"Expanded wheel archive exceeds {MAX_WHEEL_EXPANDED_BYTES} bytes "
                        f"at member {item.filename!r}")
            metadata, originals = rewrite_metadata(
                _read_small_wheel_member(wheel, metadata_info,
                                         MAX_WHEEL_METADATA_BYTES, "Wheel METADATA"))
            if len(metadata) > MAX_WHEEL_METADATA_BYTES:
                raise RemediationError("Rewritten wheel METADATA exceeds 1 MiB")
            # RECORD is rewritten, but still inspect its size in the source.
            if record_info.file_size > MAX_WHEEL_RECORD_BYTES:
                raise RemediationError("Upstream wheel RECORD exceeds 16 MiB")
            rows = []
            with zipfile.ZipFile(destination, "w") as output:
                for item in entries:
                    if item.filename == record_name:
                        continue
                    if item.is_dir():
                        output.writestr(copy.copy(item), b"")
                        continue
                    digest = hashlib.sha256()
                    copied = 0
                    with output.open(copy.copy(item), "w", force_zip64=True) as writer:
                        if item.filename == metadata_name:
                            writer.write(metadata)
                            digest.update(metadata)
                            copied = len(metadata)
                        else:
                            with wheel.open(item, "r") as reader:
                                while True:
                                    chunk = reader.read(WHEEL_COPY_CHUNK_BYTES)
                                    if not chunk:
                                        break
                                    copied += len(chunk)
                                    if copied > MAX_WHEEL_MEMBER_BYTES or copied > item.file_size:
                                        raise RemediationError(
                                            f"Expanded wheel member changed size: {item.filename!r}")
                                    writer.write(chunk)
                                    digest.update(chunk)
                    if item.filename != metadata_name and copied != item.file_size:
                        raise RemediationError(f"Incomplete wheel member: {item.filename!r}")
                    encoded = base64.urlsafe_b64encode(digest.digest()).rstrip(b"=").decode("ascii")
                    rows.append((item.filename, f"sha256={encoded}", str(copied)))
                rows.append((record_name, "", ""))
                result = io.StringIO(newline="")
                writer = csv.writer(result, lineterminator="\n")
                writer.writerows(rows)
                record_data = result.getvalue().encode("utf-8")
                if len(record_data) > MAX_WHEEL_RECORD_BYTES:
                    raise RemediationError("Rewritten wheel RECORD exceeds 16 MiB")
                output.writestr(copy.copy(record_info), record_data)
        if destination.stat().st_size > MAX_WHEEL_BYTES:
            raise RemediationError("Rebuilt wheel exceeds 110 MiB compressed limit")
    except (OSError, zipfile.BadZipFile, UnicodeDecodeError, csv.Error,
            RuntimeError, EOFError, RemediationError) as exc:
        # Never leave a partial candidate artifact on any failure.
        if destination.exists() and not destination.is_symlink():
            destination.unlink()
        if isinstance(exc, RemediationError):
            raise
        raise RemediationError(
            f"Cannot reconstruct trusted Semgrep wheel: {type(exc).__name__}") from exc
    return {key: {"upstream": old, "replacement": f"{key}{TARGETS[key]}"}
            for key, old in originals.items()}


def _run(argv: list[str], *, timeout: int = 900, cwd: Path = ROOT, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(argv, cwd=cwd, env=env, text=True, capture_output=True,
                          check=False, timeout=timeout)


def _require_success(result: subprocess.CompletedProcess, step: str) -> None:
    if result.returncode:
        # Avoid replaying raw stderr from third-party packages: it may contain
        # URLs or local path data. Only the exit code is part of our evidence.
        raise RemediationError(f"{step} failed (exit {result.returncode}); candidate remains unapproved")


def _wheel_metadata(path: Path) -> tuple[str, str]:
    return trusted._wheel_metadata(path)


def _write_lock(path: Path, baseline: dict, wheels: list[tuple[str, str, str]]) -> None:
    heading = ("# SEC-3.4-Lab-Lock-Version: 1\n"
               f"# Semgrep: {baseline['semgrep']}\n# Platform: {baseline['platform']}\n"
               f"# Python: {baseline['python']}\n"
               "# Source: verified publisher wheels plus explicitly modified Semgrep METADATA/RECORD.\n"
               "# WARNING: EXPERIMENTAL; not approved for Sentinel's SEC-3.x installer.\n"
               "# File purpose: Offline-only experimental Semgrep dependency lock.\n"
               "# Version/date: SEC-3.7 / 2026-11-24\n# Company: Blacksmith Labs\n# Owner: Habip.D\n")
    path.write_text(heading + "".join(f"{name}=={version} --hash=sha256:{sha}\n" for name, version, sha in sorted(wheels)), encoding="utf-8")
    path.chmod(0o600)


def prepare(*, allow_network: bool, replace_candidate: bool = False) -> None:
    if not allow_network:
        raise RemediationError("Candidate preparation requires --allow-network; no network access by default")
    baseline = _approved_baseline()
    _safe_dir(LAB)
    if CANDIDATE.exists() or CANDIDATE.is_symlink():
        if CANDIDATE.is_symlink() or not replace_candidate:
            raise RemediationError("Existing candidate present; inspect or explicitly use --replace-candidate")
        if (CANDIDATE / "approved.json").exists():
            raise RemediationError("Approved experimental candidate cannot be replaced")
    with tempfile.TemporaryDirectory(prefix="sec34-prepare-", dir=LAB) as temporary:
        draft = Path(temporary)
        draft.chmod(0o700)
        stage = draft / "candidate"
        stage.mkdir(mode=0o700)
        wheelhouse = stage / "wheelhouse"
        wheelhouse.mkdir(mode=0o700)
        official = draft / "upstream"
        official.mkdir(mode=0o700)
        _require_success(_run([sys.executable, "-m", "pip", "--isolated", "download", "--no-deps", "--only-binary=:all:",
                               "--no-cache-dir", "--disable-pip-version-check", "--index-url", "https://pypi.org/simple",
                               "--dest", str(official), f"semgrep=={baseline['semgrep']}"], timeout=600), "Official wheel download")
        originals = list(official.glob("*.whl"))
        if len(originals) != 1 or len(list(official.iterdir())) != 1:
            raise RemediationError("Exactly one publisher wheel is required")
        upstream = originals[0]
        if _sha(upstream) != baseline["original_wheel_sha256"]:
            raise RemediationError("Published wheel differs from approved tools.json SHA-256")
        if trusted._pypi_sha("semgrep", baseline["semgrep"], upstream.name) != _sha(upstream):
            raise RemediationError("Approved original wheel is inconsistent with PyPI release digest")
        original_name, original_version = _wheel_metadata(upstream)
        if trusted.normalize(original_name) != "semgrep" or original_version != baseline["semgrep"]:
            raise RemediationError("Publisher wheel identity differs from approved Semgrep")
        original_dir = stage / "upstream"
        original_dir.mkdir(mode=0o700)
        shutil.copy2(upstream, original_dir / upstream.name)
        source_dir = draft / "custom-source"
        source_dir.mkdir(mode=0o700)
        custom = source_dir / upstream.name
        changes = patch_wheel(upstream, custom)
        # The custom wheel is fed as an exact local artifact to pip's resolver;
        # all dependency wheels are still fetched by pip from HTTPS PyPI.
        dependencies = [f"{name}{pin}" for name, pin in TARGETS.items()]
        _require_success(_run([sys.executable, "-m", "pip", "--isolated", "download", "--only-binary=:all:",
                               "--no-cache-dir", "--disable-pip-version-check", "--index-url", "https://pypi.org/simple",
                               "--dest", str(wheelhouse), str(custom), *dependencies], timeout=900), "Experimental dependency resolution")
        rows: list[tuple[str, str, str]] = []
        evidence_wheels = []
        seen = set()
        for wheel in sorted(wheelhouse.iterdir()):
            if not wheel.is_file() or wheel.is_symlink() or wheel.suffix != ".whl" or wheel.stat().st_size > MAX_WHEEL_BYTES:
                raise RemediationError("Candidate wheelhouse contains unsafe/non-wheel data")
            name, version = _wheel_metadata(wheel)
            key = trusted.normalize(name)
            if key in seen:
                raise RemediationError(f"Duplicate candidate distribution: {key}")
            seen.add(key)
            digest = _sha(wheel)
            if key != "semgrep" and trusted._pypi_sha(name, version, wheel.name) != digest:
                raise RemediationError(f"Dependency wheel lacks PyPI publisher digest: {key}")
            if key in TARGETS and version != TARGETS[key].removeprefix("=="):
                raise RemediationError(f"Target dependency did not resolve to required patched version: {key}")
            rows.append((key, version, digest))
            evidence_wheels.append({"name": key, "version": version, "filename": wheel.name,
                                    "sha256": digest, "origin": "local-metadata-rewrite" if key == "semgrep" else "pypi-published"})
        if "semgrep" not in seen or set(TARGETS) - seen:
            raise RemediationError("Experimental dependency closure is incomplete")
        lock = stage / "requirements-experimental.txt"
        _write_lock(lock, baseline, rows)
        _require_success(_run([sys.executable, "-m", "pip", "--isolated", "install", "--dry-run",
                               "--ignore-installed", "--require-hashes", "--only-binary=:all:",
                               "--no-index", "--find-links", str(wheelhouse), "-r", str(lock)], timeout=300),
                         "Offline experimental dependency validation")
        evidence = {"schema": CANDIDATE_SCHEMA, "created_utc": datetime.now(timezone.utc).isoformat(),
                    "baseline": baseline, "experimental_only": True,
                    "modified_wheel_sha256": _sha(wheelhouse / custom.name), "upstream_wheel_filename": upstream.name,
                    "modified_metadata": changes,
                    "requirements_sha256": _sha(lock), "wheels": evidence_wheels,
                    "assurance": "PyPI-published wheels verified; Semgrep wheel METADATA and RECORD rewritten locally; code not intentionally modified"}
        _save(stage / "candidate.json", evidence)
        if CANDIDATE.exists():
            # Rename old candidate out of the way only after the replacement
            # has passed full validation; prevent silent removal of approvals.
            if (CANDIDATE / "approved.json").exists() or CANDIDATE.is_symlink():
                raise RemediationError("Candidate was approved or redirected during preparation")
            retired = draft / "retired-candidate"
            CANDIDATE.rename(retired)
            try:
                stage.rename(CANDIDATE)
            except OSError:
                retired.rename(CANDIDATE)
                raise
        else:
            stage.rename(CANDIDATE)
    print("PREPARED_UNAPPROVED: experimental candidate in security/.tools/sec34/candidate")
    print("The approved Semgrep scanner, tools.json and official lock were not changed.")
    print(f"CANDIDATE SHA-256: {_sha(CANDIDATE / 'candidate.json')}")
    print("Next: verify, then run isolated tests; owner review is mandatory before lab approval.")


def verify() -> dict:
    """Independently check complete local candidate against original approval."""
    baseline = _approved_baseline()
    if LAB.is_symlink() or CANDIDATE.is_symlink() or WHEELS.is_symlink() or not CANDIDATE.is_dir() or not WHEELS.is_dir():
        raise RemediationError("Candidate or wheelhouse missing/unsafe")
    data = _load(CANDIDATE / "candidate.json")
    if data.get("schema") != CANDIDATE_SCHEMA or data.get("baseline") != baseline or data.get("experimental_only") is not True:
        raise RemediationError("Candidate metadata is stale or not associated with the approved baseline")
    upstream_name = data.get("upstream_wheel_filename")
    if not isinstance(upstream_name, str) or Path(upstream_name).name != upstream_name or not upstream_name.endswith(".whl"):
        raise RemediationError("Original wheel provenance is missing")
    upstream = CANDIDATE / "upstream" / upstream_name
    if upstream.parent.is_symlink() or upstream.is_symlink() or not upstream.is_file() or _sha(upstream) != baseline["original_wheel_sha256"]:
        raise RemediationError("Publisher-approved source wheel digest differs")
    # Reconstruct deterministically from the approved original. This proves the
    # candidate wheel only changes expected metadata and wheel RECORD, not code.
    with tempfile.TemporaryDirectory(prefix="sec34-provenance-") as temporary:
        recomputed = Path(temporary) / upstream_name
        expected_changes = patch_wheel(upstream, recomputed)
        if expected_changes != data.get("modified_metadata") or _sha(recomputed) != data.get("modified_wheel_sha256"):
            raise RemediationError("Custom wheel differs from reproducible metadata-only transformation")
    lock = CANDIDATE / "requirements-experimental.txt"
    if lock.is_symlink() or not lock.is_file() or _sha(lock) != data.get("requirements_sha256"):
        raise RemediationError("Experimental dependency lock integrity failure")
    lines = [line.strip() for line in lock.read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")]
    parsed = {}
    for line in lines:
        match = trusted.REQUIREMENT.fullmatch(line)
        if not match:
            raise RemediationError("Experimental lock contains unpinned/unsafe requirement")
        name, version, digest = match.groups()
        key = trusted.normalize(name)
        if key in parsed:
            raise RemediationError("Duplicate experimental lock entry")
        parsed[key] = (version, digest)
    evidence_wheels = data.get("wheels")
    if not isinstance(evidence_wheels, list) or len(evidence_wheels) != len(parsed):
        raise RemediationError("Wheelhouse evidence count does not match lock")
    observed_files = set()
    for item in evidence_wheels:
        if not isinstance(item, dict) or not isinstance(item.get("filename"), str):
            raise RemediationError("Malformed wheel evidence")
        filename = item["filename"]
        if Path(filename).name != filename or not filename.endswith(".whl") or filename in observed_files:
            raise RemediationError("Unsafe/duplicate wheel filename in evidence")
        observed_files.add(filename)
        path = WHEELS / filename
        if not path.is_file() or path.is_symlink() or path.stat().st_size > MAX_WHEEL_BYTES:
            raise RemediationError("Candidate wheel missing or unsafe")
        name, version = _wheel_metadata(path)
        normalized = trusted.normalize(name)
        actual_digest = _sha(path)
        if normalized != item.get("name") or version != item.get("version") or actual_digest != item.get("sha256"):
            raise RemediationError("Wheelhouse artifact identity/digest changed")
        if parsed.get(normalized) != (version, actual_digest):
            raise RemediationError("Experimental lock differs from verified wheel")
        if (normalized == "semgrep") != (item.get("origin") == "local-metadata-rewrite"):
            raise RemediationError("Experimental wheel origin is mislabeled")
        if normalized == "semgrep" and actual_digest != data.get("modified_wheel_sha256"):
            raise RemediationError("Modified Semgrep wheel hash changed")
    if {x.name for x in WHEELS.iterdir()} != observed_files:
        raise RemediationError("Unrecorded wheelhouse files detected")
    for name, pin in TARGETS.items():
        if parsed.get(name, (None,))[0] != pin.removeprefix("=="):
            raise RemediationError(f"Security remediation target is not satisfied: {name}")
    print(f"VERIFIED_EXPERIMENTAL: {len(parsed)} wheel distributions; candidate digest {_sha(CANDIDATE / 'candidate.json')}")
    print("Not eligible for the ordinary Sentinel scanner installer.")
    return data


def test() -> None:
    data = verify()
    _safe_dir(LAB)
    evidence_digest = _sha(CANDIDATE / "candidate.json")
    # An earlier test/approval is invalid after any additional test. Fail closed.
    approval = CANDIDATE / "approved.json"
    if approval.exists() or approval.is_symlink():
        raise RemediationError("Already approved: rerunning tests requires a new unapproved candidate")
    result = {"schema": "SEC-3.4-test-v1", "candidate_sha256": evidence_digest,
              "tested_utc": datetime.now(timezone.utc).isoformat(), "state": "FAIL"}
    try:
        with tempfile.TemporaryDirectory(prefix="sec34-test-", dir=LAB) as folder:
            venv = Path(folder) / "venv"
            _require_success(_run([sys.executable, "-m", "venv", str(venv)], timeout=120), "Isolated venv creation")
            python = str(venv / "bin" / "python")
            cli = str(venv / "bin" / "semgrep")
            lock = CANDIDATE / "requirements-experimental.txt"
            _require_success(_run([python, "-m", "pip", "--isolated", "install", "--no-index", "--find-links", str(WHEELS),
                                   "--require-hashes", "--only-binary=:all:", "-r", str(lock)], timeout=900),
                             "Offline experimental venv install")
            _require_success(_run([python, "-m", "pip", "--isolated", "check"], timeout=120), "Dependency compatibility check")
            clean_env = {"PATH": str(venv / "bin") + os.pathsep + "/usr/bin:/bin", "HOME": folder,
                         "LANG": "C", "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0",
                         "SEMGREP_DISABLE_VERSION_CHECK": "1", "PYTHONNOUSERSITE": "1"}
            version = _run([cli, "--version"], timeout=60, env=clean_env)
            _require_success(version, "Experimental Semgrep version check")
            if data["baseline"]["semgrep"] not in (version.stdout + version.stderr):
                raise RemediationError("Experimental Semgrep version differs from approved base release")
            fixture = Path(folder) / "fixture.py"
            fixture.write_text("def vulnerable(user_input):\n    return eval(user_input)\n", encoding="utf-8")
            rule = Path(folder) / "rule.yml"
            rule.write_text("rules:\n  - id: sec34-eval-fixture\n    languages: [python]\n    severity: ERROR\n    message: SEC-3.4 fixture\n    pattern: eval(...)\n", encoding="utf-8")
            scan = _run([cli, "scan", "--config", str(rule), "--json", "--metrics", "off",
                         "--no-git-ignore", str(fixture)], timeout=180, env=clean_env, cwd=Path(folder))
            if scan.returncode not in (0, 1):
                raise RemediationError("Experimental Semgrep offline fixture failed")
            try:
                findings = json.loads(scan.stdout)
            except json.JSONDecodeError as exc:
                raise RemediationError("Experimental Semgrep did not produce valid JSON") from exc
            if findings.get("errors") or not any(row.get("check_id", "").endswith("sec34-eval-fixture") for row in findings.get("results", [])):
                raise RemediationError("Experimental Semgrep failed to detect expected fixture finding")
            # Exercise the local rules on the neutral synthetic fixture.
            project_rule = ROOT / "security/configs/semgrep/sentinel.yml"
            project_state = "SKIPPED_MISSING_RULES"
            if project_rule.is_file():
                project_scan = _run([cli, "scan", "--config", str(project_rule), "--json", "--metrics", "off", "--no-git-ignore", str(fixture)], timeout=180, env=clean_env, cwd=Path(folder))
                if project_scan.returncode not in (0, 1) or json.loads(project_scan.stdout).get("errors"):
                    raise RemediationError("Local rule smoke test failed")
                project_state = "PASS"
            result.update({"state": "PASS", "smoke_rule": "sec34-eval-fixture",
                           "detected_expected_finding": True,
                           "dependency_check": "PASS", "scanner_version": data["baseline"]["semgrep"],
                           "local_rule_scan": project_state})
    except (OSError, subprocess.TimeoutExpired, RemediationError) as exc:
        result["failure_kind"] = type(exc).__name__
        _save(CANDIDATE / "test-result.json", result)
        raise
    _save(CANDIDATE / "test-result.json", result)
    print("TEST_PASS: offline hashed installation, pip check, Semgrep version and detection fixture passed")
    print("Approved operational scanner remains unchanged. Review candidate SHA-256 for lab approval.")



def _validated_lab_candidate() -> None:
    """Require passing evidence before creating/rebuilding a persistent lab venv."""
    verify()
    result = _load(CANDIDATE / "test-result.json")
    if (result.get("schema") != "SEC-3.4-test-v1" or result.get("state") != "PASS" or
            result.get("candidate_sha256") != _sha(CANDIDATE / "candidate.json")):
        raise RemediationError("Cannot install lab venv without matching passing test evidence")
    _safe_dir(LAB)


def _install_lab_at(destination: Path) -> None:
    """Install in final absolute path: console entrypoint shebangs are not relocatable."""
    if destination.exists() or destination.is_symlink():
        raise RemediationError("Lab destination already exists; refusing to overwrite")
    # No rename after installing: pip creates absolute shebangs tied to this path.
    try:
        _require_success(_run([sys.executable, "-m", "venv", str(destination)], timeout=120),
                         "Persistent isolated lab venv creation")
        py = str(destination / "bin/python")
        cli = str(destination / "bin/semgrep")
        lock = CANDIDATE / "requirements-experimental.txt"
        _require_success(_run([py, "-m", "pip", "--isolated", "install", "--no-index",
                               "--find-links", str(WHEELS), "--require-hashes",
                               "--only-binary=:all:", "-r", str(lock)], timeout=900),
                         "Offline hash-locked lab installation")
        _require_success(_run([py, "-m", "pip", "--isolated", "check"], timeout=120),
                         "Installed dependency compatibility")
        check = _run([py, "-c", "import importlib.metadata as m; "
                      "assert m.version('semgrep') == '1.187.0'; "
                      "assert m.version('mcp') == '1.30.0'; "
                      "assert m.version('opentelemetry-api') == '1.45.2'; "
                      "assert m.version('wcmatch') == '11.2'"], timeout=60)
        _require_success(check, "Installed security version assertion")
        version = _run([cli, "--version"], timeout=60,
                       env={**os.environ, "SEMGREP_SEND_METRICS": "off",
                            "SEMGREP_ENABLE_VERSION_CHECK": "0",
                            "SEMGREP_DISABLE_VERSION_CHECK": "1"})
        _require_success(version, "Installed Semgrep launcher check")
        if "1.187.0" not in (version.stdout + version.stderr):
            raise RemediationError("Installed Semgrep CLI version differs from approved base")
    except BaseException:
        # Remove only the newly created venv and never an approved artifact.
        if destination.is_dir() and not destination.is_symlink():
            shutil.rmtree(destination)
        raise


def install_lab() -> None:
    """Install a tested candidate directly at its persistent isolated path."""
    _validated_lab_candidate()
    destination = LAB / "validated-venv"
    _install_lab_at(destination)
    print(f"ISOLATED_UPGRADE_INSTALLED: {destination / 'bin/semgrep'}")
    print("The official operational Sentinel scanner and tools.json are unchanged.")


def repair_lab() -> None:
    """Explicitly rebuild an existing isolated lab venv; restore it on failure."""
    _validated_lab_candidate()
    destination = LAB / "validated-venv"
    backup = LAB / "validated-venv.pre-repair-backup"
    if (destination.is_symlink() or not destination.is_dir() or
            (destination / "bin").is_symlink() or
            not (destination / "pyvenv.cfg").is_file()):
        raise RemediationError("Existing lab environment is missing or unsafe; refusing repair")
    if backup.exists() or backup.is_symlink():
        raise RemediationError("Repair backup already exists; inspect it before retrying")
    # Never touch approved operational scanner paths or candidate wheel evidence.
    destination.rename(backup)
    try:
        _install_lab_at(destination)
    except BaseException:
        if destination.exists() or destination.is_symlink():
            raise RemediationError("Repair failed with destination still present; backup retained")
        backup.rename(destination)
        raise
    print(f"ISOLATED_LAB_REPAIRED: {destination / 'bin/semgrep'}")
    print(f"PREVIOUS_BROKEN_LAB_BACKUP: {backup}")
    print("Backup retained for explicit owner review/removal; official scanner unchanged.")


def approve(*, sha256: str, yes: bool) -> None:
    if not yes or not SHA.fullmatch(sha256):
        raise RemediationError("Explicit --yes and reviewed 64-character candidate --sha256 are required")
    verify()
    actual = _sha(CANDIDATE / "candidate.json")
    if sha256 != actual:
        raise RemediationError("Owner-reviewed digest differs from candidate evidence")
    result = _load(CANDIDATE / "test-result.json")
    if result.get("schema") != "SEC-3.4-test-v1" or result.get("state") != "PASS" or result.get("candidate_sha256") != actual:
        raise RemediationError("Candidate lacks passing isolated test evidence")
    if (CANDIDATE / "approved.json").exists():
        raise RemediationError("Experimental candidate has already been approved")
    _save(CANDIDATE / "approved.json", {"schema": "SEC-3.4-lab-approval-v1", "candidate_sha256": actual,
                                          "test_sha256": _sha(CANDIDATE / "test-result.json"),
                                          "approved_utc": datetime.now(timezone.utc).isoformat(),
                                          "scope": "EXPERIMENTAL_LAB_ONLY_NO_OPERATIONAL_INSTALL"})
    print("APPROVED_LAB_ONLY: owner accepted this experimental wheel and passing test evidence")
    print("Not installed, not promoted, NOT authorized for SEC-3.x production scanner installation.")
    print("tools.json and the approved dependency lock remain unchanged.")


def status() -> None:
    baseline = _approved_baseline()
    print(f"SEC-3.4 — official approved Semgrep {baseline['semgrep']} / {baseline['platform']} / Python {baseline['python']}")
    print(f"Official lock: {baseline['approved_package_count']} wheels, SHA-256 {baseline['approved_lock_sha256']}")
    print("Required experimental targets: " + ", ".join(f"{key}{TARGETS[key]}" for key in TARGETS))
    if not CANDIDATE.exists():
        print("NO_CANDIDATE: approved operational installation is unchanged")
        return
    verify()
    test_result = CANDIDATE / "test-result.json"
    test_state = _load(test_result).get("state") if test_result.exists() else "NOT_TESTED"
    approved = CANDIDATE / "approved.json"
    if approved.exists():
        record = _load(approved)
        if (record.get("candidate_sha256") != _sha(CANDIDATE / "candidate.json")
                or record.get("scope") != "EXPERIMENTAL_LAB_ONLY_NO_OPERATIONAL_INSTALL"
                or not test_result.exists() or record.get("test_sha256") != _sha(test_result)
                or _load(test_result).get("state") != "PASS"):
            raise RemediationError("Lab approval evidence is inconsistent")
    print(f"Candidate test: {test_state}; lab approval: {'YES' if approved.exists() else 'NO'}")
    print("Operational scanner: still exclusively controlled by tools.json")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SEC-3.4 isolated experimental Semgrep dependency remediation")
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("status", help="Read official approval and experimental candidate state (offline)")
    prepare_cmd = sub.add_parser("prepare", help="Build wheel-only patched candidate (explicit network; no installation)")
    prepare_cmd.add_argument("--allow-network", action="store_true", help="Permit explicitly bounded PyPI downloads")
    prepare_cmd.add_argument("--replace-candidate", action="store_true", help="Replace only an unapproved experiment")
    sub.add_parser("verify", help="Check every local candidate wheel and lock digest offline")
    sub.add_parser("test", help="Install candidate in ephemeral isolated venv and execute offline smoke test")
    sub.add_parser("install-lab", help="Install tested candidate directly at permanent lab venv path")
    sub.add_parser("repair-lab", help="Rebuild existing isolated lab venv offline; retain original as backup")
    approve_cmd = sub.add_parser("approve", help="Record owner approval for experiment only; does NOT install")
    approve_cmd.add_argument("--sha256", required=True)
    approve_cmd.add_argument("--yes", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.action == "status":
            status()
        elif args.action == "prepare":
            with _mutation_lock():
                prepare(allow_network=args.allow_network, replace_candidate=args.replace_candidate)
        elif args.action == "verify":
            verify()
        elif args.action == "test":
            with _mutation_lock():
                test()
        elif args.action == "approve":
            with _mutation_lock():
                approve(sha256=args.sha256, yes=args.yes)
        elif args.action == "install-lab":
            with _mutation_lock():
                install_lab()
        elif args.action == "repair-lab":
            with _mutation_lock():
                repair_lab()
        return 0
    except (RemediationError, trusted.LockError, OSError, KeyError, ValueError, json.JSONDecodeError,
            subprocess.TimeoutExpired) as exc:
        print(f"SEC-3.4 BLOCKED: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
