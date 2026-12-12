"""File purpose: SEC-3.5 publisher-digest review, cached candidates and atomic native-scanner activation.
Version/date: SENT-STD.3.7 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

Usage: `./sentinel.sh releases prepare gitleaks --allow-network`, then verify/activate.
No silent approvals, cross-platform pin changes, modified upstream artifacts, or force installs.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import urllib.parse
import urllib.request
import zipfile
import tarfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from sentinel.config import Paths
from sentinel.services.locking import operation_lock
from sentinel.scanners import ARTIFACT_SOURCES, NATIVE_SCANNERS
from sentinel.services.versions import RELEASE_SOURCES, VersionService, _load_runner, _version_tuple
from sentinel.services.updates import UpdateService, InstallResult

HEX = re.compile(r"[a-f0-9]{64}\Z")
MAX_BYTES = 200 * 1024 * 1024
MAX_BINARY = 100 * 1024 * 1024
NATIVE = NATIVE_SCANNERS
ALLOWED_REDIRECT_HOSTS = frozenset({
    "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com",
    "github-releases.githubusercontent.com",
})


class ReleaseError(ValueError):
    """Blocked upstream release or violated approval boundary."""


@dataclass
class ReleaseResult:
    scanner: str
    state: str
    detail: str
    digest: str = ""
    version: str = ""
    download_bytes: int = 0
    artifact_digest: str = ""


def _hash(path: Path) -> str:
    result = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _regular(path: Path, *, max_bytes: int) -> None:
    if path.is_symlink() or not path.is_file() or not stat.S_ISREG(path.lstat().st_mode):
        raise ReleaseError(f"Missing/unsafe release evidence: {path.name}")
    if path.stat().st_size > max_bytes:
        raise ReleaseError(f"Release evidence exceeds allowed size: {path.name}")


def _private_file(path: Path, payload: bytes) -> None:
    if path.is_symlink():
        raise ReleaseError("Refusing symlinked evidence target")
    fd, staging = tempfile.mkstemp(prefix=".pending-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        os.chmod(staging, 0o600)
        os.replace(staging, path)
    finally:
        if os.path.exists(staging):
            os.unlink(staging)


def _copy_private(source: Path, destination: Path, *, expected: str) -> None:
    _regular(source, max_bytes=MAX_BYTES)
    if destination.is_symlink():
        raise ReleaseError("Refusing symlinked artifact cache entry")
    fd, staging = tempfile.mkstemp(prefix=".artifact-", dir=destination.parent)
    try:
        with os.fdopen(fd, "wb") as output, source.open("rb") as input_file:
            shutil.copyfileobj(input_file, output, 1024 * 1024)
            output.flush()
            os.fsync(output.fileno())
        if _hash(Path(staging)) != expected:
            raise ReleaseError("Artifact changed while staging verified cache")
        os.chmod(staging, 0o600)
        os.replace(staging, destination)
    finally:
        if os.path.exists(staging):
            os.unlink(staging)


def _download(url: str, destination: Path, *, expected: str, maximum: int = MAX_BYTES) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname != "github.com":
        raise ReleaseError("Candidate artifact must use the official GitHub HTTPS URL")
    request = urllib.request.Request(url, headers={"User-Agent": "Blacksmith-Sentinel/SEC-3.5"})
    with urllib.request.urlopen(request, timeout=30) as response:
        final = urllib.parse.urlparse(response.geturl())
        if final.scheme != "https" or final.hostname not in ALLOWED_REDIRECT_HOSTS:
            raise ReleaseError("Unexpected artifact download host or transport downgrade")
        if response.headers.get("Content-Length"):
            try:
                if int(response.headers["Content-Length"]) > maximum:
                    raise ReleaseError("Artifact larger than verified download limit")
            except ValueError as exc:
                raise ReleaseError("Invalid Content-Length") from exc
        with destination.open("xb") as output:
            size = 0
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                if size > maximum:
                    raise ReleaseError("Artifact exceeded download limit")
                output.write(chunk)
    if _hash(destination) != expected:
        raise ReleaseError("Downloaded archive does not match publisher's GitHub asset digest")


def _bounded_copy(source, destination: Path, *, limit: int) -> None:
    total = 0
    with destination.open("xb") as target:
        while chunk := source.read(1024 * 1024):
            total += len(chunk)
            if total > limit:
                raise ReleaseError("Executable exceeds bounded archive extraction limit")
            target.write(chunk)


def _extract(archive: Path, filename: str, destination: Path) -> None:
    """Copy only one exact regular binary, never extract unknown archive paths."""
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as bundle:
            matches = [row for row in bundle.infolist() if Path(row.filename).name == filename and not row.is_dir()]
            if len(matches) != 1:
                raise ReleaseError("Archive contains zero or multiple executable candidates")
            row = matches[0]
            name = Path(row.filename)
            mode = (row.external_attr >> 16) & 0o170000
            if name.is_absolute() or ".." in name.parts or mode == stat.S_IFLNK or row.file_size > MAX_BINARY:
                raise ReleaseError("Unsafe executable archive member")
            with bundle.open(row) as source:
                _bounded_copy(source, destination, limit=MAX_BINARY)
    elif tarfile.is_tarfile(archive):
        with tarfile.open(archive) as bundle:
            matches = [row for row in bundle.getmembers() if Path(row.name).name == filename and row.isfile()]
            if len(matches) != 1:
                raise ReleaseError("Archive contains zero or multiple regular executable candidates")
            row = matches[0]
            name = Path(row.name)
            if name.is_absolute() or ".." in name.parts or row.size > MAX_BINARY:
                raise ReleaseError("Unsafe executable archive member")
            source = bundle.extractfile(row)
            if source is None:
                raise ReleaseError("Unreadable archive member")
            with source:
                _bounded_copy(source, destination, limit=MAX_BINARY)
    else:
        with archive.open("rb") as source:
            _bounded_copy(source, destination, limit=MAX_BINARY)
    _regular(destination, max_bytes=MAX_BINARY)
    destination.chmod(0o700)


def _probe(path: Path, argument: str, version: str) -> None:
    try:
        result = subprocess.run([str(path), argument], check=False, capture_output=True, text=True,
                                timeout=20, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                                                 "HOME": os.environ.get("HOME", "/"),
                                                 "SEMGREP_SEND_METRICS": "off"})
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ReleaseError(f"Verified publisher executable could not be launched: {type(exc).__name__}") from exc
    if result.returncode != 0 or not re.search(r"(?<!\d)" + re.escape(version) + r"(?!\d)", result.stdout + result.stderr):
        raise ReleaseError("Candidate scanner self-reported an unexpected version")


class ReleaseUpdateService:
    def __init__(self, paths: Paths, *, fetcher: Callable[[str], dict] | None = None,
                 downloader: Callable[..., None] = _download, probe: Callable[..., None] = _probe,
                 progress: Callable[[str], None] | None = None):
        self.paths = paths
        self.fetcher = fetcher or VersionService._fetch
        self.downloader = downloader
        self.probe = probe
        self.progress = progress or (lambda _: None)

    def _base(self) -> Path:
        root = self.paths.tools
        if root.is_symlink():
            raise ReleaseError("Refusing symlinked scanner tools directory")
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        root.chmod(0o700)
        candidate_root = root / "release-candidates"
        if candidate_root.is_symlink():
            raise ReleaseError("Refusing symlinked release candidate directory")
        candidate_root.mkdir(mode=0o700, exist_ok=True)
        candidate_root.chmod(0o700)
        return candidate_root

    def _candidate(self, scanner: str) -> Path:
        if scanner not in NATIVE:
            raise ReleaseError("Only officially published native scanner releases are supported here")
        return self._base() / scanner

    def semgrep_guidance(self) -> ReleaseResult:
        payload = self.fetcher(RELEASE_SOURCES["semgrep"][1])
        info = payload.get("info") or {}
        version = str(info.get("version", ""))
        requirements = [str(x) for x in (info.get("requires_dist") or [])]
        blockers = [x for x in requirements if re.match(r"(?i)^(mcp|opentelemetry-(api|sdk))\s*([=<>!~])", x)]
        vulnerable = []
        for dep in blockers:
            low = dep.lower().replace(" ", "")
            if (low.startswith("mcp") and ("==1.29." in low or "<1.30" in low)) or (
                low.startswith("opentelemetry-") and ("~=1.37." in low or "==1.37." in low or "<1.45." in low)):
                vulnerable.append(dep)
        if vulnerable:
            return ReleaseResult("semgrep", "blocked-upstream-dependencies",
                "Newer Semgrep still requires vulnerable MCP/OpenTelemetry dependencies. "
                "No wheel downloads or pin changes were attempted. Constraints: " + "; ".join(vulnerable),
                version=version)
        detail = ("Semgrep requires an independently reviewed complete Python wheel lock for the new "
                  "version/platform before official installation. Its existing approved lock is preserved. ")
        if blockers:
            detail += "Published constraints: " + "; ".join(blockers)
        return ReleaseResult("semgrep", "requires-lock-review", detail, version=version)

    def prepare(self, scanner: str, *, allow_network: bool, replace: bool = False) -> ReleaseResult:
        if not allow_network:
            raise ReleaseError("Explicit --allow-network permission is required")
        if scanner == "semgrep":
            return self.semgrep_guidance()  # never forces an incompatible upgrade
        with operation_lock(self.paths):
            return self._prepare_locked(scanner, replace=replace)

    def _prepare_locked(self, scanner: str, *, replace: bool) -> ReleaseResult:
        runner = _load_runner(self.paths)
        manifest = runner.load_manifest(self.paths.manifest)
        old = runner.verified_tool(manifest, scanner)
        if old["distribution"] != "release-archive":
            raise ReleaseError("Native publisher release archive expected")
        existing = self._candidate(scanner)
        self.progress("Checking current official release metadata ...")
        payload = self.fetcher(RELEASE_SOURCES[scanner][1])
        version = str(payload.get("tag_name", "")).removeprefix("v")
        if payload.get("draft") or payload.get("prerelease") or _version_tuple(version) is None:
            raise ReleaseError("Publisher release is not a verified stable three-part version")
        if _version_tuple(version) <= _version_tuple(old["version"]):
            return ReleaseResult(scanner, "up-to-date", "Installed/approved release is current or newer", version=old["version"])
        old_url = old.get("artifact_url", "")
        if old["version"] not in old_url or not old_url.startswith(f"https://github.com/{self._official_repo(scanner)}/releases/download/"):
            raise ReleaseError("Current publisher archive URL does not match official release template")
        expected_url = old_url.replace(old["version"], version)
        filename = urllib.parse.urlparse(expected_url).path.rsplit("/", 1)[-1]
        assets = payload.get("assets") or []
        matches = [a for a in assets if isinstance(a, dict) and a.get("name") == filename and a.get("browser_download_url") == expected_url]
        if len(matches) != 1:
            raise ReleaseError("Exact official platform asset is missing or ambiguous")
        asset = matches[0]
        digest = str(asset.get("digest", ""))
        if not digest.startswith("sha256:") or not HEX.fullmatch(digest.removeprefix("sha256:")):
            raise ReleaseError("Publisher did not provide GitHub-computed SHA-256. Cannot auto-approve")
        artifact_digest = digest.removeprefix("sha256:")
        size = asset.get("size")
        if type(size) is not int or not 1 <= size <= MAX_BYTES:
            raise ReleaseError("Publisher artifact size missing or outside limit")
        destination = self._candidate(scanner)
        if existing.exists() and not replace and not (existing / "approved.json").exists():
            try:
                self.progress("Rechecking cached archive against official publisher digest ...")
                reused = self.verify(scanner, probe_candidate=False)
                if reused.version != version or reused.artifact_digest != artifact_digest or reused.download_bytes != size:
                    raise ReleaseError("Cached candidate differs from current publisher metadata")
                # Probe only after the current official artifact matches the cache.
                self.probe(existing / "binary", old["version_argument"], version)
                return ReleaseResult(scanner, "prepared", "Reusing publisher-reverified candidate",
                                     digest=reused.digest, version=reused.version, download_bytes=reused.download_bytes,
                                     artifact_digest=reused.artifact_digest)
            except (OSError, ValueError) as exc:
                raise ReleaseError("Candidate exists; refresh and re-download official artifact") from exc
        if destination.exists() or destination.is_symlink():
            if destination.is_symlink() or not destination.is_dir():
                raise ReleaseError("Refusing unsafe candidate directory")
            if not replace and not (destination / "approved.json").exists():
                raise ReleaseError("Candidate exists; use --replace-candidate after reviewing it")
        manifest_digest = _hash(self.paths.manifest)
        with tempfile.TemporaryDirectory(prefix=f"{scanner}-staging-", dir=self._base()) as tmp:
            staging = Path(tmp)
            staging.chmod(0o700)
            self.progress("Downloading selected official platform artifact ...")
            self.downloader(expected_url, staging / "artifact", expected=artifact_digest)
            _regular(staging / "artifact", max_bytes=MAX_BYTES)
            if (staging / "artifact").stat().st_size != size or _hash(staging / "artifact") != artifact_digest:
                raise ReleaseError("Staged artifact differs from publisher size/digest")
            self.progress("Verifying publisher checksum, executable and version ...")
            binary_name = old["binary"]
            _extract(staging / "artifact", binary_name, staging / "binary")
            self.probe(staging / "binary", old["version_argument"], version)
            evidence = {
                "schema": "sentinel-release-v1", "scanner": scanner, "version": version,
                "previous_version": old["version"], "manifest_sha256": manifest_digest,
                "artifact_url": expected_url, "artifact_sha256": artifact_digest,
                "binary_sha256": _hash(staging / "binary"), "size_bytes": size,
                "binary": binary_name, "version_argument": old["version_argument"],
                "prepared_at": datetime.now(timezone.utc).isoformat(),
                "source": RELEASE_SOURCES[scanner][1],
            }
            evidence["candidate_sha256"] = hashlib.sha256(_canonical(evidence)).hexdigest()
            _private_file(staging / "candidate.json", json.dumps(evidence, indent=2).encode() + b"\n")
            if destination.exists():
                if (destination / "approved.json").exists():
                    history = self._base() / "approved-history"
                    if history.is_symlink():
                        raise ReleaseError("Refusing symlinked approved candidate archive")
                    history.mkdir(mode=0o700, exist_ok=True)
                    previous = json.loads((destination / "candidate.json").read_text(encoding="utf-8"))
                    if _version_tuple(str(previous.get("version", ""))) is None or not HEX.fullmatch(str(previous.get("candidate_sha256", ""))):
                        raise ReleaseError("Invalid previously approved candidate identity")
                    key = f"{scanner}-{previous['version']}-{previous['candidate_sha256'][:12]}"
                    archive = history / key
                    if archive.exists() or archive.is_symlink():
                        raise ReleaseError("Approved candidate evidence already archived; manual review needed")
                    destination.rename(archive)
                else:
                    shutil.rmtree(destination)
            shutil.copytree(staging, destination)
            destination.chmod(0o700)
        return ReleaseResult(scanner, "prepared", f"Publisher SHA-256 and executable version verified; {size:,} bytes", digest=evidence["candidate_sha256"], version=version, download_bytes=size, artifact_digest=artifact_digest)

    @staticmethod
    def _official_repo(scanner: str) -> str:
        return ARTIFACT_SOURCES[scanner].removeprefix("github.com/").removesuffix("/releases/download/")

    def verify(self, scanner: str, *, probe_candidate: bool = True) -> ReleaseResult:
        destination = self._candidate(scanner)
        if destination.is_symlink() or not destination.is_dir():
            raise ReleaseError("No safe prepared candidate exists")
        entry = destination / "candidate.json"
        artifact, binary = destination / "artifact", destination / "binary"
        for path, maximum in ((entry, 16 * 1024), (artifact, MAX_BYTES), (binary, MAX_BINARY)):
            _regular(path, max_bytes=maximum)
        evidence = json.loads(entry.read_text(encoding="utf-8"))
        if not isinstance(evidence, dict):
            raise ReleaseError("Invalid candidate evidence")
        claimed_digest = evidence.get("candidate_sha256")
        content = {key: value for key, value in evidence.items() if key != "candidate_sha256"}
        if not isinstance(claimed_digest, str) or not HEX.fullmatch(claimed_digest) or hashlib.sha256(_canonical(content)).hexdigest() != claimed_digest:
            raise ReleaseError("Candidate metadata digest mismatch")
        if evidence.get("schema") != "sentinel-release-v1" or evidence.get("scanner") != scanner:
            raise ReleaseError("Wrong candidate identity")
        required_strings = ("version", "previous_version", "manifest_sha256", "artifact_url",
                            "artifact_sha256", "binary_sha256", "binary", "version_argument")
        if any(not isinstance(evidence.get(name), str) or not evidence[name] for name in required_strings):
            raise ReleaseError("Incomplete candidate identity or artifact provenance")
        if _version_tuple(evidence["version"]) is None or _version_tuple(evidence["previous_version"]) is None:
            raise ReleaseError("Invalid candidate version")
        if type(evidence.get("size_bytes")) is not int or evidence["size_bytes"] <= 0 or evidence["size_bytes"] > MAX_BYTES:
            raise ReleaseError("Invalid publisher asset size")
        if artifact.stat().st_size != evidence["size_bytes"]:
            raise ReleaseError("Downloaded artifact size differs from publisher metadata")
        if not HEX.fullmatch(str(evidence.get("artifact_sha256", ""))) or _hash(artifact) != evidence["artifact_sha256"]:
            raise ReleaseError("Candidate artifact hash mismatch")
        if not HEX.fullmatch(str(evidence.get("binary_sha256", ""))) or _hash(binary) != evidence["binary_sha256"]:
            raise ReleaseError("Candidate executable hash mismatch")
        if not HEX.fullmatch(str(evidence.get("manifest_sha256", ""))) or _hash(self.paths.manifest) != evidence["manifest_sha256"]:
            raise ReleaseError("Approved manifest changed since candidate preparation; re-prepare")
        runner = _load_runner(self.paths)
        manifest = runner.load_manifest(self.paths.manifest)
        approved = runner.verified_tool(manifest, scanner)
        if approved["version"] != evidence["previous_version"] or approved["binary"] != evidence["binary"]:
            raise ReleaseError("Candidate no longer matches approved scanner")
        expected_url = approved["artifact_url"].replace(approved["version"], evidence["version"])
        if (approved["version"] not in approved["artifact_url"] or evidence["artifact_url"] != expected_url
                or not expected_url.startswith(f"https://github.com/{self._official_repo(scanner)}/releases/download/")):
            raise ReleaseError("Publisher URL differs from official approved release template")
        if evidence["version_argument"] != approved["version_argument"] or evidence["source"] != RELEASE_SOURCES[scanner][1]:
            raise ReleaseError("Candidate executable/provenance settings changed")
        if _version_tuple(evidence["version"]) <= _version_tuple(approved["version"]):
            raise ReleaseError("Candidate is not a newer approved release")
        # Verify the executable actually comes from the digest-bound archive,
        # rather than trusting a self-consistent local candidate JSON alone.
        with tempfile.TemporaryDirectory(prefix="sentinel-verify-", dir=self._base()) as tmp:
            extracted = Path(tmp) / "binary"
            _extract(artifact, evidence["binary"], extracted)
            if _hash(extracted) != evidence["binary_sha256"]:
                raise ReleaseError("Candidate executable differs from publisher archive")
        if probe_candidate:
            self.probe(binary, evidence["version_argument"], evidence["version"])
        return ReleaseResult(scanner, "verified", f"Official release {evidence['version']} verified; {evidence['size_bytes']:,} bytes", digest=claimed_digest, version=evidence["version"], download_bytes=evidence["size_bytes"], artifact_digest=evidence["artifact_sha256"])

    def activate(self, scanner: str, *, sha256: str, yes: bool) -> ReleaseResult:
        if not yes or not HEX.fullmatch(sha256):
            raise ReleaseError("Explicit approval and reviewed 64-character candidate digest required")
        with operation_lock(self.paths):
            self.progress("Rechecking selected candidate and activating verified release ...")
            reviewed = self.verify(scanner)
            if reviewed.digest != sha256:
                raise ReleaseError("Reviewed digest differs from verified candidate")
            dest = self._candidate(scanner)
            evidence = json.loads((dest / "candidate.json").read_text(encoding="utf-8"))
            original = self.paths.manifest.read_bytes()
            manifest = json.loads(original)
            item = manifest["tools"][scanner]
            platform_key = self._platform_key()
            platform_entry = item["platforms"][platform_key]
            # Per-platform version prevents changing CI approvals for other operating systems.
            platform_entry.update({"version": evidence["version"], "artifact_url": evidence["artifact_url"],
                                   "artifact_sha256": evidence["artifact_sha256"],
                                   "binary_sha256": evidence["binary_sha256"],
                                   "verification_state": "verified"})
            candidate_manifest = json.dumps(manifest, indent=2, ensure_ascii=True).encode() + b"\n"
            # Install uses the same pre-approved exact bytes, not a second network download.
            cache = self.paths.tools / "artifact-cache"
            if cache.is_symlink():
                raise ReleaseError("Refusing symlinked artifact cache")
            cache.mkdir(mode=0o700, exist_ok=True)
            cache.chmod(0o700)
            cached = cache / evidence["artifact_sha256"]
            if cached.is_symlink():
                raise ReleaseError("Refusing symlinked cached artifact")
            if not cached.exists() or _hash(cached) != evidence["artifact_sha256"]:
                _copy_private(dest / "artifact", cached, expected=evidence["artifact_sha256"])
            if _hash(cached) != evidence["artifact_sha256"]:
                raise ReleaseError("Prepared artifact cache failed SHA-256 verification")
            # Record candidate approval before starting installation so a
            # post-install evidence-write failure cannot orphan a good binary.
            approval = dest / "approved.json"
            _private_file(approval, json.dumps({"approved_candidate_sha256": sha256,
                "approved_at": datetime.now(timezone.utc).isoformat(), "installed_version": evidence["version"]}).encode())
            try:
                _private_file(self.paths.manifest, candidate_manifest)
                service = UpdateService(self.paths)
                outcome: InstallResult = service._install_locked(scanner, update=True, repair=True)
                if outcome.state != "installed":
                    service._record_update(scanner, outcome, update=True)
                    raise ReleaseError(f"New scanner failed installation: {outcome.message}")
            except (Exception, KeyboardInterrupt):
                self.progress("Restoring previous approved manifest ...")
                _private_file(self.paths.manifest, original)
                approval.unlink(missing_ok=True)
                raise
            # Operation-history failure cannot invalidate an already installed
            # and verified executable or revert its approved manifest.
            service._record_update(scanner, outcome, update=True)
            return ReleaseResult(scanner, "installed", f"Approved and installed publisher-verified {evidence['version']} (cached artifact reused)", digest=sha256, version=evidence["version"])

    @staticmethod
    def _platform_key() -> str:
        import platform
        system = platform.system().lower()
        machine = platform.machine().lower()
        architecture = "arm64" if machine in {"aarch64", "arm64"} else "amd64" if machine in {"amd64", "x86_64"} else machine
        return f"{system}-{architecture}"
