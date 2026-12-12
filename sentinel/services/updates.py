"""File purpose: One-at-a-time approved scanner installation/update with rollback.
Version/date: SENT-STD.2.1 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

How to use this script:
  `python3 -m sentinel install gitleaks` or `update gitleaks` after owner approval.
  This adapter delegates all downloads and integrity checks to scanner_bootstrap.py.
"""

from __future__ import annotations

import os
import hashlib
import subprocess
import json
import uuid
import re
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from sentinel import SCANNERS
from sentinel.config import Paths
from sentinel.services.process import Outcome, execute
from sentinel.services.locking import operation_lock
from sentinel.services.versions import VersionService, _load_runner


@dataclass
class InstallResult:
    scanner: str
    state: str
    message: str
    outcome: Outcome | None = None
    diagnostic: str = ""


class UpdateService:
    def __init__(self, paths: Paths, *, executor: Callable = execute):
        self.paths = paths
        self.executor = executor

    def install(self, scanner: str, *, update: bool = False, repair: bool = False) -> InstallResult:
        if scanner not in SCANNERS:
            raise ValueError("Only one approved primary scanner may be installed at a time")
        with operation_lock(self.paths):
            result = self._install_locked(scanner, update=update, repair=repair)
            self._record_update(scanner, result, update=update)
            return result

    def _record_update(self, scanner: str, result: InstallResult, *, update: bool) -> None:
        """Store bounded update metadata, never installation stdout or secrets."""
        try:
            stamp = datetime.now(timezone.utc)
            run_id = stamp.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
            entry = {"schema": "sentinel-run-v1", "id": run_id, "timestamp": stamp.isoformat(),
                     "target": ("update:" if update else "install:") + scanner,
                     "state": result.state, "exit_code": result.outcome.exit_code if result.outcome else None,
                     "elapsed_seconds": round(result.outcome.elapsed, 2) if result.outcome else 0.0,
                     "report_generated": False, "diagnostic": result.diagnostic}
            destination = self.paths.sentinel_history
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            destination.parent.chmod(0o700)
            if destination.is_symlink():
                raise OSError("Refusing symlinked update-history file")
            fd = os.open(destination, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as writer:
                writer.write(json.dumps(entry, separators=(",", ":")) + "\n")
            destination.chmod(0o600)
            runs = destination.parent / "runs"
            runs.mkdir(mode=0o700, exist_ok=True)
            path = runs / f"{run_id}.json"
            path.write_text(json.dumps(entry, indent=2) + "\n", encoding="utf-8")
            path.chmod(0o600)
            md = destination.parent / "last-operation.md"
            md.write_text(f"# Blacksmith Sentinel — Latest Operation\n\nRun ID: `{run_id}`\n"
                          f"Time (UTC): {entry['timestamp']}\nSelected action: **{entry['target']}**\n"
                          f"Result: **{entry['state']}**\n\nUpdate operations do not run security scans.\n", encoding="utf-8")
            md.chmod(0o600)
        except OSError as exc:
            print(f"Warning: update history was not recorded ({type(exc).__name__})", file=sys.stderr)

    def _diagnostic_identity(self, scanner: str) -> tuple | None:
        path = self.paths.tools / f"last-bootstrap-{scanner}.json"
        try:
            if path.is_symlink() or not path.is_file():
                return None
            st = path.stat()
            return st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size
        except OSError:
            return None

    def bootstrap_diagnostic(self, scanner: str, *, before: tuple | None = None,
                             version: str | None = None, fresh_only: bool = False) -> str:
        """Read bounded, fixed-format diagnostic evidence; never print raw child output."""
        if scanner not in SCANNERS:
            return ""
        path = self.paths.tools / f"last-bootstrap-{scanner}.json"
        try:
            identity = self._diagnostic_identity(scanner)
            if identity is None or identity[-1] > 8192 or (fresh_only and identity == before):
                return ""
            data = json.loads(path.read_text(encoding="utf-8"))
            if (data.get("schema") != "sentinel-bootstrap-diagnostic-v1" or data.get("scanner") != scanner
                    or (version is not None and data.get("version") != version)):
                return ""
            values = [data.get(key) for key in ("stage", "code", "state", "rollback")]
            if any(not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", value) for value in values):
                return ""
            label = str(data.get("version", ""))
            prefix = f"version={label}; " if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", label) else ""
            summary = prefix + f"stage={values[0]}; reason={values[1]}; bootstrap={values[2]}; bootstrap_rollback={values[3]}"
            # Never render arbitrary child output. Version evidence is optional
            # for backwards compatibility with the earlier diagnostic schema.
            probe = data.get("version_probe")
            if scanner == "semgrep" and isinstance(probe, dict):
                status = probe.get("status")
                if status in ("recognized", "unrecognized_output", "empty_output", "ambiguous_output", "nonstable_version", "oversized_output"):
                    summary += f"; version_probe={status}"
                observed = probe.get("reported_version")
                if status == "recognized" and isinstance(observed, str) and re.fullmatch(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}", observed):
                    summary += f"; observed_version={observed}"
            return summary
        except (OSError, ValueError, AttributeError, TypeError):
            return ""

    @staticmethod
    def _remove(path: Path) -> None:
        if path.is_symlink() or path.is_file():
            path.unlink()
        elif path.exists():
            shutil.rmtree(path)

    def _restore_approved_semgrep_lock(self, runner, manifest: dict) -> bool:
        """Repair exact approved bytes only; never generate or approve a new digest."""
        try:
            item = runner._platform_item(manifest["tools"]["semgrep"])
            digest, relative = item["artifact_sha256"], item["requirements_ci"]
            base = self.paths.security / "configs" / "semgrep"
            if (item.get("verification_state") != "verified" or item.get("distribution") != "pypi-locked"
                    or not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest)
                    or not isinstance(relative, str) or not relative.startswith("security/configs/semgrep/")
                    or not relative.endswith(".txt")):
                return False
            target = self.paths.root / relative
            if (base.is_symlink() or not base.is_dir() or target.parent.resolve() != base.resolve()
                    or target.is_symlink() or (target.exists() and not target.is_file())):
                return False
            candidate = self.paths.tools / "release-candidates" / "semgrep" / "requirements.txt"
            data = None
            if (not self.paths.tools.is_symlink() and not candidate.parent.parent.is_symlink()
                    and not candidate.parent.is_symlink() and not candidate.is_symlink()
                    and candidate.is_file() and candidate.stat().st_size <= 512 * 1024):
                raw = candidate.read_bytes()
                if hashlib.sha256(raw).hexdigest() == digest:
                    data = raw
            if data is None and (self.paths.root / ".git").exists():
                # A tracked approved lock can be recovered without editing the
                # manifest or trusting the current, possibly modified worktree.
                git = subprocess.run(["git", "show", "HEAD:" + relative], cwd=self.paths.root,
                                     capture_output=True, timeout=5, check=False, env=self.paths.environment())
                if (git.returncode == 0 and len(git.stdout) <= 512 * 1024
                        and hashlib.sha256(git.stdout).hexdigest() == digest):
                    data = git.stdout
            if data is None:
                return False
            # The digest is independently pinned in the approved manifest.
            # Never write an arbitrary file or accept self-computed replacement pins.
            fd, filename = tempfile.mkstemp(prefix=".sentinel-approved-lock-", suffix=".txt", dir=base)
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(filename, target)
            finally:
                Path(filename).unlink(missing_ok=True)
            return True
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            return False

    def _cached_semgrep_wheelhouse(self, item: dict) -> Path | None:
        """Reuse a complete exact approved cache for repair, not an unapproved candidate."""
        candidate = self.paths.tools / "release-candidates" / "semgrep"
        lock, wheels = candidate / "requirements.txt", candidate / "wheels"
        try:
            if (any(p.is_symlink() for p in (self.paths.tools, candidate.parent, candidate, lock, wheels))
                    or not lock.is_file() or lock.stat().st_size > 512 * 1024 or not wheels.is_dir()
                    or hashlib.sha256(lock.read_bytes()).hexdigest() != item["artifact_sha256"]):
                return None
            expected = set(re.findall(r"--hash=sha256:([a-f0-9]{64})", lock.read_text(encoding="utf-8")))
            files = list(wheels.iterdir())
            if not expected or len(files) != len(expected) or len(files) > 180:
                return None
            actual, total = set(), 0
            for wheel in files:
                if wheel.is_symlink() or not wheel.is_file() or wheel.suffix != ".whl" or wheel.stat().st_size > 110 * 1024 * 1024:
                    return None
                total += wheel.stat().st_size
                if total > 1024 * 1024 * 1024:
                    return None
                digest = hashlib.sha256()
                with wheel.open("rb") as handle:
                    for block in iter(lambda: handle.read(1024 * 1024), b""):
                        digest.update(block)
                actual.add(digest.hexdigest())
            return wheels if actual == expected else None
        except (OSError, ValueError, KeyError):
            return None

    def _install_locked(self, scanner: str, *, update: bool = False, wheelhouse: Path | None = None,
                        repair: bool = False) -> InstallResult:
        runner = _load_runner(self.paths)
        try:
            manifest = runner.load_manifest(self.paths.manifest)
            try:
                item = runner.verified_tool(manifest, scanner)
            except (OSError, ValueError, KeyError):
                if not (repair and scanner == "semgrep" and self._restore_approved_semgrep_lock(runner, manifest)):
                    raise
                item = runner.verified_tool(manifest, scanner)
            local = VersionService(self.paths).local((scanner,))[0]
        except (OSError, ValueError, KeyError) as exc:
            return InstallResult(scanner, "blocked", f"Installation not authorized: {type(exc).__name__}: {exc}. Use Scanner management for initial pinned Semgrep approval or exact approved repair. No integrity override is permitted.", diagnostic="approval_validation_failed")
        if local.ready and not repair:
            return InstallResult(scanner, "already ready", f"{scanner} {item['version']} is already installed and verified. No update performed.")
        if scanner == "semgrep":
            try:
                if hasattr(runner, "semgrep_runtime"):
                    runner.semgrep_runtime(item)
            except (OSError, ValueError, KeyError) as exc:
                return InstallResult(scanner, "blocked", str(exc), diagnostic="runtime_unavailable")
        if not self.paths.bootstrap.is_file():
            return InstallResult(scanner, "blocked", "Existing bootstrap script is missing", diagnostic="bootstrap_missing")
        tools, bin_dir = self.paths.tools, self.paths.tool_bin
        if tools.is_symlink() or bin_dir.is_symlink():
            return InstallResult(scanner, "blocked", "Refusing symlinked scanner installation directories", diagnostic="unsafe_installation_directory")
        tools.mkdir(parents=True, exist_ok=True, mode=0o700)
        tools.chmod(0o700)
        bin_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        binary_name = item["binary"]
        sources = [bin_dir / binary_name, tools / f"{binary_name}-receipt.json"]
        if scanner == "semgrep":
            sources.append(tools / "semgrep-venv")
        # Validate all inputs before moving anything. Keep the backup if rollback
        # fails; TemporaryDirectory would otherwise erase the last good copy.
        environment = self.paths.environment()
        for name in ("RUNNER_TEMP", "GITHUB_PATH", "SENTINEL_APPROVED_WHEELHOUSE"):
            environment.pop(name, None)
        if scanner == "semgrep" and wheelhouse is None:
            wheelhouse = self._cached_semgrep_wheelhouse(item)
        if scanner == "semgrep" and wheelhouse is not None:
            approved_wheelhouse = wheelhouse.resolve()
            if (wheelhouse.is_symlink() or not wheelhouse.is_dir()
                    or not approved_wheelhouse.is_relative_to(tools.resolve() / "release-candidates")
                    or ".." in wheelhouse.parts):
                return InstallResult(scanner, "blocked", "Unsafe Semgrep wheelhouse path", diagnostic="unsafe_wheelhouse")
            environment["SENTINEL_APPROVED_WHEELHOUSE"] = str(approved_wheelhouse)
        moved: list[tuple[Path, Path]] = []
        rollback_dir = None
        installing = False
        outcome = None
        diagnostic = ""
        before = self._diagnostic_identity(scanner)
        try:
            for src in sources:
                if not repair and src.is_symlink() and not src.resolve().is_relative_to(tools.resolve()):
                    raise OSError("Refusing unexpected external scanner symlink")
            rollback_dir = Path(tempfile.mkdtemp(prefix=f"sentinel-rollback-{scanner}-", dir=tools))
            for src in sources:
                if src.exists() or src.is_symlink():
                    # Prefix the slot index to avoid any basename collision.
                    dest = rollback_dir / f"{len(moved)}-{src.name}"
                    src.rename(dest)
                    moved.append((src, dest))
            installing = True
            outcome = self.executor(
                [sys.executable, str(self.paths.bootstrap), scanner, "--local", "--progress"],
                cwd=self.paths.root, env=environment,
                title=f"Installing/updating {scanner} (approved artifact)", max_seconds=900,
            )
            diagnostic = self.bootstrap_diagnostic(scanner, before=before, version=item["version"], fresh_only=True)
            if outcome.exit_code == 0 and not outcome.cancelled and not outcome.timed_out:
                if VersionService(self.paths).local((scanner,))[0].ready:
                    try:
                        shutil.rmtree(rollback_dir)
                    except OSError:
                        print("Verified installation ready; private backup cleanup incomplete.", file=sys.stderr)
                    return InstallResult(scanner, "installed", f"Approved {scanner} {item['version']} verified and installed", outcome, diagnostic)
                diagnostic = diagnostic + "; readiness=failed" if diagnostic else "post_install_readiness_failed"
            if not diagnostic:
                diagnostic = "cancelled" if outcome.cancelled else "timeout" if outcome.timed_out else "bootstrap_exit_" + str(outcome.exit_code)
        except (OSError, ValueError, RuntimeError, KeyboardInterrupt) as exc:
            diagnostic = diagnostic or ("cancelled" if isinstance(exc, KeyboardInterrupt) else f"installation_{type(exc).__name__}")
        # Never delete an original path whose move failed. Only remove candidate
        # output after every original source was safely moved out of the way.
        try:
            if installing:
                for src in sources:
                    self._remove(src)
            for src, dest in reversed(moved):
                dest.rename(src)
            if rollback_dir is not None:
                shutil.rmtree(rollback_dir)
        except OSError:
            # The operator can retry Repair from the approved release inside the
            # console. Keep any surviving backup bytes for exceptional recovery.
            return InstallResult(scanner, "failed", f"{scanner}: {diagnostic}. Rollback incomplete; private recovery files preserved. Use Sentinel Repair approved scanner, or keep the scanner blocked if repair fails.", outcome, diagnostic + "; rollback_recovery_required")
        rollback = "Previous installation restored." if moved else "No previous installation was changed."
        return InstallResult(scanner, "failed", f"{scanner}: {diagnostic}. {rollback} Retry or repair from Scanner management.", outcome, diagnostic)
