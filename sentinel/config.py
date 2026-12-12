"""File purpose: Independent installation and project path contexts.
Version/date: SENT-STD.2 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

Paths.root is the trusted installation root. ProjectContext binds scan scope and
report destinations independently of scanner lifecycle operations.
"""
from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from pathlib import Path


class ProjectPathError(ValueError):
    """Invalid or unsafe project selection."""


@dataclass(frozen=True)
class ProjectContext:
    scan_root: Path
    project_id: str
    display_name: str

    @classmethod
    def resolve(cls, target: Path, installation: Path, *, base: Path) -> "ProjectContext":
        raw = os.fspath(target)
        if not raw or any(ord(c) < 32 or ord(c) == 127 for c in raw):
            raise ProjectPathError("Invalid project path")
        try:
            target = Path(target).expanduser()
            root = (target if target.is_absolute() else base / target).resolve(strict=True)
        except (OSError, RuntimeError, ValueError) as exc:
            raise ProjectPathError("Project directory does not exist or cannot be resolved") from exc
        installation = installation.resolve(strict=True)
        if not root.is_dir():
            raise ProjectPathError("Project target must be a directory")
        if root == Path(root.anchor) or root == Path.home().resolve():
            raise ProjectPathError("Filesystem root and home directory are not valid scan targets")
        if root == installation or root.is_relative_to(installation):
            raise ProjectPathError("Project target cannot be the Sentinel installation or its descendants")
        if not os.access(root, os.R_OK | os.X_OK):
            raise ProjectPathError("Project directory is not readable")
        if any(ord(c) < 32 or ord(c) == 127 for c in str(root)):
            raise ProjectPathError("Invalid canonical project path")
        # Stable for aliases of the same canonical folder; names alone never identify reports.
        project_id = hashlib.sha256(os.fsencode(root)).hexdigest()
        display = re.sub(r"[^A-Za-z0-9._-]", "-", root.name).strip(".-")[:64] or "project"
        return cls(root, project_id, display)


@dataclass(frozen=True)
class Paths:
    root: Path
    # Direct construction is the existing embedded API; preserve it for trusted
    # legacy callers/tests. Public discovery always uses standalone mode unless
    # the explicit transitional compatibility switch is selected.
    project: ProjectContext | None = None
    standalone: bool = False
    project_error: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "root", self.root.resolve())
        if self.project is not None:
            if not self.standalone:
                raise ProjectPathError("A separate project requires standalone mode")
            if ProjectContext.resolve(self.project.scan_root, self.root, base=self.root) != self.project:
                raise ProjectPathError("Project context does not match its canonical path")

    @classmethod
    def discover(cls, *, target: str | Path | None = None, legacy_layout: bool = False,
                 base: Path | None = None) -> "Paths":
        root = Path(__file__).resolve().parent.parent
        if legacy_layout:
            if target is not None:
                raise ProjectPathError("Cannot combine an explicit project with legacy layout")
            return cls(root)
        if target is not None:
            return cls(root).with_project(target, base=base or Path.cwd())
        try:
            from sentinel.projects import load, select
            config = load(root)
            return select(root, config.get("active_project") or "default")
        except (OSError, ValueError) as exc:
            # Do not silently select another project; scanner management remains usable.
            return cls(root, standalone=True, project_error=str(exc))

    def with_project(self, target: str | Path, *, base: Path | None = None) -> "Paths":
        if isinstance(target, str) and not target.strip():
            raise ProjectPathError("Empty project path")
        project = ProjectContext.resolve(Path(target), self.root, base=base or Path.cwd())
        return Paths(self.root, project=project, standalone=True)

    @property
    def installation_root(self) -> Path:
        return self.root

    @property
    def scan_root(self) -> Path:
        if not self.standalone:
            return self.root
        if self.project is None:
            raise ProjectPathError(self.project_error or "No project selected")
        return self.project.scan_root

    @property
    def target_display(self) -> str:
        try:
            return str(self.scan_root)
        except ProjectPathError:
            return "Not selected — " + (self.project_error or "Select a project")

    def require_legacy_execution(self) -> None:
        """Validate the project context before scan/report operations (legacy API name)."""
        if self.standalone:
            _ = self.scan_root

    @property
    def security(self) -> Path:
        return self.root / "security"

    @property
    def runner(self) -> Path:
        return self.security / "scripts" / "security_runner.py"

    @property
    def bootstrap(self) -> Path:
        return self.security / "scripts" / "scanner_bootstrap.py"

    @property
    def manifest(self) -> Path:
        return self.security / "configs" / "tools.json"

    @property
    def reports(self) -> Path:
        # Legacy evidence store; not used by standalone report consumers.
        return self.security / "reports"

    @property
    def operation_directory(self) -> Path:
        # Keep the existing installation-wide lock location for compatibility.
        return self.reports / "sentinel"

    @property
    def project_report_root(self) -> Path:
        if not self.standalone:
            return self.reports
        if self.project is None:
            raise ProjectPathError("No project selected")
        base = self.root / "reports"
        result = base / f"{self.project.display_name}--{self.project.project_id}"
        if base.is_symlink() or result.is_symlink():
            raise ProjectPathError("Refusing symlinked report root")
        return result

    @property
    def tools(self) -> Path:
        return self.security / ".tools"

    @property
    def tool_bin(self) -> Path:
        return self.tools / "bin"

    @property
    def scan_targets(self) -> Path:
        return self.security / "configs" / "scan-targets.json"

    def profile_reports(self, profile: str | None = None) -> Path:
        self.require_legacy_execution()
        if self.standalone:
            if profile is not None:
                from sentinel.targets import resolve_profile
                resolve_profile(self.scan_root, profile)
            base = self.project_report_root
            result = base / "latest" if profile is None else base / "profiles" / profile
            for p in (result, result.parent):
                if p.is_symlink(): raise ProjectPathError("Refusing symlinked report directory")
            return result
        from sentinel.targets import report_directory
        return report_directory(self.root, profile)

    @property
    def sentinel_history(self) -> Path:
        self.require_legacy_execution()
        return (self.project_report_root if self.standalone else self.reports) / "sentinel" / "history.jsonl"

    def environment(self) -> dict[str, str]:
        env = dict(os.environ)
        # Keep application interpreter and verified tools independent of target.
        for name in ("RUNNER_TEMP", "GITHUB_PATH", "PYTHONHOME", "PYTHONPATH", "PYTHONUSERBASE", "SENTINEL_CALLER_CWD", "VIRTUAL_ENV"):
            env.pop(name, None)
        env["PATH"] = os.pathsep.join((str(self.tool_bin), env.get("PATH", "")))
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONNOUSERSITE"] = "1"
        return env

    def validate(self) -> list[str]:
        missing = []
        for path in (self.security, self.runner, self.bootstrap, self.manifest):
            if not path.exists():
                missing.append(str(path.relative_to(self.root)))
        return missing
