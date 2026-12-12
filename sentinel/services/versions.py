"""File purpose: Read-only local readiness and official upstream version lookups.
Version/date: SENT-STD.2.1 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

How to use this script:
  `python3 -m sentinel versions check [scanner]` queries release metadata only.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from sentinel import SCANNERS
from sentinel.config import Paths

from sentinel.scanners import RELEASE_SOURCES, REGISTRY



@dataclass
class VersionRecord:
    scanner: str
    installed: str
    approved: str
    latest: str = "not checked"
    ready: bool = False
    integrity: str = "unverified"
    update: str = "unknown"
    source: str = ""
    error: str = ""
    pin_verified: bool = False
    runtime: str = "native"
    runtime_available: bool | None = None
    runtime_detail: str = ""


def _load_runner(paths: Paths):
    """Reuse SEC-3.1 tool_readiness; do not duplicate provenance checks."""
    if not paths.runner.is_file():
        raise FileNotFoundError(f"Missing SEC-3.1 runner: {paths.runner}")
    spec = importlib.util.spec_from_file_location("sentinel_sec31_runner", paths.runner)
    if spec is None or spec.loader is None:
        raise RuntimeError("SEC-3.1 runner cannot be imported")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _version_tuple(value: str) -> tuple[int, int, int] | None:
    value = value.removeprefix("v")
    # Compare only ordinary stable three-component versions; no speculative ordering.
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value):
        return None
    return tuple(map(int, value.split(".")))  # type: ignore[return-value]


def availability(installed: str, latest: str) -> str:
    if installed == "not installed":
        return "not installed"
    a, b = _version_tuple(installed), _version_tuple(latest)
    if a is None or b is None:
        return "unknown"
    return "update available" if b > a else "up to date" if b == a else "newer than upstream"


class VersionService:
    def __init__(self, paths: Paths, *, fetcher: Callable[[str], dict] | None = None):
        self.paths = paths
        self.fetcher = fetcher or self._fetch

    @staticmethod
    def _fetch(url: str) -> dict:
        # Fixed provider endpoints only; metadata lookup never downloads release artifacts.
        if url not in {item[1] for item in RELEASE_SOURCES.values()}:
            raise ValueError("Unapproved version metadata endpoint")
        request = urllib.request.Request(url, headers={"User-Agent": "Blacksmith-Sentinel/0.1 (+release-metadata-only)", "Accept": "application/json"})
        with urllib.request.urlopen(request, timeout=8) as response:
            if response.geturl().split("?", 1)[0] != url:
                raise ValueError("Unexpected release metadata redirect")
            if response.headers.get("Content-Length") and int(response.headers["Content-Length"]) > 2_000_000:
                raise ValueError("Release metadata exceeded 2 MB")
            data = response.read(2_000_001)
            if len(data) > 2_000_000:
                raise ValueError("Release metadata exceeded 2 MB")
        parsed = json.loads(data)
        if not isinstance(parsed, dict):
            raise ValueError("Invalid release metadata response")
        return parsed

    def local(self, selection: tuple[str, ...] = SCANNERS) -> list[VersionRecord]:
        # probe=True executes *only* each installed scanner's version command.
        runner = _load_runner(self.paths)
        manifest = runner.load_manifest(self.paths.manifest)
        rows = []
        keys = ("PATH", "RUNNER_TEMP", "GITHUB_PATH", "PYTHONHOME", "PYTHONPATH", "PYTHONUSERBASE")
        original = {key: os.environ.get(key) for key in keys}
        environment = self.paths.environment()
        for key in keys:
            if key in environment:
                os.environ[key] = environment[key]
            else:
                os.environ.pop(key, None)
        try:
            for name in selection:
                try:
                    item = runner._platform_item(manifest.get("tools", {}).get(name, {}))
                except (ValueError, KeyError) as exc:
                    rows.append(VersionRecord(name, "not available", "not selected", update="platform blocked",
                                              runtime="platform blocked", runtime_available=False, runtime_detail=str(exc)))
                    continue
                approved = item.get("version", "not selected")
                try:
                    state = runner.tool_readiness(manifest, name, probe=True)
                    present = state.get("installed", False)
                    ready = bool(state.get("execution_ready", False))
                    matched = state.get("version_matched", False)
                    integrity = "verified" if state.get("integrity_verified") else "unverified"
                    installed = str(approved) if matched else "present / unverified" if present else "not installed"
                    row = VersionRecord(name, installed, str(approved), ready=ready, integrity=integrity,
                                        pin_verified=bool(state.get("integrity_pin_verified")))
                    if REGISTRY[name].runtime_policy == "approved-python-lock" and hasattr(runner, "semgrep_runtime"):
                        try:
                            helper = runner._semgrep_lock_helper()
                            initial = item.get("verification_state") == "unverified"
                            if initial:
                                helper.platform_config(manifest)
                            else:
                                runner.verified_tool(manifest, name)
                            required = helper.runtime_version(item, initial=initial)
                            row.runtime = f"Python {required}"
                            runner.semgrep_runtime(item, initial=initial)
                            row.runtime_available = True
                        except (OSError, ValueError, KeyError, TypeError) as exc:
                            row.runtime_available = False
                            row.runtime_detail = str(exc)
                            row.runtime = row.runtime + " / blocked" if row.runtime != "native" else "approval blocked"
                        if row.runtime_available is False and not ready:
                            row.update = "runtime/approval blocked"
                    rows.append(row)
                except (OSError, ValueError, KeyError) as exc:
                    rows.append(VersionRecord(name, "unknown", str(approved), error=f"Local probe: {type(exc).__name__}"))
        finally:
            for key, value in original.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
        return rows

    def latest(self, rows: list[VersionRecord]) -> list[VersionRecord]:
        for row in rows:
            source, url = RELEASE_SOURCES[row.scanner]
            row.source = source
            try:
                payload = self.fetcher(url)
                if REGISTRY[row.scanner].release_channel == "PyPI":
                    version = (payload.get("info") or {}).get("version")
                else:
                    if payload.get("draft") or payload.get("prerelease"):
                        raise ValueError("Upstream release is not stable")
                    version = str(payload.get("tag_name", "")).removeprefix("v")
                if not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
                    raise ValueError("No stable version in release metadata")
                row.latest = version
                # Compare the approved version, not an unverified/missing executable.
                # A damaged installation can still be repaired independently of upstream.
                if not row.ready and _version_tuple(row.installed) is None and _version_tuple(row.approved) is not None:
                    row.update = "repair required" if row.pin_verified else "approval required"
                else:
                    row.update = availability(row.installed, version)
                    if row.update == "update available" and row.approved != version:
                        row.update = "review required"
            except (OSError, TimeoutError, ValueError, KeyError, urllib.error.URLError, json.JSONDecodeError) as exc:
                row.latest = "unavailable"
                row.update = "unknown"
                row.error = f"{source} lookup: {type(exc).__name__}"
            if row.runtime_available is False:
                row.update = "platform blocked" if row.runtime == "platform blocked" else "runtime/approval blocked"
        return rows
