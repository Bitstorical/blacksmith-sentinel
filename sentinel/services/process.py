"""File purpose: Bounded, cancellable child execution with terminal-native status.
Version/date: SENT-STD.3.6 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

How to use this script:
  Internal process adapter; no scanners or installations start on import.
"""

from __future__ import annotations

import os
import re
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

SPINNER = ("|", "/", "-", "\\")
MAX_CAPTURE = 16 * 1024


@dataclass(frozen=True)
class Outcome:
    exit_code: int
    elapsed: float
    cancelled: bool = False
    timed_out: bool = False
    captured: str = ""


def _drain(pipe, pieces: list[bytes], progress_state: dict, allow_progress: bool = True) -> None:
    """Drain bounded diagnostics; read *only* our bootstrap's progress protocol."""
    stored = 0
    pending = b""
    try:
        while chunk := pipe.read(4096):
            if stored < MAX_CAPTURE:
                remaining = MAX_CAPTURE - stored
                pieces.append(chunk[:remaining])
                stored += min(remaining, len(chunk))
            pending += chunk
            while b"\n" in pending:
                line, pending = pending.split(b"\n", 1)
                if len(line) > 2048:
                    continue
                match = re.fullmatch(rb"SENTINEL_PROGRESS ([0-9]{1,12}) ([0-9]{1,12})\r?", line)
                if match and allow_progress:
                    done, total = map(int, match.groups())
                    if 0 <= done <= total and total:
                        progress_state.update(stage="download", done=done, total=total)
                stage = re.fullmatch(rb"SENTINEL_STAGE (download|verify|extract|install|done)\r?", line)
                if stage and allow_progress:
                    progress_state["stage"] = stage.group(1).decode("ascii")
                    if progress_state["stage"] != "download":
                        progress_state.pop("total", None)
            if len(pending) > 4096:
                pending = pending[-2048:]
    finally:
        pipe.close()


def _descendant_groups(root_pid: int) -> set[int]:
    """Find descendant process groups, including scanners launched in new sessions.

    If `ps` is unavailable, termination falls back to the direct child group.
    """
    try:
        completed = subprocess.run(["ps", "-eo", "pid=,ppid=,pgid="], capture_output=True, text=True, timeout=3, check=False)
        if completed.returncode:
            return set()
        nodes: dict[int, tuple[int, int]] = {}
        for line in completed.stdout.splitlines():
            fields = line.split()
            if len(fields) == 3:
                try:
                    pid, ppid, pgid = map(int, fields)
                    nodes[pid] = (ppid, pgid)
                except ValueError:
                    continue
        descendants = {root_pid}
        for _ in range(20):
            next_set = descendants | {pid for pid, (ppid, _) in nodes.items() if ppid in descendants}
            if next_set == descendants:
                break
            descendants = next_set
        return {nodes[pid][1] for pid in descendants if pid in nodes and nodes[pid][1] > 0}
    except (OSError, subprocess.TimeoutExpired):
        return set()


def _terminate(process: subprocess.Popen) -> None:
    if process.poll() is not None:
        return
    current_group = os.getpgrp() if hasattr(os, "getpgrp") else -1
    groups = _descendant_groups(process.pid)
    if hasattr(os, "getpgid"):
        try:
            groups.add(os.getpgid(process.pid))
        except ProcessLookupError:
            pass
    # Do not signal the Sentinel operator's own process group.
    groups.discard(current_group)
    for group in groups:
        try:
            os.killpg(group, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass
    # A scanner launched by SEC-3.1 can use a different process group from
    # the runner. Always attempt group-level escalation for surviving children.
    for group in groups:
        try:
            os.killpg(group, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    if process.poll() is None:
        try:
            process.kill()
            process.wait(timeout=2)
        except (OSError, subprocess.TimeoutExpired):
            pass


def execute(
    command: list[str], *, cwd: Path, env: dict[str, str], title: str,
    max_seconds: int, progress: Callable[[str, float], None] | None = None,
) -> Outcome:
    """Run a fixed argv command; capture only bounded diagnostic text in memory."""
    started = time.monotonic()
    try:
        process = subprocess.Popen(command, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   start_new_session=True, shell=False)
    except OSError as exc:
        return Outcome(2, time.monotonic() - started, captured=f"Execution failed ({type(exc).__name__})")
    pieces: list[bytes] = []
    progress_state: dict = {}
    reader = threading.Thread(target=_drain, args=(process.stdout, pieces, progress_state, title.startswith("Installing/updating")), daemon=True)
    reader.start()
    tty = sys.stdout.isatty() and os.environ.get("TERM", "") != "dumb"
    if not tty:
        print(f"{title}: running (limit {max_seconds}s)", flush=True)
    tick = 0
    try:
        while process.poll() is None:
            elapsed = time.monotonic() - started
            if elapsed > max_seconds:
                _terminate(process)
                return Outcome(124, elapsed, timed_out=True, captured=b"".join(pieces).decode("utf-8", "replace"))
            if progress:
                progress(title, elapsed)
            elif tty:
                glyph = SPINNER[tick % len(SPINNER)]
                # Indeterminate activity bar: no fake percent for scanner/installer work.
                cells = ["·"] * 12
                for offset in range(3):
                    cells[(tick + offset) % 12] = "="
                activity = "".join(cells)
                stage = progress_state.get("stage")
                total = progress_state.get("total")
                if stage == "download" and total:
                    pct = min(100, int(100 * progress_state.get("done", 0) / total))
                    cells = "#" * (pct // 5) + "-" * (20 - pct // 5)
                    activity = f"download [{cells}] {pct}%"
                elif stage:
                    activity = f"{stage} [{activity}]"
                sys.stdout.write(f"\r\033[2K  [{glyph}] {activity} {title}  ·  elapsed {int(elapsed)//60:02d}:{int(elapsed)%60:02d}  ·  Ctrl+C cancel")
                sys.stdout.flush()
            tick += 1
            time.sleep(0.15)
    except KeyboardInterrupt:
        _terminate(process)
        if tty:
            print("\r\033[2K", end="", flush=True)
        print(f"{title}: cancellation requested; child processes signalled", flush=True)
        reader.join(timeout=1)
        return Outcome(130, time.monotonic() - started, cancelled=True, captured=b"".join(pieces).decode("utf-8", "replace"))
    finally:
        if tty:
            sys.stdout.write("\r\033[2K")
            sys.stdout.flush()
    reader.join(timeout=2)
    return Outcome(int(process.returncode or 0), time.monotonic() - started, captured=b"".join(pieces).decode("utf-8", "replace"))


def safe_diagnostic(output: str) -> str:
    """Expose only known SEC runner status lines, never scanner snippets/secrets."""
    accepted = []
    for line in output.splitlines():
        if re.fullmatch(r"(?:semgrep|gitleaks|gitleaks-history|osv|zizmor|offline-ai): (?:completed|completed_with_findings|completed_partial|completed_partial_with_findings|scanner_error|configuration_error|disabled|skipped|timeout|cancelled)", line.strip()):
            accepted.append(line.strip())
        elif line.startswith("Verified scanners installed in "):
            accepted.append("Approved scanner bootstrap completed")
    return "; ".join(accepted[-8:])
