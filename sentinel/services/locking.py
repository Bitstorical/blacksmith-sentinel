"""File purpose: Prevent overlapping Sentinel scanner/update operations on one checkout.
Version/date: v0.2.0 / 2026-11-12
Company: Blacksmith Labs
Owner: Habip.D

How to use this script:
  `with operation_lock(paths): ...` around an interactive or CLI operation.
"""

from __future__ import annotations

import fcntl
import os
from contextlib import contextmanager

from sentinel.config import Paths


class OperationBusy(RuntimeError):
    """An independent Sentinel process holds the local scanner/update lock."""


@contextmanager
def operation_lock(paths: Paths):
    destination = paths.operation_directory
    if paths.reports.is_symlink() or destination.is_symlink():
        raise OperationBusy("Refusing a symlinked report/operation directory")
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    destination.chmod(0o700)
    lock = destination / "operation.lock"
    if lock.is_symlink():
        raise OperationBusy("Refusing a symlinked operation lock")
    fd = os.open(lock, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise OperationBusy("Another Sentinel scan/update is already active in this installation") from exc
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
