"""File purpose: Explicit host capability boundary for standalone entry points.
Version/date: SENT-STD.3.10B / 2026-12-13
Company: Blacksmith Labs
Owner: Habip.D

This is a capability check, not scanner approval or platform qualification.
Keep POSIX security primitives mandatory until a reviewed native Windows port.
"""
from __future__ import annotations

import os
import sys

WINDOWS_GUIDANCE = (
    'Native Windows is not yet supported by Sentinel. Run the Linux installation '
    'inside WSL2, with its own approved Linux scanner artifacts, or use Linux/macOS. '
    'Native Windows qualification remains a release requirement.'
)


def host_error(platform_name: str, posix_capable: bool) -> str | None:
    if platform_name == 'win32':
        return WINDOWS_GUIDANCE
    if platform_name != 'darwin' and not platform_name.startswith('linux'):
        return 'Unsupported Sentinel host: only Linux and macOS execution backends are implemented.'
    if not posix_capable:
        return 'Required POSIX no-follow file and process primitives are unavailable; Sentinel will not bypass them.'
    return None


def require_supported_host() -> None:
    capable = (os.name == 'posix' and
               all(hasattr(os, key) for key in ('O_DIRECTORY', 'O_NOFOLLOW', 'O_NONBLOCK', 'killpg', 'fchmod')) and
               os.open in os.supports_dir_fd)
    message = host_error(sys.platform, capable)
    if message:
        print(message, file=sys.stderr)
        raise SystemExit(2)
