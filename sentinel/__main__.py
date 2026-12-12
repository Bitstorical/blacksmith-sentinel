"""File purpose: `python -m sentinel` entry point for CLI and terminal menu.
Version/date: v0.1.0 / 2026-11-12
Company: Blacksmith Labs
Owner: Habip.D

How to use this script:
  From repository root: `python3 -m sentinel` or `python3 -m sentinel --help`.
"""

import sys

if sys.version_info < (3, 11):
    print("Blacksmith Sentinel requires Python 3.11+.", file=sys.stderr)
    raise SystemExit(2)

from sentinel.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
