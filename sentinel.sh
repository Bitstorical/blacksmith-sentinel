#!/bin/sh
# File purpose: Independent launcher for Blacksmith Sentinel.
# Version/date: SENT-STD.2 / 2026-12-12
# Company: Blacksmith Labs
# Owner: Habip.D
set -eu
# Resolve relative CLI targets against the original caller directory.
SENTINEL_CALLER_CWD=$(pwd -P)
export SENTINEL_CALLER_CWD
cd "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
unset PYTHONHOME PYTHONPATH PYTHONUSERBASE VIRTUAL_ENV
export PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1
if [ -x ./.sentinel/venv/bin/python ]; then
    python=./.sentinel/venv/bin/python
elif command -v python3 >/dev/null 2>&1; then
    python=python3
else
    printf '%s\n' 'Blacksmith Sentinel requires Python 3.11+; no interpreter found.' >&2
    exit 2
fi
if ! "$python" -c 'import sys, tomllib; sys.exit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
    printf '%s\n' 'Blacksmith Sentinel requires a working Python 3.11+ runtime.' >&2
    exit 2
fi
# No application dependencies or scanner installations are performed by the launcher.
if [ "${1:-}" = "--runner" ]; then
    exec "$python" -B -m sentinel "$@"
fi
exec "$python" -m sentinel "$@"
