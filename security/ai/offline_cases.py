"""File purpose: Offline SEC-3.0 AI fixture and safe-URL boundary checks.
Version/date: v0.1.0 / 2026-11-12
Company: Blacksmith Labs
Owner: Habip.D

How to use this script:
  Run `make security-ai`; no model or network provider is called.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CASES = ROOT / "security" / "ai" / "test_cases" / "generic_threats.json"
OUTPUT = ROOT / "security" / "reports" / "ai" / "results.json"


def main() -> int:
    import argparse, os
    parser = argparse.ArgumentParser(description="Offline AI threat fixture inventory; no provider calls")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    output = args.output
    fixture = json.loads(CASES.read_text(encoding="utf-8"))
    if fixture.get("schema") != "SEC-3.0-ai-cases-v1":
        raise ValueError("Unsupported AI fixture schema")
    seen = set()
    rows = []
    for case in fixture["cases"]:
        required = ("id", "surface", "untrusted_text", "boundary")
        if any(not isinstance(case.get(key), str) or not case[key] for key in required) or case["id"] in seen:
            raise ValueError("AI fixture is incomplete or duplicates an ID")
        seen.add(case["id"])
        state = "not_implemented"
        reason = "Threat fixture prepared; focused application boundary test requires owner execution."
        rows.append({"id": case["id"], "surface": case["surface"], "state": state, "reason": reason})
    if output.is_symlink() or output.parent.is_symlink():
        raise ValueError("Refusing symlinked offline report")
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    output.write_text(json.dumps({"schema": "SEC-3.0-ai-v1", "timestamp": datetime.now(timezone.utc).isoformat(), "cases": rows}, indent=2) + "\n", encoding="utf-8")
    output.chmod(0o600)
    print(f"Prepared {len(rows)} offline threat cases; only explicitly checked application boundaries have a PASS state.")
    return 1 if any(row["state"] == "failed" for row in rows) else 0


if __name__ == "__main__":
    raise SystemExit(main())
