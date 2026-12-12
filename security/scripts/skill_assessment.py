"""File purpose: Guard optional pre-install review of third-party agent skills.
Version/date: v0.1.0 / 2026-11-12
Company: Blacksmith Labs
Owner: Habip.D

How to use this script:
  Supply a local, separately downloaded skill directory to --path for manual
  review. This interface refuses execution until SkillSpector is pinned and
  its CLI adapter has been approved by the owner.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from security_runner import ConfigurationError, run_optional_tool


def inspect_local_skill(path: Path) -> int:
    if not path.is_dir() or not (path / "SKILL.md").is_file():
        raise ConfigurationError("A local skill directory with SKILL.md is required")
    return run_optional_tool("skillspector", {"skill_path": str(path)})


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--path", type=Path, required=True)
    args = parser.parse_args()
    try:
        return inspect_local_skill(args.path.resolve())
    except ConfigurationError as exc:
        print(f"SEC-3.0 SkillSpector check blocked: {exc}")
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
