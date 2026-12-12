"""File purpose: Guard optional staging-only SEC-3.0 active assessment requests.
Version/date: v0.1.0 / 2026-11-12
Company: Blacksmith Labs
Owner: Habip.D

How to use this script:
  Review security/POLICY.md, configure an exact staging host allowlist, then
  invoke manually with --tool, --target, and --acknowledge. Default is refusal.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
from pathlib import Path
from urllib.parse import urlsplit

from security_runner import ConfigurationError, ROOT, run_optional_tool


POLICY = ROOT / "security" / "configs" / "active-targets.json"


def authorize(tool: str, target: str, *, acknowledged: bool, environment: dict | None = None, policy_path: Path = POLICY) -> dict:
    env = environment if environment is not None else os.environ
    if tool not in {"nuclei", "strix"} or not acknowledged or env.get("SECURITY_ACTIVE_APPROVED") != "1":
        raise ConfigurationError("Active assessment needs an explicit tool, acknowledgement and SECURITY_ACTIVE_APPROVED=1")
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    if policy.get("environment") != "staging" or policy.get("enabled") is not True:
        raise ConfigurationError("Staging active-assessment policy is disabled")
    parsed = urlsplit(target)
    if parsed.scheme != "https" or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in {"", "/"}:
        raise ConfigurationError("Target must be an exact HTTPS staging origin")
    host = (parsed.hostname or "").lower()
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ConfigurationError("IP literal targets are not permitted")
    if not host or host not in policy.get("allowed_hosts", []) or host.endswith(".onrender.com"):
        raise ConfigurationError("Target is not in the reviewed staging allowlist")
    if type(policy.get("max_requests")) is not int or not 1 <= policy["max_requests"] <= 100 or type(policy.get("timeout_seconds")) is not int or not 1 <= policy["timeout_seconds"] <= 300:
        raise ConfigurationError("Active assessment budget must stay within SEC-3.0 bounds")
    return {"target": target, "max_requests": str(policy["max_requests"]), "timeout_seconds": str(policy["timeout_seconds"])}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tool", choices=("nuclei", "strix"), required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--acknowledge", action="store_true")
    args = parser.parse_args()
    try:
        values = authorize(args.tool, args.target, acknowledged=args.acknowledge)
        return run_optional_tool(args.tool, values, timeout_override=int(values["timeout_seconds"]))
    except ConfigurationError as exc:
        print(f"SEC-3.0 active assessment blocked: {exc}")
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
