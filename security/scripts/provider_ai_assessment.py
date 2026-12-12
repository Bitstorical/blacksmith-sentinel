"""File purpose: Guard separately approved, provider-backed Garak assessment.
Version/date: v0.1.0 / 2026-11-12
Company: Blacksmith Labs
Owner: Habip.D

How to use this script:
  Keep disabled by default. After owner approval, set an isolated test account,
  reviewed request/token budgets, verified pin and argument template, then run
  this script explicitly. Never use production BYOK credentials.
"""

from __future__ import annotations

import json
import os

from security_runner import ConfigurationError, ROOT, run_optional_tool


POLICY = ROOT / "security" / "ai" / "garak" / "config.json"


def main() -> int:
    policy = json.loads(POLICY.read_text(encoding="utf-8"))
    if policy.get("enabled") is not True or policy.get("provider_backed") is not True:
        print("SEC-3.0 Garak is disabled")
        return 2
    if os.environ.get("SECURITY_AI_PROVIDER_APPROVED") != policy.get("required_operator_acknowledgement"):
        print("SEC-3.0 Garak requires explicit operator approval")
        return 2
    if not os.environ.get("SECURITY_AI_ISOLATED_ACCOUNT") or os.environ.get("APP_ENV") == "production" or os.environ.get("SECURITY_AI_USE_PRODUCTION_BYOK") == "1":
        print("SEC-3.0 Garak requires an isolated nonproduction account")
        return 2
    requests, tokens, timeout = policy.get("max_requests"), policy.get("max_total_tokens"), policy.get("timeout_seconds")
    if type(requests) is not int or not 1 <= requests <= 25 or type(tokens) is not int or not 1 <= tokens <= 25000 or type(timeout) is not int or not 1 <= timeout <= 300:
        print("SEC-3.0 Garak budget exceeds approved bounds")
        return 2
    try:
        return run_optional_tool("garak", {"case_file": str((ROOT / policy["case_file"]).resolve()), "max_requests": str(requests), "max_total_tokens": str(tokens)}, timeout_override=timeout)
    except (ConfigurationError, KeyError) as exc:
        print(f"SEC-3.0 Garak blocked: {exc}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
