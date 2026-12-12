# SENT-STD.3.3 — Generic security and code quality rules

File purpose: Implementation handover. Version/date: SENT-STD.3.3 / 2026-12-12. Company: Blacksmith Labs. Owner: Habip.D.

## Delivery

Incremental delta against cumulative SENT-STD.3.2. The existing local Semgrep pack is the actual config; no new scanner framework, installation changes, external rule packs or remote registry requests. All 13 IDs and existing candidate language contract remain stable. Six categories refined within existing rules (shell execution, YAML safe-loader exclusions, file access, dynamic SQL, outbound URL requests, dynamic evaluation). Gitleaks custom/default rules and other scanners remain unchanged. A broader library expansion was not assumed authorized in this milestone. No dedicated general code-quality pack is implemented.

## Integration

`sentinel/rule_inventory.py` and `security/configs/rule-inventory.json` expose a read-only exact-config catalog. `./sentinel.sh rules inspect [--json]` and option 13 / `targets discover` expose local counts. The SHA-256 consistency check refuses stale catalog descriptions, but does not sign or approve rules and does not replace the existing scanner integrity policy. The existing input fingerprint already includes the Semgrep config. Rerun Semgrep after upgrading.

## Validation and open gates

214 selected tests passed (eight new, 206 existing) with the scanner scripts directory on PYTHONPATH; see VALIDATION.md and supplied log. Native Semgrep was unavailable and actual pattern matching remains pending. Annotated fixture files for all existing rule IDs are included; use the managed scanner after verification as described in `security/docs/SENT-STD.3.3-rule-coverage.md`. Never execute the fixture source. Actual detection improvement, complete native scan coverage and original rule redistribution rights are not certified. See ROADMAP.md for remaining phases. Next: SENT-STD.3.4 scanner applicability and coverage detection.
