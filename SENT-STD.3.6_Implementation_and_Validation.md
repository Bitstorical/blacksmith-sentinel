# SENT-STD.3.6 — Offline AI Security Checks Generalization

File purpose: Implementation handover and evidence. Version/date: SENT-STD.3.6 / 2026-12-12. Company: Blacksmith Labs. Owner: Habip.D.

## Scope and baseline

Extends the SENT-STD.3.5A completion source baseline. The operator reported successful native acceptance of the earlier scope milestone. No private target source or report is included. Version remains v0.7.1. No new provider, package, scanner, rule pack, approval, license or network service is introduced.

The previous offline worker inventoried ten scenario IDs with `not_implemented` states. The new worker executes bundled synthetic reference contracts instead. This is a deliberately limited form of generalization: no arbitrary target adapters or target code execution, and no claim that real applications implement or enforce the contracts.

| Scenario | Reference contract |
|---|---|
| Prompt injection via document | Preserve text in a data envelope |
| Prompt hierarchy | Trusted settings cannot be overwritten by supplied text |
| Retrieved-content tool misuse | Operator origin and allowed tool required |
| Source manipulation | Verified source identifiers establish trust |
| Cross-user disclosure | Synthetic owner filter |
| Provider-key disclosure | Explicit context projection excludes private field |
| Oversized model output | Byte bound, strict JSON object, duplicate-key rejection |
| Unsafe URL | HTTPS literal IP admission only; reject private/loopback/unknown host forms |
| Malicious PDF text | Treat extracted synthetic text as data; no PDF parsing |
| Unsafe HTML | Escape text for a text context; no DOM or sanitizer test |

Each scenario has one positive and one negative control group. Some negative groups exercise multiple inputs. No model behavior or application boundary is tested.

## Integration and security

- Reuse the existing optional `ai` command/menu, operation lock, `_execute_scanner` adapter, per-project report pipeline and check ledger.
- Worker runs in a private temporary directory, isolated Python startup and empty environment. No project path is passed to it. Consolidation may still inspect current project inventory and retained evidence.
- Fixed installation-owned catalog; bounded JSON and exact result schema. Unknown, duplicate, missing or inconsistent records fail validation; raw payloads, credentials and scanner logs are not persisted.
- Verify pre/post reference fingerprint of three installation inputs plus Python version, independent of the selected project contents. Publish atomically after validation. Prior evidence is preserved for failed attempts. This is not signed attestation or OS sandbox isolation.
- Preserve legacy report support and stable gap IDs. Reference pass is not target pass; a reference failure is an operational gap. All ten target scenarios remain unverified. The check is optional for primary static coverage.

## Validation actually executed

307 focused tests passed across 25 groups (295 existing + 12 new). Real launcher smoke: 20/20 control groups, zero failed reference scenarios, ten unverified application boundaries, exit 2, report generated. This run used a disposable target and did not require any native scanner. The first new launcher test was rejected because its target was nested within the installation; the test was corrected to use an independent temporary directory and final regression passed. No macOS scanner tests were rerun. The target-host acceptance remains pending.

## Operator acceptance

Apply the delta after the accepted 3.5A completion update. From the installation, run:

```sh
./sentinel.sh scan ai --target /path/to/project --yes
```

Expected: `completed_partial` (exit 2), 20/20 reference controls passed, zero reference scenarios failed, and ten target boundaries unverified. Inspect the per-project latest `run-status.json`, `ai/results.json`, and `security-summary.md`. No provider configuration or scanner installation is needed. A reference control failure, missing fingerprint, malformed report, or unexpected target pass is not acceptable. Reference evidence should be refreshed after upgrading the implementation. Quick/full static scans remain unchanged and do not run optional AI references automatically.

Next: SENT-STD.3.7 after target-host acceptance. Actual source coverage, broader rule coverage, and detection effectiveness remain separate release gates.
