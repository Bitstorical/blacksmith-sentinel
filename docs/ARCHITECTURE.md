# SENTINEL — Architecture

Version: v0.8.0 | Black < Smith Labs

## System overview

Current trust flow: launcher -> CLI or console -> authorized project/profile and scanner registry -> existing verified lifecycle, batch runner and native normalization -> local evidence/report aggregation -> read-only `sentinel/assessment.py` presentation. The interactive summary correlates run/report identity and timestamps before displaying severity and current-operation findings. Retained project records are separate; failed, missing, stale or partial evidence cannot imply success. Headless execution bypasses this view; exit 0/1/2 and report schemas are unchanged.

The active `security/configs/semgrep/sentinel.yml` is the exact 29-rule B configuration (25 review / 4 quality). Its eight Cloudflare-informed definitions run through the same managed Semgrep engine, not through an external skill runtime. `rule-inventory.json` binds provenance and descriptions to the config digest; native fixture qualification covers 88 assertions. Existing report normalization preserves canonical reviewed KP identities without relaxing redaction. Gitleaks, OSV and Zizmor remain unchanged. Historical benchmark A/B/C and frozen corpus are kept under `security/tests/benchmark/`; production parity has its own entry point. See [RULES.md](RULES.md) and [RELEASE_EVIDENCE.md](RELEASE_EVIDENCE.md).

No new runtime dependencies, public service, model, scanner or automatic remediation in v0.8.0.

**Interactive presentation:** Interactive terminal presentation groups existing CLI services without changing headless commands or exit contracts. Menu entry does not probe engines or query publishers. The bounded retained-report overview verifies project/profile identity and uses the existing no-follow reader; it does not attest freshness or full coverage.

## CI/CT boundary

The existing standalone CLI is the pipeline interface. Runner exit 0/1 is returned only when reporting succeeds and the invocation is not cancelled/timed out; otherwise CLI returns 2. Raw scanner outcome remains independent in operation history. This does not introduce an automatic deployment gate, new coverage policy or CI-specific scanner framework. The CI runner must be provisioned separately with approved runtimes, authorized target and private evidence. See CI_INTEGRATION.md.


- `sentinel.sh`: independent launcher and caller directory capture.
- `sentinel/config.py`: installation and canonical project contexts, report paths.
- `sentinel/projects.py`: local project registration and atomic configuration writes.
- `sentinel/scanners.py`: immutable scanner registry, provider labels, official metadata and menu IDs.
- `sentinel/cli.py`, `sentinel/console.py`: numbered terminal and headless entry points.
- `sentinel/services/`: existing version, install/update, lock, process, rollback and report orchestration services.
- `security/scripts/standalone_scope.py`: conservative project-bound input discovery and fingerprints.
- `security/scripts/security_runner.py`: existing trusted execution and normalization with standalone context adapter.
- `security/scripts/scanner_execution.py`: reviewed output/exit/argument contracts and bounded execution planning; no activation or trust decisions.
- `security/scripts/security_report.py`: evidence consolidation and findings.

A future scanner must supply reviewed provider/release metadata, verified installation, applicability/scope, safe execution, exit/output validation, redaction, fingerprint/report integration and tests. A registry entry alone is insufficient. No arbitrary executable is loaded from project configuration. Discovery and native evidence remain bounded; supported languages and partial/unknown coverage are explicit.

## Trust boundaries and execution

- **Installation:** owns scanner manifests, host-specific locks, managed environments, approvals and integrity receipts. Only reviewed registry entries execute; project configuration cannot select arbitrary executable paths. Semgrep's approved lock selects its own Python runtime. Native archives and installed executables are verified by reviewed digests/receipts. Updates and repairs are explicit, operation-locked and retain rollback/recovery behavior.
- **Project:** an authorized canonical root, independent from the installation. Discovery rejects symlinks/nonregular files and applies scanner-specific applicability, reviewed scope exclusions, nested-checkout handling and bounded input inventories. Named profiles narrow scope; they do not add new trust or execute application code.
- **Execution:** bounded native batches, scanner-specific exit/output validation, cancellation and timeouts; no shell interpolation of target inputs. Coverage records distinguish selected, reported, partial, skipped, unknown and outside scope. Gitleaks no-finding paths and unresolved OSV identities are not silently credited as analyzed. A partial Semgrep parse is not a clean result.
- **Evidence:** project/profile-specific reports and retained check history. Report generation sanitizes findings; native rule IDs are canonicalized without bypassing secret redaction. Input fingerprints and timestamps distinguish stale/current checks. Interactive presentation captures bounded no-follow evidence under the operation lock; unavailable evidence stays unavailable.
- **Offline AI:** bundled synthetic reference controls only; no target imports, LLM connection, prompt probing, or target enforcement verification. Active testing remains restricted by explicit policy and authorization; it is not a standard scanner profile.

## Extending the product

Use the existing scanner registry, runtime services and execution/reporting contracts. Add native fixture assertions and positive/negative compatibility cases for rule changes; update the hash-bound rule inventory with provenance, limitations and remediation. Preserve frozen baseline and candidate assets. Do not weaken scope, integrity or exit semantics to improve a metric. See [engineering guide](ENGINEERING_GUIDE.md), [rules](RULES.md) and [validation](VALIDATION.md).
