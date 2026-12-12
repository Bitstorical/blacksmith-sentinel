# Standalone architecture

- `sentinel.sh`: independent launcher and caller directory capture.
- `sentinel/config.py`: installation and canonical project contexts, report paths.
- `sentinel/projects.py`: local project registration and atomic configuration writes.
- `sentinel/scanners.py`: immutable scanner registry, provider labels, official metadata and menu IDs.
- `sentinel/cli.py`, `sentinel/console.py`: numbered terminal and headless entry points.
- `sentinel/services/`: existing version, install/update, lock, process, rollback and report orchestration services.
- `security/scripts/standalone_scope.py`: conservative project-bound input discovery and fingerprints.
- `security/scripts/security_runner.py`: existing trusted execution and normalization with standalone context adapter.
- `security/scripts/security_report.py`: evidence consolidation and findings.

A future scanner must supply reviewed provider/release metadata, verified installation, applicability/scope, safe execution, exit/output validation, redaction, fingerprint/report integration and tests. A registry entry alone is insufficient. No arbitrary executable is loaded from project configuration. This initial bridge retains bounded discovery, limited language/file support and conservative coverage. Scalability, native acceptance and full reporting lifecycle validation remain follow-up work.

## Scanner runtime boundary (SENT-STD.2.1)

The trusted scanner registry includes a runtime policy. Semgrep’s approved lock header is authenticated by its manifest SHA-256 before selecting a Python minor version. The existing lock helper discovers matching local CPython with pip/venv/ensurepip; wheel resolution and closure checks run in a disposable venv created by that interpreter; the approved scanner uses its own separate managed venv. Native installers and scanner execution remain independent of application Python. Existing receipts, publisher verification, rollback and operation locks remain mandatory. A missing runtime blocks installation before scanner state is moved and gives corrective instructions; no OS package installation is automated.

## Generic project discovery (SENT-STD.3.1)

`Scope.discover()` is the canonical bounded traversal used by the existing scanner runner and the read-only CLI/console discovery preview. `Inventory` records regular file candidates, pruned entries and blocking paths without following symlinks. Execution uses `Inventory.require_safe()` and remains fail-closed. `Scope._targets()` is the shared profile-aware scanner candidate selector; `Scope.targets()` is its strict execution entry point. No parallel scanner engine or provider registry is introduced. The discovery summary distinguishes observed source types, manifest and workflow candidates from the existing reviewed execution candidate lists. The CLI supports `targets discover [--profile NAME] [--json]`; the console exposes option 13. The schema `sentinel-discovery-v1` is local and explicitly marks execution coverage as not measured.

Semgrep fingerprints use the same candidate paths as its command, with reviewed rules and discovered ignore policy files. The fingerprint has a new domain version to invalidate earlier results. Large unrelated assets are not hashed for Semgrep. This does not prove native execution coverage; scanner ignore resolution, scope hardening, scalability, actual coverage reconciliation and benchmark testing remain separate work packages. Gitleaks directory execution, OSV parsing, Zizmor workflow scope and existing pins/runtime management are retained.
