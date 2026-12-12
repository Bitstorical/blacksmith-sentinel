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
