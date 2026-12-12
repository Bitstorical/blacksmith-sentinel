# Sentinel security engine

File purpose: Scanner orchestration and scope. Version/date: Standalone baseline / 2026-12-12. Company: Blacksmith Labs. Owner: Habip.D.

The shared `scripts/security_runner.py` executes approved scanners; `scripts/standalone_scope.py` binds project discovery, and `security_report.py` consolidates sanitized evidence. The existing bootstrap, release services, lock validation, repair and rollback are reused. The installation owns tools and policy; each project owns evidence.

- Semgrep: generic Python and JS/TS local rules, not comprehensive code quality coverage.
- Gitleaks: upstream signatures and generic local rules; installation/generated dependency paths excluded from findings. Native exclusion behavior needs acceptance testing.
- OSV: recognized dependency files, with a requirements.txt parser hint for requirements.lock; advisory metadata queries may use the network.
- Zizmor: GitHub Actions YAML workflow files.
- Offline AI: executable bundled synthetic reference controls, no external models or target application imports. Target enforcement remains unverified. See `ai/README.md`.

Scope validation, symlink/nonregular input rejection, nested-checkout detection, bounded inventory, timeouts and redaction protect the workflow, but do not constitute an OS sandbox. Scan only trusted authorized projects. Exit 0 means applicable checks completed without findings, 1 means findings, 2 means failure/partial/no applicable checks. Aggregate coverage remains conservative. A successful report-generation exit is not a clean assessment. See POLICY.md and tool-versions.md.

SENT-STD.3.3: use `./sentinel.sh rules inspect` to view the exact local rule inventory and coverage limitations, or `--json` for machine-readable data. The existing 13 Semgrep rule IDs and two Gitleaks custom rules remain. Native Semgrep matching is pending; see [local rule coverage](docs/SENT-STD.3.3-rule-coverage.md). General code-quality/style coverage is not implemented.

SENT-STD.3.3A: run `./sentinel.sh rules validate [--json]` for native fixture acceptance. The command verifies the managed Semgrep installation, scans only temporary bundled fixture copies, and requires exact expected rule/line matches plus complete fixture evidence. The latest attempt is stored under `security/reports/sentinel/native-rule-validation.json`. The previous direct `--test` command is superseded. No project assessment is performed.
