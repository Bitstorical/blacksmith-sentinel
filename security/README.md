# Sentinel security engine

File purpose: Scanner orchestration and scope. Version/date: Standalone baseline / 2026-12-12. Company: Blacksmith Labs. Owner: Habip.D.

The shared `scripts/security_runner.py` executes approved scanners; `scripts/standalone_scope.py` binds project discovery, and `security_report.py` consolidates sanitized evidence. The existing bootstrap, release services, lock validation, repair and rollback are reused. The installation owns tools and policy; each project owns evidence.

- Semgrep: generic Python and JS/TS local rules, not comprehensive code quality coverage.
- Gitleaks: upstream signatures and generic local rules; installation/generated dependency paths excluded from findings. Native exclusion behavior needs acceptance testing.
- OSV: recognized dependency files, with a requirements.txt parser hint for requirements.lock; advisory metadata queries may use the network.
- Zizmor: GitHub Actions YAML workflow files.
- Offline AI: generic threat fixtures, no external models or target application imports. Untested enforcement remains unimplemented.

Scope validation, symlink/nonregular input rejection, nested-checkout detection, bounded inventory, timeouts and redaction protect the workflow, but do not constitute an OS sandbox. Scan only trusted authorized projects. Exit 0 means applicable checks completed without findings, 1 means findings, 2 means failure/partial/no applicable checks. Aggregate coverage remains conservative. A successful report-generation exit is not a clean assessment. See POLICY.md and tool-versions.md.
