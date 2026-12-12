# BLACKSMITH SENTINEL

**Software Security & Code Quality Assurance** — Black < Smith Labs

Standalone development baseline based on v0.7.1, toward v0.8.0. Sentinel is a lightweight terminal application for managing integrity-verified security scanners and assessing independent software projects. No database, web service or external AI connection is required.

> Development source baseline, not a production-certified release. Native fresh-clone scanner installation and real scanner acceptance remain pending. See VALIDATION.md before public distribution.

## Quick start

Prerequisites: macOS or Linux, Python 3.11+, Git. Clone your repository:

```sh
git clone <repository-url> blacksmith-sentinel
cd blacksmith-sentinel
./sentinel.sh
```

Use menu 2 (Install / Update Scanner) to install each approved scanner, then select an assessment. No automatic downloads or scanner installations occur on launch. Run `./sentinel.sh status`, `./sentinel.sh verify`, or `./sentinel.sh doctor` for local readiness. The bundled approved Semgrep dependency lock is for macOS ARM64/Python 3.12; other combinations need a compatible verified lock. Do not bypass integrity checks. No scanner binaries are bundled.

## Features

| Scanner (provider) | Purpose |
|---|---|
| Semgrep (Semgrep, Inc.) | Local Python and JavaScript/TypeScript security and selected code-pattern checks |
| Gitleaks (Gitleaks project) | Secret detection in working tree and explicitly requested Git history |
| OSV-Scanner (Google / OSV.dev) | Dependency vulnerability matching against upstream advisory intelligence |
| Zizmor (zizmor project) | GitHub Actions workflow security audits |

- Individual scans, quick scan (four scanners), full scan (adds Git history), offline AI threat-fixture inventory.
- Approved installation, update, exact version validation, SHA-256 checks, Semgrep dependency locks, repair, rollback, diagnostics and shared operation lock.
- Independent installation and project roots; parent-directory default, central multi-project registration and direct folder selection.
- Project-specific Markdown/JSON summaries, sanitized findings, freshness tracking, run history and quick report folder access.
- Extensible trusted scanner registry; adding metadata alone does not authorize an executable.
- Existing advanced release staging, lock approval and isolated experimental remediation workflows.
- No new scanners, external LLM calls, application dependency installation, automatic code changes or active probing in normal profiles.

## Projects and configuration

By default Sentinel selects its installation's parent directory, not the terminal's current directory. The installation is excluded from project discovery. A broad workspace containing nested Git repositories is blocked; select the specific project instead. Filesystem root and home are rejected. Select menu 11 to register/select/remove projects, or 12 to select a temporary custom folder.

```sh
./sentinel.sh projects init
./sentinel.sh projects add Example /path/to/project
./sentinel.sh projects select Example
./sentinel.sh paths
./sentinel.sh scan quick --yes
./sentinel.sh scan full --target /path/to/project --yes
./sentinel.sh scan semgrep --target ../another-project --yes
./sentinel.sh report show --target /path/to/project
./sentinel.sh history --target /path/to/project
./sentinel.sh projects select default
```

Copy `sentinel.example.json` to `sentinel.json`, or initialize using `projects init`. Local configuration is ignored by Git. Relative configuration paths are relative to the installation; CLI paths are relative to the caller's directory. Explicit `--target` overrides the saved selection for one invocation. Removing registration does not delete source or reports.

## Reports

```
reports/project-name--<stable-path-id>/
  latest/
    security-summary.md
    security-summary.json
    run-status.json
    check-status.json
    semgrep/results.json
    gitleaks/results.json
    osv/results.json
    zizmor/results.json
  history/<run-id>/
  sentinel/history.jsonl
  sentinel/last-operation.md
  exceptions.json
  finding-status.json
```

Only available scanner files are created. `latest` is the current evidence ledger including failed and stale states, not an unconditional successful scan. History stores per-attempt snapshots. Named scope profiles have separate report locations. The terminal prints the report path, and report menu option 6 offers to open it. Reports remain sensitive; never commit or publish them.

## Commands and documentation

- `./sentinel.sh --help` — full CLI reference.
- `./sentinel.sh scanners` — provider, intelligence source and release channel.
- `./sentinel.sh versions check` — official metadata lookup (network).
- `./sentinel.sh install gitleaks --yes` — install an approved release.
- `./sentinel.sh repair semgrep --yes` — approved repair.
- `./sentinel.sh releases update gitleaks --allow-network --yes` — verified official update.
- `./sentinel.sh scan ai --yes` — offline fixture inventory, application boundaries unverified.
- `./sentinel.sh report` — aggregate existing evidence, no scan.
- `make security-quick SENTINEL_ARGS='--target /path/to/project'` — explicit automation request.

See [terminal guide](sentinel/README.md), [security engine](security/README.md), [tool approval policy](security/tool-versions.md), [architecture](ARCHITECTURE.md) and [validation](VALIDATION.md).

## Safety and network

OSV may submit package/version metadata to external advisory services. Scanner updates use official publisher endpoints. Scan authorized, trusted local software only; Sentinel is not an OS sandbox or a comprehensive security certification tool. Findings need human review. No findings, missing coverage and failed execution are distinct. Generic input discovery supports only the implemented file types and rules; native scanner behavior and platform readiness require validation. Optional experimental active/provider-backed interfaces are disabled and unapproved.

## License

A public-source license has not been selected. See [LICENSE.md](LICENSE.md) and [SECURITY.md](SECURITY.md) before public distribution. This package is complete source with an executable shell launcher, not a compiled binary.
