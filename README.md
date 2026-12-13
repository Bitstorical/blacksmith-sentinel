# BLACKSMITH SENTINEL

**Software security & code-quality assurance by BLACK< SMITH Labs**

Built for our own engineering. Designed to help developers review software projects through a unified, integrity-verified scanner workflow.

> Development preview (v0.7.1). First public beta target: v0.8.0-beta.1, subject to the [release Definition of Done](RELEASE_DOD.md). This checkout is not a published or certified release.

## What Sentinel does

| Capability | Integrated technology |
|---|---|
| Security-pattern and code-quality review | Semgrep; 21 local rules (17 security, 4 quality) for Python, JavaScript and TypeScript |
| Working-tree and explicit Git-history credential review | Gitleaks |
| Dependency advisory matching | OSV-Scanner |
| GitHub Actions workflow security review | Zizmor |
| Offline AI reference controls | Synthetic checks only; no LLM or application security assessment |

Sentinel manages approved scanner runtimes, separates installation from project scope, and produces local Markdown/JSON reports with finding identities, review guidance and coverage limitations. No database, server, external LLM or application dependencies are required to start Sentinel. It does not execute the assessed application or automatically remediate source code.

## Quick start

Use Python 3.11+ with venv/pip and Git on a qualified host. Python 3.12 is required by the previously validated macOS ARM64 Semgrep lock; the exact reviewed host-specific lock is authoritative. Internet access is required for approved downloads and online advisory queries.

```sh
git clone https://github.com/Bitstorical/blacksmith-sentinel.git
cd blacksmith-sentinel
python3.12 -m venv .sentinel/venv
./sentinel.sh --version
./sentinel.sh doctor
./sentinel.sh
```

Repository access is required while it remains private. In the menu select **5 — Scanner management**, then **2 — Install / update one scanner** for each reviewed scanner, followed by **3 — Verify installed scanner integrity**. An unapproved or incompatible lock must be reviewed using the existing scanner approval workflow before use. Never copy a platform lock, bypass hashes or use a global substitute binary. A failed `doctor` before provisioning indicates missing prerequisites or scanner readiness; resolve those before scanning.

Select the project via **8 — Projects & scan scope** or run the CLI directly with an explicit, authorized project directory outside the Sentinel installation:

```sh
./sentinel.sh verify
./sentinel.sh --target "/path/to/project" targets discover
./sentinel.sh --target "/path/to/project" scan quick --yes
./sentinel.sh --target "/path/to/project" report show
```

`quick` runs the four primary scanners without Git history. `full` additionally selects Git history and requires an explicitly authorized repository root. OSV queries can transmit package/version metadata to advisory services. For local-only source checks, select `semgrep`, `gitleaks` or `zizmor` individually. `scan ai` exercises reference controls only. Use `./sentinel.sh --help` for the command list.

The interactive terminal application clears and redraws the visible screen on launch and menu transitions in compatible terminals, retaining operation output until you return to a menu. Headless CLI and CI output remain append-only. The terminal menu groups assessment, scanner management, rules, reporting, projects and diagnostics. Use **6 — Rules & detection inventory** to inspect the existing rules or explicitly validate bundled fixtures. See the [operator guide](sentinel/README.md) for the full menu. No online update check or scan starts on menu entry.

## Project configuration and scan scope

Sentinel is installed once, independently of the software projects it assesses. Project registration, scanner approvals and report storage remain separate. Projects do not need Sentinel installed inside their repository.

### Register and select projects

Use **8 — Projects & scan scope** in the terminal application, or manage projects from the CLI:

```sh
./sentinel.sh projects init
./sentinel.sh projects add example-api /path/to/example-api
./sentinel.sh projects add example-web /path/to/example-web
./sentinel.sh projects list
./sentinel.sh projects select example-api
```

`sentinel.json` is the local project registry in the Sentinel installation directory. The shipped [sentinel.example.json](sentinel.example.json) provides the starting schema. For example, with two sibling project directories:

```json
{
  "version": 1,
  "default_target": "../example-api",
  "active_project": "example-api",
  "projects": [
    {
      "name": "example-api",
      "path": "../example-api"
    },
    {
      "name": "example-web",
      "path": "../example-web"
    }
  ]
}
```

| Field | Purpose |
|---|---|
| `version` | Project configuration schema version (currently `1`) |
| `default_target` | Fallback project when no registered project is active |
| `active_project` | Selected registered project name, or `null` for the fallback |
| `projects` | Registered names and directory paths |

Relative registry paths are resolved from the Sentinel installation. Use existing, authorized project directories. Sentinel validates the canonical project path; invalid paths are not silently replaced with another project. The local `sentinel.json` is Git-ignored and should not be published. For CI or a one-off assessment, prefer an explicit `--target` instead of depending on the active project.

### Define a project-specific scan profile (optional)

Without a named profile, Sentinel discovers the applicable source files, dependency inputs and workflows in the selected project. To narrow the review scope explicitly, create `security/configs/scan-targets.json` **inside the target repository**. The [shipped example](security/configs/scan-targets.json) illustrates the supported schema.

The following profile assumes the listed directories and dependency files exist in the target:

```json
{
  "schema": "sentinel-scan-targets-v1",
  "metadata": {
    "purpose": "Example application scan scope",
    "version_date": "v1.0.0 / 2026-11-14",
    "company": "Blacksmith Labs",
    "owner": "Habip.D"
  },
  "profiles": {
    "application": {
      "description": "Example application source; secrets and CI remain repository-wide",
      "targets": {
        "semgrep": [
          "backend/app",
          "frontend/src"
        ],
        "gitleaks": [
          "."
        ],
        "osv": [
          "backend/requirements.lock",
          "frontend/package-lock.json"
        ],
        "zizmor": [
          ".github/workflows"
        ]
      }
    }
  }
}
```

The schema requires the existing metadata identifiers (`Blacksmith Labs` and `Habip.D`), even though the public brand is styled **BLACK< SMITH Labs**. Use repository-relative paths. All four scanner entries are required in a named profile; Gitleaks takes one enclosing directory, OSV takes supported manifest/lockfiles, and Zizmor currently accepts `.github/workflows`. Replace example paths with actual reviewed paths; use automatic discovery if the named profile does not suit the project. Profiles are scope selections, not proof of complete coverage.

Preview the profile without starting a scan, then assess it explicitly:

```sh
./sentinel.sh --target /path/to/example-api targets list
./sentinel.sh --target /path/to/example-api targets discover --profile application
./sentinel.sh --target /path/to/example-api scan quick --profile application --yes
./sentinel.sh --target /path/to/example-api report show --profile application
```

### Configuration reference

| File (relative to installation unless indicated) | Role |
|---|---|
| [`sentinel.example.json`](sentinel.example.json) | Example local project registration |
| `sentinel.json` | Local project registry and active project |
| `security/configs/scan-targets.json` (target project) | Optional named scan scopes; not a scanner trust configuration |
| [`security/configs/tools.json`](security/configs/tools.json) | Reviewed scanner releases, platform approvals and artifact hashes |
| [`security/configs/semgrep/sentinel.yml`](security/configs/semgrep/sentinel.yml) | Shipped Semgrep detection rules |
| [`security/configs/rule-inventory.json`](security/configs/rule-inventory.json) | Descriptive local rule catalogue and consistency metadata |
| `security/configs/semgrep/requirements-*.txt` | Platform/runtime-specific scanner dependency locks |
| [`security/configs/gitleaks/gitleaks.toml`](security/configs/gitleaks/gitleaks.toml) | Gitleaks detection configuration |
| [`security/configs/gitleaks/baseline.json`](security/configs/gitleaks/baseline.json) | Gitleaks baseline configuration |

Scanner trust configuration is owned by the trusted Sentinel installation, not by assessed projects. Manage runtime approvals using Scanner management and the documented approval workflow; never bypass artifact hashes or edit pins as an installation workaround. The current profile schema does not allow registering arbitrary executables or custom scanner providers.

### Reports and evidence

Reports are stored in the Sentinel installation under `reports/`, separated by canonical project identity and optional named profile. Use `./sentinel.sh --target /path/to/project paths` to locate the exact directory. The latest operation metadata is distinct from the retained aggregate report; inspect both when evaluating freshness and coverage. Keep local reports and history private.

## CI/CT integration — continuous integration and continuous testing

Sentinel can be added as a headless security and code-quality stage in an existing CI/CD or continuous-testing pipeline. It runs alongside, not instead of, application unit, integration and end-to-end tests. No daemon, CI-specific plugin or background scanner service is needed.

```mermaid
flowchart LR
    A[Trusted checkout] --> B[Build and application tests]
    B --> C[Verify approved scanners]
    C --> D[Sentinel assessment]
    D --> E{Exit status and evidence}
    E -->|0| F[Continue existing pipeline]
    E -->|1 or 2| G[Block and review]
```

### 1. Provision a trusted runner

- Install a reviewed Sentinel version separately from the target checkout on a qualified POSIX runner.
- Install and verify the approved scanner runtimes and host-specific locks before ordinary CI jobs run. Do not automatically approve, update or repair them on each build.
- Set `SENTINEL_HOME` to the trusted installation and `PROJECT_ROOT` to the absolute, authorized checkout directory. Use isolated runner/installations for concurrent jobs; a single installation serializes operations.
- Keep trusted scanner state and private reports away from untrusted PRs or forks. Sentinel is not a sandbox. Do not execute unreviewed code on privileged persistent runners.

### 2. Add a strict security and quality stage

The same POSIX shell commands can be used in GitHub Actions, GitLab CI, Jenkins or another compatible pipeline:

```sh
set -eu
: "${SENTINEL_HOME:?Set the trusted Sentinel installation path}"
: "${PROJECT_ROOT:?Set the authorized project checkout path}"
"$SENTINEL_HOME/sentinel.sh" --no-interactive verify
"$SENTINEL_HOME/sentinel.sh" --no-interactive --target "$PROJECT_ROOT" scan quick --yes
```

For a reviewed named scope, add `--profile application` to the scan command. Quick assessment runs all four primary scanners. OSV can transmit package/version metadata to advisory services; `--yes` authorizes the selected scan, including this network behavior. If network advisory queries are prohibited, use an approved individual local check (for example `scan semgrep --yes`) instead of quick assessment. Full assessment adds Git history and requires explicit authorization and a suitable checkout.

### 3. GitHub Actions example

Add the following **step** after an existing trusted checkout and runner provisioning. `SENTINEL_HOME` must already be configured in the runner environment; this is not a fresh hosted-runner installation workflow.

```yaml
- name: Sentinel security and quality review
  shell: bash
  env:
    PROJECT_ROOT: ${{ github.workspace }}
  run: |
    set -eu
    : "${SENTINEL_HOME:?Provision the trusted Sentinel installation}"
    "$SENTINEL_HOME/sentinel.sh" --no-interactive verify
    "$SENTINEL_HOME/sentinel.sh" --no-interactive --target "$PROJECT_ROOT" scan quick --yes
```

The example reuses existing CLI functionality; it has not been executed as a hosted CI workflow. No Marketplace action, GitLab/Jenkins plugin, automatic SARIF upload or policy server is shipped.

### 4. Interpret exit codes and retain evidence

| Exit code | Meaning | Strict CI behaviour |
|---|---|---|
| `0` | Completed invocation without reported findings or known blocking coverage gaps; report generated successfully | Continue; not an exhaustive security clearance |
| `1` | Findings reported under the completed execution contract; report generated successfully | Fail stage and review findings |
| `2` | Incomplete/unsupported coverage, all checks not applicable, invalid selection, unavailable scanner, failure, timeout, cancellation or report failure | Block and investigate; never treat as clean |

Under the current conservative coverage policy, a quick assessment can return `2` even with useful results or zero findings. For beta evaluations, use a separate review-only job that retains the actual attention-required status; do not mask a nonzero result as a passing security gate.

Reports are generated after scan attempts. In a private review environment, inspect current operation metadata with `report show --format operation` and the retained report with `report show --format json`, using the same explicit target and profile. Do not publish raw reports, sensitive source paths or credentials in public CI logs/artifacts. If report generation fails, never relabel an older report as the current result. A deployment decision remains a separate approved process.

### 5. Continuous testing of Sentinel itself

Run these separately from ordinary application CI, from the Sentinel installation:

```sh
python3 -B security/tests/run_standalone_regression.py
./sentinel.sh --no-interactive verify
./sentinel.sh --no-interactive rules validate
python3 -B security/tests/run_detection_benchmark.py --yes --with-osv
```

The first command is the offline regression harness. Rule validation uses approved native scanner runtimes and synthetic fixtures; the detection benchmark uses fixed synthetic labels and `--with-osv` authorizes network advisory queries. These are release/runtime qualification checks, not application tests to run on every commit.

See [CI/CT integration](CI_INTEGRATION.md) for complete provisioning, exact exit semantics, private evidence and release qualification. End-to-end CI runner acceptance remains pending. Commercial use requires separate written permission where required by the license.

## Platform readiness

| Platform | Current status |
|---|---|
| macOS ARM64 | Native development benchmark completed; clean release qualification pending |
| Linux x86-64 | POSIX backend and focused offline regression tested; approved Linux runtime and clean native acceptance pending |
| Intel macOS / Linux ARM64 | Qualification pending |
| Windows via WSL2 | Proposed interim Linux route; actual WSL2 qualification pending |
| Native Windows | Not implemented; explicitly blocked |

Do not advertise pending platforms as supported. The final first-release matrix requires owner approval. The Windows release requirement is not silently waived.

## Evidence and limitations

The December 2026 macOS ARM64 baseline measured 136 author-labelled synthetic cases. Semgrep reported 39 true positives, 19 false positives, 41 true negatives and 21 false negatives in 120 designated cases; direct positive cases were 28/29, variants 9/29. Four cases had partial parser evidence. The smaller scanner datasets are deliberately narrow. These measurements are not representative production accuracy or certification. Review all findings and missing/partial/unknown evidence; a quiet scanner is not proof of safety. Existing release gates remain in force until explicitly revised.

See [release notes draft](RELEASE_NOTES.md), [benchmark methodology](security/tests/benchmark/README.md), [architecture](ARCHITECTURE.md), [engineering reference](ENGINEERING_GUIDE.md) and [validation history](VALIDATION.md).

## Extension architecture and potential integrations

Sentinel has a reviewed scanner registry and a shared execution/reporting architecture. The existing scanner catalogue (`sentinel/scanners.py`) separates provider metadata, runtime policy, capabilities and execution contracts; it is not a dynamic plugin loader.

```mermaid
flowchart TD
    A[Interactive console or headless CLI] --> B[Project context and scope discovery]
    B --> C[Trusted scanner registry and verification]
    C --> D[Reviewed scanner execution adapters]
    D --> E[Validated findings and coverage evidence]
    E --> F[Project-specific reports and history]
```

A new engine must integrate with the existing provider registry, official release/approval lifecycle, runtime integrity verification, applicability and target selection, bounded execution, validated output and exit codes, redaction, finding normalization and fingerprinted evidence. Native detection, scope and lifecycle regression tests are required before activation. Adding a registry entry or a project configuration file alone does not enable a scanner.

### Potential post-beta extensions

The following are roadmap candidates, **not shipped features** or commitments to specific providers.

| Area | Potential extension |
|---|---|
| Additional security engines | Technology-specific static analysis, software supply-chain, container and infrastructure-as-code checks |
| Broader language coverage | Reviewed rule packs for additional languages and frameworks, with dedicated positive/negative fixtures |
| Detection signatures and rules | Versioned and signed rule packs, controlled import/update, publisher provenance, integrity checks and rollback |
| Vulnerability intelligence | Controlled offline OSV database support; CISA KEV and FIRST EPSS enrichment |
| Finding classification | CWE/OWASP mappings and improved prioritization with explicit evidence and limitations |
| CI/CT and reporting | Potential SARIF interoperability, reviewed pipeline templates and evidence/quality gates |
| Project and evidence management | Stronger project lifecycle, configuration validation, per-project finding status/exception handling and transactional report history |
| Platform compatibility | Native Windows support and wider host-specific runtime qualification |
| Advisory integrations | Optional, reviewed external advisory providers; no external LLM connection in the current standalone release |

Future integrations require source/license review, explicit approval, verified distribution and regression acceptance. No arbitrary third-party executable, unsigned remote rule pack, automatic AI remediation, telemetry or cloud service is enabled by the current configuration.

## Roadmap and release direction

The immediate objective is a reliable first public beta, not unlimited feature expansion. The roadmap follows the existing feature freeze and [release Definition of Done](RELEASE_DOD.md).

| Phase | Planned focus | Status |
|---|---|---|
| v0.7.1 development preview | Standalone installation, four managed scanners, multi-project scope, reports, terminal UI and headless CLI | Implemented for the current development baseline; final acceptance pending |
| SENT-REL.1 / v0.8.0-beta.1 | Release blockers only: approved host matrix, clean installation/update/repair, bounded coverage and benchmark acceptance, CI/CT acceptance, distribution and legal review | Pending owner approval and release qualification |
| Post-beta: project and reporting lifecycle | Complete remaining SENT-STD.4/5 improvements beyond release-blocking scope | Backlog; scope to be reviewed |
| Post-beta: security intelligence | SENT-INT.1–8 follow-up: inventory, offline advisory data, enrichment, classification, controlled rule expansion and integrity lifecycle | Initial rule expansion implemented; further work deferred |
| Post-beta: extensibility | Additional reviewed scanner engines, signed rule packs, optional integrations and CI/reporting improvements | Candidate backlog, not scheduled |
| Platform expansion | Complete native Windows and wider runtime qualification according to the approved release matrix | Not qualified; native Windows remains a release blocker if required for the initial release |

Release readiness is evidence-based: a successful regression run alone does not establish native scanner coverage, detection effectiveness or production readiness. See the detailed [ROADMAP.md](ROADMAP.md), [release notes draft](RELEASE_NOTES.md) and [validation history](VALIDATION.md). Version targets are provisional; no release date is promised.

## Community and feedback

Use [GitHub Issues](https://github.com/Bitstorical/blacksmith-sentinel/issues) for reproducible bugs and feature requests once the repository is public. Never post credentials, private source code or full reports. For vulnerabilities in Sentinel itself, follow [SECURITY.md](SECURITY.md). Submit proposed extensions with their use case, supported platforms, licensing implications and validation approach. The [roadmap](ROADMAP.md) distinguishes release blockers from deferred enhancements.

## License

Source-available under [PolyForm Noncommercial 1.0.0](LICENSE.md). Use outside the public license, including ordinary for-profit internal CI use, requires separate written permission. See [commercial participation](COMMERCIAL_LICENSING.md), [third-party notices](THIRD_PARTY_NOTICES.md) and [contribution terms](CONTRIBUTING.md). No licensing or usage telemetry is introduced.
