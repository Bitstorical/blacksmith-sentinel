# BLACKSMITH SENTINEL

**Software Security & Code Quality Assurance** — Black < Smith Labs

Standalone development baseline based on v0.7.1, toward v0.8.0. Sentinel is a lightweight terminal application for managing integrity-verified security scanners and assessing independent software projects. No database, web service or external AI connection is required.

> Development source baseline, not a production-certified release. Native fresh-clone scanner installation and real scanner acceptance remain pending. See VALIDATION.md before public distribution.

## Installation & first-time setup

### 1. System requirements

| Requirement | Details |
|---|---|
| Operating system | macOS or Linux; scanner availability depends on approved platform entries |
| Python | Python 3.11+ for the Sentinel application; Python **3.12** is required for the currently approved macOS ARM64 Semgrep dependency lock |
| Python environment | `venv` and `pip` must be available; use an independent local environment |
| Git | Required to clone the repository and assess Git history |
| Internet access | Required for initial scanner downloads, official release checks and online vulnerability advisory queries |

The current bundled Semgrep approval is for **macOS Apple Silicon (ARM64), Python 3.12 and Semgrep 1.187.0**. Other platform/Python combinations require their own compatible approved lock. Python 3.13 or 3.14 may run Sentinel while the scanner runtime resolver selects a separate installed Python 3.12 for the approved lock. Native fresh-install acceptance on the supported platforms is still pending.

### 2. Install Python and Git if needed

Check the existing installation:

```sh
python3.12 --version
git --version
uname -m
```

On macOS, if Homebrew is already installed and Python 3.12 or Git is missing, install the required packages:

```sh
brew install python@3.12 git
```

On Linux, use your distribution's package manager to install Git and a supported Python runtime with `venv` and `pip` support. Package names vary by distribution. The bundled macOS ARM64 Semgrep lock is not valid on Linux or Intel macOS; the application and individually approved native scanners may be used, but Semgrep remains blocked until a compatible lock is approved.

### 3. Clone Sentinel

```sh
git clone https://github.com/Bitstorical/blacksmith-sentinel.git
cd blacksmith-sentinel
```

For the private development repository, GitHub authentication and repository access are required. If Sentinel is already cloned, enter its existing directory instead.

### 4. Create the local Python environment

A dedicated application environment is recommended. Python 3.12 is the simplest starting point on macOS ARM64, but Sentinel can use another working Python 3.11+ application interpreter independently of Semgrep:

```sh
mkdir -p .sentinel
python3.12 -m venv .sentinel/venv
.sentinel/venv/bin/python --version
.sentinel/venv/bin/python -m pip --version
```

Expected Python version: `Python 3.12.x`.

If `.sentinel/venv` already exists and is broken or below Python 3.11, preserve it and create a replacement. A working Python 3.13/3.14 application environment does not need replacement merely to run the approved Semgrep lock:

```sh
mv .sentinel/venv ".sentinel/venv.backup.$(date +%Y%m%d-%H%M%S)"
python3.12 -m venv .sentinel/venv
```

Run the replacement commands only if the existing environment is incompatible. Do not move or delete the managed scanner environments, approved manifests or locks.

Sentinel's launcher automatically prioritizes `.sentinel/venv/bin/python`. No `source`/activation, PATH export, global `pip install`, or manual installation of scanner packages is required. The local environment is excluded from Git. The managed Semgrep installer creates its own separate scanner environment using the runtime required by the authenticated dependency lock. Wheel resolution uses a temporary venv with pip, including on package-manager-managed Python installations. Installed interpreters are discovered locally from the application runtime, standard system/Homebrew locations and operator-configured absolute PATH directories. Relative PATH entries and managed scanner environments are excluded. Runtime discovery does not install Python or change approved pins.

### 5. Start Sentinel and install the approved scanners

```sh
./sentinel.sh --version
./sentinel.sh doctor
./sentinel.sh
```

In the terminal interface:

1. Open **2 — Install / Update Scanner**.
2. Select each required scanner (Semgrep, Gitleaks, OSV-Scanner, Zizmor) individually. Sentinel handles the approved download, integrity verification and installation.
3. Select **5 — Verify installed scanner integrity (offline)** within Scanner Management.
4. Return to the main menu, select the intended project (menu 11 or 12), and run the individual or quick assessment. Confirm the displayed scan scope before executing.

No automatic downloads or scanner installations occur simply by launching Sentinel. No scanner binaries are bundled. Use `./sentinel.sh status` and `./sentinel.sh verify` to check readiness at any time. An unready or failed scanner means incomplete coverage, not a clean assessment.

### Troubleshooting: incompatible Semgrep dependency lock

Scanner Management and `./sentinel.sh status` display the scanner runtime requirement independently of installation readiness. `Python 3.12 / blocked` means the compatible interpreter or its pip/venv/ensurepip support was not found. On macOS, install it from a trusted package manager:

```sh
brew install python@3.12
python3.12 --version
```

On Linux install the required Python minor version and venv/pip support from your trusted distribution. Reopen Scanner Management or select option 8 to refresh, then select Semgrep. Sentinel creates and manages the scanner environment internally. No application environment replacement is necessary. Python is not downloaded or installed by Sentinel; it provides explicit guidance rather than invoking a package manager or requesting elevated privileges. The selected runtime must match the exact platform and lock minor version. A corrupt or unapproved lock is a separate error; do not edit hashes, copy platform locks, bypass verification or install Semgrep globally. For other platforms the existing explicit initial approval and official wheel/hash validation still apply.

Advanced `semgrep-lock` commands also select the required runtime; the isolated experimental remediation lab remains separate and does not authorize scanner activation. Operator-installed Python interpreters are a trust prerequisite, not publisher-attested by Sentinel.

## Features

| Scanner (provider) | Purpose |
|---|---|
| Semgrep (Semgrep, Inc.) | Local Python and JavaScript/TypeScript security and selected code-pattern checks |
| Gitleaks (Gitleaks project) | Secret detection in working tree and explicitly requested Git history |
| OSV-Scanner (Google / OSV.dev) | Dependency vulnerability matching against upstream advisory intelligence |
| Zizmor (zizmor project) | GitHub Actions workflow security audits |

- Individual scans, quick scan (four scanners), full scan (adds Git history), offline AI threat-fixture inventory.
- Approved installation, update, exact version validation, SHA-256 checks, Semgrep dependency locks, repair, rollback, diagnostics and shared operation lock.
- Automatic scanner-specific Python runtime selection, compatibility diagnostics and separate managed scanner environments; native scanners do not need a Python dependency lock.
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

## Inspect project discovery (SENT-STD.3.1)

Before scanning an unfamiliar project, select terminal menu **13 — Inspect Project Discovery**, or run:

```sh
./sentinel.sh targets discover --target /path/to/project/backend
./sentinel.sh targets discover --target /path/to/project/backend --json
```

The JSON output can be saved locally with shell redirection outside the selected project directory. It contains relative file paths, so review it before sharing. No source contents, scanner calls, dependency installation or advisory requests are involved. The selected directory is the discovery boundary; a parent Git repository is not silently selected for history checks. No profile is required; `--profile NAME` optionally narrows the scanner candidates, while the overall inventory continues to describe the selected project.

Discovery recursively identifies regular files, source-language candidates, common package manifests/lockfiles and GitHub Actions workflow candidates. The existing Semgrep candidate set is Python and JavaScript/TypeScript (`.py`, `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`); other source types may be discovered but are not claimed to have bundled source rules. OSV execution retains its existing reviewed manifest-name list. Additional detected manifests are discovery-only. Zizmor execution retains selected-root `.github/workflows` YAML files; nested workflow candidates are listed separately. Gitleaks candidates include eligible hidden files such as `.env`, but its native directory invocation and ignore behavior are unchanged.

The preview lists excluded entries/subtrees and blockers. Excluded subtree descendants are not enumerated or counted. Existing exclusions remain in force, including the Sentinel installation, `.git`, common environments, dependencies and build/cache directories. Symlinks, nested repositories, nonregular entries, unreadable directories and the bounded entry limit still block execution; select a narrower safe project. Discovery exit 0 means enumeration completed without a known blocker; exit 2 means blocked. It never means the project passed a security assessment.

Semgrep command construction and its input fingerprint now use the same source candidate set. Unrelated large assets no longer invalidate the Semgrep fingerprint; oversized eligible source files still fail closed. Ignore policy files and reviewed rule configuration are fingerprinted as well. Old Semgrep fingerprints are intentionally invalidated; rerun Semgrep after upgrading. These are candidate and freshness checks, not actual per-file scan evidence. File-level execution reconciliation and detection benchmarking remain SENT-STD.3.9 and SENT-STD.3.10. The existing summary's coverage flag describes completed/current checks, not a measured percentage of assessed source files.

### Scanner execution and larger projects (SENT-STD.3.2)

Sentinel automatically partitions large explicit Semgrep source-file lists and OSV lockfile lists when a single command would exceed a conservative OS argument budget. Smaller scans run once. Gitleaks continues using its directory/history mode; Zizmor receives its complete workflow set in a single invocation. If a whole-context command or an individual target cannot fit, Sentinel reports a configuration error without silently dropping targets. No additional setup or menu action is required. The total scanner timeout and raw output size limit apply across the batches, not to each batch independently. If any batch fails, the previous report is retained and the current attempt is unsuccessful. The underlying scanner findings are still redacted and stored in the existing format.

For troubleshooting, inspect the selected project's `latest/run-status.json` (or profile-specific report directory) and the `tools[].execution` metadata: `candidate_count` (explicit file/manifest arguments only; null for directory/history), `batches_planned`, `batches_completed`, `batch_exit_codes`, and `coverage`. These are execution-plan diagnostics, not file-level coverage. A completed scanner with an unavailable or changed source fingerprint does not yield a successful standalone scan exit. Repeat the scan after resolving scope/fingerprint problems. The approved scanner rules, versions, locks and runtime management are unchanged. Native scanner batch equivalence and actual file coverage remain release acceptance requirements. If a large assessment exceeds the existing total timeout or output cap, select a smaller authorized target and inspect the incomplete status; do not treat the retained previous result as a current clean assessment.


## Inspect local security rules (SENT-STD.3.3)

```sh
./sentinel.sh rules inspect
./sentinel.sh rules inspect --json
```

The read-only catalog describes the exact bundled Semgrep and Gitleaks configuration bytes by SHA-256. It is not a signed approval or a runtime detection guarantee. If a config differs, the catalog is unavailable rather than claiming outdated coverage. Project discovery (menu 13) also shows the configured Semgrep rule count; no extra scanner is launched.

The local Semgrep bundle still contains **13 stable rule IDs: nine Python and four shared JavaScript/TypeScript rules**. Six existing categories have refined patterns: shell calls, unsafe YAML loading, file access, dynamic SQL construction, outbound URL requests and dynamic JavaScript evaluation. These are review-oriented security patterns, not proof of exploitable vulnerabilities. The revised pack passed its defined native fixture acceptance on an approved Semgrep 1.189.0 macOS installation (operator-reported result: 26/26 positives and 19/19 negative controls); repeat validation for your local scanner, rules and fixtures. General code-quality/style rules, other languages and comprehensive data-flow coverage are not implemented. Gitleaks still uses its two existing custom signatures and upstream defaults (whose count depends on the approved executable). OSV and Zizmor are unchanged. There are no imported registry packs or automatic rule downloads.

The rule pack is part of the existing Semgrep input fingerprint; rerun Semgrep after upgrading to refresh older results. A matched inventory does not certify engine syntax or coverage. See [local rule coverage and acceptance](security/docs/SENT-STD.3.3-rule-coverage.md) for all categories, limitations, provenance and native tests. Controlled broader rule-library development remains separate from this milestone.

## Scanner applicability and check coverage (SENT-STD.3.4)

Use menu **13 — Inspect Project Discovery** or `./sentinel.sh targets discover --target /path/to/project --json`. The same current applicability is shown before a scan and reassessed when reports are generated. Discovery is offline, does not install or execute scanners, and does not test scanner readiness. `./sentinel.sh verify` remains the explicit readiness check.

| Applicability | Meaning |
|---|---|
| applicable | Candidate inputs match the current adapter and known local rule scope. |
| not_applicable | No matching relevant inputs were discovered in the selected scope. This is neither a pass nor an installation error. |
| limited | Some candidates can be submitted but other known relevant inputs are outside the current adapter/rule selection. |
| unsupported | Known relevant inputs exist, but none are selected by the current adapter. |
| unknown | Required rule inventory or Git-root evidence could not be established. |
| blocked | Working-tree discovery found a blocking entry; the existing fail-closed policy remains. |
| independent | Optional offline AI synthetic fixtures; not evidence about the target application. |

Semgrep identifies known detected source extensions outside its candidate/rule set, including unsupported extensions of otherwise supported languages. OSV reports recognized but unselected manifest candidates (some may be companion metadata or container definitions; this is a conservative discovery warning, not proof of missing dependency findings). Zizmor's current adapter selects root `.github/workflows` files; discovered nested workflow inputs are disclosed rather than misclassified as absent. Gitleaks remains a directory check. Git history requires the explicitly selected verified repository root; it is independent of working-tree discovery and optional for primary-check completeness. No scope expansion, rule-pack changes or new scanners are introduced.

`run-status.json` and the check ledger distinguish execution state from applicability; configuration failures include a safe category such as `managed_binary_missing` or `integrity_verification`. `security-summary.json` adds current `applicability`, `required_checks`, `required_checks_incomplete`, `not_applicable_checks`, `check_coverage`, and `actual_source_coverage`. The existing `coverage` field is retained as a check-level compatibility alias. A primary scanner with genuinely absent inputs is not required; an applicable, limited, unsupported, unknown or blocked primary check cannot be silently removed from required coverage. A prior not-applicable result does not satisfy a newly relevant check. If all required primary checks have current complete check evidence and no relevant gaps, check-level coverage can be complete; actual file-level coverage remains `not_measured`. No applicable primary checks is not a successful assessment. Optional history and offline fixtures are disclosed separately. The Markdown summary explicitly labels the two coverage dimensions and shows required checks still incomplete, separately from the count of missing-coverage findings.

Execution semantics remain 0 for completed without findings, 1 for findings with complete selected execution, and 2 for incomplete/error/no applicable checks. A limited or unknown selected assessment returns 2 even if the scanner produced valid findings; those findings are retained. A solely not-applicable check returns 2 with an explicit not-applicable status and no native invocation. The applicability preview is a bounded snapshot, not a filesystem transaction or measured native coverage. Existing exclusion rules, scanner skips, actual file analysis and comprehensive detection remain separate release gates in SENT-STD.3.5, 3.9 and 3.10.

## Validate local Semgrep rules (SENT-STD.3.3A)

```sh
./sentinel.sh rules validate
./sentinel.sh rules validate --json
```

Use this command instead of invoking `semgrep --test` with the individual YAML file and fixture directory (that combination failed in Semgrep 1.189.0). Sentinel verifies the existing approved managed Semgrep, holds the existing installation operation lock, and runs native `semgrep scan` against temporary copies of the exact bundled config and three annotated fixture files. It compares the native JSON matches by fixture, original rule ID and start line against every `ruleid` and `ok` annotation. It does not import or execute the fixture programs, scan the selected project, install tools, download remote rule packs or enable telemetry. The isolated working directory and sanitized environment are not a network or OS sandbox.

Current fixture expectations: 13 unique rules; 17 rule/language pairs (9 Python, 4 JavaScript, 4 TypeScript); 26 expected positive matches and 19 negative controls. All three files must appear in native scanned-path evidence, with no native errors or reported skips, no missing expected matches or unexpected rule/line matches, and a successful process exit. Duplicate matches of the same rule on the same line are counted once. Negative controls are rule-specific and do not certify the code as safe. Any missing coverage, unverified runtime, timeout, invalid native output or failed assertion returns exit 2; only a complete pass returns 0.

Latest attempt evidence is written locally to `security/reports/sentinel/native-rule-validation.json` (ignored by Git). It records exact rule and fixture digests, scanner version, approved lock and manifest digests, platform, timestamps, counts and safe mismatch locations, without native source snippets or private project paths. Previous evidence is replaced by a running marker before each authorized attempt. A competing operation blocks validation without replacing that operation's evidence. Re-run after changing scanner, rules or fixtures; the shipped rule inventory's `pending` value is not a dynamic validation verdict. This is a native fixture acceptance gate, not proof of project coverage or the broader SENT-STD.3.10 detection benchmark. Native fixture acceptance was reported successful for Semgrep 1.189.0 on macOS. Each installation must establish its own current evidence.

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

**Free for the community. Commercial use through partnership.**

Sentinel is source-available under [PolyForm Noncommercial License 1.0.0](LICENSE.md) (SPDX: `PolyForm-Noncommercial-1.0.0`). Permitted purposes include noncommercial development and the specific personal and organizational uses described in the license. Uses outside that license require a separate written commercial agreement. We welcome mutually agreed financial sponsorship, engineering contributions, testing and strategic partnerships; commercial registration and permission are handled through written agreements, not telemetry or activation servers.

See [COMMERCIAL_LICENSING.md](COMMERCIAL_LICENSING.md), [NOTICE.md](NOTICE.md), [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), [CONTRIBUTING.md](CONTRIBUTING.md), [CLA.md](CLA.md) and [TRADEMARK.md](TRADEMARK.md). The rights holder must confirm the legal entity and third-party rights and approve the contributor agreement before public release. This package is source with an executable shell launcher, not a compiled binary. See [ROADMAP.md](ROADMAP.md) for remaining phases.
