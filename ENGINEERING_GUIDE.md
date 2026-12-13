# BLACKSMITH SENTINEL — Engineering reference

## Internal beta operating reference

For current rules see [RULES.md](RULES.md); for the release evidence and exact operator/source-runtime distinction see [RELEASE_EVIDENCE.md](RELEASE_EVIDENCE.md). The final interactive result renderer (`sentinel/assessment.py`) summarizes severity and code quality, current vs retained findings, native evidence and scope limitations, deterministic role-based actions and detailed report/findings/diagnostic navigation. `SENTINEL_TERMINAL_THEME=light|dark|auto` and `NO_COLOR=1` affect presentation only. Menu operation, managed scanner trust, reporting, scope and CI contracts remain the same. Historical sections below are retained; any 13/21-rule or 45/70-assertion numbers refer to earlier revisions.

Historical development and detailed diagnostics retained from the v0.7.1 baseline. For current installation, supported platforms and CI/CT, start with [README.md](README.md). Historical version and approval references below are evidence for their respective milestones, not current release pins. The reviewed release manifest and host-specific locks are authoritative.

# BLACKSMITH SENTINEL

**Software Security & Code Quality Assurance** — BLACK< SMITH Labs

Current internal beta v0.8.0-beta.1; publication deferred. Sentinel is a lightweight terminal application for managing integrity-verified security scanners and assessing independent software projects. No database, web service or external AI connection is required.

> Development source baseline, not a production-certified release. Native fresh-clone scanner installation and real scanner acceptance remain pending. See VALIDATION.md before public distribution.

## Current rule pack — SENT-KP.7.2

The active Semgrep configuration now contains 29 rules (25 security review, four code quality; 20 Python, nine JavaScript and nine TypeScript), exactly the tested KP.5.1 B configuration. The original 21 definitions and all eight KP.4.1 candidate definitions are unchanged. The native bundled fixture contract expands to 48 positive and 40 negative assertions, 38 rule/language pairs. Run `./sentinel.sh rules validate --json` using the verified managed scanner; the operator's Semgrep 1.189.0 native report passed 88/88 for this configuration. Local validation must be renewed when config, fixtures or approved runtime change. The 42 candidate development fixtures and 208 frozen Semgrep scenarios remain separate. Run the KP.7.3 production benchmark for direct parity with the previous native B evidence. No gate, runtime pin, scanner or dependency change.

## Historical rule pack — SENT-INT.5

The controlled local expansion contains 21 Semgrep rules: 17 security review rules and four code-quality rules. The original 13 rule definitions are unchanged. Eight new locally authored rules use the existing managed scanner and local YAML configuration; Python has 13 rules, JavaScript and TypeScript eight each. Gitleaks retains two local rules and upstream defaults; OSV and Zizmor are unchanged. No downloaded registry packs, new scanners or automatic fixes are introduced.

Use `./sentinel.sh rules inspect` (or `--json`) to see the catalog, classification, provenance, limitations and current native validation state. Run `./sentinel.sh verify` and `./sentinel.sh rules validate` before accepting the new pack. The fixture contract is 39 positive assertions, 31 negative assertions and 29 rule/language pairs, with no native skips/errors or unexpected hits. The expanded pack passed all 70 native assertions on the operator’s approved Semgrep 1.189.0 runtime. Repeat on a different rule configuration, fixture set or relevant runtime change.

Security findings remain potential weaknesses until reviewed. Code-quality findings are counted separately as `code_quality_issue`; a confirmed quality review does not convert the issue into a vulnerability. Scanner finding totals include both categories. The rules are deliberately narrow intrafile patterns, not complete taint analysis, comprehensive language support or proof of detection effectiveness. See `SENT-INT.5_Implementation_and_Validation.md` for individual rules and limitations.


## SENT-INT.5A — compatibility and rule-level review

At SENT-INT.5A the 21-rule pack was unchanged; that diagnostic now reads the hash-verified historical archive. The existing report-only command (`./sentinel.sh report --target "/path/to/project"`) regenerates the consolidated report from retained evidence, without running a scanner. It adds a Semgrep rule-level section with exact native rule IDs, current/historical counts, current shipped reference guidance, limitations and recommended review. Rule guidance is not historical rule-definition attestation or proof of a defect. Finding identities and security/quality categories are unchanged.

For a focused differential scan with the approved managed runtime:

```sh
python3 -B security/tests/compare_rule_compatibility.py --fixtures --yes
python3 -B security/tests/compare_rule_compatibility.py \
  --target "/path/to/project" --file "src/example.ts" \
  --file "src/example.tsx" --yes
```

The diagnostic checks the exact original 13-rule body digest, compares the original, expanded 21-rule and additions-only eight-rule packs on identical private TS/TSX snapshots, and emits bounded JSON to stdout. It uses the existing native runner, error normalization and coverage collector; no project reports are overwritten and no target code executes. No installation or rule activation is performed. Only explicitly selected authorized files are read (maximum 16 files, 2 MiB per file, 8 MiB total). Source/config/approval changes, malformed evidence and out-of-scope records fail closed. The isolated comparison does not copy project ignore configuration; its canonical rule IDs and controlled offline-oriented environment differ from normal report execution. It is not full-project parity, a network/filesystem sandbox or proof of root cause. Review warnings instead of suppressing or excluding affected files. See `SENT-INT.5A_Implementation_and_Validation.md`.

## Installation & first-time setup

### 1. System requirements

| Requirement | Details |
|---|---|
| Operating system | Linux or macOS execution backend; Windows via WSL2 is an interim route pending qualification. Native Windows execution is not implemented. |
| Python | Python 3.11+ for the Sentinel application; Python **3.12** is required for the currently approved macOS ARM64 Semgrep dependency lock |
| Python environment | `venv` and `pip` must be available; use an independent local environment |
| Git | Required to clone the repository and assess Git history |
| Internet access | Required for initial scanner downloads, official release checks and online vulnerability advisory queries |

The current bundled Semgrep approval is for **macOS Apple Silicon (ARM64), Python 3.12 and Semgrep 1.187.0**. Other platform/Python combinations require their own compatible approved lock. Python 3.13 or 3.14 may run Sentinel while the scanner runtime resolver selects a separate installed Python 3.12 for the approved lock. Native fresh-install acceptance on the supported platforms is still pending.

### Platform qualification (SENT-STD.3.10B)

Linux and macOS use the same POSIX execution and evidence protections. Native Windows currently lacks the Sentinel equivalents of no-follow directory-relative opens, POSIX locks, process-group cancellation and resource limits. Public entry points fail closed with an explicit message on unsupported hosts. This is not a claim that Semgrep itself lacks Windows support.

The interim Windows route is an existing WSL2 Linux distribution. In PowerShell, check `wsl.exe --list --verbose` and start the approved distribution (for example `wsl.exe --distribution Ubuntu`). Install Python 3.11+ (and the exact minor required by the reviewed scanner lock), Git, venv and pip inside that distribution. Clone Sentinel into its Linux home filesystem, not a Windows-mounted directory. Run the same Linux setup and acceptance commands below from the WSL shell. Use Linux paths for project targets; first qualify a disposable Linux-filesystem project. Windows-mounted targets (`/mnt/c/...`), Windows ACLs, junctions/reparse points and UNC paths are not qualified by this interim route. WSL2 is not a native Windows port or a security sandbox; no automatic WSL or scanner installation is added.

The manifest and wheel locks are host/architecture specific. Do not copy a macOS lock onto Linux, reuse unverified artifacts or treat a successful offline regression as proof of scanner readiness. Inspect `./sentinel.sh doctor` and `./sentinel.sh scanners`, then use the existing explicit approval/install workflow for the correct platform. For WSL setup see https://learn.microsoft.com/windows/wsl/install.

See `SENT-STD.3.10B_Platform_Qualification.md` for the platform release matrix and required native Windows work. The existing offline CI workflow now runs full regression on Ubuntu and macOS and an explicitly named unsupported-host boundary test on native Windows. Actual WSL2, native Linux scanner and native Windows scanner acceptance remain separate gates.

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

1. Open **5 — Scanner management**, then **2 — Install / update one scanner**.
2. Select each required scanner (Semgrep, Gitleaks, OSV-Scanner, Zizmor) individually. Sentinel handles the approved download, integrity verification and installation.
3. Select **3 — Verify installed scanner integrity (offline)** within Scanner Management.
4. Return to the main menu, select the intended project (menu 8, then 1 or 3), and run the individual or quick assessment. Confirm the displayed scan scope before executing.

No automatic downloads or scanner installations occur simply by launching Sentinel. No scanner binaries are bundled. Use `./sentinel.sh status` and `./sentinel.sh verify` to check readiness at any time. An unready or failed scanner means incomplete coverage, not a clean assessment.

### Troubleshooting: incompatible Semgrep dependency lock

Scanner Management and `./sentinel.sh status` display the scanner runtime requirement independently of installation readiness. `Python 3.12 / blocked` means the compatible interpreter or its pip/venv/ensurepip support was not found. On macOS, install it from a trusted package manager:

```sh
brew install python@3.12
python3.12 --version
```

On Linux install the required Python minor version and venv/pip support from your trusted distribution. Open Scanner Management, select option 1 to check versions, then option 2 and Semgrep. Sentinel creates and manages the scanner environment internally. No application environment replacement is necessary. Python is not downloaded or installed by Sentinel; it provides explicit guidance rather than invoking a package manager or requesting elevated privileges. The selected runtime must match the exact platform and lock minor version. A corrupt or unapproved lock is a separate error; do not edit hashes, copy platform locks, bypass verification or install Semgrep globally. For other platforms the existing explicit initial approval and official wheel/hash validation still apply.

Advanced `semgrep-lock` commands also select the required runtime; the isolated experimental remediation lab remains separate and does not authorize scanner activation. Operator-installed Python interpreters are a trust prerequisite, not publisher-attested by Sentinel.

## Features

| Scanner (provider) | Purpose |
|---|---|
| Semgrep (Semgrep, Inc.) | Local Python and JavaScript/TypeScript security and selected code-pattern checks |
| Gitleaks (Gitleaks project) | Secret detection in working tree and explicitly requested Git history |
| OSV-Scanner (Google / OSV.dev) | Dependency vulnerability matching against upstream advisory intelligence |
| Zizmor (zizmor project) | GitHub Actions workflow security audits |

- Individual scans, quick scan (four scanners), full scan (adds Git history), optional offline AI synthetic reference checks.
- Approved installation, update, exact version validation, SHA-256 checks, Semgrep dependency locks, repair, rollback, diagnostics and shared operation lock.
- Automatic scanner-specific Python runtime selection, compatibility diagnostics and separate managed scanner environments; native scanners do not need a Python dependency lock.
- Independent installation and project roots; parent-directory default, central multi-project registration and direct folder selection.
- Project-specific Markdown/JSON summaries, sanitized findings, freshness tracking, run history and quick report folder access.
- Extensible trusted scanner registry; adding metadata alone does not authorize an executable.
- Existing advanced release staging, lock approval and isolated experimental remediation workflows.
- No new scanners, external LLM calls, application dependency installation, automatic code changes or active probing in normal profiles.

## Projects and configuration

By default Sentinel selects its installation's parent directory, not the terminal's current directory. The installation is excluded from project discovery. A broad workspace containing nested Git repositories is blocked; select the specific project instead. Filesystem root and home are rejected. Select menu 8, then 1 to register/select/remove projects, or 3 to select a temporary custom folder.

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

Before scanning an unfamiliar project, select terminal menu **8 — Projects & scan scope**, then **4 — Inspect project discovery**, or run:

```sh
./sentinel.sh targets discover --target /path/to/project/backend
./sentinel.sh targets discover --target /path/to/project/backend --json
```

The JSON output can be saved locally with shell redirection outside the selected project directory. It contains relative file paths, so review it before sharing. No source contents, scanner calls, dependency installation or advisory requests are involved. The selected directory is the discovery boundary; a parent Git repository is not silently selected for history checks. No profile is required; `--profile NAME` optionally narrows the scanner candidates, while the overall inventory continues to describe the selected project.

Discovery recursively identifies regular files, source-language candidates, common package manifests/lockfiles and GitHub Actions workflow candidates. The existing Semgrep candidate set is Python and JavaScript/TypeScript (`.py`, `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`); other source types may be discovered but are not claimed to have bundled source rules. OSV execution retains its existing reviewed manifest-name list. Additional detected manifests are discovery-only. Zizmor execution retains selected-root `.github/workflows` YAML files; nested workflow candidates are listed separately. Gitleaks candidates include eligible hidden files such as `.env`, but its native directory invocation and ignore behavior are unchanged.

The preview lists excluded entries/subtrees and blockers. Excluded subtree descendants are not enumerated or counted. The canonical scope policy excludes the Sentinel installation, `.git`, runtime/cache conventions, legacy `security/.tools` and `security/reports` subtrees, and structurally recognized Python virtual environments. Generated build directories are handled per scanner. Symlinks, nested repositories, nonregular entries, unreadable directories and the bounded entry limit still block execution; select a narrower safe project. Discovery exit 0 means enumeration completed without a known blocker; exit 2 means blocked. It never means the project passed a security assessment.

Semgrep command construction and its input fingerprint now use the same source candidate set. Unrelated large assets no longer invalidate the Semgrep fingerprint; oversized eligible source files still fail closed. Ignore policy files and reviewed rule configuration are fingerprinted as well. Old Semgrep fingerprints are intentionally invalidated; rerun Semgrep after upgrading. These are candidate and freshness checks, not actual per-file scan evidence. File-level execution reconciliation and detection benchmarking remain SENT-STD.3.9 and SENT-STD.3.10. The existing summary's coverage flag describes completed/current checks, not a measured percentage of assessed source files.

### Scanner execution and larger projects (SENT-STD.3.2)

Sentinel automatically partitions large explicit Semgrep source-file lists and OSV lockfile lists when a single command would exceed a conservative OS argument budget. Smaller scans run once. Gitleaks continues using its directory/history mode; Zizmor receives its complete workflow set in a single invocation. If a whole-context command or an individual target cannot fit, Sentinel reports a configuration error without silently dropping targets. No additional setup or menu action is required. The total scanner timeout and raw output size limit apply across the batches, not to each batch independently. If any batch fails, the previous report is retained and the current attempt is unsuccessful. The underlying scanner findings are still redacted and stored in the existing format.

For troubleshooting, inspect the selected project's `latest/run-status.json` (or profile-specific report directory) and the `tools[].execution` metadata: `candidate_count` (explicit inputs or directory inventory; null for history), `batches_planned`, `batches_completed`, `batch_exit_codes`, and `coverage`. These are execution-plan diagnostics, not file-level coverage. A completed scanner with an unavailable or changed source fingerprint does not yield a successful standalone scan exit. Repeat the scan after resolving scope/fingerprint problems. The approved scanner rules, versions, locks and runtime management are unchanged. Native scanner batch equivalence and actual file coverage remain release acceptance requirements. If a large assessment exceeds the existing total timeout or output cap, select a smaller authorized target and inspect the incomplete status; do not treat the retained previous result as a current clean assessment.


## Inspect local security rules (SENT-STD.3.3)

```sh
./sentinel.sh rules inspect
./sentinel.sh rules inspect --json
```

The read-only catalog describes the exact bundled Semgrep and Gitleaks configuration bytes by SHA-256. It is not a signed approval or a runtime detection guarantee. If a config differs, the catalog is unavailable rather than claiming outdated coverage. Project discovery (menu 8, then 4) also shows the configured Semgrep rule count; no extra scanner is launched.

At SENT-STD.3.3 the local Semgrep bundle contained **13 stable rule IDs: nine Python and four shared JavaScript/TypeScript rules**. This historical baseline is preserved by SENT-INT.5; see the current rule pack above. Six existing categories have refined patterns: shell calls, unsafe YAML loading, file access, dynamic SQL construction, outbound URL requests and dynamic JavaScript evaluation. These are review-oriented security patterns, not proof of exploitable vulnerabilities. The revised pack passed its defined native fixture acceptance on an approved Semgrep 1.189.0 macOS installation (operator-reported result: 26/26 positives and 19/19 negative controls); repeat validation for your local scanner, rules and fixtures. At SENT-STD.3.3 general code-quality/style rules were not implemented. SENT-INT.5 introduces a bounded quality pack; other languages and comprehensive data-flow coverage remain outside its scope. Gitleaks still uses its two existing custom signatures and upstream defaults (whose count depends on the approved executable). OSV and Zizmor are unchanged. There are no imported registry packs or automatic rule downloads.

The rule pack is part of the existing Semgrep input fingerprint; rerun Semgrep after upgrading to refresh older results. A matched inventory does not certify engine syntax or coverage. See [local rule coverage and acceptance](security/docs/SENT-STD.3.3-rule-coverage.md) for all categories, limitations, provenance and native tests. Controlled broader rule-library development remains separate from this milestone.

## Scanner applicability and check coverage (SENT-STD.3.4)

Use menu **8 — Projects & scan scope**, then **4 — Inspect project discovery** or `./sentinel.sh targets discover --target /path/to/project --json`. The same current applicability is shown before a scan and reassessed when reports are generated. Discovery is offline, does not install or execute scanners, and does not test scanner readiness. `./sentinel.sh verify` remains the explicit readiness check.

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

## Scope and boundaries (SENT-STD.3.5)

Use menu 8, then 4, or `./sentinel.sh targets discover --target "/absolute/project/backend" --json` to inspect the resolved scope. Discovery exposes file classifications, exact exclusions, manifest selection reasons, repository root and applicability separately from candidate selection. Runtime/cache conventions are pruned before traversal; custom Python environments require `pyvenv.cfg` and an expected directory structure. `security/` itself remains eligible. Reserved names are policy conventions, not proof of trusted content. Review excluded paths; excluded descendants are not counted. Tests, configuration and dependency manifests remain eligible subject to scanner-specific selection. Generated build artifacts are excluded from source/dependency/workflow selection but remain eligible for secret detection; files above the Gitleaks size limit are disclosed as unselected.

Symlinks in remaining scope and nested repositories still block static scanning; no link traversal or automatic scope expansion is authorized. A repository subdirectory is recognized separately from its containing Git root. Select the repository root explicitly if you intend to assess repository-wide history. The directory Gitleaks adapter uses generated exact-path allowlists and validates returned paths; native pruning and ignore behavior require target-host acceptance. A target `.gitleaksignore` is disclosed as a limitation. The fingerprint reader rejects symlinked path components. These safeguards are not an operating-system sandbox; do not scan a tree undergoing concurrent untrusted modifications.

`rules inspect` and discovery now read matching local native validation evidence. A missing record is pending, changed configuration/fixtures/approval are stale, and failed or invalid records never establish a pass. Use `./sentinel.sh verify` for live scanner readiness and `./sentinel.sh rules validate` to refresh fixture evidence. Existing project assessments need a fresh scan after the scope fingerprint revision. Actual file-level execution coverage is still not measured.


## Semgrep analysis error handling (SENT-STD.3.5A.2)

For standalone project scans, a native `Syntax error` with severity `warn`, integer code `3`, a successful scanner process and a verified file in the exact planned batch is retained as a partial analysis warning. Existing `PartialParsing` handling is preserved. The runner continues its remaining planned batches using the existing total timeout and output limits. If every batch has usable results, valid findings and normalized warning metadata are retained; the result remains incomplete (`completed_partial` or `completed_partial_with_findings`, exit 2). This does not establish analysis coverage for the affected file. Native warning type and project-relative path are displayed; source snippets and raw parser messages are not retained. Unknown, malformed, unscoped or fatal errors, invalid results and process failures still reject current evidence and preserve prior retained results. New syntax-error acceptance is limited to explicit standalone batches; legacy invocations do not gain it. Native rule validation remains strict and rejects any analysis errors. No scanner reinstallation or rule changes are required.

Use `./sentinel.sh scan semgrep --target "/absolute/project" --yes` to repeat a failed assessment and inspect the new run status and summary. Generated test-report exclusions and manifest-selection refinements are included in the completion of SENT-STD.3.5A below.

## Scope completion (SENT-STD.3.5A)

Discovery, execution, fingerprinting and reporting reuse the same scope policy. Generated test-report conventions (including Playwright, Allure and HTML coverage) and common minified assets are not ordinary source/dependency/workflow targets, but remain eligible for secret detection under the existing file-size and runtime policies. Gitleaks displays exclusion reasons; archive contents remain unmeasured. Requirements variants use the OSV `requirements.txt:` parser prefix as documented for v2.7.1. Matching npm v2/v3 root declarations and concrete direct package entries may be represented by a selected lockfile; mismatches and unsupported formats remain visible. This is not a resolver, container assessment or package coverage proof. Finding context is path-derived and never suppresses findings or reduces their severity. Distinct manifest findings retain provenance; exact advisory groups provide a separate overview.

Batch diagnostics record accepted/rejected/partial states, elapsed time and failure index. Unknown native errors remain fatal. Standalone report-file replacement occurs only after usable batches and matching pre/post fingerprints; failed or changed-input attempts preserve prior evidence. The scope revision invalidates previous project fingerprints, so rerun all applicable checks. Report and ledger files are individually atomic, not one transaction.

For native acceptance on synthetic files, run `python3 -B security/tests/native_scope_acceptance.py --yes` from the installation; add `--with-osv` only to authorize package/version advisory lookups. The harness requires approved native scanners and never installs tools. Then rerun the selected project's quick assessment. See [completion handover](SENT-STD.3.5A_Completion_and_Validation.md). Actual file and rule detection coverage remain separate release gates.

## Offline AI reference checks — SENT-STD.3.6

Run menu 4 or `./sentinel.sh scan ai --target /path/to/project --yes`. The selected project is the **report context**, not an AI test target. The worker executes ten bundled synthetic reference scenarios, each with a positive and negative control (20 control groups). The project is never imported or executed by the worker; no native scanner, model, provider account, third-party package or network lookup is required. Consolidated reporting may still inspect project inventory and previously recorded evidence. Quick/full static scans do not automatically run these optional checks.

The expected result is `completed_partial` with 20/20 reference controls passed and ten target boundaries unverified. Exit 2 is intentional: no target application AI security coverage is established. A failed reference control is an operational gap, not a target vulnerability. The per-case result is stored in `latest/ai/results.json`; summary and history use the existing project report pipeline. The reference fingerprint depends on trusted installation code, fixture catalog and Python version, not the project files. Older reference evidence must be refreshed. Legacy reports remain readable.

Reference checks are narrow examples (data envelopes, authorization, owner filtering, output bounds, literal IP admission and escaped text); they do not establish model behavior, DNS/redirect safety, PDF parser safety, browser security, or real application enforcement. No target-supplied adapters or executable tests are loaded. Isolated Python startup and an empty child environment are not an OS sandbox.


## Reviewed scanner integration inventory — SENT-STD.3.7

```sh
./sentinel.sh scanners
./sentinel.sh scanners --json
```

Both commands are read-only and show the reviewed integration catalogue, not installed versions, integrity, scan coverage or approval. Use `./sentinel.sh verify` to check installed approved scanners. Quick/full modes and all existing scanner commands remain unchanged; Git history and offline AI keep their separate scope semantics. Additional scanners must be integrated in trusted source code and explicitly approved; target manifests cannot register a new scanner. See `ARCHITECTURE.md` and `SENT-STD.3.7_Implementation_and_Validation.md` for the extension contract and acceptance steps.


## SENT-STD.3.8 — Standalone functional parity regression

Run the reviewed Sentinel-only test inventory in a disposable installation snapshot:

```sh
python3 -B security/tests/run_standalone_regression.py
python3 -B security/tests/run_standalone_regression.py --json > standalone-regression.json
```

The JSON variant prints group progress to stderr. `--group` can select one or more exact reviewed test paths for troubleshooting; selected runs are not full-suite acceptance. No native scanner or target application scan is requested. Tests exercise synthetic fixtures and mock-only release services, including disposable offline installer fixtures. The harness excludes local report/runtime/configuration state (`sentinel.json`) and does not use inherited provider credentials. It is not an operating-system sandbox or a network firewall. Missing, empty, skipped, timed-out and failing groups prevent complete acceptance.

Compare two archived **quick** assessments of the same project/profile:

```sh
python3 -B security/tests/compare_assessments.py /path/to/before-snapshot /path/to/after-snapshot
```

Each directory must contain matching `run-status.json` and `security-summary.json` from that quick run (not a later AI or single-check run). The comparison emits aggregate counts and decisions, not raw findings, paths or fingerprint values. Changed or missing fingerprints, versions, stale evidence or incomplete execution metadata are inconclusive; OSV differences can reflect advisory drift. Matching results are evidence parity only, not actual file/package coverage or a security clearance. Native acceptance remains a separate local operation.

## Native coverage evidence (SENT-STD.3.9)

Run the normal `./sentinel.sh scan quick --target /path/to/project --yes` command. The terminal and consolidated report distinguish selected candidates, explicit submissions (directory scope for Gitleaks), native-reported targets or manifest sources, finding-only evidence, partial, skipped and unknown inputs. `run-status.json` and `check-status.json` include bounded project-relative path evidence under `execution.source_coverage`. `security-summary.json` contains aggregate evidence for current checks only. Discovery is not execution evidence; exclusions and unsupported inputs remain visible in `targets discover --json`.

Semgrep uses verbose native JSON targeting metadata, which is not proof of complete rule execution. OSV requests `--all-packages` and keeps normalized package identities and findings; the expected package denominator and successful advisory lookup for every package are not established. Gitleaks and Zizmor use finding locations only, and no finding does not prove a clean file was analyzed. Existing 8 MB output limits still apply. Full analysis coverage is not established. Older reports remain readable without new evidence.

Acceptance: `python3 -B security/tests/run_standalone_regression.py`, then `python3 -B security/tests/native_scope_acceptance.py --yes --with-osv` (omit `--with-osv` to skip optional synthetic advisory lookup). No scanner installation or upgrade is performed.

### Coverage evidence enhancements (SENT-STD.3.9A)

New scans retain a 64 KiB bounded inline path preview (up to 10,000 records) and a separate private, content-addressed `coverage-<sha256>.jsonl` inventory beside each scanner result. Each inventory is capped at 32 MiB, with record count, byte count, digest and explicit truncation stored in the existing execution ledger. The report validates the referenced inventory without following symlinks; missing or changed inventories are disclosed. History includes referenced inventories, not arbitrary JSONL files. Older reports remain readable. Retention/pruning of unreferenced content-addressed files is a later reporting lifecycle task.

OSV additionally classifies unresolved identity fields and inspects simple literal Python pins and supported npm v2/v3 lock entries. Reconciliation counts only comparable literal identities, not the full dependency population. Include/constraint references are classified, including whether a simple relative reference names an already selected manifest; Sentinel does not recursively follow, fetch, install or resolve those references. No new dependency network calls are made. Unsupported, conditional, unpinned and indirect declarations are not certified. Limits: 10,000,000 bytes per inspected manifest and 32 MiB aggregate inspection budget.

For Zizmor 1.32.0 only, Sentinel recognizes the reviewed informational workflow-completion log, with exact authorized path membership and a narrow clean-log grammar. If the channel is absent, ambiguous or contaminated by unexpected diagnostics, coverage remains finding-only or unknown. This does not prove all possible audits ran. Gitleaks stays directory-based: its path-start trace precedes file opening and trace can contain sensitive material, so routine scans do not enable it. No file-level completion evidence is fabricated. Unknown/finding-only paths now keep check coverage incomplete for all primary scanners. Execution completion, native evidence completeness and exhaustive analysis are distinct.

Run the existing full standalone regression and the updated native scope acceptance commands above. Target-host acceptance and exhaustive analysis coverage remain open; no scanner upgrades or reinstallation are required.


### Coverage diagnostics correction (SENT-STD.3.9A.1)

The reviewed literal requirements inspector now recognizes exact pins with SHA-256 hash options and pip-style continuations. Hash syntax recognition is not artifact verification. Plain numeric Python release versions are compared using zero-padded equivalence; other versions retain literal comparison. Per-manifest mismatch reasons distinguish missing names, unresolved native versions and differing versions. A conventional selected sibling `requirements.lock` can supply **candidate** compatibility evidence for simple numeric direct declarations, only when the exact candidate is also present in that lock's native inventory. It is not proof of lock generation provenance, the installed environment or advisory coverage. No includes are recursively opened by the inspector and no packages are installed or resolved. Comment-only manifests are distinguished from unsupported content and include-only manifests; absent native source evidence remains unknown.

For a new assessment, optionally resolve the opaque mismatch IDs to private local package names and versions (prints to the terminal, no report mutation):

```sh
python3 -B security/tests/inspect_dependency_mismatches.py \
  --target /path/to/project \
  --status /path/to/assessment/run-status.json --show-identities
```

The lookup verifies the sidecar digest/count/size and original manifest SHA-256, and only reads still-selected manifests. Do not publish its output. For old assessments without the new mismatch IDs, rerun the scan first. Bounded mismatch samples and truncated inventories remain explicitly partial.

The standalone Zizmor adapter explicitly selects offline mode and a reviewed info-level logging filter, preserving the no-advisory-network contract. The pinned completion parser accepts the exact upstream default-offline notice in its expected sequence and rejects unknown, duplicate or unattributed log events. No arbitrary warning text is persisted. Other native log formats remain unverified. Gitleaks remains unchanged; selected path records are not per-file analysis attestations. See the implementation report for the proposed bounded acceptance policy and unresolved release gate.


## SENT-INT.5A.1 — rule isolation

Use `python3 -B security/tests/compare_rule_compatibility.py --fixtures --isolate --yes` to check all 15 frontend additions subsets and the three original comparison packs. Expected fixture result: eight matches, no unexpected findings/warnings. To diagnose an authorized project's TS/TSX parser warning, use `--target` with explicit relative `--file` arguments, `--isolate --yes`. The output lists minimal observed reproducing subsets; it is not parser root-cause proof. The existing report-only command now resolves shipped guidance from the installation root, independently of target project context. No production rules or approvals change.

### Empty-catch compatibility qualification (SENT-INT.5A.2)

Run `python3 -B security/tests/compare_rule_compatibility.py --fixtures --empty-catch --yes` with approved Semgrep 1.189.0. For private investigation, use `--target <project> --file <relative.js-or-ts-path>` (repeat `--file`, up to 16). This opt-in diagnostic compares the current production pack and an experimental structural empty-catch formulation with and without optimizations. It uses private, bounded snapshots, does not promote rules or modify existing reports, and retains every native partial-parsing warning. The `empty_catch` object is the candidate-specific decision; the outer state still reflects the existing production comparison. New candidate matches on private source require review; no automatic activation. Use the actual installed rule validation and full-project acceptance before any later promotion. No new scanner or external dependency is required.

## Bounded parser qualification (SENT-INT.5A.3)

Run `python3 -B security/tests/compare_rule_compatibility.py --fixtures --parser-probe --yes` to compare four generic TS/TSX source snapshots with before/after empty-catch controls. It uses the existing approved Semgrep runtime, original/expanded/additions configurations, unoptimized variants, and isolated current catch rule plus TypeScript-only and JavaScript-only language diagnostics. These last two variants may have different native eligibility and are not production replacements. The per-target `parser_probe` result explicitly retains warnings and missing/unexpected matches; no automatic promotion or warning suppression.

For explicitly authorized private source snapshots, use `--target /path/to/project --file relative/file.ts --parser-probe --yes` (repeat `--file` as needed). No target execution, installation, source edits or replacement of assessment reports. The independent compiler check, using only generic fixtures and an already trusted TypeScript compiler, is documented in the INT.5A.3 validation report. No compiler becomes a Sentinel runtime dependency.

## SENT-STD.3.10 — detection effectiveness benchmark

Run the separate scenario-labelled benchmark without scanning customer source:

```sh
python3 -B security/tests/run_detection_benchmark.py --yes > sentinel-benchmark-local.json
# Optional: explicitly authorize synthetic dependency advisory queries.
python3 -B security/tests/run_detection_benchmark.py --yes --with-osv > sentinel-benchmark-all.json
```

Choose one command; `--scanner` can select a subset. The 136 fixed labelled scenarios distinguish observed report accuracy from evidence-conditioned metrics and unmeasured cases. See `security/tests/benchmark/README.md` for label scope, methodology, provenance and limitations. A successful run does not imply a passed release gate, security clearance or exhaustive coverage. No approved thresholds are changed.
