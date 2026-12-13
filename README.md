# BLACKSMITH SENTINEL

**Software security & code-quality assurance by BLACK< SMITH Labs**

Built for our own engineering. Designed to help developers review software projects through a unified, integrity-verified scanner workflow.

> **Internal beta v0.8.0-beta.1 — feature freeze.** Intended for owner evaluation; publication deferred. Public release criteria remain in [RELEASE_DOD.md](RELEASE_DOD.md). Not a certified release.

## What Sentinel does

| Capability | Integrated technology |
|---|---|
| Security-pattern and code-quality review | Semgrep; 29 local rules (25 security, 4 quality) for Python, JavaScript and TypeScript |
| Working-tree and explicit Git-history credential review | Gitleaks |
| Dependency advisory matching | OSV-Scanner |
| GitHub Actions workflow security review | Zizmor |
| Offline AI reference controls | Synthetic checks only; no LLM or application security assessment |

Sentinel manages approved scanner runtimes, separates installation from project scope, and produces local Markdown/JSON reports with finding identities, review guidance and coverage limitations. No database, server, external LLM or application dependencies are required to start Sentinel. It does not execute the assessed application or automatically remediate source code.

## Key features

- Integrity-verified scanner lifecycle: explicit version checks, approved install/update, verification, repair and recovery; scanner-specific isolated runtimes.
- Quick, full, individual and synthetic offline reference assessments; project registry, named scopes, conservative discovery, batch execution and independent evidence/history.
- Action-oriented assessment summary with severity, current-versus-retained counts, coverage limitations, deterministic actions, light/dark themes and on-demand findings/diagnostics.
- Local sanitized Markdown/JSON reports and headless CI/CT integration; no automatic source modification, external LLM, background service or scan on menu entry.
- Eight new Cloudflare-informed security rules: JWT time and identity validation, TLS verification, unsafe YAML shortcut, DOM HTML sinks, Django autoescape, Flask debug and model remote-code trust. All active in the normal Semgrep configuration; [exact rule inventory and limitations](RULES.md).

## Quick start

For your existing tested installation, apply the KP.8 delta instead of replacing the runtime or manifest. For a clean source distribution, unpack to a separate trusted directory and provision the approved host-specific runtimes. The bundled source snapshot has an older macOS ARM64 Semgrep 1.187.0 lock; the operator's 1.189.0 approvals are not included. Never infer approval from benchmark results.

Use Python 3.11+ with venv/pip and Git on a qualified host. Python 3.12 is required by the previously validated macOS ARM64 Semgrep lock; the exact reviewed host-specific lock is authoritative. Internet access is required for approved downloads and online advisory queries.

```sh
cd /path/to/BLACKSMITH_SENTINEL
python3.12 -m venv .sentinel/venv
./sentinel.sh --version
./sentinel.sh doctor
./sentinel.sh
```

Use the supplied internal source archive or an authorized private checkout. In the menu select **5 — Scanner management**, then **2 — Install / update one scanner** for each reviewed scanner, followed by **3 — Verify installed scanner integrity**. An unapproved or incompatible lock must be reviewed using the existing scanner approval workflow before use. Never copy a platform lock, bypass hashes or use a global substitute binary. A failed `doctor` before provisioning indicates missing prerequisites or scanner readiness; resolve those before scanning.

Select the project via **8 — Projects & scan scope** or run the CLI directly with an explicit, authorized project directory outside the Sentinel installation:

```sh
./sentinel.sh verify
./sentinel.sh --target "/path/to/project" targets discover
./sentinel.sh --target "/path/to/project" scan quick --yes
./sentinel.sh --target "/path/to/project" report show
```

`quick` runs the four primary scanners without Git history. `full` additionally selects Git history and requires an explicitly authorized repository root. OSV queries can transmit package/version metadata to advisory services. For local-only source checks, select `semgrep`, `gitleaks` or `zizmor` individually. `scan ai` exercises reference controls only. Use `./sentinel.sh --help` for the command list.

The terminal menu groups assessment, scanner management, rules, reporting, projects and diagnostics. Use **6 — Rules & detection inventory** to inspect the existing rules or explicitly validate bundled fixtures. See the [operator guide](sentinel/README.md) for the full menu. No online update check or scan starts on menu entry.

After an interactive scan, the assessment result screen summarizes this operation's findings by security severity, code quality, execution and coverage, with deterministic next actions for testing, development and administration. Use **1** for the detailed report, **2** for current findings and remediation, **3** for diagnostics, or **Enter / 0** to return. Retained results from other checks are clearly separated; a clean selected check is not project-wide clearance. Direct CLI and headless exit codes and report schemas are unchanged. The assessment uses aligned severity/category rows and separates current scan coverage from the consolidated project status. For terminal contrast, set `SENTINEL_TERMINAL_THEME=light` or `dark` before launching; `auto` (default) uses a recognized `COLORFGBG` hint or the terminal foreground for status text. `NO_COLOR=1` disables ANSI colors.

## CI / continuous testing

Sentinel has a non-interactive CLI and conventional process status codes. Use a separately provisioned, verified installation on a qualified runner; scan a trusted checked-out project with an explicit target. Example:

```sh
/path/to/sentinel/sentinel.sh --no-interactive verify
/path/to/sentinel/sentinel.sh --no-interactive --target "$PROJECT_ROOT" scan quick --yes
```

Exit 0 is a completed invocation with no findings reported and no known blocking coverage gaps under the current scan contract; 1 means findings; 2 means incomplete, unavailable, failed, cancelled or not applicable. Report generation failure also returns 2. None of these codes is an exhaustive security clearance. See [CI/CT integration](CI_INTEGRATION.md) for exact semantics, private evidence handling and a pipeline example. CI orchestration is external; Sentinel does not install a background service.

## Platform readiness

| Platform | Current status |
|---|---|
| macOS ARM64 | Existing installation native benchmark, production validation and operator smoke tests completed; clean release qualification pending |
| Linux x86-64 | POSIX backend and focused offline regression tested; approved Linux runtime and clean native acceptance pending |
| Intel macOS / Linux ARM64 | Qualification pending |
| Windows via WSL2 | Proposed interim Linux route; actual WSL2 qualification pending |
| Native Windows | Not implemented; explicitly blocked |

Do not advertise pending platforms as supported. The final first-release matrix requires owner approval. The Windows release requirement is not silently waived.

## Evidence and limitations

SENT-KP.7.2 integrates the exact measured 29-rule configuration B from the Cloudflare-derived P1 evaluation. On the same 180 author-labelled security scenarios, correct detections improved from 30 to 71 (recall 33.33% to 78.89%, precision 63.83% to 80.68%); no additional labelled false positives or lost existing detections. Paired five-run candidate comparison measured median scanner wall time +5.20%, child CPU +5.24%, waited-child peak RSS +1.45% and Python worker peak RSS +2.77%. These are pre-integration candidate benchmark results, not production or real-project accuracy. Native production fixture validation passed 88/88; production parity returned exit 0 per operator. Public release approval remains pending. Source provenance and MIT notice are in [third-party notices](THIRD_PARTY_NOTICES.md). See [release evidence](RELEASE_EVIDENCE.md).

The December 2026 macOS ARM64 baseline measured 136 author-labelled synthetic cases. Semgrep reported 39 true positives, 19 false positives, 41 true negatives and 21 false negatives in 120 designated cases; direct positive cases were 28/29, variants 9/29. Four cases had partial parser evidence. The smaller scanner datasets are deliberately narrow. These measurements are not representative production accuracy or certification. Review all findings and missing/partial/unknown evidence; a quiet scanner is not proof of safety. Existing release gates remain in force until explicitly revised.

See [internal beta release notes](RELEASE_NOTES.md), [benchmark methodology](security/tests/benchmark/README.md), [architecture](ARCHITECTURE.md), [engineering reference](ENGINEERING_GUIDE.md) and [validation history](VALIDATION.md).

## Internal evaluation and feedback

Use [GitHub Issues](https://github.com/Bitstorical/blacksmith-sentinel/issues) for reproducible bugs and feature requests once the repository is public. Never post credentials, private source code or full reports. For vulnerabilities in Sentinel itself, follow [SECURITY.md](SECURITY.md). The [roadmap](ROADMAP.md) is a deferred backlog; feature development is frozen. [Operator and CI/CT manual](docs/BLACKSMITH_SENTINEL_Operator_and_CI_CT_Manual_v0.8.0-beta.1.pdf).

## License

Source-available under [PolyForm Noncommercial 1.0.0](LICENSE.md). Use outside the public license, including ordinary for-profit internal CI use, requires separate written permission. See [commercial participation](COMMERCIAL_LICENSING.md), [third-party notices](THIRD_PARTY_NOTICES.md) and [contribution terms](CONTRIBUTING.md). No licensing or usage telemetry is introduced.
