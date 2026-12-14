# SENTINEL — Engineering guide

Version: v0.8.0 | Black < Smith Labs | Owner: Habip.D

## Development environment

Follow [installation and prerequisites](README.md#quick-start). Python 3.11+ runs the application; managed Semgrep selects the approved lock's Python minor independently. Use a trusted checkout outside assessed projects, an isolated environment and Git. Native Windows is not implemented. No model API or server is needed.

```sh
./sentinel.sh --version
./sentinel.sh --help
./sentinel.sh scanners
./sentinel.sh status
python3 -B security/tests/run_standalone_regression.py --json
```

The offline harness copies only reviewed distribution inputs into a temporary installation and isolates HOME/TMPDIR; it is not an OS sandbox. Use synthetic fixtures only. No test should depend on installed scanners or personal project files. See [test guidance](VALIDATION.md).

## Component ownership

See [architecture](ARCHITECTURE.md) for the application, scanner registry, managed runtime, scope, execution and evidence boundaries. The terminal guide is [sentinel/README.md](sentinel/README.md); scanner orchestration is [security/README.md](security/README.md).

- Application code: `sentinel/` and `sentinel/services/`; entry points `sentinel.sh`, `sentinel/__main__.py`, `sentinel/cli.py` and `sentinel/console.py`.
- Security execution: `security/scripts/`; reviewed policies and rule inventories in `security/configs/`.
- Offline regression: `sentinel/tests/` and `security/tests/`; native fixture sources and frozen benchmark assets are intentional distribution inputs. Never execute the fixture source.

## Verified scanner lifecycle

Use Scanner Management (menu 5) to compare approved/installed/latest official versions, install or update one reviewed scanner, verify offline, repair or inspect diagnostics. An official upstream release is not itself approval. Preserve exact version checks, approved dependency locks, publisher hashes, verified receipts, operation locking and rollback. `security/configs/tools.json` and its referenced host-specific lock are authoritative; use the local approved manifest rather than copying another platform's lock. Unsupported or incompatible hosts fail closed. Use `./sentinel.sh --help` for advanced staging/verification, digest-bound activation and lock approval. See [tool approval policy](security/tool-versions.md).

### Isolated Semgrep remediation laboratory

Ordinary installation uses Scanner Management. The isolated remediation workflow never approves the operational scanner. Use `./sentinel.sh semgrep-remediation --help` for status, network-authorized candidate preparation, offline verification/test and lab-only approval. Do not transfer experimental locks into the operational manifest outside the approved release workflow.

## Project and assessment workflow

Use the project registry or an explicit authorized external target. Project profiles narrow candidate inputs; inspect them with `targets discover`. `quick` selects four primary scanners, `full` also selects authorized Git history, individual checks select one engine. OSV may transmit package/version metadata to advisory services. `scan ai` exercises synthetic reference controls, not target AI security. Read [policy](security/POLICY.md) before enabling any active assessment. The standard profile never executes the target or fixes code automatically.

## Rule changes and regression

The current 29 local rules include eight Cloudflare-informed security review definitions. See [rules and provenance](RULES.md). Preserve exact active configuration/inventory binding, existing canonical IDs, remediation and redaction; add separate positive/negative native fixtures, test language applicability, review candidate changes against frozen labels and document limitations. A new rule is not a confirmed vulnerability; do not tune labels or hide parser warnings to improve results. Use `rules inspect`, `verify semgrep`, `rules validate --json` and the [benchmark guide](security/tests/benchmark/README.md).

## CI, reporting and contribution

Use [CI integration](CI_INTEGRATION.md) for headless status 0/1/2, trusted runner setup and private evidence. Keep reports, credentials, runtime directories, registered project configuration, raw qualification references and archives outside public commits. Do not treat a successful report generation or zero findings as full coverage. Review [contribution terms](CONTRIBUTING.md), [security reporting](SECURITY.md) and [license](LICENSE.md) before submitting changes. No new functional scope is authorized by the v0.8.0 documentation cleanup.
