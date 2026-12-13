# CI / Continuous Testing integration

File purpose: Headless integration contract and qualification instructions. Version/date: SENT-REL.1 / 2026-12-13. Company: BLACK< SMITH Labs. Owner: Habip.D.

## Scope

Sentinel is a CLI security/quality assessment stage that can run alongside application build and test jobs in an existing CI/CD or continuous-testing pipeline. No CI plugin, service, webhook, network listener or new scanner is required. The pipeline schedules executions; Sentinel does not run in the background. It does not replace unit/integration/end-to-end tests. Offline AI reference controls do not test the application.

## Runner setup (once, outside ordinary CI jobs)

Use an isolated, qualified POSIX runner. Keep Sentinel in a trusted directory outside the checked-out target, with its reviewed version, host-specific scanner approvals and managed installations. Use the existing installation/verification procedure in README and scanner management. Verify the exact pinned binaries and locks. Do not download, update, approve or repair scanners automatically on every build. An ephemeral hosted runner requires separately qualified provisioning; this guide does not provide a bootstrap image. Native Windows is not implemented; WSL2 and other hosts require actual qualification.

Use only authorized projects and trusted refs. Do not run unreviewed fork/PR code on a persistent privileged self-hosted runner, and do not expose trusted scanner state or tokens to untrusted jobs. Use isolated/disposable runners for untrusted work, after separate security qualification. Sentinel is not a sandbox. Run one operation at a time per installation or use isolated installations for parallel jobs. Keep report storage private, separate from the target and outside public logs/artifacts. Use least privilege. For commercial use obtain separate written permission where required by the license.

## Existing CI stage — POSIX shell

Set `SENTINEL_HOME` to the trusted installation and `PROJECT_ROOT` to the absolute checked-out project directory. The runner must already have all four managed scanners verified. The following is a strict stage: any nonzero exit fails the job. OSV advisory queries may send package/version metadata to upstream services; `--yes` explicitly approves the selected scan including that behavior. Do not run quick if that network behavior is not allowed.

```sh
set -eu
: "${SENTINEL_HOME:?Set the trusted Sentinel installation path}"
: "${PROJECT_ROOT:?Set the authorized project checkout path}"
"$SENTINEL_HOME/sentinel.sh" --no-interactive verify
"$SENTINEL_HOME/sentinel.sh" --no-interactive --target "$PROJECT_ROOT" scan quick --yes
```

For a CI system such as GitHub Actions, the following step can be added **after** the existing trusted checkout and runner provisioning. Set `SENTINEL_HOME` as a runner environment variable. The example is not an enabled workflow and has not been executed in hosted CI.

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

The same shell commands can run in Jenkins, GitLab CI or another POSIX job. Use individual checks for a targeted or network-restricted stage (verify only the selected scanner if appropriate). `full` includes Git history and should run only when explicitly authorized and a suitable checkout is available. The current version adds no SARIF uploader, CI marketplace action, policy server or vendor-specific adapter.

## Exit-code contract (scan command)

| Code | Meaning | Strict CI handling |
|---|---|---|
| 0 | Scanner invocation completed without findings or known blocking gaps; report generation succeeded | Continue; not a security clearance |
| 1 | Findings reported under the current completed execution contract; report generation succeeded | Review / fail strict stage |
| 2 | Incomplete or unsupported coverage, all checks not applicable, invalid selection, unavailable runtime, scanner error, timeout, cancellation or report failure | Block and investigate; never reinterpret as clean |

The code 2 category includes useful partial results; it is not always a scanner crash. A quick scan can routinely return 2 under current strict native coverage accounting, including Gitleaks unknown no-finding paths. The product does not yet have an approved bounded-coverage policy that turns those into pass. The current gate remains unchanged. For beta evaluation use a separate review-only job that retains the actual failed/attention-required status; do not implement `|| true`, `continue-on-error` as a security gate, or simply promote on a zero finding count. A deployment decision should be a distinct approved process, not based only on scanner exit or benchmark scores.

## Private evidence and continuous testing

Reports are generated after every attempted scan, under the installation's project-specific report directory. `paths` identifies the location; `report show --format operation` shows the most recent operation metadata; `report show --format json` reads the retained aggregate summary. Aggregate reports may contain historical/stale evidence. On report failure, do not export a previous report as this invocation's result. In a private environment, review current run identity, target, profile, input fingerprints, check states and report-generation result before retaining/exporting artifacts. Keep logs and source paths private; no automatic report upload or SARIF publication is enabled.

Sentinel's own continuous testing runs independently of the target application:

```sh
cd "$SENTINEL_HOME"
python3 -B security/tests/run_standalone_regression.py
./sentinel.sh --no-interactive verify
./sentinel.sh --no-interactive rules validate
python3 -B security/tests/run_detection_benchmark.py --yes --with-osv
```

The regression is offline and does not scan projects. Native rule validation uses synthetic fixtures. The benchmark uses fixed synthetic labels and `--with-osv` explicitly authorizes advisory queries. These are release qualification checks, not something to run on every application commit. Schedule periodic runtime/rule acceptance separately from application CI.

## Final release acceptance

On every advertised platform verify a clean approved installation and headless operation against disposable authorized test projects; retain actual status, report, and run provenance. Exercise a no-finding eligible check, a finding, a failed/incomplete case, and report failure. The CLI regression tests verify 0/1/2 and report-failure precedence with mocks; actual runner/CI end-to-end validation is still pending. No deployment policy or new mandatory platform is introduced by this guide.
