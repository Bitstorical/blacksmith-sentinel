# SENT-STD.3.7 — Extensible scanner integration architecture

File purpose: Implementation and validation handover. Version/date: SENT-STD.3.7 / 2026-12-12. Company: Blacksmith Labs. Owner: Habip.D.

## Baseline and design decision

The existing standalone 3.6 source already had a scanner/provider registry, verified installation and runner, bounded execution planner, scope discovery, normalized evidence and reporting. The missing piece was duplicated integration metadata and implicit name-based dispatch. Extend the existing catalogue; retain scanner-specific native behavior and the security runner as the only scanner orchestration/evidence writer. No new scanner or dynamic plugin framework is added. Keep v0.7.1 until standalone release acceptance.

## Implemented work packages

| Scope | Implementation |
|---|---|
| Canonical registry | Immutable scanner and check specs; execution contracts, roles, report paths, upstream artifact metadata, scan modes and reference scope |
| Execution adapters | Explicit reviewed standalone command and normalization binding maps; planner uses registry layouts, exits and batch contracts |
| Scope adapters | Explicit candidate-selection functions; generated-artifact inclusion from registry; existing applicability, boundaries and fingerprints retained |
| Lifecycle | Existing bootstrap and release review share registry artifact sources; unsupported IDs and mismatched distributions rejected by runner |
| Reporting | Report path and parser bindings derived from check registry; independent AI parser explicitly registered |
| Operator visibility | Existing `scanners` command extended; read-only `scanners --json` |
| Validation | 307 baseline + 11 new integration + 2 package integrity + 4 selected release tests passed; native and full release-update acceptance pending |

## Contract and extension boundary

Every installable scanner has one reviewed spec and one explicit command, selection, normalization and report parser binding. The `require_bindings` helper rejects mismatched identity sets/noncallables and returns immutable maps. Execution uses the existing verification, timeouts, cancellation, temporary output, redaction, input fingerprint and atomic publication machinery. Metadata alone cannot activate an arbitrary scanner. A future scanner still needs code-reviewed applicability, fingerprint, profile and legacy compatibility policies where relevant; native and release lifecycle validation before activation. No claim of drop-in arbitrary plugins, general scanner schemas, or support for a new distribution mechanism. Legacy embedded layout remains transitional and its established commands are unchanged.

Existing four scanner identities, scan modes and report paths remain unchanged. Gitleaks history still needs an explicitly selected repository root. Offline AI is an optional independent reference check, not target AI assessment. OSV retains its possible advisory network lookup. All scanner pins, lock files, approval receipts, rules and scope revision are unchanged by this delta.

## Validation results and limitations

324 completed passing tests (307 established focused tests, 11 new tests, 2 package-integrity tests, 4 selected release tests). Initial test invocation lacked the script import path and was repeated successfully. The additional complete release-update group did not finish within the execution limit; only the four selected tests are claimed. Native scope harness stopped at the approved-runtime guard on the development host; native acceptance remains pending. No real project was scanned by this development run. No measured actual source/package coverage or detection effectiveness claim is made. The previous 3.6 target-host output reported 20/20 reference controls and ten unverified target boundaries.

## Apply and accept

From the existing 3.6 installation, apply the delta; do not overwrite local tools, approvals or reports. Run:

```sh
./sentinel.sh scanners --json
./sentinel.sh verify
./sentinel.sh rules validate
python3 -B security/tests/native_scope_acceptance.py --yes --with-osv
./sentinel.sh scan quick --target "/path/to/project" --yes
./sentinel.sh scan ai --target "/path/to/project" --yes
```

OSV harness and quick assessment may transmit dependency package/version metadata; omit `--with-osv` for local-only fixture tests. Verify that all four scanners retain their prior approved versions/readiness; fixture assertions and batch equivalence pass; quick scan preserves candidates and normalized results for unchanged inputs, subject to advisory data freshness; existing incomplete-coverage policy remains visible; offline reference checks remain separate. Full release-update regression (mock fixtures only) should be rerun separately, and any timeout investigated before final release. See VALIDATION.md. No scanner reinstall or network download is needed by the registry itself.
