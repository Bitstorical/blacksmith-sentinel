# SENT-STD.3.9A.1 — Targeted coverage evidence correction

**Black < Smith Labs | BLACKSMITH SENTINEL | v0.7.1 | 2026-12-12**

## Scope

Reuse the 3.9A coverage collector, registry, standalone scanner execution, scope boundaries, normalized reports, fingerprint validation and content-addressed inventory. No scanner upgrade, approval or dependency-lock modification, licensing change or new scanner framework.

| Work package | Implementation | Status |
|---|---|---|
| 3.9A.1.1 | Explicit Zizmor offline mode, controlled INFO filter, exact fixed notice and stricter event attribution | Implemented; native acceptance pending |
| 3.9A.1.2 | Per-manifest exact/equivalent match modes and fixed mismatch reasons, bounded opaque identity IDs, opt-in local lookup | Implemented; exact identities from previous run unavailable until new evidence |
| 3.9A.1.3 | SHA-256 hash-qualified pins and logical line continuations | Implemented and fixture-tested; native OSV acceptance pending |
| 3.9A.1.4 | Simple numeric declaration compatibility with selected conventional sibling lock and native exact identity | Implemented as candidate evidence only, no lock-generation provenance claim |
| 3.9A.1.5 | Comment-only, include-only and noncomparable declaration classification | Implemented; native missing sources remain unknown |
| 3.9A.1.6 | Gitleaks instrumentation feasibility | Reviewed; stock completion limitation remains, no fork or trace authorized |
| 3.9A.1.7 | Full regression and native acceptance | 416 distinct tests across completed 36 groups; local single full run and native acceptance pending |

## Technical decisions and limitations

Zizmor 1.32.0's upstream main loop issues an offline-mode warning when no token is present and `--offline` is not explicit. The previous narrow clean-log parser rejected this otherwise normal line. The actual previously rejected stderr is not available, so this is a verified source-level cause, not a confirmed diagnosis of the exact native run. The standalone adapter now explicitly requests offline execution and sets `RUST_LOG=warn,zizmor=info`. The parser supports the exact pinned notice after startup and before completion, with no general warning bypass. Unexpected lines, duplicate completions and paths outside the explicit batch invalidate the completion channel. Existing finding evidence survives. The completion events concern the configured loop, not all possible audits. Reviewed upstream source: https://github.com/zizmorcore/zizmor/blob/v1.32.0/crates/zizmor/src/main.rs and https://github.com/zizmorcore/zizmor/blob/v1.32.0/crates/zizmor/src/registry/input.rs.

OSV already retains normalized package inventory and findings; no change to finding identities or scanner flags. The expected static subset now accepts well-formed SHA-256 hash options and continuations, without verifying hashes or expanding includes. Numeric PyPI release components compare with zero-padding equivalence; nonnumeric versions retain literal comparison. This is not a general PEP 440 resolver. Missing native identity records are never silently filled. Per-manifest mismatch records retain at most 128 opaque SHA-256 identity IDs, fixed reasons and a manifest digest, no new raw package names/versions in coverage metadata. The optional local lookup reads only selected manifests and verifies unchanged bytes and the referenced sidecar before disclosing the identity. Aggregate counts and explicit truncation remain. The manifest digest and sidecar checks are local integrity checks, not authentication of the full ledger.

A selected `requirements.lock` in the same directory is only a candidate for declaration compatibility. It must contain supported literal pins, and each compared lock identity must appear exactly in the native lock inventory. Only a conservative subset of numeric version constraints can be compared; multiple candidate versions, missing native identity, unsupported syntax and incompatible candidates are distinct. This does not establish lock generation provenance, direct dependency intent, platform-specific install state or successful advisory matching. Do not use candidate compatibility to replace the missing-version diagnostic or to mark a manifest as covered.

Gitleaks v8.30.1 source confirms path-start occurs before open; later fragment processing has additional skip/error paths. A safe completion interface is technically plausible but requires coordinated upstream source/detector instrumentation (including all fragment outcomes, no raw secrets, explicit skip/error states, bounded events), release provenance review and new native fixtures. It is not supplied by the reviewed stock interface. No custom build, trace, per-file process fanout or new executable approval. References: https://github.com/gitleaks/gitleaks/blob/v8.30.1/sources/files.go and https://github.com/gitleaks/gitleaks/blob/v8.30.1/sources/file.go.

### Proposed bounded acceptance policy (requires owner approval)

- Semgrep: reconcile every selected input to native target/skip/partial/unknown evidence; do not equate target inventory with complete rule execution.
- Gitleaks: retain authorized directory scope, complete bounded candidate inventory, marker controls, native accepted execution and finding-path evidence; explicitly declare unknown clean-file analysis. Never report a fabricated percentage. Native per-file completion remains an upstream limitation.
- OSV: distinguish submitted manifests, native source records, literal identity reconciliation, unresolved versions, supported candidate lock evidence and advisory completeness. Missing or unresolved evidence remains visible.
- Zizmor: require attributed configured-loop completion for every selected workflow where the reviewed native event is available; otherwise unknown with fixed diagnostics.
- Overall: separate execution, native evidence and exhaustive analysis. The original exhaustive coverage release gate is not changed or closed by this proposal; owner approval is required for any revised bounded criterion. Detection effectiveness remains a separate mandatory gate.

## Validation

All 416 distinct automated tests passed in individually completed isolated groups (36/36, zero skips). The combined single invocation exceeded the development execution limit after 24 passing groups; the remaining 12 groups passed in separate invocations, including both lifecycle groups. 25/25 coverage tests and 33/33 scanner execution tests passed. New six tests include changed input/corrupt inventory rejection and conservative unknown cases. The native fixture invocation with `--yes` blocked at approved Semgrep runtime readiness; no native scans, installs or approvals were performed here.

Operator acceptance:

```sh
python3 -B security/tests/run_standalone_regression.py
./sentinel.sh verify
./sentinel.sh rules validate
python3 -B security/tests/native_scope_acceptance.py --yes --with-osv
./sentinel.sh scan quick --target /path/to/project --yes
```

Expected regression inventory: 416/416, 36/36, zero skips. Native fixture includes a synthetic hash-qualified pin, indirect reference and comment-only manifest, and requires exact Zizmor configured-loop completion evidence. Native fixture failure is not waived. The OSV option authorizes advisory lookup on synthetic package/version metadata. Compare previous and new archived quick assessments with `security/tests/compare_assessments.py`; same source and versions should preserve findings, subject to advisory drift. If mismatch details remain, optionally execute the local identity lookup described in README. Provide compact status/summary, not private raw reports. Actual complete analysis remains unestablished.
