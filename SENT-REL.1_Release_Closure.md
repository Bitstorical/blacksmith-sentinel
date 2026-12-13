# SENT-REL.1 — Release closure increment

Company: Black < Smith Labs. Owner: Habip.D. Date: 2026-12-13.

## Changes

Public README consolidated, historical engineering notes retained, release notes draft and repository DoD added. CI/CT guide uses existing headless CLI and a separately provisioned trusted installation. Two new regression methods cover the scan/report exit matrix and cancellation/timeout precedence. CLI now returns 2 on report-generation failure even if a scan returned 0/1. No scanner execution changes, automatic updates, new scanner, policy changes, public CI upload, native Windows port or version bump.

## Evidence

38/38 tests, four groups, zero skipped, 6.89 s in the final focused offline run. Previous 467-test acceptance is owner-reported; expected final inventory 469 across 39 groups. Native CI and actual release tag not tested on this host. Five benchmark disagreements (one direct miss, four safe-alternative matches) reviewed, recommended as bounded scope limitations in RELEASE_DOD.md; approval pending. The corpus is unchanged.

## Remaining finite gate

1. Owner approve release platform scope and bounded detection/coverage policies (no implicit deferral of native Windows).
2. Validate the exact owner-approved release checkout/manifest, clean installation, update/repair/recovery, existing workflow and isolation, self-assessment, native fixtures/benchmark, final consolidated regression and real headless pipeline invocation on the advertised platforms.
3. Review rule provenance, licenses, distribution rights, private history and source; package clean source and checksum, set and verify the release version/tag after acceptance.
4. Owner sign off and publish. Backlog deferred until user feedback.

Reconstruction limitation: current development source comes from previous delivered deltas; reconstructed tools.json and locks predate the owner's latest native approvals. Do not replace the owner's current manifest or local managed runtime with this reconstruction. This is an incremental source/documentation delta only, not a clean release package or a verified live repository audit.
