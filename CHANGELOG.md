# Changelog

## SENT-STD.3.1 — 2026-12-12

- Integrate bounded recursive project discovery, local candidate inventory, source-type and manifest/workflow identification, and explicit exclusions/blockers. Add CLI `targets discover` and terminal option 13. Preserve existing scanner boundary policy and legacy layout.
- Align Semgrep candidate selection and source fingerprint; unrelated large assets no longer invalidate the fingerprint. Existing source fingerprint limit and scanner rule scope retained. Actual execution coverage remains unmeasured.

## SENT-STD.2.1 + SENT-LIC.1 — 2026-12-12

- Separate approved Semgrep Python runtime from application runtime, discover compatible local interpreters and expose runtime readiness in terminal status. Preserve approved pins, locks, verification and rollback. Missing runtimes block installation with guided setup.
- Add PolyForm Noncommercial 1.0.0 license, copyright notice, commercial participation, contributor draft, third-party notices and branding policy. No license server or telemetry. Legal review and native acceptance remain release gates.

## Standalone development baseline — 2026-12-12

Full cumulative source based on v0.7.1. Independent installation/project paths, provider-labeled scanner registry, initial generic scan bridge, local project registrations, temporary folder selection, isolated reports and history, neutral rule/fixture sets and updated documentation. Existing scanner lifecycle retained. No new active scanners or LLM integration. Native and public-release acceptance pending; not final v0.8.0.

## v0.7.1 baseline

Exact Semgrep version-line parsing, managed executable discovery, verified install/update/repair and rollback, individual/quick/full/offline checks, redacted findings and report consolidation.
