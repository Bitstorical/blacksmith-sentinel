# Offline AI synthetic reference checks

File purpose: Reference fixture scope and usage. Version/date: SENT-STD.3.6 / 2026-12-12. Company: Blacksmith Labs. Owner: Habip.D.

Run `./sentinel.sh scan ai --target /path/to/project --yes` or menu 6. Ten generic scenario IDs are retained. Each has a positive (allowed behavior) and negative (prohibited behavior) control group. Only bundled reference functions execute; the target application, model, provider, database, browser and network are not invoked by the worker. The selected project identifies the report context.

The `sentinel-offline-ai-v2` schema separates `reference_state` and control booleans from `target_state=unverified`. The worker returns 0 if all reference controls pass, 1 for a reference failure, or 2 for invalid execution/evidence. The Sentinel assessment returns 2 even when references pass because target coverage is not established. Reference failures are operational gaps. Legacy evidence remains readable and no target pass is inferred.

Scenarios illustrate data envelopes, trusted settings, tool authorization, source provenance, owner filtering, credential projection, bounded JSON, literal-IP admission and escaped text. These are narrow examples, not full security enforcement, model robustness, PDF extraction, DNS/redirect safety, HTML sanitization or browser tests. Garak and provider-backed policies remain disabled and unapproved. No external service, new scanner or dependency is introduced.
