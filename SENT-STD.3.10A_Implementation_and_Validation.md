# SENT-STD.3.10A — Benchmark Test Portability

Black < Smith Labs | 2026-12-13 | Owner: Habip.D

## Root cause

The operator's full regression recorded 445/461 tests, 37/38 groups, zero skipped, in 27.06 seconds. Both errors belong to the new benchmark test group. On platforms with a system temporary-directory alias, `TemporaryDirectory` can produce a noncanonical absolute path. `test_changed_corpus_rejected` passed that path to the no-follow evidence reader; the reader correctly rejected a symlink ancestor rather than reaching the corpus-digest comparison. `test_inventory_digest_and_exact_case_denominator` similarly supplied a noncanonical root, so inventory verification correctly returned false. The group harness records zero passing tests for a failed group; this is not evidence of 16 independent failures.

## Correction

Resolve only fresh test-owned temporary-directory roots before constructing the evidence paths. The changed-corpus and inventory tests now reach the intended digest checks. The overwrite test also uses the canonical root for consistency. The native benchmark already canonicalizes its own fresh temporary roots. No changes to its execution logic, production no-follow reader, coverage collector, corpus, metrics, rule definitions or approval records.

One new regression creates an explicit directory alias, confirms that raw alias paths are rejected, validates evidence through the canonical test-owned root, and verifies that a symlink evidence leaf (even with identical content) and a symlink descendant remain rejected. No general-purpose path resolution inside the evidence reader is introduced.

## Validation

| Run | Result |
|---|---|
| Original test group under simulated symlinked TMPDIR | 2 errors reproduced, group 0/16 |
| Corrected benchmark group, normal temporary root | 17/17, 1.75s |
| Corrected benchmark, source coverage and compatibility groups under symlinked TMPDIR | 66/66, 3/3 groups, zero skipped, 4.70s |

Tests executed on Linux with a POSIX symlink alias emulating the macOS temporary path layout. Actual macOS execution and consolidated regression have not been performed for this correction. Expected full inventory 462 tests across 38 groups. Native scanners not run. Original effectiveness benchmark acceptance, bounded coverage policy and release gates remain open.

## Operator acceptance

Apply the incremental ZIP at the standalone repository root. Run:

```sh
python3 -B security/tests/run_standalone_regression.py --group security/tests/test_detection_benchmark.py
python3 -B security/tests/run_standalone_regression.py
```

Expected 17/17 focused and 462/462 full, zero skipped. Then execute the existing native benchmark unchanged:

```sh
python3 -B security/tests/run_detection_benchmark.py --yes --with-osv > sentinel-benchmark-all.json
```

OSV query authorization is explicit. No actual project scan or source execution is involved. Native `measured` is measurement completion, not detection acceptance.
