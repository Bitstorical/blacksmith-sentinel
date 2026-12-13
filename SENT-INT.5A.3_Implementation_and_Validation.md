# SENT-INT.5A.3 — Native Parser Compatibility & Resolution

**Black < Smith Labs** · Owner: Habip.D · 2026-12-12 · Product v0.7.1

## Scope and decision

This is the final bounded diagnostic qualification, not a production parser fix. INT.5A.2 native results showed identical 18/18 synthetic detections for current and candidate, no unexpected matches, and both existing private-source warnings for the expanded current and candidate packs, regardless of the tested optimization flag. Original pack was non-partial in both modes. The operator confirmed regression success. No replacement is justified. Source excerpts point to two plausible constructs, not proven native root causes. Keep all 21 production rules, existing catalog, approval and scanner versions unchanged.

## Implementation

`security/tests/compare_rule_compatibility.py --parser-probe` reuses the existing exact rule inventory partition and authorized private snapshot. Four generic files form two pairs: `parser_jsx_raw.tsx` versus `parser_jsx_expression.tsx` and `parser_inline_import.ts` versus `parser_named_import.ts`. Each has two annotated empty-catch positives surrounding the syntax and one handled-catch negative. `parser_types.d.ts` is an independent compiler-only declaration helper, not one of the four explicitly scanned fixtures. No customer source is included. Nine native configurations: original, expanded, additions, original and expanded unoptimized, current isolated catch normal/unoptimized, catch TypeScript-only and catch JavaScript-only. The last two differ only in diagnostic language declarations and are not production candidates. They may have different target eligibility; unknown or skipped inputs do not prove parsing success. The seven core configurations require non-partial target evidence, no warnings or diagnostics and exact controls where known, plus original/expanded optimization parity and isolated catch finding parity. Existing outer original/additions comparison also remains authoritative. Per-file results include native states, warnings, matches and missing/unexpected fixture identities. Construct associations are observed comparisons, not root cause proof. Private source expected matches are not known. No warning suppression, regex fallback, custom parser, automatic promotion or project execution. Existing 180s diagnostic execution budget and source limits apply.

## Independent syntax and upstream evidence

TypeScript 5.8.3 compiled all four generic source fixtures plus helper under strict no-emit checks in a private temporary folder with an empty typeRoots directory; exit 0. This establishes compiler acceptance for the generic sources only, not the private application. No compiler installed or added to Sentinel dependencies. Official release notes for Semgrep v1.188.0 (2026-12-02) document CODE-10339 (JSX bare ampersands and numeric references) and CODE-10338 (generic calls/instantiations involving typeof import type arguments): https://github.com/semgrep/semgrep/releases/tag/v1.188.0. The directly inspected v1.189.0 release page (2026-12-09, https://github.com/semgrep/semgrep/releases/tag/v1.189.0) is the current latest release indicated there at review time. Neither release note establishes that the exact remaining behavior is corrected, and no newer correction has been qualified. No upgrade, installation, source rewrite or upstream submission authorized by this increment.

## Tests

156/156 focused standalone offline tests passed across eight groups, zero skips, 25.97s (24/24 compatibility including five added tests). Mocked native outputs verify exact variant construction, fixture count, detection continuity, warning association, language-only incomplete evidence and integrated snapshot execution. Full expected inventory 445/37 groups; not a full-harness pass in this increment. Native diagnostic invocation returned blocked_or_failed (ValidationError), approved runtime unavailable on development host. All 21 production rules and catalog byte-identical. Evidence logs accompany delivery. No actual native parser correction established.

## Local qualification

From Sentinel installation:

```sh
python3 -B security/tests/compare_rule_compatibility.py --fixtures --parser-probe --yes > parser-probe-fixtures.json
python3 -B security/tests/run_standalone_regression.py
```

If independent compiler reproduction is desired, use a previously trusted installed `tsc` on only the shipped fixtures. Do not invoke package installation, project config, or customer build:

```sh
T=$(mktemp -d)
cp security/tests/compatibility-fixtures/parser_* "$T/"
(cd "$T" && mkdir empty-types && tsc --version && tsc --noEmit --strict --jsx preserve --target ES2020 --module ESNext --moduleResolution node --typeRoots "$T/empty-types" parser_types.d.ts parser_jsx_raw.tsx parser_jsx_expression.tsx parser_inline_import.ts parser_named_import.ts)
# Remove the private temporary fixture directory when finished.
rm -r "$T"
```

Optional private comparison: `python3 -B security/tests/compare_rule_compatibility.py --target /path/to/project --file relative/file.ts --file relative/other.tsx --parser-probe --yes > parser-probe-private.json`. Review private diagnostic before sharing. No full project rescan needed for this investigation. `review_required` is an expected diagnostic outcome when warnings remain. Check both `state` and `parser_probe`, all target states, per-file match controls and pairs. If a construct reproduces warnings only in suspect variants, the generic fixture can support a separately reviewed upstream issue; if it does not, the private context remains relevant. Even a clean generic result cannot erase earlier private-source warnings. Only a genuinely compatible approved runtime or rule with independently verified detection may supersede those results. If no such correction is demonstrated, retain current rule and partial coverage limitation; owner approval of bounded coverage policy remains required before altering the release gate. SENT-STD.3.10 remains a separate independent detection effectiveness milestone.
