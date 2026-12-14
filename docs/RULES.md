# Local detection inventory — v0.8.0

Black < Smith Labs | 2026-12-13 | Owner: Habip.D

## Production rules

The 29 local Semgrep rules comprise 25 security-review and four code-quality definitions. Applicability is 20 Python, nine JavaScript and nine TypeScript rule/language combinations (38 total; shared JS/TS rules count once in the 29). All eight additional P1 definitions are active in every normal Semgrep assessment where the language and pattern apply; no separate Cloudflare switch, service, skill execution or LLM is needed. The original 21 definitions are unchanged.

| New security review | Exact local rule ID | Language | Scope and limitation |
|---|---|---|---|
| JWT time validation | `sentinel.kp.jwt-time-validation-disabled` | Python | Literal disabled expiry/not-before checks in PyJWT decode options; no complete JWT audit. |
| JWT identity validation | `sentinel.kp.jwt-identity-validation-disabled` | Python | Literal disabled issuer/audience checks in PyJWT decode options; no full authorization analysis. |
| HTTP TLS verification | `sentinel.kp.http-tls-verification-disabled` | Python | Selected requests/httpx calls and httpx clients with verify=False; no transport-wide audit. |
| Unsafe YAML shortcut | `sentinel.kp.yaml-explicit-unsafe-load` | Python | Explicit yaml.unsafe_load; existing yaml.load review remains separate. |
| DOM HTML sinks | `sentinel.kp.dom-html-sink` | JS/TS | Selected dynamic outerHTML, insertAdjacentHTML and document.write/writeln; no taint proof. |
| Django autoescape | `sentinel.kp.django-autoescape-disabled` | Python | Selected Engine and Django TEMPLATES configurations with autoescape=False. |
| Flask debug mode | `sentinel.kp.flask-debug-enabled` | Python | Recognized Flask instances with run(debug=True) or debug=True; deployment exposure not established. |
| Model remote-code trust | `sentinel.kp.model-remote-code-trust` | Python | Selected Transformers from_pretrained calls with trust_remote_code=True; opt-in is a review trigger, not proof of compromise. |

The rules are original deterministic SENTINEL implementations informed by the MIT-licensed Cloudflare `security-audit-skill` knowledge reference, pinned at `b76cf16b6b6b9d386f37ca15dbc8b4d292c9a7f6`. This is not the upstream skill or an official Cloudflare rule pack; no affiliation or endorsement is implied. The operator-supplied snapshot was hash-verified, not independently signature-authenticated. See [third-party notices](THIRD_PARTY_NOTICES.md), [MIT license](security/tests/benchmark/kp-candidate/CLOUDFLARE-LICENSE.txt) and [source lock](security/tests/benchmark/kp-candidate/source-lock.json).

## Original and other scanners

The original 17 security-review rules cover selected shell execution, unsafe deserialization, YAML loaders, weak hashes, file access, SQL construction, outbound URL calls, credential logging, JWT signature verification, dangerous JSX HTML, frontend token logging, opener isolation, dynamic evaluation, unverified TLS contexts, insecure temp names, innerHTML assignment and wildcard messaging. Four quality rules cover swallowed Python exceptions, mutable defaults, frontend debugger and empty catch. The exact IDs, limitations and classifications are in `security/configs/rule-inventory.json`. Gitleaks retains its two custom rules and upstream built-in signatures; OSV and Zizmor are unchanged. No general-purpose lint, type checker, cross-file taint guarantee, dynamic exploit test or exhaustive OWASP coverage is claimed.

## Operator verification

```sh
./sentinel.sh rules inspect
./sentinel.sh verify semgrep
./sentinel.sh --no-interactive rules validate --json
```

Expected fixture contract: 48 positive + 40 negative assertions, all 29 rules and 38 language pairs. Native operator report on Semgrep 1.189.0 passed 88/88. The release checkout must carry the reviewed host-specific approval metadata; installed runtimes are not shipped. Fresh native qualification remains required. Fixtures are deliberately unsafe-looking source: scan them only, never execute/import them. Actual project analysis depends on supported scope and parser behavior. All security matches are review records, not confirmed vulnerabilities by themselves.

See [release evidence](RELEASE_EVIDENCE.md) for benchmark results and limitations.
