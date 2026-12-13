# Third-party notices and provenance

Sentinel's own source license does not replace third-party licenses. The source distribution does not bundle installed scanner binaries, downloaded wheels or vulnerability database snapshots. The managed installer obtains approved releases from official sources. The following is an upstream license inventory for review, not a certification of every transitive component or a grant of third-party rights.

| Component | Upstream license / terms | Official reference |
|---|---|---|
| Semgrep Community Edition engine | LGPL-2.1 (consult release notices; other Semgrep offerings may have different terms) | https://github.com/semgrep/semgrep and https://semgrep.dev/products/community-edition/ |
| Gitleaks CLI | MIT (Zachary Rice and contributors) | https://github.com/gitleaks/gitleaks/blob/master/LICENSE |
| OSV-Scanner | Apache-2.0 | https://github.com/google/osv-scanner |
| zizmor | MIT | https://github.com/zizmorcore/zizmor/blob/main/LICENSE |
| Python and standard library | PSF license and applicable component notices | https://docs.python.org/3/license.html |
| Semgrep-maintained community rules (if used) | Separate Semgrep Rules License; restrictions can apply to competing services, hosted services and other use | https://github.com/semgrep/semgrep-rules and https://semgrep.dev/blog/2024/important-updates-to-semgrep-oss/ |
| OSV advisory data | Consult OSV and the original upstream data sources and their terms; data rights are separate from scanner code | https://osv.dev/ |
| Cloudflare security-audit-skill (knowledge reference only) | MIT; pinned commit `b76cf16b6b6b9d386f37ca15dbc8b4d292c9a7f6` | https://github.com/cloudflare/security-audit-skill/blob/b76cf16b6b6b9d386f37ca15dbc8b4d292c9a7f6/LICENSE |
| GitHub Actions workflow checkout | Upstream action license and pinned release notices | https://github.com/actions/checkout |

Gitleaks CLI is distinct from separately licensed GitHub Actions products. No affiliation or endorsement is implied by provider labels. Gitleaks built-in rules are loaded by its own executable. Local rule files in this repository must have their own documented provenance; the presence of a pattern in a local file is not proof of ownership or permission to relicense it. Do not import Semgrep-maintained registry rules for redistribution without checking their exact terms. Existing pinned wheel dependencies are not redistributed in the source ZIP; any future binary/wheel distribution must include applicable notices and satisfy relevant obligations.

Before public distribution: confirm the legal copyright holder, audit the origin of every local rule and fixture and any reused code, inventory licenses for exact pinned releases and transitive dependencies, preserve all required notices, and obtain permission or remove materials that cannot be distributed. Review the same conditions for each future scanner or intelligence source. This inventory is intentionally not a complete software bill of materials or legal opinion.

SENT-KP.7.2: the eight local P1 rule definitions are original SENTINEL implementations informed by the pinned Cloudflare security knowledge. No Cloudflare skill executable, AI agent or upstream rule pack is distributed or executed. Retain the upstream [MIT notice](security/tests/benchmark/kp-candidate/CLOUDFLARE-LICENSE.txt) and [source lock](security/tests/benchmark/kp-candidate/source-lock.json). Upstream capture was operator-provided, hash-verified, not independently signature-authenticated. Existing owner/source-rights review remains a public distribution requirement.
