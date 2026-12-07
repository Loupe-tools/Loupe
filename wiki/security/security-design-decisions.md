# Security Design Decisions

[Loupe wiki](../README.md) › [SECURITY.md](../../SECURITY.md)

| Decision | Rationale |
|----------|-----------|
| Vanilla JS, no npm runtime deps | Zero supply-chain surface from transitive dependencies |
| Vendored libraries pinned by SHA-256 in [`VENDORED.md`](../../VENDORED.md) | Tamper-evident; upgrades require hash rotation in review |
| Release artefacts signed with [Sigstore](https://www.sigstore.dev/) keyless OIDC | Short-lived Fulcio cert tied to the release-workflow OIDC identity; Rekor-logged; no long-lived key material |
| Reproducible build, signed on the CI runner | Same commit → byte-identical bundle |
| CycloneDX 1.5 SBOM signed and attached to every release | `loupe.cdx.json` enumerates every vendored library with SHA-256, licence, and upstream URL. Generated deterministically from [`VENDORED.md`](../../VENDORED.md) |
| OpenSSF Scorecard runs weekly | Automated scoring of pinned dependencies, branch protection, token permissions, signed releases, SAST coverage |
| `Content-Security-Policy` meta tag | Defence-in-depth even when served from `file://` |
| Inline theme-bootstrap `<script>` in `<head>` | Applies the saved theme class to `<body>` before first paint. Static, build-time-generated, zero user-controlled input; allowed by its own hash in `script-src`, like every other script element of the page — no CSP relaxation added |
| `<iframe sandbox="allow-same-origin">` for untrusted previews | Strongest browser-native isolation for rendered HTML/SVG; only `allow-same-origin` is kept so the frame's own inner CSP meta applies |
| `PARSER_LIMITS` constants | Single source of truth for all safety thresholds; easy to audit and tighten. See [§ Parser Limits](parser-limits.md) |
| Linear-time regular expressions on file text | A regex call cannot be interrupted, so no budget bounds one; `tests/unit/regex-linear.test.js` attacks every regex in `src/` and the YARA rules with long runs derived from the pattern and fails on superlinear growth, a slow per-character cost or a backtracking-stack overflow, with a short list of exempt regexes each with its reason |
| `safeRegex` user-regex harness | All UI-supplied regex (Timeline DSL, Timeline regex-extract, drawer extract, YARA editor, the scratchpad's find-and-replace and extract) is compiled through `safeRegex` (`src/constants.js`). Patterns >2 KB or matching the duplicate-adjacent-quantified-group ReDoS shape are rejected; nested unbounded quantifiers (`(a+)+`, `(.*)*`, `(\w+){2,}`) raise a "pattern may be slow" warning. Timeline regex-extract additionally enforces a 250 ms wall-clock budget on the preview loop and refuses to commit a pattern that times out on a 1 K-row dry run |
| EML / MSG anchor tags rendered as inert `<span>` with `href` preserved only in `title` | An analyst must inspect a hostile URL without accidentally navigating to it |
| File text in the Summary fenced by construction (`src/report-markdown.js`) | A sample's text is read by a language model; it cannot close its own code span or fenced block, start a line, or hide characters. See [§ Untrusted content in exported reports](threat-model.md#untrusted-content-in-exported-reports) |
| CSV-export formula-injection defence (`_tlCsvCell`) | Untrusted forensic cell values beginning with `=` / `+` / `-` / `@` / TAB / CR are prefixed with `'` before RFC-4180 quoting, so a malicious log field cannot execute as a formula when a Timeline CSV export is opened in Excel / LibreOffice / Sheets |
