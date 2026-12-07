# Building from Source

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

Requires **Python 3.8+**, stdlib only — no `pip install`.

```bash
python make.py                   # default 31-step gate chain → build → contract
python make.py <step> [<step>…]  # any subset, any order
```

`make.py` is a thin orchestrator over `scripts/`. The shipped HTML is
the source concatenated in a fixed order, with JS and CSS comments
removed (replaced by whitespace so line numbers still match `src/`).
Identifiers are not renamed. SheetJS, pdf.js, pdf.worker, and
highlight.js are stored as `text/plain` and compiled by
`LoupeLazy.ensure()` the first time a renderer needs them.
**DEFAULT_STEPS** (in
order): `verify`, `regex`, `shim-codegen`, `parity`, `yara-lint`,
`dispatch-sync`, `decoder-ioc`, `timeline-contract`, `renderer-ioc`,
`chokepoint-apis`, `risk-pre-stamp`, `bare-ioc-types`, `pushioc-only`,
`raw-text-lf`, `worker-spawn`, `silent-catch`, `storage-access`,
`extend-app`, `backtick-comment`, `doc-size`, `doc-links`, `doc-wiki`, `gate-tests`, `pipeline-sync`, `build`,
`release-test-api`, `fuzz-path-leak`, `csp-script-hash`, `contract`,
`node-build`, `node-contract` (the last two: [The Node build](node-build.md)).
`doc-size` keeps `README.md` a front page, the three root docs indexes and the wiki's pages readable ([Writing docs](writing-docs.md)): it caps a file's bytes and, for the README and the pages, the
words of any one bullet, paragraph, caption or table cell, counted without
link targets, HTML tags and fenced code (`DOC_CAPS` in
`scripts/build/gates/doc_size.py`, one row per capped doc). `doc-links` checks that every relative link and `#anchor` in the Markdown docs resolves, and that no Markdown is tracked under `docs/`. `doc-wiki` builds the Wiki tab from `wiki/` without writing it (see [Continuous Integration](#continuous-integration)): it fails for a page that `wiki/README.md` does not list or its root doc does not link, a page name the wiki cannot hold, and a link with no place there. JS concat order lives in
`scripts/build/js_sources.py` (`EARLY_JS_FILES`, `APP_JS_FILES`,
`_DETECTOR_FILES`). Direct `python scripts/build.py` runs pre-build gates via
`scripts/build/pipeline.py` derived from `make.py` (skip with
`LOUPE_SKIP_GATES=1`). Opt-in: `sbom`,
`perf`, `fuzz`, `test`. `docs/index.html` is the single build output —
gitignored, produced locally for smoke-testing or by CI for Pages /
release signing.

The source becomes inline `<script>` blocks, which HTML reads in states of
its own: `<!--` with no `-->` after it, then `<script` followed by a space,
`/` or `>`, leaves a block where its `</script>` no longer ends it, and the
rest of the page is swallowed. `build.py` walks every script element (the
app blocks, the vendors, the lazy slots) as the tokenizer does
(`scripts/build/csp.py`) and refuses such a bundle; write `'<!-' + '-'` in
a string and `<!-{2}` in a regular expression.

The CSP's `script-src` is the SHA-256 of each of those elements' text, in
place of `'unsafe-inline'` ([SECURITY.md § Full
Content-Security-Policy](../security/content-security-policy.md)). Every
`<script>` element is made in one place in `build.py`, in document order,
and no step may change a script's text after it is hashed. `build.py`
then reads the page it wrote back and recomputes every hash
(`scripts/build/gates/csp_script_hash.py`); `python make.py
csp-script-hash` (release page) and `csp-script-hash-test` (test page) run
the same check alone. Code in `src/` never writes an inline handler, a
`javascript:` URL or a script element of its own: the browser refuses
them. `tests/e2e-ui/csp-script-hash.spec.ts` opens the release page over
`file://` and compiles each lazy slot under the hashes.

**Dispatch manifest:** after editing `RendererRegistry.ENTRIES`,
`RendererDispatchFactory.SPEC`, or bespoke handlers in `app-load.js`,
run `python scripts/gen_dispatch_manifest.py` and commit
`scripts/dispatch-manifest.toml`. `python make.py dispatch-sync` (or
the default chain) verifies registry, manifest, dispatch keys, and caps
stay aligned.

**Experimental bundle shrink:** `LOUPE_ESBUILD=full LOUPE_ESBUILD_MINIFY=1 python scripts/build.py`
collapses the four App `<script>` blocks into one concat slice, then
runs esbuild as a single-file minifier (whitespace + syntax only —
preserves Loupe's flat-global concat semantics). Import-graph bundling
(`LOUPE_ESBUILD=1`, per-block IIFE) remains for bisect only; it breaks
cross-file globals. `LOUPE_ESBUILD=1` is legacy; prefer `full` + minify.

Verify before any default cutover:

```bash
LOUPE_ESBUILD=full LOUPE_ESBUILD_MINIFY=1 python make.py test-build
LOUPE_BUNDLE_SMOKE=1 python make.py test-unit
python make.py bundle-metrics
```

Concat remains the supported release path until the smoke test rides in
the default test pipeline.

## Determinism & `SOURCE_DATE_EPOCH`

`build.py` is reproducible: same commit → byte-identical output. Only
`LOUPE_VERSION` is time-derived: `SOURCE_DATE_EPOCH` env →
`git log -1 --format=%ct HEAD` → `datetime.now()` last-resort. See
[SECURITY.md § Reproducible Build](../../SECURITY.md#reproducible-build).

## Continuous Integration

`.github/workflows/ci.yml` runs on every PR to `main`, **except** when
the diff is `**/*.md` or `LICENSE` only (those cannot change the bundle,
lint result, or vendored hashes). It does not run on pushes to `main`.
PRs must pass before merge but need not be rebased onto the latest
`main`; a release re-runs the full suite on `main` before it ships. Use `workflow_dispatch` on the Actions
tab to run it by hand.

| Job | Guarantees |
|---|---|
| `build` | `python make.py` succeeds (the page and `dist/loupe-mcp.js`); SHA-256 + size of both in summary; both uploaded as artefacts. |
| `verify-vendored` | Every `vendor/*.js` matches its `VENDORED.md` SHA-256 pin (no missing, no unpinned). |
| `yara-lint` | Comments, meta-key whitelist, canonical key order, severity values. |
| `static-checks` | On the built `docs/index.html`: CSP meta present, `default-src 'none'` intact, no inline handlers, no `unsafe-eval`, no remote CSP hosts. |
| `lint` | `python make.py lint`: ESLint 9, real foot-guns only (`no-eval`, `no-new-func`, `no-const-assign`, undefined names, unused locals), not style. One pass over `src/` against every top-level name in the tree, then one pass per worker bundle against only the names that bundle's files declare, so a helper missing from a worker fails here instead of throwing inside it. Warnings fail too. |
| `unit` | Node `node:test` over `tests/unit/` in a `vm.Context`, and the Node build's tests against `dist/loupe-mcp.js` (Node 24). |
| `node22` | The Node build's tests (`tests/unit/node-*.test.js`) on Node 22. |
| `e2e` | Playwright over fixtures + UI; builds `docs/index.test.html` and `docs/index.html` inline (the release page is opened by `csp-script-hash.spec.ts`). |

`codeql.yml` (push-to-main + weekly) runs the `security-extended`
query pack; `scorecard.yml` publishes weekly OpenSSF Scorecard results
to the Security tab + the README badge endpoint.

`wiki.yml` keeps the repository's [Wiki tab](https://github.com/Loupe-tools/Loupe/wiki)
a copy of `wiki/`. On a push to `main` that changes `wiki/` or the
publisher (and by hand, `gh workflow run wiki.yml`) it runs
`python3 scripts/publish_wiki.py --sync <clone of the wiki> --push`:
the wiki's content is replaced by the built pages, home page, sidebar and
footer, and a commit is made when that changed something. The Wiki tab is
never edited by hand. `scripts/build/wiki_tree.py` says how a page is
named and its links rewritten there; `python3 scripts/publish_wiki.py --out DIR`
writes the same files locally.

`release.yml` is **manual** (`gh workflow run release.yml`, or Actions →
Release → Run workflow), so several merges can land before one release.
Releases are at most one in 24 hours, except to ship a fix for a hole in
the released file that breaks a promise of `SECURITY.md`. A run on `main`:

1. calls `ci.yml` (full suite) against the current `main` commit;
2. rebuilds `docs/index.html` (released as `loupe.html`) and
   `dist/loupe-mcp.js` (released as `loupe-mcp.js`) deterministically,
   signs both with Sigstore, attaches the SBOM and SLSA provenance, and
   creates the GitHub Release
   (skipped if that commit's tag already exists);
3. deploys the same bytes to GitHub Pages.

GitHub Actions are pinned by full 40-char commit SHA with the version
in a trailing comment; Dependabot rotates them weekly. Loupe has zero
runtime package dependencies; vendored libraries are hand-pinned by
SHA-256 in `VENDORED.md`.
