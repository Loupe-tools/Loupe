# Building from Source

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

How Loupe is built and checked, on your machine and in CI. You need **Python 3.8+** and nothing else: the build uses the standard library only, so there is no `pip install`.

```mermaid
flowchart LR
    src["Sources<br/>src, vendor, wiki"] --> gates["24 gates<br/>read the sources"]
    gates --> build["build<br/>scripts/build.py"]
    build --> page["The page<br/>docs/index.html"]
    page --> checks["Checks on<br/>the built page"]
    gates --> nbuild["node-build<br/>scripts/build.py --node"]
    nbuild --> mcp["dist/loupe-mcp.js"]
    mcp --> ncheck["node-contract"]
```

A gate is a script that reads the tree and fails the run when a rule is broken. Git ignores both outputs: never commit them.

## Commands

| Command | What it does | How long |
|---|---|---|
| `python make.py` | The 31 steps below; stops at the first failure | About half a minute |
| `python make.py <step> [<step>…]` | The steps you name, in the order you give | Under a second for most gates |
| `python scripts/build.py` | The 24 gates, then the page | Nearly as long |
| `LOUPE_SKIP_GATES=1 python scripts/build.py` | The page alone | Seconds |
| `python make.py test` | The gates, the test page, the Node build, then the tests ([Testing](testing.md)) | Minutes; needs Node |
| `python make.py lint` | ESLint over `src/`, then each worker bundle | Needs Node (`npx`) |

- The `build`, `node-build` and `test-build` steps run the 24 gates themselves (`scripts/build/pipeline.py`), unless the same `make.py` call has already run a gate or `LOUPE_SKIP_GATES=1` is set.
- Not in the default run: `sbom`, `perf`, `fuzz`, `bundle-metrics`, `lint` and the test steps.

## What `python make.py` runs

`DEFAULT_STEPS` in `make.py` lists the 31 steps, in four groups. [Gates and build steps](gates.md) has a row for each step and says how to run one alone.

| Steps | Group | What it covers |
|---|---|---|
| 1 to 6 | Gates on inputs and generated files | Vendored hashes, regex notes, worker shims, YARA style, the dispatch manifest |
| 7 to 19 | Gates on the code rules | How `src/` writes IOCs, risk, raw text, workers, storage and mixins |
| 20 to 24 | Gates on the docs and the pipeline | Doc sizes, links, the Wiki tab, the gates' own tests |
| 25 to 31 | The two builds and their checks | Writes `docs/index.html` and `dist/loupe-mcp.js`, then checks each |

## How the page is assembled

`scripts/build.py` joins the sources into one HTML file with inline `<script>` blocks: no bundler, no modules.

- **Fixed order,** set by `EARLY_JS_FILES`, `APP_JS_FILES` and `WORKER_BUNDLES` (`scripts/build/js_sources.py`), `CSS_FILES` and `YARA_FILES` (`scripts/build.py`). Read the comments beside a list before you reorder it.
- **Comments go, names stay.** JS and CSS comments are removed and line breaks kept, so line numbers within a file still match `src/`. Identifiers are not renamed.
- **Four libraries wait.** SheetJS, pdf.js, its worker and highlight.js are stored as `text/plain`; `LoupeLazy.ensure()` compiles one the first time a file needs it.
- **Experimental, not the release path:** `LOUPE_ESBUILD=full LOUPE_ESBUILD_MINIFY=1` joins the app into one script and minifies it with esbuild (needs `npx`).

### Why its scripts may run

The page's CSP lists the SHA-256 of every `<script>` element in place of `'unsafe-inline'` ([Content-Security-Policy](../security/content-security-policy.md#how-the-script-hashes-are-made-and-checked)). To keep that true:

1. **One place makes script elements:** `_script_el` in `build.py`, in document order. Nothing changes a script's text after it is hashed.
2. **Code in `src/` never writes** an inline handler, a `javascript:` URL or a script element of its own: the browser refuses them.
3. **A script must end at its own `</script>`.** The build refuses text where `<!--` with no `-->` after it is followed by `<script`. Write `'<!-' + '-'` in a string and `<!-{2}` in a regular expression.

`build.py` reads each page it writes back and recomputes every hash. `python make.py csp-script-hash` runs that check alone on the page, and `csp-script-hash-test` on the test page. `tests/e2e-ui/csp-script-hash.spec.ts` compiles each waiting library under the hashes.

## Determinism & `SOURCE_DATE_EPOCH`

The same commit builds to the same bytes, for the page and for `dist/loupe-mcp.js`. Only the version string, `LOUPE_VERSION`, comes from a time. `build.py` takes that time from the first of:

1. the `SOURCE_DATE_EPOCH` environment variable, which CI and the release set to the commit's time;
2. `git log -1 --format=%ct HEAD`, so a build in a checkout needs no variable;
3. the clock, when git cannot answer (a source archive).

What a change to the build must never use: [Determinism](footguns-and-tripwires.md#determinism-scriptsbuildpy-and-anything-it-calls). How to check a release against its source: [Reproducible Build](../../SECURITY.md#reproducible-build).

## Continuous Integration

`.github/workflows/ci.yml` runs:

- on every pull request to `main`, except one that changes only `**/*.md` or `LICENSE`;
- by hand (`workflow_dispatch`), and when a release calls it;
- **not** on a push to `main`.

A pull request must pass before it merges, and need not be rebased onto the latest `main`: a release runs the whole suite on `main` again.

| Job | What it guarantees |
|---|---|
| `build` | `python make.py` passes; both outputs are uploaded, their SHA-256 and size in the summary. |
| `verify-vendored` | Every file in `vendor/` matches its pin in `VENDORED.md`. |
| `yara-lint` | The YARA rules keep the house style. |
| `static-checks` | The built page has its CSP with `default-src 'none'`, no `'unsafe-eval'`, no remote host, and no inline handlers. |
| `lint` | ESLint (`scripts/lint_js.py`) passes with no warnings: real bugs only (`no-eval`, `no-new-func`, undefined names), not style. |
| `unit` | `python make.py test-unit` and `fuzz-replay` pass on Node 24. |
| `node22` | The Node build's tests (`tests/unit/node-*.test.js`) pass on Node 22. |
| `e2e` | Playwright passes on the test page and the release page, both built in the job. |

### Release

- **`release.yml` is manual:** `gh workflow run release.yml`, or Actions → Release → Run workflow.
- **A merge ships nothing,** so several can land before one release.
- **At most one release in 24 hours,** except to fix a hole in the released file that breaks a promise of `SECURITY.md`.

A run, which must be on `main`:

1. calls `ci.yml` on that commit;
2. rebuilds `docs/index.html` (released as `loupe.html`) and `dist/loupe-mcp.js` (as `loupe-mcp.js`);
3. signs both and the SBOM with Sigstore, adds SLSA provenance, and creates the GitHub Release, tagged `v` + `LOUPE_VERSION`;
4. deploys the page to GitHub Pages.

If the commit's tag already exists, step 3 is skipped and the page is still deployed.

### Wiki tab

`wiki.yml` keeps the repository's [Wiki tab](https://github.com/Loupe-tools/Loupe/wiki) a copy of `wiki/`.

- **Runs** on a push to `main` that changes `wiki/` or the publisher, and by hand (`gh workflow run wiki.yml`).
- **Does:** `scripts/publish_wiki.py` replaces the wiki's content with the built pages, home page, sidebar and footer.
- **Never edit the Wiki tab by hand:** the next publish replaces it.
- **Page names and links** there are set by `scripts/build/wiki_tree.py`.
- **Locally,** `python3 scripts/publish_wiki.py --out DIR` writes the same files.

### Other workflows

| Workflow | Runs | Does |
|---|---|---|
| `codeql.yml` | Pushes and pull requests to `main`, weekly | CodeQL's `security-extended` queries |
| `scorecard.yml` | Pushes to `main`, weekly, a branch-protection change | OpenSSF Scorecard, to the Security tab and the README badge |
| `refresh-geoip.yml` | Monthly | Rebuilds `vendor/geoip-country-ipv4.bin` and opens a pull request |

- Each also runs by hand from the Actions tab.
- Actions are pinned by full commit SHA, with the version in a trailing comment; Dependabot updates them weekly.
- Loupe has no runtime package dependencies. Vendored libraries are pinned by hand, by SHA-256, in `VENDORED.md`.
