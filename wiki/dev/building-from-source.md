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
| `python make.py test` | Gates, the test page, the tests ([Testing](testing.md)) | Minutes; needs Node |
| `python make.py lint` | ESLint over `src/`, then each worker bundle | Needs Node (`npx`) |

- The `build`, `node-build` and `test-build` steps run the 24 gates themselves (`scripts/build/pipeline.py`), unless the same `make.py` call has already run a gate.
- Not in the default run: `sbom`, `perf`, `fuzz`, `bundle-metrics`, `lint` and the test steps.

## What `python make.py` runs

`DEFAULT_STEPS` in `make.py`, in this order. The [Footguns cheat-sheet](footguns-cheat-sheet.md) has the rules the gates enforce.

### Gates on inputs and generated files

| # | Step | Passes when |
|---|---|---|
| 1 | `verify` | Every file in `vendor/` matches its SHA-256 in `VENDORED.md` |
| 2 | `regex` | Every `new RegExp(...)` is inside `safeRegex(...)` or has a `/* safeRegex: … */` note within 3 lines |
| 3 | `shim-codegen` | The worker shims' generated blocks match `src/constants.js` |
| 4 | `parity` | Constants and helpers the worker shims copy equal their originals |
| 5 | `yara-lint` | YARA rules have no comments, and known meta keys in order |
| 6 | `dispatch-sync` | Registry, handlers, size caps and `scripts/dispatch-manifest.toml` name the same ids |

### Gates on the code rules

| # | Step | Passes when |
|---|---|---|
| 7 | `decoder-ioc` | Decoders (`src/decoders/`) never write IOCs into findings |
| 8 | `timeline-contract` | The Timeline has 9 canonical columns; `_sources` and its sibling fields are assigned only in their allowed files |
| 9 | `renderer-ioc` | Renderers never push into `externalRefs` or `interestingStrings` |
| 10 | `chokepoint-apis` | `new Worker`, `localStorage` and `URL.createObjectURL` stay in their allowed files |
| 11 | `risk-pre-stamp` | Nothing assigns `.risk = '<tier>'`; `escalateRisk()` does |
| 12 | `bare-ioc-types` | IOC types are `IOC.*` constants, not strings |
| 13 | `pushioc-only` | IOCs are added through `pushIOC()` |
| 14 | `raw-text-lf` | Every `_rawText = …` goes through `lfNormalize()` |
| 15 | `worker-spawn` | Only `src/worker-manager.js` and `*.worker.js` call `new Worker(` |
| 16 | `silent-catch` | `app-load.js` and `app-yara.js` hold no empty `catch (e) {}` |
| 17 | `storage-access` | Only `src/storage.js` touches `localStorage` |
| 18 | `extend-app` | Mixins use `extendApp()` / `extendTimelineView()`, not `Object.assign` |
| 19 | `backtick-comment` | No block comment holds `*/` inside backticks |

### Gates on the docs and the pipeline

| # | Step | Passes when |
|---|---|---|
| 20 | `doc-size` | `README.md`, the three indexes and the wiki pages keep their caps ([Writing docs](writing-docs.md)) |
| 21 | `doc-links` | Every relative link and `#anchor` resolves; no Markdown is under `docs/` |
| 22 | `doc-wiki` | The Wiki tab builds from `wiki/`: every page listed, every link placed |
| 23 | `gate-tests` | The gates' own unit tests pass (`scripts/test_*.py`) |
| 24 | `pipeline-sync` | Every gate of `make.py` has its script, and `build.py` runs the same gates |

### The two builds and their checks

| # | Step | What it does |
|---|---|---|
| 25 | `build` | Writes `docs/index.html` |
| 26 | `release-test-api` | Fails a page that holds the test API (`__loupeTest`) |
| 27 | `fuzz-path-leak` | Fails a page that holds a fuzz-harness path |
| 28 | `csp-script-hash` | Fails unless `script-src` is the hashes of the page's scripts, and nothing else |
| 29 | `contract` | Repeats steps 11, 12 and 14 on `src/renderers/`; each renderer needs a class and a `render()` |
| 30 | `node-build` | Writes `dist/loupe-mcp.js` ([The Node build](node-build.md)) |
| 31 | `node-contract` | Fails unless it loads only `fs`, `path` and `worker_threads`: no network, processes or writes |

- **After a registry or dispatch change,** run `python scripts/gen_dispatch_manifest.py` and commit the manifest ([Renderer registry](renderer-contract.md#renderer-registry)).
- **`python scripts/lint_yara.py --fix`** rewrites what is safe to fix in a YARA rule.

## How the page is assembled

`scripts/build.py` joins the sources into one HTML file with inline `<script>` blocks: no bundler, no modules.

- **Fixed order,** set by `EARLY_JS_FILES`, `APP_JS_FILES` and `WORKER_BUNDLES` (`scripts/build/js_sources.py`), `CSS_FILES` and `YARA_FILES` (`scripts/build.py`). Read the comments beside a list before you reorder it.
- **Comments go, names stay.** JS and CSS comments are removed and line breaks kept, so a stack trace still points at the line in `src/`. Identifiers are not renamed.
- **Four libraries wait.** SheetJS, pdf.js, its worker and highlight.js are stored as `text/plain`; `LoupeLazy.ensure()` compiles one the first time a file needs it.
- **Experimental, not the release path:** `LOUPE_ESBUILD=full LOUPE_ESBUILD_MINIFY=1` joins the app into one script and minifies it with esbuild (needs `npx`).

### Why its scripts may run

The page's CSP lists the SHA-256 of every `<script>` element in place of `'unsafe-inline'` ([Content-Security-Policy](../security/content-security-policy.md#how-the-script-hashes-are-made-and-checked)). To keep that true:

1. **One place makes script elements:** `_script_el` in `build.py`, in document order. Nothing changes a script's text after it is hashed.
2. **Code in `src/` never writes** an inline handler, a `javascript:` URL or a script element of its own: the browser refuses them.
3. **A script must end at its own `</script>`.** The build refuses text where `<!--` with no `-->` after it is followed by `<script`. Write `'<!-' + '-'` in a string and `<!-{2}` in a regular expression.

`build.py` reads each page it writes back and recomputes every hash (step 28 runs that alone). `tests/e2e-ui/csp-script-hash.spec.ts` compiles each waiting library under the hashes.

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
| `lint` | ESLint (`scripts/lint_js.py`) finds no real bug: `no-eval`, `no-new-func`, undefined names. It does not check style; warnings fail. |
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
