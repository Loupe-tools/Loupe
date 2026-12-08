# Gates and build steps

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

The 31 steps of `python make.py`, in the order they run (`DEFAULT_STEPS` in `make.py`), and what each one checks. Steps 1 to 24 are the gates, which only read the tree; steps 25 to 31 write the two outputs and check them.

The [Footguns cheat-sheet](footguns-cheat-sheet.md) has the rules the gates enforce. [Building from source](building-from-source.md) has the commands and what the builds write.

## Gates on inputs and generated files

| # | Step | Passes when |
|---|---|---|
| 1 | `verify` | Every file in `vendor/` matches its SHA-256 in `VENDORED.md` |
| 2 | `regex` | Every `new RegExp(...)` is inside `safeRegex(...)` or has a `/* safeRegex: … */` note within 3 lines |
| 3 | `shim-codegen` | The worker shims' generated blocks match `src/constants.js` |
| 4 | `parity` | Constants and helpers the worker shims copy equal their originals |
| 5 | `yara-lint` | YARA rules keep the house style: no comments, only the five known meta keys, in order |
| 6 | `dispatch-sync` | Registry, handlers, size caps and `scripts/dispatch-manifest.toml` name the same ids |

## Gates on the code rules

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
| 15 | `worker-spawn` | Only `src/worker-manager.js` and `src/workers/*.worker.js` call `new Worker(` |
| 16 | `silent-catch` | `app-load.js` and `app-yara.js` hold no empty `catch (e) {}` |
| 17 | `storage-access` | Only `src/storage.js` touches `localStorage` |
| 18 | `extend-app` | Mixins use `extendApp()` / `extendTimelineView()`, not `Object.assign` |
| 19 | `backtick-comment` | No block comment holds `*/` inside backticks |

## Gates on the docs and the pipeline

| # | Step | Passes when |
|---|---|---|
| 20 | `doc-size` | `README.md`, the three indexes and the wiki pages keep their caps ([Writing docs](writing-docs.md)) |
| 21 | `doc-links` | Every relative link and `#anchor` resolves; no Markdown is under `docs/` |
| 22 | `doc-wiki` | The Wiki tab builds from `wiki/`: every page is listed in `wiki/README.md` and linked from its root index, and every link has a place there |
| 23 | `gate-tests` | The gates' own unit tests pass (`scripts/test_*.py`) |
| 24 | `pipeline-sync` | Every gate of `make.py` has its script, and `build.py` runs the same gates |

## The two builds and their checks

| # | Step | What it does |
|---|---|---|
| 25 | `build` | Writes `docs/index.html` |
| 26 | `release-test-api` | Fails a page that holds the test API (`__loupeTest`) |
| 27 | `fuzz-path-leak` | Fails a page that holds a fuzz-harness path |
| 28 | `csp-script-hash` | Fails unless `script-src` is the hashes of the page's scripts, and nothing else |
| 29 | `contract` | Repeats steps 11, 12 and 14 on `src/renderers/`; each renderer needs a class and a `render()` |
| 30 | `node-build` | Writes `dist/loupe-mcp.js` ([The Node build](node-build.md)) |
| 31 | `node-contract` | Fails unless it loads only `fs`, `path` and `worker_threads`: no network, processes or writes |

## Run one step alone

```bash
python make.py doc-links            # one step
python make.py doc-links doc-wiki   # several, in the order you give
```

- **A step's name** is the one in the tables. An unknown name prints the full list.
- **Each gate takes under a second,** except `gate-tests`, which takes most of the run.
- **Steps 26 to 28 read `docs/index.html`** and step 31 reads `dist/loupe-mcp.js`: build first.
- **`build`, `node-build` and `test-build`** run the gates first unless you say otherwise ([Commands](building-from-source.md#commands)).

## When a gate fails

| Gate | What to run |
|---|---|
| `dispatch-sync`, after a registry or dispatch change | `python scripts/gen_dispatch_manifest.py`, then commit the manifest ([Renderer registry](renderer-contract.md#renderer-registry)) |
| `yara-lint` | `python scripts/lint_yara.py --fix` rewrites what is safe to fix in a YARA rule |
| `shim-codegen` | `python scripts/gen_worker_shims.py --write` rewrites the shims' generated blocks |
