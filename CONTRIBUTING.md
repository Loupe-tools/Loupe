# Contributing to Loupe

> Developer guide.
> - End-user docs: [README.md](README.md)
> - Format / capability reference: [FEATURES.md](FEATURES.md)
> - Threat model & vulnerability reporting: [SECURITY.md](SECURITY.md)

---

## Footguns Cheat-Sheet

Every rule below is enforced by either a build gate (`scripts/build.py`,
`scripts/check_renderer_contract.py`, `scripts/check_regex_safety.py`) or
turns into a sidebar / runtime regression in the wild. **Read this list
before opening a PR.**

1. `docs/index.html` is a build artefact — never commit it.
2. **No `eval`, no `new Function`, no network.** CSP rejects fetches, remote scripts, and dynamic code constructors. Find another way; do not relax the CSP.
3. **IOC types must be `IOC.*` constants** (`src/constants.js`). Bare `type: 'url'` silently breaks sidebar filtering — caught by the build gate when paired with `severity:` outside `src/constants.js`.
4. **Push IOCs through `pushIOC()`** — never hand-rolled `findings.interestingStrings.push({...})`. The helper pins the wire shape and auto-emits sibling `IOC.DOMAIN` rows for URL pushes via vendored `tldts`. Pass `_noDomainSibling: true` if you've already emitted a manual domain row.
5. **Never pre-stamp `findings.risk = 'high'`.** Initialise `'low'`, escalate via `escalateRisk(findings, tier)`. Direct writes are rejected by a build gate.
6. **`container._rawText` must be wrapped in `lfNormalize(...)`** from `src/constants.js`. Click-to-focus offsets misalign past the first CR otherwise. Build gate enforces.
7. **User-input regex compiles must route through `safeRegex(...)`.** Every other `new RegExp(...)` site needs a `/* safeRegex: builtin */` annotation within 3 lines above. Enforced by `scripts/check_regex_safety.py`.
8. **No comments in `.yar` files; meta keys are a strict whitelist (`description`, `severity`, `category`, `mitre`, `applies_to`) in canonical order.** `scripts/build.py` injects `// @category: <name>` separators — those are the only `//` lines the in-browser engine tolerates. Enforced by `scripts/lint_yara.py` (`python make.py yara-lint`); use `python scripts/lint_yara.py --fix` to autofix safe issues.
9. **All persistence keys use the `loupe_` prefix** and live in the [Persistence Keys](#persistence-keys) table.
10. **Untrusted markup → `SandboxPreview.create()`** from `src/sandbox-preview.js`. Don't hand-roll `<iframe sandbox>` boilerplate.
11. **Workers spawn through `WorkerManager`** (`src/worker-manager.js`) only. A build gate rejects any `new Worker(` outside the allow-listed spawner / worker modules.
12. **File downloads through `FileDownload.*`** (`src/file-download.js`) only. Never call `URL.createObjectURL` directly.
13. **Per-dispatch size caps live in `PARSER_LIMITS.MAX_FILE_BYTES_BY_DISPATCH`.** When adding a new dispatch id, add a matching entry — falling back to `_DEFAULT` (128 MiB) silently is almost never what you want for archives, disk images, or executables.
14. **A lost analysis is said, not swallowed.** When an analyser cannot read the structure it recognised, call `analysisIncomplete(findings, what, why, severity)` (`src/constants.js`, see [Risk Tier Calibration](#risk-tier-calibration)); an empty findings object reads as "nothing found".
15. **No silent `catch (...) {}`** in the load chain (`src/app/app-load.js`, `src/app/app-yara.js`). Use `App._reportNonFatal(where, err, opts?)` from `src/app/app-core.js`. Build gate enforces.
16. **Render-epoch supersession via `App._setRenderResult`** is the only path that mutates `_renderEpoch` and `currentResult`. See [Render-epoch contract](#render-epoch-contract) — the single most subtle invariant in the load chain.
17. **Hot-path renderers must finish under `PARSER_LIMITS.RENDERER_TIMEOUT_MS` (30 s).** Wrap user-gated heavy work behind a click instead of running it in `static render()`.
18. **Worker buffers cross as transferable `ArrayBuffer`.** The worker takes ownership; the main thread loses access. Re-read from the original `File` if needed.
19. **Build determinism:** no `datetime.now()` (one gated `SOURCE_DATE_EPOCH` exception), no FS iteration order, no random IDs / UUIDs / nonces, no machine-local paths, no dict/set ordering that relies on hash randomisation.
20. **`_DETECTOR_FILES` order in `scripts/build.py` is load-bearing:** class root first, helpers afterwards. Helpers attach via `Object.assign(EncodedContentDetector.prototype, {...})` and must not depend on each other's load order.
21. **Merged Timelines: `_sources` is the contract.** A Timeline view holds either `_sources=null` (single-file path) OR a `SourceRecord[]` registry with matching `_sourceOfRow` / `_sourceEnabledBitmap` of `length === store.rowCount`. Touching one without the others silently desyncs the filter pipeline. `TimelineView.fromSources(sources)` is the only constructor that wires all three; `_timelineAddFile(file)` + `_timelineRemountFromSources(sources, opts)` are the only mutators. Per-format canonical column projection lives in `src/app/timeline/timeline-mapper.js`; composite RowStore + time merge + bitmap in `src/app/timeline/timeline-composite.js`. Canonical schema is the 9-entry `TIMELINE_CANONICAL_COLS` (`__source`, `Timestamp`, `Host`, `User`, `EventID`, `Severity`, `Category`, `SourceIP`, `DestIP`) — short identifier-shape values only. Format identity is NOT canonical: the source filename in `__source` plus the per-chip format badge in the source-bar already convey it without burning grid width on a near-constant column. Wide-narrative columns (process command lines, message bodies, EVTX Event Data blobs, user-agent strings) stay on each source's native column plane where the original column name preserves the semantic. Per-source colour (chip swatch, breadcrumb popover dot, `__source` cell tint) is NOT a stored `SourceRecord` field — it is derived at render time from the source's CURRENT position in `view._sources` via `timelineSourceColor(idx)`, so chips and rows always share a hue and reshuffle in lockstep when a source is added or removed. Adding a new Timeline format needs: (a) tokeniser + column list in `timeline-parser-helpers.js`, (b) mapper entry in `timeline-mapper.js` (project ONLY short identifier-shape fields into canonicals; let everything else flow through as native columns), (c) register in `TIMELINE_MERGE_ELIGIBLE_KINDS` if merge-capable.

---

## Building from Source

Requires **Python 3.8+**, stdlib only — no `pip install`.

```bash
python make.py                   # default 29-step gate chain → build → contract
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
`extend-app`, `backtick-comment`, `doc-size`, `gate-tests`, `pipeline-sync`, `build`,
`release-test-api`, `fuzz-path-leak`, `csp-script-hash`, `contract`,
`node-build`, `node-contract` (the last two: [The Node build](#the-node-build-mcp-server)).
`doc-size` keeps `README.md` a front page: it caps the file's bytes and the
words of any one bullet, paragraph, caption or table cell, counted without
link targets, HTML tags and fenced code (`DOC_CAPS` in
`scripts/build/gates/doc_size.py`, one row per capped doc). JS concat order lives in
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
Content-Security-Policy](SECURITY.md#full-content-security-policy)). Every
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

### Determinism & `SOURCE_DATE_EPOCH`

`build.py` is reproducible: same commit → byte-identical output. Only
`LOUPE_VERSION` is time-derived: `SOURCE_DATE_EPOCH` env →
`git log -1 --format=%ct HEAD` → `datetime.now()` last-resort. See
[SECURITY.md § Reproducible Build](SECURITY.md#reproducible-build).

### Continuous Integration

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

---

## Testing

Three automated test layers plus two opt-in investigative harnesses:

```bash
python make.py test          # pre-build gates → test-build → test-unit → test-e2e
python make.py test-build    # rebuild docs/index.test.html (--test-api)
python make.py test-unit     # Node node:test over tests/unit/
python make.py test-e2e      # Playwright (e2e-fixtures + e2e-ui)
python make.py gate-tests    # Python unit tests for scripts/build/gates/
python make.py perf          # Timeline perf harness
python make.py fuzz          # Fuzz harness under tests/fuzz/
```

`python make.py test` runs the same pre-build gates as DEFAULT_STEPS
(excluding release `build` + `contract`) before building
`docs/index.test.html`, so a tree that fails `decoder-ioc` or
`dispatch-sync` cannot pass unit/e2e in isolation.

| Layer | Runner | Covers |
|---|---|---|
| `tests/unit/` | Node `node:test` (Node ≥ 20) | Pure modules in a `vm.Context`. No DOM, no App. |
| `tests/e2e-fixtures/` | Playwright + `docs/index.test.html` | Real fixtures driven through `__loupeTest.loadBytes` → real `App._loadFile` → asserted findings shape. |
| `tests/e2e-ui/` | Playwright | Ingress paths — file picker (`setInputFiles`), drag-drop (synthetic `DragEvent`), paste. |
| `tests/fuzz/` | Jazzer.js + replay harness | Opt-in malformed-input fuzzing for parsers, decoders, and regex consumers. |
| `tests/unit/regex-linear.test.js` | Node `node:test` | Every regex in `src/` and the YARA rules, attacked on long runs ([§ Regular expressions on file text](#regular-expressions-on-file-text)). About a minute on two cores. |
| `tests/perf/` | Playwright | Opt-in performance harness (`LOUPE_PERF=1`): Timeline load / merge, and any file via `run_perf.py --mode file`. |

`python make.py fuzz` runs every discovered `tests/fuzz/targets/**/*.fuzz.js`
target under Jazzer by default; use
`python scripts/run_fuzz.py --replay --quick` for the fast no-`npm`
smoke path.

`scripts/build.py --test-api` produces `docs/index.test.html`
(gitignored) including `src/app/app-test-api.js`. The release path
never passes the flag; `_check_no_test_api_in_release()` re-reads the
emitted bundle and fails on `__LOUPE_TEST_API__` / `__loupeTest`. The
reproducibility guarantee in [SECURITY.md § Reproducible
Build](SECURITY.md#reproducible-build) covers `docs/index.html` only.

Full runbooks (Playwright provisioning, `__loupeTest` surface,
performance harness, fuzz harness): `tests/README.md` +
`tests/perf/README.md` + `tests/fuzz/README.md`.

---

## Architecture & Signal Chain

The path a file takes from drop to sidebar, who mutates what, and the
cross-cutting contracts that hold it together. Prescriptive renderer
rules live in [Renderer Contract](#renderer-contract).

### Signal chain (ingress → render → sidebar)

```mermaid
flowchart TD
    subgraph INGRESS["File ingress"]
        A1[Drop zone]
        A2[File picker]
        A3["iframe drag-shield<br/>loupe-drop CustomEvent"]
        A1 --> H[App._handleFiles]
        A2 --> H
        A3 --> H
    end

    H --> L["App._loadFile<br/>(file, prefetchedBuffer?)"]
    L --> RB[FileReader.readAsArrayBuffer]
    RB --> SNIFF{Timeline<br/>3-probe sniff?}

    SNIFF -- "CSV / TSV / EVTX / SQLite" --> TL["Timeline route<br/>src/app/timeline/"]
    SNIFF -- other --> RR2["RenderRoute.run<br/>src/render-route.js"]
    RR2 --> RR[RendererRegistry.dispatch]
    RR --> DT[_rendererDispatch table]

    DT --> RD["Renderer.render(file, buf, app)"]
    RD --> SE2["Mutate app.findings:<br/>{risk, externalRefs[],<br/>interestingStrings[],<br/>metadata, ...}"]
    RD --> SE3["Optionally stamp<br/>app.currentResult.yaraBuffer<br/>app.currentResult.binary"]
    RD --> SE4["Set container._rawText<br/>(LF-normalised)"]
    RD --> SE5["pushIOC(findings, {type:IOC.X, value, severity})"]

    SE2 --> SBR[App._renderSidebar]
    SE5 --> SBR
    SBR --> YARA["App._autoYaraScan()<br/>worker; main-thread fallback"]

    subgraph DRILL["Drill-down (recursive)"]
        D1[archive-tree row click] --> DEV[open-inner-file CustomEvent]
        D2[binary-overlay re-dispatch] --> DEV
        D3["encoded-content-detector<br/>decoded blob"] --> D3a[synthetic File]
        DEV --> OIF["App.openInnerFile<br/>(push nav frame, re-enter _loadFile)"]
        D3a --> OIF
        OIF --> RR
    end

    SBR --> CTF[Click-to-focus<br/>app-sidebar-focus.js]
    CTF --> CTFs[String search inside<br/>container._rawText]
```

### UI design system

- **Tokens.** Every colour, radius, shadow, and font comes from the
  variables at the top of `src/styles/core.css` (`:root` = light,
  `body.dark` = dark). Theme files in `src/styles/themes/` declare
  tokens only; component rules never hard-code a theme colour.
- **Icons.** Stroke icons live in `src/icons.json`. `scripts/build.py`
  inlines them into the HTML shell (`icon('name')`) and exposes them to
  the app as `LOUPE_ICONS`; use `loupeIcon(name)` / `loupeIconSvg(name)`
  from `src/icons.js` at runtime. Chrome (toolbar, menus, dialogs,
  section headers) uses these, not emoji.
- **Logo.** `scripts/build/ui_assets.py` draws the logo, favicon, and
  `screenshots/logo.svg` from one definition.
- **Screenshots.** `LOUPE_SCREENSHOTS=1 python3 scripts/run_tests_e2e.py
  tests/explore/screenshots.spec.ts` regenerates `screenshots/`.

### Workspace

`src/workspace.js` (`LoupeWorkspace`) is the list of open files, as
plain data. `src/app/app-workspace.js` renders the toolbar menu and
owns `_workspaceBeforeLoad`, which `_loadFile` calls first:

- `_loadFile(file, buf, { drill: true })` — drill-down inside the
  shown file. The workspace is untouched; `openInnerFile` passes it.
- `_loadFile(file, buf, { workspaceId })` — re-render that entry.
- Anything else is a new file. If an entry already has the same
  name, size, and mtime (as its own file, or as a source merged into
  a Timeline), that entry is shown instead. Otherwise the shown view
  is stashed and a new entry is added (cap 8; the oldest is dropped
  with a toast). `_loadFile` never merges.

Merging needs the merge intent: `_handleFiles(files, { merge: true })`,
sent by the "Add to this Timeline" half of the drop overlay (the
overlay splits only while a mergeable Timeline is shown) and by the
Timeline's **Add files** button. It calls `_timelineMergeFiles`, which
runs `_timelineAddFile` per file. Merges are queued one at a time and
belong to the Timeline shown when they were asked for (the view's
`_lineage`, kept across merge swaps). A merge that lands after its
Timeline was hidden or replaced is queued on that entry's snapshot
(`_timelineMergeStale`) and runs when the entry is shown again. A file
that can't merge (not a log, generic SQLite, no rows, other time axis,
source cap, heap budget, parse error) gets its own hidden entry with a
toast; a file already in the Timeline is skipped. Several merge-eligible
files dropped without the merge intent open as one new Timeline entry
(`_openTimelineSet`), or show the entry that holds exactly those files.

A Timeline entry owns `sources: [{ file, enabled }]`; `file` and `name`
follow the first source. `_syncWorkspaceTimeline` copies them from the
shown view after every merge, remove, split-out, and toggle. The chip
bar's ↗ (`_timelineSplitSource`) takes a source out and gives it its
own hidden entry.

A loose multi-file drop shows a "Dropped files (N)" list (`FolderFile`
with `_loupeLooseDrop`, mirrored as `_fileMeta.looseDrop`). The list is
never a workspace entry. While it is shown at the top level,
`openInnerFile` pushes it as a nav frame and loads the chosen file with
`{ fromPicker: true }`, which adds an entry with `rootDepth: 1` (its own
file sits one level below the list). A file already in the workspace is
switched to instead. Jumping back to the list leaves no entry shown.
Real folders and archives still drill down.

Top-level ingress must not call `_resetNavStack()` before `_loadFile`;
`_workspaceBeforeLoad` resets it after stashing the shown view, so a
drilled-in view keeps its parent frames.

Stashed analyser views keep the detached page and buffer, so only the
3 most recently hidden keep one (`MAX_LIVE_VIEWS`); older entries
re-render from their `File`. A hidden Timeline keeps its source list
(with enabled flags). The most recently hidden one
(`MAX_LIVE_TIMELINES`) also keeps its detached `TimelineView`
(`suspend()` / `resume()`), so its query, filters and extracted columns
survive, when its post-mount work has finished and its files total at
most `MAX_LIVE_TIMELINE_BYTES` (64 MiB). Others are torn down and
re-parsed and re-merged when shown again (`_replayTimelineMerges`).
`LoupeWorkspace` calls the `onDropView` hook when it drops a snapshot,
and the App destroys a detached view there. Hiding a Timeline that is
still mounting keeps its file and queued merges in the snapshot. A
file opened from a Timeline's verdict strip sits above the Timeline on
the nav stack the same way: hiding it keeps the entry a Timeline. A
Timeline opened by drill-down (a CSV inside a ZIP) stays under its
parent's entry: the snapshot also keeps the parent nav frames, so it
counts against the cap, and switching back reopens it as a drill with
the same breadcrumbs. `_clearFile()` empties the workspace unless called
with `{ keepWorkspace: true }` (✕ and failed loads).

### Scratchpad

The scratchpad is three files. `src/scratch-ops.js` (`ScratchOps`) holds
the operations: pure functions from text or bytes to text or bytes.
`src/scratch-recipe.js` (`ScratchRecipe`) is the recipe engine, pure as
well: `run(recipe, prev)` applies the steps in order (an unchanged step
on an unchanged input reuses its last result), applies a step's `scope`
(the selection it works on, found again by its text if it moved) and its
`edit` (the analyst's hand edits, as splices that find their place again
by the text they replaced), and `auto(value)` turns the decoder pass's
findings into steps. Neither touches the DOM, so both are unit-tested
and could back an MCP tool. `src/app/app-scratchpad.js` is the view.

A scratchpad is a workspace entry of kind `'scratchpad'` with its
session on `entry.scratch`, shown in `#scratch-root` while
`body.has-scratchpad` hides the viewer and sidebar (the Timeline's
arrangement). `_stashShownEntry` and `_switchWorkspaceEntry` know it.
**Open in analyser** pushes the scratchpad as a nav frame
(`state.scratch`) and loads the output with
`{ drill: true, analyse: true }`; `_restoreNavFrame` hands that frame to
`_scratchRestoreFrame`. Auto's decoder pass runs in the encoded worker
on its own channel (`WorkerManager.runEncoded(…, 'scratch')`), so it
neither cancels nor waits for a file's analysis; the test API's idle
wait waits for the chain (`_scratchRunP`) and pending debounce timers
(`_scratchTimers`).

A step's card is built once and kept, the same element, until the step
is removed: `_scratchRenderSteps` reconciles `s.cards` (by step id) with
the recipe and re-orders by moving the fewest nodes, never the one that
holds focus when another will do, so a card's scroll, caret, selection,
hand-set height and focus survive adding, removing and moving steps.
Anything that shows a card's position (its number, labels with it) is
written by `_scratchPaintResult`, and a handler finds its step's index
when it runs (`_scratchIndex`), not when it was built. `_scratchHide`
keeps the scroll of every box, the focused element and its selection on
the session (`s.view`); `_scratchShow` puts them back.

A card is its head, its parameters, its output and its foot
(`.sp-out-bar`), in that order, and nothing above the output changes
once the card is built: the step's state (`.sp-step-status`) is on the
left of the foot, under the output, and the selection actions
(`.sp-selbar`, one row for the scratchpad, built once) take its place
while the focused text area has a selection; the foot then sticks to
the bottom of the column. `_scratchPaintResult` paints a step's state:
a new value replaces the text in place (`_scratchShowValue` keeps the
box while the kind of value is the same); without one (an error, a
parameter it needs, waiting, not run yet) the last output stays,
`is-stale`, read-only. A step a run will run again is stale from the
moment the run is asked for (`_scratchRun`, or typing in a box before
it): `ScratchRecipe.firstToRun` says which, `s.staleFrom` holds it until
the run's `onStep` reaches each step, and `_scratchOutput` (Copy,
Download, Open, Auto, the side panel) gives no value for those steps.
The side panel is stale with them, and also when it lists the input
and the input changed. One box is not stale while its own hand edit
is run (`s.held`); any other change that replaces that run makes it
stale too. A result shown again (an edit undone before its run reached
the step) is written back into a text area that holds an edit. The
selection actions, and the picker they open, go when their box
goes stale. Every output box fits its text, 3 to 16 lines
(`_scratchFit`): the box itself is set to its least height and its
`scrollHeight` read, which lays the text out once, as showing it does;
`scrollbar-gutter: stable` keeps its width, so the height that follows
does not wrap it again. That happens after a pause in typing and when a
run changes its text: then with every box the run changed, just before
the next frame (`_scratchFitSoon`), so that all the new texts are laid
out together and the run does not stop to paint after each step. Never
on focus. A preview or hex dump holds its text in a block of its own
(`.sp-pre-body`), so a new height does not lay it out again. The
expand button and a height set with the resize grip are kept on the
session by step id (`s.sizes`); a box painted while the scratchpad is
off screen is fitted when it comes back (`s.fitLater`).

### Render-epoch contract

`app._renderEpoch` is a monotonic counter fencing each renderer
dispatch from late writes by an earlier one. Renderers mutate
`app.findings` / `app.currentResult` **in place**, so without it a
hung renderer past the watchdog paints over a fallback view's state.

`App._setRenderResult(result)` (`src/app/app-load.js`) is the only
bumper of `_renderEpoch`; `_loadFile` threads the new value into
`RenderRoute.run(file, buf, app, null, epoch)`. On fallback (watchdog
timeout / size-cap / thrown error), `RenderRoute._orphanInFlight`
freezes old findings, swaps in fresh empties, and **does not** bump
the epoch — the only sanctioned write to `currentResult` outside
`_setRenderResult`. Before stamping the final result, `run()`
compares captured `epoch !== app._renderEpoch` and returns
`{_superseded: true}` if a newer dispatch has won; `_loadFile`
early-returns on the sentinel.

```mermaid
flowchart TD
    Caller["App._loadFile<br/>App._restoreNavFrame<br/>App._clearFile"]
    SRR["App._setRenderResult(result)<br/>++_renderEpoch<br/>swap currentResult"]
    Run["RenderRoute.run(file, buf, app, null, epoch)"]
    PW["ParserWatchdog.run({timeout, name})<br/>parks AbortSignal on _activeSignal"]
    Renderer["renderer.render(file, buf, app)<br/>throwIfAborted() in outer loops"]

    Caller -->|"new epoch"| SRR
    SRR --> Run
    Run --> PW
    PW --> Renderer

    Renderer -->|"resolves"| Check{"epoch ===<br/>app._renderEpoch ?"}
    Check -- yes --> OK["Object.freeze(findings)<br/>stamp final RenderResult"]
    Check -- no --> SUP["return { _superseded: true }<br/>_loadFile early-returns"]

    Renderer -->|"AbortError /<br/>watchdog timeout /<br/>thrown error"| Orphan["RenderRoute._orphanInFlight(app, buf)<br/>freeze old findings<br/>swap fresh findings + currentResult<br/>(epoch NOT bumped)"]
    Orphan --> PT["fall back to PlainTextRenderer"]
```

**What signal-aware renderers must do** (PE / ELF / Mach-O / EVTX /
encoded-content long-running loops): call `throwIfAborted()` (defined
in `src/constants.js`) at the top of each outer parse loop. For tight
inner loops with large cardinality, amortise:

```js
if ((i & 0xFF) === 0) throwIfAborted();
```

**Never** poll per-byte. Worker-driven renderers should additionally
capture `app._renderEpoch` at job-dispatch time and discard any
`onmessage` payload whose captured epoch differs from the live one.

### IOC entry shape

On-wire shape pushed by `pushIOC()` (same regardless of bucket):

```js
{
  type: IOC.URL,             // IOC.* constant
  url: '<value>',            // historical name; sidebar reads .url for any type
  severity: 'info'|'medium'|'high'|'critical',
  note?: string,
  _highlightText?: string,   // click-to-focus target; defaults to .url
  _sourceOffset?, _sourceLength?,
  _decodedFrom?, _encodedFinding?, ...
}
```

See [IOC Push Helpers & Checklist](#ioc-push-helpers--checklist) for
the helper API and sibling-emission rules.

### Drill-down: the `open-inner-file` event protocol

Recursive dispatch flows through a single bubbling `CustomEvent`
named `open-inner-file` (`event.detail` is the synthetic `File`;
optional `_prefetchedBuffer` skips a re-read). `App.openInnerFile`
listens at the shell, pushes a nav frame, and re-enters `_loadFile`.
Container renderers call `_wireInnerFileListener(docEl, parentName)`
on their returned `docEl`. The encoded-content sidebar's
`_drillDownToSynthetic` calls `openInnerFile` directly.

### The contents scan

A container's verdict includes what it holds. After a file that lists
`findings._innerFiles` is shown, `src/app/app-inner-scan.js` analyses
each member in the background and writes `findings.inner.items` (one
`{ path, status, tier, reason, … }` per member), which `Verdict.compute`
reads. Nested containers are followed `INNER_MAX_DEPTH` levels; a member
with the same bytes as a file above it (the shown file, the nav stack,
its parent members) is listed and skipped (`depth`).

- **Listing members.** In `analyzeForSecurity`, set
  `findings._innerFiles = [InnerFiles.entry(path, size, read), …]`
  (`src/inner-files.js`); an executable's readers go through
  `ExeContents.apply`, which appends and tags each member with its
  `source`. `read()` returns the member's bytes (or a
  Promise, or null when it cannot be read). `path` must match the row:
  the `ArchiveTree` entry path, or a `data-inner-path` attribute on any
  other element that names the member. Pass `verdicts: true` to
  `ArchiveTree.render` for the Verdict column. `InnerFiles.fromZip(zip,
  skip?)` lists a JSZip archive; `InnerFiles.uniquePaths(names)` numbers
  repeated names.
- **What to list.** Every member the view shows as a file. One Loupe
  cannot unpack is listed with `InnerFiles.skipped(path, size, why)`:
  `unsupported` (a 7z member, an LZX folder, a compression method Loupe
  does not unpack), `encrypted`, or `payload` (the program an installer
  installs), so its row says "not analysed" and why instead of showing
  nothing. One whose bytes should come out but do not (damaged data) is
  `InnerFiles.unreadable(path, size)`: that makes the container medium
  (its analysis is incomplete), as does a member whose analysis failed.
  A `read()` that returns null says the data is damaged; one that stops
  for any other reason throws `InnerFiles.stop(why, message)`, `why` a
  key of `InnerFiles.WHY` (`unpacktime` for the reader's own time limit,
  `budget` for the load's decode budget, `limit` for another of the
  load's limits, `unsupported`, `encrypted`), and its row names that.
  Set `owner` on an entry to the object that reads it: while the scan
  analyses the member (and what is inside it) it is on
  `InnerFiles.active`, and `InnerFiles.holding(owner, n)` tells the
  reader to keep the state its next member needs.
  A member the container's own analysis reads as part of the whole (a
  JAR's classes, an MSI's tables) is left out.
- **ZIP views.** `RenderRoute` adds to `_innerFiles` what only another
  ZIP reader shows (`src/zip-recover.js`): another archive in the file,
  entries the central directory does not list (found in the gaps between
  listed entries, or by the walk a streaming reader makes), entries a
  streaming reader reads as other bytes, the entries of a second central
  directory, the other copies of a duplicated name (as JSZip files names:
  `./a` is `a`), the archive appended to a file of any other format, the
  bytes before or after an archive. It also adds the binary parts of an
  Office document saved as text (`src/office-flat.js`: flat OPC, Word 2003
  XML, MHT) to a text renderer's findings. Their paths are bracketed
  (`[archive at byte 0]`); no tree row names them, so they show in the
  sidebar, the report and the Summary.
- **Packages.** Browser extensions, MSIX / APPX and npm packages list
  every file but the ones their own analysis reads (manifest, signature,
  block map), ordered by
  `InnerFiles.codeFirst` (scripts, pages and binaries, then other text,
  then images, fonts and media) so their code is analysed when the
  package has more files than `INNER_MAX_FILES`. Their scripts and
  binaries are ordinary library code, so the per-file checks must not
  rate library code high: measure a rule or a container change on real,
  benign packages (`scripts/misc/verdict_corpus_browser.js` prints what
  the scan flagged inside each file).
- **Analysis without a view.** `_innerAnalyze` runs `RenderRoute.run` on
  a shadow of the App whose `_headless` flag makes the dispatch handler
  return after `analyzeForSecurity`; then YARA and the decoder pass run
  on the `yaraInner` / `encodedInner` worker channels, the indicator
  sweep runs over the text the scan has (a text format's own text, or
  `_viewText`, plus the VBA source; on the `iocExtractInner` channel past
  256 KB) and the decoded payloads' indicators
  are merged as `_loadFile` merges them, and the rule hits last (as a
  shown file gets them). A handler must
  therefore do all its analysis before its `if (this._headless) return`,
  and `analyzeForSecurity` must not write to the live App (use the
  `findings` it returns). `_analyseFile` wraps the same path into the
  report of one file with no view at all; it is how the Node build
  analyses everything ([The Node build](#the-node-build-mcp-server)).
- **What it keeps.** The row (`{ path, status, tier, reason, drivers,
  … }`) and the file's report node (`item.report`, see [The
  report](#the-report)). The member's `findings` (buffers, parsed
  structures) are dropped once the node is captured.
- **Same verdict as when opened.** YARA scans
  `currentResult.yaraBuffer`, else the file's text, else its bytes. A
  renderer whose view scans some other text (a package's manifest) sets
  `findings._viewText` to it. `corpus.spec.ts` drops every fixture as
  one pile and compares each scan tier with the tier in the fixture's
  `expected.jsonl` record (the one it shows when opened); a difference
  fails.
- **Lifetime.** One scan at a time, tied to the container's `findings`.
  It runs while that container is shown, is a parent of what is shown,
  or sits in a hidden workspace entry, and pauses while a file is
  loading. `_innerScanKick` (end of `_loadFile` and `_restoreNavFrame`)
  starts or resumes it.
- **A Timeline's files.** A Timeline is a view of rows with no findings
  of its own; `src/app/app-timeline-verdict.js` makes the files it shows
  the members of a findings object that stands for it
  (`view._verdictFindings`, flagged `_timeline`, `app.findings` while it
  is shown). `_timelineVerdictAttach` runs when a Timeline mounts
  (`_loadFileInTimeline`), takes over from another (`_swapTimelineView`:
  a merge or a removed source; the object moves on, a new file is added,
  a removed one dropped) or comes back (`_showLiveTimeline`, Back). Each
  entry reads its `File` again (the Timeline's worker owns the parsed
  buffer). The scan starts only after the Timeline has painted and its
  auto-extract / GeoIP work has settled, on an idle callback
  (`_timelineVerdictSchedule`, `_timelineVerdictJob` until then; the
  test API's idle wait waits for both). Such a scan is alive only while
  that Timeline is on screen or on the nav stack: `TimelineView.destroy`
  / `suspend` call `_timelineVerdictLeave`, which drops a pending start
  and stops it otherwise. Its results are published to the `.tl-verdict`
  strip above the Timeline (medium or above only, nothing while it runs)
  instead of the sidebar. **Open in analyser** (`_timelineOpenSource`)
  pushes a nav frame carrying the suspended view (`state.timeline`) and
  loads the file with `{ drill: true, analyse: true }` (`analyse` skips
  the Timeline route); `_restoreNavFrame` hands such a frame to
  `_timelineRestoreFrame`. `_buildReport` builds the Timeline's report
  from it (format id `timeline`), and the Timeline's Summarize writes
  its section (`_timelineVerdictMarkdown`).

### The report

`src/report-model.js` (`LoupeReport`) turns an analysed file into one
JSON tree of what Loupe found in it; `src/report-schema.js`
(`LoupeReportSchema`) is its JSON Schema and a validator. Both are pure:
no DOM, no `App`, runnable under `tests/helpers/load-bundle.js`. So are
the two that feed and read it: `src/report-facts.js` (`ReportFacts`, a
format's facts) and `src/report-markdown.js` (`LoupeReportMarkdown`, the
Summary). The consumers are **Summarize** (`App._buildAnalysisText`),
**Copy report as JSON** (`src/app/app-report.js`),
`__loupeTest.dumpReport()` and the MCP server (`dist/loupe-mcp.js`).

- **One tree, one node shape.** The file is the root. Below it, each in
  the order shown: the files it holds (the contents scan's rows), embedded
  OLE objects with the files they carry, VBA modules, PDF scripts, decoded
  layers (each under the layer it was decoded from) and the reassembled
  script. Kinds: `file`, `object`, `macro`, `script`, `decoded`,
  `stitched`. Every node has every field (`null` / `[]` where it does not
  apply): `id`, `parent`, `kind`, `name`, `label`, `path`, `format`,
  `size`, `hashes`, `analysis { status, why, text }`, `severity`,
  `verdict`, `reason`, `scan`, `counts`, `detections`, `indicators`,
  `facts`, `bodies`, `truncated`, `children`. A file's `verdict` is
  `Verdict.compute` over its findings, the call the scan makes for its
  row; a part (`analysis.status: 'part'`) has no verdict of its own and
  its `severity` is the rating Loupe gave it (a decoded layer's, an OLE
  object's worst verdict), if any. A file Loupe could not read all of is
  `analysis.status: 'incomplete'` (its detections in category
  `incomplete` say what), one it did not analyse `skipped` with `why`.
- **Ids.** `/` is the root; each level adds one segment: a member's path
  inside its parent, or `@kind:key` (`@macro:ThisDocument`,
  `@decoded:2`, `@object:1`, `@script:1`, `@stitched`). `%`, `/`, `#`,
  control characters and a leading `@` are percent-encoded in a segment
  (`/bundle.jar/scripts%2Finstall.ps1`); siblings with one segment get
  `~2`, `~3` in order. A body is `<node id>#<key>`. Links between nodes
  are ids: a verdict driver's `node` (the member, decoded layer, embedded
  object or reassembled script it came from) and a row's `from`.
- **Whose words.** Every string in the schema carries `x-text`: `loupe`,
  `file` (names, paths, indicator values, metadata values, bodies) or
  `mixed` (a Loupe sentence that may quote the file: detection text,
  driver labels, notes). `LoupeReportSchema.textOf('indicators.value')`
  answers by path. Keep a new field to one kind of text, and annotate it.
- **Overview and detail.** `LoupeReport.outline(report)` is the tree
  with kind, name, verdict, reason and counts only; `artifact(report, id)`
  is one node with its children as stubs; `read(report, bodyId, offset,
  length)` a slice of a body; `indicators(report, id, deep)` the rows of a
  node or a subtree. Bodies live in `report.bodies`, out of the nodes.
- **`unavailable`.** Top-level: what the program that built the report
  could not check, `[{ id, text, nodes }]`. Always `[]` in the page; the
  Node build fills it (`LoupeReport.build(input, { unavailable })`), and
  the Summary writes each as a **Not checked here** line on the first
  screen.
- **Deterministic.** Same bytes and settings → the same JSON: no times,
  no random ids, order as found. `version` is the schema version.
  `corpus.spec.ts` checks every fixture: valid, the same when built
  twice, the root's tier equal to the verdict, within its cap, each
  member's node equal to its row, and the same under a hashed name
  (`REPORT_NAME_DEPENDENT` lists the exceptions; it may only shrink).
- **Bounded.** `PARSER_LIMITS.REPORT_*` (SECURITY.md § Parser Limits).
  The contents scan captures a draft per member (`LoupeReport.capture`)
  and keeps it under the same byte cap with `LoupeReport.retain`, which
  drops the bodies of files rated no higher than the one arriving.

**How a renderer contributes.** Through `findings`, nothing else:

| On `findings` | Becomes |
|---|---|
| `externalRefs` / `interestingStrings` | the node's `detections` (YARA / Pattern / Info) and `indicators` (the rest), as the Summary splits them; `_inner` rows are left out (they are the children) |
| `metadata` | `facts`: scalars in one `fields` group, an array of scalars a `list`, an array of objects a `table`, an object its own `fields` group; bytes are left out. Their names may be the file's (`keys: 'mixed'`) |
| the format's parse data and structured lists (`peInfo`, `elfInfo`, `machoInfo`, `x509Certs`, `jarInfo`, `clickOnceInfo`, `msixInfo`, `browserExtInfo`, `wasmInfo`, `pythonInfo`, `pycInfo`, `autoitInfo`, `pcapInfo`, `msiCustomActions`, `htmlForms`, `htaScripts`, `mofInfo`, `xsltInfo`, `scfInfo`, `libraryMsLocations`) | `facts` groups from the producers in `src/report-facts.js`; scripts a format carries (an AutoHotkey script, an MSI custom action's inline script) become `script` nodes |
| `reportBodies` (`[{ key, label, lang, text }]`) | text bodies of the file's node before its `text` (an email's headers and decoded message, a Word document's text). `reportFileText = false` says they stand in for the file's raw text, which is then left out (an email's raw MIME repeats the message and its attachments in Base64) |
| `riskReasons`, the macro facts (`hasMacros`, `macroSize`, `macroHash`), `lnkTarget` / `lnkArgs` / `lnkWorkingDir`, `authResults` / `spf` / `dkim` / `dmarc` | `facts` groups of their own |
| `modules` (+ `autoExec` `{ module, patterns }`) | `macro` nodes with the source as a body |
| `metadata.pdfJavaScripts` | `script` nodes |
| `encodedContent` (`innerFindings`) | `decoded` nodes; an indicator row with `_encodedFinding` points at its layer |
| `reconstructedScript` | the `stitched` node |
| `oleObjects` (`OleObjects.apply`) | `object` nodes; the files they carry (`payloads`) sit under them |
| `_innerFiles` + `inner.items` | the member `file` nodes |
| `_viewText`, or the text of a text format | the file's `text` body |

**Adding a format's facts.** Leave the structured data on `findings` in
`analyzeForSecurity` (never only in `render()`: the contents scan and
Node never call it), then add a producer to `src/report-facts.js`:

```js
function foo(out, f, input) {
  const x = f.fooInfo;
  if (!x) return;
  out.fields('foo', 'Foo header', [['Version', x.version], ['Signed', x.signed]]);
  out.table('foo.parts', 'Parts', ['Name', 'Size'], x.parts.map(p => [p.name, p.size]), { detail: true });
  out.list('foo.urls', 'Update URLs', x.urls);
  out.script({ label: 'Foo script', name: x.scriptName, lang: 'javascript', text: x.script });
}
```

- Field and column names are Loupe's labels (`Entry point`, not
  `entryPoint`); pass `{ keys: 'file' }` when the names come out of the
  file (a version-info block, a manifest's attributes).
- `{ detail: true }` marks reference data (section tables, symbol lists,
  exports) the Summary puts after the bodies and drops first.
- Decide by `findings` and `input.format.id` (the detected format), never
  the file name.
- Never re-read a detection row's text to recover structure: record the
  structure where the analyser has it.
- A producer that throws loses only its own facts (an `error.<name>`
  group says so). `tests/unit/report-facts.test.js` holds one test per
  format.

### The Summary

`LoupeReportMarkdown.render(report, { budget, nicelisted, ipInfo })`
(`src/report-markdown.js`) writes the report as Markdown. It reads the
report only, so a member's detail reaches the Summary exactly as the
opened file's does.

- **Order.** First screen (what the file is, the verdict, why, each driver
  followed through `verdict.drivers[].node` to the artifact that set it),
  the tree (compact: the path and the flagged nodes, at most 30 % of the
  budget), the evidence (nodes on the path of the first drivers first,
  deepest file first, then other flagged nodes, then the rest), then what
  was left out.
  Inside a node: findings above info, indicators, facts, bodies, info
  notes, `detail` facts, nicelisted indicators.
- **Budget.** Each piece of a node is an item with a priority (its kind
  and the node's class); long lists and bodies enter as a head and a
  tail. Items go in most important first while they fit; whatever is cut
  is listed under "Left out" by node and body id with its size.
- **Fencing.** Text the schema tags `file` or `mixed` only appears through
  `code()` (a code span whose backtick run is longer than any run in the
  value, `|` escaped in tables, line breaks as `⏎`) or in a fenced block
  whose fence is longer than any backtick run in the body, after a
  `**File data**` line. Hidden and direction-changing characters are
  written as `⟨U+XXXX⟩`. YARA rule names and descriptions are the only
  non-Loupe text written plain (with Markdown made inert). The paragraph
  `CONVENTION` tells the reader this. A new kind of text in the Summary
  goes through `code()`, a fence, or `plain()` if and only if it is
  Loupe's own; `segments(md)` splits Markdown back into Loupe's text and
  the file's, and `tests/unit/report-markdown.test.js` runs a hostile
  corpus through every slot.
- **Deterministic.** No dates, no random ids, numbers formatted without
  the locale.

### The Node build (MCP server)

`dist/loupe-mcp.js` is Loupe as a Node program: an MCP server over stdio
and a command line (`node loupe-mcp.js analyse FILE`). One CommonJS file,
no npm dependencies, built from the same `src/` by `python3 scripts/build.py
--node` (`python3 make.py node-build`), reproducibly, into `dist/`.

**One analysis.** A file is analysed by `App._analyseFile`
(`src/app/app-inner-scan.js`): the page's headless path, the one its
contents scan runs for every file inside a container, a log or table the
page opens as a Timeline included (registry detection, the format's `analyzeForSecurity`, YARA, the decoder
pass, the indicator sweep, the contents scan over what the file holds,
`LoupeReport.build`), with the file's own text whole. The page runs the
same method for `__loupeTest.analyseHeadless`. Never add a Node-only
analyser or a Node branch in an analyser: make the page's code run.

Where an analyser's step needs something a shim cannot give, the step
asks for the capability rather than for the environment, and skips itself
when it is missing: the PDF analyser draws a page to look for QR codes
only if the canvas can draw one (`PdfRenderer.canDrawPage`). Never let a
step run whose result the shim will throw away: pdf.js decodes every
image on a page before it draws, and a small image can ask for
gigabytes. What is skipped is declared in the report (`CAPS` in
`src/node/analyse.js`).

**Memory.** V8's heap cap on the analysis thread does not count typed
arrays and buffers, which is where decoders put their output. The
thread that talks to the client therefore watches the process's
resident memory while a file is analysed and terminates the analysis
thread once it has grown by more than `--memory-mb`
(`src/node/host-analyser.js`; `tests/unit/node-memory-bound.test.js`).

**How it is assembled** (`scripts/build/node_bundle.py`, lists in
`scripts/build/js_sources.py`):

- The analysis runs in a worker thread (`src/node/host-analyser.js` starts
  the same file there). `__loupeAnalysisRealm` holds, in order: the
  browser surface the analysers expect (`NODE_PRELUDE_FILES`:
  `src/node/dom.js`, a small XML / HTML DOM with `DOMParser` and
  selectors, and `src/node/realm.js`: `window`, `document`, an in-memory
  `localStorage`, `Worker`, `Blob`, an `Image` that decodes PNG only
  (`src/node/png.js`) and a canvas that can only draw it back), the
  page's constants (YARA rules, GeoIP data), `APP_JS_FILES` minus
  `NODE_EXCLUDE` (files that only draw the page) in the page's four
  blocks, the vendored libraries (`NODE_VENDORS`), and
  `src/node/analyse.js`.
- Strictness follows the page: a block that starts with `'use strict'`
  (the renderers' block) runs strict, the others sloppy.
- Each worker bundle (`WORKER_BUNDLES`) becomes a function; the `Worker`
  of `realm.js` runs it on the analysis thread behind the page's message
  interface (structured clones, transfers), so `WorkerManager` and the
  worker scripts run unchanged.
- The page's code and the libraries see `require`, `process`, `module`,
  `Buffer` and `global` hidden by parameters; libraries take their browser
  paths (pdf.js, JSZip). `fetch` and the other network globals are removed
  from the analysis thread.
- The server thread reads reports with `__loupeReportRealm`
  (`NODE_REPORT_FILES`: the pure report modules and `src/node/views.js`),
  and runs `NODE_HOST_FILES`: `host-files.js` (root scoping),
  `host-analyser.js` (the thread, its time and memory bounds, the cache),
  `tools.js`, `mcp.js` (JSON-RPC over stdio) and `main.js`.

**Gates.** `node-contract` (`scripts/build/gates/node_contract.py`) fails
the build when the server's code requires anything but `fs`, `path` and
`worker_threads`, writes, fetches or loads code, or when a realm stops
hiding the Node names. Lint: `eslint.config.mjs` gives `src/node/` its own
globals.

**Adding a tool.** An entry in `TOOLS` in `src/node/tools.js`: a
`loupe_` name, a title, a description written for a model (what it
answers, when to use it), an `inputSchema` (`additionalProperties:
false`; the validator there implements the subset the tools use) and
`run(args)`. Write every value from a report with `code()` / a fenced
block (`src/node/views.js`, `LoupeReportMarkdown`), bound the answer
(`max_chars` or an equivalent, and a line saying what was left out and
how to get it), and add it to `tests/unit/node-mcp-tools.test.js`
(including the hostile-file fencing test). Keep the set small.

**The parity rule.** The Node build's report of every fixture must equal
the page's (`tests/unit/node-parity.test.js`). The page's side is
recorded in `tests/fixtures/node-parity.jsonl` by
`tests/e2e-fixtures/node-parity.spec.ts`: a digest of the report of the
file opened in its view and of the same bytes through `_analyseFile`. A
change that changes reports changes both sides; re-record and read the
diff:

```bash
LOUPE_UPDATE=1 python scripts/run_tests_e2e.py tests/e2e-fixtures/node-parity.spec.ts
git diff tests/fixtures/node-parity.jsonl
```

The unit test fails on a fixture whose Node report differs from the
page's `_analyseFile` report, unless it is in `NODE_GAPS` (what Node
cannot do: no canvas to draw a PDF page for its QR codes), and on one that
differs from the page's opened report, unless it is in `VIEW` (the page's
view adds what it finds in the text it renders, which the contents scan
does not see either). Both lists may only shrink, every entry must be
declared by the report's `unavailable` (`CAPS` in `src/node/analyse.js`),
and on a mismatch the reports are written to `dist/node-parity/node/`
(`LOUPE_DUMP=1` on the spec writes the page's to `dist/node-parity/page/`).

Both sides analyse as of one fixed day (`tests/helpers/fixed-clock.js`),
because a few findings are true or false by today's date (a certificate
has expired, a key is more than ten years old) and a fixture's
certificate runs out some day. Findings state the date, never the time
elapsed since ("expired on …", not "expired 140 days ago"), so that a
file's report is the same from one day to the next.

### YARA cost model

| Path | Trigger | Thread | Gating |
|---|---|---|---|
| Auto-YARA | Every `_loadFile` | Worker (`yara` channel); main fallback | Worker unbounded; fallback skipped above `SYNC_YARA_FALLBACK_MAX_BYTES` (32 MiB). With ≥4 cores the worker starts right after rendering (`_autoYaraPrefetch`) and `_autoYaraScan` applies the results after the sidebar paint. |
| Decoded-payload gate | After `runEncoded` finds payloads | Worker (`yaraDecoded` channel; skip if unavailable) | Default mode only; `applies_to ⊇ decoded-payload`; payload `[16 B, 256 KiB]`, ≤256/file. |
| Contents scan | Each file inside a shown container | Worker (`yaraInner` channel, kept alive between files so the bundle compiles and the rules parse once); main fallback | `PARSER_LIMITS.INNER_*`; fallback skipped above `SYNC_YARA_FALLBACK_MAX_BYTES`. |
| Manual scan tab | User opens YARA tab | Worker; main fallback | Unrestricted. |
| Rules editor preview | User edits dialog | Main, sync | Unrestricted. |

**Literal prefilter.** `YaraEngine.scan` finds every text string (any
modifiers) and every hex string with a fixed byte in one Aho-Corasick
pass over the buffer (`_literalPrefilter` / `_runPrefilter`): each
contributes an atom of up to 12 case-folded bytes, and every atom hit is
verified with `_findString`'s exact semantics. `_findString` remains the
reference and handles regexes and the literals with no usable atom.
`tests/unit/yara-prefilter.test.js` holds the two equal on every bundled
string; keep it passing when you touch either side. Regex strings get a
presence gate: `_regexAtom` extracts a literal every match must contain,
and a regex whose atom never occurs isn't run (it can't match).
`tests/unit/yara-regex-atom.test.js` checks the extractor against every
match the bundled regexes find in `examples/`.

**Per-string regex budgets** (`_findString`): `MAX = 1 000` retained
matches, `MAX_REGEX_ITERS = 10 000`, `TIME_BUDGET_MS = 250` (sampled
every 256 iters). `RegExp`s memoise on the rule; failures null the
slot. `YaraEngine.scan` accepts a `{errors: []}` sink; per-string
failures append `{ruleName, stringId, reason, message}`
(`reason ∈ {invalid-regex, iter-cap, time-cap, exec-error}`). Worker
forwards as `done.scanErrors` → manual-scan banner.

### Worker subsystem

Workers spawn from inline `blob:` URLs (CSP `worker-src blob:`).
Modules live in `src/workers/<name>.worker.js`, inlined as string
constants by `scripts/build.py`. `src/worker-manager.js` is the only
sanctioned spawner outside `src/workers/`. Every spawn site
try/catches `new Worker(blob:)` (Firefox at `file://` denies it); on
probe failure the spawner caches "workers unavailable" and falls back
to a sync main-thread path. Buffers transfer as `ArrayBuffer` (worker
takes ownership). Each load bumps a cancellation token; stale
`onmessage` from a terminated worker drops silently. `run*` brackets
calls with `WORKER_TIMEOUT_MS` (5 min; Timeline 30 min; the decoder pass
`ENCODED_WORKER_TIMEOUT_MS`, 1 min); on expiry `terminate()`
real-preempts the JS engine. A caller falls back to the main thread
when workers are unavailable or the worker failed, **never after a
timeout** (`err._watchdogTimeout`): the job is too slow for this file
and would freeze the page. It calls `App._workerTimedOut(findings, err,
what)`, which records the pass that did not finish with
`analysisIncomplete`. The Node build runs the decoder bundle in a
`worker_threads` thread (`src/node/realm.js`, `threads` from
`main.js`), so its deadline stops it there too.

**Keep-alive.** Starting a worker compiles its bundle and, for YARA,
parses the rules: about 100 ms per job on two cores, and every opened
file runs a decoder job and a YARA job. The YARA and decoder channels
(`yara`, `yaraDecoded`, `encoded`, and the contents scan's `yaraInner` /
`encodedInner`) therefore keep the worker of a job that reported `done`
and give it the channel's next job. A job that is cancelled, fails or
times out still terminates its worker, a kept worker is terminated
after 30 s idle, and a cancel with nothing in flight leaves it alone.
So a worker script on one of these channels **must not carry state
from one message to the next** (the YARA worker's parsed-rules cache,
keyed on the rule source, is the one exception).

| Worker | Spawner | Purpose |
|---|---|---|
| `yara.worker.js` | `runYara` (`yara` channel) / `runDecodedYara` (`yaraDecoded`) | Auto + manual scan; decoded-payload second pass on its own channel so the two run side by side. |
| `timeline.worker.js` | `runTimeline` | Off-thread parser for CSV / TSV / EVTX / SQLite / logs, for the first mount and for merges (`_timelineParseInWorker`). CSV goes through `CsvByteParser` straight into RowStore chunks. |
| `encoded.worker.js` | `runEncoded` | Off-thread `EncodedContentDetector.scan()`. |
| `ioc-extract.worker.js` | `runIocExtract` | IOC mass-extract for analysis text over 256 KB. |
| `hash.worker.js` | `runHash` | File MD5 / SHA-1 / SHA-256 and the overlay SHA-256 for buffers of 4 MB+ (`fileDigests` / `rangeSha256` in `hashes.js`, queued one job at a time). |
| `vendor/pdf.worker.js` | `pdfjsLib` | PDF page rendering. |

YARA worker is the canonical reference for new workers.
`WorkerManager.stats()` reports per channel whether a worker is busy and
how long its last job took; `run_perf.py --mode file` prints it.

### Encoded-content recursion

`EncodedContentDetector` (root in `src/encoded-content-detector.js`,
helpers under `src/decoders/`) drives nested base64 / hex / zlib /
chararray / SafeLinks / PowerShell-mini decoding. `_processCandidate`
is the only re-entry point with `depth + 1`; pre-transforming finders
stash `_collapsed` at find time so the inner pass collapses one ply per
round. Runs in `encoded.worker.js`; **IOC merging back into
`findings.interestingStrings` always stays on the main thread** (host
owns dedup, click-to-focus stamping, `_rawBytes` re-attachment).

To add an encoding family: drop a helper under `src/decoders/`,
extend the prototype via the trailing `Object.assign(...)` block,
append to `_DETECTOR_FILES` in `scripts/build/js_sources.py`. Helpers must not
depend on each other's load order beyond "root first, helpers after".

### JS string-array obfuscation resolver

`src/decoders/js-assembly.js` defangs the canonical
obfuscator.io / `javascript-obfuscator` shape (array literal + indexer
+ sinks into `eval`/`Function`/`setTimeout`/`atob`) and emits the
recovered payload as a `cmd-obfuscation` candidate. Loads **after**
`cmd-obfuscation.js` in `_DETECTOR_FILES`. Out of scope: multiple
arrays, runtime shuffles, `Function.prototype.constructor`,
bracket-property access on indexer returns.

### Script evaluators (VBScript / VBA, JScript, PowerShell, cmd.exe)

`src/decoders/vbs-obfuscation.js`, `jscript-obfuscation.js` and
`ps-obfuscation.js` each lex, parse and run a script's expressions in a
sandbox of their own (never the host's `eval` / `Function`);
`cmd-eval.js` reads a batch file or a command line the way cmd.exe does
and hands the PowerShell it starts to `ps-obfuscation.js` (and that one
hands `cmd /c` back). `src/decoders/script-eval.js` holds what they
share. A finder returns one `script-eval` candidate per script (the
file, or each script block of an HTA / HTML / WSF page, the blocks
sharing one scope; for cmd.exe also each command line that starts
PowerShell inside other text); `scan()` sends it to
`_processScriptEvalCandidate`, not `_processCommandObfuscation`. A
command line a VBScript or JScript built that starts PowerShell or
cmd.exe is handed on there (`_scriptEvalLaunches`). Rules a change must
keep:

- **Unknown stays unknown.** A value the evaluator cannot know (a host
  object's answer, `Environ`, a file read) is an `unk` value, written
  back as the script's own text; never a guess. A branch on an unknown
  condition runs each arm on copy-on-write variables (an arm journals
  every write it makes in place, to any scope's variables, `setv`, a
  closure's reached through a call too, and to any array, object,
  hashtable or .NET object, `touch` in both JavaScript and PowerShell,
  and puts each back when it ends; a mutation site that does not
  `touch` first is a wrong value) and makes what they disagree on
  unknown (an array or object item by item when the arms leave it the
  same shape). In JavaScript, values the arms leave different, each
  known, are kept as one of a few (`{ t: 'unk', may }`, `Vm.join`): what
  is true of all of them is known (`truthy`, comparisons in `binop`), an
  arm on a test of a variable sees it narrowed (`narrowing`), and a
  property an arm did not make may be missing (MISSING: its object's
  names cannot be listed). `?:`, `&&`, `||`, `??` and logical assignment
  run their parts as arms; a `try` block's writes are noted value by
  value for its `catch` (`catchState`); a call that may have returned
  early follows what it made before and gives one of the values it
  returned. Numbers are compared as `Object.is` (0 and -0 are two
  values). A conversion takes the specification's hint (text calls the
  script's `toString` first, a number its `valueOf`), a property name is
  made once where the engine makes it, and one the engine may or may
  not make (the other side not known) runs as an arm (`convMaybe`); a
  conversion of an object no longer known may run any of the script's
  conversions, each as an arm until a pass changes nothing
  (`maybeCalls`). `==` with `null` or `undefined` converts nothing. A
  write that cannot be carried out leaves its object not known. A
  built-in the model does not have writes what its specification has
  it write: `Object.defineProperty` the one property (a data
  descriptor's value; an accessor not known, its getter and setter run
  as arms where it is read and written; a property not writable,
  configurable or enumerable, or an object frozen, marked `fixed`, and
  a write the engine may refuse then leaves the property not known),
  `Object.assign` the names its known sources hold, those that only
  read nothing; any other, what it is handed not known. The functions
  such a built-in is handed (a reviver, a replacer, a comparator) run
  as arms until they settle, on arguments not known: what code that may
  have run can write is what it assigns, not every global. PowerShell
  functions an arm defines are merged the same way (`alts`), and so are
  aliases, kept among a scope's functions under keys of their own (an
  alias set in a function or script block is gone when it ends; one an
  arm, a loop or a `try` may have set is not known). PowerShell objects
  are numbered as they are made (`born`), so what an arm makes and
  changes leaves nothing to merge and a loop around it settles. In
  PowerShell the rest of a list after a statement that may have left it
  runs once: as it is after one that may only end the script (`exit`, a
  `throw` no `try` takes and no caller with $ErrorActionPreference
  SilentlyContinue, Ignore or one not known outlives: `onlyEnds`), its
  writes not known after the list otherwise; a prologue of guards costs
  what it reads. A construct that iterates and is left part way (a
  `switch` over several values, a loop) has not run its remaining
  passes: they run as passes on unknowns (`switchRest`, `loopUnknown`),
  never as if done. A `break` or `continue` that may leave a function or
  script block for a loop around its call stops the evaluation. Code that could have written anything and
  was not run (an arm too deep to run, a loop that does not settle:
  `havoc`) leaves what it can reach unknown, built-ins and what bound
  functions keep included (`loseBuiltins`). A name a script writes on a
  built-in prototype is that prototype's (`String.prototype.x`: strings
  only; `Object.prototype.x`: every value): the built-in of that name is
  no longer used, the script's own method is called, and an object made
  by `new F()` inherits from `F.prototype`. A loop on unknown
  values runs its passes as arms until a pass changes nothing; what
  follows an unknown exit in its list runs as an arm (JavaScript). A
  place that may have thrown without the evaluator following it (a call
  it does not know, a value it read as unknown, a cut loop) runs the
  `catch` around it as an arm, on what the `try` block may have left.
  In PowerShell a modelled call that raises an error in pwsh raises it
  (`NetError`, checked against pwsh): a `try` in the function or a
  caller takes it, else the statement ends and the script goes on
  ($ErrorActionPreference Stop ends it); `.Invoke()` ends its block at
  the first error, and so does `.InvokeReturnAsIs()`; a `trap` stops the
  run where an error may reach it.
  `node scripts/misc/ps_eval_fuzz.js` checks PowerShell against pwsh the
  same way (`--vs <tree>` too; it says so and does nothing without pwsh),
  and `js_eval_fuzz.js --arms` adds what reviews of the arms found. Both
  judge each value a program prints, and report values resolved against
  values compared: a grammar whose programs come back unknown checks
  little.
  `node scripts/misc/js_eval_fuzz.js` checks JavaScript against Node on
  random programs: a value the evaluator gives must be Node's (`--ext`
  adds closures, constructors, `try … finally`, recursion, deep nesting,
  built-ins replaced; `--vs <tree>` counts the seeds where another
  tree's evaluator is right and this one is not).
- **A loop ends.** One loop runs on the steps left but a reserve
  (`loop` in jscript-obfuscation.js and ps-obfuscation.js); past it,
  the loop is cut short, what it wrote becomes unknown (JavaScript: the
  variables, arrays, objects and regular expressions it changed, through
  any call, noted as they happen by `wroteVar` / `touch`; a new place a
  script's value is written must note it there; PowerShell: every write
  to a scope's variables (`VarMap`), the environment variables and
  functions it set, and every array, hashtable and object its scopes
  reach), its remaining passes run as arms, and the script goes on; a
  loop holding a `return` or a `break` to an outer label leaves what
  follows it unknown. A cut loop whose run or remaining passes saw a
  write the evaluator does not follow (through a value not known, a
  call of a function not known, a statement it could not read, a
  PowerShell `function:` drive: `unfollowed`) ends the evaluation, as
  it would have without the cut. Never leave a half-built value behind
  a cut. A `finally` on an exception's way out runs as an arm whose
  values are thrown away (only a `catch` around it sees where it wrote),
  once for it and every `finally` nested in it.
- **The parser decides what is JavaScript.** The JavaScript finder reads
  any text that is not a binary (`JsEval.readsAsJs`: the share of tokens
  in statements it kept; text not tagged JavaScript must also hold what
  only JavaScript writes, `JsEval.jsOnly`, since Python's and
  PowerShell's assignments read as JavaScript too), and its size rules
  count code (`ScriptEval.codeSize`), not characters. Text the earlier
  token gate let in (string-building tokens, and the JavaScript tag or
  JavaScript's signs) runs whatever the parser says. Text that shows
  what only another language writes (`otherSigns` on the tokens: C# and
  Java declarations, `using A.B;`, `#include`, `::`, `:=`, a cast, a
  type after a name, `java.` / `System.IO.`) never runs, whatever its
  tag: C# and Java written with `var` read as JavaScript and mean
  something else in it. A statement it cannot read is dropped alone and
  counted with the construct where reading stopped.
- **A stop says so.** A candidate carries `stopped` (and, for
  JavaScript, `counts`: statements dropped and why, calls not followed
  by name, loops cut). One that is not worth a finding, and a skip for
  size, becomes an `analysisIncomplete` row (a `script-eval-incomplete`
  stub from the root scan, `_scriptEvalNote`) when the script shows what
  libraries do not (`ScriptEval.hides`, or member names glued from
  literal pieces); a library stays quiet. Arms not run for depth, and
  statements past the nesting limit, are counted (`armsSkipped`) and
  said the same way. An exception out of an evaluator's run that is not
  the budget's is a fault in it: the file says the evaluation failed,
  whatever the script looks like (`_scriptEvalFault`), for every
  evaluator. A loop cut short is noted only
  for a script that runs or fetches what it builds (`ScriptEval.sinks`)
  or hides its names: a WSH script that counts and prints is not.
  `node scripts/misc/script_eval_counts.js list.txt` prints the counts
  over a list of files, which is how what to model next is chosen.
- **The rewrite only replaces what one value explains.** An expression
  is written as a literal when it was evaluated, always to the same
  value, outside any loop; a bare variable and code that ran with
  different values (a decoder function's body) keep their text. Each
  Execute / eval with one code is replaced by that code, deobfuscated.
- **A finding needs news.** `_scriptEvalNovelty` reports only an
  indicator whose host is not in the source, or a keyword (a shell, a
  LOLBin, a COM object; the weak ones in pairs) that the script built
  and its text does not contain. An expression of literals and functions
  only is new against its own literals (`"pow" & "ershell"`); one that
  reads variables, against the whole source, so a URL glued from a
  constant host is not news. A string table read through code
  (`obj[_0x1a(0x3)]`, five or more) is kept at `info`.
- **Bounds are per file** (`PARSER_LIMITS.SCRIPT_EVAL_*`, mirrored into
  the encoded worker shim): one budget rides on the root scan's
  `_finderBudget`. Control-flow throws (`FAIL`, `ParseError`, `Thrown`)
  are plain objects: an `Error` would capture a stack trace on every
  unknown value.
- **A built-in pays for what it does and what it keeps.** The script is
  hostile and has read the code. A new built-in charges `b.work(n)` for
  every character or slot it reads or writes (not just its input: a
  `$'` replacement repeats the subject per match), checks a result's
  length against `maxString` *before* building it, and never spreads an
  array of the script's into a call (`f(...a)` fails past ~100 K items:
  loop instead). What it returns into a location is counted by the
  location: variables through `put` / `setCell`, array slots and
  properties through `store` / `setProp`, new arrays through `newArr`;
  a piece cut from a string goes through `ScriptEval.own` (the engine
  keeps a long piece as a view of the whole string), and text built a
  piece at a time (per match, per character, per run) through
  `ScriptEval.TextBuf` (`s += piece` keeps every piece as a node of its
  own until the string is read, and a string the script keeps may never
  be). A regular
  expression the script built runs only through `regexCall`, which
  checks `regexCost` first (and, for a pattern with several unbounded
  quantifiers, `regexWays`: every way the backtracking engine could take
  on that subject, counted under a cap, call by call). `script-eval.js` says what the memory
  estimate counts; `tests/unit/script-eval.test.js` and
  `tests/unit/ps-eval.test.js` (with `tests/helpers/hostile-scripts.js`)
  have the hostile cases (each a script that hung, ran out of memory or
  overflowed the stack before). `node scripts/misc/hostile_scripts.js
  --all` runs the PowerShell, cmd.exe and JavaScript ones a process
  each, under a memory cap, with their time and peak memory.
- **PowerShell's patterns are .NET's.** A pattern is translated
  (`Vm.translateRegex`) only where JavaScript reads it the same, and is
  refused otherwise; a `-split` / `-replace` / `[regex]::` walks its
  matches with `eachMatch` (an empty match moves one character on, as
  .NET's `Matches` does). A brace quantifier is run only in the forms
  V8 and .NET both read as the reader does (`{a}`, `{a,}`, `{a,b}`, a ≤
  b, at most seven digits each); any other brace that could be a
  quantifier refuses the pattern (`braceAt`, script-eval.js).
- **PowerShell is 5.1's where it differs from 7.** Where Windows
  PowerShell 5.1 and pwsh 7 give different values, the model gives
  5.1's, the version most droppers are written for: `String.Split('ab')`
  splits on each character, `[Text.Encoding]::Default` is the ANSI code
  page, `` `e `` is `e` and `` `u{…} `` a `u`. The values are checked
  against pwsh 7 only where the two agree; `ps_eval_fuzz.js` keeps away
  from the shapes where they do not.
- **A variable the script never sets is unknown; one it sets later is
  `$null` until then** (`$J = ($J + …)` on an RC4 loop's first pass),
  unless code the evaluator could not read ran first (an opaque
  statement, `Invoke-Expression` of an unknown string, dot-sourcing):
  then everything not yet set is unknown (`Vm.tainted`).

A document's macros (`findings.modules` with `hasMacros`) are scanned as
one more text by `App._decodeMacros` (`src/app/app-load.js`), in
`_loadFile` and in the contents scan; those findings carry `_source:
'macros'` (offsets into the macro text: the sidebar does not locate them
in the view, the reassembled script leaves them out, the report says
"Found in: the macros").

The measure for all of this, and for every other decoder, is
`node scripts/misc/deobf_depth.js` (`tests/deobf-depth/README.md`);
`tests/unit/deobf-depth.test.js` holds its floor. Before changing a
decoder's gate, also run it over benign scripts and documents and compare
with `main` (see "A file is read in its own language" below).

### Script finders and native binaries

The finders that read script syntax (CMD / PowerShell / Bash / Python /
PHP / AppleScript / JavaScript deobfuscation, comment and concatenation
obfuscation) are skipped when the host passes `formatTag` `pe`, `elf`
or `macho`: the text of a binary is a dump of unrelated strings where
those shapes line up by chance. Encoded and compressed blobs are still
found, and what they decode to is scanned with every finder. A
selection-driven decode (aggressive / bruteforce) runs everything.

### Decoded-payload YARA gate

After `runEncoded` returns, `src/decoded-yara-filter.js` runs a second
YARA pass over retained payloads. Purely additive — stamps `_yaraHits`,
never prunes. Rules opt in via `meta: applies_to` ⊇ `decoded-payload`
(synthetic format tag in `YaraEngine.FORMAT_PREDICATES`); use
`applies_to = "any, decoded-payload"` for universal-rules-that-also-fire.
Bypassed in bruteforce mode; failure demotes to no-op via
`_reportNonFatal('decoded-yara-gate', …, {silent: true})`.

### Reassembled-script pipeline

`src/encoded-reassembler.js` runs AFTER `decoded-yara-filter`. For each
top-level `EncodedContentDetector` finding it picks the deepest decoded
text (`_deobfuscatedText` > textual `decodedBytes` > outer), splices
the result into the source at the finding's byte range wrapped in
invisible U+2063 sentinels, and exposes
`findings.reconstructedScript = { text, spans, sourceMap, coverage,
collisions, techniques, reconstructedHash, severity, yaraHits?,
novelIocs?, analyzeStats?, truncated }`.

Then `EncodedReassembler.analyze()` runs the IOC regex sweep and a
`formatTag = "decoded-payload"` YARA scan over the sentinel-stripped
stitched body; novel IOCs (diffed against `findings.interestingStrings`
+ `externalRefs`) land on `findings.interestingStrings` tagged
`_fromReassembly: true` + `_reconstructedHash: <hash>`. YARA hits
attach to `reconstructedScript.yaraHits`.

The sidebar paints a single composite card at the top of the
Deobfuscation section (`_renderReassembledScriptCard` in
`app-sidebar.js`) — per-finding cards below retain provenance detail.
The "Analyse Deobfuscated Script" button opens the sentinel-
stripped body as a synthetic file with `opts._isReassemblyChild = true`,
which flips `this._isReassemblyChild` in `_loadFile` so the child load
does NOT recursively reassemble its own reassembled body.

Bounds: `PARSER_LIMITS.REASSEMBLY_{MAX_FINDINGS, MAX_OUTPUT_BYTES,
MIN_COVERAGE, MIN_FINDINGS_USED}` (64, 4 MiB, 5 %, 2). Sidebar skips
the card when `spans.length < 2`; analyze() never throws (every
upstream failure collapses to a typed `skipped` reason).

Exports: `_collectIocs` forwards `fromReassembly` + `reconstructedHash`
into the row shape; the STIX builder emits `x_loupe_source =
"reassembly"` + `x_loupe_reconstructed_hash` + `loupe-reassembly-
derived` label on the indicator SDO; the MISP builder prefixes
`[loupe-reassembly:<hash>]` onto the attribute comment. The report (and
so the Summary) has it as the `@stitched` node, sentinels stripped. The
contents scan builds and re-analyses it for each member as `_loadFile`
does (`_reassemblyBuild` / `_reassemblyAnalyze` in `app-load.js`).

Rules: `src/rules/reassembled-payloads.yar` ships four gated rules
(`Reassembled_IEX_Invocation`, `Reassembled_DownloadExec_Chain`,
`Reassembled_Reverse_Shell_Indicator`,
`Reassembled_Staged_PowerShell_Loader`) all with
`applies_to = "decoded-payload"`.

### Iframe sandbox helper

`src/sandbox-preview.js` is the single source of truth for the
sandboxed-iframe + overlay-drag-shield recipe used by `html-renderer`
and `svg-renderer`. `window.SandboxPreview.create({html, …})` returns
`{iframe, dragShield}` unmounted — append iframe first, drag shield
second, into the same `position: relative` container.

Pinned defaults (don't drift between renderers):

- `DEFAULT_INNER_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"`
- `iframe.sandbox = 'allow-same-origin'` (parent can call
  `iframe.contentWindow.scrollBy(…)`; inner content stays scriptless
  via the inner CSP).
- Drag-drop re-dispatches as `loupe-dragenter` / `loupe-dragleave` /
  `loupe-drop` CustomEvents on `window`.

`build.py` loads `sandbox-preview.js` before HTML/SVG renderers so
`window.SandboxPreview` exists at render time.

---

## Renderer Contract

Renderers are self-contained classes exposing
`static render(file, arrayBuffer, app)` that returns a DOM element or
a `RenderResult` object. The five rules below subsume every other
"your renderer must…" instruction; enforced by
`scripts/check_renderer_contract.py` (every non-helper file must
declare `class …Renderer` and a `render(` method;
`archive-tree.js` / `grid-viewer.js` / `ole-cfb-parser.js` /
`protobuf-reader.js` are allow-listed helpers).

**Per-dispatch size cap.** `RenderRoute.run` consults
`PARSER_LIMITS.MAX_FILE_BYTES_BY_DISPATCH[dispatchId]` (`_DEFAULT`
fallback) **before** invoking the handler. Over-cap files reroute to
`plaintext` (uncapped) with a single `IOC.INFO` row. Renderers
therefore do **not** size-gate inside `static render()`.

**The bytes say what a file is.** Samples usually arrive named by hash.
`RendererRegistry.detect()` decides the format (magic → extension → text
sniff) and stamps `app.currentResult.dispatchId`. Everything that runs
after it asks for that format and never re-derives one from the file
name:

- App code: `this._formatIs('zip', 'jar')` / `this._formatId()`.
- A renderer that handles two formats picks the variant from the
  content, the name only as a fallback (`ImageRenderer.kindOf`,
  `InfSctRenderer.kindOf`, `WsfRenderer.kindOf`).
- Labels and export tags: `FileFormat.label(name, formatId)` /
  `FileFormat.typeTag(...)`. `FileFormat.ext(name)` is `''` for a name
  without a dot, so a file called `csv` is not a CSV.
- A new format gets a `magic` or `textSniff` in the registry. A magic
  must be more than two ASCII letters: `MZ,Intensity` opens CSVs and
  `BMI` opens notes.

`tests/e2e-fixtures/corpus.spec.ts` loads every fixture under its own
name and under a hash, and fails if the format, verdict, indicator
count, report or Summary headings differ. The fixtures whose format has no
content signature are listed there and in
`tests/unit/format-by-content.test.js`; the list may only shrink.

### The five rules

1. **Return shape:** a bare `HTMLElement`, or
   `{docEl, findings?, rawText?, binary?, navTitle?, analyzer?}`.
   `RenderRoute.run` normalises both, wraps the dispatch in
   `ParserWatchdog.run({timeout: RENDERER_TIMEOUT_MS, name:
   dispatchId})`, runs `rawText` through `lfNormalize()` once, and
   stamps `app.currentResult = {docEl, findings, rawText, buffer,
   binary, yaraBuffer, navTitle, analyzer, dispatchId}` before the
   handler runs.

2. **`app.*` write contract:**

   | Field | When | Read by |
   |---|---|---|
   | `app.findings` | always | sidebar, report (and Summary), exporters |
   | `app.currentResult.yaraBuffer` | augmented surfaces (SVG / HTML inject decoded payload) | auto-YARA |
   | `app.currentResult.binary = {format, parsed}` | PE / ELF / Mach-O | verdict band, sidebar binary cards |
   | `container._rawText` | every text-backed renderer | click-to-focus |

   `app.currentResult.buffer` is filled by `RenderRoute.run` from the
   `ArrayBuffer` argument — renderers never write it.

3. **`container._rawText` must be `lfNormalize(...)`-wrapped** — build
   gate enforces; offsets misalign past the first CR otherwise.
4. **Never pre-stamp `findings.risk`** — see
   [Risk Tier Calibration](#risk-tier-calibration).
5. **IOC `type` is always an `IOC.*` constant via `pushIOC()`** —
   sibling rows (registrable domain, embedded IPs, punycode homoglyphs)
   come along for free. Build gate rejects bare `type: '<string>'`
   paired with `severity:` outside `src/constants.js`.

### Click-to-highlight hooks

Optional hooks a text-backed renderer can attach to its container:

| Hook | Purpose |
|---|---|
| `container._rawText: string` | LF-normalised source. Drives `_findIOCMatches` / `_highlightMatchesInline` and encoded-content line numbers. CSV/TSV writes the verbatim LF-normalised buffer (`\n` inside RFC-4180 multi-line cells included), so grid `rowOffsets` may span multiple physical newlines per logical row — expected, byte ranges align. |
| `container._showSourcePane()` | Invoked before highlighting on renderers with a Preview/Source toggle (HTML, SVG, URL). |
| `findings.augmentedBuffer: ArrayBuffer` | Optional. `app-load.js` hoists onto `app.currentResult.yaraBuffer` so auto-YARA scans the augmented surface while Copy / Save still serve the raw bytes. |
| `findings.augmentedText: { end, latin1 }` | Optional, with `augmentedBuffer` when the view's `_rawText` is decoded from the buffer's start: the text is the buffer's first `end` bytes (UTF-8, or one character per byte when `latin1`), the appended sections follow. Hoisted onto `app.currentResult.yaraText`; `YaraOffsets.lookup` reads it to place YARA matches in the text. |
| `findings._viewText: string` | Optional. The text the view shows when it is neither the file's own text nor an augmented buffer (a package's manifest). The contents scan has no view, so it scans this instead of `_rawText`. |
| `findings._innerFiles: InnerEntry[]` | Optional. The files this one holds, for [the contents scan](#the-contents-scan). |

A renderer that emits a `.plaintext-table` (one `<tr>` per line, a
`.plaintext-code` cell) gets character-level match highlighting,
line-background cycling, and 5-second auto-clear for free. Others
fall back to a best-effort TreeWalker highlight on the first match.

### Risk Tier Calibration

**The verdict.** `findings.risk` is the *renderer's* tier. The tier the
analyst sees is `findings.verdict`, computed by `Verdict.compute(findings)`
(`src/verdict.js`) from whatever evidence is on `findings` at that moment:

| Evidence | Lifts the tier to |
|---|---|
| `findings.risk` (the renderer, via `escalateRisk`) | that tier |
| a YARA hit (`externalRefs`, `IOC.YARA`) | the rule's severity |
| a decoded payload (`encodedContent`) | the finding's severity |
| a file inside (`inner.items`, from [the contents scan](#the-contents-scan)) | that file's own verdict |
| a part Loupe could not read (`findings.incomplete`, see below), or a file inside whose bytes would not come out or whose analysis failed | medium (an info entry changes no tier) |

The verdict is the highest of the five, plus `drivers`: the rows at or
above the tier, which the sidebar banner, the binary verdict band and
the Summary report quote. `App._updateVerdict()` recomputes it whenever
evidence changes and `_renderSidebar` calls it first, so code that adds
evidence after the renderer **pushes rows and re-renders; it never
calls `escalateRisk`**. Because the verdict is recomputed, removing
evidence (a YARA rescan without a rule) lowers it. Read the tier with
`Verdict.tierOf(findings)` or `Verdict.compute(findings).tier`, not
`findings.risk`.

**Every tier above `low` needs a row that says why**: a detection in
`externalRefs`, an indicator rated `medium` or above, the macro facts
(`hasMacros`, `autoExec`), or a reason passed as
`escalateRisk(f, tier, 'reason')`. `corpus.spec.ts` fails on a
fixture whose renderer tier has no such row;
`tests/e2e-fixtures/verdict-unexplained.json` lists known gaps (it is
empty) and may only shrink.

**Analysis incomplete.** A file whose analysis failed must never look
cleaner than one whose analysis succeeded. When an analyser recognised
its format and then lost a whole part of it (the structure will not
parse, a container or a stream will not open, a parser threw), call

```js
analysisIncomplete(findings, 'the VBA project could not be read', err.message, incompleteSeverity(dispatchId));
```

(`src/constants.js`) instead of returning what is left as if it were all.
`what` is Loupe's words for what was lost, `why` the error;
`incompleteSeverity(id)` is `'medium'` for a format that can carry active
content and `'info'` for one that cannot (images, tables, logs:
`INCOMPLETE_PASSIVE_FORMATS`). It records `{ what, why, severity }` on
`findings.incomplete` and pushes one `externalRefs` row ("Analysis
incomplete: …", `_incomplete: true`, category `incomplete` in the
report). `Verdict.compute` reads `findings.incomplete` (do not also call
`escalateRisk`): a medium entry is a driver at medium, and every entry is
on `verdict.incomplete`, so the headline says "Analysis incomplete"
rather than "No threats detected", the report marks the node
`analysis.status: 'incomplete'`, the Summary says what could not be read
instead of "nothing found", and a container's row says "not fully read".
A file that ends before its own structure says it does (a download cut
short) calls `fileCutShort(findings, label, have, need, severity, slack)`
(`src/constants.js`), which words it the same way for every format.
`RenderRoute` does it for a renderer that throws, times out or is past
its size cap; `OleCfbParser.noteDamage` for a compound file;
`src/zip-recover.js` reads damaged ZIPs before dispatch. A member the
contents scan could not read (`unreadable`, `error`) makes its container
medium; one in a form Loupe does not unpack (`unsupported`, `encrypted`)
or that ran out of time is noted. Use it where a whole analysis, container,
stream or section is lost, not for every caught exception.
`tests/unit/damage-invariant.test.js` holds every analyser to it: each
binary fixture cut short (30 %, 70 %, 97 %, one byte short) must keep its
verdict or say the analysis is incomplete, and three single-bit flips may
not turn a flagged fixture "low" without saying so. A new binary fixture
is in it automatically; a new format whose analyser swallows damage fails
it.

**The renderer's tier.**
`findings.risk ∈ {'low', 'medium', 'high', 'critical'}` — never
`'info'`, never a bespoke string. Tier is **evidence-based**, not
format-based: initialise `'low'`, then at the end of
`analyzeForSecurity()` derive from `externalRefs` severity counts:

```js
const highs   = f.externalRefs.filter(r => r.severity === 'high').length;
const hasCrit = f.externalRefs.some(r => r.severity === 'critical');
const hasMed  = f.externalRefs.some(r => r.severity === 'medium');
if      (hasCrit)    f.risk = 'critical';
else if (highs >= 2) f.risk = 'high';
else if (highs >= 1) f.risk = 'medium';
else if (hasMed)     f.risk = 'low';
```

Always write through `escalateRisk(f, tier)` — rank-monotonic, never
lowers, safe to repeat. Direct writes are rejected by the build gate.
Mirror every Detection into `externalRefs` as `IOC.PATTERN` first or
YARA-only findings are invisible to this calculation.

Tripwire renderers (HTML, SVG, …) call `calibrateRiskFromEvidence(f)`
from `src/renderer-helpers.js` at the end of `analyzeForSecurity()`.

The PGP renderer accumulates `findings.riskScore` per detection and
calls `finalizeScoreBasedRisk(findings)` — same module — which maps the
score to a tier (`riskLevelFromScore()`: ≥50 critical, ≥30 high, ≥10
medium) and then lifts it from `externalRefs` like the rule above.

**Evidence groups.** Renderers whose rows pile up on ordinary files —
native binaries, browser extensions, MSIX / App Installer, ClickOnce,
X.509 — count the same rule over distinct **evidence groups** instead
of raw rows, with `evidenceTier(rows)` (`src/renderer-helpers.js`). Each
row carries a `group`: the one independent fact it is evidence of.

| Evidence | Tier |
|---|---|
| any `critical` row | critical |
| `high` rows in ≥ 2 groups | high |
| `high` rows in 1 group | medium |
| `medium` rows in ≥ 2 groups | medium |
| anything else | low |

- Rows that are views of one fact share a group: three all-sites host
  patterns and an all-pages content script are one `access` fact; an
  HTTP codebase and the silent install that uses it are one `transport`
  fact; full trust and `broadFileSystemAccess` are one `reach` fact.
- A row with group `''` is shown but never counts: how a file was
  built or published (an unsigned XPI, MSIX or ClickOnce manifest, a
  certificate without SAN), not what it does.
- The tier is never above the most severe counted row, so the rows
  explain it without an extra reason. A `critical` row names a whole
  construct with no ordinary use (a web page able to reach a native
  binary through an extension; a full-trust ClickOnce app with an
  AppDomainManager override delivered from a throwaway host).
- Rate a row for what it proves on its own. What ordinary software in
  the format asks for (an ad blocker's `<all_urls>` and
  `webRequestBlocking`, a desktop MSIX's `runFullTrust`, a ClickOnce
  app's FullTrust) is at most one `high` row, so the file is at most
  medium until something unrelated is wrong too. YARA rules for those
  capabilities are `medium` or `low`, since a rule hit lifts the
  verdict to its severity directly.

Browser extensions, MSIX and ClickOnce tag each `_assess()` row with
its group; X.509 tags each detection. Native binaries (PE, ELF, Mach-O)
record one reason row per signal with `_bumpRisk(label, delta,
severity, category)` and `BinaryClass.tierFromEvidence(riskReasons)`
(`src/binary-class.js`) maps each category to its group before calling
`evidenceTier`:

- A group is the row's category, with `capability:<cat>` folded into
  `<cat>` and correlated categories merged: `section`, `segment`,
  `packer` and `entry-point` are all `packing`; `anti-debug` and
  `timing` are `evasion`. One UPX-packed file is one finding.
- **Hygiene categories never count**, at any severity: `mitigations`,
  `signing`, `dotnet`, `timestamp`, `stripped`, `static-link`,
  `library-hijack`, `entitlement`. They describe how a file was built,
  not what it does.
- `findings.riskScore` (the sum of deltas) only positions the
  verdict-band gauge inside the tier. It is not an input to the tier.
- Rate a signal for what it proves. An import that most software has
  (`VirtualAlloc`, `execve`, `socket`, `CryptEncrypt`) is `low`; `high`
  is for a construct with no ordinary use.

After changing a signal or the rule, measure it on benign software:

```bash
node scripts/misc/binary_verdict_corpus.js list.txt --show high
```

`list.txt` is one path per line (a Windows tool suite, a sample of
`/usr/bin` and its libraries, Homebrew bottles for Mach-O). It prints the tier distribution and the
reasons behind every non-low verdict. Benign software should be almost
never `critical` or `high`. `tests/unit/binary-verdict-fixtures.test.js`
pins the tiers of the fixtures in `examples/`.

For formats that need the browser to analyse (extensions, MSIX /
App Installer, ClickOnce, X.509, or anything else), open the corpus in
the test bundle instead:

```bash
python make.py test-build
node scripts/misc/verdict_corpus_browser.js list.txt --show high
```

It prints the renderer tier and the verdict (with YARA and decoded
payloads) per format, and the rows behind every verdict at or above
`--show`. Popular store extensions, signed Store / GitHub-release MSIX
packages, published ClickOnce manifests and `/etc/ssl/certs` make a
good benign set. `tests/unit/package-risk-tiers.test.js` and
`tests/unit/crypto-risk-tiers.test.js` pin the rules and fixtures.

**PDFs.** A PDF is rated by what its actions do and what triggers
them (`_actionGraph`, `_rateActions`, `PdfRenderer.classifyScript` in
`src/renderers/pdf-renderer.js`), not by the names it contains. Links,
form scripts, attachments, XFA, a view `/OpenAction`, JBIG2 / CCITT
pages and object streams are listed at `info` / `low`, and the `PDF_*`
rules for them are `info` / `low` too, since a rule hit sets the verdict
directly. A script is judged by its text, read back as code
(`PdfRenderer._jsScan`): the exploit-era calls and shapes are high
anywhere; reaching past the document is rated only when the script runs
without a click; and a script that runs without a click and is not
recognisably form code (it calls a name outside `JS_FORM_NAMES` and the
names the document's scripts define, or hides what it calls) is medium
at least. Add a name to `JS_FORM_NAMES` only for a call ordinary forms
make and that does nothing outside the document. A script, a target or
an object stream that cannot be read says why, and is rated when it
runs on open; a file larger than the reader's limits (`incomplete`) is
medium, because what lies past the limit is unknown. The
`PDF_*` rules that rate name a construct (a Launch of a program, a
GoToR to a remote host, a chain of three filters), not a word anywhere in
the file. Measure a change on pdf.js's test PDFs, which hold every odd
action type, and pin the malicious shapes in `tests/unit/pdf-risk.test.js`
(it builds them, encrypted ones included, and runs each with and without
pdf.js). `tests/fuzz/targets/binary/pdf-renderer.fuzz.js` drives the
reader without pdf.js.

**Installers and the files packages are made of.** An MSI is rated by
what its custom actions run (`_assessCustomAction` in
`src/renderers/msi-renderer.js`), not by having a CustomAction or Binary
table, services or no signature: those are shown at `info` / `low`. The
scripts, pages, images and DLLs inside browser extensions, npm packages
and Store packages are what library code looks like, and the contents
scan analyses them; a rule or a renderer row that fires on them needs the
construct's real shape (a WSH object that runs something, a command put
on the clipboard, a sink that is called rather than quoted), not a
lower severity. A file is read in its own language: a script tagged by
`RendererRegistry._sniffScriptKind` gets that language's deobfuscators
(and another's when it starts that interpreter); a filter list gets
none. Before changing one of these, run the Node build over real
installers, packages and their unpacked files and compare tiers with
`main` (`node dist/loupe-mcp.js analyse FILE`, or a script around
`LoupeAnalyser` for a list); a benign file that rises needs a reason.

**Java archives.** A JAR or class file is rated for what its code does,
not for the APIs it uses (`src/renderers/java-class.js` reads each class:
its method references, literal strings, strings built from arrays,
characters and literal pieces, constants passed to decoding methods;
`JavaBehaviour.assess` in `src/renderers/java-behaviour.js` rates). The unit
is a class with its nested classes (`a/B`, `a/B$1`): a rated construct needs
its pieces there (a socket, a program and both streams; a download, a write
and an exec; a URLClassLoader on a URL the class builds and a class run by
name; `defineClass` beside a cipher or Base64), or in units that call each
other: each unit is judged again with what it reaches in `REACH_DEPTH` (3)
calls, at most `REACH_UNITS` (24) units, not through a unit `HUB_IN` (8) or
more others call, and only where the pieces meet (`tog` / `chain` in
`judge`: one unit has both, one calls the other, or one method calls both).
An API shape split over units (`LOWER_ACROSS`) is one level lower unless an
executable's URL, a public address or a built URL is named. A call into a
library is matched by owner (`CALLS`), never inside the library's own
package (`_libRoot`). What one class calls on its own is listed in the
"Uses" row; Java agents, native libraries, scripts and nested JARs are
listed, and the contents scan rates each bundled file on its own. Classes
that were not read (limits, unreadable, read in part) rate medium. Add a
pattern only with the benign twin that differs from it, and pin both in
`tests/helpers/java-samples.js` or, for a way of hiding one,
`tests/helpers/java-evasions.js` (built by
`tests/helpers/java-class-builder.js`, checked in
`tests/unit/jar-behaviour.test.js`). The `Java_*` rules see each class as a
block of lines (`JarRenderer.yaraLines`): a rule that needs two things in
one class looks for them between `\x1e` separators. Measure a change on real
JARs from Maven Central, Fabric / Forge mods and agents with the Node build,
as for installers: one pass of `JavaClass.read` over a corpus can be cached
and `JavaBehaviour.assess` rerun on it in seconds.

**.NET assemblies.** A managed PE's metadata is read by
`src/renderers/dotnet-metadata.js` (a reader: tables, heaps, signatures,
IL tokens; no rating), what it is, does and carries is put together by
`dotnet-assembly.js` (with `dotnet-resources.js` for `.resources`,
Costura and single-file bundles), and `PeRenderer.analyzeForSecurity`
hands the results to the machinery that already rates: P/Invoke goes
through the import and capability rules as import-table entries, the
string literals are `findings._viewText` (the indicator sweep and the
decoders) and follow the bytes in the YARA input, and the files it
carries are `findings._innerFiles` for the contents scan. The metadata
facts themselves (APIs, obfuscation markers, odd metadata) are listed,
not rated. A change to the reader is checked against
System.Reflection.Metadata: `tests/unit/dotnet-metadata.test.js` holds
the example assemblies to `tests/fixtures/dotnet-reference.json`, and
`tests/README.md` says how to run the reference reader over a corpus.
The examples are built by `scripts/misc/generate_dotnet_examples.sh`;
hostile metadata for tests comes from `tests/helpers/dotnet-builder.js`.

**Python code and packed programs.** `src/renderers/python-marshal.js`
reads marshal data, code objects and the `.pyc` header (a reader: no
rating); `python-packed.js` finds what a PE, ELF or Mach-O carries
(PyInstaller's CArchive and PYZ, the `--key` decryption, py2exe's
`PYTHONSCRIPT`, Nuitka by name) and lists it for the contents scan;
`python-view.js` draws both. Each binary renderer calls
`PythonPacked.apply(findings, bytes, host)` at the end of
`analyzeForSecurity` (through `ExeContents.apply`, below), which puts the
model on `findings.pythonInfo` and the members on `findings._innerFiles`
(`source: 'python'`, so each card shows its own). Entry scripts and modules become `.pyc` members
(the header PyInstaller dropped is put back), so `PycRenderer` reads them
as it reads a dropped `.pyc`: strings to `_viewText`, the file's bytes to
YARA, facts on `findings.pycInfo`. The facts producers are `pythonPacked`
and `pyc` in `src/report-facts.js`. A change to the marshal reader is
checked against CPython: `tests/unit/python-marshal.test.js` holds every
code file in the Python examples to `tests/fixtures/python-reference.json`,
and `tests/README.md` says how to compare a corpus. The examples are built
by `scripts/misc/generate_python_examples.py`; hostile archives and marshal
data for tests come from `tests/helpers/python-builder.js`.

**What an executable carries.** `src/exe-contents.js` is the one hook
the PE, ELF and Mach-O analysers call, at the end of
`analyzeForSecurity`: `ExeContents.apply(findings, bytes, host)` with
`host = { format, pe | elf | macho, overlay: [start, end], regions?,
slices?, claims }` (`claims`: the entries and central directory of a ZIP
appended to the program, which `RenderRoute` passes in through the
dispatch context's `exeClaims`). It runs the readers of what a program
carries (the .NET program's files on a PE, `PythonPacked.apply`,
`AutoItScript.apply` on a PE), sets `source` on each member they list,
then lists what no reader claimed: resource leaves, the bytes past the
image, and the bytes inside it that no header, section, segment or table
covers (`source: 'resource'` / `'overlay'` / `'slice'`, after the
readers' members), and says what it did not list and why
(`findings.exeInfo.contents`; `exeInfo.wrappers` is for the wrapper
identification). The line it keeps: it lists resources that are files,
the bytes past the image (less what a reader read and the signature
Loupe's Authenticode reader read), and the bytes outside every region
the format's headers map (between and after sections or segments, after
the section table, a DOS stub over 1 KiB); a label that keeps bytes out
of the listing is earned by reading them; header fields count only as
far as a loader takes them (a data directory covers bytes only inside
the section or the header region it starts in; the header region ends
at the lower of `SizeOfHeaders` and the first section's raw data). Not
accounted byte by byte, by decision: the inside of a mapped section, the
inside of a container's own records (a ZIP's extra fields and entry
comments, what follows a compressed stream inside its declared size),
the inside of a signature that reads, and the inside of a listed piece
(a piece is analysed as one file from its first byte; a file that starts
later in it is not cut out); those bytes get what the whole file gets
(the rules over the raw bytes, the decoder pass). A fixed-size header or
table entry covers its standard size whatever a size field says
(`SizeOfOptionalHeader`, `e_ehsize`, `e_phentsize`, `e_shentsize`); a
Mach-O load command covers what its kind holds (its standard size), and
of a table or a name in it what Loupe's reader reads (a segment's first
256 section headers, a build version's first 10 tools, 256 bytes of a
name to its NUL for the kinds whose name the reader reads), never past
`sizeofcmds`.
A reader's claims (`readerClaims`) are the
bytes its structure accounts for (each member's data, its table, its
trailer or marker), never the region its header describes: a new reader
of a payload in the overlay or a resource adds those ranges, so its
bytes are not listed again as an opaque blob, and whatever lies between
them is listed. Anything cut out as "part of the program" is checked to
be what it is called (the first certificate entry, when Loupe's own
Authenticode reader read its certificates (`pe.certificates`), to its
SignedData's DER length; walked from its start, eight bytes whose
length fits and whose revision and type read are an entry's header, and
anywhere else both readings are listed, with no look at the content: the
rest of the table from there (at the first 4 such places where the walk
goes on, and where it ends) and what follows the eight bytes; a symbol table whose records read as records and the strings they
refer to, a Mach-O code signature as far as Loupe's code-signature
reader reads it: its SuperBlob header and index, each blob's header, a
code directory's fixed fields, the entitlements text, a CMS signature
the reader got certificates from). PyInstaller's claim is the PYZ it
read modules from (its header, its table, the modules it lists), not
another PYZ entry nor bytes no module takes. A claim from the
program's first byte (a copy of the file, which the scan skips) or past
the end is none. Every member is marked `carried`;
the contents scan passes that to the archive renderers
(`file._loupeCarried` → the renderer's `_carried`), which then leave out
the rules on member names. A ZIP appended to the program is not the
program's (any ZIP tool opens the file as that archive) unless a reader
read the program's own files out of it (py2exe: the modules its scripts
import, as compiled code of its Python; `RenderRoute._py2exeModulesIn`). A
piece outside the image or between its structures that is no recognised
format is the program's own data (`ownData` → `file._loupeOwnData` →
`currentResult.programData`): YARA rules whose `applies_to` holds
`!program-data` skip it, and a weak magic in it under 16 KiB picks no
analyser. Members never replace the list: the hook orders every
reader's files and its own by kind (`rankOf`: programs, scripts and
documents, and a reader's file whose kind is not known before it is
read; archives; other recognised formats; data), a reader's first among
equals, in its own order; a
reader says what its files are (`kind`: its type in its table) or where
a file stored as it is lies (`at`), and `ExeContents.place` puts the
archives ZIP readers read in the same way. Of the small pieces (under
16 KiB) of one kind the 64 largest are kept, and what is dropped above
data is said in the verdict's incomplete row. It cuts all
sources at `EXE_MAX_MEMBERS`, and charges its own entries to the archive
budget (a byte once). The view is
`src/renderers/exe-contents-view.js` (the **📦 Files inside** card); the
facts producer `exeContents` in `src/report-facts.js`. Hostile resource
trees and overlays are built by `tests/helpers/pe-builder.js`
(`tests/unit/exe-contents.test.js`; `scripts/misc/exe_hostile.js --filter
exe:` runs them at full size, `--node` through the contents scan).

**Compiled AutoIt scripts.** `src/renderers/autoit-script.js` reads what
Aut2Exe adds to its interpreter stub (the `SCRIPT` resource, the overlay,
or a whole `.a3x`): the header, the entries, the two keystreams, the
LZSS bit stream and the EA06 tokens (a reader: it rates only a script
holding what the compiler does not write); `autoit-view.js` draws its
cards (the PE view's and `A3xRenderer`'s).
`ExeContents.apply` calls `AutoItScript.apply(findings,
bytes, { format: 'pe', pe, overlayStart })` after the Python reader; it
puts the model on `findings.autoitInfo` and the scripts (`script.au3`,
`script-2.au3` …, source text, listed first) and the carried files on
`findings._innerFiles` (`source: 'autoit'`), with the values of the strings
the text shows as expressions (`strings.txt`) after the first script. It
accounts for every byte of each place a script can sit (the `SCRIPT`
resources, an interpreter's overlay, a whole `.a3x`): a stretch no list
read is searched without a header and, unexplained, said. It runs on the page's thread,
where no watchdog can stop it: every loop it adds needs a cap or a
budget of its own (`PARSER_LIMITS.AUTOIT_*`), and per-token work must not
depend on how much was already listed. The text it writes must have the
program's lines: a token that source cannot write is written by
`strText` / `marked`, never raw. The script is analysed as a file inside
the program, so the indicator sweep, the decoders and YARA read it there,
in the page, the contents scan and the Node build alike; neither view
sweeps it (`A3xRenderer`'s `_rawText` names the file, not the script).
The script members carry `scriptKind: 'au3'`: the contents scan puts it
on the file it analyses and the files-inside tree on the file it opens
(`file._loupeScriptKind`), and `RenderRoute` makes it the format tag of
text the bytes leave as `plaintext`. A container that knows its member's
language uses the same field; the kind must be one of `is_script`'s
tags. A tag that is added must never switch a rule off: `au3` is in
`is_plaintext`, so every rule that reads plain text reads it, and a rule
that misreads AutoIt syntax opts out with `!is_autoit` in its
`applies_to` (`yara-format-tags.test.js` lists them). The rules for
AutoIt text say `applies_to = "au3"`. The sniff never gives text the
`au3` tag by its looks. The facts
producer is `autoit` in `src/report-facts.js`. The examples are built by
`scripts/misc/generate_autoit_examples.py`, a writer independent of the
reader; hostile script data for tests comes from
`tests/helpers/autoit-builder.js`; `scripts/misc/autoit-reference/`
compares the reader with real programs and their published source
(`tests/README.md`).

### IOC Push Helpers & Checklist

Two helpers in `src/constants.js`:

- **`pushIOC(findings, {type, value, severity?, highlightText?, note?, bucket?})`**
  — canonical IOC row into `interestingStrings` (or `externalRefs`
  via `bucket: 'externalRefs'`). Pins wire shape; auto-emits sibling
  `IOC.DOMAIN` for URL pushes via `tldts`, plus `IOC.IP` for embedded
  literals and `IOC.PATTERN` for punycode/IDN homoglyphs. Pass
  `_noDomainSibling: true` if you've already emitted a manual domain.
- **`emitUrlSiblings(findings, url, bucket?)`** — the sibling-derivation
  half of `pushIOC`, factored out so host-side code paths that receive
  URL rows produced by the worker-bundled `extractInterestingStringsCore`
  (which runs tldts-free by design) can retroactively emit the same
  sibling set. Any new async path that merges worker-produced URL rows
  into `findings.interestingStrings` MUST call `App._backfillUrlSiblings`
  (or `emitUrlSiblings` directly) on the fresh rows — otherwise URL-only
  IOCs arrive without the expected `IOC.DOMAIN` / IP-literal / punycode
  / abuse-suffix siblings. The three existing call sites are all in
  `src/app/app-load.js` (sync shim, worker success, worker fallback).
- **`mirrorMetadataIOCs(findings, {metadataKey: IOC.TYPE, ...}, opts?)`**
  — the sidebar table is fed only from `externalRefs +
  interestingStrings`; values living only on `findings.metadata` never
  reach the pivot list. Mirror **pivot** fields (hashes, paths, GUIDs,
  MAC, emails, cert fingerprints); **not** attribution fluff
  (`CompanyName`, `FileDescription`, `ProductName`, `SubjectName`).
- **`dedupeHostPivots(findings)`** — collapses redundant `IOC.HOSTNAME`
  rows that duplicate an existing URL or DOMAIN pivot for the same host
  at equal-or-lower severity. Runs centrally at the end of
  `App._loadFile` (after every renderer + encoded-content merge has
  landed). `IOC.URL` and `IOC.DOMAIN` rows are never collapsed — they
  are complementary pivots (endpoint vs registrable-domain rollup).
  HOSTNAME rows whose severity EXCEEDS any covering URL/DOMAIN row
  survive. Structured-source HOSTNAMEs with no URL/DOMAIN overlap (cert
  Subject CN, EVTX machine name, LNK tracker, plist machine ID) always
  survive.
- **`hasUnresolvedSentinel(value)`** — gate for partially-resolved
  decoder cleartext. AppleScript / cmd / bash obfuscation decoders
  embed `⟨unresolved:NAME⟩`, `⟨VAR:~start,length⟩`, and `⟨…⟩`
  placeholders (U+27E8 / U+27E9 — mathematical angle brackets) for
  operands the resolver couldn't fill. These markers are load-bearing
  in the Deobfuscation viewer — they communicate "static prefix known,
  runtime tail unknown" to the analyst — but must never land in the
  IOC sidebar. A URL like `https://⟨unresolved:__iunw9unf⟩/` is not a
  real pivot: the unresolved span, by definition, isn't
  fetch-reachable. Drop the whole row (rather than stripping the
  sentinel) so the uncertainty signal is preserved where it belongs
  (on the Deobfuscation card). Canonical gate sites:
  `src/decoders/ioc-extract.js::_extractIOCsFromDecoded` (inside the
  `add()` helper),
  `src/app/app-load.js::_mergeEncodedFindingIocs` (final chokepoint
  before host-side buckets), and every decoder-local site that
  interpolates a resolved value into a `_patternIocs` / PATTERN-label
  string (see `src/decoders/cmd-obfuscation.js::_processCommandObfuscation`,
  `src/decoders/applescript-obfuscation.js` `dynamicFetchUrls` loop).

### HOSTNAME vs DOMAIN — IOC taxonomy

- **`IOC.DOMAIN`** — a registrable (public-suffix + 1) pivot.
  Auto-derived from every URL push via `emitUrlSiblings`. Also emitted
  directly by renderers whose bare-domain extractors scan for dotted
  identifiers and hand them to `pushBareDomain` for tldts-backed
  validation (osascript, plist). `pushBareDomain` replaced the earlier
  hardcoded TLD whitelist regex (`com|net|org|io|xyz|info|biz|ru|cn|tk|
  top|cc|pw`) that silently dropped `.pro`, `.lol`, `.app`, `.dev`,
  `.shop`, `.online`, country TLDs, and every other legitimate public
  suffix; tldts knows them all. The helper mirrors `emitUrlSiblings`'
  punycode + abuse-suffix PATTERN flagging so bare-domain pushes get
  the same sidebar signals as URL-derived ones. The canonical type for
  "this file references a domain worth pivoting on" — used by Summary,
  STIX, MISP, threat-intel enrichment.
- **`IOC.HOSTNAME`** — a host reference from structured metadata where
  the bare host is the primary artefact, NOT a URL pivot. Canonical
  emitters:
  - x509 Subject CN / SAN DNS entries (non-URL forms).
  - EVTX `System.Computer` / `UserData` machine-name fields.
  - LNK TrackerDataBlock `machineID`.
  - plist machine / host identity keys (non-URL).
  When unsure, prefer `IOC.DOMAIN` — `dedupeHostPivots` will collapse
  `IOC.HOSTNAME` rows whose values duplicate an existing URL/DOMAIN,
  so mis-typing defaults to "eventually corrected" rather than
  "silently duplicated in the IOC table."

### Encoded-content IOC merge

`App.prototype._mergeEncodedFindingIocs(ef, analysisText)` is the
single chokepoint for merging an `encoded-content` finding's `iocs[]`
array into the host-side `findings.externalRefs` /
`findings.interestingStrings` buckets:

- Routes detection types (`IOC.PATTERN`, `IOC.YARA`, `IOC.INFO`) to
  `externalRefs`; everything else (URL, DOMAIN, IP, EMAIL, FILE_PATH,
  …) to `interestingStrings`.
- Cross-bucket dedupe by `{type, url}` — a plaintext-extracted URL and
  a decoded-payload URL of the same value collapse into one row at the
  escalated severity.
- Monotonic severity escalation (`info < medium < high < critical` —
  never downgraded).
- Stamps a technique-scoped `note` (`Detected in <ef.technique>` or
  `Detected via <ef.chain>`) when the existing row had no prior note.
- Back-refs `_encodedFinding` / `_decodedFrom` stamped for normal
  findings (for cross-flash sidebar↔card linking); skipped for
  detection-only sentinels which have no card.

New encoded-content pipelines must call this helper rather than
hand-rolling a merge — bypassing it reintroduces the duplicate-URL /
dropped-severity / missing-sibling regressions that motivated its
extraction. See `src/app/app-load.js` for the canonical call site.

Push checklist:

1. `type` is always an `IOC.*` constant.
2. Severity defaults to `IOC_CANONICAL_SEVERITY[type]`; escalate up
   only.
3. Carry `_highlightText`; never raw offsets into synthetic buffers.
4. Cap large IOC lists with an `IOC.INFO` truncation marker whose
   `url:` field explains the reason and the cap.
5. Mirror every `Detection` into `externalRefs` as `IOC.PATTERN` —
   without this a detection shows in the banner but is invisible to
   Summary / Share / STIX / MISP:
   ```js
   findings.externalRefs = findings.detections.map(d => ({
     type: IOC.PATTERN,
     url: `${d.name} — ${d.description}`,
     severity: d.severity
   }));
   ```
6. Every IOC must be click-to-focus navigable —
   `container._rawText`, `_showSourcePane()`, or a custom handler.
7. Generic text extraction is capped per-type
   (`_extractInterestingStrings`, `PER_TYPE_CAP = 400`); drops surface
   via `findings._iocTruncation`. Renderer-seeded IOCs are exempt —
   renderers own their own caps via item 4.

### Native-binary capability rolls and the `binaryClass` gate

PE / ELF / Mach-O drive most false positives because Win32/POSIX APIs
recur in benign tooling (media SDKs, system utilities, compilers). The
noise-reduction contract:

1. **Route capability rolls through `Capabilities.detect()`.** Don't
   push bare `IOC.PATTERN` rows for "imports `WriteProcessMemory`" —
   wire the API into a rule in `src/capabilities.js`. A rule is a list
   of `need` clauses that must all hold, one clause per step of the
   technique, with interchangeable APIs / strings inside a clause; an
   optional `absent` clause vetoes it. Set `platform` so a Windows rule
   never runs on an ELF, and `category` so the rule lands in the right
   evidence group. A rule that can only name one common API is
   `medium` at most.
2. **Compute `findings.binaryClass` once** via `BinaryClass.classify(…)`
   after the trust tier is known; mirror to
   `findings.metadata['Binary Class']`.
3. **Weight every cluster bump:**
   ```js
   const _weight  = (sev, cat) => BinaryClass.weightFor(binaryClass, sev, cat);
   const _surface = (cat)      => BinaryClass.shouldSurfaceLowSeverity(binaryClass, cat);
   ```
   `_surface(cat)` returns `false` for ubiquitous-API noise on
   signed-trusted system / media / compiler binaries.
4. **Critical clusters keep full weight regardless of trust** —
   `weightFor` returns `1` for `critical`/`high` and `≥ 0.75` for the
   BAD set (`injection`, `cred-theft`, `ransomware`, `hooking`,
   `persistence`). A stolen-but-trusted cert must never suppress an
   injection capability.
5. **Suppressed capabilities go to `metadata['Suppressed
   Capability']`** — never drop silently.
6. **YARA detections are NEVER demoted** — the gate only consults
   renderer-emitted clusters and `Capabilities.detect` results.

### Nicelist tagging — read tags, don't recompute

`annotateNicelist(findings)` (`src/nicelist-annotate.js`) is the sole
stamper of `_nicelisted` / `_nicelistSource` on
`externalRefs` / `interestingStrings`, called once at the end of
`_loadFile` so every consumer (sidebar, Summary, STIX, MISP, CSV) sees
the same view. Renderers must **not** read or set these flags; to
suppress a benign hostname, add an entry to `src/nicelist.js`. Export
consumers re-call `annotateNicelist` defensively (guarded on
`typeof r._nicelisted === 'undefined'`) so synthetic findings still
get tagged.

### RowStore container contract

Every tabular renderer (csv, tsv, evtx, sqlite, xlsx, json, timeline)
hands `GridViewer` a `RowStore` (`src/row-store.js`); the `string[][]`
payload is retired — `GridViewer` throws if `opts.store` is missing or
fails the `getCell` shape check.

| Factory | Use when |
|---|---|
| `RowStore.fromStringMatrix(columns, rows)` | Full matrix in memory (sqlite, evtx, xlsx, json, small CSV). |
| `RowStore.fromChunks(columns, chunks)` | Worker hand-off pre-packed via `packRowChunk`. |
| `RowStore.empty(columns)` | Placeholder so the grid mounts immediately; `setRows` swaps in the real store. |

Incremental construction: `RowStoreBuilder` — `addRow` / `addChunk`
then `finalize()` (single-shot).

- **Hot-path:** `getCell(r, c)` is allocation-free — use it in inner
  loops. `getRow(r)` allocates — exports + `TimelineRowView` only.
- **Heap budget:** CSV/TSV ingress consults
  `RENDER_LIMITS.ROWSTORE_HEAP_BUDGET_FRACTION` (0.6 × Chromium
  `performance.memory`) before kicking off the worker parse; silent
  no-op on Firefox/Safari.
- **Live column mutation:** `viewer._updateColumns(newColumns)` swaps
  `this.columns` in place — supports tail-append / tail-truncate
  only (must share prefix with the existing array). Canonical caller:
  Timeline's `_rebuildExtractedStateAndRender`. Use this instead of
  destroy/rebuild (which the user sees as a one-frame flash).

### Renderer registry

The authoritative list of every wired renderer is
`src/renderer-registry.js` (probe → renderer-class map). Don't duplicate
it here — it goes stale immediately. `7z` / `rar` / `dmg` members are
listed, not unpacked: `src/codecs/` has LZMA, LZMA2, bzip2 (and NSIS's
bzip2) and the 7z / xz filters (7z encoded headers use them), and no
LZSS, PPMd or APFS reader.

### Synthetic file roots (`FolderFile`)

`src/folder-file.js` is the only sanctioned exception to "every load is
a real on-disk byte stream". A `FolderFile` quacks like a `File`
(`{ name, size, type, lastModified, arrayBuffer(), text() }`) but its
buffer is zero bytes — the payload is the `_loupeFolderEntries` flat
list of leaf metadata + back-refs to real `File` objects.

When to add another synthetic root:

  * The user-visible thing being analysed is **structurally a
    container** (folder, multi-file drop, hypothetical
    multi-paste-into-one-view), and
  * Per-leaf analysis already works through the `open-inner-file`
    drill-down protocol (`_wireInnerFileListener`).

Rules every synthetic root must follow:

  1. Carry a marker field the registry's magic predicate keys on
     (e.g. `_loupeFolderEntries`). Predicate sits at the **top** of
     `RendererRegistry.ENTRIES` so it short-circuits before any byte-
     based detection.
  2. Add a `MAX_FILE_BYTES_BY_DISPATCH[id] = Number.POSITIVE_INFINITY`
     row in `src/constants.js`. The byte cap is meaningless when the
     bytes are virtual; the cap that matters is the per-shape entry
     count (e.g. `PARSER_LIMITS.MAX_FOLDER_ENTRIES`).
  3. Set `isFolderRoot`-style flag in `app-load.js` to skip the
     IOC mass-extract, encoded-content scan, and auto-YARA. Those
     three operate on the rendered text and produce nothing but
     noise on a synthesised root.
  4. The synthetic-root renderer's `analyzeForSecurity` runs **only
     metadata** heuristics (filenames, entry counts, truncation
     status) and lists the leaves on `findings._innerFiles`. Their
     bytes are analysed by [the contents scan](#the-contents-scan),
     and in full when the analyst opens a leaf.
  5. The renderer dispatch handler MUST call
     `this._wireInnerFileListener(docEl, file.name)` so leaves
     bubble through `open-inner-file` into `App.openInnerFile`.
  6. `_restoreNavFrame` resets `_archiveBudget` when the restored
     frame is a synthetic root (`currentResult.dispatchId === '<id>'`).
     Synthetic roots model independent siblings, not nested archive
     descendants — without a reset on Back, opening five samples in
     sequence would bleed budget across them.
  7. **Paths in the entry list are root-relative.** The synthetic root
     IS the dropped container — the renderer header carries its name.
     Entries MUST NOT include the root name as a leading segment, or
     the tree paints a redundant subfolder under the header (e.g.
     `📁 forensics → forensics → file.txt`). Strip leading-root
     segments at the ingress site (see `_ingestFolderFromRelativePaths`
     in `app-core.js`) or use the `{ entry, asRoot: true }` shape
     `FolderFile.fromEntries` accepts for "this directory IS the root,
     walk its children with empty prefix".
  8. **Auto-expand on first paint.** Synthetic roots pass
     `ArchiveTree.render({ expandAll: true })` so the analyst sees the
     entire structure immediately. Real archive renderers use
     `expandAll: 'auto'` instead, which expands iff
     `entries.length <= ArchiveTree.AUTO_EXPAND_MAX_ENTRIES` (256) —
     bounds first-paint cost on huge ZIPs while keeping the small-
     archive UX consistent with folder ingest.

---

## Footguns & Tripwires

If you skip this section your change will probably still build, then
subtly misbehave.

### Build artefacts & source of truth

- **`docs/index.html` is generated and gitignored.** Rebuild with
  `python make.py build` (or the chained default) after `src/`
  changes; CI publishes the canonical bytes.
- **JS load order in `scripts/build.py` is load-bearing.** Three
  groups: `EARLY_JS_FILES` (capture-phase drag/drop/paste glue —
  first), `APP_JS_FILES` (constants → helpers → renderers → `App` +
  prototype mixins → `new App().init()` at the very end), and heavy
  renderer-only vendors emitted **after** the App `<script>` so vendor
  compile doesn't block `App._setupDrop()`.
- **`Object.assign(App.prototype, …)` ordering rules** (later
  overrides earlier): `app-core.js` first;
  `app-sidebar-focus.js` after `app-sidebar.js`; `app-settings.js`
  after `app-ui.js`.
- **Timeline route (`src/app/timeline/`) is analysis-bypass** — owns
  the opened view of CSV / TSV / EVTX / SQLite / logs, but pushes no
  IOCs, mutates no `app.findings`, runs no `EncodedContentDetector`.
  EVTX is the sole exception via `EvtxDetector.analyzeForSecurity`. It is
  a choice of view, not of analysis: the contents scan and the Node build
  analyse the same bytes through the registry (`csv`, `json`, `evtx`,
  `pcap`, `sqlite`, `plaintext`). A Timeline name on text that is plainly
  something else (`TextShape.notRows`, `src/text-shape.js`) opens in the
  analyser instead, as binary content does.
- **`EncodedContentDetector` is split** — class root in
  `src/encoded-content-detector.js`, helper modules under
  `src/decoders/` attached via prototype mixin. Canonical load order
  in `_DETECTOR_FILES` (`scripts/build.py`) is splatted into both the
  main bundle and the encoded worker so they cannot drift.

### Regex Safety

ReDoS is in scope for any pattern compiled against user input
(Timeline DSL, Timeline regex-extract, YARA rule editor, archive-tree
search) or attacker-controlled file content. `safeRegex(...)` /
`safeExec` / `safeTest` / `safeMatchAll` (in `src/constants.js`)
reject 2 KB+ patterns and the duplicate-adjacent-quantified-group
shape, warn on nested unbounded quantifiers, and provide a wall-clock
budget. Every other `new RegExp(...)` callsite must carry
`/* safeRegex: builtin */` within 3 lines above; enforced by
`scripts/check_regex_safety.py`.

User-regex compile sites (must route through `safeRegex`):

| Site | Budget | Failure mode |
|------|--------|--------------|
| Timeline regex-extract preview | 50 ms `safeExec` × 200-row sample | "Pattern timed out" status |
| Timeline regex-extract commit | 1 K-row dry run | Toast + refuse to commit |
| Timeline DSL filter compile | `safeRegex` shape rejection | Toast on filter apply |
| Timeline drawer highlighter | `safeRegex` compile | Silent disable for that drawer |
| YARA editor rule import | 2 KB pattern length cap | Validation error |

### Regular expressions on file text

A JavaScript regular expression cannot be interrupted once it runs: the
finder budget, the worker deadline and the render watchdog act only
between two calls. So every pattern Loupe's own code runs over a file's
text must take (near-)linear time on long runs of what it accepts, and a
bounded amount of V8's backtracking stack. The shapes that do not:

| Shape | On | Linear equivalent |
|---|---|---|
| Two runs that accept the same character with something optional between: `\s*\(?\s*`, `\s+.*`, `[^,)]{1,80}\s*,` | a word then a megabyte of spaces | Make the parts unambiguous: `\s*(?:\(\s*)?`; a lazy capture that ends on a non-space: `\s*(\S(?:[\s\S]*?\S)?)\s*` |
| A run tried from every start: `\s+$`, `[.,;]+$`, `\s*,\s*` (in `split`), `^\s*X` with the `m` flag | a line of blanks, a megabyte of blank lines | Enter the run at its start: `(?<!\s)\s+$`; `^[^\S\r\n\u2028\u2029]*X` (for `test`, or where the match start is not used); `split(',')` and trim |
| An opener scanned to its closer: `<[^>]*>`, `/\*[\s\S]*?\*\/`, `X.*Y` | a megabyte of `<`, of `x` | Search only up to the last closer (`lastCloseTagEnd` in `renderer-helpers.js`, or `slice(0, lastIndexOf(c) + 1)`); exclude the opener from the run; a test reads the first `X` of a line: `X(?<!X[^\n]*?X).*Y` |
| `(?:\\.|(?!\1).)` repeated | a run of backslashes | `(?:\\.|(?!\1)[^\\\n]|\\(?=\1))` |
| A repeated group (`(?:\s*,\s*\d+){9,}`), `X{n,}` with n > 1 followed by more | a list of millions of items | A run of the characters, checked after (`_charCodeList`); bound the repetition |

Check a rewrite against the original on random strings built from the
pattern (`require('./tests/helpers/regex-equiv.js').check(old, new,
flags)`: same matches, same groups), and keep
what it matches: a rewrite that changes matches needs a reason in its
commit.

`tests/unit/regex-linear.test.js` holds this. It lists every regex in
`src/` (`tests/helpers/regex-inventory.js`: the literals, read with the
build's tokenizer; `new RegExp` of constant strings; the decoders'
run-time `new RegExp`, captured while they scan hostile text) and the
regex strings of the bundled YARA rules, and attacks each with inputs
derived from the pattern (`tests/helpers/regex-attack.js`): for every
quantifier, runs of what it accepts after the shortest text that leads
the pattern to it, with and without a character that makes the match
fail at the end, and repeated. It fails on time that grows faster than
the size (time at n against n/2, so a slow machine does not fail it),
on a linear cost over 1000 times a yardstick pattern timed on the same
machine, and on a `RangeError` from the backtracking stack on 4.5 M
characters. `tests/unit/hostile-runs.test.js` holds the decoder pass as a
whole to linear growth on runs, pairs, lines and each language's
prefixes; `node scripts/misc/hostile_runs.js` runs the same at a
megabyte (`--node` through the Node build).

A flagged regex is fixed, or listed in the test's `EXEMPT` under the
reason it may stay: the text it sees is bounded (`maxLen`, checked: the
regex must be fast at that length), not the file's (rule source, a
number, a label from Loupe's tables, the analyst's own pattern), or the
call site gives every opener a closer. A `new RegExp(...)` built at run
time goes in the test's `DYNAMIC` table: captured, written out as
samples, or exempt with its reason. Keep both lists short.

### Renderer conventions

- **Wide renderer roots must opt in.** `#viewer` is a flex column with
  `align-items: center`, which shrink-wraps unconstrained children.
  Declare `align-self: stretch; width: 100%; min-width: 0` (+
  `table-layout: fixed` for tables).
- **Soft-wrap pathologically long lines.** A 2 MB `<td>` tanks
  layout / paint / click-to-focus. See `PlainTextRenderer.RICH_MAX_LINE_LEN`
  / `SOFT_WRAP_CHUNK`.
- **Two limit constants, two jobs:** `PARSER_LIMITS` is the *safety*
  envelope (`MAX_DEPTH`, `MAX_UNCOMPRESSED`, `MAX_RATIO`,
  `MAX_ENTRIES`, `RENDERER_TIMEOUT_MS`, `SYNC_YARA_FALLBACK_MAX_BYTES`)
  — raising weakens defences. `RENDER_LIMITS` caps **parsed data** the
  UI renders (`MAX_TEXT_LINES`, `MAX_CSV_ROWS`, `MAX_TIMELINE_ROWS`,
  `MAX_EVTX_EVENTS`) — raising affects only completeness / memory.
- **EVTX column names** live in `EVTX_COLUMNS` / `EVTX_COLUMN_ORDER`.
  Use constants, not bare `'Event ID'` strings.
- **`_reportNonFatal(where, err, opts?)`** (`src/app/app-core.js`)
  replaces silent `catch {}`. Emits a `[loupe] <where>: <message>`
  breadcrumb; unless `silent: true`, pushes an `IOC.INFO` row and
  coalesces a sidebar refresh. Build gate enforces in `app-load.js` /
  `app-yara.js`; escape-hatch comment `// loupe-allow:silent-catch`
  (unused in tree).

### Determinism (`scripts/build.py` and anything it calls)

No `datetime.now()` (one gated `SOURCE_DATE_EPOCH` fallback aside);
no file-system iteration order (use explicit `JS_FILES` / `CSS_FILES`
/ `YARA_FILES`); no random IDs / UUIDs / nonces (derive from input
SHA-256); no machine-local paths in output; no dict/set ordering that
relies on hash randomisation (sort first).

---

## Persistence Keys

Every user preference lives in `localStorage` under the `loupe_`
prefix — easy to grep, easy to clear with one filter, auditable
against this table.

All values are strings (JSON-encoded where the shape says so).
"Written by" lists the named accessor; read sites validate against
the documented values.

| Key | Written by | Values / shape |
|---|---|---|
| `loupe_theme` | `_setTheme` (`app-ui.js`) | `light` / `dark` / `midnight` / `solarized` / `mocha` / `latte`. FOUC bootstrap applies before first paint; missing/invalid falls back to OS `prefers-color-scheme` then `dark`. |
| `loupe_summary_target` | `_setSummaryTarget` (`app-settings.js`) | `default` / `large` / `unlimited`: the Summary's character budget (`64 000` / `200 000` / `Infinity`), also the Timeline Summarize's. |
| `loupe_uploaded_yara` | `setUploadedYara` (`app-yara.js`) | Raw concatenated `.yar` text. Merged with the default ruleset at scan time. |
| `loupe_ioc_hide_nicelisted` | `_setHideNicelisted` (`app-sidebar.js`) | `"0"` (show, dimmed — default) or `"1"` (hide). |
| `loupe_summary_include_nicelisted` | Summary (`App._buildAnalysisText`, `src/report-markdown.js`) | `"group"` (listed apart, per nicelist — default), `"omit"` (left out), or `"inline"` (with the other indicators, marked "nicelisted"). |
| `loupe_nicelist_builtin_enabled` | `setBuiltinEnabled` (`nicelist-user.js`) | `"1"` (on — default) / `"0"` (off). |
| `loupe_nicelists_user` | `save` (`nicelist-user.js`) | `{version:1, lists:[{id,name,enabled,createdAt,updatedAt,entries}]}`. Capped at 64 lists × 10 000 entries × 1 MB. |
| `loupe_plaintext_format` | `PlainTextRenderer._writeFormatPref` | `"on"` / `"off"` (default). Gated by the shared rich-render gate (`RICH_MAX_BYTES` 1 MB / `RICH_MAX_LINES` 20 000 / `RICH_MAX_LINE_LEN` 10 000 chars) AND a detected `LANG_MAP` / MIME language — no button is shown on unknown-language files or on builds without `CodeFormatter`. Visual-only: `_rawText` (sidebar click-to-focus, IOC offsets, YARA scan buffer) always tracks the unformatted source. |
| `loupe_plaintext_wrap` | `PlainTextRenderer._writeWrapPref` | `"on"` (default) / `"off"`. Hidden — and wrap forced off — by the shared rich-render gate (`RICH_MAX_BYTES` 1 MB / `RICH_MAX_LINES` 20 000 / `RICH_MAX_LINE_LEN` 10 000 chars), which gates format too. Syntax highlighting runs whenever the gate passes — no user toggle. |
| `loupe_grid_drawer_w` | `_saveDrawerWidth` (`grid-viewer.js`) | Row-details drawer width in px. Default 420; min 280; max dynamic. |
| `loupe_grid_colW_<gridKey>` | `_saveUserColumnWidth` | `{"<colIdx>": pxWidth, …}`. Per-renderer manual overrides; Timeline uses a per-file `tl-grid-inner_<fileKey>` grid key. Double-clicking a resize handle or using the header-menu reset deletes entries to restore auto-size. |
| `loupe_timeline_grid_h` | `.tl-splitter` drag | Virtual-grid pane height in px (clamped on read). |
| `loupe_timeline_chart_h` | `.tl-chart-resize` drag | Histogram pane height in px. Default 220; clamp 120 – 600. |
| `loupe_timeline_bucket` | toolbar bucket picker | `1m` / `5m` / `1h` / `1d` / …. |
| `loupe_timeline_sections` | section chevrons | `{chart, grid, columns, pivot, …}` — `true` = collapsed. |
| `loupe_timeline_card_widths` | edge resize on `.tl-col-card` / `.tl-entity-group` | `{"<fileKey>": {"<key>": {span: N}, …}}`. fileKey = `name\|size\|lastModified`. |
| `loupe_timeline_card_order` | drag card headers | `{"<fileKey>": ["colName", …]}`. |
| `loupe_timeline_grid_col_order` | drag a Timeline grid header | `{"<fileKey>": ["colName", …]}`. Stored by NAME so extracted columns survive reload at different real index. Applied via `_applyGridColOrder` on mount + after `_updateColumns`. |
| `loupe_timeline_hidden_cols` | Ctrl+Click a column / right-click header → Hide | `{"<fileKey>": ["colName", …]}`. Stored by NAME (like `grid_col_order`). Replayed on mount via `_seedHiddenColumns` → `GridViewer.setInitialHiddenColumns`; re-saved by the `onHiddenColumnsChange` hook on every hide/unhide. A present-but-empty entry means "deliberately nothing hidden" — used to suppress the single-source (n=1) canonical-column default-hide after the analyst unhides one. |
| `loupe_timeline_pinned_cols` | 📌 pin | `{"<fileKey>": [...]}` — pinned cards sort top-left. |
| `loupe_timeline_entity_pinned` | 📌 on Entities | `{"<fileKey>": ["entity:<IOC_TYPE>", …]}`. |
| `loupe_timeline_entity_order` | drag-reorder Entities | `{"<fileKey>": ["entity:<IOC_TYPE>", …]}`. |
| `loupe_timeline_detections_group` | "Group by ATT&CK tactic" | `"1"` / `"0"`. |
| `loupe_timeline_regex_extracts` | ƒx Extract dialog | `{"<fileKey>": [{name, col, pattern, flags, group, kind}, …]}`. JSON-path extractions are NOT persisted. |
| `loupe_timeline_pivot` | Pivot selectors | `{rows, cols, aggOp: "count"\|"distinct"\|"sum", aggCol}`. |
| `loupe_timeline_query` | DSL editor | Last-used query string. |
| `loupe_timeline_query_history` | ⌄ history button | Recent non-empty queries, capped ~20. |
| `loupe_timeline_sus_marks` | right-click → 🚩 | Persisted by column NAME (not index). Tints rows red; does NOT filter. |
| `loupe_timeline_autoextract_toast_shown` | post-apply auto-extract toast | `{"<fileKey>": true}` — gates ONLY the toast; the extraction re-runs deterministically on every open. Auto-extracted columns are EPHEMERAL (only Regex-tab extracts persist via `loupe_timeline_regex_extracts`). |
| `loupe_timeline_geoip_done` | GeoIP/ASN enrichment | `{"<fileKey>": true}` — keeps deleted geo/asn columns deleted on reopen and skips IP-detect for IP-less files. |
| `loupe_hosted_dismissed` | `_checkHostedMode` | `"1"` when the hosted-mode privacy bar is dismissed. |
| `loupe_dev_breadcrumbs` | `_toggleDevBreadcrumbs` | `"1"` mounts dev-breadcrumb ribbon. Toggle from devtools — no Settings UI. |
| `loupe_deobf_selection_enabled` | `_setSelectionDecodeEnabled` | `"1"` (default) / `"0"`. Floating "🔍 Decode selection" chip. |

**Timeline Reset** wipes every `loupe_timeline_*` key plus
`loupe_grid_drawer_w` and every `loupe_grid_colW_tl-grid-inner_*`
override. New `loupe_timeline_*` keys are covered by the prefix sweep
automatically.

**Adding a key:** use the `loupe_<feature>` prefix; read/write through
a named accessor in the owning `app-*.js`; validate on read with a
hard-coded default fallback; add a row to this table in the same PR.

### IndexedDB Stores

Use IndexedDB **only** for binary blobs too large for `localStorage`'s
~5 MB quota. Each store is fronted by an accessor module under
`src/<feature>/` so `open()` boilerplate lives in one place.

| Database | Keys | Accessor | What it holds |
|---|---|---|---|
| `loupe-geoip` (v2) | `mmdb-geo` / `mmdb-asn` + `*-meta` | `src/geoip/geoip-store.js` | Two user-uploaded MMDB slots: `geo` (Country/City/Region) and `asn` (AS/Organisation). v1→v2 migration moves the legacy `mmdb` key into the geo slot. |

**Adding a store:** `src/<feature>/<feature>-store.js` exposing
Promise-returning `load()` / `save()` / `clear()`; one DB + one object
store per feature; bump `version` + provide `onupgradeneeded` for
schema changes; degrade gracefully when IndexedDB is unavailable
(`load` returns `null`); add a row above and a `SECURITY.md` §
"Persisted user data" paragraph.

---

## Adding things

Quick recipes. Always run `python make.py` after; stage only `src/`
edits.

### File-format renderer

1. `src/renderers/foo-renderer.js` exposing
   `static render(file, arrayBuffer, app)`.
2. Register in `src/renderer-registry.js` (+ route in
   `src/app/app-load.js` if extension-driven).
3. Add to `JS_FILES` in `scripts/build.py` (after `renderer-registry.js`,
   before `app-core.js`).
4. Viewer styles → `src/styles/viewers.css`.
5. **Docs:** formats row in `FEATURES.md`; a new kind of file or a
   headline capability also gets a phrase or one sentence in `README.md`,
   which stays a front page (the `doc-size` gate): the detail lives in
   `FEATURES.md`.

### YARA rule

1. Append to the appropriate `src/rules/*.yar` (no `//` comments — the
   linter rejects them; explanations belong in `meta:`).
2. `meta:` keys are a strict whitelist in this order:
   `description` (required) · `severity`
   (`info|low|medium|high|critical`) · `category` · `mitre` ·
   `applies_to`. Other keys are rejected. `python scripts/lint_yara.py
   --fix` normalises order, strips comments, trims whitespace.
3. **Severity is the verdict.** Auto-YARA lifts the file's risk to the
   highest severity that fired, so a rule's severity is the tier that
   rule justifies on its own: `critical` for a named family or a
   construct with no benign use, `high` for a construct that is rare in
   ordinary files, `medium` for something worth a look, `low` / `info`
   for context.
4. **Rules for PE / ELF / Mach-O** scope themselves with a magic check
   or `applies_to = "macho"`, and name a whole construct. An executable
   is megabytes of unrelated strings: any three common words are in
   there, `MPRESS` is inside `COMPRESS`, and a four-byte magic is an
   operand somewhere in the code. An API name that the renderer
   already reads from the import table belongs in
   `src/capabilities.js`, not in a second string rule.
5. **Measure it** on benign files before it ships:

   ```bash
   node scripts/misc/yara_corpus.js list.txt            # every rule at medium+
   node scripts/misc/yara_corpus.js list.txt --rule PE_Embedded_PE
   ```

   `list.txt` is one path per line. Add the benign shape that fired and
   the true positive to `tests/unit/yara-rules-precision.test.js`.
   A regex string runs over every file's text: it must not retry a long
   run (`tests/unit/regex-linear.test.js` attacks it; see [§ Regular
   expressions on file text](#regular-expressions-on-file-text)).
6. **Docs:** add a row to `FEATURES.md`'s security-analysis table only
   if the rule flags a **new class** of threat.

### Scratchpad operation

1. Add an entry to `OPS` in `src/scratch-ops.js`: `{ id, label, group,
   input: 'text' | 'bytes' | 'value', params: [...], run(input, params,
   ctx), help?, summary? }`. `params` are `{ key, label, type: 'text' |
   'select' | 'number' | 'check', value, options? }`; the view builds the
   controls from them. `run` returns a string, a `Uint8Array`, or
   `ScratchOps.text(s, { note })` / `ScratchOps.bytes(b, { note, info })`;
   it may be `async`.
2. Bad input throws `ScratchOps.fail('…')` with a message the analyst can
   act on (what is wrong and where), never a bare exception. A parameter
   the operation cannot run without that is empty throws
   `ScratchOps.need('a key', 'key')` instead (what it needs, the
   parameter's key): `ScratchRecipe.run` reports it as `{ status:
   'error', needs: true, param }`, the steps after it wait, and the view
   outlines the field and does not count the step as failed. Only an
   empty field is a need: a key that is not hex is a failure.
3. Static only: transform the text, never evaluate it. A regular
   expression from a parameter goes through `userRegex` (it calls
   `safeRegex`); a regex of your own over the text must not backtrack
   (a single character class repeated, no nested quantifiers).
4. Tests in `tests/unit/scratch-ops.test.js`: a round trip where there
   is an inverse, the tolerant inputs analysts paste, bad input → the
   message, a large input. A text parameter that is empty by default
   needs an entry in that file's `NEEDS_INPUT`. If the operation reads a layer the decoders
   produce, map that encoding in `ENCODING_OPS` (`src/scratch-recipe.js`)
   so Auto lays it down as this step; if a shape of text calls for it,
   add a hint in `hints()`.
5. **Docs:** the operations table in `FEATURES.md § Scratchpad`.

### Export format

Toolbar **Export** is a declarative menu in `src/app/app-ui.js`.
Exporters are offline, sync (or `async` for `crypto.subtle` only), and
default to the clipboard.

1. Add `_buildXxx(model)` + `_exportXxx()` to the
   `Object.assign(App.prototype, {...})` block. Reuse `_collectIocs`,
   `_fileMeta`, `fileHashes`, `findings`, `_fileSourceRecord`,
   `_copyToClipboard` + `_toast`, `_buildAnalysisText(Infinity)`, or
   `_buildReport()` (the structured analysis, [The report](#the-report)). For
   actual file output use `_downloadText/Bytes/Json` /
   `_exportFilename` — **never call `URL.createObjectURL` directly**;
   add a helper to `src/file-download.js`.
2. Register in `_getExportMenuItems()` —
   `{ id, icon, label, action }`. Prefix label with `Copy ` for
   clipboard actions; `{ separator: true }` for dividers.
3. The dispatcher in `_openExportMenu()` wraps every action in
   try/catch + error toast.
4. **Don't** vendor a new library (use `crypto.subtle` /
   existing `_uuidv5()`), fabricate vendor-specific extensions (e.g.
   `x_loupe_*` STIX properties), or relax CSP.
5. **Docs:** column in `FEATURES.md § Exports`.

### Theme

A theme is a token overlay — never selectors / layout / components.

1. `src/styles/themes/<id>.css` scoped to `body.theme-<id>`,
   re-declaring only tokens from `src/styles/core.css` (accent, risk
   palette, hairlines, panels, text, banners). Never use a hardcoded
   hex / `rgba(...)` in `body.dark` — there's a token for every
   surface.
2. Register in `CSS_FILES` (`scripts/build.py`).
3. Register in `THEMES` (`src/app/app-ui.js`) —
   `{ id, label, icon, dark }`.
4. Add the id to `THEME_IDS` in the FOUC bootstrap inside
   `scripts/build.py`; also `DARK_THEMES` if dark.
5. **Docs:** `FEATURES.md` if shipped in the picker; `README.md` only
   if promoted.

The FOUC bootstrap stamps the saved theme class on `<body>` before
first paint (or stashes on `<html>` + one-shot `MutationObserver` if
`<body>` hasn't parsed yet). Fallback: saved `loupe_theme` → OS
`prefers-color-scheme` → `'dark'`.

### Vendored library (new or upgrade)

1. Drop upstream bytes at `vendor/<name>.js` **unmodified**.
2. SHA-256 it (`sha256sum` / `Get-FileHash -Algorithm SHA256`).
3. New library: read & inline it in `scripts/build.py`.
4. **Docs (required):** rotate the row in `VENDORED.md` — path,
   version, licence, SHA-256, upstream URL. A vendor change without a
   `VENDORED.md` change fails CI.

### Security-relevant default (CSP / parser limits / sandbox flags)

1. Edit the appropriate source (`scripts/build/csp.py` for CSP,
   `src/parser-watchdog.js` / `src/constants.js` for `PARSER_LIMITS`).
2. **Docs (required):** update the relevant row in `SECURITY.md`
   (threat model or design decisions); flag user-visible changes in
   `FEATURES.md`.

---

## How to Contribute

Fork → edit `src/` → `python make.py` → smoke-test the rebuilt
`docs/index.html` → stage `src/` edits only → PR. YARA rules, new
parsers, and build improvements are especially
welcome. Vanilla JS by design (no frameworks, no bundlers beyond
`scripts/build.py`) to keep the bundle auditable.
