# AGENTS.md — Loupe

> Operating guide for AI/automation agents. Keep it short. `CONTRIBUTING.md`
> and its pages (`wiki/dev/`) win when docs conflict; update this file in
> the same commit when behaviour, gates, or build steps change.

Loupe is a **single-file, 100% offline** browser-based static security
analyser. The product is one HTML file (`docs/index.html` → `loupe.html` at
release) opened over `file://` or any static host. No backend, no module
loader, no network at runtime.

Other docs: `CONTRIBUTING.md` (developer detail), `SECURITY.md` (threat
model, CSP, limits), `FEATURES.md` (formats), `tests/README.md` (test API,
Playwright). The first three are indexes: each section is a page under
`wiki/` (`wiki/README.md` lists them all). Open the page, not the index.

**Agents must…**
- Treat this file as the only agent guide. Ignore `.clinerules`,
  `CODEMAP.md`, `.opencode/` if they appear.
- **Never** stage build artefacts: `docs/index.html`, `docs/index.test.html`,
  `dist/`, `loupe.html*`, `playwright-report/`, `test-results/`,
  `.opencode/`, `.agents/`, `.clinerules`, `.pi/`.
- Rotate the `VENDORED.md` hash in the same commit as any vendor change.
- Commit, `git push`, open PRs, and merge without asking; none of these
  ship anything (see Commands). **Never** run `release.yml` without a
  maintainer's yes to that release; say when one is due (see Releases).

---

## Repository map

```text
src/
  app/                 App.prototype mixins; load order in scripts/build/js_sources.py matters.
  app/timeline/        Timeline route: a view of logs and tables, with no findings of its own
                       (app/app-timeline-verdict.js analyses the files it shows).
  renderers/           One class per format (`analyzeForSecurity()`, `render()`) plus helpers.
  decoders/            EncodedContentDetector mixins.
  codecs/              Decompressors (LZMA, LZMA2, BCJ / BCJ2 / Delta filters, xz,
                       bzip2, 7z folders; inflate.js wraps pako): pure, bounded pull
                       streams; contract and the per-load budget in codec-budget.js.
  workers/             YARA / encoded / timeline / IOC-extract bodies + shims.
  node/                The Node build (dist/loupe-mcp.js): DOM + browser shims
                       for the analysis thread, MCP server, tools, file scoping.
  geoip/               IDB store, mmdb reader, bundled IPv4 country DB.
  rules/*.yar          Comment-free YARA rule packs.
  styles/              Core, viewer, and theme CSS.
  constants.js         PARSER_LIMITS, RENDER_LIMITS, IOC.*, pushIOC, safeRegex,
                       lfNormalize, throwIfAborted.
  verdict.js           Verdict.compute(findings): the tier and its drivers.
  file-format.js       FileFormat.ext / label / typeTag (name vs detected format).
  text-shape.js        TextShape: is a text rows (a log, a table) or markup / a script?
  yara-offsets.js      YaraOffsets: YARA match offsets as places in the shown text,
                       one walk, the matches only (pure).
  render-route.js      Dispatch wrapper, watchdog, epoch fence, plaintext fallback.
  renderer-registry.js Probe → renderer-class map.
  inner-files.js       InnerFiles.entry(): how a container lists the files it holds.
  exe-contents.js      ExeContents.apply: the one hook PE / ELF / Mach-O call from
                       analyzeForSecurity; runs the readers of what a program carries
                       (.NET, Python, AutoIt, a 7-Zip self-extractor, an NSIS or Inno Setup installer), lists resources,
                       overlay and unmapped
                       bytes no reader claimed as files inside (`source` on each
                       member); its header says what is listed and what is not
                       accounted byte by byte.
  exe-wrappers.js      ExeWrappers.identify: which wrapper a program is (installer, SFX,
                       packer, bundle, compiled script, toolchain) by where its structures
                       sit (pure); ExeContents writes the hits (`exeInfo.wrappers`), their
                       "incomplete" rows, and reads a program over its size limit
                       (`ExeContents.overLimit`).
  zip-recover.js       ZipRecover: a ZIP as its readers see it (damaged, prefixed,
                       concatenated, hidden entries, streaming readers);
                       render-route.js reads it first.
  office-flat.js       OfficeFlat: the parts of an Office document saved as text
                       (flat OPC, Word 2003 XML, MHT); render-route.js lists them.
  report-model.js      LoupeReport: an analysed file as one tree of artifacts (pure).
  report-schema.js     The report's JSON Schema (whose words each string is) + validator.
  report-facts.js      ReportFacts: a format's facts on its report node (pure).
  report-markdown.js   The Summary: a report as Markdown, file text fenced (pure).
  workspace.js         Open-file list (data only); UI in app/app-workspace.js.
  scratch-ops.js       ScratchOps: the scratchpad's operations (pure).
  scratch-recipe.js    ScratchRecipe: steps in, outputs out; Auto (pure).
                       View: app/app-scratchpad.js.
  icons.json           UI icon set; build.py inlines it, icons.js reads LOUPE_ICONS.
  lazy-vendors.js      Compiles SheetJS / pdf.js / highlight.js on first use.
  worker-manager.js    Sole Worker(blob:) spawner.
  sandbox-preview.js   Sole HTML/SVG sandbox-iframe factory.
  file-download.js     Sole blob-download helper.
scripts/               Build, gates, test/fuzz/perf runners; make.py fronts them.
tests/                 unit (node:test), e2e-fixtures + e2e-ui (Playwright), perf, fuzz.
wiki/                  The reference, a page per topic: features/, security/, dev/.
vendor/                Pinned third-party libs; hashes in VENDORED.md.
examples/              Fixture corpus.
```

---

## Commands

```bash
python3 make.py                    # all pre-build gates → build → contract (~30 s)
LOUPE_SKIP_GATES=1 python3 make.py build contract   # quick re-verify after a src/ edit (~2 s, no gates)
python3 make.py <gate>             # one gate; names are printed by the full run
python3 make.py test               # gates → test build → unit → fuzz replay → e2e (~10 min)
python3 make.py test-unit
python3 scripts/run_tests_e2e.py tests/e2e-ui/workspace.spec.ts   # one spec
python3 scripts/run_tests_e2e.py --grep "phishing"
python3 scripts/lint_yara.py --fix
python3 scripts/gen_dispatch_manifest.py   # after registry / dispatch edits
python3 make.py lint               # ESLint: all of src/, then each worker bundle
python3 make.py node-build node-contract   # dist/loupe-mcp.js (MCP server) + its gate
node dist/loupe-mcp.js analyse examples/email/invoice-zip-attachment.eml --markdown
LOUPE_UPDATE=1 python3 scripts/run_tests_e2e.py tests/e2e-fixtures/node-parity.spec.ts  # after report changes
python3 scripts/run_fuzz.py --replay --quick
```

Run **one heavy job at a time, in the foreground**: an e2e run, a fuzz
run and a corpus scan each take hundreds of MB, and Chromium more. Never
leave one in the background (`&`, `nohup`) while starting another; on a
small box the kernel kills the whole session. Cap one-off Node scripts
with `node --max-old-space-size=1024`. That flag caps the JS heap only,
not buffers, so run a corpus scan, or any job on files you have not seen,
in a memory-capped scope: the kernel then kills that job, not the session.

```bash
systemd-run --user --scope -q -p MemoryMax=2G -p MemorySwapMax=0 <command>   # exit 137 = it hit the cap
```

CI (`.github/workflows/ci.yml`) runs the gates, build, ESLint, YARA lint,
unit, and e2e on every PR (`.md`-only PRs skip it). It does not run on
pushes to `main`. **Merging does not ship.** Releases and the Pages deploy
happen only when someone runs `gh workflow run release.yml`, which re-runs
CI on `main`, then signs, releases, and deploys. A merge that changes
`wiki/` does republish the docs to the Wiki tab (`wiki.yml`). Actions are
pinned by SHA.

---

## Releases

A release is a maintainer's decision. An agent says when one is due and,
on a yes, runs it.

- **Propose one** when `main` holds unreleased work a user would notice
  (a finished feature, or several fixes), none of it half of something
  still in an open PR, and its tests pass. Ask in the session, and on the
  maintainer's phone where the harness can: the last release and its age
  (`gh release view --json tagName,publishedAt`), what would ship in a
  line each (`git log <tag>..origin/main --oneline`), and a yes / not yet
  choice. No answer is not a yes.
- **At most one release in 24 hours, and one proposal.** After a "not
  yet", wait until the next day or until asked.
- **The exception:** `main` fixes a hole in the released file that breaks
  a promise of `SECURITY.md` (a file's script runs, a network request,
  the CSP or sandbox bypassed, the MCP server reading outside `--root`).
  Propose that release at once, whatever was released or asked that day.
- A yes covers one `gh workflow run release.yml`, on `main` as it then
  stands. Watch the run, check the released file, and report the tag.

---

## Architecture

- `scripts/build.py` concatenates `src/` into inline `<script>` blocks in
  `docs/index.html`, stripping JS/CSS comments (identifiers untouched).
  SheetJS, pdf.js, and highlight.js ship as `text/plain` slots that
  `LoupeLazy.ensure()` compiles on first use. No bundler, modules, `eval`,
  `new Function`, or network.
- The CSP's `script-src` is the SHA-256 of every `<script>` element the
  build emits, slots included (`scripts/build/csp.py`; the
  `csp-script-hash` gate reads the built page back). Nothing rewrites a
  script's text after it is hashed, and `LoupeLazy` injects a slot's text
  unchanged; any other script (an inline handler, a `javascript:` URL, a
  script element of your own) is refused.
- `App` is one class extended by `src/app/app-*.js` via `extendApp({...})`;
  `TimelineView` by `src/app/timeline/*.js` via `extendTimelineView({...})`.
  Both throw on a name that is already defined.
- Ingress: drop / picker → `App._handleFiles` → `_loadFile` (a paste
  calls `_loadFile` itself) →
  `_workspaceBeforeLoad` → Timeline route or `RenderRoute.run` → renderer →
  sidebar → auto-YARA.
- Workspace: Open and drop add an entry and show it; ✕ hides the view and
  keeps the entry. Drill-down (`App.openInnerFile`) must call
  `_loadFile(file, buf, { drill: true })` or it adds a workspace entry.
  `_loadFile` never merges; merging needs `_handleFiles(files, { merge: true })`.
- Contents scan (`app/app-inner-scan.js`): a container (dropped files,
  archive, email, PDF / OneNote / OLE attachments, JAR, MSI, PKG) lists
  its members on `findings._innerFiles`; each, logs and tables included,
  is analysed in the
  background without a view (`_headless` dispatch on a shadow App, own
  worker channels) into `findings.inner.items`, which
  `Verdict.compute` reads, each item keeping its report node
  (`item.report`), not its findings. One scan at a time; `_innerScanKick`
  starts or resumes it whenever a view is shown. A Timeline's files are
  its members too (`app/app-timeline-verdict.js`, below).
- Report (`report-model.js`): `LoupeReport.build` turns `findings` (and
  the scan's member nodes) into one tree with path ids
  (`/a.zip/b.docm/@macro:M`); Summarize (`report-markdown.js`), Copy
  report as JSON and `__loupeTest.dumpReport()` use it. It reads findings
  only, never the DOM; a format's facts come from producers in
  `report-facts.js` over the parse data the analyser left on `findings`.
  Caps: `PARSER_LIMITS.REPORT_*`.
- Summary text from a file goes through `code()` or a fenced block in
  `report-markdown.js`, never plain text (it is read by LLMs).
- Node build (`dist/loupe-mcp.js`, `python3 scripts/build.py --node`): the
  same `src/` run in a worker thread with shims (`src/node/`), analysing
  through `App._analyseFile` (the contents scan's headless path), served
  as MCP tools over stdio. Never fork an analyser for Node. Its report
  must equal the page's for every fixture (`node-parity.test.js`;
  re-record with the command above); a gap goes on that test's short list
  and in the report's `unavailable`. It reads only under `--root`; the
  `node-contract` gate allows `fs`, `path`, `worker_threads` only.
- Timeline (CSV / TSV / EVTX / PCAP / SQLite history / logs) is a view:
  it never sweeps its rows into findings / IOCs / decoders. It never
  decides whether bytes are analysed: the contents scan and the Node
  build analyse a log or table by its format (`csv`, `json`, `evtx`,
  `pcap`, `sqlite`, `plaintext`) like any other file, and so does the
  opened Timeline: `app-timeline-verdict.js` lists its source files on a
  findings object of its own (`view._verdictFindings`, `_timeline: true`,
  `app.findings` while it is shown) and the contents scan analyses them
  once the Timeline has settled (`_timelineVerdictSchedule`), stopping
  when it is closed, replaced or hidden (`TimelineView.destroy` /
  `suspend` → `_timelineVerdictLeave`). Medium or above puts the
  `.tl-verdict` strip above it; **Open in analyser** pushes the Timeline
  as a nav frame (`state.timeline`) and loads the file with
  `{ drill: true, analyse: true }`. Merges hand the object on in
  `_swapTimelineView`.
  Dropping files on the "Add to this
  Timeline" half of the drop overlay (or **Add files**) merges them into
  one workspace entry, a composite view (`timeline-composite.js`,
  `timeline-mapper.js`) with 9 canonical columns (`__source`, `Timestamp`,
  `Host`, `User`, `EventID`, `Severity`, `Category`, `SourceIP`, `DestIP`).
  PCAP and non-browser SQLite never merge. The route is by name, so a
  `TIMELINE_TEXT_EXTS` name (`.csv`, `.tsv`, `.log`, `.jsonl`, …) must pass
  `_timelineNameMisleads` first: binary content, a registry magic hit, or
  text that `TextShape.notRows` calls markup / a script / program source
  goes to the analyser, and the registry's `csv` / `json` entries refuse
  the same text, so it is detected by its content.
- Scratchpad (`app/app-scratchpad.js`): a workspace entry of kind
  `'scratchpad'` (session on `entry.scratch`), shown in `#scratch-root`
  like a Timeline; a step's output opens in the analyser as a drill-down
  with the scratchpad as a nav frame (`state.scratch`). Operations are
  fixed transformations: never evaluate the text.
- A renderer returns its findings; its dispatch handler stores them on
  `app.findings` and stamps `app.currentResult`. Both are written in
  place, fenced by the render epoch.

---

## Hard invariants

1. **No `eval` / `new Function` / network, no inline handlers or
   `javascript:` URLs.** CSP rejects them; do not relax.
2. **`IOC.*` constants only**; never bare strings like `'url'`.
3. **`pushIOC()` only**; never `findings.interestingStrings.push(...)`. Pass
   `_noDomainSibling: true` if you already emitted the URL's domain.
4. **`escalateRisk(findings, tier)` only**; never `findings.risk = ...`.
   It is the renderer's tier. After the renderer, add evidence rows and
   let `App._updateVerdict()` recompute; read `Verdict.tierOf(findings)`.
5. **`container._rawText = lfNormalize(...)`**, or click-to-focus drifts after CR.
6. **`safeRegex(...)` for user-input regex.** Other `new RegExp(...)` needs
   `/* safeRegex: builtin */` within 3 lines.
7. **No comments in `.yar`**; meta order `description, severity, category, mitre, applies_to`.
8. **`localStorage` keys start with `loupe_`** and are listed in
   `CONTRIBUTING.md § Persistence Keys`. IndexedDB is only `loupe-geoip`.
9. **Workers via `WorkerManager`, downloads via `FileDownload`, sandbox
   iframes via `SandboxPreview.create()`.**
10. **No silent `catch {}` in the load chain**; use `App._reportNonFatal(where, err)`.
    Escape hatch: `// loupe-allow:silent-catch`.
11. **Renderers finish under 30 s**; long loops poll `throwIfAborted()`
    amortised, not per byte.
12. **The bytes say what a file is.** After detection use
    `app._formatIs(...)` / `currentResult.dispatchId`, never the file
    name; `FileFormat.ext(name)` when a name really is the subject.

Most of these have a `make.py` gate that fails the build.

---

## Render-epoch contract

`App._setRenderResult(result)` is the **only** place `_renderEpoch` goes up.
`RenderRoute.run(file, buf, app, null, epoch)` checks the captured epoch
before final writes. `RenderRoute._orphanInFlight` must **not** bump it, or
the fallback looks superseded and paints blank. Worker-driven renderers
capture the epoch at dispatch and drop replies from an older one.

---

## Renderer skeleton

```js
class FooRenderer {
  // Always runs, also in the contents scan and the Node build.
  // What it returns becomes app.findings.
  analyzeForSecurity(buffer, fileName) {
    const f = { risk: 'low', externalRefs: [], interestingStrings: [], metadata: {} };
    pushIOC(f, { type: IOC.URL, value: 'https://example.invalid/' });
    return f;
  }
  // Runs only when the file is shown.
  render(buffer, fileName) {
    const docEl = document.createElement('div');
    docEl._rawText = lfNormalize('');
    return docEl; // one HTMLElement
  }
}
// Its handler, a row of SPEC in src/renderer-dispatch-factory.js:
//   { id: 'foo', Class: FooRenderer },   // awaitAnalyze / awaitRender for an async method
```

Wire-up: renderer file; entry in `APP_JS_FILES` (`scripts/build/js_sources.py`)
before `src/renderer-registry.js`; probe + `className` in
`renderer-registry.js`; a `SPEC` row (or a handler in `app-load.js`);
`PARSER_LIMITS.MAX_FILE_BYTES_BY_DISPATCH[id]`;
`python3 scripts/gen_dispatch_manifest.py`; viewer CSS; a producer in
`report-facts.js` for its structured data; its page under `wiki/features/` (and a word in the `README.md` table for a new kind of
file). Async analyzers await all work before returning. Details:
`CONTRIBUTING.md § Renderer Contract`.

---

## Workers and limits

- Wrap `new Worker(blob:)` in try/catch with a sync fallback (Firefox `file://`).
  Never fall back after a timeout (`err._watchdogTimeout`): the job is too
  slow for this file and would freeze the page. Call
  `this._workerTimedOut(findings, err, what)` (`analysisIncomplete`).
- Transferred `ArrayBuffer`s belong to the worker; re-read the `File` if needed.
- Worker shims mirror constants from `constants.js`; the `parity` and
  `shim-codegen` gates check it.
- A worker sees only the files in its `WORKER_BUNDLES` list
  (`scripts/build/js_sources.py`). `make.py lint` fails if one of them
  uses a name the bundle does not define.
- `PARSER_LIMITS` is the safety envelope (raising it needs `SECURITY.md`);
  `RENDER_LIMITS` only caps display.
- Archive budget: 50k entries / 256 MiB, and the decode budget: new objects
  for each top-level load, never reset in place; drill-downs share them, and
  a hidden workspace view keeps its own (`_loadBudgetsHold`, app-core.js).

---

## Commits and docs

- Run `python3 make.py` before pushing; add `test-unit` / `test-e2e` for
  renderer or load-path changes.
- Commit style: `feat|fix|perf|refactor|test|docs|chore|build|ci(area): …`.
- `README.md` is the front page: what Loupe is, what it opens, what it
  finds and how to start, each in a line or two with a link to the
  detail. A change adds to it only for a new kind of file or a headline
  capability, and then a phrase or one sentence. How it works, caveats,
  limits and lists of sub-formats go on a page under `wiki/`. No bullet,
  paragraph, caption or table cell there runs past two sentences: the
  `doc-size` gate fails one over 45 words, and the file over 13,500 bytes.
- User-visible changes update their page under `wiki/features/`; CSP /
  limits / sandbox changes theirs under `wiki/security/`; developer
  detail goes under `wiki/dev/`. `FEATURES.md`, `SECURITY.md` and
  `CONTRIBUTING.md` are indexes and do not grow: `doc-size` caps their
  bytes (only the policy sections of `SECURITY.md` are written there). A
  new page gets a line in `wiki/README.md` and an entry in its root
  file's index; the `doc-links` gate checks every link and anchor.
- A page under `wiki/` is written for a person to read
  (`wiki/dev/writing-docs.md`): what the reader gets, in plain English,
  as a table, bullets or a diagram before prose, one idea per cell or
  bullet. A change adds a row or a bullet; it never appends caveats to a
  cell. How the code does it, edge cases and the history of a fix stay in
  code comments and tests. `doc-size` fails a cell, bullet or paragraph
  over 50 words and a page over 12,000 bytes.
- The repository's Wiki tab is generated from `wiki/` on each merge to
  `main` (`scripts/publish_wiki.py`; the `doc-wiki` gate builds it).
  **Never** edit it there: the next publish replaces it.
- License is MPL-2.0; no GPL / LGPL / proprietary deps.
- **Docs describe the code as it is today.** No "previously…", commit
  hashes, phase labels, or references to planning docs.
- PR descriptions are read by a human: short, plain English, bullets.

---

## Common mistakes

- Missing `await Promise.all(...)` around `QrDecoder.decodeBlob()` → empty sidebar.
- A `catch` that returns the findings it has when the format's structure
  would not read → the file looks clean ("nothing found"). Call
  `analysisIncomplete(f, what, why, severity)` (constants.js): the
  verdict, headline, Summary, report and container row then say what was
  not read. Do not `escalateRisk` for it too.
- `datetime.now()`, `os.walk` order, random IDs, or unsorted sets in the
  build → non-reproducible output.
- Reordering `EARLY_JS_FILES` / `APP_JS_FILES` / `CSS_FILES` / `YARA_FILES` without reading the
  comments next to them.
- New dispatch id without a handler, a `MAX_FILE_BYTES_BY_DISPATCH[id]` row or
  a manifest entry → the `dispatch-sync` gate fails.
- Detections not mirrored into `externalRefs` as `IOC.PATTERN` → invisible
  to risk, Summary, STIX, MISP.
- Deciding by `name.split('.').pop()` after the registry has run → a
  sample named by hash gets a different verdict or a thinner report;
  `corpus.spec.ts` fails.
- Raising the tier without a row at that severity → the verdict cannot
  say why, and `corpus.spec.ts` fails. Pass a reason:
  `escalateRisk(f, 'high', 'what was found')`.
- Analysis that only happens in `render()`, or a view that scans text
  the analyser never exposes → the contents scan's verdict differs from
  the opened file's and `corpus.spec.ts` fails. Analyse in
  `analyzeForSecurity`; expose view-only text as `findings._viewText`.
- `window.app.updateFindings(...)` from an analyser without checking
  `window.app.findings === findings` → a file scanned inside a container
  writes into the container.
- `IOC.HOSTNAME` for a registrable domain; use `IOC.DOMAIN`. HOSTNAME is
  for bare host artefacts (cert CN, EVTX machine name, LNK machine ID).
- Routing encoded-content IOCs by hand instead of
  `this._mergeEncodedFindingIocs(ef, analysisText)`.
- Emitting IOCs from decoder output that still contains `⟨unresolved:…⟩`
  placeholders; gate with `hasUnresolvedSentinel(value)`.
- Treating Timeline auto-extracted columns as persistent; only Regex-tab
  extracts persist.
- A regex over file text that retries a long run (`\s*\(?\s*`, `\s+$`,
  `^\s*X` with `m`, `<[^>]*>` on many `<`) → a megabyte of blanks hangs
  the tab, and no budget can stop one regex call. `regex-linear.test.js`
  fails; rewrite it (CONTRIBUTING.md § Regular expressions on file text)
  or list it in its `EXEMPT` with the reason it may stay.
