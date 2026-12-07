# Renderer Contract

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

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

## The five rules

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
   [Risk Tier Calibration](risk-tier-calibration.md).
5. **IOC `type` is always an `IOC.*` constant via `pushIOC()`** —
   sibling rows (registrable domain, embedded IPs, punycode homoglyphs)
   come along for free. Build gate rejects bare `type: '<string>'`
   paired with `severity:` outside `src/constants.js`.

## Click-to-highlight hooks

Optional hooks a text-backed renderer can attach to its container:

| Hook | Purpose |
|---|---|
| `container._rawText: string` | LF-normalised source. Drives `_findIOCMatches` / `_highlightMatchesInline` and encoded-content line numbers. CSV/TSV writes the verbatim LF-normalised buffer (`\n` inside RFC-4180 multi-line cells included), so grid `rowOffsets` may span multiple physical newlines per logical row — expected, byte ranges align. |
| `container._showSourcePane()` | Invoked before highlighting on renderers with a Preview/Source toggle (HTML, SVG, URL). |
| `findings.augmentedBuffer: ArrayBuffer` | Optional. `app-load.js` hoists onto `app.currentResult.yaraBuffer` so auto-YARA scans the augmented surface while Copy / Save still serve the raw bytes. |
| `findings.augmentedText: { end, latin1 }` | Optional, with `augmentedBuffer` when the view's `_rawText` is decoded from the buffer's start: the text is the buffer's first `end` bytes (UTF-8, or one character per byte when `latin1`), the appended sections follow. Hoisted onto `app.currentResult.yaraText`; `YaraOffsets.lookup` reads it to place YARA matches in the text. |
| `findings._viewText: string` | Optional. The text the view shows when it is neither the file's own text nor an augmented buffer (a package's manifest). The contents scan has no view, so it scans this instead of `_rawText`. |
| `findings._innerFiles: InnerEntry[]` | Optional. The files this one holds, for [the contents scan](contents-scan.md). |

A renderer that emits a `.plaintext-table` (one `<tr>` per line, a
`.plaintext-code` cell) gets character-level match highlighting,
line-background cycling, and 5-second auto-clear for free. Others
fall back to a best-effort TreeWalker highlight on the first match.

## Native-binary capability rolls and the `binaryClass` gate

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

## RowStore container contract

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

## Renderer registry

The authoritative list of every wired renderer is
`src/renderer-registry.js` (probe → renderer-class map). Don't duplicate
it here — it goes stale immediately. `7z` / `rar` / `dmg` members are
listed, not unpacked: `src/codecs/` has LZMA, LZMA2, bzip2 (and NSIS's
bzip2) and the 7z / xz filters (7z encoded headers use them), and no
LZSS, PPMd or APFS reader.

## Synthetic file roots (`FolderFile`)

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
     bytes are analysed by [the contents scan](contents-scan.md),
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
