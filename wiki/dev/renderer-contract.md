# Renderer Contract

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

A renderer is the class that reads one format and builds its view. This page is what every renderer must keep; the `contract` gate (`scripts/check_renderer_contract.py`) and the gates named below check part of it.

See also: [how a file reaches a renderer](architecture.md), [the steps to add one](adding-things.md#file-format-renderer).

## What a renderer is

A class in `src/renderers/` with two methods. The format's dispatch handler, an entry of `App._rendererDispatch`, calls them.

```js
class FooRenderer {
  // Always runs. What it returns becomes app.findings.
  analyzeForSecurity(buffer, fileName) {
    const f = { risk: 'low', externalRefs: [], interestingStrings: [], metadata: {} };
    pushIOC(f, { type: IOC.URL, value: 'https://example.invalid/' });
    return f;
  }
  // Runs only when the file is shown.
  render(buffer, fileName) {
    const docEl = document.createElement('div');
    docEl._rawText = lfNormalize('');
    return docEl;
  }
}
```

- **Analyse in `analyzeForSecurity()`.** [The contents scan](contents-scan.md) and the Node build never call `render()`, so what only `render()` finds is missing from their verdict.
- **A handler** is a row of `SPEC` in `src/renderer-dispatch-factory.js`, or a function written by hand in `src/app/app-load.js`.
- **An `async` method** sets `awaitAnalyze` or `awaitRender` in its `SPEC` row, and awaits all its work before it returns.
- **Do not check the file's size.** `RenderRoute.run` compares it with `PARSER_LIMITS.MAX_FILE_BYTES_BY_DISPATCH[id]` (`_DEFAULT` for an id with no entry) before the handler runs. A file over its cap opens as plain text, marked analysis incomplete ([Parser limits](../security/parser-limits.md#file-size-by-format)).
- **Finish in 30 s** ([Long-running renderers](architecture.md#long-running-renderers)).
- **Every file in `src/renderers/`** defines a class and a `render(` method, or is listed in `HELPER_FILES` of the `contract` gate.

## The bytes say what a file is

Samples usually arrive named by hash. `RendererRegistry.detect()` picks the format: magic, then extension, then a sniff of the text. Code that runs afterwards asks for that format and never works one out from the file name.

| Where | Use |
|---|---|
| App code | `this._formatIs('zip', 'jar')` or `this._formatId()` |
| A renderer for two formats | The content picks the variant, the name only as a fallback, as in `ImageRenderer.kindOf` |
| Labels and export tags | `FileFormat.label(name, formatId)`, `FileFormat.typeTag(name, formatId)` |
| A name that really is the subject | `FileFormat.ext(name)`: `''` for a name with no dot, so a file called `csv` is not a CSV |

- **A new format gets a `magic` or a `textSniff` in the registry.** A magic tests more than two ASCII letters: text can start with `MZ` or `BM` too.
- **`tests/e2e-fixtures/corpus.spec.ts` holds this.** It loads every fixture under its own name and under a hash, and fails if the format, verdict, indicator count, report or Summary headings differ.
- **`NAME_ONLY` may only shrink.** It lists, there and in `tests/unit/format-by-content.test.js`, the fixtures whose format has no content signature.

## The five rules

1. **Return the view's element.** `render()` returns one `HTMLElement`. A handler returns that element or `{ docEl, analyzer? }`; `RenderRoute.run` (`src/render-route.js`) reads nothing else from it.
2. **Write only your own fields** of the result, as the table below gives them.
3. **`container._rawText = lfNormalize(...)`.** The right-hand side of every write starts with `lfNormalize(`, or click-to-focus offsets drift after the first CR. Gates: `raw-text-lf`, `contract`.
4. **Never pre-stamp `findings.risk`.** It starts at `'low'`, and only `escalateRisk(findings, tier, reason)` raises it ([Risk tier calibration](risk-tier-calibration.md)). Gates: `risk-pre-stamp`, `contract`.
5. **An IOC's `type` is an `IOC.*` constant, pushed with `pushIOC()`.** It adds a URL's sibling rows ([IOC conventions](ioc-conventions.md)). Gates: `bare-ioc-types` and `contract` reject `type: '<string>'` beside `severity:`; `renderer-ioc` rejects a `.push(` onto `externalRefs` or `interestingStrings`.

The result of a load is `app.findings` and `app.currentResult`:

| Field | Written by | Read by |
|---|---|---|
| `app.findings` | The handler: what `analyzeForSecurity()` returned | Sidebar, report, Summary, exporters |
| `container._rawText` | `render()`, on the element it returns | Click-to-focus, the indicator sweep |
| `currentResult.binary` | The PE, ELF and Mach-O handlers: `{ format, parsed }` | The sidebar's binary cards |
| `currentResult.yaraBuffer` | A handler, when YARA must not scan `_rawText` | Auto-YARA |
| `currentResult.buffer`, `docEl`, `rawText`, `dispatchId` | `RenderRoute.run` and its caller, never a renderer | The rest of the app |

With no `yaraBuffer`, auto-YARA scans the UTF-8 of the view's `_rawText`, not the file's bytes. When `_rawText` is not the file's own text (a program's strings), the handler pins `yaraBuffer` to the bytes: `pinYaraRaw: true` in the `SPEC` row.

## Click-to-highlight hooks

Optional. With them a click on a sidebar row finds its text, and YARA and the contents scan see what the view shows.

| Hook | Set it when | What it does |
|---|---|---|
| `container._rawText` | The view shows text | The source text: click-to-focus searches it, and line numbers of encoded content count in it |
| `container._showSourcePane()` | The view has a Preview / Source toggle | Called before highlighting, to bring the source on screen |
| `findings.augmentedBuffer` | YARA should also see decoded content | The handler copies it to `yaraBuffer` (`augmentedYara: true` in the `SPEC` row) |
| `findings.augmentedText` | With `augmentedBuffer`, when `_rawText` is decoded from the buffer's start | `{ end, latin1 }`: the text is the buffer's first `end` bytes. `YaraOffsets.lookup` places YARA matches in the text with it. |
| `findings._viewText` | The view shows text that is neither the file's own nor an augmented buffer (a package's manifest) | The contents scan has no view: it scans this instead of `_rawText` |
| `findings._innerFiles` | The file holds other files | Their list, for [the contents scan](contents-scan.md) |

A view built as a `.plaintext-table` (one `<tr>` per line, with a `.plaintext-code` cell) gets every match marked, and each click steps to the next. Any other view gets a flash on the first occurrence of the value.

## Native-binary capability rolls and the `binaryClass` gate

Harmless programs import the same Win32 and POSIX APIs as malware, so PE, ELF and Mach-O cause most false positives. These rules keep them down.

1. **Report a capability through `Capabilities.detect()`.** Never push a bare `IOC.PATTERN` row for one imported API: add the API to a rule in `src/capabilities.js`.
2. **Compute `findings.binaryClass` once**, with `BinaryClass.classify(…)` (`src/binary-class.js`) after the trust tier is known, and copy its summary to `findings.metadata['Binary Class']`.
3. **Weight every cluster's score** with `BinaryClass.weightFor(binaryClass, severity, category)`. Before a `low` row, ask `BinaryClass.shouldSurfaceLowSeverity(binaryClass, category)`: it is `false` for common-API noise in a signed, trusted system, media or compiler binary.
4. **A serious cluster keeps its weight whatever the trust.** `weightFor` returns 1 for `critical` and `high`, and at least 0.75 for `injection`, `cred-theft`, `ransomware`, `hooking` and `persistence`. A stolen certificate must never hide an injection capability.
5. **A suppressed capability goes to `findings.metadata['Suppressed Capability']`.** Never drop one silently.
6. **A YARA detection is never demoted.** The gate weighs only the renderer's own clusters and the results of `Capabilities.detect()`.

A rule in `src/capabilities.js`:

- `need` lists clauses that must all hold, one per step of the technique. The APIs or strings inside a clause are interchangeable.
- `absent` is an optional clause that vetoes the rule.
- `platform` keeps a Windows rule off an ELF; `category` puts the rule in its evidence group.
- A rule that can name only one common API is rated for what that API proves, usually `medium`.

## RowStore container contract

A view of rows (CSV, TSV, EVTX, SQLite, XLSX, JSON, the Timeline) hands `GridViewer` its rows as a `RowStore` (`src/row-store.js`). `GridViewer` throws when `opts.store` is missing or has no `getCell`; it takes no `string[][]`.

| Build it with | When |
|---|---|
| `RowStore.fromStringMatrix(columns, rows)` | All rows are in memory |
| `RowStore.fromChunks(columns, chunks)` | A worker sent chunks packed with `packRowChunk` |
| `RowStore.empty(columns)` | The grid should mount at once; `setRows` swaps in the real store later |
| `RowStoreBuilder`: `addRow` or `addChunk`, then `finalize()` | Rows arrive a few at a time. `finalize()` is called once. |

- **In a loop, read cells with `getCell(r, c)`**: it allocates nothing. `getRow(r)` allocates an array; keep it for exports and `TimelineRowView`.
- **To add or drop columns at the end of a live grid, call `viewer._updateColumns(newColumns)`.** The new array keeps the old one's start. Never destroy and rebuild the grid: the user sees a flash. Timeline's `_rebuildExtractedStateAndRender` is the model.
- **Memory:** the Timeline refuses a file whose rows would not fit ([Heap-budget gate](../security/parser-limits.md#heap-budget-gate-chromium-only)).

## Renderer registry

`src/renderer-registry.js` is the list of renderers: each entry of `RendererRegistry.ENTRIES` gives a format's id, its class and the tests that detect it. Do not copy the list into a doc: it goes stale at once.

## Synthetic file roots (`FolderFile`)

A dropped folder, or several files dropped together, opens as a `FolderFile` (`src/folder-file.js`): the only load that is not a stream of bytes.

- It has a `File`'s members (`name`, `size`, `type`, `lastModified`, `arrayBuffer()`, `text()`) and no bytes.
- Its content is `_loupeFolderEntries`: a flat list of its files, each pointing at a real `File`.

Add another synthetic root only when both hold:

- What the user analyses is a container by structure, such as a folder.
- Each leaf already opens through the [`open-inner-file` drill-down](architecture.md#drill-down-the-open-inner-file-event-protocol).

Rules for every synthetic root:

1. **Carry a marker field** that the registry's `magic` tests, such as `_loupeFolderEntries`. Its entry is first in `RendererRegistry.ENTRIES`, before any test of the bytes.
2. **Cap entries, not bytes.** `MAX_FILE_BYTES_BY_DISPATCH[id]` is `Number.POSITIVE_INFINITY`; `PARSER_LIMITS.MAX_FOLDER_ENTRIES` caps the count (`src/constants.js`).
3. **Skip the text passes.** A flag such as `isFolderRoot` in `src/app/app-load.js` skips the indicator sweep, the encoded-content scan and auto-YARA.
4. **Analyse metadata only**: names, entry counts, truncation. List the leaves on `findings._innerFiles`; [the contents scan](contents-scan.md) analyses their bytes.
5. **Wire the drill-down.** The handler must call `this._wireInnerFileListener(docEl, file.name)`.
6. **Reset the archive budget on Back.** `_restoreNavFrame` resets `_archiveBudget` when the restored frame is a synthetic root (`currentResult.dispatchId === '<id>'`): its leaves are independent files, not nested archives.
7. **Paths are relative to the root.** An entry that starts with the root's name shows as a second folder under the header. Strip it on arrival (`_ingestFolderFromRelativePaths` in `src/app/app-core.js`), or pass `{ entry, asRoot: true }` to `FolderFile.fromEntries`.
8. **Open the whole tree**: pass `expandAll: true` to `ArchiveTree.render`.
