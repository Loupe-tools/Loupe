# RowStore and synthetic file roots

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

Two contracts for renderers of a particular kind: how a view of rows hands them to the grid, and how a dropped folder opens as one root. The rules every renderer keeps are on the [Renderer contract](renderer-contract.md).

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
8. **Open the whole tree**: pass `expandAll: true` to `ArchiveTree.render`. An archive's view passes `'auto'`, which opens a small tree only.
