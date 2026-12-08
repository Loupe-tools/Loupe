# Persistence Keys

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

The register of everything Loupe keeps in the browser between visits: preferences in `localStorage`, under keys that start with `loupe_`, and one IndexedDB database. Every key the code uses is listed here. What a user is told about this data is in the [Threat model](../security/threat-model.md#persisted-user-data-indexeddb).

## Reading the tables

- Every value is a string. A shape in braces or brackets is JSON.
- The Timeline's key names are in `TIMELINE_KEYS` (`src/app/timeline/timeline-helpers.js`). Its functions are in `src/app/timeline/timeline-view-persist.js`, unless a row names another file.

## Settings and the page

| Key | Holds | Written by |
|---|---|---|
| `loupe_theme` | Theme id: `light`, `dark`, `midnight`, `solarized`, `mocha` or `latte` | `_setTheme` (`app-ui.js`) |
| `loupe_summary_target` | Size of the Summary: `default`, `large` or `unlimited` (`SUMMARY_TARGETS`) | `_setSummaryTarget` (`app-settings.js`) |
| `loupe_uploaded_yara` | The text of the YARA rules the user added | `_setUploadedYaraRules` (`app-yara.js`) |
| `loupe_deobf_selection_enabled` | Whether the **🔍 Decode selection** chip appears: `1` (default) or `0` | `_setSelectionDecodeEnabled` (`app-selection-decode.js`), which has no caller |
| `loupe_hosted_dismissed` | `1` once the hosted-mode bar is dismissed | `_checkHostedMode` (`app-core.js`) |
| `loupe_dev_breadcrumbs` | `1` shows the developer breadcrumbs panel | `_toggleDevBreadcrumbs` (`app-breadcrumbs.js`), called from devtools |

`loupe_theme` is also read before the first paint, by a script in `scripts/build.py` that has its own list of theme ids ([Theme](adding-things.md#theme)). With no valid value saved, both use `light` when the OS asks for a light theme, and `dark` otherwise.

## Nicelists

| Key | Holds | Written by |
|---|---|---|
| `loupe_nicelists_user` | The user's nicelists: `{version: 1, lists: [{id, name, enabled, createdAt, updatedAt, entries}]}` | `_NicelistUser.save` (`nicelist-user.js`) |
| `loupe_nicelist_builtin_enabled` | The built-in nicelist: `1` on (default), `0` off | `_NicelistUser.setBuiltinEnabled` (`nicelist-user.js`) |
| `loupe_ioc_hide_nicelisted` | Nicelisted indicators in the sidebar: `0` dimmed (default), `1` hidden | `_setHideNicelisted` (`app-sidebar.js`) |
| `loupe_summary_include_nicelisted` | Nicelisted indicators in the Summary: `group` (default), `omit` or `inline` | Nothing in the app; `_buildAnalysisText` (`app-ui.js`) reads it |

`loupe_nicelists_user` is capped by `MAX_LISTS`, `MAX_ENTRIES_PER_LIST` and `MAX_BLOB_BYTES` in `src/nicelist-user.js`.

## Viewers

| Key | Holds | Written by |
|---|---|---|
| `loupe_plaintext_format` | Code formatting in the plain-text view: `on` or `off` (default) | `PlainTextRenderer._writeFormatPref` |
| `loupe_plaintext_wrap` | Word wrap in the plain-text view: `on` (default) or `off` | `PlainTextRenderer._writeWrapPref` |
| `loupe_grid_drawer_w` | Width of a grid's row-details drawer, in px | `_saveDrawerWidth` (`grid-viewer.js`) |
| `loupe_grid_colW_<gridKey>` | Column widths set by hand in one grid: `{"<column index>": px}` | `_saveUserColumnWidth` (`grid-viewer.js`) |

`<gridKey>` is the grid's `gridKey` option, or else its `className` option. The Timeline passes `tl-grid-inner_` followed by the file key. Any character but a letter, a digit, `_` or `-` becomes `_` in the key.

## Timeline, for every file

| Key | Holds | Written by |
|---|---|---|
| `loupe_timeline_grid_h` | Height of the grid, in px | `_saveGridH` |
| `loupe_timeline_chart_h` | Height of the histogram, in px | `_saveChartH` |
| `loupe_timeline_bucket` | Histogram bucket: an id from `TIMELINE_BUCKET_OPTIONS`, such as `auto` or `5m` | `_saveBucketPref` |
| `loupe_timeline_sections` | Collapsed sections: `{"<section id>": true}` | `_saveSections` |
| `loupe_timeline_pivot` | The pivot table: `{rows, cols, aggOp, aggCol}` | `_savePivotSpec` |
| `loupe_timeline_detections_group` | **Group by ATT&CK tactic**: `1` or `0` (default) | `_saveDetectionsGroup` |
| `loupe_timeline_query_history` | The last 20 queries, newest first | `TimelineQueryEditor._saveHistory` (`timeline-query-editor.js`) |

## Timeline, per file

Each of these keys holds one JSON object with an entry per file: `{"<fileKey>": value}`. The file key is `name|size|lastModified` (`_tlFileKey`).

| Key | Value for one file | Written by |
|---|---|---|
| `loupe_timeline_query` | The last query | `_saveQueryFor` |
| `loupe_timeline_regex_extracts` | Columns extracted by regular expression: `[{name, col, pattern, flags, group, kind}]` | `_saveRegexExtractsFor` |
| `loupe_timeline_sus_marks` | Values flagged 🚩: `[{colName, val}]`, with `any: true` for a value in any column | `_saveSusMarksFor` |
| `loupe_timeline_hidden_cols` | Names of the hidden grid columns | `_saveHiddenColsFor` |
| `loupe_timeline_grid_col_order` | Names of the grid columns, in the order shown | `_saveGridColOrderFor` |
| `loupe_timeline_card_order` | Names of the top-value cards, in the order shown | `_saveCardOrderFor` |
| `loupe_timeline_pinned_cols` | Names of the pinned top-value cards | `_savePinnedColsFor` |
| `loupe_timeline_card_widths` | Widths of resized cards: `{"<card>": {span, src}}` | `_saveCardWidthsFor` |
| `loupe_timeline_entity_pinned` | Indicator types of the pinned **Entities** cards, as their `IOC.*` strings: `["<IOC type>"]` | `_saveEntPinnedFor` |
| `loupe_timeline_entity_order` | Indicator types of the **Entities** cards, in the order shown, as the same strings | `_saveEntOrderFor` |
| `loupe_timeline_autoextract_toast_shown` | `true` once the auto-extract notice has been shown | `_saveAutoExtractToastShownFor` |
| `loupe_timeline_geoip_done` | `true` once GeoIP enrichment has run | `_saveGeoipDoneFor` |

- Column orders, hidden and pinned columns, card widths and 🚩 marks hold column names, not indexes: an extracted column can come back at another index.
- In `loupe_timeline_card_widths`, `<card>` is a column name, or `entity:<IOC type>` for an **Entities** card.
- Only columns extracted by regular expression are saved. Auto-extracted and JSON-path columns are not: the auto-extraction runs again on every open.
- The Timeline's **Reset** button (`TimelineView._reset`) removes every `loupe_timeline_*` key, `loupe_grid_drawer_w` and every `loupe_grid_colW_tl-grid-inner*` key.

## Adding a key

1. **Name it `loupe_<feature>…`.** A Timeline key starts with `loupe_timeline_`, so that **Reset** removes it, and goes in `TIMELINE_KEYS`.
2. **Go through `safeStorage`** (`src/storage.js`). The `storage-access` gate fails a line of app code outside that file that names `localStorage`, unless the line carries `// loupe-allow:safe-storage`.
3. **Read and write it through a named function** in the file that owns the feature.
4. **Validate on read** and fall back to a hard-coded default. `safeStorage` never throws: when storage is blocked, `get` returns `null` and `set` returns `false`.
5. **Add a row to this page** in the same pull request.
6. **Do not reuse a retired name.** The code still removes `loupe_summary_chars`, `loupe_ioc_worker_disabled` and `loupe_timeline_autoextract_done` when it finds them. Nothing removes `loupe_plaintext_highlight`, so an old value can still be in a browser.

## IndexedDB Stores

IndexedDB is only for binary data too large for the `localStorage` quota of about 5 MiB. There is one database.

| Database | Keys | Code | Holds |
|---|---|---|---|
| `loupe-geoip`, version 2, object store `db` | `mmdb-geo`, `mmdb-asn`, and each with `-meta` | `GeoipStore` in `src/geoip/geoip-store.js` | Two MMDB files the user uploaded: `geo` (country and city) and `asn` |

Adding a store:

1. Put it in `src/<feature>/<feature>-store.js`, with `load()`, `save()` and `clear()` that return Promises.
2. One database and one object store per feature.
3. For a schema change, raise `version` and handle `onupgradeneeded`.
4. When IndexedDB is unavailable, do not throw: `load()` returns `null`.
5. Add a row above, and say what is kept in the [Threat model](../security/threat-model.md#persisted-user-data-indexeddb).
