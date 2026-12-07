# Persistence Keys

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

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

## IndexedDB Stores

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
