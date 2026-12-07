# 🎨 User Interface

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

| Feature | What you get |
|---|---|
| **Hosted-mode privacy notice** | When Loupe is served via HTTP/HTTPS (e.g. GitHub Pages) instead of opened locally from `file://`, an amber-tinted drop-zone warning and a floating bar remind you to [download Loupe](https://github.com/Loupe-tools/Loupe/releases/latest/download/loupe.html) for full offline privacy. The bar is dismissable (persisted); the drop-zone tint stays as a gentle reminder. Your files never leave the browser either way. |
| **Six-theme picker** | Light, Dark (default), Midnight OLED, Solarized, Mocha, Latte — chosen from the Themes tab. Your choice persists and is applied before first paint so you never see a flash of the wrong palette. First-boot users are matched to their OS `prefers-color-scheme`. |
| **Landing background** | A slow-drifting node network in the theme's accent colour behind the drop zone. It stops while a file is open and stays off in Midnight and under `prefers-reduced-motion`. |
| **Settings / Themes / Nicelists / Help dialog** | Settings toolbar button (or `,` Settings, `T` Themes, `N` Nicelists, `?` / `H` Help) — a unified four-tabbed modal. Settings carries the Summarize-size picker (Default / Large / Unlimited) and the GeoIP / ASN database row; Themes is the six-theme tile grid; Nicelists toggles the built-in Default Nicelist and manages user-defined custom lists (create / import CSV-JSON-TXT / edit / export / delete); Help lists every keyboard shortcut and the offline / release links. |
| **Floating zoom** | 50 – 200 % zoom via a floating control that stays out of the way. |
| **Click-and-drag panning** | Grab and drag to pan around rendered documents. |
| **Resizable sidebar** | Drag the sidebar edge to resize it between 33 % and 60 % of the viewport. |
| **Collapsible sidebar sections** | Single-pane sidebar with collapsible `<details>`: File Info, Macros, Signatures & IOCs. |
| **Breadcrumb navigation** | Drill-down path as a clickable crumb trail (e.g. `📦 archive.zip ▸ 📄 doc.docm ▸ 🔧 Module1.bas`). Overflow `… ▾` dropdown keeps long trails on one line; the close button is anchored so its position never shifts with filename length. |
| **Workspace** | Open or drop adds a file to the workspace (up to 8) and shows it. A scratchpad is a workspace entry too. Opening the same file again switches to the tile you already have. Dropping several files at once shows a **Dropped files** list; each file you open from it gets its own tile, and the breadcrumb leads back to the list. The toolbar **Workspace** menu switches files (arrow keys move through it). ✕ closes the current view and leaves the file in the menu so it can be reopened. Each tile has its own ✕ to remove that file, and **Clear workspace** drops them all. A merged Timeline is one tile listing how many files it holds; opening any of those files again shows that Timeline. Switching away and back keeps which sources are switched off, and the most recently hidden Timeline (up to 64 MiB of files) comes back exactly as you left it, query and filters included. A merge that finishes after you switched away is applied when you come back. |
| **Archive browser** | Shared collapsible / searchable / sortable tree used by every archive-style renderer (ZIP, JAR / WAR / EAR, MSIX / APPX, CRX / XPI, TAR / `.tar.gz`, ISO / IMG, PKG / MPKG, CAB, RAR, 7z). Tree view with child counts and one-click drill-down; flat sortable table view; instant filter box; per-entry risk badges (executable, double-extension, ZipCrypto lock, tar-symlink target). Trees up to 256 entries open fully expanded on first paint; larger archives stay collapsed (use ⤵ Expand all to override). |
| **Keyboard shortcuts** | `Ctrl+Enter` Copy ⚡ Summary to clipboard · `S` sidebar · `Y` YARA dialog · `N` Nicelists · `T` Themes · `,` Settings · `?` / `H` Help · `F` search document · `Ctrl+C` copy raw file (when nothing is selected) · `Ctrl+V` paste file for analysis · `Esc` close dialog / clear search. **Archive browser:** `/` focus filter · `↑ ↓` navigate rows · `← →` collapse / expand folder · `Enter` / `Space` open selected file. |
| **Smart whole-token select** | Double-click in any monospace viewer selects the entire non-whitespace token — expanding past `/ . : = - _` and across visual line wraps — up to the nearest whitespace boundary. Great for URLs, hashes, base64 blobs, file paths, registry keys, PE imports, x509 fingerprints. |
| **Tabular grid (CSV / TSV / EVTX / XLSX / SQLite / JSON-array)** | Fixed-row virtual scroller renders million-row files without stutter. Streaming parse paints the first 1 000 rows immediately and fills the rest in the background with a progress chip. |
| **Row-details drawer** | Click any row to open a resizable right-hand drawer with per-column key/value view; drawer width persists per-browser and can be dragged almost to the full viewport width for wide EventData payloads. A top-bar search box (or `Ctrl+F` while the drawer is focused) smooth-scrolls and highlights matches within the drawer, with `Enter` / `Shift+Enter` to cycle hits and `Esc` to clear. JSON cells render as a first-class collapsible tree — every node has a ＋ pick button that promotes the leaf (or subtree) to a new virtual column in the grid. |
| **Column header menu** | Click any column header for Sort asc / desc / clear, Copy column (tab-separated to clipboard), reset manual width, Hide column, **Show hidden columns…** (when any are hidden), and **Top values…** — a mini bar chart of the 50 most frequent values with one-click filter-to-value. **Ctrl+Click** (or ⌘-click) any header is a shortcut for Hide; a `⊘ N hidden` chip in the filter bar lets you re-reveal them one-by-one or all at once. |
| **Drag-to-reorder columns (Timeline)** | Grab any column header and drag it. A coloured bar shows the drop slot. Order and widths are remembered per file. Sort, hide, and filters keep working after a reorder. |
| **Malformed-row ribbon** | CSV / TSV parses flag rows with wrong cell counts or unbalanced quotes; the filter bar shows a ⚠ count chip with Next (jump to next malformed row) and Filter (show only malformed rows) buttons. |
| **Loading overlay** | Spinner with status message while parsing large files. |
| **Toast notifications** | Non-intrusive feedback for downloads, clipboard operations, and errors. |
| **Click-to-highlight** | Clicking any IOC or YARA match in the sidebar jumps to (and cycles through) matching occurrences in the viewer with yellow / blue `<mark>` highlights. |
| **Forensic-safe email links** | `<a href>` inside EML / MSG messages is rendered as an inert span — the visible anchor text and underlying URL (exposed as a hover tooltip) stay inspectable, but clicking does nothing. You can read and copy a phishing URL with zero risk of accidental navigation. |

<table align="center">
  <tr>
    <td align="center" width="25%">
      <img src="../../screenshots/settings.png" alt="Settings tab — Summarize target picker and GeoIP / ASN database row" width="240"><br>
      <sub><b>Settings tab</b> — Summarize target + GeoIP / ASN database.</sub>
    </td>
    <td align="center" width="25%">
      <img src="../../screenshots/themes.png" alt="Themes tab — six-theme tile grid" width="240"><br>
      <sub><b>Themes tab</b> — six-theme tile grid with live preview swatches.</sub>
    </td>
    <td align="center" width="25%">
      <img src="../../screenshots/nicelist.png" alt="Nicelists tab — built-in toggle plus user-managed lists with CSV / JSON / TXT import and export" width="240"><br>
      <sub><b>Nicelists tab</b> — built-in Default Nicelist + user-managed lists.</sub>
    </td>
    <td align="center" width="25%">
      <img src="../../screenshots/help.png" alt="Help tab — keyboard shortcuts and offline / release links" width="240"><br>
      <sub><b>? Help tab</b> — keyboard shortcuts and offline / release links.</sub>
    </td>
  </tr>
</table>
