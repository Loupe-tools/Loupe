# 🎨 User Interface

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

Loupe is one page: you give it a file, and it shows the file with what it found beside it. This is a tour of that page, in the order you meet its parts.

## Opening a file

| Way | How |
|---|---|
| Drop | Drag a file anywhere onto the page. |
| Pick | Click the landing page, or use **Open** › **Open file…** in the toolbar. |
| Paste | `Ctrl+V` loads a file, an image or text from the clipboard. |
| A folder, or several files | Drop them, or use **Open** › **Open folder…**. They open as one listing: see [Folder](archives.md#folder). |

- Loupe goes by a file's bytes, not its name: see [What a file is](cross-cutting-analysis.md#what-a-file-is).
- Logs and tables open in the [Timeline](timeline.md). A paste while a Timeline is shown asks before it replaces it.
- When Loupe runs from a website and not from a file on your disk, a bar under the toolbar suggests that you [download Loupe](https://github.com/Loupe-tools/Loupe/releases/latest/download/loupe.html), until you dismiss it. Your files stay in the browser either way.

## The page

| Part | Where | What it holds |
|---|---|---|
| Toolbar | Top | **Open**, ✕ to close the view, the breadcrumb, the **Workspace** menu, and the buttons for the sidebar, the [YARA rules](cross-cutting-analysis.md#yara-rules) and the settings |
| File bar | Above the file | [**Summarize**](exports.md#summarize-button), [**Export**](exports.md#export-menu-actions), [**Scratchpad**](scratchpad.md), the search box and the zoom |
| View | Middle | The file, laid out for its format |
| Sidebar | Right | The verdict and everything Loupe found |

- A Timeline and a scratchpad fill the page and have no sidebar.
- A spinner shows while a large file is read.
- A short message at the bottom of the page confirms a copy or a download, or reports an error.

## The workspace

The workspace is the list of files you have open, up to 8.

- Opening a file adds it and shows it. Opening one you already have switches to it.
- The **Workspace** menu in the toolbar has a tile for each file. Click a tile to switch to it.
- ✕ in the toolbar closes the view. The file stays in the menu, so you can reopen it.
- ✕ on a tile removes that file. **Clear workspace** removes them all.
- When the workspace is full, the next file replaces the oldest one that is not on screen, and a message names it.
- Several files dropped at once show as a **Dropped files** list. Each file you open from it gets its own tile, and the breadcrumb leads back to the list.
- A [scratchpad](scratchpad.md) has a tile too.

Timelines in the workspace:

- Several logs dropped at once open as one merged [Timeline](timeline.md). It is one tile, which says how many files it holds.
- Opening one of those files again shows that Timeline.
- Coming back to a Timeline keeps the sources you switched off.
- The Timeline you left last also keeps its query and filters, unless its files are very large.

## The sidebar

The sidebar opens with each file Loupe analyses. `S`, or its button in the toolbar, hides and shows it.

- **At the top**: the [risk bar](glossary.md), with the verdict and its main reason.
- **For every file**: **File info**, **Detections** and **Indicators**.
- **When the file has them**: **Macros**, **PDF JavaScript** and **Deobfuscation**, and for a program **Binary triage** and **MITRE ATT&CK**.
- Click a section's title to fold it away or open it.
- Click a detection or an indicator to highlight it in the view: see [Using the list](ioc-extraction.md#using-the-list).
- Drag the sidebar's left edge to resize it, between a third and 60% of the window.

## Moving around a file

| What | How |
|---|---|
| Breadcrumb | The path from the file you opened down to the [file inside](glossary.md) it that you are viewing: `archive.zip › doc.docm › Module1.bas`. Click an earlier name to go back to it. |
| A long breadcrumb | The names in the middle fold into a **… ▾** menu. |
| Search | Type in **Search content…**. Matches are highlighted and counted. |
| Zoom | The − and + buttons of the file bar, from 50% to 200%. |
| Pan | Drag the view with the mouse. On text, a drag selects instead. |
| Select a whole value | Double-click in monospace text. The selection runs to the nearest spaces, so a URL, a hash or a path is taken whole. |

- An archive opens as a tree you can search and sort: see [Archive drill-down](archives.md#what-you-see). A large tree starts folded; **⤵ Expand all** opens it.
- Links in an email cannot be clicked. Hover over one to see the address it leads to: see [Email](email.md).

## Tables

Spreadsheets, SQLite tables, JSON arrays and the logs of a [Timeline](timeline.md) share one grid. It draws only the rows on screen, so a very long table still scrolls smoothly.

| What | How |
|---|---|
| Row details | Click a row. A drawer on the right lists each column and its value; drag its edge to resize it. |
| Search in a row | Type in **Search in row…** at the top of the drawer. |
| JSON in a cell | The drawer shows it as a tree whose branches open and close. In a Timeline, right-click a key to make a column of it. |
| Column menu | Click a column header (right-click it in a Timeline): **Sort ascending**, **Sort descending**, **Copy column**, **Hide column**. |
| Column width | Drag a header's right edge. Double-click the edge to reset it. |
| Hidden columns | `Ctrl`+click a header to hide its column. The **👁 N hidden** chip lists the hidden ones, and **Show all** brings them back. |
| Column order | Drag a header to move its column. A Timeline remembers the order for that file. |
| Damaged rows | A CSV or TSV shown outside the Timeline counts rows with too many cells or an unclosed quote on a **⚠ N malformed** chip. **Next** jumps to one; **Filter** shows only those. |

## Settings, themes, nicelists and help

The settings button in the toolbar opens one dialog with four tabs. What you choose is saved in this browser.

| Tab | What it has |
|---|---|
| **Settings** | How long a [Summary](exports.md#summarize-button) may be, and your own [GeoIP databases](ioc-extraction.md#what-loupe-adds) |
| **Themes** | Six themes: Light, Dark, Midnight, Solarized, Mocha and Latte |
| **Nicelists** | The **Default Nicelist** switch, and your own lists: see [Nicelists](ioc-extraction.md#nicelists) |
| **Help** | The version, whether this copy runs offline or hosted, links to check for updates and to download, and the main shortcuts |

- Dark is the default theme. The first time, Loupe follows your system's light or dark setting.
- The landing page has a slowly drifting background in the theme's colour. It is off in Midnight, and when your system asks for reduced motion.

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

## Keyboard shortcuts

A shortcut of one key, such as `S` or `,`, works when the cursor is not in a text box. On a Mac, `⌘` stands in for `Ctrl`.

| Key | Action |
|---|---|
| `Ctrl+V` | Paste a file, an image or text to analyse |
| `Ctrl+Enter` | Copy the [Summary](exports.md#summarize-button) of the open file |
| `Ctrl+C` | Copy the whole of a text file, when nothing is selected |
| `F` | Go to the search box of the open file |
| `Enter`, `Shift+Enter` | In **Search content…** or **Search in row…**: next match, previous match |
| `S` | Show or hide the sidebar |
| `Y` | Open the YARA dialog |
| `,` | Open **Settings** |
| `T` | Open **Themes** |
| `N` | Open **Nicelists** |
| `?` or `H` | Open **Help** |
| `Esc` | Close a dialog or a menu, or clear the search |
| `/` | In an archive listing: go to its search box |
| `→`, `←` | In an archive tree: open or close the folder |
| `Enter` or `Space` | In an archive tree: open the file, or open and close the folder |
| Arrow keys | In the **Workspace** menu: move through the tiles |
| `Ctrl+F` | In a row's drawer: go to **Search in row…** |

The [scratchpad](scratchpad.md#undo-and-keys) has keys of its own; `S` does nothing there.
