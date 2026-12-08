# 📈 Timeline

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

A Timeline is the view that logs and tables open in. It shows events over time as a histogram, the rows in a grid and the top values of each column on cards, all filtered by one query bar. The files behind it are analysed too.

```mermaid
flowchart LR
  F["A log or a table"] --> T["Timeline"]
  F --> N["Not rows after all<br/>normal analysis"]
  T --> B["Its files are analysed<br/>in the background"]
  B --> S["Medium or above<br/>a strip above<br/>the Timeline"]
  S --> O["Open in analyser"]
```

## What opens as a Timeline

| Kind | Files |
|---|---|
| Tables | `.csv`, `.tsv` |
| Windows event logs | `.evtx` |
| Packet captures | `.pcap`, `.pcapng`, `.cap` |
| Browser history | The SQLite history database of Chrome, Edge or Firefox |
| Logs | `.log`, `.jsonl`, `.ndjson`, `.cef`, `.leef`: see [Log formats](#log-formats) |

- **Under another name, or none**, an event log, a browser-history database and text that reads as a log or a table open as a Timeline too.
- **A log or table name on something else** gets the normal analysis: a program or an archive under a harmless name, or text that is plainly an HTML page, XML, a script or program source.
- **Any other SQLite database** opens in the tabbed grid viewer, not as a Timeline.

## The files are analysed too

- Every file a Timeline shows, and each file merged in later, is analysed in the background as a [file inside an archive](cross-cutting-analysis.md#files-inside-files) is.
- A CSV is checked for formula injection, an event log for its events, a capture for its traffic. Each also gets the YARA rules, the indicators and the decoders.
- Nothing shows while it runs, or when every file rates low.
- A file rated medium or above puts a strip in the verdict's colour above the Timeline: `CRITICAL — invoice.csv: Weaponised formula-injection payload (CWE-1236) on line 3`.
- The strip has a line per file, up to three, then a count.
- **Open in analyser** opens that file with its findings in the sidebar. The breadcrumb leads back to the same Timeline.

## Log formats

A log is recognised by its content. Each format gets the same columns whoever wrote the log.

| Format | Recognised by | Columns |
|---|---|---|
| Apache / Nginx access log | A bracketed `[date timezone]` | The 7 fields of Common or the 9 of Combined |
| Syslog RFC 3164 | `<PRI>` and `Mon DD HH:MM:SS` | Timestamp, Severity, Facility, Host, Program, PID, Message |
| Syslog RFC 5424 | `<PRI>`, a version and an ISO 8601 time | 9 columns; the structured data is kept as written |
| Zeek | A `#separator` line | That log's own fields; labelled `Zeek (conn)`, `Zeek (dns)`, … |
| JSON Lines | `.jsonl` / `.ndjson`, or mostly one JSON object a line | The first record's keys; later keys go to `_extra` |
| AWS CloudTrail | `eventName` and `eventTime` keys, also in a `{"Records":[…]}` wrapper | CloudTrail's main fields; the histogram is coloured by `eventName` |
| CEF (ArcSight) | `CEF:0\|` or `CEF:1\|`, also behind a syslog header | 7 header fields, then the extension keys |
| LEEF (IBM QRadar) | `LEEF:1.0\|` or `LEEF:2.0\|`, also behind a syslog header | 5 header fields, then the extension keys |
| logfmt | Lines of `key=value` pairs | The first record's keys |
| W3C Extended: IIS, AWS ALB, ELB, CloudFront | A `#Fields:` line | The fields it declares; `date` and `time` become one `Timestamp` |
| Apache error log | `[Day Mon DD HH:MM:SS YYYY] [module:level]` | 8 columns, from Timestamp and Module to Message |
| Other access logs | A leading timestamp, then fields separated by spaces | `time`, `field_2`, …; named columns for a TLS access log |

## Workflow

1. **Open the log.** Loupe picks the time column and a column to colour the histogram by. **Timestamp** and **Stack by** in the toolbar change them.
2. **Find the time that matters.** Drag across the histogram to keep one time window.
3. **Filter.** Click values, or type a [query](#query-language).
4. **Mark what looks wrong** with 🚩. A mark tints its rows red, in the grid and over the histogram's bars. It never hides them.
5. **Read the Detections**, if it is an event log.
6. **Add context.** [Merge](#merging-several-logs) other logs in, [extract](#extract-values) fields into columns, build a [pivot table](#pivot-table).
7. **Take it with you.** [Summarize](#summarize), or [export](#export) any section.

### Filtering with a click

| Do this | To get |
|---|---|
| Right-click a value in the grid, a card or the legend | A menu: **Include**, **Exclude**, **Only** this value on its column, **🚩 Mark suspicious** |
| Click a value in a top-value card or the legend | The rows with that value. Shift-click excludes it. |
| Double-click a legend entry | Only that value |
| Ctrl-click (⌘-click) several values in the cards | One `IN` filter, applied when you release the key |
| Drag across the histogram | A time window. Shift-drag widens it; a double-click clears it. |
| Click a row | A red cursor on the histogram at that row's time. `Esc` removes it. |
| Press `Esc` twice | The query is cleared |

### Query language

| Query | Rows it keeps |
|---|---|
| `powershell` | Any column contains the word |
| `User:admin` | The column contains the text |
| `User=alice`, `User!=alice` | The column is, or is not, exactly that |
| `Cmd~"powershell.*-enc"` | The column matches a regular expression |
| `Level>=3` | A number or a time compared: `<`, `<=`, `>`, `>=` |
| `User IN (alice, bob)`, `Host NOT IN (dc1, dc2)` | The value is, or is not, in the list |
| `User:admin AND (EventID=4624 OR EventID=4625)` | `AND`, `OR`, `NOT` and parentheses combine the rest |
| `[Event ID]=4688`, `"svc backup"` | Brackets for a column name with a space, quotes for a phrase |
| `is:sus` | Only the rows a 🚩 mark matches |
| `is:detection` | Event-log rows whose event fired a detection |

- The bar colours the syntax and suggests columns and values as you type. `Tab` accepts a suggestion.
- `Ctrl/⌘-↓` opens the history of your queries. `Ctrl/⌘-Z` undoes an edit, a clear or a history pick.
- The **?** button in the bar lists the syntax.

### Event logs

| Section | What it shows | What you can do |
|---|---|---|
| **Detections** | Each detection with its severity, event ID, channel, ATT&CK techniques and hits | Sort; click a severity to show only it; **Group by ATT&CK tactic**; click a row to filter to its event ID; right-click for more |
| **Entities** | A card per kind: users, hosts, IPs, domains, URLs, emails, processes, command lines, file paths, UNC paths, registry keys, hashes | Click a value to filter to it. The cards search, sort, pin and reorder like top-value cards. |

An event ID carries a plain-English summary and its ATT&CK techniques in the grid, its top-value card, the row's detail drawer and **Detections**. They come from a map built into Loupe; nothing is looked up online.

### Merging several logs

- **Drop several logs at once** and they open as one Timeline, sorted by time.
- **While a Timeline is shown**, drop files on the **Add to this Timeline** half of the drop overlay, or use **Add files**. A drop on **Open as new** opens them on their own.
- **The chip bar** has a chip per file: switch it off and on, move it out to its own workspace entry with ↗, or remove it with 🗑.
- **Nine shared columns** line the files up, so one query works across them: `__source`, `Timestamp`, `Host`, `User`, `EventID`, `Severity`, `Category`, `SourceIP`, `DestIP`.
- **Browser history** shares the time axis and keeps its own URL, title and domain columns.
- **Detections** covers every event log in the merge. Only an event log's rows get event-ID summaries.
- **What cannot merge**: a packet capture, a SQLite database that is not browser history, and anything into a packet-capture Timeline.
- A file already in the Timeline is skipped. A file that cannot merge gets its own workspace entry, and a toast says why.

### Summarize

**Summarize** in the toolbar copies a [Summary](exports.md#summarize-button) of the Timeline.

- Every Timeline's Summary lists its files with the verdict, format and reason of each, and the evidence behind a file rated medium or above.
- A CSV, log or browser-history Timeline adds each file's format, rows and size; a packet capture its capture details; an event log its events, detections, entities and relationships.

## Mechanics

### Columns and cards

| Where | What you can do |
|---|---|
| A column header in the grid | Tick values as in a spreadsheet filter, or filter by **Contains** |
| The same menu, and a card's menu | **🕒 Use as Timestamp**, **📊 Stack chart by this**, **ƒx Extract values**, **🧮 Auto pivot on this column**, **🌍 Enrich IP** |
| A card's search box and sort button | Narrow its values; order them by count or by name |
| A card's 📌 | Pin the card to the top left |
| A card's header | Drag it to reorder the cards. The order is remembered per file. |

### Extract values

**ƒx Extract values** makes new columns out of what is inside a column.

- **Auto** proposes columns: URLs and hostnames, JSON leaves, `Key=Value` fields, and for browser history the host, path and query of each URL. Tick the ones you want.
- For an event log the forensic fields, such as `CommandLine` and `TargetUserName`, are ticked for you.
- **Manual** takes a regular expression, with a live preview. Click a token in a sample row and Loupe writes the pattern, or pick a preset: IPv4, UUID, hash, email, Windows path, PID.
- Manual extractions are remembered per file.

### GeoIP and ASN

- A column that is mostly IPv4 addresses gets a country column next to it. The lookup is offline, from a database built into Loupe.
- Your own MaxMind-format databases, added under **Settings** › **🌍 GeoIP database**, add region and city, and an ASN column. They stay on this machine.
- Private and reserved addresses are left empty.
- **🌍 Enrich IP** in a column's menu enriches a column Loupe skipped.
- IP [indicators](ioc-extraction.md#what-loupe-adds) get the same enrichment.

### Pivot table

- Pick **Rows**, **Columns** and an **Aggregate**: count rows, count distinct values, or sum a numeric column.
- Cells are shaded by value. Double-click a cell to filter the Timeline to its rows.
- **🧮 Auto pivot on this column** pivots that column, by default against the one the histogram is stacked by.

### Export

- Every section collapses with a click on its title and has a **CSV** button. The histogram also has **PNG**.
- Every CSV is safe to open in a spreadsheet: a cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets a leading `'`, so log data cannot run as a formula.

## Limits

- A Timeline shows at most a million rows.
- A merge takes a limited number of files, and the background analysis skips a file over the contents scan's size limit: see [Parser limits](../security/parser-limits.md).
- The Summary lists a skipped file as not analysed.
