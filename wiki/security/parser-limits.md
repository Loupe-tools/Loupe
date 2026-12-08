# Parser Limits

[Loupe wiki](../README.md) › [SECURITY.md](../../SECURITY.md)

Parser Limits, in 4 pages: **Parser limits** · [Archive and codec limits](archive-and-codec-limits.md) · [Limits on what is read from programs](program-reader-limits.md) · [Script evaluator limits](script-evaluator-limits.md)

A hostile file tries to exhaust whatever opens it, with size, nesting, or work that never ends. This page holds the limits every file is under.

The limits a file meets on its way in:

```mermaid
flowchart TD
  A["File read<br/>60 s"] --> B["Size cap<br/>of its format"]
  B --> C["Parser<br/>30 s"]
  C --> D["YARA, decoders<br/>5 min, 60 s"]
  D --> E["Contents scan<br/>300 files, 90 s"]
```

- Constants are in `PARSER_LIMITS` (`src/constants.js`) unless a file is named.
- `PARSER_LIMITS` is the safety envelope: raising a value weakens a defence. `RENDER_LIMITS` only caps what is shown.

## What happens at a limit

- **Parser.** A parser that fails, runs out of time, or gets a file over its size cap is replaced by the plain-text view. The file says **Analysis incomplete**, with the format and the reason.
- That row is medium for a format that can carry active content, so a file whose parser failed never rates lower than one whose parser succeeded. It is info for a passive format such as an image or a table.
- **Background job.** A job stopped at its deadline is not run again on the page's thread, which would freeze on it. The file says **Analysis incomplete** at medium and names the job.
- **Timeline.** A parse stopped at its deadline fails with an error.
- **Decoders.** When the finders or the inflate total stop the search short, a note in the list of encoded content says what was skipped.
- **File inside.** A file the contents scan does not analyse says "not analysed" and why on its row. [Cross-cutting analysis](../features/cross-cutting-analysis.md) says what that adds to the container's verdict.

The verdict, the Summary and the report carry every **Analysis incomplete** row.

## Depth, sizes and counts

| Constant | Value | What it stops |
|---|---|---|
| `MAX_DEPTH` | 32 | Nesting without end: files opened one inside another, folders of an archive or a disk image, values of a property list |
| `MAX_UNCOMPRESSED` | 256 MiB | Decompression bombs: the output of one decompressed stream or archive member |
| `MAX_RATIO` | 100× | Zip bombs: a ZIP entry that declares a higher ratio is not listed, and a warning says so |
| `MAX_ENTRIES` | 10,000 | Entries listed from one archive |
| `MAX_AGGREGATE_ENTRIES` | 50,000 | Archive budget: entries listed from all the archives of one opened file |
| `MAX_AGGREGATE_DECOMPRESSED_BYTES` | 256 MiB | Archive budget: bytes unpacked from them |
| `MAX_FOLDER_ENTRIES` | 4,096 | Files and folders walked in a dropped folder: a note says when the list was cut |

- One archive budget covers an opened file and every archive inside it. The contents scan and each analysis by the MCP server have their own.
- It counts the bytes Loupe really unpacks, not the sizes an archive declares. Listing costs entries only.
- When it runs out, the files not reached are marked as such.
- Files stored without compression (RAR, ISO, TAR) are slices of the opened file. The contents scan's limits bound them.

## Documents

| Constant | Value | What it stops |
|---|---|---|
| `MAX_CONTAINER_TEXT` | 16 MiB | Unpacked content handed to YARA, for each kind: an Office or OpenDocument file's XML parts, its embedded objects, a PDF's object streams |
| `MAX_PART` (`container-yara.js`) | 4 MiB | One such part of an Office file: a larger one is skipped |
| `MAX_VBA_SOURCE` | 16 MiB | Macro source decompressed from one VBA project: modules past it are listed without source |
| `MAX_OBJECTS` (`ole-objects.js`) | 64 | Embedded OLE objects read from one document |
| `MAX_EMBEDDING_BYTES` (`ole-objects.js`) | 32 MiB | One embedded object: a larger one is skipped |

## File size by format

`MAX_FILE_BYTES_BY_DISPATCH` caps the file a format's parser accepts. It bounds the parser's work, not memory: the file is already in memory when it is checked.

| Cap | Formats |
|---|---|
| 1 GiB | ISO, DMG |
| 512 MiB | ZIP, TAR, gzip, 7z, RAR, cabinet, MSI, PKG, MSIX; CSV, EVTX, SQLite, PCAP |
| 256 MiB | PE, ELF, Mach-O; PDF; OneNote; JAR; browser extensions; npm packages; spreadsheets and presentations; JSON |
| 128 MiB | DOCX, DOC, ODT; EML, MSG; images; compiled AutoIt scripts; a format with no cap of its own (`_DEFAULT`) |
| 64 MiB | HTML, SVG, HTA, RTF, REG, MOF, XSLT, WebAssembly, compiled Python, plist, compiled AppleScript, OpenPGP |
| 16 MiB | INF, IQY / SLK, WSF, ClickOnce, SCF, `.library-ms`, LNK, X.509 certificates |
| 8 MiB | `.url`, ICS |

Plain text has no cap: it is the fallback.

## Time

| Constant | Value | What it stops |
|---|---|---|
| `TIMEOUT_MS` | 60 s | Reading the file into memory |
| `RENDERER_TIMEOUT_MS` | 30 s | The parser of one format |
| `WORKER_TIMEOUT_MS` | 5 min | One job in a worker (a background thread): YARA, indicator extraction, a Timeline parse |
| `ENCODED_WORKER_TIMEOUT_MS` | 60 s | The decoder pass over a file, its macros, a file inside, or scratchpad text |
| `SYNC_YARA_FALLBACK_MAX_BYTES` | 32 MiB | A YARA scan on the page's thread, where nothing can stop it |

- The first two are watchdogs. They cannot interrupt code stuck in a loop: they stop waiting for it.
- A worker deadline can: the worker is terminated mid-loop.
- A Timeline parse of a large file gets more time, up to 30 minutes.
- The page's thread does a worker's job only where the browser refuses workers (typically Firefox on `file://`) or a worker failed. There YARA skips a file over 32 MiB, and a note points to the YARA tab.
- Nothing can interrupt one regular expression call. So those that see file text, the bundled YARA rules' included, are tested to stay near linear on long runs: see [Regular expressions on file text](../dev/footguns-and-tripwires.md#regular-expressions-on-file-text).

## Decoding hidden content

These bound the search for encoded and obfuscated content ([Deobfuscation](../features/deobfuscation.md)). The script evaluators have [limits of their own](script-evaluator-limits.md).

| Constant | Value | What it stops |
|---|---|---|
| `ENCODED_INFLATE_MAX` | 16 MiB | One compressed stream inflated as a decoded layer: a larger one is not read |
| `ENCODED_INFLATE_TOTAL` | 32 MiB | All the layers inflated for one file, nested ones included |
| `FINDER_MAX_INPUT_BYTES` | 4 MiB | Text the slower finders read: a longer one is searched for Base64, hex, Base32 and compressed streams only |
| `FINDER_BUDGET_MS` | 2.5 s | Time the slower finders get for one file, all its layers together |
| `CARRIER_PROBE_MAX` (`decoders/base64-hex.js`) | 2,048 | Encoded runs that start like a compressed stream and are inflated a little to check them |
| `DEOBF_RESOLVE_MAX` | 64 KiB | The longest string a pattern decoder resolves for a script's variable or keeps on a finding |
| `DEOBF_KEEP_MAX` | 1 MiB | Decoded text all such findings of one file keep: past it each keeps a 256-character head |
| `REASSEMBLY_MAX_FINDINGS` | 64 | Decoded pieces stitched into one script |
| `REASSEMBLY_MAX_OUTPUT_BYTES` | 4 MiB | Length of the stitched script |
| `REASSEMBLY_MIN_COVERAGE`, `REASSEMBLY_MIN_FINDINGS_USED` | 5%, 2 | No stitched script below either: share of the text replaced, pieces used |

## Contents scan

These bound one contents scan, containers inside containers included.

| Constant | Value | What it bounds |
|---|---|---|
| `INNER_MAX_FILES` | 300 | Files analysed |
| `INNER_MAX_FILE_BYTES` | 32 MiB | One file: a larger one is not analysed here |
| `INNER_MAX_BYTES` | 192 MiB | All the files together |
| `INNER_MAX_DEPTH` | 3 | Levels of containers inside containers |
| `INNER_TIME_MS` | 90 s | The whole scan |
| `INNER_FILE_MS` | 30 s | One file: its analysis is stopped and the scan goes on |
| `INNER_TEXT_BYTES` | 2 MiB | Text of one file inside given to the indicator and decoder passes |

- When the scan stops at a limit, its status line names it.
- The files a Timeline shows are scanned the same way. One over the per-file limit is not read.
- A ZIP entry is inflated only as far as the per-file limit, so a header that understates its size gains nothing.
- A file with the same bytes as a file it is inside is not analysed again, so an archive that holds itself ends at its first copy.

## Report

| Constant | Value | What it bounds |
|---|---|---|
| `REPORT_MAX_NODES` | 2,000 | Artifacts in one report: the deepest are left out first |
| `REPORT_MAX_ROWS` | 300 | Detections, indicators, fact rows and children of one artifact, each |
| `REPORT_MAX_STRING` | 2,000 characters | One name, value or label |
| `REPORT_MAX_BODY` | 262,144 characters | One text body: a macro module, a decoded layer, a file's text |
| `REPORT_MAX_BYTES` | 8 MiB | The whole report as JSON |

- The contents scan keeps a report artifact for each file, not its findings. So these caps also bound what a scan holds in memory.
- Over the byte cap, the text bodies of the least severe files go first (the opened file's own last), then their detail.
- Each artifact counts what was cut from it in `truncated`.

## Scratchpad

| Constant | Value | What it bounds |
|---|---|---|
| `SCRATCH_MAX_BYTES` | 32 MiB | Output of one step: over it the step fails and the steps after it wait |
| `SCRATCH_MAX_STEPS` | 100 | Steps in one recipe |
| `SCRATCH_AUTO_BYTES` | 4 MiB | Text that **Auto**, the **Looks like** hints and the deobfuscation steps hand to the decoders |

- A decompression step is also under `MAX_UNCOMPRESSED`, and the decoder pass of **Auto** under its 60 s deadline.
- [Scratchpad](../features/scratchpad.md) says what it never does: run the text, or a slow regular expression.

## MCP server

The limits of `dist/loupe-mcp.js`. [The MCP server](mcp-server-security.md) says what it can reach and how it is isolated.

| Limit | Value | What it bounds |
|---|---|---|
| `--max-file-mb` | 64 MiB | The largest file analysed |
| `--timeout` | 120 s | One analysis |
| `--memory-mb` | 1 GiB | Memory of one analysis |
| `--cache` | 16 reports, 256 MiB | Reports kept in memory: the least recently used goes first |
| Search | 15 s | One search of a report |
| Message | 4 MiB | A longer protocol message is skipped unread |

- The four options show their defaults. The rest is fixed.
- The decoder pass runs in a thread of its own. Its 60 s deadline stops it there, and the rest of the analysis still reports.

## Heap-budget gate (Chromium-only)

A Timeline keeps every parsed cell in memory ([RowStore](../dev/renderer-contract.md#rowstore-container-contract)). Before a parse, Loupe projects the memory the rows will need and refuses a file that would not fit. These constants are in `RENDER_LIMITS`.

| Constant | Value | Meaning |
|---|---|---|
| `ROWSTORE_HEAP_BUDGET_FRACTION` | 0.6 | Share of the browser's heap limit the rows may take |
| `ROWSTORE_HEAP_OVERHEAD_FACTOR` | 1.6 | Projected memory of one file: its size times this |
| `TIMELINE_COMPOSITE_HEAP_OVERHEAD_FACTOR` | 2.2 | Projected memory of a merged Timeline: the sum of its files' sizes times this |
| `TIMELINE_SOURCE_CAP_SOFT` | 8 | Files in a merged Timeline before each new one brings a warning |
| `TIMELINE_SOURCE_CAP_HARD` | 16 | Files in a merged Timeline: one more is refused |
| `LARGE_FILE_THRESHOLD` | 200 MiB | A Timeline file this large is refused when no worker can parse it |

- **Chromium only.** The gate reads `performance.memory.jsHeapSizeLimit`, which Firefox and Safari do not have. There a parse goes ahead unprojected.
- **Timeline only.** A file that opens in the analyser is under its format's size cap instead.
- A refused file is not parsed, and a merge that would not fit is refused too. A message gives the memory needed and the memory available.
