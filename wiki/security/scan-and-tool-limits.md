# Limits of the contents scan, the report and the tools

[Loupe wiki](../README.md) › [SECURITY.md](../../SECURITY.md)

Parser Limits, in 7 pages: [Parser limits](parser-limits.md) · **Contents scan, report and tools** · [Archive and codec limits](archive-and-codec-limits.md) · [Installer limits](installer-limits.md) · [Limits on what is read from programs](program-reader-limits.md) · [Readers on the page's thread](page-thread-reader-limits.md) · [Script evaluator limits](script-evaluator-limits.md)

The contents scan, the report, the scratchpad and the MCP server each work under limits of their own. [Parser limits](parser-limits.md) holds the limits every file is under, and says what a file shows when it reaches one.

Constants are in `PARSER_LIMITS` (`src/constants.js`).

## Contents scan

These bound one contents scan, containers inside containers included.

| Constant | Value | What it bounds |
|---|---|---|
| `INNER_MAX_FILES` | 300 | Files analysed |
| `INNER_MAX_FILE_BYTES` | 32 MiB | One file: a larger one is not analysed here |
| `INNER_MAX_BYTES` | 192 MiB | All the files together |
| `INNER_MAX_DEPTH` | 3 | Levels of containers inside containers |
| `INNER_TIME_MS` | 90 s | The whole scan: its own work, not the time it waits for a file that is loading |
| `INNER_FILE_MS` | 30 s | One file: its analysis is stopped and the scan goes on |
| `INNER_TEXT_BYTES` | 2 MiB | Text of one file inside given to the indicator and decoder passes: its row says when the rest was not searched |
| `INNER_OVER_CAP_MS` | 2 s | Reading the ZIP entries whose header declares more than the per-file limit, all of them in one scan |
| `INNER_STOPPED_WAIT_BYTES` | 64 MiB | Files waiting for their level that stopped scans keep, all of them in the tab together |

- When the scan stops at a limit, its status line names it, and the container's verdict says its analysis is incomplete (a note). That holds wherever in the tree the limit fell.
- The files a Timeline shows are scanned the same way. One over the per-file limit is not read.
- A ZIP entry is inflated only as far as the per-file limit, so a header that understates its size gains nothing.
- A size a ZIP header declares is never taken as the entry's: an entry that declares more than the limit is still read.
- Such an entry is tried after every other entry of its container, within `INNER_OVER_CAP_MS`. What a read of one that is too large unpacked counts against no budget the other entries draw on.
- Once `INNER_OVER_CAP_MS` is spent, the rest of them are too large to analyse here.
- A file with the same bytes as a file it is inside is not analysed again, so an archive that holds itself ends at its first copy.
- A container's files are read in its turn and wait as copies within the scan's 192 MiB. The container's own parsed state is let go before the next file is analysed.
- A scan stopped by a drill-down or a hidden workspace view keeps its waiting files only within `INNER_STOPPED_WAIT_BYTES`. A scan that would need more starts again when its file is shown, after giving back what its first run took from the load's budgets.
- The program an installer installs (an MSI's embedded cabinet, a PKG's `Payload`) is listed, and not analysed here.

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
| `SCRATCH_AUTO_BYTES` | 4 MiB | Text that **Auto** and the **Loupe: …** steps hand to the decoders: a longer one is refused |
| `SCRATCH_HISTORY_BYTES` | 64 MiB | What one scratchpad's undo history holds: every string (2 bytes a character) and byte array of its entries, a replaced input among them |

- A decompression step is also under `MAX_UNCOMPRESSED`, and the decoder pass of **Auto** under its 60 s deadline.
- The undo history also keeps at most 100 entries, the oldest going one for one. A change or a redo past the byte budget drops the oldest entries and says how many; one whose own entry is over the budget empties the history and says it cannot be undone.
- An undo drops no undo entry: its redo entry is kept only beside all the history holds.
- An undo or redo whose own entry does not fit drops it and the entries behind it, never those of the other side, and says how many went.
- [Scratchpad](../features/scratchpad.md) says what it never does (run the text, store it) and how it refuses a slow regular expression.

## MCP server

The limits of `dist/loupe-mcp.js`. [The MCP server](mcp-server-security.md) says what it can reach and how it is isolated.

| Limit | Value | What it bounds |
|---|---|---|
| `--max-file-mb` | 64 MiB | The largest file analysed |
| `--timeout` | 120 s | One analysis |
| `--memory-mb` | 1 GiB | Memory of one analysis |
| `--cache` | 16 reports, 256 MiB | Reports kept in memory: the least recently used goes first |
| Search | 15 s | One search of a report |
| Rows | 30 s | One `loupe_rows` call, the parse and the query together |
| Rows read | 1,000,000 | Rows of one log or table (`MAX_TIMELINE_ROWS`, as the Timeline): the rest are counted, not queried |
| Values counted | 50,000 | Different values one `count_by` holds at a time, each by its first 200 characters: every frequent value is still counted exactly |
| Wrapped CloudTrail | 85% of `--memory-mb` | What parsing one such file whole is reckoned to take: a file past it is refused |
| Message | 4 MiB | A longer protocol message is skipped unread |
| Batch | 100 requests, 8 MiB of answers | Requests past either are not run, and each gets an error that says why |

- The four options show their defaults. The rest is fixed, the cache's 256 MiB included.
- The decoder pass runs in a thread of its own. Its 60 s deadline stops it there, and the rest of the analysis still reports.
- The text of the analysed file itself is not cut at `INNER_TEXT_BYTES`. The text of the files inside it is.
