# Parser Limits

[Loupe wiki](../README.md) › [SECURITY.md](../../SECURITY.md)

Parser Limits, in 4 pages: **Parser limits** · [Archive and codec limits](archive-and-codec-limits.md) · [Limits on what is read from programs](program-reader-limits.md) · [Script evaluator limits](script-evaluator-limits.md)

Centralised in `src/constants.js` as the `PARSER_LIMITS` and
`RENDER_LIMITS` constants. **`PARSER_LIMITS` is the safety envelope** —
raising weakens defences. **`RENDER_LIMITS` caps how much parsed data
the UI renders** — raising affects only completeness / memory.

| Limit | Value | Purpose |
|---|---|---|
| `MAX_DEPTH` | 32 | Recursion cap (archives, encoded-content chains, OLE structured-storage walks) |
| `MAX_UNCOMPRESSED` | 256 MB | Per-stream decompressed-size cap (zip-bomb defence). The companion `MAX_RATIO` (100×) bounds amplification independently — a 256 MB cap with a 100× ratio cap means a hostile archive needs at least 2.56 MB of compressed payload to reach the cap, exceeding what any drive-by drop-target trickle-feeds. |
| `MAX_RATIO` | 100× | Per-entry compression ratio cap (zip-bomb defence) |
| `ENCODED_INFLATE_MAX` | 16 MiB | A zlib / gzip / deflate stream the encoded-content scan finds in a file's bytes, or decodes from Base64 in its text, is inflated to at most this to be read as the next layer; past it the stream is not read. The input goes in a kilobyte at a time (`Decompressor.inflateBounded`), so a bomb (a few kilobytes of Base64 that inflate to hundreds of megabytes, then scanned again as text) costs a megabyte of work past the cap, not the 256 MB of `MAX_UNCOMPRESSED`. |
| `ENCODED_INFLATE_TOTAL` | 32 MiB | What the encoded-content scan inflates for one file in all, its nested layers included (`EncodedContentDetector._inflateCap`): each inflated layer is scanned again as text and kept on its finding, so forty small bombs in a megabyte of text would otherwise make 640 MiB of layers. Past it a stream is not inflated and the scan's budget finding says so. |
| `DEOBF_RESOLVE_MAX` / `DEOBF_KEEP_MAX` | 64 KiB / 1 MiB | The pattern decoders that resolve a script's variables without running it (`src/decoders/cmd-obfuscation.js`, `ps-mini-evaluator.js`, `bash-obfuscation.js` and the others whose candidates `_processCommandObfuscation` reads) run on the same files as the evaluators. An expansion is built only up to the candidate's own cap (8 KiB or 32× its source, as before), so `%a%` three hundred times after `set a=` a megabyte costs kilobytes, not 300 MB; a piece cut from a long expansion is copied, so it does not keep the expansion alive. `ps-mini-evaluator.js` resolves no value longer than `DEOBF_RESOLVE_MAX`: `+`, `-join`, `[string]::Join`, interpolation, `.Replace` and argument lists check the length before they build, and a `-split` pattern runs only when its worst case on the text is bounded (the screen the evaluators use). A finding keeps at most `DEOBF_RESOLVE_MAX` characters of decoded text and of the source it quotes, and a file's findings `DEOBF_KEEP_MAX` in all; past that each keeps a 256-character head. |
| `MAX_CONTAINER_TEXT` | 16 MB | Decompressed XML / text parts of an OOXML or OpenDocument file that are added to its YARA input; parts over 4 MB are skipped |
| Embedded OLE objects | 64 objects, 32 MB each | Per document, in `ole-objects.js`: RTF `\objdata`, `.doc` / `.xls` object storages, `.ppt` `ExOleObjStg` records (zlib, also bounded by the decompressor's output cap) and OOXML `embeddings/` parts. Larger objects are skipped; decoded object bytes added to the YARA input share the `MAX_CONTAINER_TEXT` budget |
| `MAX_VBA_SOURCE` | 16 MB | Decompressed VBA source per project, all modules together. MS-OVBA compression can amplify about 800×, and real projects are kilobytes; modules past the budget are listed with no source |
| `MAX_ENTRIES` | 10 000 | Archive entry-count cap |
| Archive budget (`MAX_AGGREGATE_*`) | 50 000 entries, 256 MiB decoded per load | One budget per top-level load (`App._archiveBudget`, reset with the decode budget; one per contents scan and per Node analysis), shared by every archive in it. Entries listed count against the entry cap. Bytes count what is actually unpacked and handed to the analysis (`ArchiveBudget.decoded`: 7z members, ZIP-family members the contents scan inflates), not the sizes headers declare: a listing passes no bytes, so an archive whose files declare gigabytes lists in full and extraction stops at the budget, the files not reached marked as such. Bytes decoded only to get past them (a solid 7z folder's bytes before a member, a folder decoded again) are work, charged to the decode budget and read under the clock, not here. Stored members (RAR stored, ISO, TAR) are slices of the file and are bounded by the contents scan's own byte cap |
| `TIMEOUT_MS` | 60 s | `ParserWatchdog` cap around the initial `file.arrayBuffer()` read |
| `RENDERER_TIMEOUT_MS` | 30 s | `ParserWatchdog` cap around each per-renderer dispatch handler. On expiry (or when the renderer throws), `render-route.js` resets partial state, falls back to `PlainTextRenderer`, and marks the analysis incomplete (`analysisIncomplete`): a row naming the format that could not be read and why, medium for a format that can carry active content, so a file whose parser failed is never rated lower than one whose parser succeeded |
| `WORKER_TIMEOUT_MS` | 5 min | Preemptive deadline on every `WorkerManager.run*` job (Timeline scales with file size, capped 30 min). On expiry the worker is `terminate()`-d — real preemption, since the JS engine is killed mid-iteration. A job stopped this way is never run again on the page's thread, which would freeze on the same input: the analysis says what did not finish (`App._workerTimedOut` → `analysisIncomplete`, medium: the verdict, headline, Summary and report carry it), and a Timeline parse stopped this way is an error. The synchronous in-tree path is only for workers that are unavailable (Firefox `file://`) or a worker that failed |
| `ENCODED_WORKER_TIMEOUT_MS` | 60 s | The decoder pass's own deadline (`WorkerManager.runEncoded`: the file, its macros, a contents-scan member, the scratchpad). Its budgets (the finders' 2.5 s, the script evaluators' steps and milliseconds, the inflate totals) add up to seconds; a pass still running after a minute is stuck where no budget reaches, and the file is reported without decoded content and with "the decoders … did not finish". Under the Node build's 120 s analysis limit, so the report comes back |
| Decoder finders (`FINDER_*`) | 4 MiB of text, 2.5 s | `FINDER_MAX_INPUT_BYTES`: a text larger than this skips the secondary finders (URL / entity / escape / char-array / script-obfuscation finders and the evaluators); the Base64 / hex / Base32 / compressed-blob finders still run, and a `finder-budget` row says so. A carrier those finders keep on what it decodes to (`_carrierEvidence`) is judged on its first kilobyte, and at most 256 bytes of deflate input are inflated for it, to at most 4 KiB kept; a file's scan makes at most 2,048 such inflates (a run whose first deflate block cannot start a stream costs none), and a `finder-budget` row counts the runs left unchecked past them. `FINDER_BUDGET_MS`: the secondary finders' cumulative time across the recursion; once spent, the rest are skipped with the same row. Both apply in the encoded worker (mirrored in its shim) as on the page's thread |
| `SYNC_YARA_FALLBACK_MAX_BYTES` | 32 MiB | Auto-YARA buffer cap, **fallback-only**: enforced when the browser refuses `Worker(blob:)` and Loupe drops to the synchronous main-thread path (typically Firefox on `file://`). Worker scans are unbounded — `worker.terminate()` is true preemption |
| `MAX_FILE_BYTES_BY_DISPATCH` | per-id table | Per-dispatch size cap consulted by `RenderRoute.run` *before* the renderer handler fires. PE/ELF/Mach-O/PDF: 256 MiB; archives + `pcap`: 512 MiB–1 GiB; lightweight markup/scripts: 8–64 MiB; `_DEFAULT` 128 MiB. Exceeding the cap routes to `PlainTextRenderer` and marks the analysis incomplete (the format, the size and the cap; medium for a format that can carry active content). The manual YARA tab still scans the unmodified buffer |
| `MAX_FOLDER_ENTRIES` | 4 096 | Drag-dropped folders, multi-file loose drops, and `webkitdirectory` picker selections are walked into a single synthetic `FolderFile` (`src/folder-file.js`) with a flat entry list. The walker stops at this cap and surfaces a visible `IOC.INFO` truncation row in the sidebar; the analyst is never silently shown a partial tree. The cap bounds memory + walk wall-clock — `webkitGetAsEntry()` is async per directory level, and a 100k-entry tree with deep nesting can easily run into the tens of seconds |
| Contents scan (`INNER_*`) | 300 files, 32 MiB per file, 192 MiB in total, 3 levels, 90 s, 30 s per file | The files inside a shown container (dropped files, an archive, an email's or a PDF's attachments, OneNote and OLE embedded files, what a JAR bundles, the files an MSI or PKG carries, the files of a browser extension, MSIX / APPX or npm package), and the files a Timeline shows, are analysed in the background with no click (`src/app/app-inner-scan.js`, `src/app/app-timeline-verdict.js`; a Timeline's file over the per-file cap is not read for it). An installer's payload (an MSI's embedded cabinet, a PKG's `Payload`) is listed but not analysed. `INNER_MAX_FILES`, `INNER_MAX_FILE_BYTES`, `INNER_MAX_BYTES`, `INNER_MAX_DEPTH` and `INNER_TIME_MS` bound one scan, nested containers included; `INNER_FILE_MS` bounds one file in it (past it the file's worker jobs are stopped and its row says it was not analysed); `INNER_TEXT_BYTES` (2 MiB) bounds the text given to the decoder pass per file. Files past a cap are marked "not analysed" on their row and the status line says which cap was reached. A ZIP member is inflated through a stream that stops once the output passes the per-file cap, so a header that understates its size cannot make the scan inflate more. Archive rows listed during the scan count against an aggregate budget of the scan's own (same 50 000 entries / 256 MiB as a shown file's). A member that will not come out says why on its row (`InnerFiles.stop`: an unsupported method, encryption, a spent budget, damage). A file with the same bytes as a file it is inside (the shown file, one above it on the nav stack, or the member that holds it) is listed and not analysed again, so a program that carries itself or an archive that holds itself ends at its first copy |
| Report (`REPORT_*`) | 2 000 nodes, 300 rows per list, 2 000 characters per string, 256 K characters per body, 8 MiB per report | The report of a file (`src/report-model.js`, **Copy report as JSON**) is a tree of what Loupe found in it. The contents scan keeps one report node per file it analyses, not the file's findings, so these caps bound what a scan holds in memory as well as the exported JSON. `REPORT_MAX_NODES` is filled level by level (deep nodes go first); `REPORT_MAX_ROWS` caps the detections, indicators, fact rows and children of one node; `REPORT_MAX_STRING` any one name, value or label; `REPORT_MAX_BODY` one text body (a macro module, a decoded layer, a file's text). Over `REPORT_MAX_BYTES` the bodies of the least severe files go first (the shown file's own last), then their detail. Whatever is cut is counted in the node's `truncated`. The scan applies the same byte cap to what it keeps, dropping the bodies of files rated no higher than the one arriving |
| Scratchpad (`SCRATCH_*`) | 32 MiB per step, 100 steps, 4 MiB for the decoders | The scratchpad (`src/scratch-recipe.js`, `src/scratch-ops.js`) applies fixed operations to text the analyst sends it; nothing in it runs that text (Loupe's deobfuscator steps read it with the analyser's own bounded decoders and evaluators, above). A step whose output passes `SCRATCH_MAX_BYTES` fails and the steps after it wait; decompression is also bounded by `MAX_UNCOMPRESSED`. `SCRATCH_AUTO_BYTES` bounds the text Auto, the hints and Loupe's deobfuscator steps hand to the decoders. The decoder pass of Auto runs in the encoded worker on its own channel (`WORKER_TIMEOUT_MS`); the other steps run on the page's thread one at a time, after a pause in typing, handing the event loop back between steps. User regular expressions go through `safeRegex`, and a pattern it warns about is refused too. The recipe and its text are held in memory with the workspace entry; nothing is written to storage |
| MCP server (`dist/loupe-mcp.js`) | 64 MiB per file, 120 s per file, 1 GiB of memory per analysis, 16 reports, 15 s per search, 4 MiB per message, the decoder pass in a thread of its own | Command-line options of the Node build (`--max-file-mb`, `--timeout`, `--memory-mb`, `--cache`); the others are fixed. A file is analysed in a worker thread, terminated at the time limit. `--memory-mb` caps the thread's heap, and separately how much resident memory the process may gain while it analyses one file (typed arrays and buffers lie outside the heap cap); past either, the thread is terminated. Reports are kept in memory only (least recently used goes first, 256 MiB in total). A protocol message longer than 4 MiB is skipped unread. A file's own text is not cut at `INNER_TEXT_BYTES` (as the page does not cut the text of the file it shows); the files inside it are, as in the page |

The two watchdog caps (`TIMEOUT_MS`, `RENDERER_TIMEOUT_MS`) cannot
interrupt a synchronous parser stuck mid-iteration — they only kill the
wrapping promise post-hoc. The worker timeout (`WORKER_TIMEOUT_MS`) is
the only preemptive cap because `worker.terminate()` kills the JS
engine itself. Nor can a budget interrupt one regular expression call,
which runs to its end however long that takes: a pattern that retries
every split of a long run of one character (two `\s*` around an optional
`(`, `\s+$` on a line of blanks, `<[^>]*>` on a file of `<`) turns a
megabyte of white space into minutes of one call. Every regular
expression in `src/` that can see file text, and every regex string of
the bundled YARA rules, is therefore held to (near-)linear time and a
bounded backtracking stack on long runs by
`tests/unit/regex-linear.test.js`, and the decoder pass as a whole by
`tests/unit/hostile-runs.test.js` ([CONTRIBUTING.md § Regular
expressions on file text](../dev/footguns-and-tripwires.md#regular-expressions-on-file-text)).
In the Node build the decoder pass runs in a thread of its own, so its
deadline can stop it there and the rest of the analysis still reports. `MAX_FILE_BYTES_BY_DISPATCH` guards parser CPU cost, not
memory pressure (memory pressure is covered separately by
`RENDER_LIMITS.HUGE_FILE_WARN`); the buffer is already in memory at
check time.

For the implementation contract see
[CONTRIBUTING.md § Renderer Contract](../dev/renderer-contract.md).

## Heap-budget gate (Chromium-only)

CSV / TSV / EVTX / SQLite payloads decode into a `RowStore` (flat
chunked typed-array container — see
[CONTRIBUTING.md § RowStore container contract](../dev/renderer-contract.md#rowstore-container-contract))
that holds every parsed cell on the JS heap until the user clears the
view. A 1 M-row CSV with ~80-character rows budgets about 880 MB.
That is enough to exhaust a 16 GB Chromium if the projection is ignored.

`src/app/timeline/timeline-router.js` consults Chromium's
non-standard `performance.memory.jsHeapSizeLimit` *before* the worker
starts streaming `rows-chunk` messages and rejects the parse with a
fail-soft toast if the projected RowStore exceeds the budget. Two
tunables in `RENDER_LIMITS`:

| Constant | Default | Meaning |
|---|---|---|
| `ROWSTORE_HEAP_BUDGET_FRACTION` | `0.6` | Maximum fraction of `jsHeapSizeLimit` the projected RowStore is allowed to occupy. |
| `ROWSTORE_HEAP_OVERHEAD_FACTOR` | `1.6` | Multiplier on the raw decoded-text byte size used to project the RowStore footprint (covers UTF-16 expansion + per-cell offset table). |
| `TIMELINE_COMPOSITE_HEAP_OVERHEAD_FACTOR` | `2.2` | Multiplier on the sum-of-`file.size` used to project the cumulative heap footprint of a merged Timeline (`_timelineAddFile` pre-flight). Higher than the single-file factor because each source keeps its own `baseStore` resident for fast toggle-off alongside the composite `store`, plus canonical column cells (string duplication for `__source` / …) and the `_sourceOfRow` / `_sourceEnabledBitmap` parallel arrays. |
| `TIMELINE_SOURCE_CAP_SOFT` / `TIMELINE_SOURCE_CAP_HARD` | `8` / `16` | Drop-to-add emits an advisory toast beyond soft; refuses beyond hard. Bounds the linear-across-sources cost of re-sort, chip-bar render, and per-source detections aggregation. |

The gate is **Chromium-only**: Firefox and Safari don't ship
`performance.memory`, and the parse proceeds without the projection.
This is intentional fail-soft behaviour — the gate is a DoS mitigation
for malicious or accidentally-huge CSVs, not a hard correctness
requirement; parses on browsers without the API simply rely on the
existing `MAX_FILE_BYTES_BY_DISPATCH` cap (`csv` ≈ 512 MiB) and the
OS-level OOM-killer.

The gate is also **Timeline-route only**: it lives in
`_loadFileInTimeline` and never sees files that take the regular
analyser pipeline (PE / ELF / Office / archive / image …), which have
radically different memory profiles. The non-Timeline path is bounded
by `LARGE_FILE_THRESHOLD` (200 MB → switch to chunked decode) and the
per-dispatch `MAX_FILE_BYTES_BY_DISPATCH` ceiling.

When the gate fires the load is cancelled before the worker spawns,
no partial RowStore is built, and the user sees an error toast:

> "File too large for available memory: <file MB> MB needs
>  ~<projected MB> MB but only ~<budget MB> MB heap is available.
>  Close other tabs or split the file before loading."
