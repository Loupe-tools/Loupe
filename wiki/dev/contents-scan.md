# The contents scan

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

A container's verdict includes what it holds. The contents scan (`src/app/app-inner-scan.js`) analyses each file inside a container in the background, without a view, and the container's verdict reads the results. The code calls a file inside a *member*.

- What a user sees: [Files inside files](../features/cross-cutting-analysis.md#files-inside-files).
- The limits (`PARSER_LIMITS.INNER_*`): [Contents scan](../security/scan-and-tool-limits.md#contents-scan).

```mermaid
flowchart TD
    list["The container lists its members<br/>findings._innerFiles"] --> kick["Its view is shown:<br/>the scan starts or resumes<br/>App._innerScanKick"]
    kick --> read["Take the next member<br/>entry.read()"]
    read -- "bytes" --> analyse["Analyse it without a view,<br/>on a shadow of the App<br/>App._innerAnalyze"]
    read -- "no bytes, or a limit is spent" --> skipped["Not analysed,<br/>with the reason"]
    analyse -- "it lists members too" --> nested["Scan those at the next level,<br/>after its siblings"]
    analyse --> item["One item per member:<br/>its row and its report node<br/>findings.inner.items"]
    nested --> item
    skipped --> item
    item --> verdict["The container's verdict<br/>Verdict.compute"]
```

- An item is `{ path, status, tier, reason, drivers, … }` plus the member's report node, `item.report` ([The report](report-and-summary.md#the-report)). The member's own `findings` are dropped.
- Containers inside containers are followed `INNER_MAX_DEPTH` levels. A member with the same bytes as a file it is inside is not analysed again (`depth`).

## The order

The order decides what is analysed before a limit of the scan is spent (`App._innerScanTree`).

| Rule | How |
|---|---|
| Level by level | A container's members, then those of the containers among them, and so on |
| Code first | Entries with a `rank` are read lowest first; `findings.inner.items` keeps the list's order |
| Over-cap last | `overCap` members come after the rest of a level |
| A container waits | Its item has its own verdict and `waiting`; `_innerFinish` completes it after its members |
| What waits | Its bytes and row; one keeps its `findings` (`InnerScan.KEEP`), the others are analysed again (`_innerAgain`) |
| A limit spent below the top | The container says how many members were not analysed; they get no item |

## A member entry

The scan knows a container only by its list:

```js
findings._innerFiles = [InnerFiles.entry(path, size, read), …];   // src/inner-files.js
```

| Field | What it is |
|---|---|
| `path` | The member's path in the container, unique within it |
| `size` | Its size in bytes once unpacked; 0 when unknown, as it is when only a header declares it |
| `read()` | Returns the member's bytes, or a Promise of them; `null` when the data is damaged |
| `name` | Optional: the file name to analyse it under, when that is not the last part of `path` |
| `skip` | A reason not to analyse it; `InnerFiles.skipped` sets it |
| `owner` | Optional: the object that reads the member out of the container |
| `rank`, `overCap` | Set by `rankCode` and `fromZip`: where the scan reads it among its container's members |
| `source`, `carried`, `ownData`, `scriptKind` | Set by a program's listing: [Program readers](program-readers.md) |

`InnerFiles.entry` takes `path`, `size` and `read`. Set an optional field on the entry it returns.

Helpers:

- `InnerFiles.fromZip(zip, skip?, { findings, label, codeFirst, rankCode })` lists every member of a JSZip archive, and says on `findings` what a read stopped on.
- `uniquePaths(names)` numbers repeated names.
- `codeFirst(list)` puts first what runs or carries files (scripts, programs, documents, shortcuts, installers, archives), then data, then media.

## Listing members

1. **List in `analyzeForSecurity`**, with `InnerFiles.entry`. A program's readers go through `ExeContents.apply` (`src/exe-contents.js`), which appends to the list and sets `source` on each member.
2. **List every member the view shows as a file.** Leave out what the container's own analysis reads as part of the whole: a JAR's classes, an MSI's tables.
3. **`path` is the path of the member's row**: the `ArchiveTree` entry path, or a `data-inner-path` attribute on any other element that names the member.
4. **Pass `verdicts: true` to `ArchiveTree.render`** for the **Verdict** column.
5. **A member Loupe cannot unpack is still listed**, as `InnerFiles.skipped(path, size, why)`. Its row says "not analysed" and why.
6. **A member whose bytes should come out but do not** (damaged data) is `InnerFiles.unreadable(path, size)`. It makes the container `medium`, as does a member whose analysis failed.
7. **`read()` returns `null` only for damaged data.** When it stops for any other reason it throws `InnerFiles.stop(why, message)`, and the row names that reason.
8. **`read()` bounds its own time.** The scan's per-file time limit covers the analysis, not the read. A reader that reaches its own time limit throws `InnerFiles.stop('unpacktime', …)`.
9. **A reader that keeps state between members sets `owner`** on its entries. While the scan analyses a member, the entry is on `InnerFiles.active`; `InnerFiles.holding(owner, n)` then tells the reader to keep the state its next member needs.
10. **Code first.** Browser extensions, MSIX / APPX and npm packages list their files in `InnerFiles.codeFirst` order. ZIP, JAR, TAR, ISO and cabinet listers keep their own order and mark each entry with `InnerFiles.rankCode`. A solid archive (7z) does neither: reading it out of order starts its decoder again.
11. **A declared size skips nothing.** The scan skips a member whose `size` is over `INNER_MAX_FILE_BYTES` before reading it, so give a size only when it is real. A ZIP member is read by `InnerFiles.readZipEntry`, which stops once what comes out passes the cap.
12. **A view that learns its members later calls `App._innerScanReplace(findings, entries)`**: a ZIP opened with a typed password. The scan drops that container's earlier results and starts on the new list. It does nothing unless `findings` is the shown file's.

`why` is a key of `InnerFiles.WHY`. A container gives one of these; the scan sets the others itself:

| `why` | What stopped the member | Given with |
|---|---|---|
| `unsupported` | A form Loupe does not unpack: an LZX folder, a compression method | `skipped`, `stop` |
| `encrypted` | Encryption | `skipped`, `stop` |
| `payload` | It is the program an installer installs | `skipped` |
| `unpacktime` | The reader's own time limit | `stop` |
| `budget` | The load's decode budget | `stop` |
| `limit` | Another of the load's limits | `skipped`, `stop` |
| `size` | What came out passed the per-file cap | `stop` |

## Members the renderer does not list

`RenderRoute` (`src/render-route.js`) adds members to the findings of whichever renderer ran:

- **`src/zip-recover.js`**: what only another ZIP reader shows ([A ZIP as its readers see it](../features/archives.md#a-zip-as-its-readers-see-it)). Their paths are bracketed: `[data after the archive]`. When a file of the archive already has that path, Loupe's member takes the next number: `[data after the archive 2]`.
- **`src/office-flat.js`**: the binary parts of an [Office document saved as text](../features/cross-cutting-analysis.md#office-documents-saved-as-text).

No tree row names these members: they show in the sidebar, the report and the Summary.

## Analysis without a view

`App._innerAnalyze` analyses one member:

- It runs `RenderRoute.run` on a shadow of the App: an object that inherits from it, with its own `findings` and `currentResult`.
- The shadow's `_headless` flag makes the dispatch handler return after `analyzeForSecurity`.
- YARA, the decoders and the indicator sweep then run. Their worker jobs use the scan's own channels (the `…Inner` channels of `src/worker-manager.js`).

1. **All analysis runs in `analyzeForSecurity`, or in the dispatch handler before `if (this._headless) return`** (`src/renderer-dispatch-factory.js`, or a handler written by hand in `src/app/app-load.js`). `render()` never runs here.
2. **`analyzeForSecurity` never writes to the live App.** It works on the `findings` it returns. Late work that calls `window.app.updateFindings(…)` first checks `window.app.findings === findings`, or a member writes into its container.
3. **A renderer whose view scans text that is not the file's own sets `findings._viewText`** to it (a package's manifest). The scan sweeps a text format's own text, or `_viewText`, plus the VBA source.
4. **YARA scans what it scans in an opened file**: `currentResult.yaraBuffer`, else that text, else the bytes.

`App._analyseFile` wraps the same path into the report of a file with no view. [The Node build](node-build.md) analyses every file through it.

## One scan at a time

A scan belongs to one container's `findings` object.

| When | The scan |
|---|---|
| A view is shown: the end of `_loadFile`, `_restoreNavFrame` | Starts, or resumes where it stopped (`_innerScanKick`) |
| A file is loading | Pauses |
| Another container is shown and has a scan to run | Stops (`_innerScanStop`) |
| Its container is no longer open | Stops; the items it finished stay on the `findings` |

1. **A container is open** while it is shown, is a parent of what is shown (on the nav stack, the breadcrumb trail), or sits in a hidden workspace entry (`_innerScanAlive`).
2. **A drill-down loads with `_loadFile(file, buf, { drill: true })`**, as `App.openInnerFile` does ([Drill-down](architecture.md#drill-down-the-open-inner-file-event-protocol)); without the option the load adds a workspace entry. The container stays on the nav stack and its scan goes on.

## A Timeline's files

A Timeline is a view of rows with no findings of its own. `src/app/app-timeline-verdict.js` makes the files it shows the members of a findings object that stands for it: `view._verdictFindings`, flagged `_timeline`, and `app.findings` while it is shown.

1. **Every path that shows a Timeline calls `_timelineVerdictAttach`**: a mount (`_loadFileInTimeline`), a takeover after a merge or a removed source (`_swapTimelineView`), a return (`_showLiveTimeline`, Back).
2. **A takeover hands the object on.** A new file gets an entry; a removed one loses its entry and its result.
3. **Each entry reads its `File` again**: the Timeline's worker owns the buffer it parsed.
4. **The scan starts on an idle callback**, once the Timeline has painted and its auto-extract and GeoIP work has settled (`_timelineVerdictSchedule`).
5. **The scan lives only while the Timeline is on screen or on the nav stack.** `TimelineView.destroy` and `suspend` call `_timelineVerdictLeave`, which drops a pending start and stops a scan whose Timeline is on neither.
6. **Results go to the `.tl-verdict` strip above the Timeline, not the sidebar**: files rated `medium` or above only, and no progress.
7. **Open in analyser** (`_timelineOpenSource`) pushes a nav frame that carries the suspended view (`state.timeline`) and loads the file with `{ drill: true, analyse: true }`; `analyse` skips the Timeline route. `_restoreNavFrame` hands that frame to `_timelineRestoreFrame`.
8. **`_buildReport` builds the Timeline's report from the same object** (format id `timeline`). The Timeline's **Summarize** writes its section with `_timelineVerdictMarkdown`.

## Checking a change

- **A member gets the verdict it shows when opened.** `tests/e2e-fixtures/corpus.spec.ts` drops every fixture as one pile and compares each scan tier with the tier in the fixture's `expected.jsonl` record. A difference fails: fix the scan or set `_viewText`, do not list an exception.
- **Library code must not rate high.** A package's scripts and binaries are ordinary library code: measure a rule or a container change on real, benign packages. `scripts/misc/verdict_corpus_browser.js` prints what the scan flagged inside each file.
