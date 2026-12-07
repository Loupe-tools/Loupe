# The contents scan

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

A container's verdict includes what it holds. After a file that lists
`findings._innerFiles` is shown, `src/app/app-inner-scan.js` analyses
each member in the background and writes `findings.inner.items` (one
`{ path, status, tier, reason, … }` per member), which `Verdict.compute`
reads. Nested containers are followed `INNER_MAX_DEPTH` levels; a member
with the same bytes as a file above it (the shown file, the nav stack,
its parent members) is listed and skipped (`depth`).

- **Listing members.** In `analyzeForSecurity`, set
  `findings._innerFiles = [InnerFiles.entry(path, size, read), …]`
  (`src/inner-files.js`); an executable's readers go through
  `ExeContents.apply`, which appends and tags each member with its
  `source`. `read()` returns the member's bytes (or a
  Promise, or null when it cannot be read). `path` must match the row:
  the `ArchiveTree` entry path, or a `data-inner-path` attribute on any
  other element that names the member. Pass `verdicts: true` to
  `ArchiveTree.render` for the Verdict column. `InnerFiles.fromZip(zip,
  skip?)` lists a JSZip archive; `InnerFiles.uniquePaths(names)` numbers
  repeated names.
- **What to list.** Every member the view shows as a file. One Loupe
  cannot unpack is listed with `InnerFiles.skipped(path, size, why)`:
  `unsupported` (a 7z member, an LZX folder, a compression method Loupe
  does not unpack), `encrypted`, or `payload` (the program an installer
  installs), so its row says "not analysed" and why instead of showing
  nothing. One whose bytes should come out but do not (damaged data) is
  `InnerFiles.unreadable(path, size)`: that makes the container medium
  (its analysis is incomplete), as does a member whose analysis failed.
  A `read()` that returns null says the data is damaged; one that stops
  for any other reason throws `InnerFiles.stop(why, message)`, `why` a
  key of `InnerFiles.WHY` (`unpacktime` for the reader's own time limit,
  `budget` for the load's decode budget, `limit` for another of the
  load's limits, `unsupported`, `encrypted`), and its row names that.
  Set `owner` on an entry to the object that reads it: while the scan
  analyses the member (and what is inside it) it is on
  `InnerFiles.active`, and `InnerFiles.holding(owner, n)` tells the
  reader to keep the state its next member needs.
  A member the container's own analysis reads as part of the whole (a
  JAR's classes, an MSI's tables) is left out.
- **ZIP views.** `RenderRoute` adds to `_innerFiles` what only another
  ZIP reader shows (`src/zip-recover.js`): another archive in the file,
  entries the central directory does not list (found in the gaps between
  listed entries, or by the walk a streaming reader makes), entries a
  streaming reader reads as other bytes, the entries of a second central
  directory, the other copies of a duplicated name (as JSZip files names:
  `./a` is `a`), the archive appended to a file of any other format, the
  bytes before or after an archive. It also adds the binary parts of an
  Office document saved as text (`src/office-flat.js`: flat OPC, Word 2003
  XML, MHT) to a text renderer's findings. Their paths are bracketed
  (`[archive at byte 0]`); no tree row names them, so they show in the
  sidebar, the report and the Summary.
- **Packages.** Browser extensions, MSIX / APPX and npm packages list
  every file but the ones their own analysis reads (manifest, signature,
  block map), ordered by
  `InnerFiles.codeFirst` (scripts, pages and binaries, then other text,
  then images, fonts and media) so their code is analysed when the
  package has more files than `INNER_MAX_FILES`. Their scripts and
  binaries are ordinary library code, so the per-file checks must not
  rate library code high: measure a rule or a container change on real,
  benign packages (`scripts/misc/verdict_corpus_browser.js` prints what
  the scan flagged inside each file).
- **Analysis without a view.** `_innerAnalyze` runs `RenderRoute.run` on
  a shadow of the App whose `_headless` flag makes the dispatch handler
  return after `analyzeForSecurity`; then YARA and the decoder pass run
  on the `yaraInner` / `encodedInner` worker channels, the indicator
  sweep runs over the text the scan has (a text format's own text, or
  `_viewText`, plus the VBA source; on the `iocExtractInner` channel past
  256 KB) and the decoded payloads' indicators
  are merged as `_loadFile` merges them, and the rule hits last (as a
  shown file gets them). A handler must
  therefore do all its analysis before its `if (this._headless) return`,
  and `analyzeForSecurity` must not write to the live App (use the
  `findings` it returns). `_analyseFile` wraps the same path into the
  report of one file with no view at all; it is how the Node build
  analyses everything ([The Node build](node-build.md)).
- **What it keeps.** The row (`{ path, status, tier, reason, drivers,
  … }`) and the file's report node (`item.report`, see [The
  report](report-and-summary.md#the-report)). The member's `findings` (buffers, parsed
  structures) are dropped once the node is captured.
- **Same verdict as when opened.** YARA scans
  `currentResult.yaraBuffer`, else the file's text, else its bytes. A
  renderer whose view scans some other text (a package's manifest) sets
  `findings._viewText` to it. `corpus.spec.ts` drops every fixture as
  one pile and compares each scan tier with the tier in the fixture's
  `expected.jsonl` record (the one it shows when opened); a difference
  fails.
- **Lifetime.** One scan at a time, tied to the container's `findings`.
  It runs while that container is shown, is a parent of what is shown,
  or sits in a hidden workspace entry, and pauses while a file is
  loading. `_innerScanKick` (end of `_loadFile` and `_restoreNavFrame`)
  starts or resumes it.
- **A Timeline's files.** A Timeline is a view of rows with no findings
  of its own; `src/app/app-timeline-verdict.js` makes the files it shows
  the members of a findings object that stands for it
  (`view._verdictFindings`, flagged `_timeline`, `app.findings` while it
  is shown). `_timelineVerdictAttach` runs when a Timeline mounts
  (`_loadFileInTimeline`), takes over from another (`_swapTimelineView`:
  a merge or a removed source; the object moves on, a new file is added,
  a removed one dropped) or comes back (`_showLiveTimeline`, Back). Each
  entry reads its `File` again (the Timeline's worker owns the parsed
  buffer). The scan starts only after the Timeline has painted and its
  auto-extract / GeoIP work has settled, on an idle callback
  (`_timelineVerdictSchedule`, `_timelineVerdictJob` until then; the
  test API's idle wait waits for both). Such a scan is alive only while
  that Timeline is on screen or on the nav stack: `TimelineView.destroy`
  / `suspend` call `_timelineVerdictLeave`, which drops a pending start
  and stops it otherwise. Its results are published to the `.tl-verdict`
  strip above the Timeline (medium or above only, nothing while it runs)
  instead of the sidebar. **Open in analyser** (`_timelineOpenSource`)
  pushes a nav frame carrying the suspended view (`state.timeline`) and
  loads the file with `{ drill: true, analyse: true }` (`analyse` skips
  the Timeline route); `_restoreNavFrame` hands such a frame to
  `_timelineRestoreFrame`. `_buildReport` builds the Timeline's report
  from it (format id `timeline`), and the Timeline's Summarize writes
  its section (`_timelineVerdictMarkdown`).
