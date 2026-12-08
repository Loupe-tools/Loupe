# Footguns Cheat-Sheet

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

The rules every change must keep. **Read them before opening a pull request.**

A gate is a step of `python make.py` that fails when its rule is broken ([Gates and build steps](gates.md)). The third column names the gate or test, or says what goes wrong when nothing checks the rule.

| # | Rule | What catches it | Detail |
|---|---|---|---|
| 1 | **Never edit or commit `docs/index.html`.** It is built from `src/`. | Git ignores it, and the next build replaces an edit | [Build artefacts](footguns-and-tripwires.md#build-artefacts--source-of-truth) |
| 2 | **No `eval`, no `new Function`, no network, no inline handler or `javascript:` URL.** Find another way; never relax the CSP. | The CSP refuses them at run time. `python make.py lint` fails `eval` and `new Function`. | [Content-Security-Policy](../security/content-security-policy.md) |
| 3 | **An IOC's `type` is an `IOC.*` constant** (`src/constants.js`), never a string such as `'url'`. | Gate `bare-ioc-types`, for a string `type:` on a line with `severity:` | [IOC conventions](ioc-conventions.md#ioc-push-helpers--checklist) |
| 4 | **Add an IOC with `pushIOC()`**, never with `.push(` onto `interestingStrings` or `externalRefs`. Pass `_noDomainSibling: true` on a URL whose domain you have already pushed. | Gate `pushioc-only` | [IOC conventions](ioc-conventions.md#ioc-push-helpers--checklist) |
| 5 | **Never write `findings.risk = 'high'`.** Start at `'low'` and raise with `escalateRisk(findings, tier)`. | Gate `risk-pre-stamp` | [Risk tier calibration](risk-tier-calibration.md#the-rules) |
| 6 | **`container._rawText = lfNormalize(...)`** (`src/constants.js`). Without it, click-to-focus drifts after the first CR. | Gate `raw-text-lf` | [Renderer contract](renderer-contract.md#the-five-rules) |
| 7 | **Compile a pattern the user typed with `safeRegex(...)`.** Any other `new RegExp(...)` has a marker such as `/* safeRegex: builtin */` on its line or the 3 above. | Gate `regex` | [Regex Safety](footguns-and-tripwires.md#regex-safety) |
| 8 | **No comments in a `.yar` file.** `meta:` holds only `description`, `severity`, `category`, `mitre` and `applies_to`, in that order. | Gate `yara-lint`; `python scripts/lint_yara.py --fix` repairs what is safe | [YARA rule](adding-things.md#yara-rule) |
| 9 | **A `localStorage` key starts with `loupe_`** and has a row on the Persistence Keys page. | Nothing checks the name or the row. Gate `storage-access` keeps `localStorage` inside `src/storage.js`. | [Persistence Keys](persistence-keys.md#adding-a-key) |
| 10 | **Preview markup from a file with `SandboxPreview.create()`** (`src/sandbox-preview.js`). Never build an `<iframe sandbox>` by hand. | Nothing: a hand-built frame drifts from the shared sandbox and inner CSP | [Iframe sandbox helper](architecture.md#iframe-sandbox-helper) |
| 11 | **Start a worker through `WorkerManager`** (`src/worker-manager.js`) only. | Gate `worker-spawn`, for a `new Worker(` outside that file and `src/workers/*.worker.js` | [Worker subsystem](workers-and-yara.md#worker-subsystem) |
| 12 | **Download a file through `FileDownload.*`** (`src/file-download.js`) only. Never call `URL.createObjectURL` yourself. | Gate `chokepoint-apis`, for a `URL.createObjectURL(` outside its allowed files | [Export format](adding-things.md#export-format) |
| 13 | **A new dispatch id gets its own row in `PARSER_LIMITS.MAX_FILE_BYTES_BY_DISPATCH`** (`src/constants.js`). `_DEFAULT` (128 MiB) rarely suits an archive, a disk image or an executable. | Gate `dispatch-sync` | [Renderer registry](renderer-contract.md#renderer-registry) |
| 14 | **Say what was not read.** An analyser that cannot read the structure it recognised calls `analysisIncomplete(findings, what, why, severity)` (`src/constants.js`). | `tests/unit/damage-invariant.test.js`, on the binary fixtures. Elsewhere nothing: the file reads as "nothing found". | [Analysis incomplete](risk-tier-calibration.md#analysis-incomplete) |
| 15 | **No empty `catch (e) {}` in the load chain** (`src/app/app-load.js`, `src/app/app-yara.js`). Call `App._reportNonFatal(where, err, opts?)` (`src/app/app-core.js`). | Gate `silent-catch` | [Renderer conventions](footguns-and-tripwires.md#renderer-conventions) |
| 16 | **Only `App._setRenderResult(result)` raises `_renderEpoch`.** It replaces `currentResult` in the same step. | `tests/unit/app-load-set-render-result.test.js` for `app-load.js`, `tests/unit/render-route.test.js` for `_orphanInFlight`. Elsewhere nothing: a blank page, or an old load that writes into the next file's result. | [Render-epoch contract](architecture.md#render-epoch-contract) |
| 17 | **A renderer finishes within `PARSER_LIMITS.RENDERER_TIMEOUT_MS` (30 s).** Heavy work the user may not need waits for a click; it does not run in `render()`. | The watchdog: past 30 s the file opens as plain text, marked analysis incomplete | [Long-running renderers](architecture.md#long-running-renderers) |
| 18 | **A buffer sent to a worker is transferred.** The worker owns it: read the `File` again if the main thread still needs the bytes. | Nothing: the main thread can no longer read the buffer | [Worker subsystem](workers-and-yara.md#worker-subsystem) |
| 19 | **The build is deterministic.** No `datetime.now()` (only the version string comes from a time), file-system order, random ID, machine path, or unsorted dict or set. | `tests/unit/node-mcp-contract.test.js`, which builds the Node build twice and compares. Nothing compares two builds of the page: a release rebuilt from its source gets another hash. | [Determinism](footguns-and-tripwires.md#determinism-scriptsbuildpy-and-anything-it-calls) |
| 20 | **`_DETECTOR_FILES` (`scripts/build/js_sources.py`) keeps its order:** the class root `src/encoded-content-detector.js` before every helper. A helper attaches with `Object.assign(EncodedContentDetector.prototype, {...})` and never depends on another helper's load order. | Nothing: the page throws as it loads | [Build artefacts](footguns-and-tripwires.md#build-artefacts--source-of-truth) |
| 21 | **A merged Timeline's `_sources`, `_sourceOfRow` and `_sourceEnabledBitmap` change together.** Only `TimelineView.fromSources(sources)` builds the view; only `_timelineAddFile` and `_timelineRemountFromSources` change its sources. | Gate `timeline-contract`, only for a file of `src/app/timeline/` that assigns one of the three: `timeline-view.js` may, and `timeline-sources-bar.js` the bitmap | [Merged Timelines](#merged-timelines) |

## Merged Timelines

Rule 21 in full, for a Timeline that shows several files ([Merging several logs](../features/timeline.md#merging-several-logs)). The code is in `src/app/timeline/`.

- **`_sources` is `null` for a single file.** Otherwise it is a `SourceRecord[]`, and `_sourceOfRow` and `_sourceEnabledBitmap` are each `store.rowCount` long.
- **Change one of the three alone** and the filter no longer matches the rows.
- **The canonical columns are the nine of `TIMELINE_CANONICAL_COLS`** (`src/constants.js`): `__source`, `Timestamp`, `Host`, `User`, `EventID`, `Severity`, `Category`, `SourceIP`, `DestIP`. They hold short identifier values only.
- **Wide text stays in the source's own columns**, under its own name: command lines, message bodies, EVTX Event Data, user-agent strings.
- **The format is not a canonical column.** `__source` and the format label on the source's chip already give it.
- **A source's colour is never stored on its `SourceRecord`.** `timelineSourceColor(idx)` derives it from the source's place in `view._sources`, so chips and rows agree when a source is added or removed.

| File | Holds |
|---|---|
| `timeline-mapper.js` | Each format's values for the canonical columns |
| `timeline-composite.js` | The merged RowStore, the time merge and the bitmap |

To add a Timeline format:

1. A tokeniser and its column list in `timeline-parser-helpers.js`.
2. A mapper entry in `timeline-mapper.js`: short identifier fields go to canonical columns, everything else stays in the source's own columns.
3. Its kind in `TIMELINE_MERGE_ELIGIBLE_KINDS` (`src/constants.js`), if it can merge.
