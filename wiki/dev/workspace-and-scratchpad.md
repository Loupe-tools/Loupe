# Workspace and scratchpad

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

Two parts of the app's state: the workspace, which is the list of what is open, and the scratchpad, which is one kind of entry in it. What a user sees is on [The workspace](../features/user-interface.md#the-workspace) and [Scratchpad](../features/scratchpad.md).

## Workspace

One entry is shown, or none. `src/workspace.js` (`LoupeWorkspace`) holds the list as plain data; `src/app/app-workspace.js` decides what a load does to it, keeps a view that goes off screen, and draws the toolbar menu.

| `entry.kind` | What it is | What the entry holds |
|---|---|---|
| `'file'` | A file shown in the analyser | `file` |
| `'timeline'` | A Timeline of one file, or of several merged | `sources: [{ file, enabled }]`; `file` and `name` follow the first source |
| `'scratchpad'` | A [scratchpad](#scratchpad) | Its session, on `entry.scratch` |

The list holds 8 entries (`MAX_ENTRIES`). One more drops the oldest that is neither new nor shown, with a toast.

### What a load does

`_loadFile` (`src/app/app-load.js`) calls `_workspaceBeforeLoad(file, opts)` first. The first row that fits applies:

| Load | The workspace |
|---|---|
| `{ drill: true }` | Untouched: a drill-down inside the shown file |
| `{ workspaceId }` | That entry is shown and rendered again from its file |
| `{ fromPicker: true }` | A new entry for a file chosen from a **Dropped files** list, with `rootDepth: 1`: its file sits one level below the list |
| A **Dropped files** list (`file._loupeLooseDrop`) | The shown view is stashed ([hidden](#hidden-entries)); no entry is added |
| A file an entry already has | That entry is shown; nothing is loaded |
| Any other file | The shown view is stashed and a new entry is added |

- "Already has" is the same name, size and modified time (`LoupeWorkspace.findByFile`), as an entry's own file or as a source merged into a Timeline.
- Several logs dropped at once, without the merge intent, open as one Timeline entry (`_openTimelineSet`, from `_handleFiles`), or show the entry that holds exactly those files.
- From a **Dropped files** list, `openInnerFile` shows the entry that already has the chosen file instead of loading it.
- Going back to the list by its breadcrumb leaves no entry shown (`_workspaceAfterNavJump`).

### Workspace rules

1. **A drill-down loads with `_loadFile(file, buf, { drill: true })`**, or it adds a workspace entry. `App.openInnerFile` passes it ([the protocol](architecture.md#drill-down-the-open-inner-file-event-protocol)).
2. **`_loadFile` never merges.** Merging needs the merge intent: `_handleFiles(files, { merge: true })` (`src/app/app-core.js`), which runs `_timelineAddFile` for each file (`src/app/timeline/timeline-router.js`).
3. **Top-level ingress must not call `_resetNavStack()` before `_loadFile`.** `_workspaceBeforeLoad` resets the nav stack (the frames behind the breadcrumb) after it has stashed the shown view, so a drilled-in view keeps its parent frames.
4. **A Dropped files list is never an entry.** It is a `FolderFile` with `_loupeLooseDrop` (mirrored as `_fileMeta.looseDrop`). While it is shown at the top level, `openInnerFile` pushes it as a nav frame and loads the chosen file with `{ fromPicker: true }`. Real folders and archives drill down.
5. **`_clearFile()` empties the workspace.** Pass `{ keepWorkspace: true }` to hide the view and keep the list, as ✕ and a Timeline that fails to load do.
6. **After the shown Timeline's sources change, call `_syncWorkspaceTimeline()`.** It copies them onto the entry; every merge, remove, split-out and toggle calls it.

### Hidden entries

`_stashShownEntry` puts a snapshot of the shown view on `entry.view`; `_switchWorkspaceEntry` brings an entry back.

| Hidden entry | What it keeps | Coming back |
|---|---|---|
| Analyser view, one of the 3 hidden last (`MAX_LIVE_VIEWS`) | The detached page, the buffer and the nav stack | Put back as it was |
| Analyser view, older | Its `File` | Rendered again from the file |
| Timeline, the one hidden last (`MAX_LIVE_TIMELINES`) | Its sources and the detached `TimelineView` (`suspend()` / `resume()`): query, filters, extracted columns | Put back as it was |
| Any other Timeline | Its sources, with their enabled flags | Parsed and merged again (`_replayTimelineMerges`) |
| Scratchpad | Its session | Shown again (`_scratchSwitchTo`) |

- A Timeline keeps its view only when its post-mount work has finished and its files total at most `MAX_LIVE_TIMELINE_BYTES` (64 MiB).
- A view drilled in above the entry's own file never changes the entry's kind or files: a file opened from a Timeline's verdict strip, a Timeline opened from a CSV inside a ZIP.
- A hidden Timeline that was opened by drill-down keeps its parents' nav frames, so its snapshot counts toward `MAX_LIVE_VIEWS`. While the snapshot is kept, it comes back as a drill-down with the same breadcrumb.
- When `LoupeWorkspace` drops a snapshot it calls the `onDropView` hook, and the App destroys a detached view there (`_disposeWorkspaceView`).

### Merging into a Timeline

What a user sees: [Merging several logs](../features/timeline.md#merging-several-logs).

- **Two things send the merge intent**: the **Add to this Timeline** half of the drop overlay, and the Timeline's **Add files** button. The overlay splits only while a Timeline that can take a merge is shown.
- **Merges run one at a time.** Each belongs to the Timeline shown when it was asked for: the view's `_lineage`, kept across merge swaps.
- **A merge that lands after its Timeline was hidden or replaced** is queued on that entry's snapshot (`_timelineMergeStale`) and runs when the entry is shown again.
- **A file that cannot merge** gets its own hidden entry, with a toast. So does a source taken out with ↗ on the chip bar (`_timelineSplitSource`).

## Scratchpad

A scratchpad is a piece of text or bytes and a recipe: steps applied to it in order, each showing its output. Its session on `entry.scratch` holds the recipe, the results and the view.

| File | What it holds |
|---|---|
| `src/scratch-ops.js` (`ScratchOps`) | The operations: pure functions from text or bytes to text or bytes |
| `src/scratch-recipe.js` (`ScratchRecipe`) | The recipe engine, pure as well: `run(recipe, prev)` applies the steps, reusing the result of an unchanged step on an unchanged input; `auto(value)` turns what the decoders find into steps; `record`, `undo`, `redo` keep the undo history |
| `src/app/app-scratchpad.js` | The view |

- Its limits are `PARSER_LIMITS.SCRATCH_*`: [Scratchpad](../security/scan-and-tool-limits.md#scratchpad).
- It is shown in `#scratch-root` while `body.has-scratchpad` hides the viewer and the sidebar, as a Timeline is. `_stashShownEntry` and `_switchWorkspaceEntry` know it.

### A step's states

`ScratchRecipe.run` returns one result per step, and `_scratchPaintResult` paints it on the step's card:

| `status` | When | The card shows |
|---|---|---|
| `ok` | The operation returned a value | The new output, in place |
| `disabled` | The step is switched off | Its input, read-only |
| `error` | The step failed, or (`needs: true`) a parameter it cannot run without is empty | The last output, stale |
| `waiting` | A step before it has an error | The last output, stale |

- Stale is dimmed and read-only (`is-stale`): the text is no longer the step's output.
- A step that a run will run again (`ScratchRecipe.firstToRun`) is stale from the moment the run is asked for (`s.staleFrom`). The box whose hand edit made the run stays editable (`s.held`).

### Scratchpad rules

1. **Operations are fixed transformations: never evaluate the text as code** (`src/scratch-ops.js`): no `eval`, no `new Function`. The **Loupe: …** steps call Loupe's decoders and [script evaluators](script-evaluators.md) as they are, which work out what a script builds without running it. To add one: [Scratchpad operation](adding-things.md#scratchpad-operation).
2. **`ScratchOps` and `ScratchRecipe` never touch the DOM.** View code goes in `app-scratchpad.js`.
3. **Open in analyser is a drill-down.** `_scratchOpenOutput` pushes the scratchpad as a nav frame (`state.scratch`) and loads the output with `{ drill: true, analyse: true }` (`analyse` keeps a log or table out of the Timeline); `_restoreNavFrame` hands that frame to `_scratchRestoreFrame`.
4. **Read a step's output through `_scratchOutput`.** It gives no value for a stale step, so **Copy**, **Download**, **Open in analyser**, **Auto** and the side panel never use one.
5. **The full decoder pass runs in the encoded worker on its own channel**: `WorkerManager.runEncoded(…, 'scratch')`, from `_scratchScan`. **Auto** and the step **Loupe: decode every span in place** use it; it neither cancels nor waits for a file's analysis.
6. **Start a delayed call with `_scratchLater` or `_scratchBeforePaint`.** The test API's idle wait waits for those timers (`_scratchTimers`) and for the chain (`_scratchRunP`).
7. **A step's card is built once and kept** until the step is removed or its operation changes (`_scratchRenderSteps`, `s.cards` by step id), so its scroll, caret, selection, height and focus survive. `_scratchHide` and `_scratchShow` keep scroll, focus and selection while the scratchpad is hidden (`s.view`).
8. **A handler finds its step's index when it runs** (`_scratchIndex`), not when it was built. `_scratchPaintResult` writes whatever shows a card's position: its number and the labels with it.
9. **A step's state goes in the card's foot** (`.sp-out-bar`), under the output. Nothing above the output changes with it, so the output does not move.
10. **An output box fits its text, 3 to 16 lines** (`_scratchFit`), after a pause in typing and when a run changes its text. Never on focus.
11. **Record a history entry before each change to the steps** (`_scratchMark`, `ScratchRecipe.record`). Undo and redo restore the steps in place (`_scratchUndo`): cards follow by step id, and the chain re-runs through `_scratchRun`.
12. **The scratchpad's keys are one listener on the document** (`_scratchKey`), added by `_scratchShow` and removed by `_scratchHide`. A key that types in the focused field is never one of them; `_scratchIsMac` is the one test for macOS.
