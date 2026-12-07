# Workspace and scratchpad

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

## Workspace

`src/workspace.js` (`LoupeWorkspace`) is the list of open files, as
plain data. `src/app/app-workspace.js` renders the toolbar menu and
owns `_workspaceBeforeLoad`, which `_loadFile` calls first:

- `_loadFile(file, buf, { drill: true })` — drill-down inside the
  shown file. The workspace is untouched; `openInnerFile` passes it.
- `_loadFile(file, buf, { workspaceId })` — re-render that entry.
- Anything else is a new file. If an entry already has the same
  name, size, and mtime (as its own file, or as a source merged into
  a Timeline), that entry is shown instead. Otherwise the shown view
  is stashed and a new entry is added (cap 8; the oldest is dropped
  with a toast). `_loadFile` never merges.

Merging needs the merge intent: `_handleFiles(files, { merge: true })`,
sent by the "Add to this Timeline" half of the drop overlay (the
overlay splits only while a mergeable Timeline is shown) and by the
Timeline's **Add files** button. It calls `_timelineMergeFiles`, which
runs `_timelineAddFile` per file. Merges are queued one at a time and
belong to the Timeline shown when they were asked for (the view's
`_lineage`, kept across merge swaps). A merge that lands after its
Timeline was hidden or replaced is queued on that entry's snapshot
(`_timelineMergeStale`) and runs when the entry is shown again. A file
that can't merge (not a log, generic SQLite, no rows, other time axis,
source cap, heap budget, parse error) gets its own hidden entry with a
toast; a file already in the Timeline is skipped. Several merge-eligible
files dropped without the merge intent open as one new Timeline entry
(`_openTimelineSet`), or show the entry that holds exactly those files.

A Timeline entry owns `sources: [{ file, enabled }]`; `file` and `name`
follow the first source. `_syncWorkspaceTimeline` copies them from the
shown view after every merge, remove, split-out, and toggle. The chip
bar's ↗ (`_timelineSplitSource`) takes a source out and gives it its
own hidden entry.

A loose multi-file drop shows a "Dropped files (N)" list (`FolderFile`
with `_loupeLooseDrop`, mirrored as `_fileMeta.looseDrop`). The list is
never a workspace entry. While it is shown at the top level,
`openInnerFile` pushes it as a nav frame and loads the chosen file with
`{ fromPicker: true }`, which adds an entry with `rootDepth: 1` (its own
file sits one level below the list). A file already in the workspace is
switched to instead. Jumping back to the list leaves no entry shown.
Real folders and archives still drill down.

Top-level ingress must not call `_resetNavStack()` before `_loadFile`;
`_workspaceBeforeLoad` resets it after stashing the shown view, so a
drilled-in view keeps its parent frames.

Stashed analyser views keep the detached page and buffer, so only the
3 most recently hidden keep one (`MAX_LIVE_VIEWS`); older entries
re-render from their `File`. A hidden Timeline keeps its source list
(with enabled flags). The most recently hidden one
(`MAX_LIVE_TIMELINES`) also keeps its detached `TimelineView`
(`suspend()` / `resume()`), so its query, filters and extracted columns
survive, when its post-mount work has finished and its files total at
most `MAX_LIVE_TIMELINE_BYTES` (64 MiB). Others are torn down and
re-parsed and re-merged when shown again (`_replayTimelineMerges`).
`LoupeWorkspace` calls the `onDropView` hook when it drops a snapshot,
and the App destroys a detached view there. Hiding a Timeline that is
still mounting keeps its file and queued merges in the snapshot. A
file opened from a Timeline's verdict strip sits above the Timeline on
the nav stack the same way: hiding it keeps the entry a Timeline. A
Timeline opened by drill-down (a CSV inside a ZIP) stays under its
parent's entry: the snapshot also keeps the parent nav frames, so it
counts against the cap, and switching back reopens it as a drill with
the same breadcrumbs. `_clearFile()` empties the workspace unless called
with `{ keepWorkspace: true }` (✕ and failed loads).

## Scratchpad

The scratchpad is three files. `src/scratch-ops.js` (`ScratchOps`) holds
the operations: pure functions from text or bytes to text or bytes.
`src/scratch-recipe.js` (`ScratchRecipe`) is the recipe engine, pure as
well: `run(recipe, prev)` applies the steps in order (an unchanged step
on an unchanged input reuses its last result), applies a step's `scope`
(the selection it works on, found again by its text if it moved) and its
`edit` (the analyst's hand edits, as splices that find their place again
by the text they replaced), and `auto(value)` turns the decoder pass's
findings into steps. Neither touches the DOM, so both are unit-tested
and could back an MCP tool. `src/app/app-scratchpad.js` is the view.

A scratchpad is a workspace entry of kind `'scratchpad'` with its
session on `entry.scratch`, shown in `#scratch-root` while
`body.has-scratchpad` hides the viewer and sidebar (the Timeline's
arrangement). `_stashShownEntry` and `_switchWorkspaceEntry` know it.
**Open in analyser** pushes the scratchpad as a nav frame
(`state.scratch`) and loads the output with
`{ drill: true, analyse: true }`; `_restoreNavFrame` hands that frame to
`_scratchRestoreFrame`. Auto's decoder pass runs in the encoded worker
on its own channel (`WorkerManager.runEncoded(…, 'scratch')`), so it
neither cancels nor waits for a file's analysis; the test API's idle
wait waits for the chain (`_scratchRunP`) and pending debounce timers
(`_scratchTimers`).

A step's card is built once and kept, the same element, until the step
is removed: `_scratchRenderSteps` reconciles `s.cards` (by step id) with
the recipe and re-orders by moving the fewest nodes, never the one that
holds focus when another will do, so a card's scroll, caret, selection,
hand-set height and focus survive adding, removing and moving steps.
Anything that shows a card's position (its number, labels with it) is
written by `_scratchPaintResult`, and a handler finds its step's index
when it runs (`_scratchIndex`), not when it was built. `_scratchHide`
keeps the scroll of every box, the focused element and its selection on
the session (`s.view`); `_scratchShow` puts them back.

A card is its head, its parameters, its output and its foot
(`.sp-out-bar`), in that order, and nothing above the output changes
once the card is built: the step's state (`.sp-step-status`) is on the
left of the foot, under the output, and the selection actions
(`.sp-selbar`, one row for the scratchpad, built once) take its place
while the focused text area has a selection; the foot then sticks to
the bottom of the column. `_scratchPaintResult` paints a step's state:
a new value replaces the text in place (`_scratchShowValue` keeps the
box while the kind of value is the same); without one (an error, a
parameter it needs, waiting, not run yet) the last output stays,
`is-stale`, read-only. A step a run will run again is stale from the
moment the run is asked for (`_scratchRun`, or typing in a box before
it): `ScratchRecipe.firstToRun` says which, `s.staleFrom` holds it until
the run's `onStep` reaches each step, and `_scratchOutput` (Copy,
Download, Open, Auto, the side panel) gives no value for those steps.
The side panel is stale with them, and also when it lists the input
and the input changed. One box is not stale while its own hand edit
is run (`s.held`); any other change that replaces that run makes it
stale too. A result shown again (an edit undone before its run reached
the step) is written back into a text area that holds an edit. The
selection actions, and the picker they open, go when their box
goes stale. Every output box fits its text, 3 to 16 lines
(`_scratchFit`): the box itself is set to its least height and its
`scrollHeight` read, which lays the text out once, as showing it does;
`scrollbar-gutter: stable` keeps its width, so the height that follows
does not wrap it again. That happens after a pause in typing and when a
run changes its text: then with every box the run changed, just before
the next frame (`_scratchFitSoon`), so that all the new texts are laid
out together and the run does not stop to paint after each step. Never
on focus. A preview or hex dump holds its text in a block of its own
(`.sp-pre-body`), so a new height does not lay it out again. The
expand button and a height set with the resize grip are kept on the
session by step id (`s.sizes`); a box painted while the scratchpad is
off screen is fitted when it comes back (`s.fitLater`).
