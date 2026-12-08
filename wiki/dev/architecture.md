# Architecture & Signal Chain

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

The parts of Loupe on one map, how a file travels from the drop to the sidebar, and the contracts a change to that path must keep. A renderer is the class that reads one format and builds its view; its own rules are in the [Renderer contract](renderer-contract.md).

## The parts

What takes a file in, what analyses it, and where the result goes. Each analysis adds to one object, the file's findings; the verdict, the sidebar, the report and the exports read it.

```mermaid
flowchart TD
    file["A file arrives:<br/>drop, picker<br/>or paste"] --> load["Load one file<br/>App._loadFile"]
    scratch["Scratchpad"] -. "a step's output" .-> load
    load -- "a log or a table" --> timeline["Timeline view"]
    load -- "anything else" --> renderer["Detect the<br/>format, run<br/>its renderer"]
    renderer --> passes["Indicators,<br/>decoders,<br/>YARA"]
    renderer -- "files inside" --> scan["Contents scan"]
    timeline -- "its files" --> scan
    renderer --> findings["Findings and<br/>the verdict"]
    passes --> findings
    scan --> findings
    findings --> sidebar["Sidebar, or a<br/>strip above<br/>the Timeline"]
    findings --> report["Report:<br/>the Summary,<br/>MCP server"]
    findings --> exports["IOC lists,<br/>STIX, MISP"]
```

The [signal chain](#signal-chain-ingress--render--sidebar) below follows the path from the drop to the contents scan step by step, with the code of each step. The other parts:

| Part | Code | Detail |
|---|---|---|
| Scratchpad | `src/app/app-scratchpad.js` | [Scratchpad](workspace-and-scratchpad.md#scratchpad) |
| Findings and the verdict | `app.findings`, `src/verdict.js` | [Risk tier calibration](risk-tier-calibration.md) |
| Report and Summary | `src/report-model.js`, `src/report-markdown.js` | [The report and the Summary](report-and-summary.md) |
| MCP server | `src/node/` | [The Node build](node-build.md) |
| IOC lists, STIX, MISP | `src/app/app-ui.js` | [Exports](../features/exports.md) |

What the map leaves out:

- The workspace: the list of open files, and which one is shown ([Workspace](workspace-and-scratchpad.md#workspace)).
- Workers run YARA, the decoders, large sweeps and hashes, and Timeline parsing ([Worker subsystem](workers-and-yara.md#worker-subsystem)).
- Saved settings: the `localStorage` keys ([Persistence keys](persistence-keys.md)).
- The MCP server's way in: it reads a file from disk and runs the same analysis under Node, without a page.

## Signal chain (ingress → render → sidebar)

```mermaid
flowchart TD
    drop["Drop or file picker"] --> sort["Sort what arrived<br/>App._handleFiles"]
    sort --> load["Load one file<br/>App._loadFile"]
    load -- "a log or a table" --> timeline["Timeline view"]
    load -- "anything else" --> route["Detect the format,<br/>run its renderer<br/>RenderRoute.run"]
    route --> sweep["Sweep the text<br/>for indicators"]
    sweep --> sidebar["Paint the sidebar<br/>App._renderSidebar"]
    sidebar --> after["YARA results,<br/>files inside"]
    sidebar -. "a file inside is opened<br/>App.openInnerFile" .-> load
```

| Step | Code | Detail |
|---|---|---|
| Sort, then load one file | `src/app/app-core.js`, `src/app/app-load.js` | [Workspace](workspace-and-scratchpad.md#workspace) |
| Timeline view | `src/app/timeline/` | [Timeline](../features/timeline.md) |
| Detect the format, run the renderer | `src/render-route.js`, `src/renderer-registry.js`, `src/renderers/` | [Renderer contract](renderer-contract.md) |
| Sweep the text | `App._loadFile`, after the renderer returns | [IOC conventions](ioc-conventions.md), [Encoded content](encoded-content-pipeline.md) |
| YARA | `App._autoYaraScan` in `src/app/app-yara.js` | [Workers and YARA](workers-and-yara.md) |
| Scan the files inside | `App._innerScanKick` in `src/app/app-inner-scan.js` | [The contents scan](contents-scan.md) |

What the diagram leaves out:

- Pasted content skips the sorting step: `_loadPastePayload` calls `_loadFile` directly.
- `_loadFile` asks the workspace first (`_workspaceBeforeLoad`): a file that is already open is shown again, not loaded twice.
- The Timeline is a view. It never reaches `RenderRoute.run`; the contents scan analyses its files.
- A renderer that throws, runs past 30 s, or gets a file over its size cap is replaced by the plain-text view, and the analysis is marked incomplete ([Parser limits](../security/parser-limits.md)).

## UI design system

| What | Where | Rule |
|---|---|---|
| Colours, radii, shadows, fonts | Variables at the top of `src/styles/core.css`: `:root` is light, `body.dark` is dark | A component rule never hard-codes a theme colour. |
| Themes | `src/styles/themes/` | A theme file sets variables and nothing else ([Theme](adding-things.md#theme)). |
| Icons | `src/icons.json` | The toolbar, menus, dialogs and section headers use these icons, not emoji. |
| Logo | `scripts/build/ui_assets.py` | One definition draws the logo, the favicon and `screenshots/logo.svg`. |

- An icon in the page shell that `scripts/build.py` writes: `icon('name')`.
- An icon at run time: `loupeIcon(name)` or `loupeIconSvg(name)` from `src/icons.js`.
- To regenerate `screenshots/`: `LOUPE_SCREENSHOTS=1 python3 scripts/run_tests_e2e.py tests/explore/screenshots.spec.ts`

## Render-epoch contract

A load writes into `app.findings` and `app.currentResult` in place. Without a fence, one that is still running after the user has moved on would write into the next file's results.

The fence is `app._renderEpoch`, a counter that goes up each time the shown result is replaced. Work started under an older number is dropped.

```mermaid
flowchart TD
    set["The shown result is replaced:<br/>epoch + 1<br/>App._setRenderResult"] --> run["RenderRoute.run<br/>gets the new epoch"]
    run -- "the renderer returns" --> same["Is the epoch<br/>still the same?"]
    run -- "it throws, times out,<br/>or the file is over its cap" --> orphan["Plain-text fallback,<br/>same epoch<br/>_orphanInFlight"]
    orphan --> same
    same -- yes --> shown["The result is shown"]
    same -- no --> dropped["The result is dropped<br/>_superseded: true"]
```

1. **Only `App._setRenderResult(result)` raises `_renderEpoch`** (`src/app/app-load.js`). It replaces `app.currentResult` in the same step and returns the new epoch.
2. **Every path that replaces the shown result calls it**: a load (`_loadFile`), Back (`_restoreNavFrame`), closing a file (`_clearFile`).
3. **Hand the epoch on**: `RenderRoute.run(file, buf, app, null, epoch)`. `run` reads it and never raises it.
4. **A superseded result is never painted.** Before its final writes `run` compares the epochs and returns `{ _superseded: true }` if a newer one exists; `_loadFile` then returns at once.
5. **`RenderRoute._orphanInFlight` must not raise the epoch** (`src/render-route.js`), or the plain-text fallback looks superseded and the page stays blank. It is the only other code that may replace `app.currentResult`.
6. **A renderer that works through a worker** notes `app._renderEpoch` when it posts the job, and drops a reply that arrives under a different epoch.

### Long-running renderers

A renderer has 30 s (`PARSER_LIMITS.RENDERER_TIMEOUT_MS`). The watchdog (`src/parser-watchdog.js`) then aborts its signal, and the next `throwIfAborted()` (`src/constants.js`) throws. Code with long loops (the PE, ELF, Mach-O and EVTX renderers, the encoded-content decoders) must poll it:

1. Call `throwIfAborted()` at the top of each outer parse loop.
2. In a tight inner loop with many passes, poll once in 256 passes: `if ((i & 0xFF) === 0) throwIfAborted();`
3. **Never** poll per byte.

## Drill-down: the `open-inner-file` event protocol

A file inside another (an archive entry, an attachment, a decoded payload) is opened like a dropped file, with a breadcrumb back. These loads go through `App.openInnerFile` (`src/app/app-load.js`).

1. **From a view, send the event.** It bubbles, and its `detail` is the `File` to open, real or synthetic:

   ```js
   el.dispatchEvent(new CustomEvent('open-inner-file', { bubbles: true, detail: file }));
   ```

2. **Bytes already in memory:** set `_prefetchedBuffer` on that `File`, and it is not read a second time.
3. **The format's dispatch handler must listen.** It calls `this._wireInnerFileListener(docEl, file.name)`: set `wireInner: true` in `src/renderer-dispatch-factory.js`, or call it by hand in `_rendererDispatch` (`src/app/app-load.js`).
4. **From `App` code, call `this.openInnerFile(file, buf, ctx)` directly**, as the sidebar's `_drillDownToSynthetic` does.
5. **A drill-down loads with `{ drill: true }`.** `openInnerFile` pushes a nav frame (the breadcrumb back) and calls `_loadFile(file, buf, { drill: true })`; without that option the load adds a [workspace](workspace-and-scratchpad.md#workspace) entry.

## Iframe sandbox helper

HTML and SVG from a file are previewed in an iframe that runs no script and loads nothing from the network. `SandboxPreview.create()` in `src/sandbox-preview.js` is the only way to make one.

1. **Call `SandboxPreview.create({ html, … })`.** Never build the `<iframe>` by hand.
2. **Mount what it returns.** `{ iframe, dragShield }` come back unmounted: append the iframe first and the drag shield second, into the same `position: relative` container.
3. **Keep the two defaults below**, so that they do not drift between renderers.

| Default | Value | What it gives |
|---|---|---|
| Inner CSP (`DEFAULT_INNER_CSP`) | `default-src 'none'; style-src 'unsafe-inline'; img-src data:` | No script and no network; only inline styles and `data:` images |
| `iframe.sandbox` | `allow-same-origin` | The page can scroll the preview (`iframe.contentWindow.scrollBy`); the inner CSP keeps the content scriptless |

- The drag shield is a `<div>` that covers the iframe and takes its wheel, touch and drag events.
- With `forwardDragDrop: true`, a file dragged over the shield reaches the app as `loupe-dragenter`, `loupe-dragleave` and `loupe-drop` events on `window`.
