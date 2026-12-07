# Architecture & Signal Chain

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

The path a file takes from drop to sidebar, who mutates what, and the
cross-cutting contracts that hold it together. Prescriptive renderer
rules live in [Renderer Contract](renderer-contract.md).

## Signal chain (ingress → render → sidebar)

```mermaid
flowchart TD
    subgraph INGRESS["File ingress"]
        A1[Drop zone]
        A2[File picker]
        A3["iframe drag-shield<br/>loupe-drop CustomEvent"]
        A1 --> H[App._handleFiles]
        A2 --> H
        A3 --> H
    end

    H --> L["App._loadFile<br/>(file, prefetchedBuffer?)"]
    L --> RB[FileReader.readAsArrayBuffer]
    RB --> SNIFF{Timeline<br/>3-probe sniff?}

    SNIFF -- "CSV / TSV / EVTX / SQLite" --> TL["Timeline route<br/>src/app/timeline/"]
    SNIFF -- other --> RR2["RenderRoute.run<br/>src/render-route.js"]
    RR2 --> RR[RendererRegistry.dispatch]
    RR --> DT[_rendererDispatch table]

    DT --> RD["Renderer.render(file, buf, app)"]
    RD --> SE2["Mutate app.findings:<br/>{risk, externalRefs[],<br/>interestingStrings[],<br/>metadata, ...}"]
    RD --> SE3["Optionally stamp<br/>app.currentResult.yaraBuffer<br/>app.currentResult.binary"]
    RD --> SE4["Set container._rawText<br/>(LF-normalised)"]
    RD --> SE5["pushIOC(findings, {type:IOC.X, value, severity})"]

    SE2 --> SBR[App._renderSidebar]
    SE5 --> SBR
    SBR --> YARA["App._autoYaraScan()<br/>worker; main-thread fallback"]

    subgraph DRILL["Drill-down (recursive)"]
        D1[archive-tree row click] --> DEV[open-inner-file CustomEvent]
        D2[binary-overlay re-dispatch] --> DEV
        D3["encoded-content-detector<br/>decoded blob"] --> D3a[synthetic File]
        DEV --> OIF["App.openInnerFile<br/>(push nav frame, re-enter _loadFile)"]
        D3a --> OIF
        OIF --> RR
    end

    SBR --> CTF[Click-to-focus<br/>app-sidebar-focus.js]
    CTF --> CTFs[String search inside<br/>container._rawText]
```

## UI design system

- **Tokens.** Every colour, radius, shadow, and font comes from the
  variables at the top of `src/styles/core.css` (`:root` = light,
  `body.dark` = dark). Theme files in `src/styles/themes/` declare
  tokens only; component rules never hard-code a theme colour.
- **Icons.** Stroke icons live in `src/icons.json`. `scripts/build.py`
  inlines them into the HTML shell (`icon('name')`) and exposes them to
  the app as `LOUPE_ICONS`; use `loupeIcon(name)` / `loupeIconSvg(name)`
  from `src/icons.js` at runtime. Chrome (toolbar, menus, dialogs,
  section headers) uses these, not emoji.
- **Logo.** `scripts/build/ui_assets.py` draws the logo, favicon, and
  `screenshots/logo.svg` from one definition.
- **Screenshots.** `LOUPE_SCREENSHOTS=1 python3 scripts/run_tests_e2e.py
  tests/explore/screenshots.spec.ts` regenerates `screenshots/`.

## Render-epoch contract

`app._renderEpoch` is a monotonic counter fencing each renderer
dispatch from late writes by an earlier one. Renderers mutate
`app.findings` / `app.currentResult` **in place**, so without it a
hung renderer past the watchdog paints over a fallback view's state.

`App._setRenderResult(result)` (`src/app/app-load.js`) is the only
bumper of `_renderEpoch`; `_loadFile` threads the new value into
`RenderRoute.run(file, buf, app, null, epoch)`. On fallback (watchdog
timeout / size-cap / thrown error), `RenderRoute._orphanInFlight`
freezes old findings, swaps in fresh empties, and **does not** bump
the epoch — the only sanctioned write to `currentResult` outside
`_setRenderResult`. Before stamping the final result, `run()`
compares captured `epoch !== app._renderEpoch` and returns
`{_superseded: true}` if a newer dispatch has won; `_loadFile`
early-returns on the sentinel.

```mermaid
flowchart TD
    Caller["App._loadFile<br/>App._restoreNavFrame<br/>App._clearFile"]
    SRR["App._setRenderResult(result)<br/>++_renderEpoch<br/>swap currentResult"]
    Run["RenderRoute.run(file, buf, app, null, epoch)"]
    PW["ParserWatchdog.run({timeout, name})<br/>parks AbortSignal on _activeSignal"]
    Renderer["renderer.render(file, buf, app)<br/>throwIfAborted() in outer loops"]

    Caller -->|"new epoch"| SRR
    SRR --> Run
    Run --> PW
    PW --> Renderer

    Renderer -->|"resolves"| Check{"epoch ===<br/>app._renderEpoch ?"}
    Check -- yes --> OK["Object.freeze(findings)<br/>stamp final RenderResult"]
    Check -- no --> SUP["return { _superseded: true }<br/>_loadFile early-returns"]

    Renderer -->|"AbortError /<br/>watchdog timeout /<br/>thrown error"| Orphan["RenderRoute._orphanInFlight(app, buf)<br/>freeze old findings<br/>swap fresh findings + currentResult<br/>(epoch NOT bumped)"]
    Orphan --> PT["fall back to PlainTextRenderer"]
```

**What signal-aware renderers must do** (PE / ELF / Mach-O / EVTX /
encoded-content long-running loops): call `throwIfAborted()` (defined
in `src/constants.js`) at the top of each outer parse loop. For tight
inner loops with large cardinality, amortise:

```js
if ((i & 0xFF) === 0) throwIfAborted();
```

**Never** poll per-byte. Worker-driven renderers should additionally
capture `app._renderEpoch` at job-dispatch time and discard any
`onmessage` payload whose captured epoch differs from the live one.

## Drill-down: the `open-inner-file` event protocol

Recursive dispatch flows through a single bubbling `CustomEvent`
named `open-inner-file` (`event.detail` is the synthetic `File`;
optional `_prefetchedBuffer` skips a re-read). `App.openInnerFile`
listens at the shell, pushes a nav frame, and re-enters `_loadFile`.
Container renderers call `_wireInnerFileListener(docEl, parentName)`
on their returned `docEl`. The encoded-content sidebar's
`_drillDownToSynthetic` calls `openInnerFile` directly.

## Iframe sandbox helper

`src/sandbox-preview.js` is the single source of truth for the
sandboxed-iframe + overlay-drag-shield recipe used by `html-renderer`
and `svg-renderer`. `window.SandboxPreview.create({html, …})` returns
`{iframe, dragShield}` unmounted — append iframe first, drag shield
second, into the same `position: relative` container.

Pinned defaults (don't drift between renderers):

- `DEFAULT_INNER_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"`
- `iframe.sandbox = 'allow-same-origin'` (parent can call
  `iframe.contentWindow.scrollBy(…)`; inner content stays scriptless
  via the inner CSP).
- Drag-drop re-dispatches as `loupe-dragenter` / `loupe-dragleave` /
  `loupe-drop` CustomEvents on `window`.

`build.py` loads `sandbox-preview.js` before HTML/SVG renderers so
`window.SandboxPreview` exists at render time.
