# The Node build (MCP server)

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

`dist/loupe-mcp.js` is Loupe as a Node program: an MCP server over stdio
and a command line (`node loupe-mcp.js analyse FILE`). One CommonJS file,
no npm dependencies, built from the same `src/` by `python3 scripts/build.py
--node` (`python3 make.py node-build`), reproducibly, into `dist/`.

**One analysis.** A file is analysed by `App._analyseFile`
(`src/app/app-inner-scan.js`): the page's headless path, the one its
contents scan runs for every file inside a container, a log or table the
page opens as a Timeline included (registry detection, the format's `analyzeForSecurity`, YARA, the decoder
pass, the indicator sweep, the contents scan over what the file holds,
`LoupeReport.build`), with the file's own text whole. The page runs the
same method for `__loupeTest.analyseHeadless`. Never add a Node-only
analyser or a Node branch in an analyser: make the page's code run.

Where an analyser's step needs something a shim cannot give, the step
asks for the capability rather than for the environment, and skips itself
when it is missing: the PDF analyser draws a page to look for QR codes
only if the canvas can draw one (`PdfRenderer.canDrawPage`). Never let a
step run whose result the shim will throw away: pdf.js decodes every
image on a page before it draws, and a small image can ask for
gigabytes. What is skipped is declared in the report (`CAPS` in
`src/node/analyse.js`).

**Memory.** V8's heap cap on the analysis thread does not count typed
arrays and buffers, which is where decoders put their output. The
thread that talks to the client therefore watches the process's
resident memory while a file is analysed and terminates the analysis
thread once it has grown by more than `--memory-mb`
(`src/node/host-analyser.js`; `tests/unit/node-memory-bound.test.js`).

**How it is assembled** (`scripts/build/node_bundle.py`, lists in
`scripts/build/js_sources.py`):

- The analysis runs in a worker thread (`src/node/host-analyser.js` starts
  the same file there). `__loupeAnalysisRealm` holds, in order: the
  browser surface the analysers expect (`NODE_PRELUDE_FILES`:
  `src/node/dom.js`, a small XML / HTML DOM with `DOMParser` and
  selectors, and `src/node/realm.js`: `window`, `document`, an in-memory
  `localStorage`, `Worker`, `Blob`, an `Image` that decodes PNG only
  (`src/node/png.js`) and a canvas that can only draw it back), the
  page's constants (YARA rules, GeoIP data), `APP_JS_FILES` minus
  `NODE_EXCLUDE` (files that only draw the page) in the page's four
  blocks, the vendored libraries (`NODE_VENDORS`), and
  `src/node/analyse.js`.
- Strictness follows the page: a block that starts with `'use strict'`
  (the renderers' block) runs strict, the others sloppy.
- Each worker bundle (`WORKER_BUNDLES`) becomes a function; the `Worker`
  of `realm.js` runs it on the analysis thread behind the page's message
  interface (structured clones, transfers), so `WorkerManager` and the
  worker scripts run unchanged.
- The page's code and the libraries see `require`, `process`, `module`,
  `Buffer` and `global` hidden by parameters; libraries take their browser
  paths (pdf.js, JSZip). `fetch` and the other network globals are removed
  from the analysis thread.
- The server thread reads reports with `__loupeReportRealm`
  (`NODE_REPORT_FILES`: the pure report modules and `src/node/views.js`),
  and runs `NODE_HOST_FILES`: `host-files.js` (root scoping),
  `host-analyser.js` (the thread, its time and memory bounds, the cache),
  `tools.js`, `mcp.js` (JSON-RPC over stdio) and `main.js`.

**Gates.** `node-contract` (`scripts/build/gates/node_contract.py`) fails
the build when the server's code requires anything but `fs`, `path` and
`worker_threads`, writes, fetches or loads code, or when a realm stops
hiding the Node names. Lint: `eslint.config.mjs` gives `src/node/` its own
globals.

**Adding a tool.** An entry in `TOOLS` in `src/node/tools.js`: a
`loupe_` name, a title, a description written for a model (what it
answers, when to use it), an `inputSchema` (`additionalProperties:
false`; the validator there implements the subset the tools use; an
integer is `INT(min, max, default, what)`, whose range is said in its
description and clamped, not published as a bound) and `run(args)`. Write every value from a report with `code()` / a fenced
block (`src/node/views.js`, `LoupeReportMarkdown`), bound the answer
(`max_chars` or an equivalent, and a line saying what was left out and
how to get it), and add it to `tests/unit/node-mcp-tools.test.js`
(including the hostile-file fencing test). Keep the set small.

**The parity rule.** The Node build's report of every fixture must equal
the page's (`tests/unit/node-parity.test.js`). The page's side is
recorded in `tests/fixtures/node-parity.jsonl` by
`tests/e2e-fixtures/node-parity.spec.ts`: a digest of the report of the
file opened in its view and of the same bytes through `_analyseFile`. A
change that changes reports changes both sides; re-record and read the
diff:

```bash
LOUPE_UPDATE=1 python scripts/run_tests_e2e.py tests/e2e-fixtures/node-parity.spec.ts
git diff tests/fixtures/node-parity.jsonl
```

The unit test fails on a fixture whose Node report differs from the
page's `_analyseFile` report, unless it is in `NODE_GAPS` (what Node
cannot do: no canvas to draw a PDF page for its QR codes), and on one that
differs from the page's opened report, unless it is in `VIEW` (the page's
view adds what it finds in the text it renders, which the contents scan
does not see either). Both lists may only shrink, every entry must be
declared by the report's `unavailable` (`CAPS` in `src/node/analyse.js`),
and on a mismatch the reports are written to `dist/node-parity/node/`
(`LOUPE_DUMP=1` on the spec writes the page's to `dist/node-parity/page/`).

Both sides analyse as of one fixed day (`tests/helpers/fixed-clock.js`),
because a few findings are true or false by today's date (a certificate
has expired, a key is more than ten years old) and a fixture's
certificate runs out some day. Findings state the date, never the time
elapsed since ("expired on …", not "expired 140 days ago"), so that a
file's report is the same from one day to the next.
