# Loupe test suite

Loupe ships as a single 100% offline static HTML file with no committed
`package.json` / `node_modules` / lockfile. The test pipeline preserves
that constraint while adding several complementary layers:

| Layer            | Runner             | What it covers                                            |
|------------------|--------------------|-----------------------------------------------------------|
| `tests/unit/`    | Node `node:test`   | Pure modules from `src/` (no DOM, no App, no renderers).  |
| `tests/e2e-fixtures/` | Playwright    | Real fixtures from `examples/` → real renderer dispatch.  |
| `tests/e2e-ui/`  | Playwright         | UI ingress (file picker, drag-drop, paste) round-trips.   |
| `tests/fuzz/`    | Jazzer.js + replay | Opt-in malformed-input fuzzing for parsers, decoders, and regex consumers — see `tests/fuzz/README.md`. |
| `tests/deobf-depth/` | Node (`scripts/misc/deobf_depth.js`) | How far deobfuscation goes, per language and technique, over generated obfuscations and real obfuscators' outputs; `tests/unit/deobf-depth.test.js` holds the floor — see `tests/deobf-depth/README.md`. |
| `tests/perf/`    | Playwright         | Opt-in (`LOUPE_PERF=1`) performance harness: Timeline load / merge, and any file (`--mode file`) — see `tests/perf/README.md`. |

Everything is wired through `make.py`:

```bash
python make.py test          # full pipeline: test-build → test-unit → fuzz-replay → test-e2e
python make.py test-build    # rebuild docs/index.test.html (--test-api)
python make.py test-unit     # node:test under tests/unit/
python make.py test-e2e      # Playwright under tests/e2e-fixtures/ + tests/e2e-ui/
python make.py perf          # Timeline perf harness (opt-in)
python make.py fuzz-replay   # every fuzz target's seeds + seeded mutations, plain Node (~8 s)
python make.py fuzz          # open-ended Jazzer.js fuzzing under tests/fuzz/ (opt-in)
```

`python make.py` (no args) is **unchanged** — the test pipeline is opt-in
and never blocks the local edit-build-codemap loop.

## How the test build differs from the release build

| Output                       | Built by                                  | Has `window.__loupeTest`? | Shipped? |
|------------------------------|-------------------------------------------|---------------------------|----------|
| `docs/index.html`            | `python scripts/build.py`                 | No                        | Yes (Pages, Sigstore-signed) |
| `docs/index.test.html`       | `python scripts/build.py --test-api`      | Yes                       | **Never** — gitignored, blocked by build gate |
| `dist/loupe-mcp.js`          | `python scripts/build.py --node`          | No                        | Not yet (CI artefact) |

`scripts/build.py --test-api` does three things:

1. Appends `src/app/app-test-api.js` to the `App.prototype` mixin chain
   (which is what installs the methods that back `window.__loupeTest`).
2. Prepends `const __LOUPE_TEST_API__ = true;` to the bundle so any future
   consumer can feature-detect.
3. Writes to `docs/index.test.html` instead of `docs/index.html`.

A defence-in-depth gate — `_check_no_test_api_in_release()` in
`scripts/build.py` — re-reads the just-emitted `docs/index.html` and
fails the build if either marker (`__LOUPE_TEST_API__` or
`__loupeTest`) is found. This is independent of the `--test-api`
flag — the only way they get into the bundle is the flag, and the
release CI path never passes it, but if someone wires the orchestrator
wrong this gate catches the leak before Pages / signing.

Each page has its own CSP: `script-src` is the SHA-256 of that page's
script elements, so the two lists differ (the test page has the test API
in its app blocks). A test cannot add script to the page with
`page.addScriptTag({ content })`, an inline handler or a `javascript:`
URL: the browser refuses them. `page.evaluate`, `addInitScript` and
`waitForFunction` are not subject to the page's CSP.
`tests/e2e-ui/csp-script-hash.spec.ts` is the one spec that opens the
release page (`docs/index.html`, which `scripts/run_tests_e2e.py`
rebuilds when it is older than `src/`): it opens a PDF, a workbook and a
script file there, so each lazy slot compiles under the hashes.

## The test-API surface

`docs/index.test.html` exposes:

```js
window.__loupeTest = {
  ready,                  // Promise that resolves once App.init() has run
  loadBytes(name, u8, opts?),  // Wrap bytes as File → App._loadFile → wait idle → return findings snapshot
  loadFile(file, opts?),       // Same, but caller already has a File in hand
  waitForIdle(opts?),          // Resolve when the load, YARA and the contents scan (a Timeline's files included) have finished
  dumpFindings(),              // JSON-safe snapshot of app.findings + YARA hits
  dumpResult(),                // JSON-safe snapshot of app.currentResult metadata
  dumpReport(opts?),           // the shown file's report (src/report-model.js); { outline: true } for the outline
};
```

`timeoutMs` (default 15 s) covers the load and YARA. The contents scan of
a container (or of the files a Timeline shows, which starts once the
Timeline has settled) gets its own allowance, the scan's limit
(`PARSER_LIMITS.INNER_TIME_MS`) plus a margin, or `scanTimeoutMs`: a
package with hundreds of files takes many seconds on a busy runner, and a
test that loads one needs a test timeout to match
(`test.describe.configure({ timeout })`).

The mixin methods live on `App.prototype` as `_testApi*` (so they don't
collide with regular App methods if the mixin file is somehow loaded
twice). The implementation is in `src/app/app-test-api.js`.

**Read-only contract**: this surface never mutates app state outside the
file-load pipeline that real ingress uses. Every test goes through
`App._loadFile` exactly the way drag-drop / file-picker / paste do.

## Unit tests — `tests/unit/`

Loupe's unit tests use Node's stdlib `node:test` runner (Node ≥ 20). No
Vitest, no Jest, no `npm install` — `python make.py test-unit` runs
straight from a Node binary.

The harness in `tests/helpers/load-bundle.js` reads a list of source
files, concatenates them, and evaluates the result inside a fresh
`vm.Context`. This faithfully reproduces the bundle's "all globals share
one script scope" model without dragging in the App shell or any DOM
shims. Tests then read named symbols from the populated sandbox:

```js
const { loadModules, host } = require('../helpers/load-bundle.js');
const ctx = loadModules(['src/constants.js', 'src/ioc-extract.js']);
const { extractInterestingStringsCore, IOC } = ctx;
```

Cross-realm gotcha: arrays / objects returned from the vm context have
the sandbox's `Array.prototype`, not the host runtime's. Use the
`host(value)` helper before passing to `assert.deepEqual` for
JSON-safe round-trips. (See the helper's docstring for caveats.)

To add a new unit test for an existing module:

1. Find the module's external symbol dependencies (`grep -nE '^(const|function|let|var)'`
   plus a quick scan for free identifiers).
2. Pick the minimum set of `src/`-relative files that satisfy them
   (`src/constants.js` covers `IOC`, `safeRegex`, `pushIOC`, etc.).
3. Pass them to `loadModules([...])` in your test file, drop into
   `tests/unit/<module>.test.js`, and you're done.

If a new test needs a public symbol not in `DEFAULT_EXPOSE` (in
`tests/helpers/load-bundle.js`), append it to that array — it's a
no-op for any names not actually declared by the loaded files, so
keep the list permissive.

A test that needs a whole analysis can run the built `dist/loupe-mcp.js`
as well. `pdf-risk.test.js` builds small PDFs (an auto-run
`eval(unescape(…))`, a heap spray, the Acrobat exploit calls, `/Launch`
of `cmd.exe`, `/GoToR` to a UNC path, `exportDataObject` of an attached
`.exe`, `#xx`-escaped names, scripts in Flate and ASCIIHex streams and
split over object streams, scripts written around the regex tables,
XFA event scripts, the filters and damaged streams readers accept,
files encrypted with no user password, hostile object layouts, and the
ordinary shapes that stay low) and
checks each tier twice: through the build (pdf.js, YARA, the verdict)
and through the renderer loaded with `loadModules` and no pdf.js.

### .NET metadata against a reference reader

`dotnet-metadata.test.js` holds the .NET reader to
System.Reflection.Metadata on the example assemblies: row counts, heaps,
identity, references, types, methods, fields, member and type references,
P/Invoke, the entry point, custom attribute values, every `#US` string,
the methods and strings each method body names, manifest resources and
`.resources` entries, as recorded in `tests/fixtures/dotnet-reference.json`
(`tests/helpers/dotnet-dump.js` reads the same facts with Loupe). The
reference reader is a small C# program over System.Reflection.Metadata
(`scripts/misc/dotnet-reference/RefReader.cs`; `build.sh` there builds it
with the .NET runtime and the Roslyn compiler from NuGet, which CI does not
have). `scripts/misc/dotnet-reference/compare.js` reads the reference
reader's JSON lines for any list of assemblies, reads the same files with
`tests/helpers/dotnet-dump.js`, and prints per fact kind how many are
identical and the first differences. To re-record the reference after
rebuilding the examples (`scripts/misc/generate_dotnet_examples.sh`), run
the reference reader over the three files and write its output, keyed by
repo path and without the `file` field, to that JSON. The same test
builds hostile metadata (`tests/helpers/dotnet-builder.js`) and patches
the examples: row counts that lie, heaps out of range, a `#US` heap larger
than the file, nested-class cycles, a `#-` stream, no metadata root, cut
and flipped bytes.

### Python code against CPython

`python-marshal.test.js` holds the marshal reader to CPython on every code
file inside the Python examples: per code object (depth first) its name,
file, first line, names, string constants, bytes constant sizes, imports
and nested code objects, as recorded in
`tests/fixtures/python-reference.json`. To re-record it after rebuilding
the examples (`scripts/misc/generate_python_examples.py`, with Python
3.14), run `scripts/misc/python-reference/record.sh` (it needs
`python3.14`). The same scripts compare a corpus: `extract.js <program>
<dir>` writes out what Loupe lists inside a packed program,
`dump.py <dir>/members` (run with each interpreter you have; it reads the
`.pyc` files compiled by its own version, or every one with `--xdis` and
`pip install xdis`, for Python 2.7 and 3.4) writes CPython's reading, and
`compare.js <dir> <dump.jsonl>…` prints per field how many files agree and
the first differences. `python-packed.test.js` reads the examples (the
PyInstaller 6 layout in a PE, the `--key` PYZ in an ELF) and archives
built by `tests/helpers/python-builder.js` whose cookie, table of contents,
member offsets, PYZ or key lie, a cookie with its magic changed, the 2.0
cookie, AES-CFB-8 (PyInstaller 3), py2exe's script resource and Nuitka's
markers. The fuzz target `tests/fuzz/targets/binary/python-packed.fuzz.js`
covers both readers and every member's read.

### Compiled AutoIt scripts against real programs

`autoit-script.test.js` reads the AutoIt examples (written by
`scripts/misc/generate_autoit_examples.py`, independently of the reader)
back exactly, then data built by `tests/helpers/autoit-builder.js` that
lies in every field (sizes, lengths, line counts, checksums, tokens,
compression that points before its start or claims gigabytes, bombs
past the caps, changed signatures, magics and keys, decoy headers).
`autoit-hostile.test.js` holds the reader to time and memory on data
built to exhaust it (a name repeated millions of times after 2 000
distinct ones, millions of empty or one-token lines, a million encrypted
markers, entries past the cap), to saying what it did not read (a decoy
beside a `SCRIPT` resource whose magic was changed, decoys before and
after the script in a resource, the overlay, an ICON named `SCRIPT` and
a bare `.a3x`, a signature entry pointing at the script, an interpreter
whose resource or overlay does not read, a flood of one generation's
markers before the other's script, carried files cut or too large, extra
script entries before a carried dropper, a line count smaller than the
lines), to bounding one string of 16 Mi control characters, and to
showing the program's lines (line breaks in strings and names, `#cs` /
`#cs-` as a directive, a directive sharing its line with code, a property
after a number, two numbers side by side, NaN, `^`);
`tests/e2e-ui/autoit-hostile.spec.ts` loads the worst of them in the page
and times the load (`LOUPE_AUTOIT_TIMES=1` prints the times and heap). A
change to the reader is checked against real compiled programs:
`node scripts/misc/autoit-reference/extract.js <dir> <program>…` writes
what Loupe reads out of each (the script, the carried files, the model),
and `python3 scripts/misc/autoit-reference/compare.py <dir>/<name>/script.au3
<source.au3>…` prints how many of the published source's code lines are
in the script Loupe gave back, and the first that are not. The fuzz
target `tests/fuzz/targets/binary/autoit-script.fuzz.js` also hands its
input to each plaintext layer (decompression, tokens), which flipped
ciphertext rarely reaches.

### Script evaluators — `tests/unit/script-eval.test.js`, `ps-eval.test.js`

What the VBScript / VBA, JScript, PowerShell and cmd.exe evaluators
(`src/decoders/*-obfuscation.js`, `cmd-eval.js`, `script-eval.js`)
resolve, what they leave as written, when they make a finding, and
hostile scripts against their per-file budget. The PowerShell and cmd.exe
hostile cases live in `tests/helpers/hostile-scripts.js`: the unit test
runs them in one process with loose bounds; its `SCAN` cases are whole
scans for the pattern decoders that read the same files
(`cmd-obfuscation.js`, `ps-mini-evaluator.js`, `bash-obfuscation.js`, the
Base64 / zlib path), checked for time and for what their findings keep;
and

```bash
node scripts/misc/hostile_scripts.js --all
```

runs each through the whole decoder pass in a process of its own, under
a memory cap (`systemd-run` when there is one), and reports its time and
peak memory against 2.5 s (3.5 s where JavaScript is evaluated: the
second evaluation's allowance is its own) and 150 MB above a process that
scans nothing.

### Regular expressions on long runs — `regex-linear.test.js`, `hostile-runs.test.js`

`regex-linear.test.js` lists every regular expression in `src/`
(`tests/helpers/regex-inventory.js`) and in the bundled YARA rules, and
attacks each with long runs derived from the pattern
(`tests/helpers/regex-attack.js`), in two worker threads, a pattern that
hangs stopped after 10 s: it fails on time that grows faster than the
size, a linear cost over 1000 times a yardstick timed on the same
machine, or a backtracking-stack overflow on 4.5 M characters, unless the
regex is in its `EXEMPT` list with a reason. A `new RegExp` built at run
time is in its `DYNAMIC` list (the decoders' are captured while they
scan hostile text). About a minute. `hostile-runs.test.js` runs the
decoder pass on 32 K and 128 K characters of runs, pairs, lines and each
language's prefixes (`tests/helpers/hostile-runs.js`) and fails on more
than 8× growth or a case still running after 10 s.

```bash
node scripts/misc/hostile_runs.js                      # untagged, a megabyte each, ~10 min
node scripts/misc/hostile_runs.js --tags all --filter 'then'
node scripts/misc/hostile_runs.js --node --filter 'run of U+000a'   # the whole analysis (dist/loupe-mcp.js)
node -e "require('./tests/helpers/regex-equiv.js').check(String.raw\`a+\`, String.raw\`(?<!a)a+\`, 'g')"   # a rewrite matches what the original did
```

CONTRIBUTING.md § Regular expressions on file text has the shapes and
how to exempt a regex.

### The Node build — `tests/unit/node-*.test.js`

These run the built `dist/loupe-mcp.js` (`scripts/run_tests_unit.py`
rebuilds it first when it is older than its sources), as a subprocess
through `tests/helpers/mcp-client.js` or `require()`d:

| File | Checks |
|---|---|
| `node-parity.test.js` | every fixture, logs and tables included: the tier in `expected.jsonl` and the report equal to the page's (`tests/fixtures/node-parity.jsonl`, recorded by `tests/e2e-fixtures/node-parity.spec.ts`; for a file the page opens as a Timeline, the page's report of the same bytes without a view); the two lists of declared differences (`NODE_GAPS`, `VIEW`) may only shrink. ~15 s. |
| `node-memory-bound.test.js` | memory that is not on the JavaScript heap: a file whose decompressed buffers pass `--memory-mb` is stopped and the next request is served; a PDF's page images are not decoded where no page can be drawn |
| `node-mcp-protocol.test.js` | handshake and version negotiation, `tools/list` schemas, ping, every JSON-RPC error path, batches, an over-long line, cancellation, exit on EOF |
| `node-mcp-tools.test.js` | root scoping (`..`, symlinks, FIFOs, folders, size, NUL), each tool, answer sizes, fencing on hostile files, determinism, changed and deleted files, the analysis thread's time and memory bounds |
| `node-mcp-contract.test.js` | the modules a full session loads and the sockets it opens (none); two builds give the same bytes |
| `damage-invariant.test.js` | every binary fixture cut short at 30 %, 70 %, 97 % and one byte short keeps its verdict or the report says the analysis is incomplete (or names the ZIP damage); three single-bit flips per fixture never turn a medium-or-above fixture "low" without saying so. Offsets come from a generator seeded by the fixture's path. About 40 s. |
| `damaged-files.test.js` | damaged and ambiguous containers read as their openers read them: cut, rebuilt, prefixed, concatenated, hidden and streaming-only entries, a ZIP appended to other formats, `.xlsb`, Office documents saved as text, compound-file headers Office reads past |

## End-to-end tests — `tests/e2e-fixtures/` + `tests/e2e-ui/`

Both suites run in Playwright with a `file://` baseURL pointing at
`docs/index.test.html`. There is no web server: the production app is
opened straight from the filesystem (matching the threat model — Pages
delivery and signed-bundle delivery both apply the same CSP).

`tests/e2e-fixtures/` loads real binaries / text from `examples/`
through `__loupeTest.loadBytes` and asserts on the canonical findings
shape. These tests catch renderer-level regressions where a fixture
that used to surface IOC X stops surfacing it.

`tests/e2e-ui/` exercises the UI ingress paths — file picker (via
`page.setInputFiles`), drag-drop (synthesised `DragEvent` carrying a
`DataTransfer` with a `File`), and paste (synthesised `Event('paste')`
with a fake `clipboardData` shape). Earlier project notes claimed
Playwright cannot drive a file dialog; that's incorrect —
`page.setInputFiles` is exactly the right API for the hidden
`<input type="file">` Loupe wires its drop zone around.

### Wall-time and parallelism

The e2e suite takes about four minutes on a two-core machine with one
worker (`python make.py test-e2e`) and less on CI, which runs four.

1. **Page reuse via `useSharedBundlePage()`** (in
   `tests/helpers/playwright-helpers.ts`). Most fixture specs install a
   `beforeAll` that opens one bundle page, then run their tests in
   serial against that single page (`test.describe.configure({ mode:
   'serial' })`). Re-using the page avoids loading the 10 MB bundle from
   `file://` for every test (about 0.45 s). Tests must therefore tolerate
   prior-load state — see the cross-load reset in
   `_testApiResetCrossLoadState` (`src/app/app-test-api.js`), which
   clears `findings`, `currentResult`, `_fileMeta`, `_skipTimelineRoute`,
   the in-flight Timeline mount, and the workspace file list before every
   load. UI specs (`tests/e2e-ui/`) that need a virgin DOM use
   `beforeEach(gotoBundle)` instead.

2. **Parallelism**. `tests/playwright.config.ts` sets
   `fullyParallel: true` with `workers: '50%'` locally and `workers: 4`
   on CI. Tests in one file run on different workers unless the file
   shares a page (serial mode). The page under test runs worker threads
   of its own (YARA, decoding, hashing), so one Playwright worker keeps
   about two cores busy.

3. **What a load costs.** Opening a fixture takes about 125 ms: 30 ms in
   the renderer, the rest in the decoder and YARA jobs and the sidebar.
   Those jobs reuse their workers between files (`worker-manager.js`,
   keep-alive); without that each load pays about 100 ms more to start
   them.

### Playwright provisioning

Loupe deliberately ships without a committed `package.json` /
`node_modules`. The e2e test runner sets up an **ephemeral local
install** under `dist/test-deps/` (gitignored, covered by the existing
`dist/` rule):

* `scripts/run_tests_e2e.py` writes a tiny auto-generated
  `dist/test-deps/package.json` from the version pin in that script.
* It runs `npm install --prefix dist/test-deps` once (the install
  marker file makes warm runs no-op).
* It runs `playwright install chromium` once (ditto).
* It invokes the locally-staged `playwright` CLI with `NODE_PATH`
  pointing at `dist/test-deps/node_modules` so the test files'
  `import '@playwright/test'` resolves.

Bumping Playwright is a one-line change: edit `PLAYWRIGHT_VERSION` in
`scripts/run_tests_e2e.py`, run `python make.py test-e2e`, commit.
CI must use the same pin (single source of truth).

To force a clean re-install: `rm -rf dist/test-deps`.

To pass through extra Playwright args (UI mode, grep filter):

```bash
python scripts/run_tests_e2e.py --ui
python scripts/run_tests_e2e.py --grep "phishing"
python scripts/run_tests_e2e.py tests/e2e-fixtures/email.spec.ts
```

`make.py test-e2e` doesn't forward extra args (it's a pure orchestrator
step) — invoke `scripts/run_tests_e2e.py` directly when you need them.

## What the e2e layers check

### The corpus walk (`expected.jsonl` + `corpus.spec.ts`)

`tests/e2e-fixtures/expected.jsonl` holds one record per file under
`examples/`: route (Timeline or analyser), renderer, format tag, the
**exact** verdict tier, every YARA rule that fires, the indicator types,
a lower bound on the indicator count, and the row count for a Timeline.
A Timeline's tier is the one the contents scan gives the file it shows
(src/app/app-timeline-verdict.js). `corpus.spec.ts` opens every fixture
and compares. For each it also:

- opens the file again under a name with no extension and requires the
  same format, verdict, indicator count and report sections (a sample
  named by hash must get the same analysis);
- checks the file's report (`src/report-model.js`): it matches the
  schema, is the same when built twice and under the hashed name (past
  the root's name), its root carries the verdict tier, it is within its
  byte cap, and each member's node has the tier on the member's row;
- requires that nothing went wrong while loading: no uncaught page
  error, no `_reportNonFatal` call, no error box in the view and no
  "parser failed" row. A parser that throws half-way still shows
  something, and this is what notices.

The tier is pinned exactly because a benign fixture that turns critical
is as much a regression as a malicious one that turns low. The rules
are a must-include list: a rule that stops firing fails, a rule that
starts firing does not (unless it moves the tier).

The walk is cut into six `test()`s, each with a page of its own, so it
spreads over the workers; inside one, each fixture is a `test.step`
with `expect.soft`, so one run reports every drift. Three more tests in
the same file:

- `expected.jsonl` has exactly one record per file on disk;
- every renderer in `scripts/dispatch-manifest.toml` is reached by at
  least one fixture;
- the whole corpus dropped as one pile of files: the contents scan
  (`src/app/app-inner-scan.js`, analysis without a view) must give each
  file the tier in its record. `tests/e2e-ui/inner-scan.spec.ts` covers
  the scan's UI (rows, tally, nesting, limits, drill-down);
  `tests/e2e-ui/timeline-verdict.spec.ts` the Timeline's (the strip,
  **Open in analyser** and back, merges, closing mid-analysis).

Known gaps are lists that may only shrink; an entry that no longer
applies fails too: `verdict-unexplained.json` (a renderer tier with no
row that explains it), `NAME_ONLY` in the spec (formats with no
content signature) and `REPORT_NAME_DEPENDENT` (fixtures whose report
still reads the extension somewhere).

After a deliberate change to what a fixture shows, or a new fixture:

```bash
LOUPE_UPDATE=1 python scripts/run_tests_e2e.py tests/e2e-fixtures/corpus.spec.ts
python scripts/gen_expected.py
git diff tests/e2e-fixtures/expected.jsonl
```

Update mode opens every file on disk and writes what it saw to
`dist/corpus/`; `gen_expected.py` merges that into `expected.jsonl`.
Read the diff: every changed line should follow from the change made.

### Per-renderer e2e smokes (`tests/e2e-fixtures/*.spec.ts`)

Besides email / encoded-payloads / pe / web there are dedicated
smokes for: archives, browser-extensions, crypto, elf,
forensics, images, java, macos (scripts + system), npm, office, pdf,
windows-installers, windows-scripts. Each spec anchors family-level
invariants per renderer (e.g. `MSIX_*` cluster fires for `.msix`,
PKCS#12 surfaces a Pattern row, Timeline route is taken for EVTX).

### Worker parity (`worker-parity.spec.ts`)

Cross-thread parity for `WorkerManager.runIocExtract` against the
synchronous `extractInterestingStringsCore` shim. The host falls
back to the shim when workers are unavailable or the worker failed — a
divergence between the two paths means the IOC set silently changes on
a heisen-fault. (After a timeout it does not fall back: the analysis
says the pass did not finish; `tests/e2e-ui/worker-timeout.spec.ts`
stubs the worker channels to reject as a timeout and checks that no
main-thread decoder or YARA run follows.) The
spec runs three anchor texts through both code paths and
JSON-compares the canonicalised findings.

### Paste path (`tests/e2e-ui/paste.spec.ts`)

Synthesises `Event('paste')` with a faked `clipboardData` shape
matching the `DataTransfer` interface the handler reads. Covers all
four forks (file → image → text/plain → text/html) plus the
input/textarea focus gate.

## Fuzz harness — `tests/fuzz/`

`python make.py fuzz-replay` (`scripts/run_fuzz.py --replay --quick`)
runs every target's seeds and 20 seeded mutations of each in plain
Node. It is deterministic, takes a few seconds, and is part of
`make.py test` and the CI unit job. It is the same path used by crash
reproduction, minimisation, and promoted regression tests.

`python make.py fuzz` runs every discovered
`tests/fuzz/targets/**/*.fuzz.js` target under Jazzer.js and is opt-in:
open-ended fuzzing is a deliberate, manual activity.

Loader model:

- replay and promoted regressions use the same `vm.Context`-backed
  `loadModules()` contract as `tests/unit/`
- `--coverage` replay runs use `loadModulesWithManifest()` so
  `dist/fuzz-coverage/summary.md` can attribute V8 coverage back to
  `src/`
- Jazzer runs switch to `loadModulesAsRequire()` so `hookRequire`
  sancov instrumentation stays live on the emitted bundle under
  `dist/fuzz-bundles/src/`

Crash workflow, target authoring, line-coverage interpretation, and
the obfuscation technique tables all live in `tests/fuzz/README.md`.

## Performance harness — `tests/perf/`

Opt-in only — self-skips unless `LOUPE_PERF=1` is set. Drives a
generated CSV (default 100 K rows) through the production
file-picker path, splits the wall-time into four phases (load → grid
paint → auto-extract → GeoIP enrichment → fully idle), and writes a
JSON report plus a Markdown summary.

```bash
python scripts/run_perf.py                       # 100 K rows × 3 runs
python scripts/run_perf.py --rows 10000 --runs 1 # smoke
python make.py perf                              # equivalent
```

Full runbook: [tests/perf/README.md](perf/README.md).

The harness reuses the `--test-api` build (`docs/index.test.html`)
and the existing `dist/test-deps/` Playwright rig; cost when
`LOUPE_PERF` is unset is one `test.skip` evaluation per perf spec.

## What the test suite still does NOT cover

* **Worker-side encoded scan + Timeline.** `encoded.worker.js` and
  `timeline.worker.js` only exercise host-side glue today.
  Worker-output parity for these would mirror
  `worker-parity.spec.ts`.
* **Sidebar UI assertions.** Snapshot tests assert on the findings
  projection, not the rendered DOM. A future tier could verify the
  Click-To-Focus highlight pipeline end-to-end.
* **Visual regressions.** Playwright screenshot diffs over a
  reference theme set would catch CSS / layout regressions; not yet
  wired.
* **Long-tail YARA rule coverage.** About half the bundled rules
  fire on no fixture (`corpus.spec.ts` prints the numbers). They are
  parsed and shown reachable by `tests/unit/yara-rules-reachable.test.js`,
  but nothing would notice if one stopped matching real input. New
  fixtures close the gap.

## Troubleshooting

* **"docs/index.test.html not found"** — run `python make.py test-build`
  first. The e2e step does not auto-build the test bundle when invoked
  in isolation (so a tight test loop doesn't pay the build cost on
  every iteration).
* **`@playwright/test` not found** — delete `dist/test-deps/` and
  re-run; the marker-file logic occasionally gets out of sync if you
  manually editted the staged `package.json`.
* **Chromium fails to launch on Linux** — set
  `PWBROWSER_DEPS=1 python make.py test-e2e` once to install the
  Chromium runtime deps via apt (needs sudo). CI's `e2e` job runs on
  GitHub-hosted `ubuntu-24.04` (not `ubuntu-latest` / 26.04 — Playwright
  1.56 has no Chromium build for that image) which already ships these
  libs, so `PWBROWSER_DEPS` is not set there; this is only relevant for
  fresh workstations.
* **Test-API leaks into release bundle** —
  `_check_no_test_api_in_release` in `scripts/build.py` will fail with
  a clear message. The only path that should be triggering this is a
  misconfigured make.py / orchestrator invocation; the gate is the
  defence-in-depth net.
