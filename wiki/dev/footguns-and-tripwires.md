# Footguns & Tripwires

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

If you skip this section your change will probably still build, then
subtly misbehave.

## Build artefacts & source of truth

- **`docs/index.html` is generated and gitignored.** Rebuild with
  `python make.py build` (or the chained default) after `src/`
  changes; CI publishes the canonical bytes.
- **JS load order in `scripts/build.py` is load-bearing.** Three
  groups: `EARLY_JS_FILES` (capture-phase drag/drop/paste glue —
  first), `APP_JS_FILES` (constants → helpers → renderers → `App` +
  prototype mixins → `new App().init()` at the very end), and heavy
  renderer-only vendors emitted **after** the App `<script>` so vendor
  compile doesn't block `App._setupDrop()`.
- **`Object.assign(App.prototype, …)` ordering rules** (later
  overrides earlier): `app-core.js` first;
  `app-sidebar-focus.js` after `app-sidebar.js`; `app-settings.js`
  after `app-ui.js`.
- **Timeline route (`src/app/timeline/`) is analysis-bypass** — owns
  the opened view of CSV / TSV / EVTX / SQLite / logs, but pushes no
  IOCs, mutates no `app.findings`, runs no `EncodedContentDetector`.
  EVTX is the sole exception via `EvtxDetector.analyzeForSecurity`. It is
  a choice of view, not of analysis: the contents scan and the Node build
  analyse the same bytes through the registry (`csv`, `json`, `evtx`,
  `pcap`, `sqlite`, `plaintext`). A Timeline name on text that is plainly
  something else (`TextShape.notRows`, `src/text-shape.js`) opens in the
  analyser instead, as binary content does.
- **`EncodedContentDetector` is split** — class root in
  `src/encoded-content-detector.js`, helper modules under
  `src/decoders/` attached via prototype mixin. Canonical load order
  in `_DETECTOR_FILES` (`scripts/build.py`) is splatted into both the
  main bundle and the encoded worker so they cannot drift.

## Regex Safety

ReDoS is in scope for any pattern compiled against user input
(Timeline DSL, Timeline regex-extract, YARA rule editor, archive-tree
search) or attacker-controlled file content. `safeRegex(...)` /
`safeExec` / `safeTest` / `safeMatchAll` (in `src/constants.js`)
reject 2 KB+ patterns and the duplicate-adjacent-quantified-group
shape, warn on nested unbounded quantifiers, and provide a wall-clock
budget. Every other `new RegExp(...)` callsite must carry
`/* safeRegex: builtin */` within 3 lines above; enforced by
`scripts/check_regex_safety.py`.

User-regex compile sites (must route through `safeRegex`):

| Site | Budget | Failure mode |
|------|--------|--------------|
| Timeline regex-extract preview | 50 ms `safeExec` × 200-row sample | "Pattern timed out" status |
| Timeline regex-extract commit | 1 K-row dry run | Toast + refuse to commit |
| Timeline DSL filter compile | `safeRegex` shape rejection | Toast on filter apply |
| Timeline drawer highlighter | `safeRegex` compile | Silent disable for that drawer |
| YARA editor rule import | 2 KB pattern length cap | Validation error |

## Regular expressions on file text

A JavaScript regular expression cannot be interrupted once it runs: the
finder budget, the worker deadline and the render watchdog act only
between two calls. So every pattern Loupe's own code runs over a file's
text must take (near-)linear time on long runs of what it accepts, and a
bounded amount of V8's backtracking stack. The shapes that do not:

| Shape | On | Linear equivalent |
|---|---|---|
| Two runs that accept the same character with something optional between: `\s*\(?\s*`, `\s+.*`, `[^,)]{1,80}\s*,` | a word then a megabyte of spaces | Make the parts unambiguous: `\s*(?:\(\s*)?`; a lazy capture that ends on a non-space: `\s*(\S(?:[\s\S]*?\S)?)\s*` |
| A run tried from every start: `\s+$`, `[.,;]+$`, `\s*,\s*` (in `split`), `^\s*X` with the `m` flag | a line of blanks, a megabyte of blank lines | Enter the run at its start: `(?<!\s)\s+$`; `^[^\S\r\n\u2028\u2029]*X` (for `test`, or where the match start is not used); `split(',')` and trim |
| An opener scanned to its closer: `<[^>]*>`, `/\*[\s\S]*?\*\/`, `X.*Y` | a megabyte of `<`, of `x` | Search only up to the last closer (`lastCloseTagEnd` in `renderer-helpers.js`, or `slice(0, lastIndexOf(c) + 1)`); exclude the opener from the run; a test reads the first `X` of a line: `X(?<!X[^\n]*?X).*Y` |
| `(?:\\.|(?!\1).)` repeated | a run of backslashes | `(?:\\.|(?!\1)[^\\\n]|\\(?=\1))` |
| A repeated group (`(?:\s*,\s*\d+){9,}`), `X{n,}` with n > 1 followed by more | a list of millions of items | A run of the characters, checked after (`_charCodeList`); bound the repetition |

Check a rewrite against the original on random strings built from the
pattern (`require('./tests/helpers/regex-equiv.js').check(old, new,
flags)`: same matches, same groups), and keep
what it matches: a rewrite that changes matches needs a reason in its
commit.

`tests/unit/regex-linear.test.js` holds this. It lists every regex in
`src/` (`tests/helpers/regex-inventory.js`: the literals, read with the
build's tokenizer; `new RegExp` of constant strings; the decoders'
run-time `new RegExp`, captured while they scan hostile text) and the
regex strings of the bundled YARA rules, and attacks each with inputs
derived from the pattern (`tests/helpers/regex-attack.js`): for every
quantifier, runs of what it accepts after the shortest text that leads
the pattern to it, with and without a character that makes the match
fail at the end, and repeated. It fails on time that grows faster than
the size (time at n against n/2, so a slow machine does not fail it),
on a linear cost over 1000 times a yardstick pattern timed on the same
machine, and on a `RangeError` from the backtracking stack on 4.5 M
characters. `tests/unit/hostile-runs.test.js` holds the decoder pass as a
whole to linear growth on runs, pairs, lines and each language's
prefixes; `node scripts/misc/hostile_runs.js` runs the same at a
megabyte (`--node` through the Node build).

A flagged regex is fixed, or listed in the test's `EXEMPT` under the
reason it may stay: the text it sees is bounded (`maxLen`, checked: the
regex must be fast at that length), not the file's (rule source, a
number, a label from Loupe's tables, the analyst's own pattern), or the
call site gives every opener a closer. A `new RegExp(...)` built at run
time goes in the test's `DYNAMIC` table: captured, written out as
samples, or exempt with its reason. Keep both lists short.

## Renderer conventions

- **Wide renderer roots must opt in.** `#viewer` is a flex column with
  `align-items: center`, which shrink-wraps unconstrained children.
  Declare `align-self: stretch; width: 100%; min-width: 0` (+
  `table-layout: fixed` for tables).
- **Soft-wrap pathologically long lines.** A 2 MB `<td>` tanks
  layout / paint / click-to-focus. See `PlainTextRenderer.RICH_MAX_LINE_LEN`
  / `SOFT_WRAP_CHUNK`.
- **Two limit constants, two jobs:** `PARSER_LIMITS` is the *safety*
  envelope (`MAX_DEPTH`, `MAX_UNCOMPRESSED`, `MAX_RATIO`,
  `MAX_ENTRIES`, `RENDERER_TIMEOUT_MS`, `SYNC_YARA_FALLBACK_MAX_BYTES`)
  — raising weakens defences. `RENDER_LIMITS` caps **parsed data** the
  UI renders (`MAX_TEXT_LINES`, `MAX_CSV_ROWS`, `MAX_TIMELINE_ROWS`,
  `MAX_EVTX_EVENTS`) — raising affects only completeness / memory.
- **EVTX column names** live in `EVTX_COLUMNS` / `EVTX_COLUMN_ORDER`.
  Use constants, not bare `'Event ID'` strings.
- **`_reportNonFatal(where, err, opts?)`** (`src/app/app-core.js`)
  replaces silent `catch {}`. Emits a `[loupe] <where>: <message>`
  breadcrumb; unless `silent: true`, pushes an `IOC.INFO` row and
  coalesces a sidebar refresh. Build gate enforces in `app-load.js` /
  `app-yara.js`; escape-hatch comment `// loupe-allow:silent-catch`
  (unused in tree).

## Determinism (`scripts/build.py` and anything it calls)

No `datetime.now()` (one gated `SOURCE_DATE_EPOCH` fallback aside);
no file-system iteration order (use explicit `JS_FILES` / `CSS_FILES`
/ `YARA_FILES`); no random IDs / UUIDs / nonces (derive from input
SHA-256); no machine-local paths in output; no dict/set ordering that
relies on hash randomisation (sort first).
