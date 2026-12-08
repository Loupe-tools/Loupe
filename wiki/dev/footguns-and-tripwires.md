# Footguns & Tripwires

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

Mistakes that still build and then misbehave, by the kind of change: the build, a pattern the user types, a regex over a file's text, a renderer. The [Footguns cheat-sheet](footguns-cheat-sheet.md) has the rules every change must keep.

## Build artefacts & source of truth

The page is the files of `src/` joined in a fixed order (`scripts/build/js_sources.py`). No gate checks that order: a mistake shows when the page loads.

| Rule | If it is broken |
|---|---|
| **`docs/index.html` is built and gitignored.** Never edit or commit it; rebuild with `python3 make.py build`. | The next build replaces the edit. |
| **`EARLY_JS_FILES` holds one file**, `src/app/early-drop-bootstrap.js`. Add nothing to it. | It catches a drop or paste made while the page loads; anything added delays it. |
| **Keep an entry's place in `APP_JS_FILES`.** Its comment says what it must load before or after. | A file runs before the one that defines what it uses: the page throws as it loads. |
| **Vendored libraries load after the app's scripts.** Use one only in code that runs later, such as a renderer. | Its global is not defined yet. |
| **Add `App` methods with `extendApp({...})`**, in a file listed after `src/app/app-core.js`. | A method name defined twice throws as the page loads. The `extend-app` gate fails a bare `Object.assign(App.prototype, …)`. |
| **`new App().init()` stays the last line of the last file**, `src/app/app-breadcrumbs.js`. | `init()` runs before a later file has added its methods. |
| **List a decoder helper (`src/decoders/`) once, in `_DETECTOR_FILES`**, after the class root `src/encoded-content-detector.js`. | The page and the `encoded` worker both take that list; a helper listed elsewhere is missing from one. |

The Timeline is a view of a file, not an analysis of it: the contents scan analyses [the files it shows](contents-scan.md#a-timelines-files).

- Code under `src/app/timeline/` never calls `pushIOC`, writes to `app.findings` or runs `EncodedContentDetector`. Its one analyser, `EvtxDetector.analyzeForSecurity`, feeds the Timeline only.
- A name that opens in the Timeline (`.csv`, `.log`) on binary content, or on text that `TextShape.notRows` (`src/text-shape.js`) calls markup or a script, opens in the analyser instead.

## Regex Safety

A pattern the user types can be written to run for minutes, so it is screened before it is compiled.

1. **A pattern the user typed is compiled with `safeRegex(pattern, flags)`** (`src/constants.js`), never with `new RegExp`.
2. **Every other `new RegExp(...)` carries a marker comment** on its line or one of the three lines above. `python3 make.py regex` fails the build on one with neither (`scripts/check_regex_safety.py`).

| Marker | What it claims |
|---|---|
| `/* safeRegex: builtin */` | A literal or constant source: no run-time input reaches it |
| `/* safeRegex: escaped-input */` | User input, escaped first; the gate looks for the escaping call |
| `/* safeRegex: generated-bounded */` | A source built from Loupe's own tables or limits |

- `safeRegex` refuses a pattern over 2,048 characters, and the same quantified group twice in a row: `(\w+)*(\w+)*`.
- It compiles a quantifier inside a repeated group, `(a+)+`, with `warning` set: the caller decides.
- `safeExec`, `safeTest` and `safeMatchAll` read the clock after a call returns. Their budget ends a loop over rows or matches, never one slow call, so a caller bounds its own loop.

How the Timeline does it (`src/app/timeline/`):

| Where the pattern is typed | Its own bounds | A refused or slow pattern |
|---|---|---|
| The query box (`timeline-query.js`) | 1,024 characters | Refused: an error in the query's status line |
| **ƒx Extract values**, the preview (`timeline-view-popovers.js`) | 1,024 characters; 200 rows and 250 ms for the loop | A message in the dialog: "Pattern timed out" when slow |
| The same dialog, **⚡ Extract** | A dry run on 1,000 rows, 250 ms for the loop | A toast, and nothing is extracted |
| A saved extractor, replayed when its file is reopened (`timeline-drawer.js`) | 1,024 characters | Refused: skipped without a message |

A regex string of a YARA rule the user imports is screened by `YaraEngine.validate` instead: one over 2,048 characters is an error.

## Regular expressions on file text

Nothing can interrupt one regex call: the finder budget, the worker deadline and the render watchdog act only between two calls.

So every pattern Loupe's own code runs over a file's text, the bundled YARA rules' included, must take near-linear time on a long run of what it accepts, and a bounded amount of the engine's backtracking stack.

The shapes that retry a long run:

| Shape | Slow | On | Linear |
|---|---|---|---|
| Two runs that accept the same character, with something optional between | `\s*\(?\s*`, `\s+.*`, `[^,)]{1,80}\s*,` | A word, then a megabyte of spaces | Make the parts unambiguous: `\s*(?:\(\s*)?` |
| The same, around a lazy capture | `\s*([\s\S]+?)\s*` | The same | Start and end the capture on a non-space; an all-blank one no longer matches: `\s*(\S(?:[\s\S]*?\S)?)\s*` |
| A run tried again from each of its characters | `\s+$`, `[.,;]+$` | A line of blanks | Enter the run at its start: `(?<!\s)\s+$` |
| The same, from each line start | `^\s*X` with the `m` flag | A megabyte of blank lines | `^[^\S\r\n\u2028\u2029]*X` (for `test`, or where the match start is not used) |
| The same, in `split` | `split(/\s*,\s*/)` | A megabyte of spaces | `split(',')`, then trim each part |
| An opener scanned to a closer that is not there | `<[^>]*>`, a tag pair | A megabyte of `<` | Search only up to the last closer: `slice(0, lastIndexOf(c) + 1)`, or `lastCloseTagEnd` (`src/renderer-helpers.js`) for a tag pair |
| The same, on one line | `X.*Y` | A line of `X` | Exclude the opener from the run. A `test` reads the first `X` of a line: `X(?<!X.*?X).*Y` |

A group repeated without bound, or `X{n,}` with n over 1, overflows the backtracking stack on a list of millions of items: `(?:\s*,\s*\d+){9,}` throws a `RangeError`. Match a run of the characters and check it in code (`_charCodeList` in `src/decoders/encoding-finders.js`), or bound the repetition.

A quoted string with escapes is exponential on a run of backslashes:

```text
slow     (["'])(?:\\.|(?!\1).)*\1
linear   (["'])(?:\\.|(?!\1)[^\\\n\r\u2028\u2029]|\\(?=\1))*\1
```

**A rewrite keeps what the original matched.** `require('./tests/helpers/regex-equiv.js').check(old, new, flags)` compares the two on random strings built from the patterns: same matches, same groups. A rewrite that changes matches needs a reason in its commit.

### What checks it

- `tests/unit/regex-linear.test.js` attacks every regex in `src/` and every regex string of the bundled YARA rules with long runs built from the pattern itself.
- A regex fails when its time grows faster than its input, when it is linear but far slower than a yardstick pattern, or when it overflows the backtracking stack.
- `tests/unit/hostile-runs.test.js` holds the whole decoder pass to linear growth on such runs. [tests/README.md](../../tests/README.md) has the numbers and the commands.

A flagged regex is fixed, or listed in the test's `EXEMPT` under the reason it may stay:

- **The text is not the file's:** YARA rule source, a number, a label from Loupe's own tables, the analyst's own pattern.
- **The text is bounded:** give `maxLen`, and the test checks that the regex is fast at that length.
- **Every opener has a closer:** the call site searches only up to the last closer.
- **It scans a bounded window after each start**, such as `{0,4096}`.

A `new RegExp(...)` built at run time goes in the test's `DYNAMIC` table: captured while the decoders scan hostile text, written out as samples, or exempt with its reason. Keep both lists short.

## Renderer conventions

| Rule | If it is broken |
|---|---|
| **A view that should fill the width says so:** `align-self: stretch; width: 100%; min-width: 0`, and `table-layout: fixed` on a table. | `#viewer` is a flex column that centres its children, so the view shrinks to its content. |
| **Never put a very long line in one element.** The plain-text view splits one into chunks (`PlainTextRenderer.SOFT_WRAP_CHUNK`) and turns highlighting and wrapping off (`RICH_MAX_LINE_LEN`). | A 2 MB `<td>` stalls layout, paint and click-to-focus. |
| **EVTX column names come from `EVTX_COLUMNS` and `EVTX_COLUMN_ORDER`** (`src/constants.js`), never a bare `'Event ID'`. | A bare string stops matching when a column is renamed. |
| **Read a ZIP member with `InnerFiles.readZipEntry` or `readZipText` at a cap**, never `entry.async(...)` after a check of the size its header declares. A loop over members reads at the declared size first, then tries the rest, and stops when the loop's own deadline, passed to every read, has passed. | A header can declare any size: an understated one inflates a gigabyte, and refused reads must not use up the honest members' limits. |
| **No empty `catch {}` in the load chain.** Call `this._reportNonFatal(where, err, opts?)` (`src/app/app-core.js`). | The error vanishes. The `silent-catch` gate fails a one-line `catch (e) {}` in `src/app/app-load.js` or `src/app/app-yara.js`; it passes `catch {}` with no binding. |

`_reportNonFatal` warns in the console and, unless `opts.silent` is set, adds an `info` row to the sidebar. A catch that is rightly empty carries `// loupe-allow:silent-catch` on its line.

The two limit objects of `src/constants.js` have two jobs:

- **`PARSER_LIMITS` is the safety envelope** (`MAX_DEPTH`, `MAX_UNCOMPRESSED`, `RENDERER_TIMEOUT_MS`). Raising a value weakens a defence ([Parser limits](../security/parser-limits.md)).
- **`RENDER_LIMITS` caps how much parsed data is shown** (`MAX_TEXT_LINES`, `MAX_CSV_ROWS`). Raising a value shows more and uses more memory.

## Determinism (`scripts/build.py` and anything it calls)

The same commit must build to the same bytes. No gate compares two builds: a break shows when a release is rebuilt and its hash differs ([Reproducible Build](../../SECURITY.md#reproducible-build)). The build never uses:

- **`datetime.now()`:** only the version string comes from a time ([`SOURCE_DATE_EPOCH`](building-from-source.md#determinism--source_date_epoch)).
- **The file system's order:** the files are named in `APP_JS_FILES`, `CSS_FILES` and `YARA_FILES`.
- **Random IDs, UUIDs or nonces:** derive the value from the SHA-256 of the input.
- **A path of the build machine** in the output.
- **The order of a dict or a set** that depends on hash randomisation: sort first.
