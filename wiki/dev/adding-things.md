# Adding things

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

Recipes for the common kinds of change: the files to touch, in order, and the command to run. After any of them run `python3 make.py`, and never stage build output such as `docs/index.html` or `dist/`: `.gitignore` lists it.

## File-format renderer

The [Renderer contract](renderer-contract.md) has the class and the rules it keeps. For a format with the id `foo`:

1. **Class.** `src/renderers/foo-renderer.js`, with `analyzeForSecurity(buffer, fileName)` and `render(buffer, fileName)` ([What a renderer is](renderer-contract.md#what-a-renderer-is)).
2. **Load order.** List the file in `APP_JS_FILES` (`scripts/build/js_sources.py`), before `src/renderer-registry.js`.
3. **Detection.** An entry in `RendererRegistry.ENTRIES` (`src/renderer-registry.js`) with a `magic` or `textSniff` test ([The bytes say what a file is](renderer-contract.md#the-bytes-say-what-a-file-is)). The first match wins: a format built on ZIP goes before the `zip` entry.
4. **Handler.** A row in `SPEC` (`src/renderer-dispatch-factory.js`), or a handler written by hand in `src/app/app-load.js`.
5. **Size cap.** A row in `PARSER_LIMITS.MAX_FILE_BYTES_BY_DISPATCH` (`src/constants.js`).
6. **Manifest.** Run `python3 scripts/gen_dispatch_manifest.py`. The `dispatch-sync` gate fails an id without its handler, cap or manifest entry.
7. **Label.** The format's display name, a row in `FORMAT_LABEL` (`src/file-format.js`).
8. **YARA.** List the id in `YaraEngine.FORMAT_PREDICATES` (`src/yara-engine.js`): an `is_foo` entry, and `is_text_like` if the format is text. A rule's `applies_to` matches no id that is missing there, `any` included.
9. **Styles.** The view's CSS, in `src/styles/viewers.css`.
10. **Report.** Structured data gets a producer in `src/report-facts.js` ([Adding a format's facts](report-facts.md#adding-a-formats-facts)).
11. **Test.** Add a sample in a folder of `examples/`: `tests/e2e-fixtures/corpus.spec.ts` fails a renderer that no fixture reaches. Record what it shows, read the diff of `tests/e2e-fixtures/expected.jsonl`, then run `python3 make.py test`.

    ```bash
    LOUPE_UPDATE=1 python3 scripts/run_tests_e2e.py tests/e2e-fixtures/corpus.spec.ts
    python3 scripts/gen_expected.py
    LOUPE_UPDATE=1 python3 scripts/run_tests_e2e.py tests/e2e-fixtures/node-parity.spec.ts
    ```

12. **Docs.** A row in [Supported formats](../features/supported-formats.md), the cap in [File size by format](../security/parser-limits.md#file-size-by-format), and what Loupe flags on the format's page under `../features/`. A new kind of file also gets a phrase in the "What it opens" table of `README.md`.

## YARA rule

1. **Add the rule** to the file in `src/rules/` that fits it. No comments: the linter rejects them, and an explanation goes in `meta:`.
2. **`meta:` holds only these keys, in this order:** `description` (required), `severity` (`info`, `low`, `medium`, `high` or `critical`), `category`, `mitre`, `applies_to`.
3. **Run `python3 scripts/lint_yara.py --fix`.** It sorts the keys, strips comments and fixes whitespace.
4. **Severity is the verdict.** A rule that matches lifts the file's verdict to its severity ([Risk tier calibration](risk-tier-calibration.md)), so pick the tier the rule justifies on its own:

   | Severity | For |
   |---|---|
   | `critical` | A named family, or a construct with no benign use |
   | `high` | A construct that is rare in ordinary files |
   | `medium` | Something worth a look |
   | `low`, `info` | Context |

5. **A rule for PE, ELF or Mach-O** scopes itself with a magic check or `applies_to`, and names a whole construct. A program is megabytes of unrelated strings: three common words, a short name or a four-byte magic are in there by chance.
6. **An API name the renderer already reads from the import table** goes in `src/capabilities.js`, not in a second string rule.
7. **Measure it** on benign files before it ships. `list.txt` holds one path per line.

   ```bash
   node scripts/misc/yara_corpus.js list.txt                        # every rule at medium and above
   node scripts/misc/yara_corpus.js list.txt --rule PE_Embedded_PE  # every hit of one rule
   ```

8. **Test.** Add the benign shape that fired, and the true positive, to `tests/unit/yara-rules-precision.test.js`.
9. **A regex string must not retry a long run.** It runs over every file's text, and `tests/unit/regex-linear.test.js` attacks it ([Regular expressions on file text](footguns-and-tripwires.md#regular-expressions-on-file-text)).
10. **Docs.** Only when the rule flags a new class of threat: a row on the page for that kind of file, under `../features/`.

## Scratchpad operation

1. **Add an entry to `OPS`** in `src/scratch-ops.js`. The view builds the step's controls from `params`.

   ```js
   { id, label, group, input: 'text' | 'bytes' | 'value',
     params: [{ key, label, type: 'text' | 'select' | 'number' | 'check', value, options? }],
     run(input, params, ctx), help?, summary? }
   ```

2. **`run` returns** a string, a `Uint8Array`, `ScratchOps.text(s, { note })` or `ScratchOps.bytes(b, { note, info })`. It may be `async`.
3. **Bad input throws `ScratchOps.fail('…')`**, with a message the analyst can act on: what is wrong and where. Never a bare exception.
4. **An empty parameter the operation cannot run without throws `ScratchOps.need('a key', 'key')`**: what it needs, then the parameter's key. The step shows as unfinished, not failed, and the steps after it wait.
5. **Only an empty field is a need.** A key that is not hex is a failure.
6. **Static only.** Transform the text, never evaluate it.
7. **Regex.** A pattern from a parameter goes through `userRegex`, which calls `safeRegex`. A regex of your own over the text must not backtrack: a single character class repeated, no nested quantifiers.
8. **Tests** in `tests/unit/scratch-ops.test.js`: a round trip where there is an inverse, the tolerant inputs analysts paste, bad input and its message, a large input. A text parameter that is empty by default needs an entry in `NEEDS_INPUT` there.
9. **Auto.** If the operation reads a layer the decoders produce, map that encoding in `ENCODING_OPS` (`src/scratch-recipe.js`), so that Auto lays it down as this step. If a shape of text calls for it, add a hint in `hints()`.
10. **Docs.** A row in the [Operations](../features/scratchpad.md#operations) tables.

## Export format

The toolbar's **Export** menu is a list of items in `src/app/app-ui.js`. An export works offline and copies to the clipboard by default. It is synchronous, or `async` only for `crypto.subtle`.

1. **Write `_buildXxx()` and `_exportXxx()`** in the `extendApp({...})` block of that file, reusing what is there:

   | For | Use |
   |---|---|
   | Indicators | `_collectIocs()` |
   | The file | `_fileMeta`, `fileHashes`, `_fileSourceRecord()` |
   | The analysis | `findings`, `_buildReport()` ([The report](report-and-summary.md#the-report)), `_buildAnalysisText(Infinity)` |
   | The clipboard | `_copyToClipboard()`, then `_toast()` |
   | A file | `_downloadText()`, `_downloadBytes()` or `_downloadJson()`, named by `_exportFilename()` |

2. **Never call `URL.createObjectURL` directly.** A new kind of download is a helper in `src/file-download.js`.
3. **Add the item** to `_getExportMenuItems()`: `{ id, icon, label, action }`, or `{ separator: true }` for a divider. The label of a clipboard action starts with `Copy `.
4. **Errors.** The menu catches what an action throws and shows an error toast. It does not catch a promise's rejection: handle that as `_exportStix()` does.
5. **Do not** vendor a library for it (`crypto.subtle` and `_uuidv5()` are there), and do not relax the CSP.
6. **Docs.** A column in the [Format × contents matrix](../features/exports.md#format--contents-matrix) and a row in [Export menu actions](../features/exports.md#export-menu-actions).

## Theme

A theme sets CSS variables and nothing else: no other selector, no layout, no component rule. A colour that changes with the theme is a variable, which the component's rule reads ([UI design system](architecture.md#ui-design-system)).

1. **The file.** `src/styles/themes/<id>.css`: one `body.theme-<id> { … }` block that re-declares variables of `src/styles/core.css` (accent, risk palette, hairlines, panels, text, banners).
2. **Build.** List it in `CSS_FILES` (`scripts/build.py`).
3. **Picker.** A row in `THEMES` (`src/app/app-ui.js`): `{ id, label, dark, preview: { bg, accent, risk } }`. `dark: true` starts the theme from the dark palette.
4. **First paint.** Add the id to `THEME_IDS` in `THEME_BOOTSTRAP_JS` (`scripts/build.py`), and to `DARK_THEMES` if it is dark. That script applies the saved theme before the page first paints.
5. **Docs.** The **Themes** row of [Settings, themes, nicelists and help](../features/user-interface.md#settings-themes-nicelists-and-help), and the `loupe_theme` row of [Persistence keys](persistence-keys.md).

## Vendored library (new or upgrade)

1. **Put the upstream file** at `vendor/<name>.js`, unmodified.
2. **Take its SHA-256**: `sha256sum vendor/<name>.js`, or `Get-FileHash -Algorithm SHA256` in PowerShell.
3. **Add or update its row in [`VENDORED.md`](../../VENDORED.md)** in the same commit: path, version, licence, SHA-256, upstream URL.
4. **Run `python3 make.py verify`**, as CI does. It fails a file in `vendor/` whose hash differs from its row, or that has no row.
5. **A new library only:** read it in `scripts/build.py` and give it a script element there, as the other libraries have. For the Node build, list it in `NODE_VENDORS` (`scripts/build/js_sources.py`) and in `_vendor_text` (`scripts/build.py`).

## Security-relevant default (CSP / parser limits / sandbox flags)

Change the code and the page that states the default in the same commit.

| Default | Source | Page to update |
|---|---|---|
| The page's CSP | `PAGE_CSP_DIRECTIVES` in `scripts/build/csp.py` | [Content-Security-Policy](../security/content-security-policy.md) |
| A parser limit | `PARSER_LIMITS` in `src/constants.js` | [Parser limits](../security/parser-limits.md), or the one of its five pages that holds the limit |
| The sandbox preview's flags and its CSP | `src/sandbox-preview.js` | [How a preview is sandboxed](../security/threat-model.md#how-a-preview-is-sandboxed) |

- A limit the workers also use is copied into their shims: run `python3 scripts/gen_worker_shims.py --write`, or the `shim-codegen` gate fails.
- Where [Security design decisions](../security/security-design-decisions.md) gives the reason for a default, update that row too.
- A change a user would notice also goes on its page under `../features/`.
