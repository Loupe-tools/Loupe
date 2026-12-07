# Adding things

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

Quick recipes. Always run `python make.py` after; stage only `src/`
edits.

## File-format renderer

1. `src/renderers/foo-renderer.js` exposing
   `static render(file, arrayBuffer, app)`.
2. Register in `src/renderer-registry.js` (+ route in
   `src/app/app-load.js` if extension-driven).
3. Add to `JS_FILES` in `scripts/build.py` (after `renderer-registry.js`,
   before `app-core.js`).
4. Viewer styles → `src/styles/viewers.css`.
5. **Docs:** formats row in `FEATURES.md`; a new kind of file or a
   headline capability also gets a phrase or one sentence in `README.md`,
   which stays a front page (the `doc-size` gate): the detail lives in
   `FEATURES.md`.

## YARA rule

1. Append to the appropriate `src/rules/*.yar` (no `//` comments — the
   linter rejects them; explanations belong in `meta:`).
2. `meta:` keys are a strict whitelist in this order:
   `description` (required) · `severity`
   (`info|low|medium|high|critical`) · `category` · `mitre` ·
   `applies_to`. Other keys are rejected. `python scripts/lint_yara.py
   --fix` normalises order, strips comments, trims whitespace.
3. **Severity is the verdict.** Auto-YARA lifts the file's risk to the
   highest severity that fired, so a rule's severity is the tier that
   rule justifies on its own: `critical` for a named family or a
   construct with no benign use, `high` for a construct that is rare in
   ordinary files, `medium` for something worth a look, `low` / `info`
   for context.
4. **Rules for PE / ELF / Mach-O** scope themselves with a magic check
   or `applies_to = "macho"`, and name a whole construct. An executable
   is megabytes of unrelated strings: any three common words are in
   there, `MPRESS` is inside `COMPRESS`, and a four-byte magic is an
   operand somewhere in the code. An API name that the renderer
   already reads from the import table belongs in
   `src/capabilities.js`, not in a second string rule.
5. **Measure it** on benign files before it ships:

   ```bash
   node scripts/misc/yara_corpus.js list.txt            # every rule at medium+
   node scripts/misc/yara_corpus.js list.txt --rule PE_Embedded_PE
   ```

   `list.txt` is one path per line. Add the benign shape that fired and
   the true positive to `tests/unit/yara-rules-precision.test.js`.
   A regex string runs over every file's text: it must not retry a long
   run (`tests/unit/regex-linear.test.js` attacks it; see [§ Regular
   expressions on file text](footguns-and-tripwires.md#regular-expressions-on-file-text)).
6. **Docs:** add a row to `FEATURES.md`'s security-analysis table only
   if the rule flags a **new class** of threat.

## Scratchpad operation

1. Add an entry to `OPS` in `src/scratch-ops.js`: `{ id, label, group,
   input: 'text' | 'bytes' | 'value', params: [...], run(input, params,
   ctx), help?, summary? }`. `params` are `{ key, label, type: 'text' |
   'select' | 'number' | 'check', value, options? }`; the view builds the
   controls from them. `run` returns a string, a `Uint8Array`, or
   `ScratchOps.text(s, { note })` / `ScratchOps.bytes(b, { note, info })`;
   it may be `async`.
2. Bad input throws `ScratchOps.fail('…')` with a message the analyst can
   act on (what is wrong and where), never a bare exception. A parameter
   the operation cannot run without that is empty throws
   `ScratchOps.need('a key', 'key')` instead (what it needs, the
   parameter's key): `ScratchRecipe.run` reports it as `{ status:
   'error', needs: true, param }`, the steps after it wait, and the view
   outlines the field and does not count the step as failed. Only an
   empty field is a need: a key that is not hex is a failure.
3. Static only: transform the text, never evaluate it. A regular
   expression from a parameter goes through `userRegex` (it calls
   `safeRegex`); a regex of your own over the text must not backtrack
   (a single character class repeated, no nested quantifiers).
4. Tests in `tests/unit/scratch-ops.test.js`: a round trip where there
   is an inverse, the tolerant inputs analysts paste, bad input → the
   message, a large input. A text parameter that is empty by default
   needs an entry in that file's `NEEDS_INPUT`. If the operation reads a layer the decoders
   produce, map that encoding in `ENCODING_OPS` (`src/scratch-recipe.js`)
   so Auto lays it down as this step; if a shape of text calls for it,
   add a hint in `hints()`.
5. **Docs:** the operations table in `FEATURES.md § Scratchpad`.

## Export format

Toolbar **Export** is a declarative menu in `src/app/app-ui.js`.
Exporters are offline, sync (or `async` for `crypto.subtle` only), and
default to the clipboard.

1. Add `_buildXxx(model)` + `_exportXxx()` to the
   `Object.assign(App.prototype, {...})` block. Reuse `_collectIocs`,
   `_fileMeta`, `fileHashes`, `findings`, `_fileSourceRecord`,
   `_copyToClipboard` + `_toast`, `_buildAnalysisText(Infinity)`, or
   `_buildReport()` (the structured analysis, [The report](report-and-summary.md#the-report)). For
   actual file output use `_downloadText/Bytes/Json` /
   `_exportFilename` — **never call `URL.createObjectURL` directly**;
   add a helper to `src/file-download.js`.
2. Register in `_getExportMenuItems()` —
   `{ id, icon, label, action }`. Prefix label with `Copy ` for
   clipboard actions; `{ separator: true }` for dividers.
3. The dispatcher in `_openExportMenu()` wraps every action in
   try/catch + error toast.
4. **Don't** vendor a new library (use `crypto.subtle` /
   existing `_uuidv5()`), fabricate vendor-specific extensions (e.g.
   `x_loupe_*` STIX properties), or relax CSP.
5. **Docs:** column in `FEATURES.md § Exports`.

## Theme

A theme is a token overlay — never selectors / layout / components.

1. `src/styles/themes/<id>.css` scoped to `body.theme-<id>`,
   re-declaring only tokens from `src/styles/core.css` (accent, risk
   palette, hairlines, panels, text, banners). Never use a hardcoded
   hex / `rgba(...)` in `body.dark` — there's a token for every
   surface.
2. Register in `CSS_FILES` (`scripts/build.py`).
3. Register in `THEMES` (`src/app/app-ui.js`) —
   `{ id, label, icon, dark }`.
4. Add the id to `THEME_IDS` in the FOUC bootstrap inside
   `scripts/build.py`; also `DARK_THEMES` if dark.
5. **Docs:** `FEATURES.md` if shipped in the picker; `README.md` only
   if promoted.

The FOUC bootstrap stamps the saved theme class on `<body>` before
first paint (or stashes on `<html>` + one-shot `MutationObserver` if
`<body>` hasn't parsed yet). Fallback: saved `loupe_theme` → OS
`prefers-color-scheme` → `'dark'`.

## Vendored library (new or upgrade)

1. Drop upstream bytes at `vendor/<name>.js` **unmodified**.
2. SHA-256 it (`sha256sum` / `Get-FileHash -Algorithm SHA256`).
3. New library: read & inline it in `scripts/build.py`.
4. **Docs (required):** rotate the row in `VENDORED.md` — path,
   version, licence, SHA-256, upstream URL. A vendor change without a
   `VENDORED.md` change fails CI.

## Security-relevant default (CSP / parser limits / sandbox flags)

1. Edit the appropriate source (`scripts/build/csp.py` for CSP,
   `src/parser-watchdog.js` / `src/constants.js` for `PARSER_LIMITS`).
2. **Docs (required):** update the relevant row in `SECURITY.md`
   (threat model or design decisions); flag user-visible changes in
   `FEATURES.md`.
