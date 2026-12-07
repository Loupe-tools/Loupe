# The report and the Summary

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

## The report

`src/report-model.js` (`LoupeReport`) turns an analysed file into one
JSON tree of what Loupe found in it; `src/report-schema.js`
(`LoupeReportSchema`) is its JSON Schema and a validator. Both are pure:
no DOM, no `App`, runnable under `tests/helpers/load-bundle.js`. So are
the two that feed and read it: `src/report-facts.js` (`ReportFacts`, a
format's facts) and `src/report-markdown.js` (`LoupeReportMarkdown`, the
Summary). The consumers are **Summarize** (`App._buildAnalysisText`),
**Copy report as JSON** (`src/app/app-report.js`),
`__loupeTest.dumpReport()` and the MCP server (`dist/loupe-mcp.js`).

- **One tree, one node shape.** The file is the root. Below it, each in
  the order shown: the files it holds (the contents scan's rows), embedded
  OLE objects with the files they carry, VBA modules, PDF scripts, decoded
  layers (each under the layer it was decoded from) and the reassembled
  script. Kinds: `file`, `object`, `macro`, `script`, `decoded`,
  `stitched`. Every node has every field (`null` / `[]` where it does not
  apply): `id`, `parent`, `kind`, `name`, `label`, `path`, `format`,
  `size`, `hashes`, `analysis { status, why, text }`, `severity`,
  `verdict`, `reason`, `scan`, `counts`, `detections`, `indicators`,
  `facts`, `bodies`, `truncated`, `children`. A file's `verdict` is
  `Verdict.compute` over its findings, the call the scan makes for its
  row; a part (`analysis.status: 'part'`) has no verdict of its own and
  its `severity` is the rating Loupe gave it (a decoded layer's, an OLE
  object's worst verdict), if any. A file Loupe could not read all of is
  `analysis.status: 'incomplete'` (its detections in category
  `incomplete` say what), one it did not analyse `skipped` with `why`.
- **Ids.** `/` is the root; each level adds one segment: a member's path
  inside its parent, or `@kind:key` (`@macro:ThisDocument`,
  `@decoded:2`, `@object:1`, `@script:1`, `@stitched`). `%`, `/`, `#`,
  control characters and a leading `@` are percent-encoded in a segment
  (`/bundle.jar/scripts%2Finstall.ps1`); siblings with one segment get
  `~2`, `~3` in order. A body is `<node id>#<key>`. Links between nodes
  are ids: a verdict driver's `node` (the member, decoded layer, embedded
  object or reassembled script it came from) and a row's `from`.
- **Whose words.** Every string in the schema carries `x-text`: `loupe`,
  `file` (names, paths, indicator values, metadata values, bodies) or
  `mixed` (a Loupe sentence that may quote the file: detection text,
  driver labels, notes). `LoupeReportSchema.textOf('indicators.value')`
  answers by path. Keep a new field to one kind of text, and annotate it.
- **Overview and detail.** `LoupeReport.outline(report)` is the tree
  with kind, name, verdict, reason and counts only; `artifact(report, id)`
  is one node with its children as stubs; `read(report, bodyId, offset,
  length)` a slice of a body; `indicators(report, id, deep)` the rows of a
  node or a subtree. Bodies live in `report.bodies`, out of the nodes.
- **`unavailable`.** Top-level: what the program that built the report
  could not check, `[{ id, text, nodes }]`. Always `[]` in the page; the
  Node build fills it (`LoupeReport.build(input, { unavailable })`), and
  the Summary writes each as a **Not checked here** line on the first
  screen.
- **Deterministic.** Same bytes and settings → the same JSON: no times,
  no random ids, order as found. `version` is the schema version.
  `corpus.spec.ts` checks every fixture: valid, the same when built
  twice, the root's tier equal to the verdict, within its cap, each
  member's node equal to its row, and the same under a hashed name
  (`REPORT_NAME_DEPENDENT` lists the exceptions; it may only shrink).
- **Bounded.** `PARSER_LIMITS.REPORT_*` (SECURITY.md § Parser Limits).
  The contents scan captures a draft per member (`LoupeReport.capture`)
  and keeps it under the same byte cap with `LoupeReport.retain`, which
  drops the bodies of files rated no higher than the one arriving.

**How a renderer contributes.** Through `findings`, nothing else:

| On `findings` | Becomes |
|---|---|
| `externalRefs` / `interestingStrings` | the node's `detections` (YARA / Pattern / Info) and `indicators` (the rest), as the Summary splits them; `_inner` rows are left out (they are the children) |
| `metadata` | `facts`: scalars in one `fields` group, an array of scalars a `list`, an array of objects a `table`, an object its own `fields` group; bytes are left out. Their names may be the file's (`keys: 'mixed'`) |
| the format's parse data and structured lists (`peInfo`, `elfInfo`, `machoInfo`, `x509Certs`, `jarInfo`, `clickOnceInfo`, `msixInfo`, `browserExtInfo`, `wasmInfo`, `pythonInfo`, `pycInfo`, `autoitInfo`, `pcapInfo`, `msiCustomActions`, `htmlForms`, `htaScripts`, `mofInfo`, `xsltInfo`, `scfInfo`, `libraryMsLocations`) | `facts` groups from the producers in `src/report-facts.js`; scripts a format carries (an AutoHotkey script, an MSI custom action's inline script) become `script` nodes |
| `reportBodies` (`[{ key, label, lang, text }]`) | text bodies of the file's node before its `text` (an email's headers and decoded message, a Word document's text). `reportFileText = false` says they stand in for the file's raw text, which is then left out (an email's raw MIME repeats the message and its attachments in Base64) |
| `riskReasons`, the macro facts (`hasMacros`, `macroSize`, `macroHash`), `lnkTarget` / `lnkArgs` / `lnkWorkingDir`, `authResults` / `spf` / `dkim` / `dmarc` | `facts` groups of their own |
| `modules` (+ `autoExec` `{ module, patterns }`) | `macro` nodes with the source as a body |
| `metadata.pdfJavaScripts` | `script` nodes |
| `encodedContent` (`innerFindings`) | `decoded` nodes; an indicator row with `_encodedFinding` points at its layer |
| `reconstructedScript` | the `stitched` node |
| `oleObjects` (`OleObjects.apply`) | `object` nodes; the files they carry (`payloads`) sit under them |
| `_innerFiles` + `inner.items` | the member `file` nodes |
| `_viewText`, or the text of a text format | the file's `text` body |

**Adding a format's facts.** Leave the structured data on `findings` in
`analyzeForSecurity` (never only in `render()`: the contents scan and
Node never call it), then add a producer to `src/report-facts.js`:

```js
function foo(out, f, input) {
  const x = f.fooInfo;
  if (!x) return;
  out.fields('foo', 'Foo header', [['Version', x.version], ['Signed', x.signed]]);
  out.table('foo.parts', 'Parts', ['Name', 'Size'], x.parts.map(p => [p.name, p.size]), { detail: true });
  out.list('foo.urls', 'Update URLs', x.urls);
  out.script({ label: 'Foo script', name: x.scriptName, lang: 'javascript', text: x.script });
}
```

- Field and column names are Loupe's labels (`Entry point`, not
  `entryPoint`); pass `{ keys: 'file' }` when the names come out of the
  file (a version-info block, a manifest's attributes).
- `{ detail: true }` marks reference data (section tables, symbol lists,
  exports) the Summary puts after the bodies and drops first.
- Decide by `findings` and `input.format.id` (the detected format), never
  the file name.
- Never re-read a detection row's text to recover structure: record the
  structure where the analyser has it.
- A producer that throws loses only its own facts (an `error.<name>`
  group says so). `tests/unit/report-facts.test.js` holds one test per
  format.

## The Summary

`LoupeReportMarkdown.render(report, { budget, nicelisted, ipInfo })`
(`src/report-markdown.js`) writes the report as Markdown. It reads the
report only, so a member's detail reaches the Summary exactly as the
opened file's does.

- **Order.** First screen (what the file is, the verdict, why, each driver
  followed through `verdict.drivers[].node` to the artifact that set it),
  the tree (compact: the path and the flagged nodes, at most 30 % of the
  budget), the evidence (nodes on the path of the first drivers first,
  deepest file first, then other flagged nodes, then the rest), then what
  was left out.
  Inside a node: findings above info, indicators, facts, bodies, info
  notes, `detail` facts, nicelisted indicators.
- **Budget.** Each piece of a node is an item with a priority (its kind
  and the node's class); long lists and bodies enter as a head and a
  tail. Items go in most important first while they fit; whatever is cut
  is listed under "Left out" by node and body id with its size.
- **Fencing.** Text the schema tags `file` or `mixed` only appears through
  `code()` (a code span whose backtick run is longer than any run in the
  value, `|` escaped in tables, line breaks as `⏎`) or in a fenced block
  whose fence is longer than any backtick run in the body, after a
  `**File data**` line. Hidden and direction-changing characters are
  written as `⟨U+XXXX⟩`. YARA rule names and descriptions are the only
  non-Loupe text written plain (with Markdown made inert). The paragraph
  `CONVENTION` tells the reader this. A new kind of text in the Summary
  goes through `code()`, a fence, or `plain()` if and only if it is
  Loupe's own; `segments(md)` splits Markdown back into Loupe's text and
  the file's, and `tests/unit/report-markdown.test.js` runs a hostile
  corpus through every slot.
- **Deterministic.** No dates, no random ids, numbers formatted without
  the locale.
