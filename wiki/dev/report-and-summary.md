# The report and the Summary

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

The report is an analysed file as one JSON tree of [artifacts](../features/glossary.md#what-loupe-reports): the file is the root, and each thing Loupe found in it sits under the thing it was found in. The Summary is that tree as Markdown. [Exports](../features/exports.md) says what a user gets from both.

```mermaid
flowchart LR
    findings["Findings of<br/>the analysed file"] --> build["Build the tree<br/>LoupeReport.build"]
    members["Nodes of the files inside,<br/>kept by the contents scan"] --> build
    build --> report["The report:<br/>one tree of artifacts"]
    report --> summary["Summarize:<br/>the Summary"]
    report --> json["Copy report<br/>as JSON"]
    report --> mcp["MCP server<br/>dist/loupe-mcp.js"]
    report --> tests["Tests<br/>__loupeTest.dumpReport()"]
```

| File | What it holds |
|---|---|
| `src/report-model.js` | `LoupeReport`: builds the tree, and reads it |
| `src/report-schema.js` | `LoupeReportSchema`: its JSON Schema, and a validator |
| `src/report-facts.js` | `ReportFacts`: the producers of each format's facts |
| `src/report-markdown.js` | `LoupeReportMarkdown`: the Summary |

## The report

### The rules

1. **The four `src/report-*.js` files are pure**: no DOM, no `App`. They run in the Node build, and in unit tests under `tests/helpers/load-bundle.js`.
2. **A renderer contributes through `findings`, nothing else.** `LoupeReport.build` reads findings and never the DOM. Leave the data there in `analyzeForSecurity()`: the contents scan and the Node build never call `render()`.
3. **Every node has every field** (`src/report-schema.js`). One that does not apply is `null` or `[]`, never missing.
4. **Every string says whose words it holds**: its `x-text` in the schema (below). Keep a new field to one kind of text, and annotate it. `LoupeReportSchema.textOf('indicators.value')` answers for a field.
5. **Deterministic.** The same bytes and settings give the same JSON: no times, no random ids, everything in the order found.
6. **Bounded.** The caps are `PARSER_LIMITS.REPORT_*` in `src/constants.js` ([values](../security/scan-and-tool-limits.md#report)). What is cut is counted in the node's `truncated`.
7. **The format decides, not the name.** A file gives the same report under a hashed name, so a producer asks `findings` and `input.format.id`. `REPORT_NAME_DEPENDENT` in `tests/e2e-fixtures/corpus.spec.ts` lists the exceptions, and may only shrink.
8. **The Node build's report equals the page's** for every fixture (`tests/unit/node-parity.test.js`). After a change to what a report holds, re-record the baseline and read its diff:

   ```bash
   LOUPE_UPDATE=1 python3 scripts/run_tests_e2e.py tests/e2e-fixtures/node-parity.spec.ts
   git diff tests/fixtures/node-parity.jsonl
   ```

- **What the Node build cannot check** goes on that test's `NODE_GAPS` list and in `report.unavailable` (`CAPS` in `src/node/analyse.js`), as `[{ id, text, nodes }]`. It is always `[]` in the page ([The Node build](node-build.md)).
- **[The contents scan](contents-scan.md)** keeps a draft node for each file inside (`LoupeReport.capture`), and `LoupeReport.retain` holds the drafts to `REPORT_MAX_BYTES`.
- **`corpus.spec.ts`** checks rules 3, 5, 6 and 7 on every fixture.

| `x-text` | Whose words | Such as |
|---|---|---|
| `loupe` | Loupe's own, or a value it computed | Kinds, labels, rule names, hashes |
| `file` | Text that came out of the file | Names, paths, indicator values, metadata values, bodies |
| `mixed` | A Loupe sentence that may quote the file | Detection text, verdict driver labels, notes |

### The shape of a node

| Field | What it holds |
|---|---|
| `id`, `parent`, `children` | Its place in the tree ([Ids](#ids)) |
| `kind`, `label`, `format`, `size`, `hashes` | What it is, in Loupe's words: its [kind](#what-a-renderer-leaves-on-findings) and label, and a file's detected format, size and hashes |
| `name`, `path` | Its name and its path in its container, in the file's words |
| `analysis` | `{ status, why, text }`: whether it was analysed, and if not, why |
| `severity`, `verdict`, `reason` | Its rating, a file's verdict with its drivers, and the first driver in a few words |
| `scan` | For a container, how far the contents scan got |
| `detections`, `indicators` | Its rows |
| `facts` | What the format knows, in groups: each is `fields`, a `table` or a `list` |
| `bodies` | Its texts, described. The text itself is in `report.bodies`, by body id. |
| `counts`, `truncated` | How many children, rows and bodies it has, and what the caps cut from it |

What `analysis.status` says:

- **`analysed`**: a file Loupe analysed. Its `verdict` is `Verdict.compute` over its findings, the call the contents scan makes for its row.
- **`incomplete`**: analysed, but Loupe could not read all of it. Its detections in category `incomplete` say what.
- **`skipped`**, **`pending`**: a file Loupe did not analyse (`why` says why), or has not reached yet.
- **`part`**: not a file, so no verdict. Its `severity` is the rating Loupe gave it, if any (a decoded layer's, an embedded object's worst verdict).

### Ids

- `/` is the root. Each level adds one segment: a member's path inside its parent, or `@kind:key`.
- In a segment, `%`, `/`, `#`, control characters and a leading `@` are percent-encoded: `/bundle.jar/scripts%2Finstall.ps1`.
- Siblings with the same segment get `~2`, `~3`, in order.
- A body's id is `<node id>#<key>`.
- Links between nodes are ids: a row's `from` and a verdict driver's `node` name the member, decoded layer, embedded object or reassembled script it came from.

### What a renderer leaves on findings

These become nodes, listed under the file in this order:

| Kind | On `findings` | Segment |
|---|---|---|
| `file`: a file inside | `_innerFiles` and `inner.items` | Its path |
| `object`: an embedded OLE object, over the files it carries | `oleObjects` (`OleObjects.apply`) and their `payloads` | `@object:1` |
| `macro`: a VBA module, its source as a body | `modules`, and `autoExec` as `{ module, patterns }` | `@macro:ThisDocument` |
| `script`: a script the file carries | `metadata.pdfJavaScripts`, or a producer's `out.script()` | `@script:1` |
| `decoded`: a decoded layer, under the layer it came from | `encodedContent` and its `innerFindings`; a row's `_encodedFinding` links it to its layer | `@decoded:2` |
| `stitched`: the reassembled script | `reconstructedScript` | `@stitched` |

These go on the file's own node:

| On `findings` | Becomes |
|---|---|
| `externalRefs`, `interestingStrings` | `detections` (`IOC.YARA`, `IOC.PATTERN` and `IOC.INFO` rows) and `indicators` (the rest). `_inner` rows are left out: they are the children. |
| `metadata` | `facts`: scalars as one `fields` group, an array of scalars as a `list`, an array of objects as a `table`, an object as its own `fields` group. Bytes are left out. Names may be the file's: `keys: 'mixed'`. |
| The format's parse data: `peInfo`, `elfInfo`, `x509Certs`, `jarInfo`, `pcapInfo`, … | `facts` groups from its producer in `src/report-facts.js` |
| `riskReasons`, the macro facts (`hasMacros`, `macroSize`, `macroHash`), the shortcut and email fields in `TOP_FACTS` | `facts` groups of their own |
| `reportBodies`, as `[{ key, label, lang, text }]` | Text bodies ahead of the file's own text: an email's headers and message, a Word document's text |
| `reportFileText = false` | Those bodies stand in for the file's raw text, which is left out |
| `_viewText`, or the text of a text format | The file's `text` body |

### Adding a format's facts

1. Leave the structured data on `findings` (rule 2), here as `findings.fooInfo`.
2. Add a producer to `src/report-facts.js`, and list it in `PRODUCERS`:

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

3. Add its test to `tests/unit/report-facts.test.js`.

- **Names are Loupe's labels**: `Entry point`, not `entryPoint`. Pass `{ keys: 'file' }` when they come out of the file (a version-info block, a manifest's attributes).
- **`{ detail: true }` marks reference data**: section tables, symbol lists, exports. The Summary puts it after the bodies, and cuts it before the other facts.
- **Never re-read a detection row's text to recover structure.** Record the structure where the analyser has it.
- **A producer that throws loses only its own facts.** An `error.<name>` group says so.

### Reading a report

| Call | Gives |
|---|---|
| `LoupeReport.outline(report)` | The tree, without detail or bodies |
| `LoupeReport.artifact(report, id)` | One node, its children as stubs |
| `LoupeReport.read(report, bodyId, offset, length)` | A slice of a body |
| `LoupeReport.indicators(report, id, deep)` | The indicator rows of a node, or of its subtree |

## The Summary

`LoupeReportMarkdown.render(report, { budget, nicelisted, ipInfo })` in `src/report-markdown.js` writes the report as Markdown. It reads the report only, so a file inside gets the same detail as the opened file.

1. **Text from the file is fenced, never plain.** Text the schema tags `file` or `mixed` is written only through `code()`, or in a fenced block after a `**File data**` line.
2. **`plain()` is for Loupe's own words.** YARA rule names and descriptions are the only other text written plain, with their Markdown made inert.
3. **A new kind of text** goes through `code()`, a fence, or `plain()` if and only if it is Loupe's own.
4. **What is cut is named.** Pieces go in most important first while they fit the budget; the rest is listed under **Left out** by node and body id, with its size.
5. **Deterministic.** No dates, no random ids, numbers formatted without the locale.

- **Order of the sections:** [Summarize button](../features/exports.md#summarize-button). The first screen follows each driver through `verdict.drivers[].node` to the artifact that set it, and writes each entry of `unavailable` as a **Not checked here** line.
- **Order inside a node:** detections above `info`, indicators, facts, bodies, `info` detections, `detail` facts, nicelisted indicators.
- **`CONVENTION`** is the paragraph at the top that tells the reader how the file's text is marked.
- **`segments(md)`** splits a Summary back into Loupe's text and the file's. `tests/unit/report-markdown.test.js` runs a hostile corpus through every slot with it.
- **What fencing guards against:** [Untrusted content in exported reports](../security/threat-model.md#untrusted-content-in-exported-reports).
