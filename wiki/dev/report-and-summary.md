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
| `src/app/app-report.js` | `App._buildReport`: the shown file's report, for **Summarize** (`App._buildAnalysisText`) and **Copy report as JSON** |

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

- **What a renderer leaves on `findings`, and how to add a format's facts:** [Report facts](report-facts.md).
- **What the Node build cannot check** goes on that test's `NODE_GAPS` list and in `report.unavailable` (`CAPS` in `src/node/analyse.js`), as `[{ id, text, nodes }]`. It is always `[]` in the page ([The Node build](node-build.md)).
- **[The contents scan](contents-scan.md)** keeps a draft node for each file inside (`LoupeReport.capture`), and `LoupeReport.retain` holds the drafts to `REPORT_MAX_BYTES`.
- **`corpus.spec.ts`** checks rules 3, 5, 6 and 7 on every fixture.
- **It also checks the tiers**: the root's `severity` is the shown file's verdict, and the node of a file inside has the tier of its row in the contents scan.

| `x-text` | Whose words | Such as |
|---|---|---|
| `loupe` | Loupe's own, or a value it computed | Kinds, labels, rule names, hashes |
| `file` | Text that came out of the file | Names, paths, indicator values, metadata values, bodies |
| `mixed` | A Loupe sentence that may quote the file | Detection text, verdict driver labels, notes |

### The shape of a node

| Field | What it holds |
|---|---|
| `id`, `parent`, `children` | Its place in the tree ([Ids](#ids)) |
| `kind`, `label`, `format`, `size`, `hashes` | What it is, in Loupe's words: its [kind](report-facts.md#what-a-renderer-leaves-on-findings), label and size, and a file's detected format and hashes |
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

- `/` is the root. Each level adds one segment: the path of a file inside its container, or `@kind:key`.
- In a segment, `%`, `/`, `#`, control characters and a leading `@` are percent-encoded: `/bundle.jar/scripts%2Finstall.ps1`.
- Siblings with the same segment get `~2`, `~3`, in order.
- A body's id is `<node id>#<key>`.
- Links between nodes are ids. A verdict driver's `node` names the file inside, decoded layer, embedded object or reassembled script it came from.
- A row's `from` names the decoded layer, embedded object or reassembled script it came from.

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
- **The tree under a budget** is chosen worst first: the verdict's path, then by tier, with their containers, written in tree order. A node says how many it holds that are not listed, and a last line counts them by tier.
- **"LOW (nothing found)"** is said only of a file with no finding above info and no indicator in it or anything it holds, every file inside analysed and its detail kept.
- **A file not analysed, or whose detail the report dropped to fit,** counts as flagged: it is never folded into a count of clean files, and the first screen says how many and why.
- **What a report does not cover** is one function, `parts.coverage`: files not analysed or not held, detail not kept, rows and bodies cut. The first screen and the MCP tools read it.
- **A Why row that is an indicator** names its type and note before the value.
- **A position in a body** counts its own characters from 0, as a `loupe_read` offset does.
- **A line too long for the room** is cut inside itself (`parts.cutLine`): between code spans, or inside the span that crosses the room, closed there. A reason's first sentence stays.
- **`CONVENTION`** is the paragraph at the top that tells the reader how the file's text is marked.
- **`segments(md)`** splits a Summary back into Loupe's text and the file's. `tests/unit/report-markdown.test.js` runs a hostile corpus through every slot with it.
- **What fencing guards against:** [Untrusted content in exported reports](../security/threat-model.md#untrusted-content-in-exported-reports).
