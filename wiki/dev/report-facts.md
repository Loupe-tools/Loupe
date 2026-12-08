# Report facts

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

What a renderer leaves on `findings` for [the report](report-and-summary.md#the-report), and how to add a format's facts to it. The report is built from `findings` and nothing else: [the rules](report-and-summary.md#the-rules).

## What a renderer leaves on findings

These become nodes, listed under the file in this order:

| Kind | On `findings` | Segment of its [id](report-and-summary.md#ids) |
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
| `metadata` | `facts` groups, by the shape of each value (below) |
| The format's parse data: `peInfo`, `elfInfo`, `x509Certs`, `jarInfo`, `pcapInfo`, … | `facts` groups from its producer in `src/report-facts.js` |
| `riskReasons`, the macro facts (`hasMacros`, `macroSize`, `macroHash`), the shortcut and email fields in `TOP_FACTS` (`src/report-model.js`) | `facts` groups of their own |
| `reportBodies`, as `[{ key, label, lang, text }]` | Text bodies ahead of the file's own text: an email's headers and message, a Word document's text |
| `reportFileText = false` | Those bodies stand in for the file's raw text, which is left out |
| `_viewText`, or the text of a text format | The file's `text` body |

What a value in `metadata` becomes:

| Value | Becomes |
|---|---|
| Scalars | One `fields` group for all of them |
| An array of scalars | A `list` |
| An array of objects | A `table` |
| An object | A `fields` group of its own |
| Bytes | Left out |

- Names in these groups may be the file's: `keys: 'mixed'`.

## Adding a format's facts

1. Leave the structured data on `findings` in `analyzeForSecurity()` ([rule 2](report-and-summary.md#the-rules)), here as `findings.fooInfo`.
2. Add a producer to `src/report-facts.js`, and list it in `PRODUCERS`:

   ```js
   function foo(out, f, input) {
     const x = f.fooInfo;
     if (!x) return;
     out.fields('foo', 'Foo header', [['Version', x.version], ['Signed', x.signed]]);
     out.table('foo.parts', 'Parts', ['Name', 'Size'], arr(x.parts).map(p => [p.name, p.size]), { detail: true });
     out.list('foo.urls', 'Update URLs', arr(x.urls));
     out.script({ label: 'Foo script', name: x.scriptName, lang: 'javascript', text: x.script });
   }
   ```

3. Add its test to `tests/unit/report-facts.test.js`.
4. Re-record the Node build's baseline ([rule 8](report-and-summary.md#the-rules)).

- **Names are Loupe's labels**: `Entry point`, not `entryPoint`. Pass `{ keys: 'file' }` when they come out of the file (a version-info block, a manifest's attributes).
- **`{ detail: true }` marks reference data**: section tables, symbol lists, exports. The Summary puts it after the bodies, and cuts it before the other facts.
- **Decide by `findings` and `input.format.id`**, never by the file name ([rule 7](report-and-summary.md#the-rules)).
- **Never re-read a detection row's text to recover structure.** Record the structure where the analyser has it.
- **A producer that throws loses only its own facts.** An `error.<name>` group says so.
