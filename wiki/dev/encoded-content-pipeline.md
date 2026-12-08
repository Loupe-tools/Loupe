# Encoded content and deobfuscation pipeline

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

How Loupe finds content hidden in a file and decodes it layer by layer, and the rules to keep when you add a decoder or change what happens to a [decoded layer](../features/glossary.md).

What a user sees is on [Deobfuscation](../features/deobfuscation.md), every limit and its value on [Parser limits](../security/parser-limits.md#decoding-hidden-content), and the four evaluators on [Script evaluators](script-evaluators.md).

```mermaid
flowchart TD
    input["The text and bytes of a file"] --> finders["Finders look for<br/>encoded content"]
    finders --> cand["Candidate: a place in the text<br/>and what it looks like"]
    cand --> decoder["Its decoder<br/>_processCandidate"]
    decoder --> layer["Decoded layer: a finding<br/>with its bytes and indicators"]
    layer -. "its text is scanned again" .-> finders
    layer --> prune["Findings that say nothing<br/>are dropped<br/>_pruneFindings"]
    prune --> yara["YARA over each layer<br/>DecodedYaraFilter"]
    yara --> stitch["Layers stitched into one script<br/>EncodedReassembler"]
    stitch --> merge["Indicators merged into findings<br/>_mergeEncodedFindingIocs"]
```

The first six boxes are `EncodedContentDetector.scan()`, normally in a worker (`src/workers/encoded.worker.js`). The last three follow in `src/app/app-load.js`, for an opened file and for each file of the [contents scan](contents-scan.md).

## Encoded-content recursion

| What | Where |
|---|---|
| The class, `scan()`, `_processCandidate`, `_pruneFindings` | `src/encoded-content-detector.js` |
| Finders and decoders, a file per family | `src/decoders/` |
| A layer's own severity | `_assessSeverity`, `_cmdDangerSeverity` and `_scriptEvalSeverity`, in `src/decoders/` |

- A finding holds its layers in `innerFindings`, and takes their highest severity and their indicators (`_propagateInnerFindings`). The [verdict](risk-tier-calibration.md#how-the-verdict-is-computed) counts it at that severity.
- `_shouldRetainFinding` says which findings `_pruneFindings` keeps. Bruteforce mode (**🔍 Decode selection**) keeps them all.

### Adding a finder

1. **Put it in a file under `src/decoders/`** that mounts its methods with `Object.assign(EncodedContentDetector.prototype, {…})`.
2. **Add a new file to `_DETECTOR_FILES`** in `scripts/build/js_sources.py`: the page and the worker are both built from it. The class file comes first; beyond that a helper must not depend on the order of the others.
3. **Call it from `scan()`** through [the wrapper for its kind](#script-finders-and-native-binaries), and stop at `this.maxCandidatesPerType` candidates.
4. **Use only what the worker has:** no DOM, no `App`. `python3 make.py lint` fails on a name its bundle does not define.
5. **Return the kind of candidate its decoder reads:**

| Candidate | Decoded by | Layer scanned again |
|---|---|---|
| An encoding: `type`, `raw`, `offset`, `length` | `_processCandidate`, by its `type` in `_decodeCandidate` | Yes |
| `cmd-obfuscation`, with the text worked out in `deobfuscated` | `_processCommandObfuscation` | No |
| `script-eval` | `_processScriptEvalCandidate` ([Script evaluators](script-evaluators.md)) | Yes: what the script built |
| A compressed stream in the bytes | `_processCompressedCandidate` | No |

A finder that already transforms the text (reverses it, strips separators) keeps the result on its candidate, in `raw` or `_collapsed`. The scan of that layer finds what lies under it.

### What bounds the recursion

Each layer is scanned by a new `EncodedContentDetector`.

1. **Hand the budget on.** The new detector gets the parent's `_finderBudget` object itself, not a copy, with its `maxRecursionDepth`, `maxCandidatesPerType` and `bruteforce`.
2. **Charge new work to that budget.** A file and its layers share it: the slower finders' time (`FINDER_BUDGET_MS`), the bytes inflated (`_inflateCap`, `_inflateDone`), the evaluators' budget.

`maxRecursionDepth` does not count text layers: the candidates of every layer start at depth 0. It stops a compressed stream inside a compressed stream (`_inflateLayer`).

### A decoder's indicators

1. **A decoder never calls `pushIOC()`** and never pushes onto a list of `findings`. It returns `{ type, url, severity }` rows in `iocs` on its finding. Gate: `decoder-ioc`.
2. **The merge stays out of the worker.** `App._mergeEncodedFindingIocs` needs the file's text and the rows already listed ([Encoded-content IOC merge](ioc-conventions.md#encoded-content-ioc-merge)).
3. **The worker strips `_rawBytes`.** `_loadFile` sets it again on a finding that still `needsDecompression`.

## JS string-array obfuscation resolver

`_findJsStringArrayCandidates` in `src/decoders/js-assembly.js` undoes the layout that obfuscator.io and `javascript-obfuscator` produce. The JavaScript evaluator is separate ([Script evaluators](script-evaluators.md)).

- **It reads** one array of string literals, one indexer function that returns `ARR[i]` or `ARR[i ± N]`, and calls of `eval`, `Function`, `setTimeout`, `setInterval` or `atob` whose argument joins indexer calls and literals.
- **It returns** each resolved argument as a `cmd-obfuscation` candidate. A call with a part it cannot resolve is dropped whole.
- **It loads** after `cmd-obfuscation.js` in `_DETECTOR_FILES`.
- **Out of scope:** more than one array, an array shuffled at run time, `Function.prototype.constructor`, bracket-property access on what the indexer returns.

## Script finders and native binaries

`scan()` calls a finder through one of three wrappers. The Base64, hex, Base32 and compressed-stream finders are called directly and always run.

| Wrapper | For | Not run when |
|---|---|---|
| `_runFinder` | An encoding that reads the same in any text | The text is over `FINDER_MAX_INPUT_BYTES`, or the budget is spent |
| `_runScriptFinder` | Script syntax: comments, concatenation, command and JavaScript obfuscation | Also when `formatTag` is `pe`, `elf`, `macho` or `filterlist` |
| `_runLangFinder` | One language: PowerShell, Bash, Python, PHP, AppleScript, VBScript, cmd.exe | Also when the file is a script in another language and does not start this one's interpreter |

- The text of a program is a dump of unrelated strings, where script shapes line up by chance.
- A decoded layer has no format tag, so no finder is skipped for it.
- An `aggressive` or `bruteforce` scan, such as **🔍 Decode selection**, runs every finder.

## Decoded-payload YARA gate

`App._decodedYaraPass` runs `DecodedYaraFilter.applyDecodedYaraGate` (`src/decoded-yara-filter.js`) over the findings `scan()` returned.

1. **It only adds.** It sets `_yaraHits` on a finding its rules match, and never drops one.
2. **A rule opts in.** Only a rule whose `meta: applies_to` names `decoded-payload` runs: a format tag that exists for this pass (`YaraEngine.FORMAT_PREDICATES`).
3. **`any` leaves it out.** A rule for every format that should also read decoded layers says `applies_to = "any, decoded-payload"`.
4. **Bruteforce mode skips the pass**, and so does a browser without workers.
5. **A failure changes nothing:** the findings stay as they were.

Which layers it scans, and what it costs, are on [YARA cost model](workers-and-yara.md#yara-cost-model).

## Reassembled-script pipeline

`EncodedReassembler` (`src/encoded-reassembler.js`) puts a file's decoded pieces back into its text as one stitched script, `findings.reconstructedScript`. `App._reassemblyBuild` builds it before the indicators are merged; `App._reassemblyAnalyze` analyses it after.

How `build()` makes it:

- **One piece per top-level finding:** the deepest layer under it that reads as text (`_deobfuscatedText`, else `decodedBytes`).
- **The piece replaces the finding's range** in the scanned text, so a finding needs a true `offset` and `length`.
- **Invisible markers surround each piece** (`SENTINEL_OPEN`, `SENTINEL_CLOSE`). Call `EncodedReassembler.stripSentinels()` before the text is scanned or opened.

When there is none, and when it is cut (`DEFAULTS` at the top of the file):

| Case | Result |
|---|---|
| Fewer than `MIN_FINDINGS_USED` pieces, or under `MIN_COVERAGE` of the text replaced | No stitched script |
| More than `MAX_FINDINGS` top-level findings | The rest are not read |
| The script reaches `MAX_OUTPUT_BYTES` | It is cut there, and `truncated` is set |

`build()` reads `DEFAULTS`. `PARSER_LIMITS.REASSEMBLY_*` (`src/constants.js`) lists four of the values again and is not read: change both.

What `analyze()` adds:

- It runs the indicator sweep and the `decoded-payload` rules over the script, markers stripped. It never throws: a step that fails is named in `skipped`.
- YARA hits go to `reconstructedScript.yaraHits`. `src/rules/reassembled-payloads.yar` holds four rules written for stitched scripts.
- Indicators that neither list of `findings` holds are pushed into `interestingStrings`, never `externalRefs`: they are more ways to find the same payload, not more evidence.
- A row marked `_fromReassembly` is labelled by the exports (`_collectIocs` in `src/app/app-ui.js`): `x_loupe_source = "reassembly"` and the label `loupe-reassembly-derived` in STIX, a `[loupe-reassembly…]` prefix on the MISP comment.

Where it shows:

- The sidebar paints its card (`_renderReassembledScriptCard` in `src/app/app-sidebar.js`) only for two or more pieces. In the report it is the `@stitched` node.
- **▶ Analyse Deobfuscated Script** opens the text with `_isReassemblyChild: true`. That load builds no stitched script of its own; a new way to open the text must pass the flag too.
