# Encoded content and deobfuscation pipeline

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

## Encoded-content recursion

`EncodedContentDetector` (root in `src/encoded-content-detector.js`,
helpers under `src/decoders/`) drives nested base64 / hex / zlib /
chararray / SafeLinks / PowerShell-mini decoding. `_processCandidate`
is the only re-entry point with `depth + 1`; pre-transforming finders
stash `_collapsed` at find time so the inner pass collapses one ply per
round. Runs in `encoded.worker.js`; **IOC merging back into
`findings.interestingStrings` always stays on the main thread** (host
owns dedup, click-to-focus stamping, `_rawBytes` re-attachment).

To add an encoding family: drop a helper under `src/decoders/`,
extend the prototype via the trailing `Object.assign(...)` block,
append to `_DETECTOR_FILES` in `scripts/build/js_sources.py`. Helpers must not
depend on each other's load order beyond "root first, helpers after".

## JS string-array obfuscation resolver

`src/decoders/js-assembly.js` defangs the canonical
obfuscator.io / `javascript-obfuscator` shape (array literal + indexer
+ sinks into `eval`/`Function`/`setTimeout`/`atob`) and emits the
recovered payload as a `cmd-obfuscation` candidate. Loads **after**
`cmd-obfuscation.js` in `_DETECTOR_FILES`. Out of scope: multiple
arrays, runtime shuffles, `Function.prototype.constructor`,
bracket-property access on indexer returns.

## Script finders and native binaries

The finders that read script syntax (CMD / PowerShell / Bash / Python /
PHP / AppleScript / JavaScript deobfuscation, comment and concatenation
obfuscation) are skipped when the host passes `formatTag` `pe`, `elf`
or `macho`: the text of a binary is a dump of unrelated strings where
those shapes line up by chance. Encoded and compressed blobs are still
found, and what they decode to is scanned with every finder. A
selection-driven decode (aggressive / bruteforce) runs everything.

## Decoded-payload YARA gate

After `runEncoded` returns, `src/decoded-yara-filter.js` runs a second
YARA pass over retained payloads. Purely additive — stamps `_yaraHits`,
never prunes. Rules opt in via `meta: applies_to` ⊇ `decoded-payload`
(synthetic format tag in `YaraEngine.FORMAT_PREDICATES`); use
`applies_to = "any, decoded-payload"` for universal-rules-that-also-fire.
Bypassed in bruteforce mode; failure demotes to no-op via
`_reportNonFatal('decoded-yara-gate', …, {silent: true})`.

## Reassembled-script pipeline

`src/encoded-reassembler.js` runs AFTER `decoded-yara-filter`. For each
top-level `EncodedContentDetector` finding it picks the deepest decoded
text (`_deobfuscatedText` > textual `decodedBytes` > outer), splices
the result into the source at the finding's byte range wrapped in
invisible U+2063 sentinels, and exposes
`findings.reconstructedScript = { text, spans, sourceMap, coverage,
collisions, techniques, reconstructedHash, severity, yaraHits?,
novelIocs?, analyzeStats?, truncated }`.

Then `EncodedReassembler.analyze()` runs the IOC regex sweep and a
`formatTag = "decoded-payload"` YARA scan over the sentinel-stripped
stitched body; novel IOCs (diffed against `findings.interestingStrings`
+ `externalRefs`) land on `findings.interestingStrings` tagged
`_fromReassembly: true` + `_reconstructedHash: <hash>`. YARA hits
attach to `reconstructedScript.yaraHits`.

The sidebar paints a single composite card at the top of the
Deobfuscation section (`_renderReassembledScriptCard` in
`app-sidebar.js`) — per-finding cards below retain provenance detail.
The "Analyse Deobfuscated Script" button opens the sentinel-
stripped body as a synthetic file with `opts._isReassemblyChild = true`,
which flips `this._isReassemblyChild` in `_loadFile` so the child load
does NOT recursively reassemble its own reassembled body.

Bounds: `PARSER_LIMITS.REASSEMBLY_{MAX_FINDINGS, MAX_OUTPUT_BYTES,
MIN_COVERAGE, MIN_FINDINGS_USED}` (64, 4 MiB, 5 %, 2). Sidebar skips
the card when `spans.length < 2`; analyze() never throws (every
upstream failure collapses to a typed `skipped` reason).

Exports: `_collectIocs` forwards `fromReassembly` + `reconstructedHash`
into the row shape; the STIX builder emits `x_loupe_source =
"reassembly"` + `x_loupe_reconstructed_hash` + `loupe-reassembly-
derived` label on the indicator SDO; the MISP builder prefixes
`[loupe-reassembly:<hash>]` onto the attribute comment. The report (and
so the Summary) has it as the `@stitched` node, sentinels stripped. The
contents scan builds and re-analyses it for each member as `_loadFile`
does (`_reassemblyBuild` / `_reassemblyAnalyze` in `app-load.js`).

Rules: `src/rules/reassembled-payloads.yar` ships four gated rules
(`Reassembled_IEX_Invocation`, `Reassembled_DownloadExec_Chain`,
`Reassembled_Reverse_Shell_Indicator`,
`Reassembled_Staged_PowerShell_Loader`) all with
`applies_to = "decoded-payload"`.
