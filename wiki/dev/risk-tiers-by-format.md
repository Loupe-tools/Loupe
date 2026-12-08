# Risk tiers by format

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

Risk Tier Calibration, in 2 pages: [Risk tier calibration](risk-tier-calibration.md) · **Risk tiers by format**

The rules that the analysers of particular formats keep when they rate a file. The general rules are on [Risk tier calibration](risk-tier-calibration.md). Each section links to what users are told: change a tier there too.

- **A file is rated for what it does.** What ordinary files of its format hold is listed at `info` or `low`.
- **A YARA rule hit lifts the verdict to the rule's severity**, so a rule for something ordinary is `info` or `low` too.

## PDFs

`src/renderers/pdf-renderer.js` rates a PDF by what its actions do and what triggers them (`_actionGraph`, `_rateActions`), not by the names it contains. For users: [PDF](../features/pdf.md).

| What is found | Tier |
|---|---|
| Links, form scripts, attachments, XFA, a view `/OpenAction`, JBIG2 / CCITT pages, object streams | Listed at `info` or `low` |
| A script with a call or a shape of the known Reader exploits | `high` or `critical`, wherever it runs |
| A script that reaches past the document | Rated only when it runs without a click |
| A script that runs without a click and is not recognisably form code | `medium` at least |
| A script or an action's target that cannot be read | Says why; `medium` when it runs without a click |
| Object streams neither PDF reader could open; a file past the reader's limits (`incomplete`) | Analysis incomplete, `medium`: what was not read is unknown |

- **A script is judged by its text, read back as code** (`PdfRenderer._jsScan`, then `classifyScript`).
- **Form code** calls only names in `JS_FORM_NAMES` or defined by the document's scripts, and hides no call. Add a name to the list only for a call that ordinary forms make and that does nothing outside the document.
- **A `PDF_*` rule that rates names a construct**, never a word anywhere in the file: a Launch of a program, a GoToR to a remote host, a chain of three filters.
- **Measure a change** on pdf.js's test PDFs, which hold every odd action type.
- **Pin each malicious shape** in `tests/unit/pdf-risk.test.js`, which builds them and runs each with and without pdf.js.

## Installers and packages

For users: [Windows installers and packages](../features/windows-installers.md).

- **An MSI is rated by what its custom actions run** (`_assessCustomAction` in `src/renderers/msi-renderer.js`). A CustomAction or Binary table, services and a missing signature are shown at `info` or `low`.
- **The files inside browser extensions, npm packages and Store packages are what library code looks like**, and the contents scan analyses each.
- **A rule or a renderer row that fires on them needs the construct's real shape, not a lower severity**: a WSH object that runs something, a command put on the clipboard, a sink that is called rather than quoted.
- **A file is read in its own language.** A script tagged by `RendererRegistry._sniffScriptKind` gets that language's deobfuscators, and another's when it starts that interpreter; a filter list gets none.
- **Measure a change** with the Node build on real installers, packages and their unpacked files, and compare the tiers with `main`: `node dist/loupe-mcp.js analyse FILE`, or a script around `LoupeAnalyser` for a list. A benign file that rises needs a reason.

## Java archives

A JAR or a class file is rated for what its code does, not for the APIs it uses. `src/renderers/java-class.js` reads each class; `JavaBehaviour.assess` in `src/renderers/java-behaviour.js` rates. For users: [Java archives and class files](../features/java.md).

1. **The unit is a class with its nested classes** (`a/B`, `a/B$1`). A rated construct needs all its pieces in one unit, or in units that call each other.
2. **A unit is judged again with the units it reaches**: `REACH_DEPTH` (3) calls deep, at most `REACH_UNITS` (24) units, and not through a unit that `HUB_IN` (8) or more others call.
3. **Pieces in different units must meet** (`tog` / `chain` in `judge`): one unit has both, one calls the other, or one method calls both.
4. **An API shape split over units is one level lower** (`LOWER_ACROSS`), unless the code names an executable's URL, a public address or a URL it builds.
5. **A call into a library is matched by its owner** (`CALLS`), never inside the library's own package (`_libRoot`).
6. **Listed, not rated**: what one class calls on its own (the **Uses** row), Java agents, native libraries, scripts and nested JARs. The contents scan rates each bundled file on its own.
7. **Classes that were not read are analysis incomplete at `medium`**: a limit, an unreadable class, one read in part.

- **Add a pattern only with the benign twin that differs from it.** Pin both in `tests/helpers/java-samples.js`, and a way of hiding the pattern in `tests/helpers/java-evasions.js` (`tests/unit/jar-behaviour.test.js` checks them).
- **The `Java_*` rules see each class as a block of lines** (`JarRenderer.yaraLines`). A rule that needs two things in one class looks for them between `\x1e` separators.
- **Measure a change** on real JARs from Maven Central, Fabric / Forge mods and agents, with the Node build as for installers.

## .NET assemblies

The .NET readers (`dotnet-metadata.js`, `dotnet-assembly.js` and `dotnet-resources.js` in `src/renderers/`) rate nothing themselves. `PeRenderer.analyzeForSecurity` hands what they read to the code that already rates. For users: [.NET programs](../features/dotnet-python-autoit-go.md#net-programs).

| What is read | Where it goes |
|---|---|
| P/Invoke declarations | The import and capability rules, as import-table entries |
| String literals | `findings._viewText` for the indicator sweep and the decoders, and after the bytes in the YARA input |
| The files it carries | `findings._innerFiles`, for the contents scan |
| Metadata facts: APIs, obfuscation markers, odd metadata | Listed, not rated |

- **Check a change to the reader against System.Reflection.Metadata** (`tests/unit/dotnet-metadata.test.js`). `tests/README.md` says how, and what builds the examples and the hostile metadata.

## Python code and packed programs

The Python readers in `src/renderers/` rate nothing themselves: `python-marshal.js` reads code, `python-packed.js` what PyInstaller or py2exe packed into a program (Nuitka is only named). A PE with PyInstaller's markers is `medium` by the YARA rule `PE_PyInstaller_Packed`. For users: [Python packed into a program](../features/dotnet-python-autoit-go.md#python-packed-into-a-program).

- **One entry**: `PythonPacked.apply`, called by `ExeContents.apply`. Its model is `findings.pythonInfo`; its members have `source: 'python'`.
- **Entry scripts and modules become `.pyc` members**, with the header PyInstaller dropped put back. `PycRenderer` reads each as it reads a dropped `.pyc`: strings to `_viewText`, its bytes to YARA, facts on `findings.pycInfo`.
- **Check a change to the marshal reader against CPython** (`tests/unit/python-marshal.test.js`). `tests/README.md` says how, and what builds the examples and the hostile archives.

## What an executable carries

`src/exe-contents.js` is the one hook the PE, ELF and Mach-O analysers call, at the end of `analyzeForSecurity`: `ExeContents.apply(findings, bytes, host)`. It runs the readers (.NET, Python, AutoIt), then lists what no reader claimed. For users, with the tiers: [What a program carries](../features/what-a-program-carries.md).

1. **Members never replace the list.** A reader appends to `findings._innerFiles`; the hook sets `source` on each member and orders all of them.
2. **A reader claims only the bytes its structure accounts for** (`readerClaims`): each member's data, its table, its trailer or marker, never the region its header describes. A new reader adds these ranges; what lies between them is listed.
3. **A label that keeps bytes out of the listing is earned by reading them.** A signature, a symbol table or a code signature is cut out only as far as Loupe's own reader read it.
4. **Header fields count only as far as a loader takes them.** A fixed-size header or table entry covers its standard size, whatever a size field says.
5. **What is not listed is said, with the reason** (`findings.exeInfo.contents`).
6. **Some bytes are not accounted one by one, by decision**: the inside of a mapped section, of a container's own records, of a signature that reads, and of a listed piece. They get the rules over the raw bytes and the decoder pass.
7. **Every member is marked `carried`** (`file._loupeCarried`, the renderer's `_carried`). The archive renderers then leave out their rules on member names.
8. **A ZIP appended to the program is not the program's**, unless a reader read the program's own files out of it (py2exe: `RenderRoute._py2exeModulesIn`).
9. **An overlay or gap piece that is no recognised format is the program's own data** (`ownData`, `file._loupeOwnData`, `currentResult.programData`). YARA rules with `!program-data` in `applies_to` skip it, and a weak magic in it under 16 KiB picks no analyser.
10. **Order is by kind, not by reader** (`rankOf`). A reader says what its file is (`kind`) or where it lies (`at`).

- The header comment of `src/exe-contents.js` states each rule in full. The caps: [The files a program carries](../security/program-reader-limits.md#the-files-a-program-carries).
- `tests/helpers/pe-builder.js` builds hostile resource trees and overlays for `tests/unit/exe-contents.test.js`. `scripts/misc/exe_hostile.js --filter exe:` runs them at full size, `--node` through the contents scan.
- The view is `src/renderers/exe-contents-view.js`. The facts producers in `src/report-facts.js`: `exeContents`, `pythonPacked`, `pyc`, `autoit`.

## Compiled AutoIt scripts

`src/renderers/autoit-script.js` reads what Aut2Exe adds to its interpreter, in a PE or as a bare `.a3x`. For users: [Compiled AutoIt scripts](../features/dotnet-python-autoit-go.md#compiled-autoit-scripts).

| What is found | Tier | Rated by |
|---|---|---|
| A PE with AutoIt's markers, whatever its script does | `high` | The YARA rule `PE_AutoIT_Compiled` (`src/rules/pe-threats.yar`) |
| A script that holds what the compiler does not write | `medium` | The reader |
| More than one script | `medium` | The reader |
| What the script does | By rule | The rules with `applies_to = "au3"`, on the script as a file inside |

The reader, `AutoItScript.apply` (members: `source: 'autoit'`; model: `findings.autoitInfo`):

1. **Every loop needs a cap or a budget of its own** (`PARSER_LIMITS.AUTOIT_*`): the reader runs on the page's thread, where no watchdog can stop it.
2. **Per-token work must not depend on how much was already listed.**
3. **Every byte of each place a script can sit is accounted for.** What stays unexplained is said.
4. **The text it writes has the program's lines.** A token that source cannot write is written by `strText` / `marked`, never raw.
5. **The script is analysed as a file inside**, so the indicator sweep, the decoders and YARA read it there. Neither view sweeps it.
6. **Check a change against real programs and their published source** (`scripts/misc/autoit-reference/`; `tests/README.md` says how).

The `au3` tag:

1. **Script members carry `scriptKind: 'au3'`** (on the file: `file._loupeScriptKind`). `RenderRoute` makes it the format tag of text the bytes leave as `plaintext`.
2. **A container that knows its member's language uses the same field.** The kind must be one of `is_script`'s tags.
3. **A tag that is added must never switch a rule off.** `au3` is in `is_plaintext`, so every rule that reads plain text reads it.
4. **A rule that misreads AutoIt syntax opts out** with `!is_autoit` in its `applies_to`; `yara-format-tags.test.js` checks them.
5. **The sniff never gives text the `au3` tag by its looks.**
