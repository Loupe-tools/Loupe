# Risk tiers by format

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

Risk Tier Calibration, in 3 pages: [Risk tier calibration](risk-tier-calibration.md) · **Risk tiers by format** · [Program readers](program-readers.md)

The rules that the analysers of particular formats keep when they rate a file. The general rules are on [Risk tier calibration](risk-tier-calibration.md). Each section links to what users are told: change a tier there too.

- **A file is rated for what it does.** What ordinary files of its format hold is listed at `info` or `low`.
- **A YARA rule hit lifts the verdict to the rule's severity**, so a rule for something ordinary is `info` or `low` too.
- **Programs have their own page**: .NET, packed Python, compiled AutoIt and the files a PE, ELF or Mach-O carries are on [Program readers](program-readers.md).

## PDFs

`src/renderers/pdf-renderer.js` rates a PDF by what its actions do and what triggers them (`_actionGraph`, `_rateActions`), not by the names it contains. For users: [PDF](../features/pdf.md).

| What is found | Tier |
|---|---|
| What ordinary PDFs hold: links, form scripts, attachments, XFA, a view `/OpenAction`, JBIG2 / CCITT pages, object streams | Listed at `info` or `low` |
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
