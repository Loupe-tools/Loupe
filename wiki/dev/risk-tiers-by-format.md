# Risk tiers by format

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

Risk Tier Calibration, in 2 pages: [Risk tier calibration](risk-tier-calibration.md) · **Risk tiers by format**

**PDFs.** A PDF is rated by what its actions do and what triggers
them (`_actionGraph`, `_rateActions`, `PdfRenderer.classifyScript` in
`src/renderers/pdf-renderer.js`), not by the names it contains. Links,
form scripts, attachments, XFA, a view `/OpenAction`, JBIG2 / CCITT
pages and object streams are listed at `info` / `low`, and the `PDF_*`
rules for them are `info` / `low` too, since a rule hit sets the verdict
directly. A script is judged by its text, read back as code
(`PdfRenderer._jsScan`): the exploit-era calls and shapes are high
anywhere; reaching past the document is rated only when the script runs
without a click; and a script that runs without a click and is not
recognisably form code (it calls a name outside `JS_FORM_NAMES` and the
names the document's scripts define, or hides what it calls) is medium
at least. Add a name to `JS_FORM_NAMES` only for a call ordinary forms
make and that does nothing outside the document. A script, a target or
an object stream that cannot be read says why, and is rated when it
runs on open; a file larger than the reader's limits (`incomplete`) is
medium, because what lies past the limit is unknown. The
`PDF_*` rules that rate name a construct (a Launch of a program, a
GoToR to a remote host, a chain of three filters), not a word anywhere in
the file. Measure a change on pdf.js's test PDFs, which hold every odd
action type, and pin the malicious shapes in `tests/unit/pdf-risk.test.js`
(it builds them, encrypted ones included, and runs each with and without
pdf.js). `tests/fuzz/targets/binary/pdf-renderer.fuzz.js` drives the
reader without pdf.js.

**Installers and the files packages are made of.** An MSI is rated by
what its custom actions run (`_assessCustomAction` in
`src/renderers/msi-renderer.js`), not by having a CustomAction or Binary
table, services or no signature: those are shown at `info` / `low`. The
scripts, pages, images and DLLs inside browser extensions, npm packages
and Store packages are what library code looks like, and the contents
scan analyses them; a rule or a renderer row that fires on them needs the
construct's real shape (a WSH object that runs something, a command put
on the clipboard, a sink that is called rather than quoted), not a
lower severity. A file is read in its own language: a script tagged by
`RendererRegistry._sniffScriptKind` gets that language's deobfuscators
(and another's when it starts that interpreter); a filter list gets
none. Before changing one of these, run the Node build over real
installers, packages and their unpacked files and compare tiers with
`main` (`node dist/loupe-mcp.js analyse FILE`, or a script around
`LoupeAnalyser` for a list); a benign file that rises needs a reason.

**Java archives.** A JAR or class file is rated for what its code does,
not for the APIs it uses (`src/renderers/java-class.js` reads each class:
its method references, literal strings, strings built from arrays,
characters and literal pieces, constants passed to decoding methods;
`JavaBehaviour.assess` in `src/renderers/java-behaviour.js` rates). The unit
is a class with its nested classes (`a/B`, `a/B$1`): a rated construct needs
its pieces there (a socket, a program and both streams; a download, a write
and an exec; a URLClassLoader on a URL the class builds and a class run by
name; `defineClass` beside a cipher or Base64), or in units that call each
other: each unit is judged again with what it reaches in `REACH_DEPTH` (3)
calls, at most `REACH_UNITS` (24) units, not through a unit `HUB_IN` (8) or
more others call, and only where the pieces meet (`tog` / `chain` in
`judge`: one unit has both, one calls the other, or one method calls both).
An API shape split over units (`LOWER_ACROSS`) is one level lower unless an
executable's URL, a public address or a built URL is named. A call into a
library is matched by owner (`CALLS`), never inside the library's own
package (`_libRoot`). What one class calls on its own is listed in the
"Uses" row; Java agents, native libraries, scripts and nested JARs are
listed, and the contents scan rates each bundled file on its own. Classes
that were not read (limits, unreadable, read in part) rate medium. Add a
pattern only with the benign twin that differs from it, and pin both in
`tests/helpers/java-samples.js` or, for a way of hiding one,
`tests/helpers/java-evasions.js` (built by
`tests/helpers/java-class-builder.js`, checked in
`tests/unit/jar-behaviour.test.js`). The `Java_*` rules see each class as a
block of lines (`JarRenderer.yaraLines`): a rule that needs two things in
one class looks for them between `\x1e` separators. Measure a change on real
JARs from Maven Central, Fabric / Forge mods and agents with the Node build,
as for installers: one pass of `JavaClass.read` over a corpus can be cached
and `JavaBehaviour.assess` rerun on it in seconds.

**.NET assemblies.** A managed PE's metadata is read by
`src/renderers/dotnet-metadata.js` (a reader: tables, heaps, signatures,
IL tokens; no rating), what it is, does and carries is put together by
`dotnet-assembly.js` (with `dotnet-resources.js` for `.resources`,
Costura and single-file bundles), and `PeRenderer.analyzeForSecurity`
hands the results to the machinery that already rates: P/Invoke goes
through the import and capability rules as import-table entries, the
string literals are `findings._viewText` (the indicator sweep and the
decoders) and follow the bytes in the YARA input, and the files it
carries are `findings._innerFiles` for the contents scan. The metadata
facts themselves (APIs, obfuscation markers, odd metadata) are listed,
not rated. A change to the reader is checked against
System.Reflection.Metadata: `tests/unit/dotnet-metadata.test.js` holds
the example assemblies to `tests/fixtures/dotnet-reference.json`, and
`tests/README.md` says how to run the reference reader over a corpus.
The examples are built by `scripts/misc/generate_dotnet_examples.sh`;
hostile metadata for tests comes from `tests/helpers/dotnet-builder.js`.

**Python code and packed programs.** `src/renderers/python-marshal.js`
reads marshal data, code objects and the `.pyc` header (a reader: no
rating); `python-packed.js` finds what a PE, ELF or Mach-O carries
(PyInstaller's CArchive and PYZ, the `--key` decryption, py2exe's
`PYTHONSCRIPT`, Nuitka by name) and lists it for the contents scan;
`python-view.js` draws both. Each binary renderer calls
`PythonPacked.apply(findings, bytes, host)` at the end of
`analyzeForSecurity` (through `ExeContents.apply`, below), which puts the
model on `findings.pythonInfo` and the members on `findings._innerFiles`
(`source: 'python'`, so each card shows its own). Entry scripts and modules become `.pyc` members
(the header PyInstaller dropped is put back), so `PycRenderer` reads them
as it reads a dropped `.pyc`: strings to `_viewText`, the file's bytes to
YARA, facts on `findings.pycInfo`. The facts producers are `pythonPacked`
and `pyc` in `src/report-facts.js`. A change to the marshal reader is
checked against CPython: `tests/unit/python-marshal.test.js` holds every
code file in the Python examples to `tests/fixtures/python-reference.json`,
and `tests/README.md` says how to compare a corpus. The examples are built
by `scripts/misc/generate_python_examples.py`; hostile archives and marshal
data for tests come from `tests/helpers/python-builder.js`.

**What an executable carries.** `src/exe-contents.js` is the one hook
the PE, ELF and Mach-O analysers call, at the end of
`analyzeForSecurity`: `ExeContents.apply(findings, bytes, host)` with
`host = { format, pe | elf | macho, overlay: [start, end], regions?,
slices?, claims }` (`claims`: the entries and central directory of a ZIP
appended to the program, which `RenderRoute` passes in through the
dispatch context's `exeClaims`). It runs the readers of what a program
carries (the .NET program's files on a PE, `PythonPacked.apply`,
`AutoItScript.apply` on a PE), sets `source` on each member they list,
then lists what no reader claimed: resource leaves, the bytes past the
image, and the bytes inside it that no header, section, segment or table
covers (`source: 'resource'` / `'overlay'` / `'slice'`, after the
readers' members), and says what it did not list and why
(`findings.exeInfo.contents`; `exeInfo.wrappers` is for the wrapper
identification). The line it keeps: it lists resources that are files,
the bytes past the image (less what a reader read and the signature
Loupe's Authenticode reader read), and the bytes outside every region
the format's headers map (between and after sections or segments, after
the section table, a DOS stub over 1 KiB); a label that keeps bytes out
of the listing is earned by reading them; header fields count only as
far as a loader takes them (a data directory covers bytes only inside
the section or the header region it starts in; the header region ends
at the lower of `SizeOfHeaders` and the first section's raw data). Not
accounted byte by byte, by decision: the inside of a mapped section, the
inside of a container's own records (a ZIP's extra fields and entry
comments, what follows a compressed stream inside its declared size),
the inside of a signature that reads, and the inside of a listed piece
(a piece is analysed as one file from its first byte; a file that starts
later in it is not cut out); those bytes get what the whole file gets
(the rules over the raw bytes, the decoder pass). A fixed-size header or
table entry covers its standard size whatever a size field says
(`SizeOfOptionalHeader`, `e_ehsize`, `e_phentsize`, `e_shentsize`); a
Mach-O load command covers what its kind holds (its standard size), and
of a table or a name in it what Loupe's reader reads (a segment's first
256 section headers, a build version's first 10 tools, 256 bytes of a
name to its NUL for the kinds whose name the reader reads), never past
`sizeofcmds`.
A reader's claims (`readerClaims`) are the
bytes its structure accounts for (each member's data, its table, its
trailer or marker), never the region its header describes: a new reader
of a payload in the overlay or a resource adds those ranges, so its
bytes are not listed again as an opaque blob, and whatever lies between
them is listed. Anything cut out as "part of the program" is checked to
be what it is called (the first certificate entry, when Loupe's own
Authenticode reader read its certificates (`pe.certificates`), to its
SignedData's DER length; walked from its start, eight bytes whose
length fits and whose revision and type read are an entry's header, and
anywhere else both readings are listed, with no look at the content: the
rest of the table from there (at the first 4 such places where the walk
goes on, and where it ends) and what follows the eight bytes; a symbol table whose records read as records and the strings they
refer to, a Mach-O code signature as far as Loupe's code-signature
reader reads it: its SuperBlob header and index, each blob's header, a
code directory's fixed fields, the entitlements text, a CMS signature
the reader got certificates from). PyInstaller's claim is the PYZ it
read modules from (its header, its table, the modules it lists), not
another PYZ entry nor bytes no module takes. A claim from the
program's first byte (a copy of the file, which the scan skips) or past
the end is none. Every member is marked `carried`;
the contents scan passes that to the archive renderers
(`file._loupeCarried` → the renderer's `_carried`), which then leave out
the rules on member names. A ZIP appended to the program is not the
program's (any ZIP tool opens the file as that archive) unless a reader
read the program's own files out of it (py2exe: the modules its scripts
import, as compiled code of its Python; `RenderRoute._py2exeModulesIn`). A
piece outside the image or between its structures that is no recognised
format is the program's own data (`ownData` → `file._loupeOwnData` →
`currentResult.programData`): YARA rules whose `applies_to` holds
`!program-data` skip it, and a weak magic in it under 16 KiB picks no
analyser. Members never replace the list: the hook orders every
reader's files and its own by kind (`rankOf`: programs, scripts and
documents, and a reader's file whose kind is not known before it is
read; archives; other recognised formats; data), a reader's first among
equals, in its own order; a
reader says what its files are (`kind`: its type in its table) or where
a file stored as it is lies (`at`), and `ExeContents.place` puts the
archives ZIP readers read in the same way. Of the small pieces (under
16 KiB) of one kind the 64 largest are kept, and what is dropped above
data is said in the verdict's incomplete row. It cuts all
sources at `EXE_MAX_MEMBERS`, and charges its own entries to the archive
budget (a byte once). The view is
`src/renderers/exe-contents-view.js` (the **📦 Files inside** card); the
facts producer `exeContents` in `src/report-facts.js`. Hostile resource
trees and overlays are built by `tests/helpers/pe-builder.js`
(`tests/unit/exe-contents.test.js`; `scripts/misc/exe_hostile.js --filter
exe:` runs them at full size, `--node` through the contents scan).

**Compiled AutoIt scripts.** `src/renderers/autoit-script.js` reads what
Aut2Exe adds to its interpreter stub (the `SCRIPT` resource, the overlay,
or a whole `.a3x`): the header, the entries, the two keystreams, the
LZSS bit stream and the EA06 tokens (a reader: it rates only a script
holding what the compiler does not write); `autoit-view.js` draws its
cards (the PE view's and `A3xRenderer`'s).
`ExeContents.apply` calls `AutoItScript.apply(findings,
bytes, { format: 'pe', pe, overlayStart })` after the Python reader; it
puts the model on `findings.autoitInfo` and the scripts (`script.au3`,
`script-2.au3` …, source text, listed first) and the carried files on
`findings._innerFiles` (`source: 'autoit'`), with the values of the strings
the text shows as expressions (`strings.txt`) after the first script. It
accounts for every byte of each place a script can sit (the `SCRIPT`
resources, an interpreter's overlay, a whole `.a3x`): a stretch no list
read is searched without a header and, unexplained, said. It runs on the page's thread,
where no watchdog can stop it: every loop it adds needs a cap or a
budget of its own (`PARSER_LIMITS.AUTOIT_*`), and per-token work must not
depend on how much was already listed. The text it writes must have the
program's lines: a token that source cannot write is written by
`strText` / `marked`, never raw. The script is analysed as a file inside
the program, so the indicator sweep, the decoders and YARA read it there,
in the page, the contents scan and the Node build alike; neither view
sweeps it (`A3xRenderer`'s `_rawText` names the file, not the script).
The script members carry `scriptKind: 'au3'`: the contents scan puts it
on the file it analyses and the files-inside tree on the file it opens
(`file._loupeScriptKind`), and `RenderRoute` makes it the format tag of
text the bytes leave as `plaintext`. A container that knows its member's
language uses the same field; the kind must be one of `is_script`'s
tags. A tag that is added must never switch a rule off: `au3` is in
`is_plaintext`, so every rule that reads plain text reads it, and a rule
that misreads AutoIt syntax opts out with `!is_autoit` in its
`applies_to` (`yara-format-tags.test.js` lists them). The rules for
AutoIt text say `applies_to = "au3"`. The sniff never gives text the
`au3` tag by its looks. The facts
producer is `autoit` in `src/report-facts.js`. The examples are built by
`scripts/misc/generate_autoit_examples.py`, a writer independent of the
reader; hostile script data for tests comes from
`tests/helpers/autoit-builder.js`; `scripts/misc/autoit-reference/`
compares the reader with real programs and their published source
(`tests/README.md`).
