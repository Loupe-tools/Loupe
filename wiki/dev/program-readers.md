# Program readers

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

Risk Tier Calibration, in 3 pages: [Risk tier calibration](risk-tier-calibration.md) · [Risk tiers by format](risk-tiers-by-format.md) · **Program readers**

The rules that the readers of what a program carries keep: .NET assemblies, packed Python, compiled AutoIt scripts, and the hook that lists the files inside a PE, ELF or Mach-O. Other formats are on [Risk tiers by format](risk-tiers-by-format.md), the general rules on [Risk tier calibration](risk-tier-calibration.md).

- **What a reader could not read is said with `analysisIncomplete`**: `medium` for a part that does not read, `info` for a cap that only cuts a list short. Which cap gives which: [What happens at a limit](../security/program-reader-limits.md#what-happens-at-a-limit).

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
- The views are in `src/renderers/`: `exe-contents-view.js` (the **📦 Files inside** card), `dotnet-view.js`, `python-view.js`, `autoit-view.js`.
- The facts producers in `src/report-facts.js`: `exeContents`, `pythonPacked`, `pyc`, `autoit`.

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
