# What a program carries (PE / ELF / Mach-O)

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

Native binaries (PE / ELF / Mach-O), in 3 pages: [Native binaries (PE / ELF / Mach-O)](native-binaries.md) · **What a program carries** · [.NET, Python, AutoIt and Go programs](dotnet-python-autoit-go.md)

A program can carry other files: an installer holds what it installs, a dropper holds its payload. Loupe lists each one as a file inside the program and analyses it on its own, so it gets its own verdict.

```mermaid
flowchart LR
  P["A program"]
  P --> R["Resources"]
  P --> O["Overlay"]
  P --> G["Gaps"]
  P --> S["Other builds"]
  P --> K["Packer files"]
  R --> F["Files inside"]
  O --> F
  G --> F
  S --> F
  K --> F
  F --> V["A verdict<br/>for each"]
```

## Where Loupe looks

| Place | Programs | What is listed |
|---|---|---|
| **Resources**: data a Windows program stores in itself | PE | A resource that is a file: a recognised format, text, or a large block of data |
| **Overlay**: bytes past the end of the program | PE, ELF, Mach-O | Each piece that is not padding |
| **Gaps**: bytes inside the program that no header, section, segment or table covers | PE, ELF, Mach-O | Each piece that is not zeros or padding |
| **Other builds**: a universal Mach-O holds several builds in one file | Mach-O | The other architectures' builds, and the bytes between and after the builds |
| **Packer files**: what a packer or runtime added | PE; packed Python also ELF and Mach-O | The files of a .NET program, a packed Python program or a compiled AutoIt script: see [their page](dotnet-python-autoit-go.md) |
| **Self-extractor archive**: the 7z archive and configuration block a 7-Zip self-extracting program carries | PE, ELF | Every file of the archive, and the configuration block as a text file |
| **NSIS installer**: the script and the files an NSIS installer holds | PE | Every file its script writes, the uninstaller it writes, and the script as a text file |
| **Inno Setup installer**: the setup data, Pascal script and files an Inno Setup installer holds | PE | Every file it installs, the Setup program, the DLLs Setup loads, its wizard images, licence and message texts, and a listing as a text file |

Bytes a packer's reader did not read are not lost: they are listed like any other bytes in the overlay or a resource.

## What you see

- **📦 Files inside** card in the program's view: a row for each file found in the resources, the overlay and the gaps. Click a row to open the file.
- **A verdict on each row**, once the background analysis reaches that file.
- **Where each one is**: a table in the card with each file's offset, size and what it is (a format, text, or data with its entropy).
- **Files from a packer or runtime** are in that reader's own card.
- **A 7-Zip self-extractor's** files and configuration block are in the **📦 Files inside** card. The block's settings, such as the program it runs once unpacked, are in its facts and on the **🧰 Wrapper** card.
- **The self-extractor's archive** is the one 7-Zip's stub would open. Any other archive the program carries is a file inside it of its own.
- **"Runs after unpacking"** shows what 7-Zip's stub would run, and nothing when the stub would refuse the block.
- **Bytes of that archive no decoder reads** are listed like other bytes the program carries, and the **🧰 Wrapper** card says it was unpacked only in part.
- **The archive's bytes are taken out of the listing** only where that changes nothing else it lists. Otherwise the listing stays as it would be without the archive's files, which are listed beside it; some bytes are then analysed twice.
- **"Unpacked: yes"** means every file of the archive is a file inside the program. A compressed stream that does not end where the archive says is flagged when the background analysis decodes it.
- **An NSIS installer's** files are in the **📦 Files inside** card, under the path its script writes them to. Its script is a listing on the **📜 NSIS script** card and a text file inside it.
- **The 📜 NSIS installer card** lists what the script runs, the plug-ins it calls with their arguments (`System::Call` strings too), and the files, registry values and shortcuts it writes.
- **A 7z archive an NSIS installer stores**, too large for the background analysis, is opened where it lies: its files are files inside the program.
- **An NSIS file's folder** is the one its script sets before it, in the script's order, as 7-Zip lists it. Where the script jumps, the file can be written to another folder; the card, the facts and the listing say so.
- **Unicode or ANSI strings, and NSIS 2 or 3**, are read as the installer's stub is built. Where the stub does not say, the card says the reading is a guess, and the verdict is at least medium.
- **Bytes of an NSIS payload no decoder reads**, or bytes appended after it, are listed and rated like any other bytes past the program.
- **An Inno Setup installer's** files are in the **📦 Files inside** card, under the destination each `[Files]` entry names. Inno Setup 5.4.2 to 7.1 are read; an older or unknown release is named, not read.
- **The 💿 Inno Setup installer card** lists its `[Run]`, `[Registry]`, `[Icons]` and other entries with their conditions as written, and its Pascal script's imported functions and strings. None of it says what would run.
- **The Inno Setup listing** puts what the installer runs and changes first: `[Setup]`, `[Run]`, `[Registry]`, `[Icons]` and the Pascal script, then `[Files]` and the other long lists.
- **An Inno Setup script that does not list whole**, such as a function with bytes Loupe cannot read, is also a file inside as its compiled bytes.
- **An Inno Setup id several releases write** is read as the release its Setup program names. Otherwise the card says the reading is a guess, and the verdict is at least medium.
- **The resource table** of a PE keeps its own click-to-open rows.
- **The report** names every file under the program, where it came from, and what was not listed.

A file's path says where its bytes came from:

| Path | Where the bytes are |
|---|---|
| `[resource] RCDATA/CABINET` | A resource, by its type and name |
| `[overlay]` | Past the end of the program (`[overlay at byte …]` when there are several pieces) |
| `[unmapped at byte …]` | In a gap inside the program |
| `[slice] ARM64 (AArch64)` | Another architecture's build in a universal Mach-O |
| `[7z SFX configuration].txt` | A 7-Zip self-extractor's configuration block (the archive's files keep their own paths) |
| `$INSTDIR/app.exe`, `[NSIS script].nsi` | A file an NSIS installer writes, by the path in its script; the installer's script |
| `{app}/app.exe`, `[Inno Setup script].iss` | A file an Inno Setup installer installs, by its destination; the listing of its setup data and script |
| `[Inno Setup licence].rtf`, `[Inno Setup wizard image 1].bmp` | A text, image or language's messages an Inno Setup installer's setup data carries; the extension says what its bytes are |

- A file is analysed by its bytes. A resource's name never decides how.
- An archive opens as an archive: a cabinet in `[resource] RCDATA/CABINET` shows the files it holds.

## What is not listed

Parts of the program that are not files:

- Icons, cursors, bitmaps, dialogs, menus, string tables, fonts and version info, unless one holds a program, an archive, a document, another clearly recognised format, or ASCII or UTF-8 text.
- The XML manifest, and structures Windows itself reads from a resource (MUI configuration, event manifests, type libraries).
- A signature Loupe reads (Authenticode, a Mach-O code signature), and a COFF symbol table.
- Short text, small data with no recognised format, zeros and padding.

Bytes Loupe does not cut into files:

- The inside of a section the program maps: its code and data.
- The inside of an archive's own records, and of a signature Loupe reads.
- The inside of a listed file: it is analysed as one file from its first byte.

These bytes are not skipped. The [YARA rules](cross-cutting-analysis.md) and the [decoders](deobfuscation.md) that run over the whole program still read them.

**What is not listed is said.** The card has a **Not listed, and why** table, and the report has the same. Zeros inside the program are skipped without a row.

## Which wrapper it is

Many programs are a wrapper around something else: an installer, a self-extracting archive, a packed program, a runtime with a script. Loupe names the wrapper in a **🧰 Wrapper** card and in the report.

| Family | Named |
|---|---|
| Installers | NSIS, Inno Setup, WiX Burn, InstallShield, Squirrel, Qt Installer Framework |
| Self-extracting archives | 7-Zip, RAR, ZIP, cabinet, IExpress; makeself shell scripts |
| Packers and protectors | UPX, MPRESS, ASPack, PECompact, Themida / WinLicense, VMProtect, Enigma, Obsidium, Petite, FSG, MEW, NsPack |
| Runtimes with a program | Electron, pkg, nexe, Bun, Deno, Node.js single executable applications, AppImage |
| Toolchains | Go, Rust, .NET, Delphi / C++Builder, Visual Basic 6 |

- **A signature is not a wrapper.** A kind is named only from the place its own loader reads it, with a size or offset there that lands where it should. An archive tool that carries other formats' signatures as data is named as nothing.
- **A few bytes are not enough.** Kinds whose only mark is a short signature (Setup Factory, Advanced Installer) are not named.
- **Every name is said.** A toolchain and a wrapper are both named, such as an Inno Setup installer and the Delphi program that runs it.
- **The card says** the version, the evidence, where the payload is, how it is compressed, and whether it was unpacked.
- **A payload not unpacked is said.** Its row is **Analysis incomplete**, at `info`. A payload another reader of Loupe reads, such as the ZIP of a ZIP self-extractor, is unpacked.
- **A name's own rows are `info`**, and it lists no file differently. One name changes how the program is weighed: an NSIS or Inno Setup installer is rated as an installer, so its networking, execution and library-loading imports count for less.
- **A program over its size limit** is not read as text: its headers and its wrapper are read, and the card says which kinds it could not look for. See [Parser limits](../security/parser-limits.md).

## How it is rated

Every file inside has its own verdict, and the program is rated at least as high as its worst one (see [Looks inside containers](cross-cutting-analysis.md)).

| What is found | Rating |
|---|---|
| A PE, ELF or Mach-O in a resource that is not an interface resource | High, ATT&CK T1027.009 |
| An archive in an RCDATA, HTML, manifest or named-type resource | Medium, T1027.009 |
| Large high-entropy data with no recognised format in such a resource | Medium, T1027.002 |
| Data added after the Authenticode signature, inside its certificate table | Listed as a file, and medium: the signature stays valid |
| A PE certificate directory that points at no certificate table (inside the program, past the file's end, or at bytes that are no PKCS#7 signature) | Medium, and its bytes are judged as overlay |
| An archive in a resource, the overlay or a gap, or the zip a py2exe program keeps its modules in | By what its files do, not by their names |
| Any other ZIP appended to the program | As the archive any ZIP tool opens, file names included |
| Overlay or gap bytes that are no recognised format | The program's own data: the rule for an executable hidden inside another kind of file does not apply |

The overlay as a whole has a card and flags of its own: see [Overlay drill-down](native-binaries.md).

## Limits

- Loupe caps how many files it lists and how large a file it analyses. At a cap, the card and the findings say what was left out: see [Limits on what is read from programs](../security/program-reader-limits.md).
- A file too large to analyse is still listed, and a click opens it.
- Programs, scripts and documents are analysed first, then archives, then other recognised formats, then plain data.
- A self-extractor archive's files, and an NSIS or Inno Setup installer's, come after all of those, in the order their data lies.
