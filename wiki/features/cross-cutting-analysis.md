# Cross-cutting

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

What Loupe does with every file, whatever its format. It works out what the file is, reads it in several ways, and gives one verdict with the reasons for it.

```mermaid
flowchart LR
  F["A file"] --> K["What it is<br/>from its bytes"]
  K --> A["Format analyser"]
  K --> Y["YARA rules"]
  K --> D["Decoders"]
  K --> C["Files inside"]
  K --> N["Parts not read"]
  A --> V["Verdict<br/>the worst evidence"]
  Y --> V
  D --> V
  C --> V
  N --> V
```

## How a verdict comes about

The [verdict](glossary.md) is `low`, `medium`, `high` or `critical`: the highest rating that any one piece of evidence gives.

| Evidence | Rates the file |
|---|---|
| What the format's analyser found | As that format's page says: [documents](documents-and-office.md), [PDF](pdf.md), [email](email.md), [programs](native-binaries.md), [scripts and web pages](scripts-java-web-images.md) |
| A [YARA rule](#yara-rules) that matched | At the rule's severity |
| A [decoded layer](deobfuscation.md) | At the layer's severity |
| A [file inside](#files-inside-files) | At that file's own verdict |
| A [part Loupe could not read](#damaged-and-ambiguous-files) | At medium, or not at all |

- **The risk bar** at the top of the sidebar has the verdict's colour and names the top reason: `HIGH RISK — Macro runs automatically (AutoOpen) in ThisDocument`.
- Its tooltip lists the other reasons, and so does the [Summary](exports.md).
- With nothing found it reads `No threats detected`, or names what could not be read.
- The verdict is worked out again whenever the evidence changes, so a rescan without a rule can lower it.
- The bar, a program's verdict band and the exports always agree.
- An analyser weighs its detections together, so one `high` detection does not always make the file `high`.
- Rows of severity `info` are notes. They never change the verdict.

## What a file is

- Loupe identifies a file by its bytes. A sample named by its hash, or given the wrong extension, gets the same view, verdict, indicators and report as one with its proper name.
- That holds for every binary and container format, and for emails, installers, scriptlets, shortcuts and AppleScript.
- A few kinds have no telltale bytes and go by their name: CSV and TSV tables, JSON, a browser extension packed as an unsigned ZIP, and a `.webloc` link.
- A script or a web page under a `.csv` or `.log` name is analysed as what it is.
- The formats are listed on [Supported formats](supported-formats.md).

### Office documents saved as text

Word opens three text forms of a document and runs the macros they carry: a flat OPC package (an "XML Document"), Word 2003 XML, and a single-file web page (MHT) saved as `.doc`.

- Loupe lists their binary parts as files inside, so a VBA project is analysed as a `.docm`'s is, whatever the file is named.
- Text under a `.doc`, `.xls`, `.ppt` or `.msg` name, such as a web page or a TSV export, is read for what it is, not as a broken Office file.
- A binary workbook (`.xlsb`) is recognised by its parts under any name, and its macros are read.
- A Word document from before Word 97 cannot hold VBA. Its text is scanned and a note says so.

## Files inside files

A [container](glossary.md) is rated at least as high as the worst file inside it: an email as its worst attachment, an archive as its worst member. The contents scan analyses each file inside in the background, by its bytes, and follows containers inside containers.

| Container | Files inside |
|---|---|
| Dropped files and folders | Every file |
| Archives: ZIP, 7z, TAR, GZ, ISO, CAB, RAR | The members Loupe can unpack: see [Archive drill-down](archives.md) |
| Email: `.eml`, `.msg` | Attachments |
| PDF, OneNote, RTF and Office documents | Attachments, embedded files, OLE objects |
| JAR, MSI, PKG, MSIX / APPX, browser extensions, npm packages | The files they carry |
| Programs | [What a program carries](what-a-program-carries.md) |
| A [Timeline](timeline.md) | The logs and tables it shows |

What you see:

- **A verdict on each row**, with its reason.
- **A tally above the listing**: `2 critical · 1 high · 9 nothing found`.
- **The container's verdict names the file** that set it, through every level: `invoice.zip › invoice.docm: Macro runs automatically (AutoOpen) in ThisDocument`.
- **📋 Flat** view has a **Verdict** column that sorts the worst files to the top.
- Logs and tables are analysed like any other file: a CSV for formula injection, an event log for its events, a capture for its traffic.
- A ZIP with a password is scanned too, once Loupe has guessed the password or you have typed it.
- **The files nearest the opened one are read first**: all of a container's own files before the files inside them, and scripts, programs, documents and archives before other data. Within the scan's limits, a large nested archive cannot keep the files beside it from being read.
- A container whose own files are still to come says "files inside not analysed yet", not "nothing found".
- **Open a file inside, or another file, and come back**: the scan picks up where it was. One that was holding many files for later starts again instead, and ends with the same result.
- **Each opened file has its own unpacking budget**: a second file opened beside it, however much it unpacks, leaves the first's files to be read as if it were alone. A file opened from inside one shares its budget.
- A file still loading when you open or switch to another can spend part of that other file's budget: let a large file finish loading first.
- When the scan stops at a limit anywhere in the tree, the opened file says it was not fully read.

A text file longer than the scan reads is searched as far as that, and its row says the rest was not.

A file that is not analysed never looks clean. Its row says "not analysed" and why:

| The file inside | What the container's verdict says |
|---|---|
| Is damaged and will not come out, or its analysis failed | Analysis incomplete, at medium |
| Is encrypted, packed in a way Loupe does not unpack, or took too long | Analysis incomplete, as a note |
| Is too large, or past another of the scan's [limits](../security/scan-and-tool-limits.md#contents-scan) | Analysis incomplete, as a note. Open the file to analyse it. |
| Is nested too deep | Nothing more. Open the file to analyse it. |
| Is the program an MSI or a PKG installs | Nothing more. It is listed, not analysed file by file. |
| Has the same bytes as a file it is inside | Nothing more. It is not analysed again. |

## Damaged and ambiguous files

**A file Loupe fails to read never looks cleaner than one it read.** When part of a file cannot be read, the file says **Analysis incomplete** and names the part. That happens when:

- The format's structure will not parse.
- The format's analyser fails, runs out of time, or the file is over the size limit for its format. Loupe then shows the file as text or a hex dump.
- A stream or a container will not open, a document is encrypted, or a file inside will not come out.
- The YARA rules, the decoders or the search for indicators reach their time limit. That is `medium` for any format.
- The file is cut short: it ends before its own structure does.

Otherwise the severity goes by the format, as a rule:

| The format | Severity |
|---|---|
| Can carry active content: documents, archives, programs, installers, email | `medium` |
| Cannot: images, tables, logs | `info`, a note |

The risk bar, the Summary, the report (`analysis.status: incomplete`) and the file's row in a container all say it. None of them says "nothing found".

**ZIP files.** Programs that open a ZIP do not agree on what a damaged or crafted one holds. Loupe reads it as each of them does and analyses what any of them would show: see [A ZIP as its readers see it](archives.md#a-zip-as-its-readers-see-it).

### Other damaged files

- **Cut short.** Programs, disk images, PDFs, installer packages, tar and gzip streams, emails and more each say so in their own terms. For an event log or an image it is a note.
- **Old Office files** (`.doc`, `.xls`, `.ppt`, `.msg`, `.msi`) are read past header values that Office ignores. When a document's directory is lost, its VBA project is still recovered from the bytes.

## YARA rules

- Loupe ships nearly 600 [YARA rules](glossary.md) for scripts, documents, programs, archives and network indicators.
- Every file is scanned when it opens, and so is every file inside a container.
- A match is a row under **Detections** and lifts the verdict to the rule's severity.
- **Your own rules.** Open the YARA dialog (`Y`) and drop a `.yar` file on it, or use **Rules** › **📂 Upload .yar file…**. The rules are validated first and saved in your browser.
- **Run scan**, in the dialog, scans the open file again.
- Each [decoded layer](deobfuscation.md) is scanned too, with the rules made for decoded content. Matches show as chips on the layer. They add evidence and never hide a finding.

## Decoding and deobfuscation

- Loupe decodes what a file hides (Base64, hex, compressed streams, XOR, obfuscated script), then decodes the result again, layer by layer.
- It works out the strings a VBScript, VBA, JScript, PowerShell or batch script builds, without running the script.
- What is decoded, what you see and where it stops are on [Deobfuscation](deobfuscation.md).

## Also for every file

| Feature | What you get |
|---|---|
| File hashes | MD5, SHA-1 and SHA-256, computed in the browser, under **File info**. **🔎 VT** opens VirusTotal's page for the SHA-256. |
| Document metadata | Author, title, dates and revision count, under **File info** |
| Search | A search box in the toolbar (`F`): matches are highlighted and counted, `Enter` and `Shift+Enter` step through them |
