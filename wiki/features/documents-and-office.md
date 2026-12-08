# Documents & Office

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

What Loupe checks in an Office document, a OneNote file or an RTF file, and how it rates what it finds.

- **A rating** is the lowest the verdict can be once the thing is found. A YARA rule, a decoded layer or a file inside can raise it further.
- **Listed** means shown as a row that does not change the verdict.
- **Embedded files** (of a OneNote file, an OLE object) open in place. Each is also analysed in the background and gets its own verdict, and the document is rated at least as high as its worst one.
- **QR codes** in OneNote images are decoded: see [Scripts, Java, web & images](scripts-java-web-images.md).
- What every file gets (the verdict, files inside files, deobfuscation, YARA rules, damaged files) is on [Cross-cutting](cross-cutting-analysis.md).

## Macros

Loupe reads the VBA project of Word, Excel and PowerPoint files, in the 97-2003 formats (`.doc`, `.xls`, `.ppt`) and the current ones (`.docm`, `.xlsm`, `.xlsb`, `.pptm`), and the Basic macros of OpenDocument files.

| What is found | Rating |
|---|---|
| Any macro | Medium |
| A macro that runs by itself (`AutoOpen`, `Document_Open`, `Auto_Open`, `Workbook_Open`) | High |
| A macro that calls something risky, such as `Shell`, `WScript.Shell`, PowerShell, `URLDownloadToFile` or `RegWrite` | High |
| VBA stomping: a module's compiled code holds URLs, commands or program names that its source lacks, so the source is a decoy (ATT&CK T1564.007) | Critical |
| A VBA project that cannot be read | Analysis incomplete, medium |

- The **Macros** section of the sidebar shows each module's source, with risky calls highlighted.
- **Download Macros** saves the source as text, or the raw VBA project when the source cannot be decoded.
- Macro deobfuscation: see [Deobfuscation](deobfuscation.md#script-deobfuscation). Macros in Word documents saved as XML or as a web page: see [Cross-cutting](cross-cutting-analysis.md).

## Embedded objects

An OLE object is content from another program stored in a document: an equation, a spreadsheet, a packaged file. Loupe lists the objects of RTF files and of Word, Excel and PowerPoint files, old and current formats.

| What is found | Rating |
|---|---|
| A package that holds a program or a script | Critical |
| A linked object whose source is a URL, fetched when the object loads (CVE-2017-0199) | Critical |
| An Equation Editor font record with the overflow shape of CVE-2017-11882 / CVE-2018-0802 | Critical |
| An HTML application, a script moniker or a SOAP moniker | Critical |
| A linked object whose source is a network share | High |
| An HTML document or a Flash object | High |
| An Equation Editor or MathType object, a linked object, a package | Medium |
| An embedded Office document that has macros | Medium |

- Each object is shown with its real class, read from the object's own data.
- A package shows the file's name, where it came from and where it is dropped.
- **Open** analyses a packaged file or an embedded document in place; the button next to it downloads it.

## Word, Excel and PowerPoint

The current formats (`.docx`, `.xlsx`, `.pptx` and their macro variants) are ZIP packages of XML parts. Loupe reads the parts for the checks below.

### Links out of the package

Any part can point at something outside the file. Loupe reads every such link and rates it by what Office does with the target.

| Link | Rating |
|---|---|
| A template, OLE object, frame or sub-document loaded from another host (template injection, remote OLE) | High |
| A picture, sound or video loaded from a file share | High |
| A target that starts a Windows handler (`mhtml:`, `ms-…:`, `search-ms:`) | High |
| A workbook linked to a remote file | Medium |
| A hyperlink to a file share | Medium |
| Other hyperlinks, pictures from the web, paths on the author's own disk | Listed |

Opening something on a file share sends the user's Windows credentials to that host.

### Word

| What is found | Rating |
|---|---|
| A `DDE` or `DDEAUTO` field | High |
| A URL in any field but `HYPERLINK` (it is fetched when fields update) | High |
| An `INCLUDETEXT`, `INCLUDEPICTURE`, `IMPORT`, `QUOTE` or `MACROBUTTON` field | Medium |
| A URL or a long Base64 string in a custom document property | High |
| An IP address in a custom document property | Medium |

### Excel

These checks need no macro: they catch a workbook that downloads or runs something from its formulas and settings alone.

| What is found | Rating |
|---|---|
| A formula that calls `WEBSERVICE`, `IMPORTDATA`, `CALL`, `REGISTER`, `EXEC`, `FORMULA` or `FWRITE` | High |
| A formula that calls `HYPERLINK`, `RTD` or `DDE`, or holds a URL | Medium |
| A defined name that runs on open or close (`Auto_Open`, `Auto_Close`, `Workbook_Open`): the Excel 4.0 macro trigger | High |
| A defined name that points at another workbook or a file share | Medium |
| A very hidden sheet: one only the VBA editor can show again | Medium |
| A data connection to a web address | Medium; high when it refreshes as the workbook opens |
| A data connection to a file share, or whose command names PowerShell or `cmd.exe` | High |
| A Power Query script: it can fetch from the web when the workbook refreshes, with no macro warning | Medium |

## PDF

PDF files have a page of their own: [PDF](pdf.md).

## Email

`.eml` and Outlook `.msg` messages have a page of their own: [Email](email.md).

## OneNote

| What is found | Rating |
|---|---|
| Any embedded file | High |
| A OneNote file without one | Listed, with a note that the format is often used for phishing |

- Each embedded file is listed with the type its bytes show.
- URLs in the notebook's text become indicators.

## RTF

Loupe extracts the text and decodes every object the way Word reads it. The ratings of [Embedded objects](#embedded-objects) apply, and these:

| What is found | Rating |
|---|---|
| An embedded object, an ActiveX control, or an object that updates on open | High |
| A linked object | Medium; high when it is fetched on open |
| Object data broken up with junk that Word skips (groups, control words, stray characters) | High |
| An object whose declared class is not the class in its data | High |
| More than two objects, or an RTF document nested in another | High |
| A template loaded from a web address | High |
| Many plain characters written as hex escapes | Medium; high when there are very many |

An object stored as a compound file that no analyser reads says that its streams were not read.

## What YARA scans

Much of a document is stored compressed, where a rule cannot match it. YARA scans the file's bytes and then the readable text:

| File | Added to what YARA scans |
|---|---|
| Word, Excel, PowerPoint | The unpacked XML parts of the current formats, the macro source, the embedded object data |
| OpenDocument | The unpacked XML parts, Basic macros included |
| RTF | The decoded object data |

Rules for remote templates, DDE fields and Excel 4.0 macro sheets therefore match files as Office saves them.

## Limits

Loupe caps the number and size of embedded objects, the macro source it decompresses and the text it hands to YARA: see [Parser limits](../security/parser-limits.md).
