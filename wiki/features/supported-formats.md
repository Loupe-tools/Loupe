# 🛡 Supported Formats

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

Every kind of file Loupe opens, with its extensions and the page that says what Loupe does with it. Loupe goes by a file's bytes, so a renamed file, or one with no extension, opens the same way. Any other file opens as text or a hex dump.

## Documents

| Kind | Extensions | Detail |
|---|---|---|
| Word, Excel, PowerPoint | `.docx` `.docm` `.xlsx` `.xlsm` `.xlsb` `.pptx` `.pptm`; 97–2003: `.doc` `.xls` `.ppt` | [Documents & Office](documents-and-office.md) |
| OpenDocument | `.odt` `.ods` `.odp` | [Documents & Office](documents-and-office.md) |
| Office documents saved as text | Flat OPC `.xml`, Word 2003 XML, MHT | [Saved as text](cross-cutting-analysis.md#office-documents-saved-as-text) |
| RTF | `.rtf` | [RTF](documents-and-office.md#rtf) |
| OneNote | `.one` | [OneNote](documents-and-office.md#onenote) |
| PDF | `.pdf` | [PDF](pdf.md) |
| Excel web query, SYLK sheet | `.iqy` `.slk` | Flags the URL a query fetches and the macro commands in a sheet |
| XSLT stylesheet | `.xsl` `.xslt` | Flags script blocks and stylesheets loaded from a remote address |

## Email

| Kind | Extensions | Detail |
|---|---|---|
| Email message | `.eml` `.msg` | [Email](email.md) |
| Calendar invite | `.ics` | Shows the event and its attendees, and lists its links and attachments; the organizer's and attendees' addresses are Email indicators |

## Archives and disk images

| Kind | Extensions | Detail |
|---|---|---|
| Archive | `.zip` `.7z` `.rar` `.cab` `.tar` `.gz` `.gzip` `.tar.gz` `.tgz` | [Archive drill-down](archives.md) |
| Disk image | `.iso` `.img` | [Disk images](archives.md#disk-images) |
| A folder, or several files at once | Any | [Folder](archives.md#folder) |

## Programs and code

| Kind | Extensions | Detail |
|---|---|---|
| Windows program (PE) | `.exe` `.dll` `.sys` `.scr` `.cpl` `.ocx` `.drv` `.com` `.xll` | [Native binaries](native-binaries.md) |
| Linux program (ELF) | `.so` `.o` `.elf`, or none | [Native binaries](native-binaries.md) |
| macOS program (Mach-O) | `.dylib` `.bundle`, or none | [Native binaries](native-binaries.md) |
| Compiled AutoIt script | `.a3x` | [Compiled AutoIt scripts](dotnet-python-autoit-go.md#compiled-autoit-scripts) |
| Python bytecode | `.pyc` `.pyo` | [Python bytecode](scripts-java-web-images.md#python-bytecode) |
| Java | `.jar` `.war` `.ear` `.class` | [Java](java.md) |
| WebAssembly | `.wasm` | Shows sections, imports, exports and memory; flags system-call and JavaScript-bridge imports, and cryptominer or keylogger exports |
| Script | `.ps1` `.vbs` `.js` `.bat` `.cmd` `.sh` `.py` `.php` `.pl` `.rb` `.lua` | [Scripts](scripts-java-web-images.md#scripts) |
| Windows Script File | `.wsf` `.wsc` `.wsh` | Shows each script block and its language |

- In a WebAssembly module, Argon2, scrypt and Keccak hashing and a large memory are each `low`: ordinary libraries and build tools use them.
- Its **Module hash (modulehash)** is the same for every module with the same imports, which helps find related samples.

## Windows

| Kind | Extensions | Detail |
|---|---|---|
| Shortcut | `.lnk` | [Shortcuts](windows-and-macos.md#shortcuts-lnk) |
| HTML Application | `.hta` | [HTML Applications](windows-and-macos.md#html-applications-hta) |
| Registry file, setup file, scriptlet, WMI schema | `.reg` `.inf` `.sct` `.mof` `.mfl` | [Settings, setup and link files](windows-and-macos.md#settings-setup-and-link-files) |
| Internet shortcut, Explorer command, library, search connector | `.url` `.website` `.scf` `.library-ms` `.searchConnector-ms` | [Settings, setup and link files](windows-and-macos.md#settings-setup-and-link-files) |
| Windows Installer | `.msi` | [MSI](windows-installers.md#windows-installer-msi) |
| ClickOnce | `.application` `.manifest` | [ClickOnce](windows-installers.md#clickonce) |
| MSIX, APPX, App Installer | `.msix` `.msixbundle` `.appx` `.appxbundle` `.appinstaller` | [MSIX and APPX](windows-installers.md#msix-appx-and-app-installer) |

## macOS

| Kind | Extensions | Detail |
|---|---|---|
| AppleScript, JXA | `.applescript` `.scpt` `.scptd` `.jxa` | [AppleScript and JXA](windows-and-macos.md#applescript-and-jxa) |
| Property list | `.plist` | [Property lists](windows-and-macos.md#property-lists) |
| Disk image | `.dmg` | [Disk images (DMG)](windows-and-macos.md#disk-images-dmg) |
| Installer package | `.pkg` `.mpkg` | [Installer packages](windows-and-macos.md#installer-packages-pkg) |
| Web link | `.webloc` | [Web links](windows-and-macos.md#web-links-webloc) |

## Web

| Kind | Extensions | Detail |
|---|---|---|
| HTML | `.html` `.htm` `.xhtml` `.mht` `.mhtml` | [HTML](scripts-java-web-images.md#html) |
| SVG | `.svg` | [SVG](scripts-java-web-images.md#svg) |
| Browser extension | `.crx` `.xpi` | [Browser extensions](browser-extensions-and-npm.md#browser-extensions) |
| npm package | `.tgz`, `package.json`, `package-lock.json`, `npm-shrinkwrap.json` | [npm packages](browser-extensions-and-npm.md#npm-packages) |

## Logs and data

| Kind | Extensions | Detail |
|---|---|---|
| Windows event log | `.evtx` | [Timeline](timeline.md) |
| Log | `.log` `.cef` `.leef` `.jsonl` `.ndjson` | [Timeline log formats](timeline-log-formats.md) |
| Table | `.csv` `.tsv` | [Timeline](timeline.md) |
| Packet capture | `.pcap` `.pcapng` `.cap` | [Timeline](timeline.md) of packets: time, source, destination, ports, protocol, length, info |
| SQLite database | `.sqlite` `.db` | Browser history opens as a [Timeline](timeline.md), any other database in a tabbed grid |
| JSON | `.json` | An array opens as a grid, any other JSON as highlighted text |

## Certificates and keys

| Kind | Extensions | Detail |
|---|---|---|
| X.509 certificate, PKCS#12 | `.pem` `.der` `.crt` `.cer` `.key` `.p12` `.pfx` | [Certificates and OpenPGP](certificates-and-openpgp.md) |
| OpenPGP | `.pgp` `.gpg` `.asc` `.sig`, and a `.key` that holds OpenPGP data | [Certificates and OpenPGP](certificates-and-openpgp.md) |

## Images

| Kind | Extensions | Detail |
|---|---|---|
| Image | `.jpg` `.jpeg` `.png` `.gif` `.bmp` `.webp` `.ico` `.tif` `.tiff` `.avif` | [Images](scripts-java-web-images.md#images) |

## How a file is recognised

Loupe asks three questions in order, and the first answer wins:

1. **What do the bytes say?** Most kinds have [magic](glossary.md). A ZIP is a Word document, a JAR or an MSIX package by what it holds.
2. **What does the name say?** The extension decides only when the bytes do not.
3. **How does the text start?** An email is known by its headers; a web page, a registry file or a scriptlet by its first lines.

- The bytes beat the name: a program named `.csv` is analysed as a program, a web page named `.doc` as a web page.
- A sample named by its hash gets the same view and verdict as one with its proper name: see [What a file is](cross-cutting-analysis.md#what-a-file-is).

When the name and the bytes disagree:

- **Text named as a program, shortcut, PDF, archive or event log** (`.exe`, `.lnk`, `.pdf`, `.zip`, `.msi`, `.evtx`, `.docm`, …) with nothing of that format in it is read as text, and a `low` finding says what the format's readers require.
- **Anything of the format in the text keeps the name**: a PDF header or PDF objects anywhere, an archive after a script, event-log chunks, a program's `MZ`.
- **RTF is RTF by `{\rt`**, whatever the name, a `.doc` included.
- **A name that claims nothing checkable is never called wrong.** Word and Excel open text saved as `.doc` or `.xls`; a DOS `.com` program has no header, so its text is read and the program is noted as not read.
- **A character that makes a file's name read differently** is a `high` finding: an override (U+202E, U+202D), or a right-to-left embedding or isolate around text it shows reversed. Marks, terminators and the isolates chat exports write around names are not.

A few kinds have no telltale bytes and go by their name:

| Kind | Without its extension |
|---|---|
| CSV or TSV table | Still a Timeline when its text reads as rows, but not checked for formula injection |
| JSON array | Opens as text, not as a grid |
| Browser extension that is an unsigned ZIP | Opens as a ZIP |
| `.webloc` web link | Opens as a property list |

## A file Loupe does not know

- It opens as text with line numbers, or as a hex dump when it is binary.
- It still gets what [every file gets](cross-cutting-analysis.md): hashes, YARA rules, decoding and indicators.
- Source code is syntax-highlighted and has a **Format** switch that re-indents it. The language comes from the file's name.
- Under any other name, and in pasted text, Loupe recognises a script by its content: PowerShell, Bash, batch, VBScript, JavaScript, Python, Perl, PHP, Ruby, Lua.
- Text with neither is shown plain, with no **Format** switch.
