<div align="center">

<img src="screenshots/logo.svg" width="88" height="88" alt="Loupe logo">

# Loupe

**Look inside suspicious files without sending them anywhere.**

Loupe is a file analyser that runs in your browser from a single HTML file. Drop in an email, document, script, binary or log and see what it contains, what it talks to, and how worried you should be.

Nothing is uploaded, and nothing is run.

[**Open Loupe**](https://loupe.tools/) &nbsp;·&nbsp; [**Download `loupe.html`**](https://github.com/Loupe-tools/Loupe/releases/latest/download/loupe.html) &nbsp;·&nbsp; [Features](FEATURES.md) &nbsp;·&nbsp; [Security](SECURITY.md) &nbsp;·&nbsp; [Contributing](CONTRIBUTING.md)

[![License: MPL-2.0](https://img.shields.io/badge/License-MPL%202.0-brightgreen.svg)](LICENSE) [![OpenSSF Best Practices](https://www.bestpractices.dev/projects/12604/badge)](https://www.bestpractices.dev/projects/12604) [![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Loupe-tools/Loupe/badge)](https://securityscorecards.dev/viewer/?uri=github.com/Loupe-tools/Loupe)

</div>

<p align="center">
<img src="screenshots/email.png" alt="Loupe showing a phishing email with its detections" width="900">
<br>
<sub>A phishing email in Loupe. The display name claims Microsoft, SPF, DKIM and DMARC all fail, and replies go to a different address.</sub>
</p>

## Why Loupe

<table>
<tr>
<td width="50%" valign="top">

**Private by design**<br>
Everything happens in your browser tab. A strict Content-Security-Policy blocks every network request, so neither Loupe nor the file you open can phone home.

</td>
<td width="50%" valign="top">

**One file, nothing to install**<br>
`loupe.html` is about 10 MB and runs from a USB stick, an air-gapped laptop, or straight off disk. No server, no extension, no admin rights.

</td>
</tr>
<tr>
<td valign="top">

**Reads, never runs**<br>
Files are parsed, not executed. Macros are decompressed and read, binaries are taken apart, and HTML is previewed in a locked-down sandbox.

</td>
<td valign="top">

**Made for triage**<br>
You get a risk verdict, the indicators worth pivoting on, and one-click exports for a ticket, a threat-intel platform, or an AI assistant.

</td>
</tr>
</table>

## What it opens

More than 120 file types, [listed in full](wiki/features/supported-formats.md) with what Loupe extracts from each. Renamed and extensionless files are recognised by their content, and anything else opens as text or a hex dump.

| Kind | What Loupe reads |
|---|---|
| **Email** | `.eml` and `.msg`: headers, SPF / DKIM / DMARC results, and attachments you can open in place |
| **Documents** | Word, Excel and PowerPoint (current and 97–2003), OpenDocument, RTF, OneNote, PDF |
| **Archives and disk images** | ZIP, 7z, RAR, TAR / GZ, CAB, ISO, DMG, PKG, MSI: browse the tree and open any entry |
| **Windows** | EXE / DLL, compiled AutoIt scripts, shortcuts (`.lnk`), HTA, PowerShell, VBScript, batch, JScript, MSIX, ClickOnce, `.reg`, `.inf` |
| **Linux and macOS** | ELF and Mach-O binaries, shell scripts, AppleScript / JXA, property lists |
| **Web and code** | HTML, SVG, JavaScript, Python (and its bytecode, `.pyc`), PHP, Java (JAR / class), WebAssembly, browser extensions, npm packages |
| **Logs and data** | Windows event logs (EVTX), CSV / TSV, JSON lines, syslog, Zeek, CloudTrail, CEF / LEEF, packet captures, browser history |
| **Certificates and keys** | X.509, PKCS#12, OpenPGP |
| **Images** | JPEG, PNG, GIF, TIFF, WebP and more, checked for hidden data, odd metadata and QR codes |

## What it finds

- **Indicators.** URLs, domains, IP addresses, email addresses, hashes, file paths, registry keys, crypto wallets and leaked secrets such as AWS and GitHub keys, refanged first when defanged (`hxxp://`, `1[.]2[.]3[.]4`).
- **Detections.** Nearly 600 built-in YARA rules run on every file, and again on every layer Loupe decodes. Drop in your own `.yar` files to add to them.
- **What's inside.** An email is rated by its worst attachment, an archive by its worst member, and a document, PDF or installer by the worst file it carries.
- **Obfuscation, peeled back.** Base64, hex, gzip, XOR and character-code chains are unwrapped layer by layer. VBScript, VBA, JScript, PowerShell and batch scripts are deobfuscated by evaluating their expressions, never by running them.
- **Office, PDF and Java attacks.** Macros, DDE, remote templates and OLE exploits are flagged in documents. A PDF's actions and scripts are followed to what they do, and every class in a JAR is read for what its code does.
- **Executables, taken apart.** PE, ELF and Mach-O files get a one-line verdict: signer, packer, suspicious imports, ATT&CK capabilities and pivot hashes. .NET, Python (PyInstaller, py2exe) and AutoIt programs and NSIS and Inno Setup installers are unpacked into their code and files, and Go build info is read.
- **Damaged and disguised files.** A file Loupe could not fully read says what was missed and is never rated cleaner for it. Damaged documents and archives are read as Word's repair or 7-Zip would, and archives hidden in other files are found.
- **Phishing.** Spoofed senders, failed authentication, look-alike domains, credential-harvesting forms, ClickFix fake CAPTCHAs, and QR codes hidden in images, PDFs and emails.

More on each in [FEATURES.md](FEATURES.md#-security-analysis).

<p align="center">
<img src="screenshots/triage.png" alt="Nine files dropped at once, each with its own verdict and reason" width="900">
<br>
<sub>Nine files dropped at once. Each gets a verdict and the reason for it; the invoice email is critical because of the macro document inside its ZIP attachment.</sub>
</p>

## Timelines

Event logs, CSVs, packet captures and browser history open as a [Timeline](wiki/features/timeline.md): a histogram, a grid and top-value cards, for up to a million rows. The files behind it are analysed too, so a weaponised CSV is flagged above it.

Filter with queries such as `EventID=4624 AND User NOT IN (svc_backup, admin)`, right-click a value to include, exclude or flag it, and drag across the chart to zoom in. Logs from several machines merge into one sorted view.

<p align="center">
<img src="screenshots/timeline.png" alt="Timeline view of a Windows security event log" width="900">
</p>

## Scratchpad

When automatic deobfuscation stops short, carry on by hand: send any text, layer or macro to a [scratchpad](wiki/features/scratchpad.md) and apply steps such as From Base64, XOR, AES or decompress. Each step shows its output and indicators; nothing runs the script.

## A closer look

<table>
<tr>
<td width="50%" align="center" valign="top">
<img src="screenshots/macro.png" alt="Macro-enabled Word document with critical VBA detections"><br>
<sub><b>Office macros.</b> Decompressed VBA matched by the macro rules: downloads, PowerShell, persistence.</sub>
</td>
<td width="50%" align="center" valign="top">
<img src="screenshots/binary.png" alt="PE executable with triage banner and pivot hashes"><br>
<sub><b>Windows executables.</b> Verdict, risk score and pivot hashes above the fold, with headers, imports and resources below.</sub>
</td>
</tr>
<tr>
<td align="center" valign="top">
<img src="screenshots/analysis.png" alt="VBScript with a Base64 and zlib encoded URL decoded in the sidebar"><br>
<sub><b>Encoded payloads.</b> A URL hidden behind Base64 and zlib, decoded and flagged.</sub>
</td>
<td align="center" valign="top">
<img src="screenshots/yara.png" alt="YARA rule browser grouped by category"><br>
<sub><b>YARA rules.</b> Browse the built-in rules, write your own, and rescan instantly.</sub>
</td>
</tr>
</table>

## Get started

1. Open [loupe.tools](https://loupe.tools/), or [download `loupe.html`](https://github.com/Loupe-tools/Loupe/releases/latest/download/loupe.html) and open it in your browser. The hosted page is the same static file, and your files never leave your machine either way.
2. Drop in files or a whole folder, click **Open**, or paste with <kbd>Ctrl</kbd>+<kbd>V</kbd>. Several files at once open as a list with a verdict next to each.
3. Read the verdict at the top of the sidebar, then work down through detections, indicators and decoded layers. Click any finding to jump to it in the file.

<p align="center">
<img src="screenshots/hero.png" alt="Loupe's start page with a drop zone" width="700">
</p>

Files you open stay in the **Workspace** menu, so you can move between several at once. Archives, attachments and embedded files open in place, with a breadcrumb to find your way back.

| Key | Action |
|---|---|
| <kbd>?</kbd> | All shortcuts |
| <kbd>F</kbd> | Search the file |
| <kbd>S</kbd> | Show or hide the sidebar |
| <kbd>Y</kbd> | YARA rules |
| <kbd>Ctrl</kbd>+<kbd>Enter</kbd> | Copy the summary |

Want something to try it on? [`examples/`](examples/) has a harmless sample for every supported format, including phishing emails, macro documents, obfuscated scripts and suspicious executables.

## Sharing results

- **Summarize** copies a Markdown report of the file and everything inside it, sized for a ticket or an AI assistant, with the file's own text fenced as data.
- **[Export](wiki/features/exports.md)** copies indicators as STIX 2.1, a MISP event, JSON or CSV, or the whole analysis as one JSON tree.
- **Timeline** grids, charts and pivot tables export to CSV, with formula injection defused.

## Use Loupe from an AI assistant

`loupe-mcp.js` runs Loupe as a local [MCP](https://modelcontextprotocol.io) server: an AI assistant analyses a file, reads its report piece by piece and queries a log's rows. It is one Node file, signed with each release, that reads only under the folders given with `--root`.

A model can still be swayed by a file's text, so treat its conclusions as you would the sample. Setup, the tools and what the server guarantees are in [FEATURES.md](wiki/features/mcp-server.md).

## Trust, but verify

- **No network.** The [Content-Security-Policy](wiki/security/content-security-policy.md) allows no connections, so analysis can't leak, even by accident.
- **Signed releases.** Every release is signed with Sigstore and ships an SBOM and SLSA build provenance. [Verify your download](SECURITY.md#verify-your-download).
- **Reproducible.** Building a release tag yourself produces a byte-identical `loupe.html` and `loupe-mcp.js`. [How to check](SECURITY.md#reproducible-build).
- **Readable.** Loupe's own code is plain JavaScript with no framework, shipped with comments removed and nothing renamed or minified.

The threat model is in [SECURITY.md](SECURITY.md).

## Good to know

- **Loupe is not a sandbox.** It never runs a file, so anything that only appears at runtime, such as unpacked code or network traffic, won't show up. Use it to triage, then detonate in a sandbox if you need to.
- **A clean result isn't a clean bill of health.** Loupe shows you what it found; it can't prove a file is safe. When it could not read part of a file, it says **Analysis incomplete** and what was missed.
- **Big files have limits.** Each format has a size cap that keeps the tab responsive; see [Parser Limits](wiki/security/parser-limits.md).
- **Browsers.** The test suite runs in Chromium, so Chrome and Edge get the most coverage; Firefox and Safari work too. Firefox blocks background workers for pages opened from disk, so large scans there run more slowly.

## Build from source

You need Python 3.8 or newer and nothing else.

```bash
git clone https://github.com/Loupe-tools/Loupe
cd Loupe
python3 make.py        # checks, then builds docs/index.html
```

Open `docs/index.html` in your browser. [CONTRIBUTING.md](CONTRIBUTING.md) covers the architecture, tests, and how to add a format or a rule.

## Contributing

Bug reports, format requests, YARA rules and new parsers are all welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md), and report security issues privately as described in [SECURITY.md](SECURITY.md#reporting-a-vulnerability).

## Credits and licence

Loupe is licensed under [MPL-2.0](LICENSE). It builds on pdf.js, SheetJS, JSZip, highlight.js, pako, exifr, jsQR, tldts and UTIF.js, its bzip2 decoder uses a table of numbers from bzip2 (Julian Seward), and its IP-to-country data comes from the five regional internet registries.

Versions, licences and pinned hashes are in [VENDORED.md](VENDORED.md).
