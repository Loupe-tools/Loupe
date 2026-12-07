<div align="center">

<img src="screenshots/logo.svg" width="88" height="88" alt="Loupe logo">

# Loupe

**Look inside suspicious files without sending them anywhere.**

Loupe is a file analyser that runs in your browser from a single HTML file. Drop in an email, document, script, binary or log and see what it contains, what it talks to, and how worried you should be. Nothing is uploaded, and nothing is run.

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

More than 120 file types. Renamed and extensionless files are recognised by their content, and anything else opens as text or a hex dump.

| Kind | What Loupe reads |
|---|---|
| **Email** | `.eml` and `.msg`: headers, SPF / DKIM / DMARC results, and attachments you can open in place |
| **Documents** | Word, Excel and PowerPoint (current and 97–2003), OpenDocument, RTF, OneNote, PDF |
| **Archives and disk images** | ZIP, 7z, RAR, TAR / GZ, CAB, ISO, DMG, PKG, MSI. Browse the tree and open any entry; 7z files are unpacked with Loupe's own decoders (LZMA, LZMA2, BZip2, Deflate, BCJ2 and the branch filters) |
| **Windows** | EXE / DLL, compiled AutoIt scripts (and `.a3x`), shortcuts (`.lnk`), HTA, PowerShell, VBScript, batch, JScript, MSIX, ClickOnce, `.reg`, `.inf` |
| **Linux and macOS** | ELF and Mach-O binaries, shell scripts, AppleScript / JXA, property lists |
| **Web and code** | HTML, SVG, JavaScript, Python (and its bytecode, `.pyc`), PHP, Java (JAR / class), WebAssembly, browser extensions, npm packages |
| **Logs and data** | Windows event logs (EVTX), CSV / TSV, JSON lines, syslog, Zeek, CloudTrail, CEF / LEEF, packet captures, browser history |
| **Certificates and keys** | X.509, PKCS#12, OpenPGP |
| **Images** | JPEG, PNG, GIF, TIFF, WebP and more, checked for hidden data, odd metadata and QR codes |

The full list, with what Loupe extracts from each format, is in [FEATURES.md](FEATURES.md#-supported-formats).

## What it finds

- **Indicators.** URLs, domains, IP addresses, email addresses, hashes, file paths, registry keys, crypto wallets, and leaked secrets such as AWS, GitHub, Slack and Stripe keys. Defanged indicators (`hxxp://`, `1[.]2[.]3[.]4`) are refanged first, and IP addresses get an offline country lookup.
- **Detections.** Nearly 600 built-in YARA rules run on every file, and again on every layer Loupe decodes. Browse them in the app, or drop in your own `.yar` files.
- **What's inside.** An email is rated by its worst attachment, an archive by its worst member, a PDF, a document or an installer by the worst file it carries, and a browser extension or an npm or MSIX package by its code as well as its manifest. Logs and tables inside are analysed too, so a payload named `.log` or `.csv` still counts. Drop a folder of samples and every file gets its own verdict on its row, so you can see at a glance which ones to open.
- **Obfuscation, peeled back.** Base64, hex, gzip / zlib, XOR, character-code chains, and PowerShell, JavaScript, Bash, Python and PHP tricks are unwrapped layer by layer, and every indicator found inside is traced back to the layer it came from. Where that stops short, the [scratchpad](#scratchpad) takes over by hand.
- **Script deobfuscation.** VBScript, VBA macros, JScript and PowerShell are run through an evaluator of their expressions (never the script): `Chr()` chains, `StrReverse`, `Replace`, `fromCharCode`, PowerShell's `-f`, `-join`, `-bxor`, `[char]` codes, ticks and built command names, Base64, deflate, AES and SecureString stages, decoder functions with a key, and `Execute` / `eval` / `Invoke-Expression` / `powershell -enc` onions come back as the readable script and the code each layer runs. Batch files and command lines are read as cmd.exe reads them (carets, `%VAR:~n,m%`, delayed expansion, `for` loops, `| cmd`), and the PowerShell they start is followed. `.vbe` / `.jse` Script Encoder files are decoded first. JavaScript is evaluated whenever it reads as JavaScript, whatever the file looked like at first; loops that wait for a download are cut short, code that runs only on a condition the script cannot know is followed both ways (a value is shown only where both agree), and an evaluation of a dropper that could not finish says so.
- **Office attacks.** VBA macros are decompressed and shown in full, auto-run handlers are flagged, and stomped modules (source swapped for a decoy while the compiled code stays) are caught. DDE fields, remote templates, Excel 4.0 macros and formula droppers are flagged too, and embedded OLE objects in RTF and Office files are decoded and classified (Equation Editor exploits, OLE2Link, packaged scripts), with their contents one click away.
- **PDF attacks.** Every action is followed to what it does and what triggers it: a script that runs on open, `/Launch`, a jump to a remote file, the exploit-era JavaScript calls, an attachment that launches. The links, form scripts and scanned pages every PDF has are listed, not rated.
- **Java archives.** Every class of a JAR is read for what its code does, alone and with the classes it calls: a reverse shell, a download that is run, classes loaded from a remote URL or decrypted in memory, shellcode through JNA, a miner, a RAT's command loop, a stealer, persistence, a JNDI exploit, strings hidden behind a decoder. The APIs every Java library uses (process execution, sockets, reflection, JNI, Java agents) are listed, not rated. The archive is read as the JVM reads it, and classes Loupe could not read are said, not cleared.
- **Damaged and disguised files.** A file Loupe could not read is never rated cleaner than one it read: it says what could not be read, and a document, archive or program it could not read is medium, not clean. A damaged Office document or archive is read the way Word's repair or 7-Zip reads it and rated by what it holds; a ZIP with a script or image in front of it, appended to another archive or a disk image, two archives glued together, entries hidden from the archive's directory or only a streaming reader reaches are analysed for everything any reader would show, and named for the trick they are. A program, disk image, PDF or shortcut cut short says so. Office documents saved as XML or as a web page (`.mht` under a `.doc` name) have their VBA project analysed.
- **Phishing.** Spoofed senders, failed authentication, look-alike domains, credential-harvesting forms, ClickFix fake CAPTCHAs, and QR codes hidden in images, PDFs and emails.
- **Binaries.** PE, ELF and Mach-O files get a one-line verdict: signer, packer, suspicious imports, overlays, capabilities mapped to MITRE ATT&CK, and pivot hashes (imphash, RichHash, telfhash, SymHash). A .NET program's metadata is read in full: its identity, types, the framework APIs and P/Invoke imports it calls and from which methods, every string literal, the protector that touched it, and the files it carries (resources, `.resources` entries, Costura assemblies, large array initialisers, single-file bundles), each analysed on its own. A Python program packed with PyInstaller (PE, ELF or Mach-O) or py2exe is unpacked: its entry scripts, its own modules and its bundled files are analysed one by one as `.pyc` files and files, an encrypted PYZ is decrypted with the key it carries, and the packer, Python version and module list go in the report. A compiled AutoIt script (in the program or a bare `.a3x`) is decrypted and unpacked: the script comes back as source text, one line per line of the program (a token source cannot write is shown so it cannot be read as code), analysed as AutoIt, and the files it carries as files inside, each analysed on its own, with the paths and times Aut2Exe recorded in the report. What a program carries in its resources (a second program, an archive, a large encrypted blob) and past its image, and bytes no header maps, is a file inside it, analysed on its own with its verdict on its row, and what is not listed is said; the inside of its sections, of an archive's own records, of a signature Loupe reads and of each piece it lists (analysed as one file from its first byte) is not checked byte by byte. Which wrapper a program is (an NSIS, Inno Setup or WiX Burn installer, a 7-Zip or RAR self-extractor, UPX and other packers, an Electron, pkg or Bun bundle, an AppImage, a Go, Rust or Delphi program) is named from where its structures sit, with where its payload is and whether it was unpacked; a payload not unpacked says so, and a program over its size limit is named from its headers instead of being read as text. A Go program's build info (PE, ELF or Mach-O) is read where and as `go version -m` reads it: Go version, main module, every dependency with its version, checksum and replacement, and the build settings; a second header planted where Go does not look is flagged.

<p align="center">
<img src="screenshots/triage.png" alt="Nine files dropped at once, each with its own verdict and reason" width="900">
<br>
<sub>Nine files dropped at once. Each gets a verdict and the reason for it; the invoice email is critical because of the macro document inside its ZIP attachment.</sub>
</p>

## Timelines

Event logs, CSVs, packet captures and browser history open as a Timeline: a histogram, a fast grid and top-value cards for every column, in one view that handles up to a million rows. A file with a log or table name that holds something else, such as an HTML page or a script, is analysed instead. The files a Timeline shows are analysed in the background too, as files inside an archive are: a weaponised CSV or an event log full of attack events puts a strip above the Timeline naming the file, its verdict and why, with a button that opens it in the analyser.

Filter with a small query language such as `EventID=4624 AND User NOT IN (svc_backup, admin)`, right-click any value to include, exclude or flag it, and drag across the chart to zoom into a time window. Windows events are annotated with plain-English descriptions and ATT&CK techniques. To investigate across machines, drop more logs on **Add to this Timeline** and Loupe merges them into one sorted view.

<p align="center">
<img src="screenshots/timeline.png" alt="Timeline view of a Windows security event log" width="900">
</p>

## Scratchpad

When the automatic deobfuscation stops short, carry on by hand. Select text in any viewer (or a decoded layer, a macro module, the whole file) and send it to a scratchpad: apply steps such as From Base64, hex, character codes, fold concatenation, XOR / RC4 / AES with a key, decompress, or one of Loupe's own deobfuscators, and see each step's output with the indicators it contains beside it. Edit any output by hand and the next steps run on your edit; select part of an output to decode just that part in place. **Auto** lays Loupe's own layers down as steps you can change, and any step's output opens in the analyser as a file, with the breadcrumb leading back to the chain. Nothing in it runs the script. See [FEATURES.md](FEATURES.md#-scratchpad).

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

- **Summarize** copies a Markdown report of the file and everything inside it: the verdict and what set it, the tree of what is inside, then the evidence (detections, indicators, format details, macro source, decoded layers), most important first. Text from the file is fenced so it reads as data, not instructions. You can size it for a ticket or for pasting into an AI assistant.
- **Export** copies indicators as STIX 2.1, a MISP event, JSON or CSV, ready for a threat-intel platform or a script, or the whole analysis as one JSON tree (each file inside, macro, script and decoded layer a node of its own) for a script or an LLM.
- Timeline grids, charts and pivot tables export to CSV, with formula injection defused.

## Use Loupe from an AI assistant

`loupe-mcp.js` runs Loupe as a local [MCP](https://modelcontextprotocol.io) server, so an assistant in any MCP client can analyse a file you point it at and read the report piece by piece: the verdict and why, then one artifact, one macro's source, the indicators to block. It is a single Node file (Node 22 or newer) built from the same sources as the page, with no dependencies, no network and no writes. It ships with each [release](https://github.com/Loupe-tools/Loupe/releases/latest) next to `loupe.html`, signed the same way ([verify it](SECURITY.md#verify-your-download) before you run it), or build it yourself with `python3 make.py node-build` (it lands in `dist/`).

It only reads files under the folders you give it with `--root`. Give it a folder of samples, not your home directory:

```json
{
  "mcpServers": {
    "loupe": {
      "command": "node",
      "args": [
        "--permission", "--allow-worker",
        "--allow-fs-read=/opt/loupe/loupe-mcp.js", "--allow-fs-read=/home/me/samples",
        "/opt/loupe/loupe-mcp.js", "--root", "/home/me/samples"
      ]
    }
  }
}
```

The `--permission` flags are optional: they have Node itself refuse to read anywhere else, write or start processes. Then ask, for example, *"Is /home/me/samples/invoice.eml malicious? What should we block?"*. The tools (`loupe_open`, `loupe_artifact`, `loupe_read`, `loupe_indicators`, `loupe_search`, `loupe_summary`) are described in [FEATURES.md](FEATURES.md#-mcp-server-for-ai-assistants), and what the server does and does not guarantee in [SECURITY.md](SECURITY.md#the-mcp-server-distloupe-mcpjs). `node loupe-mcp.js analyse FILE` prints one report without a client.

Text from the file stays fenced as in the Summary, but a model can still be swayed by what it reads: treat its conclusions as you would the sample.

## Trust, but verify

- **No network.** The [Content-Security-Policy](SECURITY.md#full-content-security-policy) allows no connections, so analysis can't leak, even by accident.
- **Signed releases.** Every release is signed with Sigstore and ships an SBOM and SLSA build provenance. With [cosign](https://docs.sigstore.dev/cosign/installation/) 3 or newer:

  ```bash
  cosign verify-blob \
    --bundle loupe.html.sigstore \
    --certificate-identity "https://github.com/Loupe-tools/Loupe/.github/workflows/release.yml@refs/heads/main" \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
    loupe.html
  ```

- **Reproducible.** Building a release tag yourself produces a byte-identical `loupe.html` and `loupe-mcp.js`. [How to check](SECURITY.md#reproducible-build).
- **Readable.** Loupe's own code is plain JavaScript with no framework. The shipped file is that source with comments removed; nothing is renamed or minified. Bundled libraries are their upstream releases, pinned by hash.

The threat model, parser limits and vulnerability reporting are in [SECURITY.md](SECURITY.md).

## Good to know

- **Loupe is not a sandbox.** It never runs a file, so anything that only appears at runtime, such as unpacked code or network traffic, won't show up. Use it to triage, then detonate in a sandbox if you need to.
- **A clean result isn't a clean bill of health.** Loupe shows you what it found; it can't prove a file is safe. When it could not read part of a file, or a pass ran past its deadline on a file built to make it slow, it says **Analysis incomplete** and what was missed.
- **Big files have limits.** Each format has a size cap that keeps the tab responsive; see [Parser Limits](SECURITY.md#parser-limits).
- **Browsers.** The test suite runs in Chromium, so Chrome and Edge get the most coverage. Firefox and Safari work too. Firefox blocks background workers for pages opened from disk, so large scans there run more slowly.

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

Loupe is licensed under [MPL-2.0](LICENSE). It builds on pdf.js, SheetJS, JSZip, highlight.js, pako, exifr, jsQR, tldts and UTIF.js, its bzip2 decoder uses a table of numbers from bzip2 (Julian Seward), and its IP-to-country data comes from the five regional internet registries. Versions, licences and pinned hashes are in [VENDORED.md](VENDORED.md).
