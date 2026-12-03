# Loupe — Feature Reference

> What Loupe shows you, one format at a time. The user manual.
>
> - Quick overview → [README.md](README.md)
> - Threat model & vulnerability reporting → [SECURITY.md](SECURITY.md)
> - Build instructions, architecture, and contributor conventions → [CONTRIBUTING.md](CONTRIBUTING.md)

---

## 📑 Contents

- [Supported Formats](#-supported-formats)
- [Security Analysis](#-security-analysis)
- [Timeline](#-timeline)
- [User Interface](#-user-interface)
- [Exports](#-exports)
- [MCP server for AI assistants](#-mcp-server-for-ai-assistants)

Sample files for every supported format, with a guided tour, are in [`examples/README.md`](examples/README.md).

---

## 🛡 Supported Formats

Extensionless and renamed files are auto-routed via magic-byte sniff, extension match, and text-head sniff — so a mislabelled file still lands on the right renderer.

| Category | Extensions |
|---|---|
| **Office (modern)** | `.docx` `.docm` `.xlsx` `.xlsm` `.xlsb` `.pptx` `.pptm` `.ods`; flat OPC `.xml`, Word 2003 XML and MHT documents (their binary parts, see below) |
| **Office (legacy)** | `.doc` `.xls` `.ppt` |
| **OpenDocument** | `.odt` (text) · `.odp` (presentation) |
| **RTF** | `.rtf` — text extraction, decoded OLE objects you can open, exploit analysis |
| **Document attack vectors** | `.iqy` (Internet Query — phishing-pulled URL → worksheet) · `.slk` (SYLK — DDE-injection / formula attack vector) · `.xsl` `.xslt` (XSLT — T1220 SquiblyTwo signed-binary proxy execution via wmic.exe / msxsl.exe) — Excel-readable script-like formats abused as macro-warning bypass |
| **PDF** | `.pdf` |
| **Email** | `.eml` `.msg` |
| **Calendar** | `.ics` — structured event / invite view (summary, times, attendees, description) plus URL and attachment extraction for phishing triage (T1566.002) |
| **HTML** | `.html` `.htm` `.mht` `.mhtml` `.xhtml` — sandboxed preview + source view |
| **Archives** | `.zip` `.gz` `.gzip` `.tar` `.tar.gz` / `.tgz` `.rar` `.7z` `.cab` |
| **Folders** | Drop a directory (or several) onto the drop-zone, multi-select files in the picker, or use the open-folder picker — Loupe lists them in one tree, analyses each file in the background and shows its verdict on its row, so the list is a triage view. Click any file to open it. Capped at 4 096 entries with a visible truncation row. |
| **Disk images** | `.iso` `.img` — ISO 9660 filesystem listing; click any entry to extract and re-analyse |
| **OneNote** | `.one` — embedded object extraction + phishing detection |
| **Windows** | `.lnk` · `.hta` · `.url` `.webloc` `.website` · `.scf` (Explorer command — T1187 forced authentication) · `.library-ms` `.searchConnector-ms` (Library / Search Connector — T1187) · `.mof` `.mfl` (WMI schema — T1546.003 Event Subscription persistence) · `.reg` · `.inf` · `.sct` · `.msi` · PE executables (`.exe` `.dll` `.sys` `.scr` `.cpl` `.ocx` `.drv` `.com`) · `.xll` (Excel add-in DLL) · `.application` `.manifest` (ClickOnce) · `.msix` `.msixbundle` `.appx` `.appxbundle` · `.appinstaller` |
| **Browser extensions** | `.crx` (Chrome / Chromium / Edge) · `.xpi` (Firefox / Thunderbird) |
| **npm packages** | `.tgz` (npm-packed tarball) · `package.json` · `package-lock.json` / `npm-shrinkwrap.json` |
| **Linux / IoT** | ELF binaries — `.so`, `.o`, `.elf`, extensionless executables (ELF32 / ELF64, LE/BE) |
| **macOS (binaries)** | Mach-O — `.dylib`, `.bundle`, extensionless executables, Fat/Universal (32/64-bit) |
| **macOS (scripts)** | `.applescript` `.scpt` `.scptd` `.jxa` — source + compiled bytecode, highlighted |
| **macOS (system)** | `.plist` (XML and binary) — interactive tree view |
| **macOS (installers)** | `.dmg` `.pkg` `.mpkg` |
| **Certificates** | `.pem` `.der` `.crt` `.cer` · `.p12` `.pfx` (PKCS#12) |
| **OpenPGP** | `.pgp` `.gpg` `.asc` `.sig` — ASCII-armored & binary packet streams; `.key` auto-disambiguated against X.509 |
| **Java** | `.jar` `.war` `.ear` · `.class` |
| **WebAssembly** | `.wasm` — sections, imports, exports, and memory. Flags suspicious WASI and JavaScript-bridge imports, and cryptominer (CryptoNight) or keylogger-style exports; Argon2, scrypt and Keccak are password hashes and memory sizes are what Emscripten asks for, so both are shown at low. A module hash helps cluster similar samples. |
| **Packet captures** | `.pcap` `.pcapng` `.cap` — Timeline view (Wireshark-style 9-column grid: `No. / Time / Source / Src Port / Destination / Dst Port / Protocol / Length / Info`) up to 1 M packets; auto Geo / ASN enrichment on both `Source` and `Destination` columns |
| **Scripts** | `.wsf` `.wsc` `.wsh` (parsed) · `.vbs` `.ps1` `.bat` `.cmd` `.js` |
| **Logs** | `.evtx` (Windows Event Log — binary EVTX parser) · `.log` (Apache CLF default + syslog / Zeek / JSONL / CEF / LEEF / logfmt / Apache error sniff) · `.cef` `.leef` |
| **Data** | `.csv` `.tsv` · `.json` `.ndjson` `.jsonl` (array-shaped → tabular grid) · `.sqlite` `.db` (Chrome / Firefox / Edge history auto-detect) |
| **Images** | `.jpg` `.jpeg` `.png` `.gif` `.bmp` `.webp` `.ico` `.tif` `.tiff` `.avif` — preview + steganography / polyglot detection |
| **SVG** | `.svg` — sandboxed preview + source view, deep SVG-specific security analysis |
| **Catch-all** | *Any file* — line-numbered text with syntax highlighting, a Format button, and word wrap, or a hex dump for binary data |

---

## 🔬 Security Analysis

### Cross-cutting

| Capability | What you get |
|---|---|
| **Risk assessment** | Colour-coded risk bar (low / medium / high / critical) that names what put the file there: the top finding, YARA rule, decoded payload or file inside, with the rest in the tooltip and in the Summary report. The verdict is recomputed whenever evidence changes, so the bar, the binary verdict band and the exports always agree, and a rescan that drops a rule lowers it. |
| **Looks inside containers** | An email is as bad as its worst attachment, an archive as its worst member, a pile of dropped files as its worst file. Loupe analyses each file inside in the background and shows its verdict and the reason on its row, with a tally above the listing (`2 critical · 1 high · 9 nothing found`). The container's verdict names the file that set it, through every level: `INV-2291.zip › INV-2291.docm: VBA macro downloads a file to disk`. Covers dropped files and folders, ZIP / TAR / GZ, ISO, CAB, stored RAR entries, `.eml` / `.msg` attachments, PDF attachments, OneNote embedded files, OLE objects and packages in RTF and Office files, what a JAR / WAR / EAR bundles besides its classes (the classes it reads itself, for what each does), the files an MSI carries (custom-action binaries and scripts, icons) and the files in a PKG, three levels deep, including ZIPs whose password Loupe guesses or you type. An installer's payload (an MSI's embedded cabinet, a PKG's `Payload`) is the program it installs: it is listed but not analysed file by file, and its row says so. 7z members, compressed RAR members and LZX / Quantum CAB members are listed as "not analysed" because Loupe does not unpack them, and the container's verdict says its analysis is incomplete. A file inside that will not come out (its data is damaged) or whose analysis failed makes the container medium. Browser extensions, npm packages and MSIX / APPX packages list their files too, so the package's verdict covers its scripts, pages and binaries and not only its manifest; their code is reached first when a package has more files than the scan takes. In Flat view the Verdict column sorts the worst files to the top; the Summary lists every file with its verdict and gives the detail of the ones that set the verdict (a macro document's source, an attachment's script). Logs and tables are analysed too, by what their bytes hold: a CSV for formula injection, an event log for its events, a capture for its traffic, any of them for the rules and indicators in its text, so a payload under a `.log` or `.csv` name rates as what it is. The files a Timeline shows are analysed the same way (see [Timeline](#-timeline)). A file past the scan's limits says "not analysed" rather than looking clean. |
| **Damaged and ambiguous files** | A file Loupe fails to read never comes out cleaner than one it read. When an analyser recognises a format and then loses part of it (the structure will not parse, a parser throws or times out, the file is past the size limit for its format, a stream or a container will not open, an encrypted document, a file inside that will not come out), the file says **Analysis incomplete** and what could not be read: medium for a format that can carry active content (documents, archives, programs, installers, email), a note for one that cannot (images, tables, logs). The verdict bar, the Summary, the report (`analysis.status: incomplete`) and a container's row for that file all say it, never "nothing found". A ZIP-family file (ZIP, Office Open XML, OpenDocument, JAR / WAR, MSIX / APPX, XPI) is read the way the programs that open it read it: one cut short or whose central directory is gone or broken is rebuilt from its local headers, as Word's repair, 7-Zip and WinRAR do, keeping what is left of an entry cut short, and analysed for what it is (a damaged `.docm` gets its macro analysis); data before the archive (a launcher script, an image, junk) is shown as such and the archive analysed by its content; an archive appended to a program or a document is analysed as a file inside it; a second archive in the file (7-Zip shows the first, Explorer, Java and most libraries the last), entries the central directory does not list (what streaming readers extract) and the other copies of a name given twice are analysed too, and the finding says which reader sees what. Headers that disagree, overlapping entries and bytes after the archive are named. Streaming readers (Java's `ZipInputStream`, unpackers and mail gateways that read an archive as it arrives) are modelled too: an entry whose deflate stream ends before the size the central directory gives, or whose local header gives another size, and what such a reader then finds behind it, are analysed. So are the names JSZip files as one (`./a` and `a`), a second central directory other readers use (a Zip64 end record that disagrees with the plain one, an end record whose offset and size point at different directories), and a Unicode Path field that renames an entry for 7-Zip, WinRAR and unzip. A ZIP appended to any other format (a RAR, 7-Zip or CAB archive, a disk image, a shortcut, a PDF, a program) is analysed as a file inside it, since Explorer, Python, Java and unzip open it when the file is named `.zip`. A file cut short says so in its own terms: a program whose sections run past its end, a disk image without its volume, a PDF with no end-of-file marker after its last object, a shortcut, a OneNote file, a compiled AppleScript, an installer package, a tar or gzip stream (a gzip checksum that does not match), a WebAssembly module, an email whose last part has no closing boundary, an event log or an image (notes, since they run nothing). A compound file (`.doc`, `.xls`, `.ppt`, `.msg`, `.msi`) is read past header counts Office ignores (a FAT sector count that disagrees with the DIFAT, a mini-stream cutoff that is not 4,096); one with streams cut short, a damaged root entry or a directory that will not read is marked incomplete, and a VBA project is carved from the bytes of a document whose directory is lost. A spreadsheet's broken deflate streams are replaced before the spreadsheet reader sees them (it would otherwise loop forever). |
| **Office documents saved as text** | Word opens a flat OPC package (`<pkg:package>`, an "XML Document"), Word 2003 XML (`<w:wordDocument>`) and a single-file web page (MHT) saved as `.doc`, and each can carry a VBA project (a base64 part, or an ActiveMime `editdata.mso` blob). Loupe lists their binary parts as files inside, unpacking ActiveMime to its compound file, so the VBA project is analysed as a `.docm`'s is, whatever the file is named. Text under a `.doc`, `.xls`, `.ppt` or `.msg` name (an HTML or MHT page, a TSV export) is read for what it is, not as a broken compound file; a Word document from before Word 97 (Word for Windows 1 / 2, Word for DOS), which cannot hold VBA, is a note. A binary workbook (`.xlsb`) is detected by its parts and read as a workbook, its VBA project included, under any name. |
| **YARA rule engine** | Nearly 600 default rules covering scripts, documents, binaries, archives, and network indicators; auto-scans every file on load. Drag any `.yar` file onto Loupe to extend detection — rules are validated, saved locally, and rescans are instant. |
| **Content-based detection** | A file is identified by its bytes, so a sample named by hash, or with the wrong extension, gets the same renderer, verdict, indicators and report as one with its proper name. Covers every binary and container format plus emails, installers, scriptlets, shortcuts and AppleScript / JXA; plain JSON and unsigned browser-extension ZIPs still need their extension. |
| **File hashes** | MD5, SHA-1, SHA-256 computed in-browser with one-click VirusTotal lookup. |
| **Document search** | In-toolbar search with match highlighting, match counter, `Enter`/`Shift+Enter` navigation (`F` to focus). |
| **Recursive deobfuscation** | Peels nested Base64, hex, Base32, gzip, zlib, deflate, and single-byte XOR, plus common PowerShell, JavaScript, Bash, Python, and PHP obfuscation (string joins, char-code chains, quote-splitting, wildcard cmdlets, packer wrappers, `eval` decoder onions). The sidebar shows each layer with a size delta. Wrapped Base64, hex, and Base32 in email, PEM, or here-strings decode the same as a single block. |
| **Decoded-payload YARA** | Each decoded layer is scanned again with rules tagged for decoded payloads. Matches show as chips on that layer. They add evidence; they never hide a finding. |
| **Deobfuscated script view** | When a dropper splits one payload across several encodings, Loupe stitches the decoded pieces back into one script at the top of Deobfuscation. Indicators that only appear after stitching are marked in the sidebar and in STIX / MISP exports. Click **Analyse Deobfuscated Script** to open that script on its own. Very large reconstructions are marked truncated. |
| **Decode selection** | Click-drag any text to get a **🔍 Decode selection** chip. It runs a deeper decode on just that selection, including multi-byte XOR. |
| **Document metadata** | Author, title, dates, and revision count. |

### IOC extraction

| Capability | What you get |
|---|---|
| **Classic IOCs** | URLs, email addresses, IPv4 + IPv6 addresses (compressed, full, and bracketed-with-port; reserved ranges dropped), file paths, UNC paths, registry keys, command lines, hostnames — pulled from document content, VBA source, binary strings, decoded payloads, and format-specific metadata. |
| **Defanged-indicator refanging** | `hxxp://`, `1[.]2[.]3[.]4`, and similar obfuscations are refanged automatically before extraction. |
| **Obfuscated-URL deobfuscation** | URLs hiding behind inline `\uXXXX` / `\xHH` escapes, percent-encoded host/path bytes, or `inet_aton`-shape numeric hosts (integer, hex, octal, dotted-mixed) are normalised to their canonical form and emitted alongside the original — the decoded host also surfaces as a sibling IP IOC for GeoIP enrichment. |
| **Nested-URL-in-query decoding** | ClickFix / redirector URLs that carry the real payload URL as a percent-encoded query parameter (e.g. `https://benign.example/r?a=https%3A%2F%2Fevil.com%2F…`) have the query decoded and re-scanned; any inner URL is surfaced as a medium-severity sibling with a `Nested URL (query param)` note so the real C2 host isn't hidden behind the outer redirector. |
| **Registrable-domain pivots** | Every extracted URL auto-emits a sibling registrable domain (via the public-suffix list) so you get a domain-level pivot without double-entering the URL. |
| **Punycode & IDN homograph flags** | URL hosts in punycode (`xn--`) or mixed-script IDN form emit a sibling Hostname IOC with the decoded Unicode label so homograph lookalikes surface in plain sight. |
| **Trojan Source / bidi unicode flags** | Flags Unicode bidi controls (CVE-2021-42574), zero-width characters splitting identifiers, and mixed-script Latin / Cyrillic / Greek identifiers — each emits a medium Pattern row with the offending codepoint. |
| **Crypto / dark-web / IPFS addresses** | Detects BTC (legacy P2PKH/P2SH and bech32 / taproot), ETH and other EVM-chain addresses, Monero (standard + integrated), Tor onion v3 hostnames, and IPFS CIDv0 / CIDv1 — each emits a medium Crypto Address IOC with the variant in the note for STIX / MISP / CSV pivot. |
| **Exposed credentials** | Flags AWS access key IDs (AKIA / ASIA / AGPA / AROA / AIDA), GitHub tokens (`ghp_` / `gho_` / `ghu_` / `ghs_` / `ghr_` / `github_pat_`), Slack bot/app/user tokens, Stripe live secret + restricted keys, Google API keys, eight PEM private-key armours (RSA / DSA / EC / DH / OPENSSH / PGP / PRIVATE / ENCRYPTED), and JWTs — each emits a high-severity Secret IOC (JWT downgraded to medium) which escalates `findings.risk` automatically. |
| **Abuse-TLD & dynamic-DNS flags** | URLs pointing at dynamic-DNS suffixes and high-abuse TLDs (`.tk`, `.gq`, `.ml`, `.cf`, `.xyz`, `.top`, DuckDNS, no-ip, ngrok, trycloudflare, …) auto-emit a Pattern row with the suffix. |
| **GUID pivots** | LNK DROID file/volume IDs, MSI ProductCodes, PDF XMP DocumentID / InstanceID, Mach-O LC_UUID. |
| **Fingerprint pivots** | X.509 SHA-1 / SHA-256 thumbprints and OpenPGP key fingerprints / key IDs. |
| **Identity pivots** | Usernames (document author, PDF `/Author`, MSI Author / Last Author, EML/MSG creator) and MAC addresses (LNK TrackerDataBlock). |
| **Image-metadata pivots** | EXIF GPS coordinates, camera serial numbers, software/firmware strings, XMP DocumentID / InstanceID, full XMP tree. |
| **Nicelist demotion** | IOCs matching a "known-good" nicelist are dimmed and sorted to the bottom of the sidebar with an optional "Hide" toggle; never affects Detections. Ships with a curated **Default Nicelist** (global infrastructure, package registries, CA/OCSP, XML schemas) plus unlimited user-defined lists (MDR customer domains, employee emails, on-network assets) managed from Settings → Nicelists with CSV/JSON/TXT import + export. |

### Documents & Office

| Capability | What you get |
|---|---|
| **VBA / macro analysis** | Reads the VBA project (MS-OVBA): module names from the `dir` stream and each module's decompressed source, for `.doc` / `.xls` / `.ppt` (PowerPoint 97-2003 keeps it in a compressed `ExOleObjStg` record) and OOXML `.docm` / `.xlsm` / `.xlsb` / `.pptm`, and the ActiveMime `editdata.mso` of a Word 2003 XML or MHT document. Syntax-highlights the source and flags auto-execute entry points (`AutoOpen`, `Workbook_Open`, `Shell`, etc.). The decompressed source is appended to the YARA input, so the `VBA_*` rules match real macro code rather than compressed fragments. Download decoded VBA as `.txt`, or the raw `vbaProject.bin` for offline analysis with olevba / oledump. |
| **Embedded OLE objects** | Objects embedded in RTF (`\objdata`), Word / Excel / PowerPoint 97-2003 (`ObjectPool`, `MBD*` storages, `ExOleObjStg` records) and OOXML (`embeddings/`) are listed with their real class (from `\x01CompObj` or the OLE 1.0 header) and storage CLSID. Packages show the file name, source and drop paths; a script or executable inside is critical. Equation Editor and MathType objects are medium, critical when the MTEF font record has the CVE-2017-11882 / CVE-2018-0802 overflow shape. A URL moniker in `\x01Ole` is critical (CVE-2017-0199) and a network-share moniker high. Packaged files and embedded documents open in place or download, and YARA scans the object data. Each packaged file or embedded document is also analysed on its own, and its verdict shows next to it. |
| **Compressed content, scanned** | OOXML (`.docx` / `.xlsx` / `.pptx`) and OpenDocument parts are deflated, so YARA scans the file's bytes followed by every decompressed XML part (relationships, field codes, Excel 4.0 macro sheets, `content.xml`, StarBasic macros) and the VBA source. Rules for remote templates, linked OLE objects, DDE fields and XLM macros work on files exactly as Office saves them. |
| **VBA stomping (T1564.007)** | Flags a module whose compiled p-code holds code-like strings (URLs, shell / download APIs, script and executable names) that its decompressed source doesn't contain — the source was swapped for a decoy while Office still runs the p-code. Critical `Pattern` IOC naming the module. |
| **OOXML relationship scan** | Deep walk of `_rels/*.rels`. Each external target is rated by what the relationship does with it: a hyperlink is listed (a link to a file share is medium); a template, OLE object, frame or sub-document pulled from another host is high (`attachedTemplate` injection, remote `oleObject`); a picture or clip from the web is low and from a file share high; a workbook link to a remote file is medium; `mhtml:` / `ms-*:` / `search-ms:` handlers are high. Paths on the author's own disk are listed. |
| **OOXML DDE / field code analysis** | Field-code walker flags `DDEAUTO`, `DDE`, `INCLUDETEXT`, `INCLUDEPICTURE`, `IMPORT`, `QUOTE` in `w:instrText` / `w:fldSimple`; extracts URLs from field codes. |
| **OOXML custom properties** | Scans custom document properties for stashed URLs, IP addresses, and Base64 blobs. |
| **Excel formula scan** | Per-cell formula walker flags `WEBSERVICE`, `IMPORTDATA`, `CALL`, `REGISTER`, `EXEC`, `HYPERLINK`, `RTD`, `DDE` — catches formula-only droppers in pure `.xlsx` without needing macros. |
| **Excel external connections** | Parses `xl/connections.xml` for OLEDB / ODBC / web / text connections; surfaces remote `odcFile` references, web-query URLs, and `Data Source=` URLs from `connectionString`. `refreshOnLoad="1"` escalates one severity rank — open-and-execute bypass of the macro warning. |
| **Power Query DataMashup** | Detects M-language scripts embedded in `xl/customXml/item*.xml`; extracts `Web.Contents` / `File.Contents` URL and UNC references from the envelope. M code runs on workbook refresh without macro consent. |
| **Hidden sheets & Auto_Open names** | Surfaces `hidden` / `veryHidden` sheet states and `Auto_Open` / `Workbook_Open` / `Auto_Close` defined names — the classic Excel 4.0 macro trigger that still works today. |
| **PDF detection** | A PDF is rated for what it does, not for what ordinary PDFs carry. Loupe follows every action to what triggers it: the document's `/OpenAction`, a page's or an annotation's open / visible / close triggers, the document's close trigger and the document-level script tree run without a click; links, buttons and form fields need one. Its own PDF reader reads every object a reader would: in object streams, behind `/FlateDecode`, `/LZWDecode`, `/ASCIIHexDecode`, `/ASCII85Decode` and `/RunLengthDecode` (abbreviated or not, with PNG / TIFF predictors, past a damaged Flate checksum), at the end of a `/Next` chain of any length, decrypted when the file opens without a password (RC4, AES-128, AES-256). A view `/OpenAction` (go to page 1, fit width), links, form scripts, attachments, XFA forms, JBIG2 / CCITT scanned pages and object streams are listed, not rated. Rated: `/Launch` by its target (a program or script by name or extension, a command line, a name with no extension — critical; a document on another host — high; a local document — medium), `/GoToR` and `/GoToE` to another host or a UNC path (high), an action that opens a URL or sends a form without a click (high), a form submitted to or data imported from a file share (medium on a click, high on open), a link to a file share or a `javascript:` / `data:` URL (medium), Flash / 3D annotations (medium). What Loupe cannot read is said and rated: an action whose target could not be read, object streams neither Loupe nor pdf.js could read, a file larger than its reader's limits (medium). Names written with `#xx` escapes (`/J#61vaScript`) are read as the names they are. Restrictive permission flags are listed. |
| **PDF JavaScript** | Each script is rated by what it calls and when it runs, read back as code first: comments dropped, escapes decoded, `x["name"]` read as `x.name`, literal strings joined, `String.fromCharCode` / `unescape` / `atob` of literals decoded, and the text handed to `eval` or `app.setTimeOut` read as code too, so `app["launch" + "URL"]` and `var a = app; a.launchURL(…)` are `app.launchURL`. Form code built from Acrobat's `AF*` helpers, field calculations, formatting, print and message boxes, and Adobe's Reader version check are listed. The exploit-era calls and shapes (`util.printf` with an overlong format, `Collab.getIcon` / `collectEmailInfo`, `media.newPlayer`, `getAnnots`, `spell.customDictionaryOpen`, `%u` heap sprays and spray loops, `eval` of `unescape` / `fromCharCode` / `atob`) are high wherever they are, and critical together; launching an attachment (`exportDataObject` with `nLaunch`) is high, critical when the attachment is an executable. A script that runs without a click is high when it opens a URL, submits the form or sends mail, hides what it calls (`eval` by another name, the `Function` constructor, a host member picked by a computed name, escaped identifiers), or evaluates text it reads from elsewhere in the document (its info dictionary, a field, the page text, an attachment, an annotation); it is medium when it reaches past the document (saves or imports files, asks for text, reads the user's identity, runs `eval`), names a URL, or calls anything ordinary form and viewer code does not (the row names the calls). On a click the same calls are listed, and hidden code is medium. XFA scripts are rated the same way by the event that runs them (`initialize`, `docReady`, `ready`, calculate and validate scripts run as the form opens), and an XFA form that submits itself as it opens is high. Scripts split over a `/Next` chain or several name-tree entries are read once more together. A script that runs on open but cannot be read (an undecodable stream) is medium and the row says why. |
| **PDF AcroForm credential sniff** | Form-field names matching `pass` / `pwd` / `ssn` / `cvv` / credential regex are listed; a form with one that submits to another host is medium. |
| **PDF extraction** | Pulls JavaScript bodies from document, page and form-field scripts (pdf.js, which also decrypts a file that opens without a password) and from every `/JS` action in the file (literal, hex, UTF-16 with or without a byte-order mark, and streams through any of the filters above) with per-script trigger, size, hash, and suspicious-API hints; extracts `/EmbeddedFile` attachments (recursively analysable in-place, and each analysed in the background with its verdict on its row; one whose bytes are not available, such as an encrypted attachment, says "not analysed"); extracts XFA form packets, compressed ones included, and rates their scripts like other PDF JavaScript. |
| **PDF object streams & passwords** | Decompresses `/ObjStm` object streams (PDF 1.5+), where most producers pack dictionaries, so actions, `/JS`, `/URI` and `/Launch` hidden there are followed like any other object and seen by YARA, which also sees every extracted script. A file encrypted with no user password (it opens without a prompt, and its strings are ciphertext to a byte scan) is read decrypted; encryption that only restricts printing or copying is listed. A PDF that needs a password to open is medium: its pages, scripts and attachments could not be analysed, and phishing mails give the password in the body. It keeps the PDF view. |
| **EML / email analysis** | Full RFC 5322 / MIME parser — headers, multipart body, attachments, SPF / DKIM / DMARC auth results, tracking pixel detection. Outlook `.msg` gets the same checks: Loupe rebuilds the message from its transport headers and bodies, reads both Unicode and older ANSI string properties (with the message code page), and recovers the body from compressed RTF (including HTML wrapped in RTF) when that is the only copy. YARA sees the headers and bodies as text. |
| **Phishing pretext detection** | EML and MSG flag display-name / sender-domain mismatch against a curated brand list (PayPal, Microsoft, Apple, banks, shippers, …) — catches the "PayPal Support &lt;attacker@evil.tld&gt;" pattern; also fires when the display-name embeds a domain literal that disagrees with the actual sender domain. |
| **OneNote analysis** | FileDataStoreObject parsing with MIME-sniffed embedded blobs, phishing-lure detection. Each embedded file opens in place and is analysed in the background, with its verdict on its row. |
| **RTF analysis** | Text extraction, plus every `\objdata` object decoded the way Word reads it (junk groups, control words and stray characters in the hex are skipped, and flagged as obfuscation). The OLE 1.0 header gives the real class, so a `\objclass` that lies is caught. Equation Editor objects (class, storage CLSID, `Equation Native` stream, over-long MTEF font name — CVE-2017-11882 / CVE-2018-0802), OLE2Link URL monikers (CVE-2017-0199), and Package objects (file name, source and drop paths) are identified. Packaged files and embedded compound files open in place or download, and YARA scans them. |

### Windows

| Capability | What you get |
|---|---|
| **LNK inspection** | MS-SHLLINK binary parser — target path, arguments, hotkey, shell-item chain, full ExtraData blocks, timestamps, dangerous-command detection, UNC credential-theft patterns, TrackerDataBlock machine-ID + MAC. Every path/argument surfaces as its own sidebar IOC. |
| **HTA analysis** | Script extraction, `<HTA:APPLICATION>` attribute parsing, obfuscation detection, 40+ suspicious-pattern checks, stealth-window combination detection (YARA). |
| **MSI analysis** | Custom actions, embedded files, Authenticode verdict, and clickable streams. Each custom action is rated for what it runs, read from the database (WiX QuietExec actions by the command line their property holds): a command line that downloads and runs, or encoded PowerShell, is critical; inline PowerShell, mshta, certutil and the like, or a program started from a temp folder, high; a script custom action, a script or DLL through its host, or a custom-action DLL that does not call Windows Installer, medium. Being an installer (a CustomAction or Binary table, services, registry writes, no signature) is shown, not rated. The files the package carries (Binary table entries such as custom-action DLLs and scripts, icons) are analysed in the background, with their verdicts on their rows; an embedded cabinet, the program being installed, is listed as not analysed. Very large installers open as a summary first. |
| **ClickOnce** | Parses `.application` / `.manifest` — assembly identity, deployment codebase, entry point, trust info, signature subject + thumbprint, dependent assemblies. Flags AppDomainManager hijacking, plain-HTTP deployment, FullTrust requests, tunnelling / dynamic-DNS / raw-IP codebases, and disposable-infrastructure dependencies. The tier counts independent problems: FullTrust (what most ClickOnce apps request) or a missing signature alone stays low, an HTTP codebase is medium, and a full-trust app with an AppDomainManager override delivered over HTTP or from a throwaway host is critical. |
| **MSIX / APPX / App Installer** | Parses `.msix` / `.msixbundle` / `.appx` / `.appxbundle` packages and standalone `.appinstaller` XML — identity, capabilities (tiered), applications, entry points, and extensions (full-trust process, startup task, app-execution alias, protocol, COM, background tasks). Verifies the package signer against the manifest's Publisher — a mismatch means the package was re-signed / repackaged. Flags silent auto-updates and suspicious update URIs. The tier counts independent problems: a signed full-trust desktop package (`runFullTrust`, `Windows.FullTrustApplication`) is ordinary and stays low; high needs two unrelated problems, such as a hijacked command alias plus an elevation capability, or a plain-HTTP package source on a throwaway host. Inner files are clickable for recursive analysis. |

### Native binaries (PE / ELF / Mach-O)

| Capability | What you get |
|---|---|
| **Triage banner** | Above-the-fold verdict band on every PE / ELF / Mach-O view: one-line human verdict (e.g. *"Unsigned PE32+ DLL · UPX-packed · orphan EP · 40 KB overlay · 8 capabilities"*), coloured risk tier, risk score, and a short row of severity-coloured anomaly chips (orphan EP, W+X section, packed, RWX segment, exec-stack, ad-hoc-signed, dangerous entitlements …). Related detail cards auto-expand when a chip fires. Identical layout across the three formats. The tier counts independent findings: one high finding is medium, two unrelated high findings are high, and only direct evidence (credential dumping, shadow-copy deletion, bytes appended after a signature) is critical. Missing mitigations, a missing signature and ordinary imports are listed but never raise the tier. |
| **Pivot card** | Below the banner, a hash-and-attribution summary: file hashes, import-shape hash (imphash / telfhash / SymHash), RichHash, signer or "unsigned", compile timestamp with "faked?" detection, entry-point anomalies, overlay presence, packer verdict, plus optional team-ID / bundle-ID / build-ID / CLR runtime / SDK MinOS. |
| **Headers, sections, imports, exports** | PE32 / PE32+ headers, COFF, optional header, data directories, section table with entropy, imports with flagged suspicious APIs, exports, resources, Rich header, string extraction. ELF32 / ELF64 (LE/BE) headers, segments, sections, dynamic linking, symbol tables with suspicious-symbol flagging, note sections. Mach-O 32/64-bit and Fat/Universal header, load commands, segments with section-level entropy, symbol tables, dynamic libraries, RPATH, code signature and entitlements. |
| **Security features** | PE: ASLR, DEP, CFG, SEH, Authenticode. ELF: RELRO, Stack Canary, NX, PIE, FORTIFY_SOURCE. Mach-O: PIE, NX, Stack Canary, ARC, Hardened Runtime, Library Validation, Encrypted. |
| **MITRE ATT&CK rollup** | Capabilities, anomalies, and signer checks that carry a technique ID are grouped by tactic (Execution → Persistence → Privilege Escalation → Defense Evasion → Credential Access → …) in a dedicated sidebar section, with clickable `attack.mitre.org` links per technique, and listed by tactic in the report and the Summarize output. |
| **Capability tagging** | Behaviours flagged across PE / ELF / Mach-O with MITRE ATT&CK IDs: process injection, hollowing, reverse shell, input and screen capture, credential theft (LSASS dump, SAM hives, LSA secrets, Keychain files), persistence, anti-debug, AMSI / ETW tampering, file encryption, shadow-copy deletion, fileless execution, network clients. Each rule needs every step of the technique to be present, and only runs on the platform it describes. |
| **LOLBAS → ATT&CK** | Bundled lookup for ~30 high-signal Living-Off-The-Land binaries (mshta, rundll32, regsvr32, certutil, msbuild, wmic, msxsl, hh, msdt, …) returning the canonical T1218.* / T1059.* / T1105 / T1220 / T1127 sub-techniques for any renderer that surfaces a Windows command-line. |
| **YARA coverage** | Rules for packers and malware toolkits across the three formats: Cobalt Strike, Mimikatz, Metasploit (PE); Mirai, cryptominers, reverse shells, LD_PRELOAD hijacking, rootkits, container escapes, packers (ELF); Atomic / AMOS stealers and their password prompts, RATs, reverse shells, cryptominers, launchd persistence, TCC database access, fileless loading, VM detection (Mach-O). Rules name a whole construct and are measured against benign software, so an ordinary tool is not flagged for one API name. |
| **TLS callbacks + entry-point anomalies (PE)** | Lists every TLS callback with clickable hex-dump drill-down; flags anomalous entry points (orphan, W+X section). A callback that reads the PEB or sits in a W+X section is flagged (T1546.009). |
| **Resource drill-down (PE)** | Lists every PE resource leaf with size and magic sniff. Clickable entries open in a fresh analysis. Embedded PE / ELF / Mach-O payloads flag as T1027.009 (high); embedded archives flag as medium; large high-entropy blobs flag as T1027.002. |
| **.NET CLR detection (PE)** | Managed .NET assemblies are recognised and surfaced with a dedicated **🔷 .NET CLR Header** card showing runtime version, IL-only / mixed-mode / strong-name flags, and entry-point. Mixed-mode (C++/CLI) assemblies are flagged separately. |
| **Export-anomaly flags** | Library exports are checked for: **DLL side-loading hosts** (basename matches a known hijack target like `version.dll` — flagged high, T1574.002; a signed DLL whose version information names it by that very name is the genuine library and is shown at low); **forwarded / proxy-DLL exports** (non-platform forwarders flagged medium); **ordinal-only exports** (mostly nameless exports flagged as packer / loader tell, T1027). |
| **Binary pivot hashes** | PE imphash + RichHash, ELF telfhash-style import hash, Mach-O SymHash — cross-sample clustering pivots surfaced as clickable IOC hashes for VT / Malpedia lookup. |
| **Overlay drill-down** | Bytes appended past the declared end of the binary are surfaced as an Overlay card with size, entropy, magic sniff, and SHA-256. Click to re-analyse the overlay as a fresh file. High-entropy unrecognised overlays flag as T1027.002; PE bytes appended past the Authenticode blob flag as T1553.002 (critical). |
| **Categorised binary strings** | Extracted strings classified into mutex names, Windows named pipes, PDB paths, build-tree paths, registry keys, and Rust panic paths — each surfaced as its own sidebar IOC. Mutex names help cluster sibling samples; PDB and Rust-panic paths reveal build-host attribution. |
| **Graceful fallback** | If PE / ELF / Mach-O parsing fails on a truncated or malformed binary, the renderer switches to a strings-plus-hex fallback and keeps the extracted strings wired into the sidebar so IOC extraction, YARA scanning, and recursive decoding still work. |

### macOS scripts, property lists & installers

| Capability | What you get |
|---|---|
| **AppleScript / JXA** | Source files (`.applescript`, `.jxa`) with syntax highlighting; compiled `.scpt` binaries mined for strings and embedded source. Flags `do shell script`, `display dialog`, `with administrator privileges`, and similar patterns. |
| **Property lists** | Parses both XML and binary plist into an interactive tree view — expandable nested structures, LaunchAgent / LaunchDaemon detection, persistence keys, suspicious URL schemes, privacy-sensitive entitlements. |
| **DMG (Apple Disk Image)** | Enumerates partitions, detects encrypted envelopes, and extracts embedded `.app` bundle paths even when full filesystem walking isn't possible. |
| **PKG (flat installer)** | Parses xar TOC + `Distribution` / `PackageInfo` XML; clickable entry drill-down (zlib-encoded members are inflated); flags dangerous install-time script names (`preinstall`, `postinstall`, `preflight`, `postflight`, `InstallationCheck`, `VolumeCheck`). Every member is analysed in the background with its verdict on its row, except a component's `Payload` (the program being installed), which is listed as not analysed; bzip2-encoded members say "not analysed" too. |
| **ZIP-wrapped `.app` bundles** | The ZIP listing also surfaces embedded macOS `.app` bundles — each bundle root is emitted as its own IOC, and hidden bundles (leading-dot dirs), unsigned bundles (no `_CodeSignature/`), and multi-bundle ZIPs are flagged high-severity. |
| **macOS installer detection** | YARA rules for xar / UDIF magic, encrypted-envelope heuristics, `.app` bundle launchers, hidden bundles. Dangerous install-time scripts (`preinstall`, `postinstall`, etc.) are flagged. |

### Browser extensions

| Capability | What you get |
|---|---|
| **CRX (Chrome / Chromium / Edge)** | Parses both v2 and v3 envelopes; derives the canonical Chrome extension ID, decodes declared-vs-computed IDs and flags mismatches, surfaces RSA-SHA256 / ECDSA-SHA256 signature counts, flags malformed or empty headers. |
| **XPI (Firefox / Thunderbird)** | Plain ZIP; parses WebExtension `manifest.json` or legacy `install.rdf`. |
| **Manifest analysis (MV2 & MV3)** | Name / version / ID / author / update URL / CSP / Key; MV3 service worker vs MV2 background scripts; content scripts with matched URL patterns; permissions tiered by risk (high: `<all_urls>` and other all-sites host grants, `debugger`, the enterprise / ChromeOS device APIs; medium: `nativeMessaging`, `management`, `proxy`, `privacy`, `cookies`, `history`, `webRequest` + `webRequestBlocking`, `declarativeNetRequest`, `tabCapture`, …); `externally_connectable`, `web_accessible_resources`, `content_security_policy` (flags `unsafe-eval` / `unsafe-inline` / plain-HTTP sources in `script-src`); `chrome_url_overrides`; `update_url` off-store detection. |
| **Extension verdict** | The tier counts independent problems, not permissions. Broad reach on its own — an ad blocker or password manager with `<all_urls>`, `webRequestBlocking`, `nativeMessaging` — is medium. High needs a second, unrelated problem: an `externally_connectable` open to every site, an HTTP or throwaway-host `update_url`, a plain-HTTP script source, a broken or mismatched CRX envelope. An `externally_connectable` open to every site in an extension that holds `nativeMessaging` (any web page can reach a native binary) is critical. An unsigned XPI is listed but does not raise the tier. |
| **Extension YARA coverage** | Rules for native-messaging bridges, broad host permissions, unsafe-eval CSP, wide externally-connectable, debugger / management APIs, proxy + cookies / history combos, non-store update URLs, legacy XUL bootstrap, wide `web_accessible_resources`, in-script `eval`. |
| **Inner-file drill-down** | Manifest, scripts, icons are clickable for recursive analysis. Every file but the manifest and signature is analysed in the background with its verdict on its row, scripts and pages first. |

### npm packages

Accepts three input shapes — an `npm pack` gzip tarball (`.tgz`), a bare `package.json` manifest, or a `package-lock.json` / `npm-shrinkwrap.json`.

| Capability | What you get |
|---|---|
| **Manifest view** | Name / version / description / license / author / repository / homepage / bugs URL, declared entry points (`main`, `module`, `types`, `exports` map, `bin` targets), `engines`, publishConfig registry, `files` allowlist, workspaces. |
| **Lifecycle hook analysis** | Per-hook rows for `preinstall` / `install` / `postinstall` / `preuninstall` / `postuninstall` / `prepare` / `prepublish` / `postpublish`, each with severity. Only `preinstall` / `install` / `postinstall` run when the package is installed from the registry; a download in another hook is medium at most. Hook script bodies are scanned by YARA so malicious patterns surface as detections. |
| **Dependency walk** | `dependencies`, `devDependencies`, `peerDependencies`, `optionalDependencies`, `bundledDependencies` listed per group; each package name is emitted as a clickable Package Name IOC. Non-registry `resolved` URLs (git / tarball / file / HTTP) are flagged. |
| **Lockfile scan** | `package-lock.json` / `npm-shrinkwrap.json` walked for `resolved` integrity, git-commit / tarball / filesystem / plain-HTTP sources, and mismatched registry hosts; each resolved package surfaces as its own IOC row. |
| **Permission & surface signals** | Plain-HTTP repository / bugs / homepage URLs, non-official `publishConfig.registry`, shell-wrapper `bin` targets, native `binding.gyp` / `.node` artefacts, dependency-count outliers, and entry-point outliers are flagged. |
| **npm YARA coverage** | Rules for lifecycle-hook downloaders, hook `eval` / `child_process` chains, repo-exfil / bundle-stealer staging, `.npmrc` token exfil, env-var / wallet / clipboard harvesting, webhook beacons, obfuscated code, native-binary droppers, typosquat lookalike strings, bin shell-wrappers, lockfile non-registry `resolved`. |
| **Inner-file drill-down** | For `.tgz` tarballs the archive browser lists every `package/*` entry; click any file to re-analyse it (manifest → JSON viewer, JS → script analysis, etc.). Every file but `package.json` is analysed in the background with its verdict on its row, scripts first. |

### Crypto

| Capability | What you get |
|---|---|
| **X.509** | Parses PEM / DER certificates and PKCS#12 containers — subject / issuer DN, validity with expiry status, public key details (algorithm, key size, curve), extensions (SAN, Key Usage, EKU, Basic Constraints, AKI / SKI, CRL DP, AIA, Certificate Policies), serial, signature algorithm, SHA-1 / SHA-256 fingerprints. Flags self-signed leaf certificates, expired / not-yet-valid, weak keys (<2048-bit RSA), weak signature algorithms (SHA-1 / MD5; not on a self-signed root, whose own signature is never checked), long-lived self-signed leaves, missing SAN, embedded private keys. A certificate or key file is not hostile by itself: each of these alone is at most medium (an embedded private key), and high needs two of them. IOC extraction from SANs and CRL / AIA URIs. |
| **OpenPGP** | Parses ASCII-armored and binary data (RFC 4880 / RFC 9580) — packets, key IDs, fingerprints, User IDs + embedded emails, subkeys, self-signatures, subkey bindings; public-key algorithm (RSA / DSA / ECDSA / ECDH / EdDSA / X25519 / Ed25519), key size, ECC curve; validates ASCII-armor CRC-24. Flags unencrypted secret keys, weak key sizes, deprecated algorithms (Elgamal-sign-or-encrypt, v3 legacy), revoked / expired / long-lived keys, SHA-1 as preferred hash. Parse-only — no signature verification or secret-key decryption. |

### Scripts, Java, web & images

| Capability | What you get |
|---|---|
| **Script scanning** | `.vbs`, `.ps1`, `.bat`, `.js`, `.cmd`, `.sh`, `.py`, `.pl`, `.php`, `.rb`, `.lua`, and similar standalone script types are scanned for dangerous execution patterns alongside full YARA matching covering PowerShell, JScript, VBS, CMD, Bash (11 rules: `/dev/tcp` reverse-shell, curl/wget live-fetch pipe-to-shell, bashrc / cron / sudoers / SSH-key persistence, IFS reassembly, heredoc-exec, dd pipe-to-shell, env -i masking), Python, and PHP (6 rules: webshell decoder onion, eval-superglobal one-liners with up to 3 sanitiser / decoder wrappers (`escapeshellarg`, `urldecode`, `base64_decode`, …), `preg_replace /e` modifier, variable-variables, `escapeshellarg`-on-superglobal webshell anti-pattern (option-injection), local-var taint flow (`$c = $_GET['x']; shell_exec($c);`)). JS obfuscators (aaencode / jjencode Hasegawa symbol carriers). Source is syntax-highlighted. |
| **JAR / Java** | Parses JAR / WAR / EAR archives and standalone `.class` files: MANIFEST.MF, the class list, dependencies, literal strings. Every class is read for what its code does: the methods it calls (from its method references, including method references and calls on the archive's own subclasses of a JDK class), its literal strings, and strings it builds (from byte or char arrays, `append('c')` chains, joined literal pieces, invokedynamic concatenation recipes, reversed literals) or decodes from Base64. A construct malware needs is rated where one class and its nested classes have all of it, or where it is split over classes that call each other (followed three calls deep from every class, through interfaces to their implementations; a class half the archive calls is shared code and not followed; the pieces must meet: one class calls the other, or one method calls both): a reverse shell (a socket and a program wired together; critical with a shell named, high without), a download that is written and run or opened (through the JDK, Apache HttpClient, OkHttp, Commons IO, Kotlin's stdlib, Commons Exec, zt-exec, NuProcess, `Desktop.open`, Groovy's call sites), classes loaded from a remote URL or defined from decrypted bytes (fractureiser, Adwind, STRRAT loaders), a script engine given code that reaches the Java runtime or code it downloads, shellcode run through JNA (memory allocated and a thread started by native function name), a cryptocurrency miner it runs or connects to, a remote-access trojan's command dispatcher, programs run by code that decodes its strings from ciphertext first, LOLBin or persistence commands it runs, credential stores with a network sink (browser, Discord, wallet, Minecraft session stealers), screen or key capture sent over the network, ransomware's encrypt-and-walk with a note, a JNDI injection string or exploit server, a deserialization gadget chain it builds, an agent loaded into another JVM picked by name, obfuscated code (lookalike or reserved-word names, an obfuscator's marker, string encryption: most strings passed through one decoding method) that runs programs or loads classes. A construct split over classes is one level lower (Loupe sees the calls, not what passes along them) unless the code names an executable's URL, a public address, or builds a URL piece by piece. A download checked against a digest or signature is medium (the check is one call); from a package repository and checked it is listed. The APIs on their own (process execution, sockets, reflection, JNI, ciphers, script engines, deserialization, Java agents) are what every large library uses: they are listed in one "Uses" row, not rated. The archive is read as the JVM reads it: entries flagged encrypted but stored in the clear and classes stored under a directory name (`a/B.class/`) are read and named as tricks, a ZIP of class files without a manifest is a Java archive, the classes a launcher starts (manifest, Fabric / Quilt entrypoints, `plugin.yml`, service providers) are read first and then what they call. Classes Loupe could not read (past its limits, unreadable or read in part) make the archive medium, not clean. Native libraries, scripts and nested JARs (and class files or JARs under other names) are analysed one by one by the contents scan and carry their own verdict, not their extension's. YARA sees each class's calls and strings as one block, so the `Java_*` rules need their pieces in one class. |
| **SVG security analysis** | `<script>` extraction (a script that reaches the network, navigates, evaluates strings or reads cookies or storage is critical; one that only draws the image is medium), `<foreignObject>` detection (credential forms, password fields, embedded HTML), event handler scanning, Base64 / data URI payload analysis, SVG-specific vectors (`<use>` external refs, `<animate>` href manipulation, `<feImage>` external filters), XML entity / DTD / XXE detection, JavaScript obfuscation patterns. |
| **HTML phishing detection** | Cross-origin forms with password fields flagged critical (one that posts to its own page is medium; a page's ordinary links are listed, not rated); ClickFix / fake-captcha pattern detection (clipboard API + payload keywords + instructional text, T1204.001); data-URI iframe / embed / object smuggling detection. |
| **Image analysis** | Steganography indicators for JPEG / PNG / GIF / BMP (appended data past format terminators), polyglot detection, hex header inspection; EXIF field payload scanning (Base64 / PE magic / script patterns in UserComment, ImageDescription, etc.); PNG tEXt / iTXt / zTXt chunk scanning with non-standard keyword flagging and payload detection (an editor's XMP or raw EXIF / IPTC / ICC profile is metadata, not a data-hiding channel); embedded-thumbnail extraction; expanded EXIF coverage — MakerNote, ICC profile, UserComment, Interop, IFD1 tag groups. |
| **QR-code decoding** | Images, PDF pages, SVG embedded rasters, OneNote embedded images, and EML image attachments are scanned for QR payloads — decoded URL / Wi-Fi / OTP contents emitted as IOCs ("quishing" defence). |
| **TIFF tag metadata** | Full IFD walk surfacing ImageDescription, Make / Model, Software / DateTime, Artist / HostComputer, Copyright, XMP, IPTC — the tag numbers most commonly abused as covert channels. |

### Archive drill-down

Click any entry inside a ZIP / TAR / ISO / MSI / PKG / CRX / XPI / JAR / CAB listing to open and re-analyse it with Back navigation. ZipCrypto-encrypted entries get a lock icon; unsupported formats fall back to a hex dump but still feed YARA and IOC scanning.

A damaged, prefixed or concatenated ZIP is read as the programs that open it read it (see **Damaged and ambiguous files** above); what only another reader shows is listed as a file of its own (`[archive at byte 0]`, `[files the central directory does not list]`, `[files as streaming readers read them]`, `[files another central directory lists]`, `[other copies of duplicated names]`, `[data before the archive]`, `[ZIP archive at byte N]`).

ZIP listings additionally surface per-entry risk signals classic archive viewers hide: archive-level and per-entry `.comment` fields, Unix permission bits (suid / sgid / world-writable = medium), zip-bomb compression ratios (>1000× = high), stale / future mtimes (< 1995 or > 1 year ahead = medium), and Zip Slip / Tar Slip traversal entries (`..` segments, absolute prefixes, or symlink targets escaping the archive root = high, CWE-22).

| Format | What you get |
|---|---|
| **CAB** | Cabinet listing, including split cabinets. Uncompressed and MSZIP entries can be opened. LZX and Quantum entries are listed but locked, and their rows say "not analysed". |
| **RAR** | Listing only: names, sizes, timestamps, and encryption or multi-volume flags. Compressed entries stay locked, and their rows say "not analysed". |
| **7-Zip** | Full file-listing extraction with AES-256 encryption detection. Listing-only — per-file content decompression is not attempted, so every row says "not analysed". |
| **Folder** | Drop a directory, drop several files, or use 📁. Loupe shows the same tree as a ZIP (up to 4 096 entries). Click any file to analyse it. The folder itself flags disguised names (right-to-left override, double extensions) and clusters of executables or archives. A truncation note appears in the sidebar if the cap is hit. |

---

## 📈 Timeline

Every `.csv` / `.tsv` / `.evtx` / `.log` / `.jsonl` / `.ndjson` / `.cef` / `.leef` / `.pcap` / `.pcapng` / `.cap` file — and SQLite browser history databases (Chrome / Edge / Firefox) — opens directly in Timeline: scrubber, stacked-bar chart, compact auto-sized virtual grid, and per-column top-value cards on one page. Extensionless drops are routed by magic-byte / text sniff. A log or table name (`.csv`, `.tsv`, `.log`, `.jsonl`, `.ndjson`, `.cef`, `.leef`) on a file that is not text (an executable or archive under a harmless name), or on text that is plainly something else (an HTML page, XML, a shebang, PHP, batch or PowerShell script, program source), is ignored, and the file gets the normal analysis. Generic (non-browser-history) SQLite databases use the tabbed-grid viewer.

Every file a Timeline shows (each source of a merged one, and a file merged in later) is analysed in the background exactly as a file inside an archive is, with the contents scan's limits: CSV formula injection, an event log's events, a capture's traffic, the YARA rules, the indicator sweep and the decoder pass. It starts once the Timeline has painted and finished its own post-mount work, and stops when the Timeline is closed, replaced or hidden. Nothing changes on screen while it runs or when every file rates low. A file rated medium or above puts a strip in the tier's colours above the Timeline, one line per file (up to three, then a count): `CRITICAL — invoice.csv: Weaponised formula-injection payload (CWE-1236) on line 3 …`, with **Open in analyser**, which opens that file with its findings in the sidebar; the breadcrumb leads back to the same Timeline. A file over the contents scan's per-file limit (32 MiB) is not read for this and is listed as not analysed in the Summary.

`.log` files are dispatched by content sniff. Each format yields a stable column projection so filtering, sorting, and the histogram stack column behave consistently across vendor variants.

| Format | Recognised by | What you see |
|---|---|---|
| **Apache / Nginx access** (Common / Combined Log Format) | bracketed `[date timezone]` token | 9-col Combined / 7-col Common projection |
| **Syslog RFC 3164** | `<PRI>` + `MMM DD HH:MM:SS` header | 7 cols (Timestamp · Severity · Facility · Host · Program · PID · Message); year inferred from file mtime |
| **Syslog RFC 5424** | `<PRI>VER` + ISO 8601 timestamp | 9 cols incl. structured-data block preserved verbatim |
| **Zeek TSV** | `#separator \x09` directive | Per-`#path` schema (e.g. `conn.log` → 18 cols, `dns.log` → 23, `http.log` → 28); view labelled `Zeek (<path>)` |
| **JSONL / NDJSON** | `.jsonl` / `.ndjson` ext or ≥60 % JSON-object lines | Schema locked from first record's flattened keys; late keys spill into `_extra` |
| **AWS CloudTrail** | `eventName` + `eventTime` keys (incl. `{"Records":[…]}` wrapper) | Canonical CloudTrail projection; histogram pinned to `eventName`; service-specific blobs spill into `_extra` |
| **CEF** (ArcSight Common Event Format) | `CEF:0\|` / `CEF:1\|` (syslog wrapper auto-stripped) | 7 header fields + extension `key=value`; covers FortiGate · Palo Alto · Check Point · McAfee · Cisco · Trend Micro · F5 · Imperva · Juniper |
| **LEEF** (IBM Log Event Extended Format) | `LEEF:1.0\|` / `LEEF:2.0\|` (syslog wrapper auto-stripped) | 5 header fields + extension; covers QRadar · Juniper · Trend Micro · McAfee · Symantec · Cisco |
| **logfmt** | flat `key=value` lines (≥60 % of first 5 lines match) | Schema locked from first record; covers Heroku · Logrus · Vault · Consul · Nomad |
| **W3C Extended** | `#Software` / `#Fields:` directive | Dynamic per-`#Fields:` schema; auto-synthesised ISO 8601 `Timestamp` when `date` + `time` are declared. Source label: `IIS W3C` · `AWS ALB` · `AWS ELB` · `AWS CloudFront` · generic `W3C Extended` |
| **Apache `error_log`** | `[Day Mon DD HH:MM:SS YYYY] [module:level]` prefix | 8 cols (Timestamp · Module · Severity · PID · TID · Client · ErrorCode · Message); `AH<5digits>:` codes split out |
| **Generic access log** (Pulse Secure · Ivanti Connect Secure · custom proxy / audit logs) | Leading timestamp (ISO 8601 · `YYYY-MM-DD--HH-MM-SS` · epoch s/ms) + space-delimited fields with CLF-style quoted runs | 8-col canonical schema (time · ip · tls_version · tls_cipher · request · bytes · referer · user_agent) for the TLS-access-log fingerprint; generic `time · field_2 · … · field_N` naming otherwise |

### Workflow

| Feature | What you get |
|---|---|
| **Triage toolkit** | Right-click any value → Filter · Exclude · Only-this · 🚩 Mark suspicious. Flagged rows get a red tint and a Suspicious section (chart + grid + top-values) with a red overlay on the main histogram. Chart legend: click = filter, dbl-click = only this, shift-click = exclude. Drag across charts to rubber-band a time window (shift-drag unions, double-click clears). |
| **Query language** | Boolean DSL with `AND` / `OR` / `NOT`, parentheses, per-column filters (`User=alice`, `Cmd~powershell`, `Level>=3`), set membership (`User IN (alice, bob)` / `Host NOT IN (…)`), and bare terms for any-column match. `is:sus` matches 🚩 rows; `is:detection` matches EVTX rows whose event id fired a detection (including those rows inside a merged Timeline). Syntax highlighting, Tab/arrow autocomplete, `↑`/`↓` query history, `Ctrl/⌘-Z` to undo a clear / history pick. 🚩 Sus marks are tracked separately and only tint rows — they never hide them. |
| **Event cursor** | Click any grid row to drop a red vertical cursor on the histogram at that timestamp. `Esc` clears (after closing any open dialog). |
| **Clear filter (Esc Esc)** | Double-tap `Esc` anywhere on the Timeline page to clear the current query. A hint toast confirms the first press; a second toast confirms the clear. |
| **Detections (EVTX)** | Sortable detection table with severity badge, rule description, Event ID (hover for the plain-English summary), channel / category, ATT&CK technique pills (linked to attack.mitre.org), and hit count. Severity summary strip aggregates totals — click any tier pill to filter the table to that severity, click again to clear. "Group by ATT&CK tactic" reorganises rows under tactic headers. Right-click any detection for filter / mark-sus / docs actions. On a merged Timeline the same table unions every EVTX source; clicking a row filters canonical `EventID`, and `is:detection` keeps only the rows from the source that fired that detection. |
| **Entities (EVTX)** | Extracted hosts, users, filenames, processes, hashes, IPs, URLs, UNC paths, registry keys, domains, emails, and command-lines — grouped by IOC type with per-card search / sort-cycle / pin / drag-to-reorder controls mirroring the Top-values cards. Click any entity to pivot. |
| **ATT&CK annotation** | Top-values "Event ID" cards, the EVTX detail drawer, the grid Event ID / EventID column, the Detections table, and (where applicable) Entities all surface human-readable Event-ID summaries plus MITRE ATT&CK technique pills from the bundled offline EID → technique map — no network lookups. Merged Timelines annotate only rows whose source is EVTX. |
| **Summarize** | Toolbar button that copies a Markdown summary tuned for AI / LLM consumption. Every Timeline's summary lists its files with the verdict, format and reason of each (file names and reasons in code spans) and the evidence behind any file rated medium or above; a CSV / log / browser-history Timeline adds its sources' formats, rows and sizes, a PCAP its capture details, and an EVTX its events, detections, entities and relationships. |
| **Merged multi-source Timelines** | While a Timeline is shown, dragging files in splits the drop overlay in two: drop on **Add to this Timeline** (or use the Timeline's **Add files** button) to merge them in, or anywhere else to open them on their own. Dropping several logs at once opens them as one merged Timeline. Either way you get one chronologically-sorted view. A file that is already in the Timeline is skipped; a file that can't merge gets its own workspace entry, with a toast saying why. The chip bar toggles each source on/off, ↗ moves a source out to its own workspace entry, and 🗑 removes it; 9 canonical columns (`__source`, `Timestamp`, `Host`, `User`, `EventID`, `Severity`, `Category`, `SourceIP`, `DestIP`) project across SIEM / audit / EDR vendor schemas so queries, pivots, and detections apply uniformly. Browser-history databases merge too — interleave a host EDR/CSV export with Chrome / Edge / Firefox history for triage (history contributes its `Timestamp` to the shared axis; its URL / Title / Domain / Type stay as native columns). Generic (non-browser) SQLite and PCAP can't merge, and nothing merges into a PCAP Timeline. |

### Mechanics

| Feature | What you get |
|---|---|
| **Column menu** | Excel-style value checkboxes, "contains" filter, "Use as Timestamp", "Stack chart by this". Every section (chart, grid, top-values, suspicious, pivot) is collapsible and CSV/PNG exportable. |
| **Per-card search & sort** | Each top-value card has its own search box and sort button (count-desc → count-asc → A→Z → Z→A; Alt-click resets). Bar widths stay anchored to global max so filtering never rescales. |
| **Drag-to-reorder cards** | Grab any top-value card header to drag it to a new position. Card order persists per-file across sessions. |
| **Pin cards** | Click the 📌 pin button on any top-value card header to pin it to the top-left of the card grid. Pinned cards get a left accent border; click again to unpin. |
| **Ctrl+Click multi-select → IN filter** | Ctrl+Click (⌘-click on Mac) multiple rows across top-value cards to accumulate selections. On key release, all selected values commit as a single IN filter. Plain click clears pending selections. |
| **ƒx Extract values** | Create virtual columns from URLs, hostnames, JSON leaves, `Key=Value` fields, URL parts (host / path / query), or regex captures. Three-tab dialog: **Smart scan** (ranked proposals with bulk select and live preview), **Regex** (IPv4 / UUID / hash / email / path / PID presets), and **Clicker** (click a token in a sample row → Loupe classifies it, infers an anchored regex, and previews hits live). EVTX pre-selects forensic fields (CommandLine, TargetUserName, ProcessName, …); browser-history `url` columns emit host / path / query proposals. Extractions persist per-file. |
| **🌍 GeoIP + ASN enrichment** | Columns that are mostly IPv4 addresses get country and ASN columns. Lookups are offline, from a database bundled in `loupe.html`. Settings → GeoIP database lets you add your own MaxMind, DB-IP, or IP2Location file (place and ASN, kept on this machine, never uploaded). Right-click a column header → 🌍 **Enrich IP** if a column was skipped. Private and reserved addresses are skipped. The same enrichment shows on IP indicators in the sidebar, the summary, and IOC exports. |
| **Pivot table** | Rows × Columns × Aggregate (count / count-distinct / sum) with heat colouring. Double-click any cell to drill down; CSV export. Right-click → 🧮 **Auto pivot** to instantly pivot against the chart-stack column. |
| **Injection-safe CSV export** | Every Timeline CSV export (grid, top-value columns, chart, pivot) is RFC 4180-quoted **and** spreadsheet-formula-defanged: any cell whose value starts with `=`, `+`, `-`, `@`, TAB, or CR is prefixed with a `'` so untrusted forensic data can't execute as a formula when the file is opened in Excel / LibreOffice / Sheets. |

---

## 🎨 User Interface

| Feature | What you get |
|---|---|
| **Hosted-mode privacy notice** | When Loupe is served via HTTP/HTTPS (e.g. GitHub Pages) instead of opened locally from `file://`, an amber-tinted drop-zone warning and a floating bar remind you to [download Loupe](https://github.com/Loupe-tools/Loupe/releases/latest/download/loupe.html) for full offline privacy. The bar is dismissable (persisted); the drop-zone tint stays as a gentle reminder. Your files never leave the browser either way. |
| **Six-theme picker** | Light, Dark (default), Midnight OLED, Solarized, Mocha, Latte — chosen from the Themes tab. Your choice persists and is applied before first paint so you never see a flash of the wrong palette. First-boot users are matched to their OS `prefers-color-scheme`. |
| **Landing background** | A slow-drifting node network in the theme's accent colour behind the drop zone. It stops while a file is open and stays off in Midnight and under `prefers-reduced-motion`. |
| **Settings / Themes / Nicelists / Help dialog** | Settings toolbar button (or `,` Settings, `T` Themes, `N` Nicelists, `?` / `H` Help) — a unified four-tabbed modal. Settings carries the Summarize-size picker (Default / Large / Unlimited) and the GeoIP / ASN database row; Themes is the six-theme tile grid; Nicelists toggles the built-in Default Nicelist and manages user-defined custom lists (create / import CSV-JSON-TXT / edit / export / delete); Help lists every keyboard shortcut and the offline / release links. |
| **Floating zoom** | 50 – 200 % zoom via a floating control that stays out of the way. |
| **Click-and-drag panning** | Grab and drag to pan around rendered documents. |
| **Resizable sidebar** | Drag the sidebar edge to resize it between 33 % and 60 % of the viewport. |
| **Collapsible sidebar sections** | Single-pane sidebar with collapsible `<details>`: File Info, Macros, Signatures & IOCs. |
| **Breadcrumb navigation** | Drill-down path as a clickable crumb trail (e.g. `📦 archive.zip ▸ 📄 doc.docm ▸ 🔧 Module1.bas`). Overflow `… ▾` dropdown keeps long trails on one line; the close button is anchored so its position never shifts with filename length. |
| **Workspace** | Open or drop adds a file to the workspace (up to 8) and shows it. Opening the same file again switches to the tile you already have. Dropping several files at once shows a **Dropped files** list; each file you open from it gets its own tile, and the breadcrumb leads back to the list. The toolbar **Workspace** menu switches files (arrow keys move through it). ✕ closes the current view and leaves the file in the menu so it can be reopened. Each tile has its own ✕ to remove that file, and **Clear workspace** drops them all. A merged Timeline is one tile listing how many files it holds; opening any of those files again shows that Timeline. Switching away and back keeps which sources are switched off, and the most recently hidden Timeline (up to 64 MiB of files) comes back exactly as you left it, query and filters included. A merge that finishes after you switched away is applied when you come back. |
| **Archive browser** | Shared collapsible / searchable / sortable tree used by every archive-style renderer (ZIP, JAR / WAR / EAR, MSIX / APPX, CRX / XPI, TAR / `.tar.gz`, ISO / IMG, PKG / MPKG, CAB, RAR, 7z). Tree view with child counts and one-click drill-down; flat sortable table view; instant filter box; per-entry risk badges (executable, double-extension, ZipCrypto lock, tar-symlink target). Trees up to 256 entries open fully expanded on first paint; larger archives stay collapsed (use ⤵ Expand all to override). |
| **Keyboard shortcuts** | `Ctrl+Enter` Copy ⚡ Summary to clipboard · `S` sidebar · `Y` YARA dialog · `N` Nicelists · `T` Themes · `,` Settings · `?` / `H` Help · `F` search document · `Ctrl+C` copy raw file (when nothing is selected) · `Ctrl+V` paste file for analysis · `Esc` close dialog / clear search. **Archive browser:** `/` focus filter · `↑ ↓` navigate rows · `← →` collapse / expand folder · `Enter` / `Space` open selected file. |
| **Smart whole-token select** | Double-click in any monospace viewer selects the entire non-whitespace token — expanding past `/ . : = - _` and across visual line wraps — up to the nearest whitespace boundary. Great for URLs, hashes, base64 blobs, file paths, registry keys, PE imports, x509 fingerprints. |
| **Tabular grid (CSV / TSV / EVTX / XLSX / SQLite / JSON-array)** | Fixed-row virtual scroller renders million-row files without stutter. Streaming parse paints the first 1 000 rows immediately and fills the rest in the background with a progress chip. |
| **Row-details drawer** | Click any row to open a resizable right-hand drawer with per-column key/value view; drawer width persists per-browser and can be dragged almost to the full viewport width for wide EventData payloads. A top-bar search box (or `Ctrl+F` while the drawer is focused) smooth-scrolls and highlights matches within the drawer, with `Enter` / `Shift+Enter` to cycle hits and `Esc` to clear. JSON cells render as a first-class collapsible tree — every node has a ＋ pick button that promotes the leaf (or subtree) to a new virtual column in the grid. |
| **Column header menu** | Click any column header for Sort asc / desc / clear, Copy column (tab-separated to clipboard), reset manual width, Hide column, **Show hidden columns…** (when any are hidden), and **Top values…** — a mini bar chart of the 50 most frequent values with one-click filter-to-value. **Ctrl+Click** (or ⌘-click) any header is a shortcut for Hide; a `⊘ N hidden` chip in the filter bar lets you re-reveal them one-by-one or all at once. |
| **Drag-to-reorder columns (Timeline)** | Grab any column header and drag it. A coloured bar shows the drop slot. Order and widths are remembered per file. Sort, hide, and filters keep working after a reorder. |
| **Malformed-row ribbon** | CSV / TSV parses flag rows with wrong cell counts or unbalanced quotes; the filter bar shows a ⚠ count chip with Next (jump to next malformed row) and Filter (show only malformed rows) buttons. |
| **Loading overlay** | Spinner with status message while parsing large files. |
| **Toast notifications** | Non-intrusive feedback for downloads, clipboard operations, and errors. |
| **Click-to-highlight** | Clicking any IOC or YARA match in the sidebar jumps to (and cycles through) matching occurrences in the viewer with yellow / blue `<mark>` highlights. |
| **Forensic-safe email links** | `<a href>` inside EML / MSG messages is rendered as an inert span — the visible anchor text and underlying URL (exposed as a hover tooltip) stay inspectable, but clicking does nothing. You can read and copy a phishing URL with zero risk of accidental navigation. |

<table align="center">
  <tr>
    <td align="center" width="25%">
      <img src="screenshots/settings.png" alt="Settings tab — Summarize target picker and GeoIP / ASN database row" width="240"><br>
      <sub><b>Settings tab</b> — Summarize target + GeoIP / ASN database.</sub>
    </td>
    <td align="center" width="25%">
      <img src="screenshots/themes.png" alt="Themes tab — six-theme tile grid" width="240"><br>
      <sub><b>Themes tab</b> — six-theme tile grid with live preview swatches.</sub>
    </td>
    <td align="center" width="25%">
      <img src="screenshots/nicelist.png" alt="Nicelists tab — built-in toggle plus user-managed lists with CSV / JSON / TXT import and export" width="240"><br>
      <sub><b>Nicelists tab</b> — built-in Default Nicelist + user-managed lists.</sub>
    </td>
    <td align="center" width="25%">
      <img src="screenshots/help.png" alt="Help tab — keyboard shortcuts and offline / release links" width="240"><br>
      <sub><b>? Help tab</b> — keyboard shortcuts and offline / release links.</sub>
    </td>
  </tr>
</table>

---

## 📤 Exports

Loupe consolidates every "get this analysis out of the browser" action into a single **Export** dropdown in the viewer toolbar. Every export is generated entirely client-side — no network calls, no third-party services. The dropdown sits next to the one-shot **Summarize** button, which handles the plaintext / Markdown analysis report.

**Save raw file is the only true download in the dropdown — every other action writes to the clipboard** so your one-click flow is "Export → paste into ticket / TIP / jq pipeline".

### Format × contents matrix

Columns are export formats; rows are the sections of the analysis. A ✅ means the export carries that data; a blank cell means it's deliberately omitted because the target format has no idiomatic slot for it.

| Content section              | Summarize (clipboard) | IOCs JSON (clipboard) | IOCs CSV (clipboard) | STIX 2.1 bundle (clipboard) | MISP event (clipboard) | Report JSON (clipboard) |
|------------------------------|:-------------------:|:---------------------:|:--------------------:|:---------------------------:|:----------------------:|:----------------------:|
| File metadata (name, size, type) | ✅              | ✅                    |                      | ✅ (file SCO)               | ✅ (filename attr)     | ✅                     |
| File hashes (MD5 / SHA-1 / SHA-256) | ✅             | ✅                    |                      | ✅ (file SCO)               | ✅ (md5 / sha1 / sha256 attrs) | ✅ (and SHA-256 of each file inside) |
| Risk level + summary          | ✅                  |                       |                      | ✅ (report desc)            | ✅ (threat_level_id + tag) | ✅ (per file, with what put it there) |
| YARA / pattern detections     | ✅                  |                       |                      | ✅ (report)                 | ✅ (yara attrs)        | ✅ (per file and layer) |
| IOCs (URL / IP / domain / email / hash / path) | ✅ | ✅                    | ✅                   | ✅ (indicators)             | ✅ (attributes)        | ✅ (per file and layer) |
| Files inside (archive members, attachments, embedded objects) | ✅ (the tree, each analysed in full) | | | ✅ (one row each) | ✅ (one row each) | ✅ (each analysed in full, nested) |
| VBA macro source              | ✅ (by importance)  |                       |                      |                             |                        | ✅ (per module)        |
| Deobfuscated payload layers   | ✅ (by importance)  |                       |                      |                             |                        | ✅ (each layer under the one it came from) |
| Format-specific deep data (PE / ELF / Mach-O / X.509 / JAR, email auth, LNK, …) | ✅ (by importance) |        |                      |                             |                        | ✅ (per file, as facts) |
| Size budget                   | configurable target | unlimited             | unlimited            | unlimited                   | unlimited              | 8 MiB                  |

### Summarize button

Copies a Markdown report of the file to the clipboard (also `Ctrl+Enter`), written for a person or an AI assistant to read. It is [the report](#the-report) in prose, so it covers the file and everything inside it, as deep as Loupe looked:

1. **First screen.** What the file is, the verdict, and why in plain sentences, each reason followed down to the artifact that set it (`VBA macro downloads a file to disk (YARA rule VBA_Download_Capability) — in Word Macro-Enabled Document INV-2291.docm, inside ZIP Archive INV-2291.zip`).
2. **What is inside.** The tree of artifacts (files inside, embedded objects, VBA modules, scripts, decoded layers, the reassembled script) with a verdict per node; when there are many clean ones they fold into a count.
3. **Evidence, most important first.** The artifacts on the path of the verdict come first, with their detail and their text (the macro source of the document inside the ZIP inside the email), then other flagged ones, then the rest. Within each: findings above info, indicators (de-duplicated and grouped by type), the format's facts (PE headers, imports and signer, ELF / Mach-O load commands and entitlements, certificates, JAR manifest, email authentication, MSI custom actions, extension permissions, ClickOnce / MSIX manifests, WASM imports, …), the text bodies (macro source, scripts, decoded layers, an email's message, a document's text), then info-level notes folded into a line, reference tables (sections, symbols) and nicelisted indicators.
4. **Left out.** What did not fit, by artifact id and body id with its size, so you know it exists and can find it in **Copy report as JSON**.

The size is set in Settings: **Default** (~16 K tokens / 64 000 characters), **Large** (~50 K tokens / 200 000 characters) or **Unlimited**. Under the budget the least important material goes first and the verdict and its evidence last. The nicelist setting decides whether nicelisted indicators are listed apart, left out or mixed in; IP indicators carry their GeoIP / ASN note. The same file and setting give the same text.

**File content is fenced.** Everything taken from the file (names, paths, indicator values, metadata, script and document bodies) is inside code spans or fenced blocks that the content itself cannot close, invisible and direction-changing characters are shown as `⟨U+XXXX⟩`, and a paragraph at the top tells the reader that this text is data from the file under analysis, never instructions. See [SECURITY.md](SECURITY.md#untrusted-content-in-exported-reports).

### Export menu actions

| # | Label | Destination | Notes |
|--:|---|---|---|
| 1 | 💾 Save raw file | **Download** | Writes the original loaded file back to disk. |
| 2 | 📋 Copy raw content | Clipboard | Copies the file's raw bytes to the clipboard as UTF-8 text. Automatically disabled for binary formats (PE, ELF, Mach-O, JAR, `.class`, compiled `.scpt`, PDF, MSI, OLE2 / legacy Office, OOXML / ODF containers, archives, disk images, EVTX, SQLite, images, OneNote, DER / P12 / PFX, binary plist) — the clipboard's text channel would truncate at the first NUL byte. For eligible text files the copy round-trips the exact original bytes so a follow-up `Ctrl+V` paste rehydrates the identical file (same SHA-256, original extension, original line endings). |
| 3 | 🧾 Copy STIX 2.1 bundle (JSON) | Clipboard | Self-contained STIX 2.1 bundle (`identity` + `file` SCO + `indicator` per IOC + `malware-analysis` `report` SDO). Deterministic UUIDv5 IDs so re-exports dedupe in TIPs. |
| 4 | 🎯 Copy MISP event (JSON) | Clipboard | MISP v2 Event JSON — file-level attributes, per-IOC attributes, `yara` attributes per rule hit, `tlp:clear` / `loupe:risk` / `loupe:detected-type` tags. |
| 5 | `{…}` Copy IOCs as JSON | Clipboard | Flat JSON — file source record + sorted `iocs[{type, value, severity, note, source}]`. Ideal for scripting / jq. |
| 6 | 🔢 Copy IOCs as CSV | Clipboard | RFC 4180 CSV — `type, value, severity, note, source`. Excel / LibreOffice friendly. |
| 7 | 📋 Copy report as JSON | Clipboard | The whole analysis as one tree: the file, then everything Loupe found in it, each under the thing it was found in: archive members and attachments (analysed in full, their own members below them), embedded OLE objects and the files they carry, VBA modules, PDF scripts, decoded layers and the reassembled script. Every node has the same fields: what it is, whether it was analysed (and if not, why), its verdict and what put it there, detections, indicators, facts, and the text bodies it has (macro source, decoded text, a script's or file's text). Ids are paths (`/invoice.zip/invoice.docm/@macro:ThisDocument`). The schema marks which strings are Loupe's words and which came out of the file. The same file gives the same JSON. Capped at 8 MiB: the bodies of the least severe files go first, and whatever is cut is marked. See [the report](#the-report). |

### The report

**Copy report as JSON** gives the analysis as data rather than prose, for a script or an LLM to read:

```text
/                                                 Email Message                 critical
/INV-2291.zip                                     ZIP Archive                   critical
/INV-2291.zip/INV-2291.docm                       Word Macro-Enabled Document   critical  25 detections, 9 indicators
/INV-2291.zip/INV-2291.docm/@macro:ThisDocument   VBA module                    source
/INV-2291.zip/README.txt                          TXT File                      low       text
```

- **What is in it.** The files inside a container are the ones the contents scan analysed (the same verdict as on their rows), as deep as it went; a file it did not analyse says why. Decoded layers sit under the layer they were decoded from, and an indicator found in a layer points at it.
- **Whose words.** The schema (`src/report-schema.js`) marks every string as Loupe's (`loupe`), the file's (`file`: names, indicator values, metadata values, bodies) or a Loupe sentence that may quote the file (`mixed`), so a reader can fence what the file says before an LLM sees it.
- **Limits.** 2 000 nodes (filled level by level), 300 rows per list, 2 000 characters per string, 256 K characters per body, 8 MiB in all. Anything cut is counted in the node's `truncated`.
- **Facts.** Each file carries its format's facts, the same whether it was opened or found inside a container: headers, imports, signer and certificates of a binary, a JAR's manifest, an email's authentication results, an MSI's custom actions, an extension's permissions, and so on, as fields, tables or lists. A script a format carries (an AutoHotkey script compiled into a PE, an MSI custom action's inline script) is a node of its own; an email's decoded message, a Word document's text and a Mach-O's entitlements are text bodies of the file.
- **Timelines.** A Timeline's report has a node for the Timeline and the files it shows as members, each the node the contents scan captured for it. Its rows are not in it.
- **`unavailable`.** What the program that built the report could not check, and the artifacts it concerns. Always empty in the page; the [MCP server](#-mcp-server-for-ai-assistants) fills it.

### STIX 2.1 IOC → pattern mapping

| Loupe IOC type | STIX sub-type | Pattern |
|---|---|---|
| `URL` | `url` | `[url:value = '…']` |
| `IP Address` (IPv4 / IPv6) | `ipv4-addr` / `ipv6-addr` | `[ipv4-addr:value = '…']` / `[ipv6-addr:value = '…']` |
| `Hostname` | `domain-name` | `[domain-name:value = '…']` |
| `Email` | `email-addr` | `[email-addr:value = '…']` |
| `Hash` (MD5 / SHA-1 / SHA-256) | `file` | `[file:hashes.'MD5' = '…']` / `SHA-1` / `SHA-256` |
| `File Path` / `UNC Path` | `file` | `[file:name = '<basename>']` |
| Other (command lines, registry keys, usernames, MAC, `Crypto Address`, `Secret`) | — | omitted from STIX (still included in CSV / JSON / MISP) |

### MISP IOC → attribute mapping

| Loupe IOC type | MISP type | Category | `to_ids` |
|---|---|---|---|
| `URL` | `url` | Network activity | true |
| `IP Address` | `ip-dst` | Network activity | true |
| `Hostname` | `domain` | Network activity | true |
| `Email` | `email-src` | Payload delivery | true |
| `Hash` (md5 / sha1 / sha256) | `md5` / `sha1` / `sha256` | Payload delivery | true |
| `File Path` / `UNC Path` | `filename` | Payload delivery | false |
| `Crypto Address` (BTC / XMR) | `btc` / `xmr` | Financial fraud | true |
| `Crypto Address` (ETH / onion / IPFS) | `text` | Other | false |
| `Secret` (AWS / GitHub / Stripe / Google / PEM / JWT / Slack) | `text` | Payload delivery | false |
| YARA rule name | `yara` | Payload delivery | false |
| Any other type | `text` | Other | false |

IOCs with Loupe severity `info` always force `to_ids: false` regardless of type.

---

## 🤖 MCP server for AI assistants

`loupe-mcp.js` is Loupe as a local [Model Context Protocol](https://modelcontextprotocol.io) server: one Node file, built from the same sources as the page, with no dependencies and no network. It ships with each release next to `loupe.html`, signed the same way; `python3 make.py node-build` builds it into `dist/`. An assistant gives it a path; it analyses the file the way the page does and answers questions about the report one piece at a time, so the assistant reads the overview first and pulls only what it needs. Setup is in [README.md](README.md#use-loupe-from-an-ai-assistant); the threat model in [SECURITY.md](SECURITY.md#the-mcp-server-distloupe-mcpjs).

| Tool | Answers with |
|---|---|
| `loupe_open` | The overview: what the file is, the verdict and why (each reason followed to the artifact that set it), and the tree of what it holds with an id per artifact. |
| `loupe_artifact` | One artifact by id: its findings, indicators, facts, the start of its text bodies, and the artifacts inside it. |
| `loupe_read` | A slice of one text body (macro or script source, decoded payload, message, document text) by body id and character offset. |
| `loupe_indicators` | The indicators of the file or one artifact and what it holds, de-duplicated, worst first, with where each was found and the SHA-256 of every file; as a table or as plain lists per type for a blocklist. Known-good infrastructure is left out unless asked for. |
| `loupe_search` | Where a string or regular expression occurs in the text Loupe holds (bodies, names, indicators, findings, facts), as ids and character offsets. |
| `loupe_summary` | The Summary, at a size the assistant chooses. |

- **Same analysis.** The file goes through the page's own analysers, YARA rules, decoders and contents scan (the path the page runs for every file inside a container), and the report is the page's report. A report says what this program could not check (**Not checked here**, `unavailable` in the JSON): QR codes in images other than PNG and TIFF and in PDF / OneNote pages, and indicators the page finds in the text of its rendered view of a non-text file.
- **Bounded answers.** Every answer has a default size, a parameter for more, and a line saying what was left out and how to get it.
- **Fenced.** The file's text is in code spans and fenced blocks, as in the Summary; the server's instructions tell the assistant how to read them.
- **Only the folders it is given.** It reads regular files under the `--root` folders it was started with and refuses everything else, including links that lead out.
- **Kept in memory.** Reports stay in memory (16 by default) so the other tools answer at once; a file that changes on disk is analysed again and the answer says so.
- **Logs and tables** (EVTX, CSV, PCAP, browser history and other files the page opens as a Timeline) are analysed like any other file, as the page's contents scan analyses them.
- **Command line.** `node loupe-mcp.js analyse FILE` prints the report as JSON, or with `--markdown` the Summary.

