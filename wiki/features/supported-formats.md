# 🛡 Supported Formats

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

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
| **Compiled AutoIt script** | `.a3x`, recognised by content (the script header and a first entry that decrypts, within its first 512 bytes) — see [compiled AutoIt scripts](dotnet-python-autoit-go.md) |
| **Python bytecode** | `.pyc` `.pyo`, recognised by content (the interpreter's magic number and a code object), Python 2.3 to 3.15 — see [Python bytecode](scripts-java-web-images.md) |
| **WebAssembly** | `.wasm` — sections, imports, exports, and memory. Flags suspicious WASI and JavaScript-bridge imports, and cryptominer (CryptoNight) or keylogger-style exports; Argon2, scrypt and Keccak are password hashes and memory sizes are what Emscripten asks for, so both are shown at low. A module hash helps cluster similar samples. |
| **Packet captures** | `.pcap` `.pcapng` `.cap` — Timeline view (Wireshark-style 9-column grid: `No. / Time / Source / Src Port / Destination / Dst Port / Protocol / Length / Info`) up to 1 M packets; auto Geo / ASN enrichment on both `Source` and `Destination` columns |
| **Scripts** | `.wsf` `.wsc` `.wsh` (parsed) · `.vbs` `.ps1` `.bat` `.cmd` `.js` |
| **Logs** | `.evtx` (Windows Event Log — binary EVTX parser) · `.log` (Apache CLF default + syslog / Zeek / JSONL / CEF / LEEF / logfmt / Apache error sniff) · `.cef` `.leef` |
| **Data** | `.csv` `.tsv` · `.json` `.ndjson` `.jsonl` (array-shaped → tabular grid) · `.sqlite` `.db` (Chrome / Firefox / Edge history auto-detect) |
| **Images** | `.jpg` `.jpeg` `.png` `.gif` `.bmp` `.webp` `.ico` `.tif` `.tiff` `.avif` — preview + steganography / polyglot detection |
| **SVG** | `.svg` — sandboxed preview + source view, deep SVG-specific security analysis |
| **Catch-all** | *Any file* — line-numbered text with word wrap, or a hex dump for binary data. The highlighting language, and with it a Format button, comes from the file's name, else from the script language Loupe recognises in the text (PowerShell, Bash, batch, VBScript, JavaScript, Python, Perl, PHP, Ruby, Lua; pasted scripts too); a text with neither is shown plain, with no Format button |
