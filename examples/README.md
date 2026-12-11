# Loupe Examples — Guided Tour

This directory contains sample files for every supported format, grouped by category. Drag any of them into a locally built `docs/index.html` (or the released [`loupe.html`](https://github.com/Loupe-tools/Loupe/releases/latest/download/loupe.html)) to see Loupe in action — every analysis runs entirely in your browser, fully offline.

Headline samples are listed below; each subdirectory contains more.

## Encoded payloads ([`encoded-payloads/`](encoded-payloads/))

- [`nested-double-b64-ip.txt`](encoded-payloads/nested-double-b64-ip.txt) — double Base64-encoded PowerShell with hidden C2 IP
- [`encoded-zlib-base64.txt`](encoded-payloads/encoded-zlib-base64.txt) — nested encoded content with compressed payloads
- [`mixed-obfuscations.txt`](encoded-payloads/mixed-obfuscations.txt) — combined obfuscation techniques
- [`shellcode-loader.py`](encoded-payloads/shellcode-loader.py) — inert Python shellcode loader (hex-escaped bytes with shellcode markers)
- [`ps-xor-key-loop.ps1`](encoded-payloads/ps-xor-key-loop.ps1), [`ps-aes-stage.ps1`](encoded-payloads/ps-aes-stage.ps1) — PowerShell stages XOR-ed with a five-byte key and AES-encrypted, the key in the script: for the scratchpad's XOR and AES steps (inert, `.invalid` hosts)

## Office, PDF & email

- [`office/example.docm`](office/example.docm) — macro-enabled Word document with AutoOpen + Shell VBA
- [`office/example.xlsm`](office/example.xlsm) — macro-enabled Excel workbook
- [`office/macro-dropper.docm`](office/macro-dropper.docm) — Word document whose (inert) macros exercise every VBA rule
- [`office/ooxml-attack-surface.docx`](office/ooxml-attack-surface.docx) — DDEAUTO field, remote INCLUDEPICTURE, remote template, remote linked OLE object (inert)
- [`office/xlm-macro.xlsm`](office/xlm-macro.xlsm) — hidden Excel 4.0 macro sheet run by Auto_Open, plus a WEBSERVICE formula (inert)
- [`office/malicious-objects.rtf`](office/malicious-objects.rtf) — RTF dropper shapes: packaged script with `\objupdate`, Equation Editor object behind obfuscated hex and a lying `\objclass`, OLE2Link to a remote HTA (inert)
- [`office/packaged-docm.rtf`](office/packaged-docm.rtf) — RTF whose OLE Package holds a macro document; the document sets the RTF's verdict (inert)
- [`office/ole-objects.doc`](office/ole-objects.doc) — Word 97-2003 with a packaged `.vbs` and an Equation Editor object in `ObjectPool` (inert)
- [`office/ole-objects.docx`](office/ole-objects.docx) — `word/embeddings/` with a packaged `.hta`, an Equation Editor object and an OLE2Link URL moniker (inert)
- [`office/ole-objects.ppt`](office/ole-objects.ppt) — PowerPoint 97-2003 whose VBA project and packaged `.js` sit in compressed `ExOleObjStg` records (inert)
- [`office/vba-stomped.docm`](office/vba-stomped.docm) — VBA stomping: the module's source is a decoy, its compiled p-code holds a PowerShell download
- [`office/damaged-macro.docm`](office/damaged-macro.docm) — `example.docm` with its end cut off (no central directory): read from its local headers as Word's repair does, rated by its macro (built by `scripts/misc/generate_damaged_examples.js`)
- [`pdf/javascript-example.pdf`](pdf/javascript-example.pdf) — PDF with `/OpenAction` triggering embedded JavaScript
- [`pdf/objstm-javascript.pdf`](pdf/objstm-javascript.pdf) — the same idea hidden in a compressed object stream (inert)
- [`pdf/password-protected.pdf`](pdf/password-protected.pdf) — needs the password `invoice2024` to open, as phishing PDFs do
- [`pdf/attachment-dropper.pdf`](pdf/attachment-dropper.pdf) — PDF with an attached VBScript dropper; the attachment sets the PDF's verdict (inert)
- [`onenote/embedded-docm.one`](onenote/embedded-docm.one) — OneNote file with an embedded macro document; the document sets its verdict (inert)
- [`email/phishing-example.eml`](email/phishing-example.eml) — phishing email with SPF/DKIM/DMARC failures and a tracking pixel
- [`email/phishing-rtf-only.msg`](email/phishing-rtf-only.msg) — Outlook message with ANSI properties whose HTML body exists only as compressed RTF, plus a credential-form attachment (inert)
- [`email/meeting-invite.ics`](email/meeting-invite.ics) — calendar invite whose location, description and attachment point at a sign-in page (inert)
- [`email/invoice-zip-attachment.eml`](email/invoice-zip-attachment.eml) — an ordinary-looking invoice email whose ZIP attachment holds a macro document (inert): the verdict comes from two levels down

## Windows scripts, shortcuts & installers

- [`windows-scripts/example.lnk`](windows-scripts/example.lnk) — Windows shortcut with suspicious target path
- [`web/example.hta`](web/example.hta) — HTML Application with embedded scripts
- [`windows-scripts/ps-obfuscation.ps1`](windows-scripts/ps-obfuscation.ps1), [`encoded-powershell.bat`](windows-scripts/encoded-powershell.bat) — obfuscated PowerShell / cmd
- [`windows-scripts/vbs-chr-strreverse.vbs`](windows-scripts/vbs-chr-strreverse.vbs) — VBScript downloader built from `Chr()` codes, `StrReverse` and `Replace()`: the VBScript deobfuscator writes it back as plain strings, and the scratchpad's worked example peels it by hand (inert, `.invalid` host)
- [`windows-scripts/execute-onion.vbe`](windows-scripts/execute-onion.vbe) — Script Encoder (`.vbe`) VBScript whose XOR decoder function `Execute`s a reversed layer that downloads and saves a file: three layers down (inert, documentation addresses)
- [`windows-scripts/wsh-dropper.js`](windows-scripts/wsh-dropper.js) — JScript for Windows Script Host: character codes with a key, a reversed `eval` layer, `WScript.Shell` built from pieces (inert, `.invalid` host)
- [`web/obfuscated-loader.hta`](web/obfuscated-loader.hta) — HTA whose VBScript block builds `WScript.Shell` from `Chr()` codes and its `mshta` command from a `Replace()` of junk (inert, documentation address)
- [`office/obfuscated-macro.docm`](office/obfuscated-macro.docm) — macro whose strings come from a hex-and-XOR decoder function in a second module, `StrReverse` and `Chr()` arithmetic, as macro_pack writes them (inert, `.invalid` host)
- [`archives/vbs-dropper.zip`](archives/vbs-dropper.zip) — ZIP whose `.vbs` `ExecuteGlobal`s a `Chr()`-encoded certutil download: deobfuscated inside the archive (inert, `.invalid` host)
- [`windows-scripts/ps-invoke-obfuscation.ps1`](windows-scripts/ps-invoke-obfuscation.ps1) — PowerShell in Invoke-Obfuscation's shapes: XOR-ed character codes split on junk, run by the letters of `$PSHome`; inside, command names built with `-f` and `$ShellId` around a download cradle; [`archives/ps-dropper.zip`](archives/ps-dropper.zip) holds it (inert, `.invalid` host)
- [`windows-scripts/cmd-dosfuscation.bat`](windows-scripts/cmd-dosfuscation.bat) — a batch file in Invoke-DOSfuscation's reversed shape: the command, backwards, read a character at a time with delayed expansion; the PowerShell it starts reorders its pieces with `-f` (inert, `.invalid` host)

The script-deobfuscation examples above are built by `scripts/misc/generate_script_obfuscation_examples.py`.
- [`windows-scripts/example.scf`](windows-scripts/example.scf), [`example.library-ms`](windows-scripts/example.library-ms) — Explorer command and Library files whose icon / location is a UNC path: forced NTLM authentication (T1187, inert)
- [`windows-scripts/example.mof`](windows-scripts/example.mof) — WMI event-subscription persistence triad (T1546.003, inert)
- [`windows-scripts/example.xsl`](windows-scripts/example.xsl) — XSLT stylesheet with an `msxsl:script` block and a remote import, the SquiblyTwo shape (T1220, inert)
- [`windows-installers/example.msi`](windows-installers/example.msi) — Windows Installer (CustomActions, embedded CAB, Authenticode)
- [`windows-installers/custom-action.msi`](windows-installers/custom-action.msi) — MSI whose Binary table holds a batch script, plus an embedded cabinet listed as the payload (inert)
- [`windows-installers/script-custom-action.msi`](windows-installers/script-custom-action.msi) — MSI whose custom actions run a PowerShell download cradle through WiX's QuietExec as SYSTEM, start a program from the temp folder and carry VBScript in the table (inert; `.invalid` hosts)
- [`windows-installers/malicious-example.application`](windows-installers/malicious-example.application) — ClickOnce deployment manifest with hijack indicators
- [`windows-installers/7z-sfx-config.exe`](windows-installers/7z-sfx-config.exe) — a 7-Zip self-extractor shape: a program that only returns, a configuration block that runs a batch file and names a release-notes URL, and a 7z archive of a text file and that batch file. Its files and the block are files inside it, the block's settings its facts (inert, `.invalid` host; built byte by byte by `scripts/misc/generate_sfx_examples.js`, no 7-Zip code)
- [`windows-installers/nsis-lzma-solid.exe`](windows-installers/nsis-lzma-solid.exe) — an NSIS 3.10 installer, solid LZMA, silent, that writes one text file into the temporary folder: its text file and script are files inside it (inert; built by `makensis` with `scripts/misc/generate_wrapper_examples.sh`; NSIS's stub is under the zlib licence)
- [`windows-installers/nsis-plugin-calls.exe`](windows-installers/nsis-plugin-calls.exe) — an NSIS 3.10 installer whose script reads a data file of pseudo-random bytes it carries and makes `System::Call` calls to `VirtualAlloc` and `CallWindowProcW`; the calls and the file show in its facts (inert: it asks for 0 bytes and skips the second call when it gets nothing; built by `makensis` with `scripts/misc/generate_nsis_vectors.sh`)
- [`windows-installers/inno-setup-example.exe`](windows-installers/inno-setup-example.exe) — an Inno Setup 6.7.0 installer: three files, a `[Run]` entry, a registry value and a Pascal script naming a download URL; its files, listing and Setup program are files inside it (inert; written by `scripts/misc/generate_inno_fixture.js`, since no Inno Setup compiler runs here)

## Forensics & native binaries

- [`forensics/example-security.evtx`](forensics/example-security.evtx) — Windows Security log (auto-flags 4688 / 4624 / 1102) — opens straight in Timeline
- [`forensics/chromehistory-example.sqlite`](forensics/chromehistory-example.sqlite) — Chrome browsing history → Timeline
- [`forensics/example-capture.pcap`](forensics/example-capture.pcap) — libpcap capture with DNS / HTTP / TLS-SNI hostname extraction
- [`pe/signed-example.dll`](pe/signed-example.dll) — Authenticode-signed DLL with PE analysis + cert chain
- [`pe/tls-callback.exe`](pe/tls-callback.exe) — minimal PE32 with a TLS callback (T1546.009)
- [`pe/rcdata-dropper.exe`](pe/rcdata-dropper.exe) — PE with a second PE embedded as a resource (T1027.009)
- [`pe/overlay-post-authenticode.exe`](pe/overlay-post-authenticode.exe) — signed PE with bytes appended *past* the Authenticode blob — flags **T1553.002 (critical)**
- [`pe/dotnet-loader.exe`](pe/dotnet-loader.exe) — .NET downloader / loader shape: a URL, mutex, Run key and a Base64 PowerShell cradle as string literals, and a Base64 resource holding a second-stage library it `Assembly.Load`s (inert; `.invalid` and TEST-NET hosts)
- [`pe/dotnet-runner.exe`](pe/dotnet-runner.exe) — .NET P/Invoke runner shape: `VirtualAlloc` + `CreateThread` over a static array of `0xCC` bytes, an injection set it declares, ConfuserEx and SuppressIldasm markers, members renamed to control characters (inert)
- [`pe/dotnet-lure.exe`](pe/dotnet-lure.exe) — .NET WinForms lure packed Costura-style: the form's `.resources` carries text, images, a serialized `Bitmap` and a library; the same library rides along compressed as a Costura resource (inert)

The three .NET examples are built by `scripts/misc/generate_dotnet_examples.sh`.
- [`pe/pyinstaller-lure.exe`](pe/pyinstaller-lure.exe) — a PyInstaller 6 program in miniature: an entry script, a PYZ whose `viewer` package holds the paths a stealer reads, a C2 gate, a Telegram bot URL, an encoded PowerShell stage and code hidden as zlib + marshal in a bytes constant; stand-ins for standard-library and dependency modules, a bundled DLL and a config file (inert: a stub host that cannot run Python; TEST-NET hosts)
- [`elf/pyinstaller-encrypted`](elf/pyinstaller-encrypted) — the same in an ELF `pydata` section, PyInstaller 5 layout, its PYZ encrypted with `--key` (AES-CTR, the key in `pyimod00_crypto_key`) (inert)
- [`python/stage-loader.pyc`](python/stage-loader.pyc) — a standalone `.pyc` with an encoded PowerShell stage and code hidden in a bytes constant (inert)

The Python examples are built by `scripts/misc/generate_python_examples.py` (with Python 3.14).
- [`pe/autoit-dropper.exe`](pe/autoit-dropper.exe) — a compiled AutoIt script (EA06) in a stand-in stub's `SCRIPT` resource: installs and runs a batch file it carries, sets a Run key, posts to a gate, keeps a PowerShell download cradle as `BinaryToString("0x…")`; two carried files (inert: the stub runs nothing; `.invalid` and TEST-NET hosts)
- [`pe/autoit-legacy.exe`](pe/autoit-legacy.exe) — an AutoIt 3.2.4-era script (EA05, source text) appended to the stub, carrying a VBScript (inert)
- [`autoit/launcher.a3x`](autoit/launcher.a3x) — a bare compiled script (`.a3x`) that fetches a second script and runs it with `/AutoIt3ExecuteScript` (inert)

The AutoIt examples are built by `scripts/misc/generate_autoit_examples.py`.
- [`pe/go-buildinfo.exe`](pe/go-buildinfo.exe), [`elf/go-buildinfo`](elf/go-buildinfo), [`macos-system/go-buildinfo`](macos-system/go-buildinfo) — a Go program's build info (Go version, main module, four dependencies one of them replaced, build settings) in the smallest PE, ELF and Mach-O, where the Go linker puts it; module paths under `example.invalid` (inert: the programs run nothing). Built by `scripts/misc/generate_go_examples.js`.
- [`pe/markup-resource-names.exe`](pe/markup-resource-names.exe), [`pe/markup-dotnet-version.exe`](pe/markup-dotnet-version.exe) — names that are HTML: a resource type and resource names, and a .NET metadata version string, each an element and an `<img>` with an error handler if written as markup; the PE view shows them as text (inert: the programs return at once, the handler only sets a variable). Built by `scripts/misc/generate_markup_name_examples.js`.
- [`elf/example`](elf/example) — Linux ELF with symbols, segments, security checks
- [`elf/appimage-shaped.AppImage`](elf/appimage-shaped.AppImage) — an ELF that returns at once, marked as a type 2 AppImage, with a squashfs holding one text file where the ELF ends: the layout an AppImage runtime reads, named as an AppImage with its payload not unpacked (inert; built with `gcc` and `mksquashfs` by `scripts/misc/generate_wrapper_examples.sh`)
- [`macos-system/example.dylib`](macos-system/example.dylib) — Mach-O with load commands and code signature

## macOS scripts, system & installers

- [`macos-scripts/example.applescript`](macos-scripts/example.applescript) — AppleScript source with macOS-specific security analysis
- [`macos-system/example.plist`](macos-system/example.plist) — XML property list with LaunchAgent / persistence detection
- [`macos-system/example.dmg`](macos-system/example.dmg) — Apple Disk Image with partition + `.app` enumeration
- [`macos-system/example.pkg`](macos-system/example.pkg) — flat PKG (xar) installer with pre/post-install script flagging
- [`macos-system/postinstall.pkg`](macos-system/postinstall.pkg) — flat PKG whose postinstall is an obfuscated shell script (inert)

## Crypto, web, Java & images

- [`crypto/example-selfsigned.pem`](crypto/example-selfsigned.pem) — self-signed X.509 certificate with suspicious SANs
- [`crypto/example-with-key.pem`](crypto/example-with-key.pem) — certificate with embedded private key + weak 1024-bit RSA key
- [`crypto/example.pgp`](crypto/example.pgp), [`example.asc`](crypto/example.asc) — binary + ASCII-armored OpenPGP packet streams
- [`web/example-malicious.svg`](web/example-malicious.svg) — SVG with embedded scripts, `<foreignObject>` phishing form
- [`web/example.wasm`](web/example.wasm) — WebAssembly module with network/eval-bridge and WASI process-spawn imports
- [`java/example.jar`](java/example.jar) — Java archive with class files and constant pool analysis
- [`java/stealer-loader.jar`](java/stealer-loader.jar) — inert JAR shaped like a stealer / loader: browser and Discord stores posted over HTTP, a URLClassLoader on a remote JAR, a shell runner (built by `scripts/misc/generate_java_examples.js`)
- [`java/mod-stage-loader.jar`](java/mod-stage-loader.jar) — inert Fabric mod with fractureiser's stage-0 shape: a URL built from byte arrays, a URLClassLoader opened by reflection, a class run by name (same generator)
- [`java/plugin-loader.jar`](java/plugin-loader.jar) — its benign twin: a URLClassLoader over the JARs in a local folder, low (same generator)
- [`java/bundled-script.jar`](java/bundled-script.jar) — JAR that ships a PowerShell script beside its class; the script sets the JAR's verdict (inert)
- [`images/polyglot-example.png`](images/polyglot-example.png) — PNG with a ZIP appended past the IEND marker

## Browser extensions, npm & archives

- [`browser-extensions/suspicious-chrome.crx`](browser-extensions/suspicious-chrome.crx) — `nativeMessaging`, `<all_urls>`, `unsafe-eval` CSP, non-store update URL
- [`browser-extensions/ublock-example.xpi`](browser-extensions/ublock-example.xpi) — real-world uBlock Origin XPI
- [`npm/npm-example.tgz`](npm/npm-example.tgz) — the real js-cookie package (benign)
- [`npm/malicious-postinstall.tgz`](npm/malicious-postinstall.tgz) — inert typosquat whose install hooks pipe curl to sh, harvest secrets and wallets, and beacon to a webhook
- [`archives/recursive-example.zip`](archives/recursive-example.zip) — nested-archive ZIP (drill-down depth)
- [`archives/encrypted-example.zip`](archives/encrypted-example.zip) — ZipCrypto-encrypted entries
- [`archives/concatenated.zip`](archives/concatenated.zip) — two ZIP archives one after another: 7-Zip shows the first (a macro document), most other readers the last (a text file); Loupe analyses both (built by `scripts/misc/generate_damaged_examples.js`)
- [`archives/log-named-payloads.zip`](archives/log-named-payloads.zip) — payloads under log and table names: a DDE formula CSV, a shell dropper named `.log`, an HTML page named `.csv`; each member is rated by what it holds (inert)
- [`archives/example.iso`](archives/example.iso) — ISO 9660 with clickable filesystem drill-down
- [`archives/mszip-blocks.cab`](archives/mszip-blocks.cab) — a cabinet whose MSZIP folder has three data blocks, each continuing from the output before it; both text files inside are read (built by `scripts/misc/generate_cab_examples.js`)
- [`archives/rar5-stored.rar`](archives/rar5-stored.rar) — a RAR5 archive with one stored (uncompressed) text file, which the contents scan reads; libarchive's test archive `test_read_format_rar5_stored.rar` (BSD-2-Clause, notice below)

## Third-party files

[`archives/rar5-stored.rar`](archives/rar5-stored.rar) is `libarchive/test/test_read_format_rar5_stored.rar` from [libarchive](https://github.com/libarchive/libarchive) (commit `d8f47bcb67378c00ec2000e5f2fd092dcd52351d`, uudecoded), unchanged. libarchive is Copyright by Tim Kientzle and its contributors; its RAR5 support and test archives are Copyright (c) 2018 Grzegorz Antoniak. It is distributed under these terms:

```text
Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:
1. Redistributions of source code must retain the above copyright
   notice, this list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE AUTHOR(S) ``AS IS'' AND ANY EXPRESS OR
IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
IN NO EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT, INDIRECT,
INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```
