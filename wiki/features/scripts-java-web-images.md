# Scripts, Java, web & images

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

What Loupe checks in a script, a Java archive, Python bytecode, an SVG, a web page or an image, and how it rates what it finds. What every file gets (YARA rules, decoding, indicators, one verdict) is on [Cross-cutting](cross-cutting-analysis.md).

## Scripts

A script opens as syntax-highlighted source: `.vbs`, `.ps1`, `.bat`, `.cmd`, `.js`, `.sh`, `.py`, `.pl`, `.php`, `.rb`, `.lua` and similar. Its detections come from the [YARA rules](cross-cutting-analysis.md#yara-rules), each at its rule's severity.

| Language | What the rules look for | Rated |
|---|---|---|
| PowerShell | Download cradles, encoded commands, code loaded in memory, AMSI bypass, credential theft, hidden windows, disguised cmdlet names | `low` to `critical` |
| Batch and cmd | Downloads through `certutil` or `bitsadmin`, Run-key persistence, caret and variable tricks | `medium` to `critical` |
| VBScript | Download and run, scheduled tasks, Run-key persistence, strings built with `Chr` | `high` or `critical` |
| JavaScript and JScript | Windows Script Host droppers, WMI execution, clipboard lures, stacked obfuscation, aaencode and jjencode | `medium` to `critical` |
| Bash | Reverse shells, a download piped to a shell, persistence through cron, `.bashrc`, sudoers or SSH keys | `medium` to `critical` |
| Python | Reverse shells, shellcode loaders, `exec` of a decoded payload | `medium` to `critical` |
| PHP | Web shells: `eval` of request data, decoder chains, `preg_replace /e`, stream-wrapper includes | `high` or `critical` |
| Perl, Ruby, Lua | Reverse-shell one-liners | `high` or `critical` |
| AutoIt | Downloads that are run, Run-key persistence, in a script taken out of a compiled program | `medium` or `high` |

- An obfuscated script is also decoded, and each decoded layer is scanned too: see [Deobfuscation](deobfuscation.md).

## Java archives and class files

Loupe opens JAR, WAR and EAR archives and single `.class` files. It reads every class for what its code does: the methods it calls, its strings, and the strings it builds or decodes from Base64.

What you see:

- **📄 MANIFEST.MF** and **⚠️ Security Findings** at the top.
- Tabs for **☕ Classes**, **📦 Dependencies**, **🔤 Strings** and **🗂 Resources**.
- The web addresses and public IP addresses in the code, as indicators.

Loupe rates what malware needs and ordinary software does not have in one place:

| What the code does | Rated |
|---|---|
| Wires a socket to a program it runs (a reverse or bind shell) | `critical` with a shell named, `high` without |
| Runs a command that downloads and runs code | `critical` |
| Downloads a file and runs or opens it, or downloads code and loads it | `high` |
| Loads classes from a remote URL, or from bytes it decrypts or decodes | `high` |
| Gives a script engine code that runs programs, or code it downloads | `high` |
| Runs shellcode through native calls | `high` |
| Takes named commands from a server and runs programs or captures the screen (a remote-access trojan) | `high` |
| Runs programs after decoding its strings from ciphertext | `high` |
| Runs a system tool that attackers abuse (a LOLBin), sets up persistence, or runs a cryptocurrency miner | `high` |
| Reads credential stores (browser, Discord, wallet, Minecraft session) and can send them out | `high` |
| Captures the screen, keys, camera or microphone and sends it out | `high` |
| Encrypts files while walking folders | `critical` with a ransom note, `high` without |
| Carries a JNDI injection string (Log4Shell) | `critical` if it also sends requests, `high` if not |
| Serves JNDI exploits, builds a deserialization gadget chain, or loads an agent into another JVM | `high` |
| Is obfuscated: names Java source cannot have, an obfuscator's marker, encrypted strings | `high` if it also runs programs, connects out or loads code, else `medium` |

- **A checked download is rated lower.** `medium` if the code checks a digest or signature of what it fetched, or fetches from a package repository. Listed if both.
- **Split over classes.** A construct counts when its pieces are in one class and its nested classes, or in classes that call each other.
- **One level lower when split.** That holds for downloads, class loading and capture, unless the code names an executable's URL, a public address, or builds a URL piece by piece.
- **APIs alone are not rated.** Process execution, sockets, reflection, native libraries, ciphers, script engines and deserialization are what every large library uses. They are listed under **Uses**.
- **Read as the JVM reads it.** Entries flagged encrypted but stored in the clear, and classes stored under a folder name, are read and reported as obfuscation.
- **No manifest needed.** A ZIP of class files is a Java archive.
- **Files inside.** Native libraries, scripts and nested JARs are [analysed on their own](cross-cutting-analysis.md#files-inside-files), by their bytes.
- **YARA.** The `Java_*` rules see one class at a time, so a rule matches only when its pieces are in one class.
- **Limits.** Reading is [limited](../security/program-reader-limits.md), and the classes a launcher starts are read first. Classes not read make the archive **Analysis incomplete** at `medium`, not clean.

## Python bytecode

A `.pyc` opens by its content, whatever it is called. Loupe reads every code object of Python 2.3 to 3.15. Nothing is disassembled or decompiled.

| Section of the view | What it holds |
|---|---|
| **🐍 Python bytecode** | The Python version, the source file name, its timestamp or hash, imports, functions and classes |
| **🐍 Code objects** | An outline: each code object's names and its string, bytes and number constants |
| **🔤 Strings** | Every string, also searched for indicators and read by the decoders |
| **📦 Files inside** | Code hidden in a bytes constant, and large bytes constants |

- **Hidden code** (marshalled inside a bytes constant, also zlib-compressed) is listed, and analysed as a file inside with its own verdict.
- **Code that will not read** makes the file **Analysis incomplete** at `medium`. Stopping at a [limit](../security/program-reader-limits.md) is a note.
- The `.pyc` files of a packed Python program are read the same way: see [.NET, Python, AutoIt and Go programs](dotnet-python-autoit-go.md).

## SVG

An SVG opens in a [sandbox preview](glossary.md), with **🖼 Preview** and **📝 Source** buttons.

| What is found | Rated |
|---|---|
| A `<script>` loaded from a URL, or one that reaches the network, navigates, evaluates strings or reads cookies or storage | `critical` |
| A `<script>` that only draws the image | `medium` |
| An event handler such as `onload` or `onclick` | `high` |
| HTML in a `<foreignObject>` | `critical` with a password field or a script, `high` with a form, an iframe or an embedded object, else `medium` |
| A data URI that holds script or HTML | `critical` |
| Base64 that decodes to a program or a shortcut | `critical`; an archive, PDF or Office document is `high` |
| An image data URI that is really another format | `critical` |
| A `javascript:`, `vbscript:` or non-image `data:` link | `high`; a web link is `medium` |
| `<use>`, `<feImage>` or `<image>` that loads from outside | `medium` |
| `<animate>` or `<set>` that changes a link | `high` |
| An XML entity declaration or an external DTD (XXE) | `high` |
| JavaScript obfuscation: AES or XOR decoding, reversed strings, character-code arrays, `eval` of decoded text | `high`; two kinds or more are `critical` |

- Images embedded in the SVG are checked for [QR codes](#qr-codes).
- The YARA rules for SVG and for JavaScript run too.

## HTML

A web page opens in a [sandbox preview](glossary.md), with **🖼 Preview** and **📝 Source** buttons.

| What is found | Rated |
|---|---|
| A form with a password field that posts to a full web address or an IP address | `critical` |
| A form with a password field that posts anywhere else, such as its own page | `medium` |
| ClickFix or fake captcha: the page writes to the clipboard, and names a command-line tool or tells the reader to paste or verify | `critical`, ATT&CK T1204.001 |
| A clipboard write beside encoded content | `high` |
| An `<iframe>`, `<embed>` or `<object>` whose source is a non-image data URI (HTML smuggling) | `high` |
| A `javascript:`, `vbscript:` or non-image `data:` link | `high` |
| The page's ordinary web links | Listed |

- Script in the page is matched by the JavaScript rules under [Scripts](#scripts).
- A very large page is scanned up to a limit, and a note says so.

## Images

JPEG, PNG, GIF, BMP, WebP, ICO, TIFF and AVIF open as a preview with their size and first bytes.

| What is found | Rated |
|---|---|
| Data after the end of a JPEG, PNG, GIF or BMP | `medium` |
| A Windows program's header inside the image | `high` |
| A ZIP inside the image | `medium` |
| Base64, a program's magic or script text in an EXIF text field or a PNG text chunk | `high` |
| A large PNG text chunk | `medium`; an editor's XMP or a raw EXIF, IPTC or ICC profile is listed as metadata |
| A PNG text keyword outside the standard ones | Listed |
| GPS coordinates | `medium` |
| An embedded thumbnail that is not a JPEG | `medium` |
| A PNG or JPEG that is cut short, or a PNG chunk with a wrong checksum | **Analysis incomplete**, as a note |

- **Metadata.** Loupe reads EXIF, GPS, XMP, IPTC and ICC data: camera, lens, dates, software.
- **Indicators.** Serial numbers, artist and owner names and XMP document ids are listed as indicators.

### TIFF tags

- Loupe shows the first page and reads the tags most often used to hide data: ImageDescription, Make, Model, Software, DateTime, Artist, HostComputer, Copyright, XMP and IPTC.
- A web address inside a long tag is listed as an indicator.

## QR codes

Loupe decodes QR codes in images, on PDF pages, in images embedded in an SVG, in OneNote images and in the image attachments of an `.eml`.

| The code holds | What you get |
|---|---|
| A web address | The URL as an indicator, and a verdict of at least `medium` |
| A one-time-password setup | Listed by its account label |
| A Wi-Fi login | Listed by its network name |
| An email address, phone number, location, contact card, Bitcoin address or plain text | Listed |

- The [MCP server](mcp-server.md) decodes them in PNG and TIFF images, not in other image formats or on PDF and OneNote pages.
