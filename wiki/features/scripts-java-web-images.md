# Scripts, Java, web & images

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

What Loupe checks in a script, a Java archive, Python bytecode, an SVG, a web page or an image, and how it rates what it finds. What every file gets (YARA rules, decoding, indicators, one verdict) is on [Cross-cutting](cross-cutting-analysis.md).

A rating is the lowest the verdict can be once the thing is found. A YARA rule, a decoded layer or a file inside can raise it further.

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
| AutoIt | Downloads that are run, Run-key persistence, in a [script taken out of a compiled program](dotnet-python-autoit-go.md#compiled-autoit-scripts) | `medium` or `high` |

- An obfuscated script is also decoded, and each decoded layer is scanned too: see [Deobfuscation](deobfuscation.md).

## Java archives and class files

JAR, WAR and EAR archives and single `.class` files have a page of their own: [Java archives and class files](java.md).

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
| Base64 that decodes to a program or a shortcut | `critical` |
| Base64 that decodes to an archive, a PDF or an Office document | `high` |
| An image data URI that is really another format | `critical` |
| A non-image `data:` link | `high` |
| A web link | `medium` |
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
| A large PNG text chunk | `medium` |
| A large PNG text chunk that holds an editor's XMP or a raw EXIF, IPTC or ICC profile | Listed as metadata |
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
