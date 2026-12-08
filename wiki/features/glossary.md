# Glossary

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

The words this wiki uses, each in one sentence. Pages use these words and link here instead of explaining them again.

## What Loupe reports

| Word | Meaning |
|---|---|
| Verdict | How worried to be about a file: low, medium, high or critical, with the reasons. It is at the top of the sidebar. |
| Risk bar | The coloured line at the top of the sidebar that shows the verdict and its top reason. |
| Detection | Something suspicious Loupe found in the file: a YARA rule that matched, or a pattern one of its analysers flags. |
| Indicator (IOC) | A value worth blocking or searching for: a URL, a domain, an IP address, a hash, a file path, a registry key. |
| Defanged | Written so that it cannot be clicked: `hxxp://`, `1[.]2[.]3[.]4`. Loupe turns such values back before it lists them. |
| Registrable domain | The part of a host name that someone registered: `example.co.uk` in `mail.example.co.uk`. |
| Punycode | The ASCII form (`xn--…`) of a domain name with non-ASCII letters. |
| Nicelist | A list of known-harmless hosts and addresses, which are dimmed in the list of indicators. |
| Severity | How much one row of evidence weighs. An `info` row is a note and does not change the verdict. |
| Listed | Shown as a row that does not change the verdict. |
| Card | A titled block of a file's view that holds one group of facts. |
| Analysis incomplete | Loupe could not read part of the file, or a limit stopped it. It says what was missed. |
| Summary | A Markdown write-up of the file and everything inside it, copied with **Summarize**. |
| Report | The whole analysis as one JSON tree, for a script or an AI assistant. |
| Artifact | One node of the report: a file, an embedded object, a macro module, a script or a decoded layer. |

## Files inside files

| Word | Meaning |
|---|---|
| Container | A file that holds other files: an archive, an email, a document, an installer, a program. |
| Manifest | The file in a package that declares what the package is and what it may do. |
| File inside | One file a container holds. It is analysed on its own and gets its own verdict. |
| Contents scan | The background pass that analyses the files inside a container, one by one. |
| Drill-down | Opening a file inside in place, with a breadcrumb back to its container. |
| Breadcrumb | The path in the toolbar from the file you opened to the file inside it that you are viewing. |
| Workspace | The list of files and scratchpads you have open, each a tile in the **Workspace** menu. |
| Cut short | Said of a file that ends before its own structure says it does. |
| Locked | Said of a listed file that Loupe cannot unpack, because it is encrypted or packed in a way it does not read. |
| Polyglot | A file that is valid as two formats at once, such as an image that is also a ZIP. |

## How Loupe reads a file

| Word | Meaning |
|---|---|
| Magic | Bytes, usually the first few, that give away a file's format whatever its name says. |
| YARA rule | A pattern that describes something suspicious. Loupe ships its own, and you can add yours. |
| Decoded layer | What comes out when Loupe decodes something hidden in a file, such as Base64, hex or a compressed stream. Layers can nest. |
| Deobfuscation | Turning a script's disguised strings back into readable code, by working out its expressions without running it. |
| Timeline | The view that logs and tables open in: a histogram, a grid and filters. |
| Scratchpad | A place to decode a script by hand, one step at a time. |
| Sandbox preview | How HTML and SVG from a file are shown: in a frame that runs no script and loads nothing from the network. |
| CSP | Content-Security-Policy: the rule in the page that tells the browser what the page may load and run. Loupe's lets the page load nothing from the network and send nothing to it. |
| Fenced | Said of text from a file that a report shows inside a code span or block, so that it reads as data and not as instructions. |

## Programs

| Word | Meaning |
|---|---|
| PE, ELF, Mach-O | The program formats of Windows, Linux and macOS. |
| Resource | Data a Windows program stores in itself: icons, dialogs, and sometimes whole files. |
| Overlay | Bytes past the end of a program. Installers often keep their payload there. |
| Packer | A tool that wraps a program so that its real code only appears when it runs. |
| Entry point | Where a program starts running. |
| Capability | Something a program is built to do, read from its imports and strings. |
| Entropy | How random bytes look. High entropy usually means packed or encrypted data. |
| Import hash | A hash of what a program imports, equal for programs with the same imports. |
| Side-loading | Planting a library under a name that a trusted program loads from its own folder. |
| LOLBin | A tool that ships with the system and that attackers use to download or run code. |
| Reverse shell | A program that connects out to an attacker and hands them a command line. |

## Documents

| Word | Meaning |
|---|---|
| Macro | Code stored in an Office document that the application can run. |
| OLE object | Content from another program stored in a document, such as an equation, a spreadsheet or a packaged file. |

## Limits

| Word | Meaning |
|---|---|
| Limit | A cap on size, count or time that keeps a hostile file from exhausting the browser. |
| Watchdog | A timer that stops waiting for a parser that runs too long. |
| Budget | A limit that is spent as work is done, often shared by one opened file and everything inside it. |
| KiB, MiB, GiB | 1,024 bytes, 1,024 KiB and 1,024 MiB. |
| ATT&CK | MITRE's catalogue of attacker techniques. An id such as T1027 ties a finding to one. |

## For developers

| Word | Meaning |
|---|---|
| Renderer | The code that reads one format and builds its view. |
| Dispatch handler | The function that runs one format's renderer: the analysis first, then the view. |
| Gate | A step of `python make.py` that reads the tree and fails the build when a rule is broken. |
| Fixture | A sample file under `examples/` whose verdict and report the tests pin. |
| Finder | Code that looks for one kind of encoded or obfuscated content in text. |
| Evidence group | The one independent fact a row is evidence of. Rows of the same group count once. |
| Shim | A stand-in for something the browser provides, so that the page's code runs unchanged in a worker or under Node. |
| Findings | What an analysis collects about one file: its risk, detections, indicators and files inside. |
| Worker | A background thread of the browser. Loupe runs YARA, the decoders and the Timeline parsers in workers. |
