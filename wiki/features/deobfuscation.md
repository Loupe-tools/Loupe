# Deobfuscation

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

How Loupe uncovers what a file hides. It decodes encoded and compressed content layer by layer, and works out the strings a script builds without running it. What it finds counts towards the file's [verdict](cross-cutting-analysis.md#how-a-verdict-comes-about).

## Encoded content

Loupe decodes what a file hides, then decodes the result again. Each step is a [decoded layer](glossary.md).

| Kind | What is decoded |
|---|---|
| Encodings | Base64 in either alphabet, hex, Base32, byte arrays, reversed Base64 |
| Compression | gzip, zlib, deflate, also a stream inside a stream |
| XOR | A single-byte key |
| Script obfuscation | PowerShell, JavaScript, Bash, Python and PHP: string joins, char-code chains, split quotes, wildcard cmdlets, packer wrappers, layers of `eval` |
| Microsoft Script Encoder | `.vbe`, `.jse` and `VBScript.Encode` / `JScript.Encode` blocks |
| Smart-contract answers | The string an `eth_call` returns, where some loaders keep their next stage |

- Base64, hex or Base32 wrapped over many lines (in an email, a PEM block, a here-string) decodes like one block.
- A run that decodes to a program, an archive, a document or a compressed stream is reported whatever surrounds it.
- A gzip or zlib stream that is cut short gives what it holds up to the cut, and says so.

What you see, in the sidebar's **Deobfuscation** section:

- **A card for each finding**: its chain of layers, its size before and after, the indicators found in it. **▶ Load for analysis** opens a layer as a file of its own.
- **🧩 Deobfuscated Script**, when a dropper splits one payload over several encodings: the decoded pieces stitched back into one script. **▶ Analyse Deobfuscated Script** opens it.
- A very large stitched script is cut short, and its card says so.
- Indicators that only appear after stitching are marked in the sidebar and in the STIX and MISP exports.
- **🔍 Decode selection** appears when you select text. It decodes just the selection, and tries harder: multi-byte XOR included.
- Each layer is also scanned with [YARA rules](cross-cutting-analysis.md#yara-rules).

## Script deobfuscation

Loupe works out the strings a script builds without running the script. This section is about VBScript, VBA and JScript; PowerShell and cmd.exe are on [IOC extraction](ioc-extraction.md).

- **Which scripts.** `.vbs`, `.vbe`, `.wsf`, `.hta`, `.js` and `.jse` files, and the macros of Office and OpenDocument files. TypeScript is named, not evaluated.
- **What it resolves.** Character codes, joined, reversed, replaced and sliced strings, values kept in variables and constants, Base64 through MSXML, and the string tables of javascript-obfuscator.
- **What you get.** The script with every string it resolved written out, those from its own decoder functions included, and each `Execute` or `eval` replaced by the code it would run. That code is the next decoded layer, read the same way.
- **What stays.** A value that cannot be known without running the script (an environment variable, a file's content, a COM object's answer) is left as written.
- **When it is reported.** Only when this reveals something the text does not show: an indicator, a shell, a COM object such as `WScript.Shell`.
- **Macros.** A finding from a document's macros says so: its card reads `in the macros`.
- **When it stops.** The work is [limited](../security/script-evaluator-limits.md). If it stops early on a script that looks like a dropper, with nothing to show, a note says that part was not read.
