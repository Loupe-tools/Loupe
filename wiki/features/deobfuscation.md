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
- The card counts the indicators that only appear after stitching, and the STIX and MISP exports label them, except a URL whose domain or address was not listed before, and that domain or address.
- **🔍 Decode selection** appears when you select text. It decodes just the selection, and tries harder: multi-byte XOR included.
- Each layer is also scanned with [YARA rules](cross-cutting-analysis.md#yara-rules).

## Script deobfuscation

Loupe works out the strings a script builds without running the script. The points below are about VBScript, VBA and JScript. [PowerShell](#powershell) and [cmd.exe](#cmdexe) have sections of their own; **What stays** holds for them too.

- **Which scripts.** `.vbs`, `.vbe`, `.wsf`, `.hta`, `.js` and `.jse` files, and the macros of Office and OpenDocument files. TypeScript is named, not evaluated.
- **What it resolves.** Character codes, joined, reversed, replaced and sliced strings, values kept in variables and constants, Base64 through MSXML, and the string tables of javascript-obfuscator.
- **What you get.** The script with every string it resolved written out, those from its own decoder functions included, and each `Execute` or `eval` replaced by the code it would run. That code is the next decoded layer, read the same way.
- **What stays.** A value that cannot be known without running the script (an environment variable, a file's content, a COM object's answer) is left as written.
- **Reading itself.** A JScript file that reads its own text (`WScript.ScriptFullName`), such as code hidden in its comment lines, gets its own text back when the file is plain ASCII.
- **A command built in part.** A command line whose end is not known (`"powershell -c …" + WScript.ScriptFullName`) is read up to the unknown part, shown as `⟨unresolved⟩`. Nothing is computed from that part or read after it, and an indicator it cuts short is dropped.
- **Numbers an engine rounds its own way.** A value built on `Math.sin`, `cos`, `atan2` or `log` is resolved only where every engine gives the same result, such as a loop counter `Math.round(sin² + cos² − 1)`.
- **When it is reported.** Only when this reveals something the text does not show: an indicator, a shell, a COM object such as `WScript.Shell`.
- **Macros.** A finding from a document's macros says so: its card reads `in the macros`.
- **When it stops.** The work is [limited](../security/script-evaluator-limits.md). If it stops early on a script that looks like a dropper, with nothing to show, a note says that part was not read.

### What a script does

For JScript run by Windows Script Host, Loupe also follows what the script does with the objects it creates.

| You get | What it says |
|---|---|
| **Behaviour** | Each call that reaches outside the script: a request, a command run, a file written or read, a registry value, with its arguments resolved |
| **Next stage** | What the script would need from outside to go on, such as a request's answer, a file or an environment variable, and where that value goes |
| **Download and run** | The script's own calls that take a request's answer to what runs it, and what each was handed, as written |
| **Evaluation** | How far the evaluation went: a stop, statements it could not read, calls it could not follow, what its caps left out |

**Download and run** has one form per way, rated by that form alone:

| Form | Rating |
|---|---|
| "the answer to `GET …` is [decoded by this script and] run as code (eval)" | high |
| "… is run as a command (WScript.Shell.Run)" | high |
| "… is saved to `P`; the script then starts `P` (WScript.Shell.Run)" | high when `P` as written ends in an extension Windows runs and the verb, if one is given, is `open` or `runas`; else medium |
| "… is saved to `P`; the script then starts `cmd` with a command line that contains that path: `…`" | medium |
| "the script starts `mshta` with a command line that holds the answer to `GET …`: `…`" | medium |
| "a value this script computes from the answer …", through a function Loupe cannot follow | medium |

- A part of an argument Loupe cannot know is written `…`, or by what it stands for: `%TEMP%`, `[one of: …]` for an address picked from a list.
- **Download and run** is said only where Loupe followed the answer from the request to what runs it. A script that fetches and only shows or compares the answer gets no such finding.
- **It reports what the evaluation followed.** Checks on the way are not judged, and every call is taken to succeed; the finding says so once.
- **What only depends on the answer is not the answer:** its length, a test on it, a number computed from it, or a choice among fixed commands.
- **A number stays a number** written as text, kept in an array, or returned by the script's own callback. Text made from codes (`String.fromCharCode`) is the answer, decoded.
- **What another program does is its own.** The finding shows the command line the script hands over, such as `cmd /c start …` or `mshta …`; it never reads cmd.exe's or a launcher's rules.
- **A file is the path text the script wrote.** A save and a start are linked when they name the same text, compared without case and with `/` as `\`. Two different texts are two files.
- **Files follow the script's own calls:** a file deleted, moved, renamed or written again through the file-system or stream objects is no longer the answer, and one written in a branch may be there.
- **What other programs do to a file is not judged**, nor what a call Loupe does not follow does (WMI, an archive unpacked).
- **Two passes.** The decoded layers, the rewritten script and their findings come from a first pass that knows nothing of these objects. What the script does comes from a second pass, which can add a layer and never removes one.
- **The rewritten script shows what the first pass knows.** A path built by `BuildPath`, or a line read back from a file, stays as written there; **Behaviour** and the findings have it.
- **A layer only the second pass found is shown, not evaluated further.** Its finding has what its text says; a command line in it is not read by the cmd.exe and PowerShell evaluators.
- **The second pass has an allowance of its own**, one per file ([limits](../security/script-evaluator-limits.md#what-a-script-reaches)): it takes nothing from what is evaluated after the script. Once it is spent, **Evaluation** says the pass did not run or ended early.
- **Nothing the second pass holds ends it.** A request not seen sent, a stream not seen open, a value of `null` or `WScript.Quit` never stop it, and a flow behind such a point is still said.
- **A function handed to a call Loupe does not follow is not run:** a flow it would undo is still said.
- **Past the cap of files kept**, a saved file still keeps which answers it holds, and is said as "a file that is not listed".
- A call in a function nothing calls is listed but never counted as run. Windows Script Host never calls `onload`, nor an asynchronous request's handler unless the script waits.
- **A handler the host calls is followed**, but what it writes is not kept, save the files it saves.
- Loupe never sends the request. Whoever does is seen by the server, which may answer with a decoy.
- The objects followed: `MSXML2.XMLHTTP`, `WinHttp.WinHttpRequest`, `ADODB.Stream`, `WScript.Shell`, `Scripting.FileSystemObject`, `Shell.Application`, WMI's `Win32_Process` and `GetObject("script:…")`, under any version of their names.

### PowerShell

- **Which scripts.** `.ps1` and `.psm1` files, PowerShell found in a decoded layer, and the PowerShell that a batch file, a macro or another script starts.
- **Strings.** The format operator (`"{1}{0}" -f 'EX','I'`), `-join`, `-split` and `-replace`, reversed strings, character codes in any base, XOR with a key, values kept in variables.
- **Names.** Ticks and random case in a command's name, names built at run time (`&('i'+'ex')`), and letters picked out of standard variables such as `$PSHome` or `$env:ComSpec`.
- **Encoded stages.** Base64, deflate and gzip streams, and AES or SecureString data whose key is in the script.
- **What you get.** The script with every string it resolved written out, and command and member names as plain names.
- **Layers.** The code that `Invoke-Expression`, `[scriptblock]::Create` or `powershell -EncodedCommand` would run is the next decoded layer, read the same way, as deep as it goes. Each `Invoke-Expression` is replaced by that code.
- **When it is reported.** When this reveals an indicator, a shell or a download cradle that the text does not show. At `info` when a script only builds its command names to hide them.
- **What is not reported.** Module code that formats ordinary strings and runs them.

These are the techniques that tools such as Invoke-Obfuscation combine.

### cmd.exe

- **Which scripts.** Batch files, and command lines that start cmd.exe or PowerShell inside other text: a shortcut's arguments, a string a macro builds, a line of a log.
- **Notes holding a command.** Text that is not a batch file and starts a command with `for %p in (…)` is read as command lines, so the loop's variable keeps its value. One `for %%p` loop makes it a batch file, and a `for` in a comment counts for nothing.
- **Variables.** `%VAR%`, its substring and replace forms, chains of `set`, delayed expansion (`!VAR!`), and `call` for a second expansion.
- **Standard variables.** Letters cut out of variables every Windows has, such as `%COMSPEC%` and `%PUBLIC%`.
- **Noise and loops.** Carets and empty quotes inside words, `for` loops that build a command one character at a time, and a command echoed into another `cmd`.
- **What you get.** The commands that would run, with their variables expanded.
- **PowerShell inside.** A command that starts PowerShell is read as PowerShell: its code is shown in place and as a decoded layer.
- **When it is reported.** As for PowerShell.
- **When it stops.** The same limits apply, but a stop with nothing to show leaves no note.

These are the techniques that tools such as Invoke-DOSfuscation build on.
