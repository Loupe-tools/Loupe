# Script evaluator limits

[Loupe wiki](../README.md) › [SECURITY.md](../../SECURITY.md)

Parser Limits, in 7 pages: [Parser limits](parser-limits.md) · [Contents scan, report and tools](scan-and-tool-limits.md) · [Archive and codec limits](archive-and-codec-limits.md) · [Installer limits](installer-limits.md) · [Limits on what is read from programs](program-reader-limits.md) · [Readers on the page's thread](page-thread-reader-limits.md) · **Script evaluator limits**

Loupe works out what an obfuscated script builds by evaluating its expressions in an interpreter of its own. It never runs the script. This covers VBScript, VBA, JavaScript, PowerShell and batch files.

A small script can ask for an enormous string or endless work, so every evaluation is bounded:

```mermaid
flowchart TD
  A["Script text<br/>up to 1 MiB of code"] --> B["Evaluator<br/>5,000,000 steps, 2 s, 80 MiB"]
  B --> C["Code the script would run<br/>read as the next layer, 8 deep"]
  C --> B
  B --> D["Script rewritten with what was resolved<br/>512 KiB kept"]
```

What the evaluators resolve: [Deobfuscation](../features/deobfuscation.md#script-deobfuscation). The rules for changing them: [Script evaluators](../dev/script-evaluators.md).

Constants are in `PARSER_LIMITS` (`src/constants.js`) unless a file is named. Those files are in `src/decoders/`: one evaluator a language (`vbs-obfuscation.js`, `jscript-obfuscation.js`, `ps-obfuscation.js`, `cmd-eval.js`) and their shared budget (`script-eval.js`).

## What the evaluator can and cannot do

**It can:**

- Read the script's text into statements and expressions, and compute their values.
- Apply a fixed set of string and number functions and, for PowerShell, of .NET types and cmdlets.
- Call the script's own functions on the values the script builds.
- Read the code that `Execute`, `eval`, `Invoke-Expression`, a script block, `powershell -EncodedCommand` or `cmd /c` would run: the next [decoded layer](../features/glossary.md), evaluated the same way.
- Expand the variables in the commands a batch file would run.
- Stand in for a few objects that only convert data, in memory: Base64 through MSXML, an `ADODB.Stream`, and PowerShell's memory, deflate, gzip and AES streams.
- Use the value every Windows installation gives a variable, such as `%ComSpec%` or `$ShellId`; nothing is read from the computer Loupe runs on.

**It cannot:**

- Call the browser's `eval` or `Function`: the evaluators never use them, and Loupe's [Content-Security-Policy](content-security-policy.md) refuses them.
- Touch anything the script names: real COM objects, files, the network, the registry, processes. The evaluators cannot reach them.
- Carry out what the script asks for. A download, a file write, `WScript.Shell.Run` or `Start-Process` stays as written, its arguments resolved; what it would return is unknown.
- Fetch anything. A request's answer is a need: Loupe says what to fetch and where the answer goes.
- Guess. A value it cannot know is left as written.

## The budgets

There is one budget per file, shared by its four evaluators and all their layers.

| Constant | Value | What it stops |
|---|---|---|
| `SCRIPT_EVAL_MAX_SOURCE` | 1 MiB | A script with more code is not evaluated |
| `SCRIPT_EVAL_MAX_TEXT` | 4 MiB | Nor is a longer script, strings and comments included |
| `SCRIPT_EVAL_STEPS` | 5,000,000 | Endless work: a loop that never ends, a script that runs itself |
| `SCRIPT_EVAL_MS` | 2 s | Work that takes long, whatever its step count |
| `SCRIPT_EVAL_MAX_MEMORY` | 80 MiB | What the evaluation keeps in memory, an estimate: the parsed script and what its variables hold |
| `SCRIPT_EVAL_MAX_STRING` | 1 MiB | One enormous string: `String(100000000, "A")`, a loop that doubles |
| `SCRIPT_EVAL_MAX_LAYERS` | 8 | Code that unpacks more code without end: layers past the eighth are not read |
| `SCRIPT_EVAL_MAX_OUTPUT` | 512 KiB | Text kept of the rewritten script and of each layer; the rest is marked `[truncated]` |
| `SCRIPT_EVAL_REGEX_COST` | 40,000,000 | A regular expression that would be slow on its text |

- Sizes of text count characters.
- **Code** is a script's characters outside string literals and comments, a run of white space counted as one: a dropper padded with comments is still evaluated. All of a batch file's text counts.
- **A step** is one expression, statement, loop pass or token read; work on a string or an array is one step per 64 characters or slots.
- **Time** is checked every 1,024 steps and after any call that may take long: an evaluation ends within about 0.15 s of its 2 s.

## What happens at a limit

- **Out of steps, time or memory:** the evaluation stops where it is and keeps what it resolved.
- **A string too long, a pattern too costly, nesting too deep:** that value is unknown, and the evaluation goes on.

What you are told:

- **On the finding.** Its card under the sidebar's **Deobfuscation** says `Evaluation stopped early` and why, and shows what was resolved before the stop.
- **A loop or branch left out.** The card says `A loop was cut short` or `Branches nested too deep were not followed`.
- **When there is no finding.** A script that looks like a dropper and was stopped, had a loop or branch left out, or was skipped for its size gets an **Analysis incomplete** row at `info`. The verdict does not change.
- **Quiet cases.** An ordinary library that is stopped or skipped gets no row, nor does a batch file with nothing to show.
- **Too long.** A VBScript or PowerShell script over `SCRIPT_EVAL_MAX_TEXT` is skipped without a row, whatever it looks like.

A script looks like a dropper when it shows what libraries do not: Windows Script Host objects, obfuscator.io names, PowerShell that runs or decodes strings, VBScript's `Execute`.

## Large scripts

The first three are in `script-eval.js`.

| Constant | Value | What it bounds |
|---|---|---|
| `LARGE` | 64 KiB of code | A script with more code gets a quarter of the steps and time left |
| `VISIT_STEPS` | 1,000,000 steps | Functions the script never calls: each is run once, with unknown arguments |
| `REWRITE_STEPS`, `REWRITE_MS` | 2,000,000 steps, 0.4 s | Writing the script back: a budget of its own, so a script that spent the file's still comes out |
| `REWRITE_OUT` (VBScript, JavaScript, PowerShell) | 1 MiB | Resolved strings written into the rewritten script |

- A JavaScript or PowerShell script over `LARGE` is evaluated only with a dropper's shapes, such as `eval`, `ActiveXObject`, `iex` or `FromBase64String`.
- A batch file over `LARGE` is evaluated only with signs of obfuscation, such as a substring of a variable (`%VAR:~1,2%`).
- Loupe's own parser decides which text is JavaScript; that reading counts against the budget.

## What a script reaches

What the second evaluation of a JScript run may spend and record; every record is a step. Most are in `script-eval.js` (`World`).

| Constant | Value | What it bounds |
|---|---|---|
| `MODEL_STEPS` | 5,000,000 | Steps of a file's second evaluations, all together: their own allowance |
| `MODEL_MS` | 1 s | Their time, all together |
| `EFFECTS_MAX` | 64 of each kind | Calls listed of one kind; the rest are counted |
| `NEEDS_MAX` | 64 of each kind | Needs listed of one kind; the rest stand as "an answer that is not listed" |
| `REFS_MAX` | 1,024 a kind | Random names and file paths followed by identity |
| `FILES_MAX` | 256, and 256 more | Files of the script's own text, and files that hold a value from outside |
| `LOST_MAX` | 4,096 | Paths kept past `FILES_MAX`, each with its answers (4 at most, `LOST_IDS`) |
| `FILE_TEXT` | 4 MiB | What the files a script writes hold, in all, charged to its memory |
| `ARG_CHARS` | 2,048 | Characters of one argument shown, cut with `…` |
| `TEXT_ROOM` | 128 Ki characters a kind | Texts of one kind of call or need; past it each is cut to 64 |
| `ORIGINS_MAX` | 8 | Sources an unknown value is followed back to, requests' answers first |
| `STATEMENTS_MAX` | 4 | **Download and run** findings from one run; the rest are counted |
| `LINE_CHARS` | 160 | Characters of a command line shown in a finding, control characters escaped |
| `PROBE_STEPS` | 20,000 | Steps of a callback run to see what it gives |

- **It spends nothing of the file's budget**, nor of `FINDER_BUDGET_MS`: what is evaluated after it, such as a command line the script starts, has what it would have had.
- **Its memory** is what the file's 80 MiB has left.
- A script on a quarter of the budget gets a quarter of what is left of it. With none left, a second evaluation does not run, and **Evaluation** says so.
- **A file's worst case** is its 2 s, this 1 s and the rewrite's 0.4 s.
- A cap never silences a flow it followed: past one, the request or file still stands for what it is, **Evaluation** gives the counts, and a note says so.
- A file read back is the script's own text only for the analysed file, in plain ASCII.

## Loops

Both are in the JavaScript and PowerShell evaluators.

| Constant | Value | What it stops |
|---|---|---|
| `LOOP_RESERVE` | 500,000 steps, or a quarter of those left if less | One loop spending the whole budget: the reserve is kept for the rest of the script |
| `LOOP_PASSES` | 16 | A loop on unknown values that never settles |

- A loop that needs more than its share is cut short, and the script goes on after it.
- Everything the cut loop wrote becomes unknown.
- If Loupe cannot tell what a cut loop wrote, the evaluation stops there.

## Regular expressions

A script can build a pattern that takes minutes to match, so Loupe reads each pattern first.

- **Refused:** a quantified group, a back-reference, look-around, a Unicode property escape, and a `{…}` count two engines could read differently.
- **Costed:** for any other pattern, Loupe works out the worst case on the given text, and runs it only under `SCRIPT_EVAL_REGEX_COST`, about 0.15 s of matching.
- **Counted:** a JavaScript pattern with several unbounded quantifiers has no such worst case. Loupe counts the ways it could match the text, and runs it under 1,000,000.
- **PowerShell:** a .NET pattern is translated to JavaScript only where both engines read it alike. A `-like` pattern is matched without one, in at most 67,108,864 character steps.

The result of a pattern that is not run is unknown.

## Nesting

`MAX_DEPTH` and `MAX_CALL_DEPTH` are in the VBScript, JavaScript and PowerShell evaluators.

| Constant | Value | What it stops |
|---|---|---|
| `MAX_NEST` (`script-eval.js`) | 500 | Nested expressions, calls and statements that would exhaust the stack |
| `MAX_DEPTH` | 200 | Parentheses and calls nested in the script's text |
| `MAX_CALL_DEPTH` | 48 in VBScript, 64 in JavaScript and PowerShell | Recursion in the script's own functions |
| Branches on unknown conditions | 4 deep; 12 in JavaScript for a branch that does more than set variables | Branches inside branches, each outcome tried |

- What is nested deeper is not followed: it is unknown.
- If the stack runs out anyway, only the call it ran out in is unknown.

## PowerShell

| Limit | Value | What it stops |
|---|---|---|
| `MAX_ARRAY` (`ps-obfuscation.js`) | 1,048,576 items | A huge range, array, split or pipeline |
| Byte array | 4 MiB | A huge buffer |
| Output of a deflate, gzip or AES stream | 4 MiB | A decompression bomb the script builds |

Sizes are checked before anything is built (`*`, `PadLeft`, `[string]::new`, `New-Object byte[]`).

## cmd.exe

The named constants are in `cmd-eval.js`.

| Limit | Value |
|---|---|
| Size of one variable | 1 MiB (`SCRIPT_EVAL_MAX_STRING`) |
| Variables in a file | 4,096 |
| Nested blocks | 64 |
| Nested `call` (`MAX_CALL`) | 32 |
| Nested `setlocal` (`MAX_SETLOCAL`) | 32 |
| Commands in one logical line (`MAX_LINES`) | 65,536 |
| Jumps to one label | 1,024 |
| Layers: each `cmd /c`, and each command piped into `cmd` | 8 (`SCRIPT_EVAL_MAX_LAYERS`) |

PowerShell a command line starts is evaluated by the PowerShell evaluator, on the file's budget.
