# Script evaluators (VBScript / VBA, JScript, PowerShell, cmd.exe)

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

Four evaluators work out what an obfuscated script builds without running it. This page says where their code lives and which rules a change must keep.

What they resolve is on [Deobfuscation](../features/deobfuscation.md#script-deobfuscation). Every budget and its value is on [Script evaluator limits](../security/script-evaluator-limits.md).

## From script text to a finding

```mermaid
flowchart TD
    text["Script text: a file, a script block,<br/>a document's macros"] --> finder["Finder: is it this language,<br/>is it small enough?"]
    finder --> evaluator["Evaluator<br/>VbsEval, JsEval, PsEval, CmdEval"]
    budget["One budget per file<br/>ScriptEval.makeBudget"] -.-> evaluator
    evaluator -- "code the script would run:<br/>the next layer" --> evaluator
    evaluator --> cand["Candidate: the rewritten script,<br/>its layers, the strings it built"]
    cand --> gate["Finding gate<br/>_processScriptEvalCandidate"]
    gate -- "it revealed something" --> finding["Finding,<br/>its layers under it"]
    gate -- "nothing new, but a dropper's<br/>evaluation stopped early" --> note["Analysis incomplete row"]
    gate -- "nothing new" --> none["No finding"]
```

## Where things live

The five files are in `src/decoders/`.

| File | For | Object and finder |
|---|---|---|
| `vbs-obfuscation.js` | VBScript, VBA | `VbsEval`, `_findVbsObfuscationCandidates` |
| `jscript-obfuscation.js` | JScript and other JavaScript | `JsEval`, `_findJScriptObfuscationCandidates` |
| `ps-obfuscation.js` | PowerShell | `PsEval`, `_findPowerShellObfuscationCandidates` |
| `cmd-eval.js` | Batch files and command lines | `CmdEval`, `_findCmdEvalCandidates` |
| `script-eval.js` | What the four share: the budget, the cost of a regular expression, the finders' size tests, the finding gate, the notes for a stop | `ScriptEval` |

- A finder returns one `script-eval` candidate per script: the file, or each script block of an HTA, HTML or WSF page. The blocks of a page share one scope.
- `scan()` in `src/encoded-content-detector.js` (the [decoder pass](encoded-content-pipeline.md)) sends these candidates to `_processScriptEvalCandidate`, not to `_processCommandObfuscation`.
- `cmd-eval.js` hands the PowerShell a command starts to `PsEval.runCommandLine`; PowerShell hands `cmd /c` back to `CmdEval.runInPs`.
- `_findEmbeddedCommandLines` reads command lines inside other text that start PowerShell or cmd.exe. `_scriptEvalLaunches` does so for one a VBScript or JScript built.
- `App._decodeMacros` (`src/app/app-load.js`) scans a document's macros as one more text, in `_loadFile` and in the contents scan. Its findings carry `_source: 'macros'`: their offsets are into the macro text, so the sidebar does not locate them in the view and the reassembled script leaves them out.

## Rules a change must keep

### Never run, never guess

1. **A script is never run.** An evaluator parses the text and computes its values itself, never through the host's `eval` or `Function`.
2. **Nothing reaches the host.** Host objects, files, the network, the registry and processes are unknown values. A standard variable comes from a table in the code (`DEFAULT_ENV` in `cmd-eval.js`, `ENV_DEFAULTS` and `AUTO_VARS` in `ps-obfuscation.js`), never from the computer Loupe runs on.
3. **Unknown stays unknown.** A value the evaluator cannot know (a host object's answer, `Environ`, a file read) is an `unk` value, written back as the script's own text. Never a guess.
4. **Control-flow throws are plain objects** (`FAIL`, `ParseError`, `Thrown`). An `Error` would capture a stack trace for every unknown value. `FAIL` is the model's "may throw"; a throw the engine makes for certain, such as a member of `null`, is a `Thrown` (`Vm.nullRef`).
5. **A host object answers as its documentation says, or not at all.** A member the model does not have gives an unknown value and is counted by name (`miss`), never `undefined`.

### Everything is charged to the budget

One budget per file (`ScriptEval.makeBudget`, reached through `_scriptEvalBudget()`) rides on the root scan's `_finderBudget`. The file's evaluators and all their layers share it. Its limits are `PARSER_LIMITS.SCRIPT_EVAL_*` (`src/constants.js`), mirrored into `src/workers/encoded-worker-shim.js`.

The script is hostile and its author has read this code. A new built-in:

1. **Pays for its work.** Call `b.work(n)` for every character or slot read or written, not only for the input: a `$'` replacement repeats the subject once per match.
2. **Checks a result's length against `b.maxString` before building it.**
3. **Never spreads a script's array into a call.** `f(...a)` fails past about 100,000 items: loop instead.
4. **Stores through the helpers that count memory:** variables through `put` (`setCell` in VBScript), array slots and properties through `store` or `setProp`, new arrays through `newArr`.
5. **Copies a piece cut from a string** with `ScriptEval.own`: the engine keeps a long piece as a view of the whole string.
6. **Builds text a piece at a time in a `ScriptEval.TextBuf`.** `s += piece` keeps every piece in memory until the string is read.
7. **Runs a pattern the script built only through `regexCall`**, which works out its worst cost on the given text first (`regexCost`, `regexWays`).

The header of `script-eval.js` says what the memory estimate counts.

### Branches, loops and errors

The evaluators follow code whose path depends on values they do not know. An arm is code run without knowing whether the script would run it. What each mechanism guarantees:

| Case | Guarantee | Where |
|---|---|---|
| A branch on an unknown condition | Each arm runs on a copy of the state; what the arms disagree on becomes unknown | `branchUnknown` |
| A loop on unknown values | Its passes run as arms until a pass changes nothing | `loopUnknown` |
| A loop that needs more than its share of steps | It is cut short, what it wrote becomes unknown, and the script goes on | `loop` |
| Code that was not run and could have written anything | Everything it can reach becomes unknown | `havoc` |
| A place that may have thrown | The `catch` around it runs as an arm | `mayThrow` |
| A PowerShell call that raises an error in pwsh | The model raises it too | `NetError` |

`branchUnknown` and `loopUnknown` are in the VBScript, JavaScript and PowerShell evaluators; `loop`, `havoc` and `mayThrow` in the last two. VBScript's `loopUnknown` runs the body once as an arm, and what it assigns becomes unknown. In JavaScript and PowerShell, new code must:

1. **Call `touch(o)` before changing an array, object, hashtable or .NET object in place.** A mutation site that does not gives a wrong value.
2. **Write a variable through `put` in JavaScript**, which notes it for the arm (`setv`) and the loop (`wroteVar`), **and through the scope's `VarMap` in PowerShell.**
3. **Count a write it cannot follow** in `unfollowed`: through an unknown value, by an unknown function, in a statement that could not be read. A cut loop that saw one ends the evaluation.
4. **Never leave a half-built value behind a cut loop.**
5. **Never treat a construct left part way as done.** The remaining passes of a loop, or of a `switch` over several values, run as passes on unknowns (`loopUnknown`, `switchRest`).

### PowerShell

1. **Patterns are .NET's.** `translateRegex` translates a pattern only where JavaScript reads it the same way, and refuses it otherwise.
2. **Matches are walked as .NET walks them:** with `eachMatch`, where an empty match moves one character on.
3. **A brace quantifier runs only in the forms V8 and .NET read alike:** `{a}`, `{a,}` and `{a,b}` with a ≤ b, at most seven digits each. Any other possible quantifier refuses the pattern (`braceAt` in `script-eval.js`).
4. **Where Windows PowerShell 5.1 and pwsh 7 differ, the model gives 5.1's value.** `String.Split('ab')` splits on each character; `[Text.Encoding]::Default` is the ANSI code page.
5. **A variable the script never sets is unknown; one it sets later is `$null` until then.** After code the evaluator could not read, everything not yet set is unknown (`tainted`).

### Which text is JavaScript

1. **The parser decides.** Text runs when it reads as JavaScript (`JsEval.readsAsJs`); text not tagged JavaScript must also hold what only JavaScript writes (`JsEval.jsOnly`).
2. **Another language never runs, whatever its tag** (`otherSigns`). C# and Java written with `var` read as JavaScript and mean something else.
3. **Size rules count code, not characters** (`ScriptEval.codeSize`).
4. **A statement the parser cannot read is dropped alone**, and counted.
5. **Text the token gate let in runs whatever the parser says:** string-building tokens (`JsEval.HINTS`) with the JavaScript tag or JavaScript's signs (`JsEval.looksJs`), such as a short dropper under a line of prose.

### When a finding is reported

1. **A finding needs news** (`_scriptEvalNovelty`): an indicator whose host is not in the source, or a keyword that the script built and its text does not contain. A keyword is a shell, a LOLBin or a COM object; the weak ones count in pairs.
2. **News against what?** An expression of literals and functions only (`"pow" & "ershell"`) is new against its own literals. One that reads variables is new against the whole source: a URL glued from a constant host is not news.
3. **Hidden names are kept at `info`:** five or more property names read through a string table (`obj[_0x1a(0x3)]`), or command and member names built from pieces.
4. **A stop says so.** A candidate carries `stopped` and, in JavaScript and PowerShell, `counts`, with the loops cut and the arms not run for depth (`armsSkipped`). With no finding, `_scriptEvalNote` leaves a `script-eval-incomplete` stub, which becomes an `analysisIncomplete` row; so does a skip for size.
5. **A library stays quiet.** The row needs a script that shows what libraries do not (`ScriptEval.hides`). For a cut loop the script must run or fetch what it builds (`ScriptEval.sinks`), or glue its member names from pieces.
6. **A fault is always said.** An exception out of an evaluator that is not the budget's is a bug in it: `_scriptEvalFault` notes it, whatever the script looks like.

### Effects and needs

A JScript run records them in a `World` (`ScriptEval.makeWorld`, whose header has the shapes and the caps).

1. **An unknown value carries its origins** (`o`), each with how it holds it: itself, decoded, computed through what was not followed, or only depending on it (`q`).
2. **A statement comes from content followed to what runs it** (`ScriptEval.statements`); only possible, it says "may" (`Vm.effOpt`).
3. **A condition's guard is what it was computed from** (`World.guardOf`, `Vm.curGuard`): one request's answer alone makes a flow behind it followed, "depending on the answer"; anything else, "may".
4. **A command line is read only as the call that starts it reads it** (`ScriptEval.progWord`): its first word is the program. The rest is the started program's, said as handed to it (`World.run`); starting it makes the files written before "may" (`World.execs`).
5. **Host state, the files written too, lives in objects' properties** a script cannot write (`comKey`, `Vm.filesFs`), so arms and `try` blocks put it back.
6. **The report reads it from the file:** a `script-behaviour` stub sets `findings.scriptBehaviour` (`scriptRun`, `src/report-facts.js`).

### The rewrite

1. **An expression becomes a literal only when one value explains it:** it was evaluated, always to the same value, outside any loop.
2. **The rest keeps its text:** a bare variable, and code that ran with different values, such as a decoder function's body.
3. **Each `Execute` or `eval` that ran one code is replaced by that code**, deobfuscated.

## Adding and testing a construct

1. **Choose it from counts** of what the JavaScript evaluator loses (`scripts/misc/script_eval_counts.js`).
2. **Add a unit case** for what it resolves and what it leaves as written: `tests/unit/script-eval.test.js` (VBScript, JavaScript) or `ps-eval.test.js` (PowerShell, cmd.exe).
3. **Add a hostile case** that makes it loop or grow: `tests/helpers/hostile-scripts.js` (PowerShell, cmd.exe, JavaScript) or `script-eval.test.js` (the others).
4. **Run the tests and measures** on [Testing](testing.md#script-evaluator-tests).
