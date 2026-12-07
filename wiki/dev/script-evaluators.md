# Script evaluators (VBScript / VBA, JScript, PowerShell, cmd.exe)

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

`src/decoders/vbs-obfuscation.js`, `jscript-obfuscation.js` and
`ps-obfuscation.js` each lex, parse and run a script's expressions in a
sandbox of their own (never the host's `eval` / `Function`);
`cmd-eval.js` reads a batch file or a command line the way cmd.exe does
and hands the PowerShell it starts to `ps-obfuscation.js` (and that one
hands `cmd /c` back). `src/decoders/script-eval.js` holds what they
share. A finder returns one `script-eval` candidate per script (the
file, or each script block of an HTA / HTML / WSF page, the blocks
sharing one scope; for cmd.exe also each command line that starts
PowerShell inside other text); `scan()` sends it to
`_processScriptEvalCandidate`, not `_processCommandObfuscation`. A
command line a VBScript or JScript built that starts PowerShell or
cmd.exe is handed on there (`_scriptEvalLaunches`). Rules a change must
keep:

- **Unknown stays unknown.** A value the evaluator cannot know (a host
  object's answer, `Environ`, a file read) is an `unk` value, written
  back as the script's own text; never a guess. A branch on an unknown
  condition runs each arm on copy-on-write variables (an arm journals
  every write it makes in place, to any scope's variables, `setv`, a
  closure's reached through a call too, and to any array, object,
  hashtable or .NET object, `touch` in both JavaScript and PowerShell,
  and puts each back when it ends; a mutation site that does not
  `touch` first is a wrong value) and makes what they disagree on
  unknown (an array or object item by item when the arms leave it the
  same shape). In JavaScript, values the arms leave different, each
  known, are kept as one of a few (`{ t: 'unk', may }`, `Vm.join`): what
  is true of all of them is known (`truthy`, comparisons in `binop`), an
  arm on a test of a variable sees it narrowed (`narrowing`), and a
  property an arm did not make may be missing (MISSING: its object's
  names cannot be listed). `?:`, `&&`, `||`, `??` and logical assignment
  run their parts as arms; a `try` block's writes are noted value by
  value for its `catch` (`catchState`); a call that may have returned
  early follows what it made before and gives one of the values it
  returned. Numbers are compared as `Object.is` (0 and -0 are two
  values). A conversion takes the specification's hint (text calls the
  script's `toString` first, a number its `valueOf`), a property name is
  made once where the engine makes it, and one the engine may or may
  not make (the other side not known) runs as an arm (`convMaybe`); a
  conversion of an object no longer known may run any of the script's
  conversions, each as an arm until a pass changes nothing
  (`maybeCalls`). `==` with `null` or `undefined` converts nothing. A
  write that cannot be carried out leaves its object not known. A
  built-in the model does not have writes what its specification has
  it write: `Object.defineProperty` the one property (a data
  descriptor's value; an accessor not known, its getter and setter run
  as arms where it is read and written; a property not writable,
  configurable or enumerable, or an object frozen, marked `fixed`, and
  a write the engine may refuse then leaves the property not known),
  `Object.assign` the names its known sources hold, those that only
  read nothing; any other, what it is handed not known. The functions
  such a built-in is handed (a reviver, a replacer, a comparator) run
  as arms until they settle, on arguments not known: what code that may
  have run can write is what it assigns, not every global. PowerShell
  functions an arm defines are merged the same way (`alts`), and so are
  aliases, kept among a scope's functions under keys of their own (an
  alias set in a function or script block is gone when it ends; one an
  arm, a loop or a `try` may have set is not known). PowerShell objects
  are numbered as they are made (`born`), so what an arm makes and
  changes leaves nothing to merge and a loop around it settles. In
  PowerShell the rest of a list after a statement that may have left it
  runs once: as it is after one that may only end the script (`exit`, a
  `throw` no `try` takes and no caller with $ErrorActionPreference
  SilentlyContinue, Ignore or one not known outlives: `onlyEnds`), its
  writes not known after the list otherwise; a prologue of guards costs
  what it reads. A construct that iterates and is left part way (a
  `switch` over several values, a loop) has not run its remaining
  passes: they run as passes on unknowns (`switchRest`, `loopUnknown`),
  never as if done. A `break` or `continue` that may leave a function or
  script block for a loop around its call stops the evaluation. Code that could have written anything and
  was not run (an arm too deep to run, a loop that does not settle:
  `havoc`) leaves what it can reach unknown, built-ins and what bound
  functions keep included (`loseBuiltins`). A name a script writes on a
  built-in prototype is that prototype's (`String.prototype.x`: strings
  only; `Object.prototype.x`: every value): the built-in of that name is
  no longer used, the script's own method is called, and an object made
  by `new F()` inherits from `F.prototype`. A loop on unknown
  values runs its passes as arms until a pass changes nothing; what
  follows an unknown exit in its list runs as an arm (JavaScript). A
  place that may have thrown without the evaluator following it (a call
  it does not know, a value it read as unknown, a cut loop) runs the
  `catch` around it as an arm, on what the `try` block may have left.
  In PowerShell a modelled call that raises an error in pwsh raises it
  (`NetError`, checked against pwsh): a `try` in the function or a
  caller takes it, else the statement ends and the script goes on
  ($ErrorActionPreference Stop ends it); `.Invoke()` ends its block at
  the first error, and so does `.InvokeReturnAsIs()`; a `trap` stops the
  run where an error may reach it.
  `node scripts/misc/ps_eval_fuzz.js` checks PowerShell against pwsh the
  same way (`--vs <tree>` too; it says so and does nothing without pwsh),
  and `js_eval_fuzz.js --arms` adds what reviews of the arms found. Both
  judge each value a program prints, and report values resolved against
  values compared: a grammar whose programs come back unknown checks
  little.
  `node scripts/misc/js_eval_fuzz.js` checks JavaScript against Node on
  random programs: a value the evaluator gives must be Node's (`--ext`
  adds closures, constructors, `try … finally`, recursion, deep nesting,
  built-ins replaced; `--vs <tree>` counts the seeds where another
  tree's evaluator is right and this one is not).
- **A loop ends.** One loop runs on the steps left but a reserve
  (`loop` in jscript-obfuscation.js and ps-obfuscation.js); past it,
  the loop is cut short, what it wrote becomes unknown (JavaScript: the
  variables, arrays, objects and regular expressions it changed, through
  any call, noted as they happen by `wroteVar` / `touch`; a new place a
  script's value is written must note it there; PowerShell: every write
  to a scope's variables (`VarMap`), the environment variables and
  functions it set, and every array, hashtable and object its scopes
  reach), its remaining passes run as arms, and the script goes on; a
  loop holding a `return` or a `break` to an outer label leaves what
  follows it unknown. A cut loop whose run or remaining passes saw a
  write the evaluator does not follow (through a value not known, a
  call of a function not known, a statement it could not read, a
  PowerShell `function:` drive: `unfollowed`) ends the evaluation, as
  it would have without the cut. Never leave a half-built value behind
  a cut. A `finally` on an exception's way out runs as an arm whose
  values are thrown away (only a `catch` around it sees where it wrote),
  once for it and every `finally` nested in it.
- **The parser decides what is JavaScript.** The JavaScript finder reads
  any text that is not a binary (`JsEval.readsAsJs`: the share of tokens
  in statements it kept; text not tagged JavaScript must also hold what
  only JavaScript writes, `JsEval.jsOnly`, since Python's and
  PowerShell's assignments read as JavaScript too), and its size rules
  count code (`ScriptEval.codeSize`), not characters. Text the earlier
  token gate let in (string-building tokens, and the JavaScript tag or
  JavaScript's signs) runs whatever the parser says. Text that shows
  what only another language writes (`otherSigns` on the tokens: C# and
  Java declarations, `using A.B;`, `#include`, `::`, `:=`, a cast, a
  type after a name, `java.` / `System.IO.`) never runs, whatever its
  tag: C# and Java written with `var` read as JavaScript and mean
  something else in it. A statement it cannot read is dropped alone and
  counted with the construct where reading stopped.
- **A stop says so.** A candidate carries `stopped` (and, for
  JavaScript, `counts`: statements dropped and why, calls not followed
  by name, loops cut). One that is not worth a finding, and a skip for
  size, becomes an `analysisIncomplete` row (a `script-eval-incomplete`
  stub from the root scan, `_scriptEvalNote`) when the script shows what
  libraries do not (`ScriptEval.hides`, or member names glued from
  literal pieces); a library stays quiet. Arms not run for depth, and
  statements past the nesting limit, are counted (`armsSkipped`) and
  said the same way. An exception out of an evaluator's run that is not
  the budget's is a fault in it: the file says the evaluation failed,
  whatever the script looks like (`_scriptEvalFault`), for every
  evaluator. A loop cut short is noted only
  for a script that runs or fetches what it builds (`ScriptEval.sinks`)
  or hides its names: a WSH script that counts and prints is not.
  `node scripts/misc/script_eval_counts.js list.txt` prints the counts
  over a list of files, which is how what to model next is chosen.
- **The rewrite only replaces what one value explains.** An expression
  is written as a literal when it was evaluated, always to the same
  value, outside any loop; a bare variable and code that ran with
  different values (a decoder function's body) keep their text. Each
  Execute / eval with one code is replaced by that code, deobfuscated.
- **A finding needs news.** `_scriptEvalNovelty` reports only an
  indicator whose host is not in the source, or a keyword (a shell, a
  LOLBin, a COM object; the weak ones in pairs) that the script built
  and its text does not contain. An expression of literals and functions
  only is new against its own literals (`"pow" & "ershell"`); one that
  reads variables, against the whole source, so a URL glued from a
  constant host is not news. A string table read through code
  (`obj[_0x1a(0x3)]`, five or more) is kept at `info`.
- **Bounds are per file** (`PARSER_LIMITS.SCRIPT_EVAL_*`, mirrored into
  the encoded worker shim): one budget rides on the root scan's
  `_finderBudget`. Control-flow throws (`FAIL`, `ParseError`, `Thrown`)
  are plain objects: an `Error` would capture a stack trace on every
  unknown value.
- **A built-in pays for what it does and what it keeps.** The script is
  hostile and has read the code. A new built-in charges `b.work(n)` for
  every character or slot it reads or writes (not just its input: a
  `$'` replacement repeats the subject per match), checks a result's
  length against `maxString` *before* building it, and never spreads an
  array of the script's into a call (`f(...a)` fails past ~100 K items:
  loop instead). What it returns into a location is counted by the
  location: variables through `put` / `setCell`, array slots and
  properties through `store` / `setProp`, new arrays through `newArr`;
  a piece cut from a string goes through `ScriptEval.own` (the engine
  keeps a long piece as a view of the whole string), and text built a
  piece at a time (per match, per character, per run) through
  `ScriptEval.TextBuf` (`s += piece` keeps every piece as a node of its
  own until the string is read, and a string the script keeps may never
  be). A regular
  expression the script built runs only through `regexCall`, which
  checks `regexCost` first (and, for a pattern with several unbounded
  quantifiers, `regexWays`: every way the backtracking engine could take
  on that subject, counted under a cap, call by call). `script-eval.js` says what the memory
  estimate counts; `tests/unit/script-eval.test.js` and
  `tests/unit/ps-eval.test.js` (with `tests/helpers/hostile-scripts.js`)
  have the hostile cases (each a script that hung, ran out of memory or
  overflowed the stack before). `node scripts/misc/hostile_scripts.js
  --all` runs the PowerShell, cmd.exe and JavaScript ones a process
  each, under a memory cap, with their time and peak memory.
- **PowerShell's patterns are .NET's.** A pattern is translated
  (`Vm.translateRegex`) only where JavaScript reads it the same, and is
  refused otherwise; a `-split` / `-replace` / `[regex]::` walks its
  matches with `eachMatch` (an empty match moves one character on, as
  .NET's `Matches` does). A brace quantifier is run only in the forms
  V8 and .NET both read as the reader does (`{a}`, `{a,}`, `{a,b}`, a ≤
  b, at most seven digits each); any other brace that could be a
  quantifier refuses the pattern (`braceAt`, script-eval.js).
- **PowerShell is 5.1's where it differs from 7.** Where Windows
  PowerShell 5.1 and pwsh 7 give different values, the model gives
  5.1's, the version most droppers are written for: `String.Split('ab')`
  splits on each character, `[Text.Encoding]::Default` is the ANSI code
  page, `` `e `` is `e` and `` `u{…} `` a `u`. The values are checked
  against pwsh 7 only where the two agree; `ps_eval_fuzz.js` keeps away
  from the shapes where they do not.
- **A variable the script never sets is unknown; one it sets later is
  `$null` until then** (`$J = ($J + …)` on an RC4 loop's first pass),
  unless code the evaluator could not read ran first (an opaque
  statement, `Invoke-Expression` of an unknown string, dot-sourcing):
  then everything not yet set is unknown (`Vm.tainted`).

A document's macros (`findings.modules` with `hasMacros`) are scanned as
one more text by `App._decodeMacros` (`src/app/app-load.js`), in
`_loadFile` and in the contents scan; those findings carry `_source:
'macros'` (offsets into the macro text: the sidebar does not locate them
in the view, the reassembled script leaves them out, the report says
"Found in: the macros").

The measure for all of this, and for every other decoder, is
`node scripts/misc/deobf_depth.js` (`tests/deobf-depth/README.md`);
`tests/unit/deobf-depth.test.js` holds its floor. Before changing a
decoder's gate, also run it over benign scripts and documents and compare
with `main` (see "A file is read in its own language" below).
