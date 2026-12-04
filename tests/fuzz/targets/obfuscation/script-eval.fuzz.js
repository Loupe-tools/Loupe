'use strict';
// ════════════════════════════════════════════════════════════════════════════
// targets/obfuscation/script-eval.fuzz.js
//
// Fuzz the script evaluators — VBScript / VBA, JScript, PowerShell and
// cmd.exe (src/decoders/vbs-obfuscation.js, jscript-obfuscation.js,
// ps-obfuscation.js, cmd-eval.js) — through their finders, with the
// language forced so every input reaches the lexer, the parser and the
// interpreter.
//
// Seeds: the deobfuscation-depth corpus's obfuscations of one VBScript,
// VBA, JScript, JavaScript, PowerShell and cmd.exe payload each
// (tests/deobf-depth/transforms.js, every technique), and hostile shapes
// (a string asked to grow without bound, Execute / eval / Invoke-Expression
// of itself, recursion, deep nesting; loops that never end are in
// tests/unit/script-eval.test.js and ps-eval.test.js, since each one
// spends the whole budget).
//
// Invariants:
//   1. Both finders return arrays; nothing but the per-iteration budget
//      escapes.
//   2. A candidate's span is inside the input and `raw` is that span.
//   3. `deobfuscated` is a string no longer than
//      PARSER_LIMITS.SCRIPT_EVAL_MAX_OUTPUT plus the source (the rewrite
//      inlines Execute layers, each capped).
//   4. Per-iteration wall-clock ≤ perIterBudgetMs: the evaluation budget
//      (SCRIPT_EVAL_MS) and the rewrite's, with room.
// ════════════════════════════════════════════════════════════════════════════

const { defineFuzzTarget } = require('../../helpers/harness.js');
const { syntheticTextSeeds } = require('../../helpers/seed-corpus.js');
const { PAYLOADS } = require('../../../deobf-depth/payloads.js');
const { TRANSFORMS, generate } = require('../../../deobf-depth/transforms.js');

const td = new TextDecoder('utf-8', { fatal: false });

const fuzz = defineFuzzTarget({
  modules: [
    'src/constants.js',
    'src/decoder-ioc.js',
    'src/encoded-content-detector.js',
    'src/decoders/safelinks.js',
    'src/decoders/whitelist.js',
    'src/decoders/entropy.js',
    'src/decoders/ioc-extract.js',
    'src/decoders/base64-hex.js',
    'src/decoders/cmd-obfuscation.js',
    'src/util/cipher.js',
    'vendor/pako.min.js',
    'src/decompressor.js',
    'src/decoders/script-eval.js',
    'src/decoders/vbs-obfuscation.js',
    'src/decoders/jscript-obfuscation.js',
    'src/decoders/ps-obfuscation.js',
    'src/decoders/cmd-eval.js',
  ],
  expose: ['EncodedContentDetector', 'PARSER_LIMITS', 'PsEval', 'CmdEval', 'ScriptEval'],
  maxBytes: 64 * 1024,
  perIterBudgetMs: 6_000,

  isExpectedError(err) {
    if (!err || typeof err.message !== 'string') return false;
    return err.message.startsWith('parser-limit:');
  },

  onIteration(ctx, data) {
    const { EncodedContentDetector, PARSER_LIMITS, PsEval, CmdEval, ScriptEval } = ctx;
    if (!EncodedContentDetector) throw new Error('harness: EncodedContentDetector not exposed');
    const text = td.decode(data);
    if (!text) return;
    // The PowerShell and cmd.exe evaluators called directly as well: their
    // finders keep a scan going past an error of the evaluator's own, which
    // would hide it here.
    if (PsEval && CmdEval && ScriptEval) {
      PsEval.run([text], ScriptEval.makeBudget({ ms: 1500 }));
      CmdEval.run(text, ScriptEval.makeBudget({ ms: 1500 }), { commandLine: text.length % 2 === 0, ps: true });
    }
    const maxOut = (PARSER_LIMITS && PARSER_LIMITS.SCRIPT_EVAL_MAX_OUTPUT) || 512 * 1024;
    for (const [fn, tag] of [['_findVbsObfuscationCandidates', 'vbs'], ['_findJScriptObfuscationCandidates', 'js'], ['_findPowerShellObfuscationCandidates', 'ps1'], ['_findCmdEvalCandidates', 'bat']]) {
      const det = new EncodedContentDetector();
      const cands = det[fn](text, { formatTag: tag });
      if (!Array.isArray(cands)) throw new Error('invariant: ' + fn + ' returned ' + typeof cands);
      for (const c of cands) {
        if (!c || typeof c.deobfuscated !== 'string') throw new Error('invariant: candidate without deobfuscated text');
        if (!(c.offset >= 0 && c.length >= 0 && c.offset + c.length <= text.length)) throw new Error('invariant: span outside the input');
        if (text.slice(c.offset, c.offset + c.length) !== c.raw) throw new Error('invariant: raw is not the span');
        if (c.deobfuscated.length > maxOut * 8 + text.length * 4) {
          throw new Error('invariant: output blowup — ' + c.deobfuscated.length + ' characters from ' + text.length);
        }
      }
    }
  },
});

function seed(text) { return Buffer.from(text, 'utf8'); }

// One payload per language keeps a replay run to seconds.
const seeds = [];
const seen = new Set();
for (const p of PAYLOADS) {
  if (!['vbs', 'vba', 'jscript', 'js', 'ps', 'cmd'].includes(p.lang) || seen.has(p.lang)) continue;
  seen.add(p.lang);
  for (const technique of Object.keys(TRANSFORMS[p.lang])) seeds.push(seed(generate(p, technique, 0).text));
}
seeds.push(
  seed('x = String(100000000, "A")\nExecute x'),
  seed('s = "AB"\nFor i = 1 To 200\n    s = s & s\nNext\nExecute s'),
  seed('c = "Execute c"\nExecute c'),
  seed('Function F(x)\n    F = F(x & Chr(65))\nEnd Function\ny = F("")'),
  seed('x = ' + '('.repeat(300) + 'Chr(1)' + ')'.repeat(300)),
  seed('var s = "ab"; for (var i = 0; i < 200; i++) s += s; eval(s);'),
  seed('var c = "eval(c)"; eval(c);'),
  seed('var s = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!"; s.replace(/(a+)+$/, ""); s.split(/(a|a)*b/); s.replace(/a+b/g, "");'),
  seed('function f(x) { return f(x + String.fromCharCode(97)); } f("");'),
  // Shapes whose cost the budget bounds (tests/unit/script-eval.test.js
  // runs them at full size): regular expressions read before they run, a
  // string built by + and kept, trims and searches of a long run, nesting.
  seed('var s = "a".repeat(3000); /a{0,30}a{0,30}b/.test(s); /^(a|aa|aaa)(a|aa|aaa)(a|aa|aaa)$/.test(s); s.replace(/a/g, "$\'$`"); /\\b\\w+\\b/g.test(s);'),
  seed('var t = "x".repeat(5000), b = []; for (var j = 0; j < 50; j++) { t = t + "y"; b.push(t.substr(3, 20)); b.push(t); } var u = (" ".repeat(4000) + "x").trimEnd() + t.lastIndexOf("y" + "x".repeat(40));'),
  seed('s = Space(4000) & "x"\nt = RTrim(s) & InStrRev(s, String(30, " ") & "x")\nIf String(500, "1") & "x" = 5 Then u = 1\nExecute t'),
  seed('function f(n){ return n > 0 ? [1].map(function(){ return ' + '('.repeat(60) + 'f(n-1)' + ')'.repeat(60) + '; }).join("") : "b"; } eval(f(20));'),
  // PowerShell and cmd.exe (tests/helpers/hostile-scripts.js has them at
  // full size).
  seed("$s = 'iex $s'; iex $s"),
  seed("$a = 1..100000; $s = 'a' * 100000; $t = $s -replace 'a{0,30}a{0,30}b', ''; $u = $s -split ''; iex ($t + $u[1])"),
  seed('function f($x) { f ($x + "a") }; f ""; $sb = { & $sb }; & $sb'),
  seed("&( $PSHome[4]+$PSHome[30]+'x') (-join ('105q101Z120' .Split('qZ') | % { [char]($_ -bxor 0) }))"),
  seed("$h=@{}; $k='x'*5000; for($i=0;$i -lt 50;$i++){ $h[$k+$i]=1; Set-Variable ('v'+$i) ($k+$i) }; $c = '& ([scriptblock]::Create($c))'; & ([scriptblock]::Create($c))"),
  seed('$x = ' + '('.repeat(300) + "'a'" + ')'.repeat(300) + '; $y = "$(' + '"$('.repeat(50) + '1' + ')"'.repeat(50) + ')"'),
  seed('@echo off\nsetlocal enabledelayedexpansion\nset a=xy\nfor /l %%i in (1,1,30) do set a=!a!!a:~0,2!\ncmd /v:on /c "set b=abc&& for /L %i in (2,-1,0) do set c=!c!!b:~%i,1!&& if %i==0 echo !c:~3! | cmd"'),
  seed('^c^m%COMSPEC:~-5,1% /c "set x=po^wer&& call set y=%x%shell -c iex x&& call %y%"'),
  ...syntheticTextSeeds(4),
);

module.exports = { fuzz, seeds, name: 'script-eval' };
