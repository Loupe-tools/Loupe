'use strict';
// script-eval-arms.test.js — what arms leave, and errors the evaluators
// see, pinned against the real engines: each expected value is what Node
// 22 (JavaScript, `vm` with WScript.Arguments.length 0 and 1) or pwsh 7
// (PowerShell, no argument and one) printed for the same program. Where
// the two runs differ, or the value depends on the machine, the evaluator
// must leave the value unresolved (null). A slice of each differential
// fuzzer runs too (the PowerShell one only where pwsh is installed).

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');

const REPO = path.resolve(__dirname, '..', '..');
const { loadLoupe } = require(path.join(REPO, 'scripts', 'misc', 'deobf_depth.js'));
const L = loadLoupe({});
const SE = L.ScriptEval;

function lastLine(E, src) {
  const b = SE.makeBudget({ maxSteps: 2000000, ms: 20000 });
  const r = E.run([src], b)[0];
  return { line: r.text.trim().split('\n').pop(), r, b };
}
const JS_LIT = /^[\w.]+\((?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)")\);?$/;
const PS_LIT = /^Write-Output\s+(?:'((?:[^']|'')*)'|([^\s'"()+$]+))$/;
function jsIs(src, want) {
  const { line } = lastLine(L.JsEval, src);
  const m = JS_LIT.exec(line.trim());
  const v = m ? (m[1] !== undefined ? m[1] : m[2]).replace(/\\(.)/g, '$1') : null;
  assert.equal(v, want, 'rewritten: ' + line);
}
function psIs(src, want) {
  const { line } = lastLine(L.PsEval, src);
  const m = PS_LIT.exec(line.trim());
  const v = m ? (m[1] !== undefined ? m[1].replace(/''/g, "'") : m[2]) : null;
  assert.equal(v, want, 'rewritten: ' + line);
}
const U = 'WScript.Arguments.length';

// ── JavaScript ──

test('JS regex: several unbounded quantifiers run when the ways on the subject are few (node: true)', () => {
  jsIs("var re = new RegExp('\\\\w+ *\\\\(\\\\) *{\\\\w+ *' + \"['|\\\"].+['|\\\"];? *}\");\nWScript.Echo('R:' + re.test(\"function(){return'newState';}\"));", 'R:true');
  // A subject on which the ways are too many: not run.
  jsIs("var s = '" + 'a'.repeat(200) + "';\nWScript.Echo('R:' + /a*a*a*a*a*b/.test(s));", null);
  const t = SE.regexTree('a*a*b', '');
  assert.ok(SE.regexWays(t, 'a'.repeat(30), 1e6) < 1e6);
  assert.equal(SE.regexWays(t, 'a'.repeat(3000), 1e6), Infinity);
});

test('JS regex: the ways counted are never fewer than a match needs (random patterns, node)', () => {
  // Every pattern the engine matches must have a way the count walked to
  // its end: the count is an upper bound of the engine's work.
  let seed = 7;
  const rnd = () => { seed ^= seed << 13; seed >>>= 0; seed ^= seed >>> 17; seed ^= seed << 5; seed >>>= 0; return seed / 4294967296; };
  const atoms = ['a', 'b', '.', '\\w', '\\d', '\\s', '[ab]', '[^a]', '[a-c]', '(a|b)', '(?:ab|c)', '\\b', '^', '$', 'x'];
  const qs = ['', '', '*', '+', '?', '{1,2}', '*?'];
  for (let i = 0; i < 400; i++) {
    let p = '';
    const n = 1 + Math.floor(rnd() * 5);
    for (let j = 0; j < n; j++) { const a = atoms[Math.floor(rnd() * atoms.length)]; p += a + (/^[\\^$]|^\\b/.test(a) ? '' : qs[Math.floor(rnd() * qs.length)]); }
    const flags = rnd() < 0.3 ? 'i' : rnd() < 0.3 ? 'm' : '';
    let re;
    try { re = new RegExp(p, flags); /* safeRegex: builtin (test patterns) */ } catch (e) { continue; }
    const tree = SE.regexTree(p, flags);
    if (!tree) continue;
    const s = Array.from({ length: Math.floor(rnd() * 12) }, () => 'ab c1\nA'[Math.floor(rnd() * 7)]).join('');
    const w = SE.regexWays(tree, s, 1e7);
    assert.ok(w >= s.length, p + ' on ' + JSON.stringify(s));
    if (re.test(s)) assert.ok(w > 0, p);
  }
});

test("JS: a bound function's text is V8's (node: function () { [native code] })", () => {
  jsIs("var f = function () { return 1; }.bind(null);\nWScript.Echo('R:' + f.toString().indexOf('\\n') + f);", 'R:-1function () { [native code] }');
});

test('JS arms: a memoising decoder an arm fills is still known (node: BA)', () => {
  jsIs("function dec(i) { var c = dec.cache || (dec.cache = {}); var v = c[i]; if (v === undefined) { v = String.fromCharCode(i); c[i] = v; } return v; }\ndec(67); if (" + U + " > 5) dec(65);\nWScript.Echo(dec(66) + dec(65));", 'BA');
  jsIs("var cache = {};\nif (" + U + " > 5) cache[65] = 'A';\nvar v = cache[65]; if (!v) { v = 'A'; }\nWScript.Echo(v + '');", 'A');
  // The property itself stays one of two (node: A for 0 arguments, A for one; but the object may lack it).
  jsIs("var cache = {};\nif (" + U + " > 0) cache.k = 'A';\nWScript.Echo('k' in cache ? 'y' : 'n');", null);
  jsIs("var cache = {};\nif (" + U + " > 0) cache.k = 'A';\nWScript.Echo(Object.keys(cache).join());", null);
});

test('JS arms: ?:, && and || with writes in their parts are arms (node: b / a, z / b)', () => {
  jsIs("var x = 'z'; var r = [" + U + " ? x = 'a' : x = 'b'];\nWScript.Echo('' + x);", null);
  jsIs("var y = 'z'; var q = [" + U + " && (y = 'b')];\nWScript.Echo('' + y);", null);
  jsIs("var a = [1]; " + U + " || a.push(2);\nWScript.Echo('' + a.length);", null);
  jsIs("var o = {}; o.j ||= " + U + " ? 'p' : 'q';\nWScript.Echo('' + o.j);", null);
  // One of two values, each known: what is true of both is known.
  jsIs("var w = " + U + " ? 'p' : 'q';\nWScript.Echo(typeof w + (w === 'r') + w.length);", 'stringfalse1');
  // An arm on a test of it sees it narrowed (node: p either way).
  jsIs("var w = " + U + " ? 'p' : 'q'; var r;\nif (w === 'p') { r = w; } else { r = 'p'; }\nWScript.Echo('R:' + r);", 'R:p');
});

test('JS: a call that may return early leaves what it made before unknown (node: a / b)', () => {
  jsIs("var G;\nfunction f() { var o = { v: 'a' }; G = o; if (" + U + " == 0) return; o.v = 'b'; }\nf();\nWScript.Echo(G.v + '');", null);
  jsIs("var get;\nfunction f() { var s = 'a'; get = function () { return s; }; if (" + U + " == 0) return; s = 'b'; }\nf();\nWScript.Echo(get() + '');", null);
  // Its value: one of those it returned (node: a either way).
  jsIs("function f() { if (" + U + ") return 'a'; return 'a'; }\nWScript.Echo(f() + '');", 'a');
  // Changed between two places it may have returned at: not known (node: o / x).
  jsIs("var o = { v: 'o' };\nfunction f() { if (" + U + " == 0) return; o.v = 'x'; if (" + U + " == 1) return; o.v = 'o'; }\nf();\nWScript.Echo(o.v + '');", null);
});

test('JS try: the catch sees each place as one of the values it held (node: x for one argument)', () => {
  jsIs("var o = { v: 'a' }; var n = " + U + ";\ntry { o.v = 'x'; if (n) throw 1; o.v = 'y'; } catch (e) { WScript.Echo('c:' + o.v); }", null);
  jsIs("var o = { v: 'a' }; var n = " + U + ";\ntry { o.v = 'x'; if (n) throw 1; o.v = 'y'; } catch (e) { }\nWScript.Echo('e:' + o.v);", null);
});

test("JS: names in the engine's order; a match's own names (node: 1,2,b,a / 0indexinputgroups)", () => {
  jsIs("var o = { b: 1 }; o[2] = 1; o[1] = 1; o.a = 1;\nWScript.Echo(Object.keys(o).join());", '1,2,b,a');
  jsIs("var o = { b: 1 }; o[2] = 1; o[1] = 1; o.a = 1; var s = '';\nfor (var k in o) s += k;\nWScript.Echo('' + s);", '12ba');
  jsIs("var r = 'x1y'.match(/\\d/); var t = '';\nfor (var k in r) t += k;\nWScript.Echo(t + '');", '0indexinputgroups');
});

test('JS arms: sort and reverse in an arm, sort with a comparator (node: 312 / 123, cba)', () => {
  jsIs("var a = [3, 1, 2]; if (" + U + ") { a.sort(); }\nWScript.Echo(a.join(''));", null);
  jsIs("var a = [3, 1, 2]; if (" + U + ") { a.reverse(); }\nWScript.Echo(a.join(''));", null);
  jsIs("var a = [3, 1, 2, undefined, 'b', 'a', 10]; a.sort();\nWScript.Echo(a.join('-'));", '1-10-2-3-a-b-');
  jsIs("var a = ['b', 'c', 'a'];\na.sort(function (p, q) { return p < q ? 1 : -1; });\nWScript.Echo(a.join(''));", null);
});

test("JS: arguments and its parameters are one place in sloppy code (node: Zb, Q, y)", () => {
  jsIs("function f(a, b) { arguments[0] = 'Z'; return a + b; }\nWScript.Echo(f('a', 'b'));", 'Zb');
  jsIs("function g(a) { a = 'Q'; return arguments[0]; }\nWScript.Echo(g('x') + '');", 'Q');
  jsIs("function h(a) { [].shift.call(arguments); return a; }\nWScript.Echo(h('x', 'y') + '');", null);
  jsIs("function k(a) { 'use strict'; arguments[0] = 'Z'; return a; }\nWScript.Echo(k('a') + '');", 'a');
});

test("JS: the script's own toString / valueOf; with; t[k](); a key known in part (node: TS81,2,3[object Object]; w; …)", () => {
  jsIs("var o = { toString: function () { return 'TS'; } };\nvar p = { valueOf: function () { return 7; } };\nWScript.Echo('' + o + (p + 1) + [1, [2, 3]] + {});", 'TS81,2,3[object Object]');
  jsIs("var o = { k: 'v' };\nwith (o) { k = 'w'; }\nWScript.Echo(o.k + '');", null);
  jsIs("var m = { k1: 'one' };\nvar ft = [function () { m.k1 = 'A'; }, function () { m.k1 = 'B'; }];\nft[" + U + "]();\nWScript.Echo(m.k1 + '');", null);
  jsIs("var m = { k1: 'one', k2: 'two' };\nm['k' + " + U + "] = 'changed';\nWScript.Echo(m.k1 + m.k2);", null);
  jsIs("function C() { this.a = 'own'; }\nC.prototype.b = 'proto';\nvar c = new C();\nC.prototype.b = 'changed';\nWScript.Echo(c.a + c.b);", 'ownchanged');
  jsIs('WScript.Echo(typeof ({}).toString);', null);
});

test('JS: javascript-obfuscator self-defending string tables resolve (inert copies of the shape)', () => {
  const dir = path.join(REPO, 'tests', 'deobf-depth', 'samples');
  for (const f of fs.readdirSync(dir).filter(x => /^jsobf-self-defending/.test(x))) {
    const src = fs.readFileSync(path.join(dir, f), 'utf8');
    const b = SE.makeBudget({});
    const r = L.JsEval.run([src], b)[0];
    const hay = [r.text].concat(r.resolved.map(x => (typeof x === 'string' ? x : x.v)), r.layers.map(l => l.text || l.code)).join('\n');
    assert.ok(hay.includes('c2.example.invalid/next'), f + ': the URL comes back');
  }
});

// ── PowerShell ──

test('PS arms: objects an arm changes in place are put back (pwsh: one or the other by machine or argument)', () => {
  psIs("$cfg = @{ u = '' }\nif ([Environment]::Is64BitOperatingSystem) { $cfg.u = 'A' } else { $cfg.u = 'B' }\nWrite-Output ('OUT:' + $cfg.u)", null);
  psIs("$parts = New-Object System.Collections.ArrayList\nif ($PSVersionTable.PSVersion.Major -ge 5) { [void]$parts.Add('new') } else { [void]$parts.Add('old') }\nWrite-Output ('OUT:' + ($parts -join ','))", null);
  psIs("$cfg = @{ url = 'real' }\nif ($args.Count -eq 5) { $cfg['url'] = 'decoy' }\nWrite-Output ('OUT:' + $cfg.url)", null);
  psIs("$parts = @('a', 'b')\nif ($args.Count -gt 3) { $parts[1] = 'c' }\nWrite-Output ('OUT:' + ($parts -join ''))", null);
  psIs("$o = [pscustomobject]@{ u = 'real' }\nif ($args.Count -gt 3) { $o.u = 'decoy' }\nWrite-Output ('OUT:' + $o.u)", null);
  psIs("$c = @{ u = 'real' }\nswitch ($args.Count) { 7 { $c.u = 'decoy' } }\nWrite-Output ('OUT:' + $c.u)", null);
  psIs("$c = @{ u = 'real' }\nfunction Set-Fallback { $c.u = 'decoy' }\nif ($args.Count -gt 3) { Set-Fallback }\nWrite-Output ('OUT:' + $c.u)", null);
  psIs("$c = @{ u = 'real' }\n$n = $args.Count\nwhile ($n -gt 3) { $c.u = 'decoy'; $n-- }\nWrite-Output ('OUT:' + $c.u)", null);
  // Both arms leave it the same: known (pwsh: real).
  psIs("$c = @{ u = 'real' }\nif ($args.Count -gt 3) { $c.u = 'x'; $c.u = 'real' }\nWrite-Output ('OUT:' + $c.u)", 'OUT:real');
  // What follows an arm that may leave the loop runs as an arm (pwsh: q / v).
  psIs("$o = @{ k = 'v' }\nfor ($i = 0; $i -lt 1; $i++) { if (($args.Count % 2) -eq 1) { continue }; $o.k = 'q' }\nWrite-Output ('OUT:' + $o.k)", null);
  // A function an arm defines (pwsh: h / h,z).
  psIs("$l = New-Object System.Collections.ArrayList; [void]$l.Add('h')\nif ($args.Count -gt 0) { function g { [void]$l.Add('z') }; g }\nWrite-Output ('OUT:' + ($l -join ','))", null);
});

test('PS: catch runs on the errors PowerShell raises (pwsh: caught)', () => {
  psIs("$flag = 'none'\ntry { $y = 'abc'.Substring(5) } catch { $flag = 'caught' }\nWrite-Output ('OUT:' + $flag)", 'OUT:caught');
  psIs("$flag = 'none'\ntry { $h = @{}; $h.Add('a', 1); $h.Add('a', 2) } catch { $flag = 'caught' }\nWrite-Output ('OUT:' + $flag)", 'OUT:caught');
  psIs("$flag = 'none'\ntry { $y = [char]70000 } catch { $flag = 'caught' }\nWrite-Output ('OUT:' + $flag)", 'OUT:caught');
  psIs("$flag = 'none'\nfunction f { $q = 'abc'.Substring(5); $script:x = 1 }\ntry { f } catch { $flag = 'caught' }\nWrite-Output ('OUT:' + $flag)", 'OUT:caught');
  // Not known to throw, but may: the catch is an arm (pwsh: caught; none for one argument).
  psIs("$flag = 'none'\ntry { $y = 1 / $args.Count } catch { $flag = 'caught' }\nWrite-Output ('OUT:' + $flag)", null);
  psIs("$flag = 'none'\ntry { $y = Invoke-Expression '1+' } catch { $flag = 'caught' }\nWrite-Output ('OUT:' + $flag)", null);
  psIs("$flag = 'none'\ntry { $y = [Convert]::FromBase64String('@@@') } catch { $flag = 'caught' }\nWrite-Output ('OUT:' + $flag)", null);
});

test('PS: an error outside a try ends its statement, and the script goes on (pwsh: A:old, F:1, J:1,2,3)', () => {
  psIs("$y = 'old'; $y = 'abc'.Substring(5)\nWrite-Output ('A:' + $y)", 'A:old');
  psIs("$h = @{}; $h.Add('a', 1); $h.Add('a', 2)\nWrite-Output ('F:' + $h.a)", 'F:1');
  psIs("$a = @(1, 2, 3); $a[5] = 9\nWrite-Output ('J:' + ($a -join ','))", 'J:1,2,3');
  // .Invoke() ends the block at its first error (pwsh: A:); & goes on (B:in).
  psIs("$sb = { $x = 'a'.Substring(5); 'in' }\n$r = $sb.Invoke()\nWrite-Output ('A:' + $r)", 'A:');
  psIs("$sb = { $x = 'a'.Substring(5); 'in' }\n$r = & $sb\nWrite-Output ('B:' + $r)", 'B:in');
  // try/finally passes the error on (pwsh: the statement after the try does not run).
  psIs("$s = 'a'\nfunction f { try { $q = 'x'.Substring(5) } finally { $script:s += 'f' }; $script:s += 'n' }\ntry { f } catch { $s += 'c' }\nWrite-Output ('OUT:' + $s)", 'OUT:afc');
});

test('PS: $x += in a function where $x is not its own; [void] and $i++ write nothing (pwsh: y / x|1)', () => {
  psIs("$a = 's'; function f { $a += 'y'; return $a }\n$r = f\nWrite-Output ('A:' + $r)", null);
  psIs("$l = New-Object System.Collections.ArrayList\nfunction f1 { [void]$l.Add('a'); $w = 0; $w++; return 'x' }\n$r = f1\nWrite-Output ('A:' + $r + '|' + $r.Count)", 'A:x|1');
});

test('PS: functions set through function:, and trap (pwsh: decoy; the run stops where a trap may run)', () => {
  psIs("function G { 'real' }\nSet-Item -Path function:G -Value { 'decoy' }\nWrite-Output ('OUT:' + (G))", 'OUT:decoy');
  psIs("function G { 'real' }\n$function:G = { 'decoy' }\nWrite-Output ('OUT:' + (G))", 'OUT:decoy');
  psIs("function G { 'real' }\nif ($args.Count) { Set-Item -Path function:G -Value { 'decoy' } }\nWrite-Output ('OUT:' + (G))", null);
  const { r } = lastLine(L.PsEval, "trap { $script:s = 'trapped'; continue }\n$s = 'none'\n$y = 'abc'.Substring(5)\nWrite-Output ('OUT:' + $s)");
  assert.ok(/trap/.test(r.stopped || ''), 'stopped: ' + r.stopped);
});

test('found by trying: cmdlet errors under Stop; objects handed to a cmdlet not followed; defaults; __proto__; ||', () => {
  // pwsh: caught (Get-Variable / Remove-Variable of a name not set, under -ErrorAction Stop or $ErrorActionPreference Stop).
  psIs("$f = 'none'\ntry { Get-Variable nonexist_zz -ErrorAction Stop } catch { $f = 'caught' }\nWrite-Output ('OUT:' + $f)", null);
  psIs("$ErrorActionPreference = 'Stop'\n$f = 'none'\ntry { Get-Variable nonexist_zz } catch { $f = 'caught' }\nWrite-Output ('OUT:' + $f)", null);
  // pwsh: '' / w.
  psIs("$o = [pscustomobject]@{ k = 'v' }\nif ($args.Count -gt 0) { $o | Add-Member -NotePropertyName j -NotePropertyValue 'w' }\nWrite-Output ('OUT:' + $o.j)", null);
  // node: aq (a default parameter: arguments does not alias).
  jsIs("function g(a, b = 'q') { arguments[0] = 'Z'; return a + b; }\nWScript.Echo(g('a') + '');", 'aq');
  // node: undefined / inh.
  jsIs("var p = {};\nif (" + U + ") p.__proto__ = { k: 'inh' };\nWScript.Echo(p.k + '');", null);
  // node: dflt / 1; 0 / 1.
  jsIs("var n = " + U + ";\nvar q = n || 'dflt';\nWScript.Echo(q + '');", null);
  jsIs("var n = " + U + ";\nvar t = n ?? 'nn';\nWScript.Echo(t + '');", null);
});

// ── The differential fuzzers, a slice each ──

test('fuzz: JavaScript arms grammar, a slice, against Node (no wrong value)', () => {
  const { fuzz } = require(path.join(REPO, 'scripts', 'misc', 'js_eval_fuzz.js'));
  const r = fuzz(L, { seeds: 60, start: 1, arms: true });
  assert.equal(r.summary.wrong + r.summary.unsound, 0, JSON.stringify(r.summary));
});

test('fuzz: PowerShell, a slice, against pwsh (no wrong value; skipped without pwsh)', (t) => {
  const F = require(path.join(REPO, 'scripts', 'misc', 'ps_eval_fuzz.js'));
  if (!F.havePwsh()) { t.skip('pwsh not installed'); return; }
  const r = F.fuzz(L, { seeds: 40, start: 1 });
  assert.equal(r.summary.wrong + r.summary.unsound, 0, JSON.stringify(r.summary));
});
