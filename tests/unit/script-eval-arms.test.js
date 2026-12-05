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

test('regex reader against V8: braces it does not read as V8 does are refused (node)', () => {
  // V8 reads `{0,10000000}` as a quantifier: read as text, three of them
  // cost seconds on 300 characters in one call nothing can interrupt.
  for (const p of ['a{0,10000000}a{0,10000000}a{0,10000000}b', '[^]{0,99999999}x', 'a{,5}b', 'a{ 1}', 'a{1 ,2}', 'a{}', 'a{1,2,3}', 'a{3,1}', 'a*{2}', 'a{2}{3}', '{2}']) {
    assert.equal(SE.regexShape(p, ''), null, p);
    assert.equal(SE.regexTree(p, ''), null, p);
  }
  jsIs('WScript.Echo("R:" + /a{0,10000000}a{0,10000000}a{0,10000000}b/.test(new Array(300).join("a")));', null);
  // What is read exactly still runs: a brace that is no quantifier is a character.
  for (const p of ['a{', 'a{1', '{', 'x{a}', 'a{2,5}b', 'a{01}']) assert.ok(SE.regexShape(p, ''), p);
  jsIs('WScript.Echo("R:" + /x{a}/.test("x{a}") + /a{2,5}b/.test("aaab"));', 'R:truetrue');
});

test('regex reader against V8: what it lets run, V8 runs fast on the worst subjects of its estimate (random patterns, node)', () => {
  // For each random pattern the reader accepts: a match V8 finds is never
  // wider than the reader's widest way (for a pattern with no unbounded
  // quantifier), and V8 on subjects the estimate lets run (the longest
  // within the cost cap, of each character the pattern names, with and
  // without a character that fails at the end) takes under a bound.
  let seed = 11;
  const rnd = () => { seed ^= seed << 13; seed >>>= 0; seed ^= seed >>> 17; seed ^= seed << 5; seed >>>= 0; return seed / 4294967296; };
  const pick = (a) => a[Math.floor(rnd() * a.length)];
  const digits = () => { const k = 1 + Math.floor(rnd() * 10); let s = String(1 + Math.floor(rnd() * 9)); while (s.length < k) s += Math.floor(rnd() * 10); return s; };
  const atoms = ['a', 'b', '.', '[ab]', '[^b]', '\\w', '\\s', '(?:a|ab)', '(?:a|b)', 'x', '{', '}', ',', '1'];
  const quant = () => pick(['', '', '*', '+', '?', '*?', '{2}', '{1,3}', '{2,}', '{,3}', '{ 2}', '{2 ,3}', '{3,1}', '{}', '{0,' + digits() + '}', '{' + digits() + '}', '{' + digits() + ',}', '{1,2}{2}', '*{2}']);
  const MAX = SE.makeBudget().maxRegexCost;
  const BOUND = 1000;
  let accepted = 0, timed = 0;
  for (let i = 0; i < 350; i++) {
    let p = '';
    const k = 1 + Math.floor(rnd() * 5);
    for (let j = 0; j < k; j++) p += pick(atoms) + quant();
    const flags = rnd() < 0.2 ? 'i' : '';
    let re;
    try { re = new RegExp(p, flags); /* safeRegex: builtin (test patterns) */ } catch (e) { continue; }
    const sh = SE.regexShape(p, flags);
    const tree = sh ? null : SE.regexTree(p, flags);
    if (!sh && !tree) continue;
    accepted++;
    const chars = Array.from(new Set(p.replace(/\\./g, '').split('').concat(['a', 'b', ' ']))).filter((c) => !/[()[\]^?:*+|]/.test(c));
    const subjects = [];
    for (const c of chars) for (const n of [64, 512, 4096, 32768]) { subjects.push(c.repeat(n), c.repeat(n) + '!'); }
    for (const s of subjects) {
      if (sh ? SE.regexCost(sh, s.length) > MAX : SE.regexWays(tree, s, MAX / 40) === Infinity) continue;
      if (sh && sh.unb === 0) {
        const m = new RegExp(p, flags + 'g'); /* safeRegex: builtin (test patterns) */
        let x, guard = 0;
        while ((x = m.exec(s)) && guard++ < 50) { assert.ok(x[0].length <= sh.w, p + ' matched ' + x[0].length + ' > ' + sh.w); if (!x[0].length) m.lastIndex++; }
      }
      const t0 = Date.now();
      re.test(s);
      s.replace(new RegExp(p, flags + 'g'), ''); /* safeRegex: builtin (test patterns) */
      const ms = Date.now() - t0;
      timed++;
      assert.ok(ms < BOUND, p + ' on ' + s.length + ' × ' + JSON.stringify(s[0]) + ' took ' + ms + ' ms');
    }
  }
  assert.ok(accepted > 60 && timed > 1000, accepted + ' accepted, ' + timed + ' timed');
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

test('JS conversions: text calls toString first, a number valueOf; a name is made once (node)', () => {
  const Q = "var q = { valueOf: function () { return 'http://v.example/'; }, toString: function () { return 'http://t.example/'; } };\n";
  jsIs("var p = { valueOf: function () { return 5; } };\nWScript.Echo(String(p));", '[object Object]');
  jsIs(Q + 'WScript.Echo(String(q));', 'http://t.example/');
  jsIs(Q + "WScript.Echo('http://x.example/'.concat(q));", 'http://x.example/http://t.example/');
  jsIs(Q + "WScript.Echo('a'.replace('a', q));", 'http://t.example/');
  jsIs(Q + 'WScript.Echo(encodeURIComponent(q));', 'http%3A%2F%2Ft.example%2F');
  jsIs(Q + 'WScript.Echo(`${q}`);', 'http://t.example/');
  jsIs(Q + "WScript.Echo(q + '');", 'http://v.example/');
  jsIs("var n = { valueOf: function () { return 2; } };\nWScript.Echo('abcdef'.charAt(n) + Number(n) + Number());", 'c20');
  // A name: the script's toString, called as often as the engine calls it (node: T,z / 1true3 / z4 / 1,b).
  const K = "var n = 0;\nvar q = { toString: function () { n++; return 'T'; } };\nvar m = {}; m[q] = 1; m.z = 2;\n";
  jsIs(K + 'WScript.Echo(Object.keys(m).join());', 'T,z');
  jsIs(K + "WScript.Echo('' + m[q] + (q in m) + n);", '1true3');
  jsIs(K + "delete m[q];\nWScript.Echo(Object.keys(m).join() + n);", 'z2');
  jsIs("var arr = [1, 2]; arr[{ toString: function () { return '1'; } }] = 'b';\nWScript.Echo(arr.join());", '1,b');
  // A name that cannot be made: the object is not known after.
  jsIs("var u = " + U + ";\nvar w = { toString: function () { return u ? 'A' : 'B'; } };\nvar o = { k: 'x' }; o[w] = 'y';\nWScript.Echo(Object.keys(o).join());", null);
  // An array's or a regex's own methods (node: http://evil.example/, J; a regex: R).
  jsIs("var a = ['http://a.example/']; a.toString = function () { return 'http://evil.example/'; };\nWScript.Echo('' + a);", 'http://evil.example/');
  jsIs("var c = ['x']; c.join = function () { return 'J'; };\nWScript.Echo('' + c);", 'J');
  jsIs("var r = /a/; r.toString = function () { return 'R'; };\nWScript.Echo('' + r);", null);
});

test('JS: built-ins the model does not have write what their specification has them write (node: http, wt, y, y, z, y; a reviver: y)', () => {
  jsIs("var a = ['h','t'];\nArray.prototype.push.apply(a, ['t','p']);\nWScript.Echo(a.join(''));", 'http');
  jsIs("var b = ['h','t'];\nArray.prototype.splice.call(b, 0, 1, 'w');\nWScript.Echo(b.join(''));", 'wt');
  jsIs("var b = ['x'];\nArray.prototype.unshift.call(b, 'http://y.example/');\nWScript.Echo(b[0]);", 'http://y.example/');
  jsIs("var o = {a: 'http://x.example/'};\nObject.assign(o, {a: 'http://y.example/'});\nWScript.Echo(o.a);", 'http://y.example/');
  jsIs("var p = {a: 'http://x.example/'};\nObject.defineProperty(p, 'a', {value: 'http://z.example/'});\nWScript.Echo(p.a);", 'http://z.example/');
  jsIs("var c = {u: 'http://x.example/'};\nReflect.set(c, 'u', 'http://y.example/');\nWScript.Echo(c.u);", 'http://y.example/');
  jsIs("var e = ['a','b'];\nArray.prototype.fill.call(e, 'q');\nWScript.Echo(e.join(''));", null);
  jsIs("var h = {s: 'x'};\nJSON.parse('{}', function (k, v) { h.s = 'y'; return v; });\nWScript.Echo(h.s);", null);
  // `delete arguments[i]` ends the alias (node: p; with an argument, U in an arm: not known).
  jsIs("function m(a) { delete arguments[0]; arguments[0] = 'n'; return a; }\nWScript.Echo(m('p'));", 'p');
  jsIs("function m(a) { if (" + U + ") delete arguments[0]; arguments[0] = 'n'; return a; }\nWScript.Echo(m('p'));", null);
});

test('JS arms: names added in different orders on two arms: their order is not known (node: y,x with no argument, x,y with one)', () => {
  jsIs('var u = ' + U + ";\nvar o = {};\nif (u) { o.x = 1; o.y = 2; } else { o.y = 2; o.x = 1; }\nWScript.Echo(Object.keys(o).join());", null);
  jsIs('var u = ' + U + ";\nvar o = {};\nif (u) { o.x = 1; o.y = 2; } else { o.y = 2; o.x = 1; }\nvar s = ''; for (var k in o) { s += k; }\nWScript.Echo(s);", null);
  // The same order on both: known (node: x,y,3).
  jsIs('var u = ' + U + ";\nvar o = {};\nif (u) { o.x = 1; o.y = 2; } else { o.x = 3; o.y = 4; }\no[3] = 0;\nWScript.Echo(Object.keys(o).join());", '3,x,y');
});

test('JS: a compound assignment whose value is not known still writes its target (node: n5 / n4, k0 / k5)', () => {
  jsIs('var n = 5; n -= ' + U + ";\nWScript.Echo('n' + n);", null);
  jsIs('var o = {k: 5}; o.k *= ' + U + ";\nWScript.Echo('k' + o.k);", null);
  jsIs('var u = ' + U + "; var i = u ? 1 : 0; i += 2;\nWScript.Echo('' + (i < 3 ? 'lt' : 'ge'));", null);
});

test('JS: conversions in arms not run still count; for…in passes over names the body removed (node: 2, 2, ab)', () => {
  jsIs("var cnt = 0, o = { k: 'v' }, b, t = " + U + ";\nvar kq = { toString: function () { cnt++; } };\nif (!t) { if (" + U + " < 1) if (" + U + " > 0) ; else { o['k' + " + U + "] = 'p'; if (" + U + " < 1) { b = o[kq] + (kq in o) + cnt; } } }\nWScript.Echo('R10:' + cnt);", null);
  jsIs("var cnt = 0, o = { k: 'v' };\nvar kq = { toString: function () { cnt++; return 'kq'; } };\no[kq] = 'K'; for (var k0 in o) { delete o[kq]; }\nWScript.Echo('R10:' + cnt);", 'R10:2');
  jsIs("var o = { a: 1, b: 2, c: 3 }, s = '';\nfor (var k in o) { s += k; if (k === 'a') delete o.c; o.d = 4; }\nWScript.Echo('R0:' + s);", 'R0:ab');
});

test('JS arrays: holes are not items (node: 0,2 / 0,2|1--3|3 / 0,2 / 8,,12|3 / 5)', () => {
  jsIs('var a = [1, , 3];\nWScript.Echo(Object.keys(a).join());', '0,2');
  jsIs("var b = [1, 2, 3]; delete b[1];\nWScript.Echo(Object.keys(b).join() + '|' + b.join('-') + '|' + b.length);", '0,2|1--3|3');
  jsIs('var c = []; [4, , 6].forEach(function (x, i) { c.push(i); });\nWScript.Echo(c.join());', '0,2');
  jsIs("WScript.Echo([4, , 6].map(function (x) { return x * 2; }).join() + '|' + [4, , 6].map(String).length);", '8,,12|3');
  jsIs("WScript.Echo([, 5].reduce(function (s, x) { return s + x; }) + '');", '5');
  jsIs("var d = [1, 2]; d.forEach(function (x) { d.push(x); });\nWScript.Echo(d.join());", '1,2,1,2');
  jsIs("var u = " + U + "; var e = [1, 2, 3]; if (u) delete e[1]; else e[1] = undefined;\nWScript.Echo(Object.keys(e).join());", null);
});

test('JS arms: 0 and -0 from different arms are two values (node: bad / good with no argument, the other with one)', () => {
  const tail = "\nWScript.Echo('http://' + (1/x > 0 ? 'good' : 'bad') + '.example/');";
  jsIs('var u = ' + U + ';\nvar x = u ? 0 : -0;' + tail, null);
  jsIs('var u = ' + U + '; var x = 0;\ntry { x = -0; if (u) throw 1; x = 0; } catch (e) {}' + tail, null);
  jsIs('var u = ' + U + ';\nfunction f() { if (u) return 0; return -0; }\nvar x = f();' + tail, null);
  jsIs('var u = ' + U + '; var x;\nif (u) x = 0; else x = -0;' + tail, null);
  jsIs('var u = ' + U + '; var o = {k: 0};\nif (u) o.k = -0; var x = o.k;' + tail, null);
  // What both give is still known (node: z, -Infinity, qNaN).
  jsIs('var u = ' + U + ';\nvar x = u ? 0 : -0;\nWScript.Echo(x === 0 ? "z" : "n");', 'z');
  jsIs('var x = -1 * 0;\nfunction f(a) { return a; }\nWScript.Echo("w" + (1 / f(x)));', 'w-Infinity');
  jsIs('var u = ' + U + '; var q = NaN; if (u) q = 0 / 0;\nWScript.Echo("q" + q);', 'qNaN');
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

test('PS: InvokeReturnAsIs stops at an error; StringBuilder.Length cuts; a property not followed loses its object (pwsh: aX, a,b,c, http://b.example/y)', () => {
  psIs("$t = 'z'\n$sb2 = { $script:t = 'a'; $null = 'abc'.Substring(5); $script:t = 'b' }\n$sb2.InvokeReturnAsIs()\n$t += 'X'\nWrite-Output ('OUT:' + $t)", 'OUT:aX');
  psIs("$sb = New-Object Text.StringBuilder\nforeach ($p in 'a','b','c') { [void]$sb.Append($p + ',') }\n$sb.Length = $sb.Length - 1\nWrite-Output ('OUT:' + $sb.ToString())", 'OUT:a,b,c');
  psIs("$sb3 = New-Object Text.StringBuilder\n[void]$sb3.Append('http://b.example/yy')\n$sb3.Length = $sb3.Length - 1\nWrite-Output ('OUT:' + $sb3.ToString())", 'OUT:http://b.example/y');
  psIs("$sb2 = [Text.StringBuilder]::new('ab')\nif ($args.Count) { $sb2.Length = 1 }\nWrite-Output ('OUT:' + $sb2.ToString())", null);
  // A new key size makes a new key (pwsh: False, the old key gone).
  psIs("$b = [Security.Cryptography.Aes]::Create()\n$b.Key = [byte[]](1..32)\n$b.KeySize = 256\nWrite-Output ('OUT:' + ($b.Key.Length -eq 32 -and $b.Key[0] -eq 1))", null);
});

test('PS: a prologue of guards: what follows is read, and after it what may not have run is not known (pwsh: the URL, b; a, b where reached)', () => {
  const G = (kw, n) => Array.from({ length: n }, (_, i) => (i === 7 ? 'if ($args.Count -gt 0) { ' : "if (Test-Path 'C:\\a" + i + "') { ") + kw + ' }').join('\n');
  const T = "$x = 'http://p.example/' + 's2.ps1'\nWrite-Output ('OUT:' + $x)";
  psIs(G('exit', 20) + '\n' + T, 'OUT:http://p.example/s2.ps1');
  psIs(G('throw "x"', 20) + '\n' + T, 'OUT:http://p.example/s2.ps1');
  assert.ok(lastLine(L.PsEval, 'function Main {\n' + G('return', 20) + '\n' + T + '\n}\nMain').r.text.includes("$x = 'http://p.example/s2.ps1'"));
  // After a function that may have returned early: its writes may not have happened.
  psIs("$y = 'a'\nfunction Main {\nif ($env:NOPE_Q) { return }\n$script:y = 'b'\n}\nMain\nWrite-Output ('OUT:' + $y)", null);
  // After one that may have exited: the script goes on only where it did not.
  psIs("$y = 'a'\nfunction F {\n" + G('exit', 5) + "\n$script:y = 'b'\n}\nF\nWrite-Output ('OUT:' + $y)", 'OUT:b');
  psIs("$y = 0\nforeach ($i in 1..3) {\nif ($args.Count -gt 0 -and $i -eq 2) { exit }\n$y += $i\n}\nWrite-Output ('OUT:' + $y)", 'OUT:6');
  // A finally sees the script where it exited.
  psIs("$y = 'a'\ntry {\n" + G('exit', 5) + "\n$y = 'b'\n} finally { Write-Output ('OUT:' + $y) }", null);
});

test('PS: an alias comes before a function of the same name (pwsh: False, q)', () => {
  psIs('function ft { "mine" }\n$x = ft\nWrite-Output ("OUT:" + ($x -eq "mine"))', null);
  psIs('function Get-Q { "q" }\nSet-Alias gq Get-Q\nWrite-Output ("OUT:" + (gq))', 'OUT:q');
});

test('PS: Set-Variable -Scope a number of scopes up is not followed; Local is the caller own (pwsh: b, a)', () => {
  psIs("$y = 'a'\nfunction g { Set-Variable -Name y -Value 'b' -Scope 1 }\ng\nWrite-Output ('OUT:' + $y)", null);
  psIs("$y = 'a'\nfunction g { Set-Variable -Name y -Value 'b' -Scope 0; $script:q = $y }\ng\nWrite-Output ('OUT:' + $y + $q)", 'OUT:ab');
});

test('PS: functions set through function:, and trap (pwsh: decoy; the run stops where a trap may run)', () => {
  psIs("function G { 'real' }\nSet-Item -Path function:G -Value { 'decoy' }\nWrite-Output ('OUT:' + (G))", 'OUT:decoy');
  psIs("function G { 'real' }\n$function:G = { 'decoy' }\nWrite-Output ('OUT:' + (G))", 'OUT:decoy');
  psIs("function G { 'real' }\nif ($args.Count) { Set-Item -Path function:G -Value { 'decoy' } }\nWrite-Output ('OUT:' + (G))", null);
  // Code in a string set on the drive (pwsh: code, y).
  psIs("$function:k2 = 'return ''code'''\nWrite-Output ('OUT:' + (k2))", 'OUT:code');
  psIs("foreach ($n in 'k4') { ${function:k4} = \"return 'y'\" }\nWrite-Output ('OUT:' + (k4))", 'OUT:y');
  psIs("if ($args.Count -eq 0) { $function:k3 = 'return 1' }\n$u = 'http://p.example/' + 's2.ps1'\nWrite-Output ('OUT:' + $u)", 'OUT:http://p.example/s2.ps1');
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

// ── Review round 2: each case pinned against the engines ──

test('PS switch: what may leave a case leaves the rest of the values to passes on unknowns; exit only ends the script (pwsh)', () => {
  // A guard that may only end the script: the values after it run (pwsh: the URL).
  psIs("$parts = @('http://', 'payload.example', '/stage2.ps1'); $u = ''\nswitch ($parts) { 'http://' { $u += $_; if (Test-Path 'C:\\sandbox') { exit } } default { $u += $_ } }\n$full = $u + '?id=1'\nWrite-Output ('' + $full)", 'http://payload.example/stage2.ps1?id=1');
  // break, continue, throw, -Regex, return: the value depends on the argument (pwsh: xyq / xy, aq / a, …).
  psIs("$n = $args.Count\n$s = 'xy'\nswitch (@('x', 'y')) { 'x' { if ($n) { break } } default { $s += 'q' } }\nWrite-Output ('' + $s)", null);
  psIs("$n = $args.Count\n$s = 'a'\nswitch -Regex (@('x1', 'y2')) { '^x' { if ($n) { break } } '^y' { $s += 'q' } }\nWrite-Output ('' + $s)", null);
  psIs("$n = $args.Count\n$s = 'a'\ntry { switch (@('x', 'y')) { 'x' { if ($n) { throw 'e' } } 'y' { $s += 'q' } } } catch { $s += 'c' }\nWrite-Output ('' + $s)", null);
  psIs("$n = $args.Count\n$h = @{ k = 'xy' }\nfunction f0 { switch (@('x', 'y')) { 'x' { if ($n) { return 'r' } } default { $h.k += 'q' } }; 'end' }\n$a = f0\nWrite-Output ('' + $h.k)", null);
  // A test not known: every clause may run for each value, the default too (pwsh: 2 / 0).
  psIs("$n = $args.Count\n$k = 0\nswitch ('a', 'b') { { $n } { } default { $k++ } }\nWrite-Output ('' + $k)", null);
  // A process block's return ends that item only (pwsh: 4).
  psIs("$n = 0\nfunction f { process { if ($_ -eq 2) { return }; $script:n += $_ } }\n1,2,3 | f\nWrite-Output ('' + $n)", '4');
});

test('PS throw: under SilentlyContinue or Ignore, with no try, the script goes on (pwsh: a / c, g, s, a123, k)', () => {
  psIs("$c = $args.Count -gt 0\n$ErrorActionPreference = 'SilentlyContinue'\n$u = 'a'\nif ($c) { throw 'x'; $u = 'c' }\nWrite-Output ('' + $u)", null);
  // (-ErrorAction: the preference in the function is not known, as an
  // advanced function is not told apart; pwsh: c.)
  psIs("$u = 'a'\nfunction f { [CmdletBinding()] param() throw 'x'; $script:u = 'c' }\nf -ErrorAction SilentlyContinue\nWrite-Output ('' + $u)", null);
  psIs("$u = 'a'\nfunction g { $ErrorActionPreference = 'SilentlyContinue'; throw 'x'; $script:u = 'g' }\ng\nWrite-Output ('' + $u)", 'g');
  psIs("$ErrorActionPreference = 'SilentlyContinue'\n$u = 'a'\n$sb = { throw 'x'; $script:u = 's' }\n& $sb\nWrite-Output ('' + $u)", 's');
  psIs("$ErrorActionPreference = 'SilentlyContinue'\n$u = 'a'\nforeach ($i in 1..3) { if ($i -eq 2) { throw 'x' }; $u += $i }\nWrite-Output ('' + $u)", 'a123');
  // In a try, a throw is taken whatever the preference (pwsh: k).
  psIs("$ErrorActionPreference = 'SilentlyContinue'\n$u = 'a'\ntry { throw 'x'; $u = 'b' } catch { $u = 'k' }\nWrite-Output ('' + $u)", 'k');
});

test('PS: a method that returns nothing writes nothing; a method on an object not known, any number of items (pwsh: 0, 3, True; 3)', () => {
  psIs("$l = New-Object System.Collections.ArrayList\n[void]$l.Add('h'); [void]$l.Add('i')\n$l.RemoveAt(0)\n$a = @($l.RemoveAt(0))\nWrite-Output ('' + $a.Count)", '0');
  psIs("$l = New-Object System.Collections.ArrayList\n[void]$l.Add('h')\nfunction f1 { $l.Clear(); 'abc' }\n$b = f1\nWrite-Output ('' + $b.Length)", '3');
  psIs("$l = New-Object System.Collections.ArrayList\n$c = $l.Clear()\nWrite-Output ('' + ($c -eq $null))", 'True');
  // (The list not known after an arm: the count not known; pwsh: 3.)
  psIs("$n = $args.Count\n$l = New-Object System.Collections.ArrayList\n[void]$l.Add('h')\nif ($n) { [void]$l.Add('x') }\nfunction f1 { $l.RemoveAt(0); return 'abc' }\n$a = f1\nWrite-Output ('' + $a.Length)", null);
});

test('PS: break or continue that may leave a function for a loop around its call stops the run; one consumed inside does not (pwsh: arr, a13)', () => {
  const b = SE.makeBudget({ maxSteps: 2000000, ms: 20000 });
  const r = L.PsEval.run(["$c = $args.Count -gt 0\nfunction f { if ($c) { break } }\n$u = 'a'\nforeach ($i in 1..2) { f; $u += 'x' }\nWrite-Output ('' + $u)"], b)[0];
  assert.match(String(r.stopped), /break or continue leaves a function/);
  psIs("$u = 'a'\nfunction f { foreach ($j in 1,2) { break }; 'r' }\nforeach ($i in 1..2) { $r = f; $u += $r }\nWrite-Output ('' + $u)", 'arr');
  psIs("$u = 'a'\n(1..3).ForEach({ if ($_ -eq 2) { return }; $script:u += $_ })\nWrite-Output ('' + $u)", 'a13');
});

test('PS aliases follow scopes; one an arm or a loop on unknowns sets is not known (pwsh: F, F, F, F, G, F; not known where it differs)', () => {
  const head = "$c = $args.Count -gt 0\nfunction f { 'F' }\nfunction g { 'G' }\n";
  psIs(head + "function setup { Set-Alias f g }\nsetup\nWrite-Output ('' + (f))", 'F');
  psIs(head + "& { Set-Alias f g }\nWrite-Output ('' + (f))", 'F');
  psIs(head + "Set-Alias f g\nRemove-Item alias:f\nWrite-Output ('' + (f))", 'F');
  psIs(head + "Set-Alias f g\n& { Remove-Alias f }\nWrite-Output ('' + (f))", 'F');
  psIs(head + "$alias:f = 'g'\nWrite-Output ('' + (f))", 'G');
  psIs(head + "Set-Alias f g\nfunction s1 { Set-Alias f f2; Remove-Item alias:f; f }\nfunction f2 { 'F2' }\n$z = s1\nWrite-Output ('' + (f))", 'G');
  psIs(head + "if ($c) { Set-Alias f g }\nWrite-Output ('' + (f))", null);
  psIs(head + "foreach ($i in $args) { Set-Alias f g }\nWrite-Output ('' + (f))", null);
  psIs(head + "if ($c) { if ($c) { if ($c) { if ($c) { if ($c) { Set-Alias f g } } } } }\nWrite-Output ('' + (f))", null);
  // A function code not run may define (past the depth arms run to): not known (pwsh: F / G).
  psIs(head + "if ($c) { if ($c) { if ($c) { if ($c) { if ($c) { function f { 'X' } } } } } }\nWrite-Output ('' + (f))", null);
});

test('JS: a conversion calls Function, eval or a callback on a place of its own: no fault (node: the URL)', () => {
  for (const hook of ['toString: Function', 'valueOf: Function', 'toString: eval', 'toString: Function.prototype.bind']) {
    const b = SE.makeBudget({ maxSteps: 2000000, ms: 20000 });
    const r = L.JsEval.run(["var u = 'http://payload.example/' + 'stage2.ps1';\nvar o = { " + hook + " };\ntry { var s = '' + o; } catch (e) { }\nvar a = [1]; a.join = Function;\ntry { s = a + ''; } catch (e) { }\nWScript.Echo('' + u);"], b)[0];
    assert.ok(r.text.includes("WScript.Echo('http://payload.example/stage2.ps1')") || r.text.includes("var u = 'http://payload.example/stage2.ps1'"), hook + ': ' + r.text);
  }
  // Function with arguments that are not text may throw (node: SyntaxError).
  jsIs("var r = 'a';\ntry { r += [1,2].map(Function).length; } catch (e) { r += 'E'; }\nWScript.Echo(r);", null);
});

test('JS: == with null or undefined converts nothing; a tag gets its values unconverted; RegExp with an unknown flag may throw (node)', () => {
  jsIs("var u = 'http://real.example/p';\nvar cfg = { toString: function () { u = 'http://decoy.example/d'; return 'c'; } };\nif (cfg != null) { var x = 1; }\nWScript.Echo('' + u);", 'http://real.example/p');
  jsIs("var n = 0;\nvar a = { valueOf: function () { n++; return 1; } };\nvar r = (a == null) || (a != undefined) || (null == a);\nWScript.Echo('=' + n);", '=0');
  jsIs("var n = 0;\nvar a = { valueOf: function () { n++; return 1; } };\nvar r = (a == true) + '' + (a == '1');\nWScript.Echo(r + n);", 'truetrue2');
  jsIs("var t = function () { return 'T'; };\nvar q = 0;\nvar o = { toString: function () { q++; return 'x'; } };\nvar w = t`a${o}b`;\nWScript.Echo('=' + q + w);", '=0T');
  jsIs("var g = function (s, v) { return typeof v; };\nWScript.Echo(g`a${{}}b`);", 'object');
  jsIs("var n = 0;\ntry { var r = new RegExp('a', 'zz'); n = 5; } catch (e) { n = -1; }\nWScript.Echo('=' + n);", null);
});

test('JS defineProperty, assign, freeze: the property they name; refused writes not followed (node)', () => {
  const tail = "\nWScript.Echo('=' + r);";
  const cases = [
    ["var o = {}; Object.defineProperty(o, 'x', { value: 1 }); r += o.x;", '=1'],
    ["var o = {}; Object.defineProperty(o, 'x', { value: 1 }); o.x = 2; r += o.x;", null],
    ["var o = {}; Object.defineProperty(o, 'x', { value: 1, writable: true, enumerable: true, configurable: true }); o.x = 2; r += o.x + Object.keys(o).join();", '=2x'],
    ["var P = {}; Object.defineProperty(P, 'x', { value: 'p' }); function C() {} C.prototype = P; var c = new C(); c.x = 'q'; r += c.x;", null],
    ["var t = {k: 0}; Object.assign(t, {a: 'x'}, null, {b: 'y', a: 'z'}); r += t.a + t.b + t.k + Object.keys(t);", '=zy0k,a,b'],
    ["var o = {}; Object.defineProperty(o, 'toString', { value: function () { r += 'T'; return 's'; } }); r += o + '';", '=s'],
    ["var o = {}; Reflect.defineProperty(o, 'x', { value: 'R', enumerable: true }); r += o.x + Object.keys(o);", '=Rx'],
    ["var o = {}; Reflect.set(o, 'x', 'S'); r += o.x;", '=S'],
    ["var o = {a: 'h'}; Object.freeze(o); o.a = 'x'; o.b = 'y'; r += o.a + o.b;", null],
    ["var a = ['h', 't']; Object.freeze(a); a[0] = 'q'; r += a.join();", null],
    ["var o = {}; var d = {}; d.value = 'A'; d.enumerable = true; Object.defineProperty(o, 'x', d); r += o.x + Object.keys(o);", '=Ax'],
    // A write the engine refuses (not writable, frozen, an accessor's):
    // not known, as the mark may come from an arm (node: 1, p, hundefined,
    // h,t above). An accessor: its getter and setter run as arms.
    ["var n = 0; var o = {}; Object.defineProperty(o, 'x', { set: function (v) { n = v; } }); o.x = 5; r += n;", null],
    ["var n = 0; var o = {}; Object.defineProperty(o, 'x', { get: function () { n++; return 'g'; } }); var a = o.x; r += n;", null],
    // Not enumerable: the names not listed (node: 0{}); in an arm: not known.
    ["var o = {}; Object.defineProperty(o, 'x', { value: 1 }); r += Object.keys(o).length + JSON.stringify(o);", null],
    ["var u = WScript.Arguments.length; var o = {}; if (u) Object.defineProperty(o, 'x', { value: 1 }); o.x = 2; r += o.x;", null],
    // A reviver and a replacer run as arms; arguments not known (node: 9, 3, 3).
    ["var o = {x: 1}; JSON.parse('{\"a\":[1,2]}', function (k, v) { if (k === 'a') o.x = 9; return v; }); r += o.x;", null],
    ["var c = 0; JSON.parse('{\"a\":1}', function () { c = arguments.length; return 1; }); r += c;", null],
  ];
  for (const [src, want] of cases) jsIs("var r = '';\n" + src + tail, want);
});

test('JS: what the script converts no longer reaches every global; Object(o) is o (node: http, =100)', () => {
  const dec = "var k = [107,119,119,115,61,50,50,115,100,124,111,114,100,103,49,104,123,100,112,115,111,104,50,118,119,100,106,104,53,49,115,118,52], c = '';\nfor (var i = 0; i < k.length; i++) c += String.fromCharCode(k[i] - 3);\nWScript.Echo('' + c);";
  jsIs("function Url(parts) { this.parts = parts; }\nUrl.prototype.toString = function () { return this.parts.join(''); };\nvar u = WScript.Arguments.length;\nvar junk = [];\nif (u) junk.push('a');\nvar j = junk + '';\n" + dec, 'http://payload.example/stage2.ps1');
  jsIs("var u = WScript.Arguments.length;\nvar o = {};\no.toString = u ? function () { return 'a'; } : function () { return 'b'; };\nvar y = u + o;\nWScript.Echo(String.fromCharCode(104, 116, 116, 112));", 'http');
  jsIs("var cfg = JSON.parse('{\"a\":1}', function (k, v) { return v; });\nWScript.Echo(String.fromCharCode(104, 116, 116, 112));", 'http');
  jsIs("var s = JSON.stringify({a: 1}, function (k, v) { return v; });\nWScript.Echo(String.fromCharCode(104, 116, 116, 112));", 'http');
  // A conversion that writes, of an array no longer known: what it writes, not known (node: a / ab).
  jsIs("var n = 'a';\nfunction T() {} T.prototype.toString = function () { n += 'b'; return 'x'; };\nvar j = []; if (WScript.Arguments.length) j.push(new T());\nvar s = j + '';\nWScript.Echo('' + n);", null);
  jsIs("var n = 0;\nvar o = { valueOf: function () { n++; return 100; } };\nWScript.Echo('=' + (Object(o) * 1 + n - 1));", '=100');
});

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

test('cost: nested loops on unknowns around a call that may throw, and long prologues of guards, stay linear (hostile-scripts.js COST)', () => {
  const { COST } = require(path.join(REPO, 'tests', 'helpers', 'hostile-scripts.js'));
  for (const [name, c] of Object.entries(COST)) {
    const b = SE.makeBudget({ ms: 20000 });
    const r = (c.lang === 'ps' ? L.PsEval : L.JsEval).run([c.src()], b)[0];
    assert.equal(r.stopped, null, name + ': ' + r.stopped);
    assert.ok(b.steps <= c.maxSteps, name + ': ' + b.steps + ' steps, more than ' + c.maxSteps);
    assert.ok(r.text.includes(c.want), name + ': ' + c.want + ' not resolved');
  }
});
