#!/usr/bin/env node
'use strict';
// js_eval_fuzz.js — differential fuzzing of the JavaScript evaluator
// (JsEval, src/decoders/jscript-obfuscation.js) against Node.
//
//   node scripts/misc/js_eval_fuzz.js                 # seeds 1..400
//   node scripts/misc/js_eval_fuzz.js 1000 1          # 1000 seeds from 1
//   node scripts/misc/js_eval_fuzz.js 200 1 --big     # loops long enough to be cut short
//   node scripts/misc/js_eval_fuzz.js 400 1 --labels  # labelled loops and blocks too
//   node scripts/misc/js_eval_fuzz.js 400 1 --ext     # closures, constructors, try/finally, recursion,
//                                                     # nesting past the arms' depth, built-ins replaced,
//                                                     # `arguments`, aliases, string and regex methods
//   node scripts/misc/js_eval_fuzz.js 400 1 --arms    # arrays changed in place in arms, primitives' `this`,
//                                                     # `finally` by way out, early returns, `?:` / `&&` with
//                                                     # writes, a memoising decoder, `with`, `arguments`, …
//   node scripts/misc/js_eval_fuzz.js 400 1 --math    # Math.sin / cos / atan2 / log, pow, round, …,
//                                                     # isFinite on edge values, and arithmetic on them
//   node scripts/misc/js_eval_fuzz.js 400 1 --ext --vs /path/to/main   # and another tree, seed by seed
//   node scripts/misc/js_eval_fuzz.js 400 1 --json out.json   # each seed's outcome
//   node scripts/misc/js_eval_fuzz.js 1 18 --show    # one seed: the program, Node's line, the evaluator's
//   node scripts/misc/js_eval_fuzz.js 400 1 --keep dir         # write each wrong program there
//   REPO=/path/to/other/tree node scripts/misc/js_eval_fuzz.js # another tree's evaluator
//
// Each seed makes a small inert program: string and array building,
// branches, loops, `switch`, `try`, labels, functions, on
// `WScript.Arguments.length`, which the evaluator does not know. It ends
// with a few `WScript.Echo(…)` lines, one value each. Node runs it (in
// `vm`, with that length 0) and prints them; the evaluator runs it and
// writes the script back. Each final `WScript.Echo(…)` that comes back
// as one literal is a value the evaluator claims to know: it must be the
// value Node printed there (the value holds for every length, so it
// holds for 0). "wrong" counts the values where it is not. Node also
// runs it with a length of 1: "unsound" counts the values where the
// evaluator gave Node's value for 0, but Node prints another for 1 (the
// value depends on what the evaluator does not know, and the evaluator
// was right by chance). A value the evaluator leaves unresolved is
// neither, only unresolved. The summary counts values (`values`,
// `resolved`) and programs (`total`, `progsResolved`: those with a value
// resolved).
//
// `--math`: the engine of the second run (length 1) is another engine:
// its Math.sin, cos, atan2 and log are off by up to four units in the
// last place, at random, where ECMAScript does not fix the result. A
// value the evaluator knows must hold on every engine: one that differs
// there is "unsound".
//
// `--vs <tree>` runs another tree's evaluator on the same programs and
// counts, besides each tree's own, the values where this tree is wrong
// (or unsound) and the other right or unresolved ("worse"), and the
// reverse ("better"); and those right here and unresolved there
// ("gained"), and the reverse ("lost").
//
// Nothing here runs a sample: the programs are generated and print
// strings only.

const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');

let BIG = false, LABELS = false, EXT = false, ARMS = false, MATH = false;

let rnd;
function rng(seed) {
  let s = seed >>> 0 || 1;
  return () => { s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0; return s / 4294967296; };
}
const pick = (a) => a[Math.floor(rnd() * a.length)];
const U = () => pick(['WScript.Arguments.length == 0', 'WScript.Arguments.length > 0', 'WScript.Arguments.length < 1']);
let fnN = 0, lblN = 0;

// The statements, as first written (`--labels` adds labelled loops and
// blocks, `break label`, and a call the evaluator does not know that
// throws in Node, `WScript.Probe()`, with other odds: other programs
// per seed).
function stmt(d, inLoop, inFn, labels) {
  if (ARMS) return stmtA(d, inLoop, inFn, labels);
  if (EXT) return stmtX(d, inLoop, inFn, labels);
  if (LABELS) return stmtL(d, inLoop, inFn, labels);
  const opts = ["a += '" + pick('xyz') + "';", "arr.push('" + pick('pq') + "');", "o.k = '" + pick('mn') + "';", "b = a + '" + pick('12') + "';", "o.k += 'r';", 'arr.pop();', 'arr.reverse();', 'delete o.k;'];
  const r = rnd();
  if (d > 3 || r < 0.45) return pick(opts);
  if (r < 0.55) return 'if (' + U() + ') { ' + block(d + 1, inLoop, inFn, labels) + ' } else { ' + block(d + 1, inLoop, inFn, labels) + ' }';
  if (r < 0.62 && inLoop) return 'if (' + U() + ') ' + pick(['break;', 'continue;']);
  if (r < 0.65 && inFn) return 'if (' + U() + ') return a;';
  if (r < 0.70) { const v = 'i' + d; const n = BIG && rnd() < 0.3 ? 2000000 : 1 + Math.floor(rnd() * 3); return 'for (var ' + v + ' = 0; ' + v + ' < ' + n + '; ' + v + '++) { ' + block(d + 1, true, inFn, labels) + ' }'; }
  if (r < 0.75) { const v = 'w' + d; return 'var ' + v + ' = 0; while (true) { ' + v + '++; if (' + v + ' > ' + (BIG && rnd() < 0.3 ? 1500000 : 2) + ') break; ' + block(d + 1, true, inFn, labels) + ' }'; }
  if (r < 0.80) return 'switch (WScript.Arguments.length) { case 0: ' + block(d + 1, inLoop, inFn, labels) + ' break; case 1: ' + block(d + 1, inLoop, inFn, labels) + ' default: ' + block(d + 1, inLoop, inFn, labels) + ' }';
  if (r < 0.85) return 'try { ' + block(d + 1, inLoop, inFn, labels) + (rnd() < 0.5 ? ' if (' + U() + ") throw 'e';" : '') + " } catch (e) { a += 'c'; }";
  if (r < 0.90 && !inFn) { const f = 'f' + (fnN++); return 'function ' + f + '() { ' + block(d + 1, false, true, labels) + " return a; } a = " + f + "() + '';"; }
  if (r < 0.95) return 'for (var k' + d + ' in o) { ' + block(d + 1, true, inFn, labels) + ' }';
  return pick(opts);
}

function stmtL(d, inLoop, inFn, labels) {
  const opts = ["a += '" + pick('xyz') + "';", "arr.push('" + pick('pq') + "');", "o.k = '" + pick('mn') + "';", "b = a + '" + pick('12') + "';", "o.k += 'r';", 'arr.pop();', 'arr.reverse();', 'delete o.k;', 'WScript.Probe();'];
  const r = rnd();
  if (d > 3 || r < 0.42) return pick(opts);
  if (r < 0.52) return 'if (' + U() + ') { ' + block(d + 1, inLoop, inFn, labels) + ' } else { ' + block(d + 1, inLoop, inFn, labels) + ' }';
  if (r < 0.58 && inLoop) return 'if (' + U() + ') ' + pick(['break;', 'continue;']);
  if (r < 0.60 && labels.length) return 'if (' + U() + ') break ' + pick(labels) + ';';
  if (r < 0.63 && inFn) return 'if (' + U() + ') return a;';
  if (r < 0.68) {
    const v = 'i' + d;
    const n = BIG && rnd() < 0.3 ? 2000000 : 1 + Math.floor(rnd() * 3);
    const lb = rnd() < 0.3 ? 'L' + (lblN++) : null;
    return (lb ? lb + ': ' : '') + 'for (var ' + v + ' = 0; ' + v + ' < ' + n + '; ' + v + '++) { ' + block(d + 1, true, inFn, lb ? labels.concat(lb) : labels) + ' }';
  }
  if (r < 0.73) {
    const v = 'w' + d;
    return 'var ' + v + ' = 0; while (true) { ' + v + '++; if (' + v + ' > ' + (BIG && rnd() < 0.3 ? 1500000 : 2) + ') break; ' + block(d + 1, true, inFn, labels) + ' }';
  }
  if (r < 0.78) return 'switch (WScript.Arguments.length) { case 0: ' + block(d + 1, inLoop, inFn, labels) + ' break; case 1: ' + block(d + 1, inLoop, inFn, labels) + ' default: ' + block(d + 1, inLoop, inFn, labels) + ' }';
  if (r < 0.84) return 'try { ' + block(d + 1, inLoop, inFn, labels) + (rnd() < 0.5 ? ' if (' + U() + ") throw 'e';" : '') + " } catch (e) { a += 'c'; }";
  if (r < 0.86) { const lb = 'B' + (lblN++); return lb + ': { ' + block(d + 1, inLoop, inFn, labels.concat(lb)) + ' }'; }
  if (r < 0.90 && !inFn) { const f = 'f' + (fnN++); return 'function ' + f + '() { ' + block(d + 1, false, true, []) + " return a; } a = " + f + "() + '';"; }
  if (r < 0.95) return 'for (var k' + d + ' in o) { ' + block(d + 1, true, inFn, labels) + ' }';
  return pick(opts);
}
// The extended statements (`--ext`): the shapes a hostile review found
// wrong. A closure with private state (`C`), objects a constructor made
// with state of their own (`F`, kept in `keep`), a `try … finally`
// around a call the evaluator does not know (`fin`), recursion (`rec`),
// branches nested past the depth arms run to, built-ins replaced in a
// branch (`String.fromCharCode`, `unescape`, a prototype's method), a
// bound function over a closure (`G`), `arguments`, a second name for
// the array and the object, string and regex methods.
function stmtX(d, inLoop, inFn, labels) {
  const opts = ["a += '" + pick('xyz') + "';", "arr.push('" + pick('pq') + "');", "o.k = '" + pick('mn') + "';", "b = a + '" + pick('12') + "';",
    "o.k += 'r';", 'arr.pop();', 'arr.reverse();', 'delete o.k;',
    "C.add('" + pick('qw') + "');", "C.add(C.get().length > 3 ? 'L' : 'S');", "var t" + d + " = new F('" + pick('uv') + "'); keep.push(t" + d + "); t" + d + ".set('z');",
    'fin();', 'rec(' + (1 + Math.floor(rnd() * 3)) + ');', 'G();', "a += pickArg('" + pick('jk') + "', '" + pick('lm') + "');",
    "al.push('" + pick('de') + "');", "ob.k = '" + pick('fg') + "';",
    "a = a.replace(/[xy]/g, '" + pick('XY') + "');", "b = a.split('').reverse().join('');", "b = a.slice(1) + a.charAt(0);",
    "if (/z/.test(a)) b += 'T';", "a = a.length > 6 ? a.substr(0, 3) : a;",
    "String.fromCharCode = function () { return '" + pick('QR') + "'; };", "unescape = function () { return 'U'; };",
    "String.prototype.twice = function () { return this + this; };", 'WScript.Probe();'];
  const r = rnd();
  if (d > (+process.env.FZ_DEPTH || 3) || r < 0.42) return pick(opts);
  if (r < 0.50) return 'if (' + U() + ') { ' + block(d + 1, inLoop, inFn, labels) + ' } else { ' + block(d + 1, inLoop, inFn, labels) + ' }';
  if (r < 0.53) {
    // Nested past the depth the evaluator runs arms to.
    const n = 10 + Math.floor(rnd() * 6);
    return ('if (' + U() + ') { ').repeat(n) + pick(opts) + ' }'.repeat(n);
  }
  if (r < 0.58 && inLoop) return 'if (' + U() + ') ' + pick(['break;', 'continue;']);
  if (r < 0.61 && inFn) return 'if (' + U() + ') return a;';
  if (r < 0.66) { const v = 'i' + d; const n = BIG && rnd() < 0.3 ? 2000000 : 1 + Math.floor(rnd() * 3); return 'for (var ' + v + ' = 0; ' + v + ' < ' + n + '; ' + v + '++) { ' + block(d + 1, true, inFn, labels) + ' }'; }
  if (r < 0.70) { const v = 'w' + d; return 'var ' + v + ' = 0; while (true) { ' + v + '++; if (' + v + ' > ' + (BIG && rnd() < 0.3 ? 1500000 : 2) + ') break; ' + block(d + 1, true, inFn, labels) + ' }'; }
  if (r < 0.74) return 'switch (WScript.Arguments.length) { case 0: ' + block(d + 1, inLoop, inFn, labels) + ' break; case 1: ' + block(d + 1, inLoop, inFn, labels) + ' default: ' + block(d + 1, inLoop, inFn, labels) + ' }';
  if (r < 0.79) return 'try { ' + block(d + 1, inLoop, inFn, labels) + (rnd() < 0.5 ? ' if (' + U() + ") throw 'e';" : '') + " } catch (e) { a += 'c'; }";
  if (r < 0.83) return 'try { ' + block(d + 1, inLoop, inFn, labels) + ' } finally { ' + block(d + 1, inLoop, inFn, labels) + ' }';
  if (r < 0.88 && !inFn) { const f = 'f' + (fnN++); return 'function ' + f + '() { ' + block(d + 1, false, true, labels) + " return a; } a = " + f + "() + '';"; }
  if (r < 0.93) return 'for (var k' + d + ' in o) { ' + block(d + 1, true, inFn, labels) + ' }';
  return pick(opts);
}

// The statements of `--arms`: what reviews of the arms found wrong past
// the `--ext` grammar. Arrays changed in place in an arm (`sort`, with a
// comparator, `reverse`, `splice`, `shift`); a prototype method on a
// primitive's `this`; a `finally` whose writes differ by the way out; a
// call that returns early after making an object or a closure (`mk`,
// `mc`); `?:`, `&&`, `||` and `||=` with writes in their parts; a
// memoising decoder (`cd`) called in arms; a `try` around a call not
// known; an object's names in order; `arguments` aliasing a parameter;
// `with`; `toString` / `valueOf` of the script's own; a prototype
// written after `new`; a call through a key not known; a write by a key
// known in part; a regular expression with several unbounded
// quantifiers; a bound function's text.
function stmtA(d, inLoop, inFn, labels) {
  // (`t` is the argument count, `t2` one of two strings by it: tests on a
  // variable; `z` 0 or -0; `tq` / `nq` objects with their own
  // conversions; `kq` a key with its own `toString`, counting its calls.)
  const more = [
    "z = t ? 0 : -0;", "if (t) z = -0; else z = 0;", "try { z = -0; if (t) throw 1; z = 0; } catch (e) { }", "z = nz();",
    "b = 1 / z > 0 ? 'P' : 'N';", "b = (Object.is(z, -0) ? 'm' : 'p') + (z === 0 ? 'Z' : 'X');",
    "b = String(tq);", "b = 'x'.concat(tq);", "b = 'a'.replace('a', tq);", "b = encodeURIComponent(tq);", "b = `${tq}`;", "b = tq + '';", "b = [tq, 1].join();",
    "b = String(nq) + (nq * 2);", "b = 'abcdef'.charAt(nq);", "o[kq] = 'K'; b = Object.keys(o).join() + cnt;", "b = o[kq] + (kq in o) + cnt;", "delete o[kq]; b = cnt + '';",
    "if (t2) { a += t2; }", "if (!t) { a += 'n'; } else { a += 'y'; }", "if (t === 0) b = 'zero';", "if (t2 == null) b = 'nul';",
    "var q1 = 0; while (q1 < t) { q1++; var q2 = 0; while (q2 < t) { q2++; a = tf(a); } }", "for (var ka in WScript.Arguments) { for (var kb in WScript.Arguments) { a = tf(a); } }",
    "b = pg();", "a = pr(a);",
    "var hh = [1, , 3]; b = Object.keys(hh).join() + (1 in hh);", "var dd = [1, 2, 3]; if (t) delete dd[1]; b = Object.keys(dd).join();",
    "var ap = ['h', 't']; Array.prototype.push.apply(ap, ['t', 'p']); b = ap.join('');", "var oa = { u: 'x' }; Object.assign(oa, { u: 'y' }); b = oa.u;",
    "var nn = 5; nn -= t; b = 'n' + nn;", "var ii = t ? 1 : 0; ii += 2; b = ii < 3 ? 'lt' : 'ge';", "o.c = 4; o.c *= t; b = '' + o.c;", "var jj = t2 ? 1 : 0; jj++; b = jj > 1 ? 'G' : 'L';",
    // Conversions whose hooks write (`hw`), of an array that arms leave
    // not known (`ja`); `== null` on objects; a tagged template; getters
    // and setters, data properties, freeze and assign through the
    // built-ins; JSON with a callback.
    "b = hw + '';", "b = String(hw) + cnt;", "o[hw] = 1; b = '' + cnt;", "if (hw == null) b = 'N';", "if (hw != undefined) b += 'D';", "b = (hw == 'H') + '' + cnt;",
    "if (t) ja.push(1); b = ja + '' + cnt;", "b = tg`x${hw}y${a}`;",
    "b = gp.v;", "gp.v = '" + pick('ST') + "';", "b = Object.keys(gp).join() + cnt;",
    "Object.defineProperty(o, 'k', { value: '" + pick('DE') + "' });", "Object.defineProperty(o, 'd', { value: '" + pick('FG') + "', enumerable: " + pick(['true', 'false']) + ", writable: true, configurable: true });",
    "Object.defineProperty(o, 'g', { get: function () { cnt++; return 'gg'; }, configurable: true });", "Object.assign(o, { k: 'as', j: t2 });", "Object.freeze(o);", "Object.freeze(arr);",
    "b = JSON.stringify({ x: a }, function (k, v) { cnt++; return v; });", "JSON.parse('{\"x\":1}', function (k, v) { a += 'j'; return v; });",
  ];
  if (rnd() < 0.35) {
    const r0 = rnd();
    if (r0 < 0.12 && d < 3) return 'if (' + pick(['t', '!t', 't === 0', 't2', 't > 0']) + ') { ' + block(d + 1, inLoop, inFn, labels) + ' } else { ' + block(d + 1, inLoop, inFn, labels) + ' }';
    return pick(more);
  }
  const opts = ["a += '" + pick('xyz') + "';", "arr.push('" + pick('pq') + "');", "o.k = '" + pick('mn') + "';", "b = a + '" + pick('12') + "';",
    'arr.sort();', 'arr.sort(function (p, q) { return p < q ? 1 : -1; });', 'arr.reverse();', 'arr.splice(0, 1);', 'arr.shift();', "arr.unshift('u');",
    'b = a.tw();', 'b = (5).inc() + "";', 'b = a.ty();', 'b = fz();', 'mk(); b = G.v;', 'mc(); b = getS();',
    "b = " + U() + " ? (a += 'T') : (a += 'F');", "(" + U() + ") && (o.k = 'and');", "(" + U() + ") || arr.push('or');", "o.j ||= '" + pick('rs') + "';",
    'b = cd(' + Math.floor(rnd() * 3) + ');', "a += cd(1) + cd(2);",
    "try { o.k = 'x'; WScript.Probe(); o.k = 'y'; } catch (e) { b = o.k; }",
    'o[2] = 1; o[1] = 1; b = Object.keys(o).join();', "b = al('q');", "with (o) { k = 'w'; }", "b = '' + tv + (pv + 1);",
    "Pc.prototype.q = 'p2'; b = pi.q;", 'ft[WScript.Arguments.length]();', "o['k' + WScript.Arguments.length] = 'p'; b = o.k0 + '|' + o.k;",
    "b = /\\w+ *x+ *y/.test(a + ' xx y') + '';", 'b = (function () {}).bind().toString();', "b = (o.k === 'v' ? 'V' : 'W') + (arr.length > 2 ? 'L' : 'S');",
    'WScript.Probe();'];
  const r = rnd();
  if (d > 3 || r < 0.42) return pick(opts);
  if (r < 0.54) return 'if (' + U() + ') { ' + block(d + 1, inLoop, inFn, labels) + ' } else { ' + block(d + 1, inLoop, inFn, labels) + ' }';
  if (r < 0.60) return 'if (' + U() + ') { ' + block(d + 1, inLoop, inFn, labels) + ' }';
  if (r < 0.63 && inLoop) return 'if (' + U() + ') ' + pick(['break;', 'continue;']);
  if (r < 0.66 && inFn) return 'if (' + U() + ') return a;';
  if (r < 0.71) { const v = 'i' + d; return 'for (var ' + v + ' = 0; ' + v + ' < ' + (1 + Math.floor(rnd() * 3)) + '; ' + v + '++) { ' + block(d + 1, true, inFn, labels) + ' }'; }
  if (r < 0.75) return 'switch (WScript.Arguments.length) { case 0: ' + block(d + 1, inLoop, inFn, labels) + ' break; case 1: ' + block(d + 1, inLoop, inFn, labels) + ' default: ' + block(d + 1, inLoop, inFn, labels) + ' }';
  if (r < 0.81) return 'try { ' + block(d + 1, inLoop, inFn, labels) + (rnd() < 0.5 ? ' if (' + U() + ") throw 'e';" : '') + " } catch (e) { a += 'c'; }";
  if (r < 0.85) return 'try { ' + block(d + 1, inLoop, inFn, labels) + ' } finally { ' + block(d + 1, inLoop, inFn, labels) + ' }';
  if (r < 0.90 && !inFn) { const f = 'f' + (fnN++); return 'function ' + f + '() { ' + block(d + 1, false, true, labels) + " return a; } a = " + f + "() + '';"; }
  if (r < 0.94) return 'for (var k' + d + ' in o) { ' + block(d + 1, true, inFn, labels) + ' }';
  return pick(opts);
}

function block(d, inLoop, inFn, labels) {
  const n = 1 + Math.floor(rnd() * 3);
  const out = [];
  for (let i = 0; i < n; i++) out.push(stmt(d, inLoop, inFn, labels));
  return out.join(' ');
}
// Numbers for `--math`: edges of the functions, of the conversions, of
// ToInt32 and of the sign of zero.
const MLITS = ['0', '-0', '1', '-1', '2', '0.5', '-0.5', '3', '549', '702', '1e-300', '5e-324', '-5e-324', '1e308', '4294967296', '4294967297', '1e10',
  '3.141592653589793', 'NaN', 'Infinity', '-Infinity', "'3'", "''", 'null', 'undefined', 'true', '[]', '[2]', String(0.5 - Math.pow(2, -54)), String(Math.pow(2, -54) - 0.5),
  '1e-17', '-1e-17', '2.5', '-2.5', '0.1', '1e16', 'WScript.Arguments.length'];
function mexpr(d) {
  if (d > 3 || rnd() < 0.2) return pick(MLITS);
  const r = rnd();
  if (r < 0.35) return 'Math.' + pick(['sin', 'cos', 'log', 'round', 'floor', 'ceil', 'trunc', 'abs', 'sign', 'sqrt']) + '(' + mexpr(d + 1) + ')';
  if (r < 0.45) return 'Math.' + pick(['atan2', 'pow', 'min', 'max']) + '(' + mexpr(d + 1) + ', ' + mexpr(d + 1) + ')';
  if (r < 0.5) return 'Math.pow(' + mexpr(d + 1) + ', ' + pick(['2', '3', '-1', '-2', '0', '0.5', '64', '65']) + ')';
  if (r < 0.8) return '(' + mexpr(d + 1) + ' ' + pick(['+', '-', '*', '/', '%', '<', '>', '<=', '>=', '==', '===', '!=', '|', '&', '^', '<<', '>>', '>>>']) + ' ' + mexpr(d + 1) + ')';
  if (r < 0.88) return pick(['-', '+', '~', '!', 'typeof ']) + '(' + mexpr(d + 1) + ')';
  if (r < 0.93) return pick(['isFinite', 'isNaN', 'String']) + '(' + mexpr(d + 1) + ')';
  if (r < 0.97) return '(' + mexpr(d + 1) + ' ? ' + mexpr(d + 1) + ' : ' + mexpr(d + 1) + ')';
  return "['a','b','c'][" + mexpr(d + 1) + ']';
}
// The second engine of `--math` (see above): a Math whose sin, cos, log
// and atan2 are off by up to four units in the last place, at random,
// where ECMAScript does not fix the result. Seeded per program.
function otherMath(seed) {
  let s = seed >>> 0 || 1;
  const r = () => { s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0; return s / 4294967296; };
  const f = new Float64Array(1), u = new BigInt64Array(f.buffer);
  const off = (v) => { if (!Number.isFinite(v) || Math.abs(v) < 1e-300) return v; f[0] = v; u[0] += BigInt(Math.floor(r() * 9) - 4); return f[0]; };
  const M = {};
  for (const k of Object.getOwnPropertyNames(Math)) M[k] = Math[k];
  M.sin = (x0) => { const x = Number(x0); return off(Math.sin(x)); };
  M.cos = (x0) => { const x = Number(x0); return x === 0 ? Math.cos(x) : off(Math.cos(x)); };
  M.log = (x0) => { const x = Number(x0); return x === 1 ? Math.log(x) : off(Math.log(x)); };
  M.atan2 = (y, x) => off(Math.atan2(y, x));
  return M;
}
function prog() {
  fnN = 0; lblN = 0;
  if (MATH) {
    const out = [];
    let src = '';
    for (let i = 0; i < 6; i++) { src += 'var v' + i + ' = ' + mexpr(0) + ';\n'; out.push('String(v' + i + ") + '|' + (1 / v" + i + ')'); }
    // (The droppers' loop counter: sin² + cos² - 1, rounded.)
    const arg = () => pick(['549', '702', '1', '33', '1e6', '-3', '0.1']);
    src += 'var w = Math.round(Math.pow(Math.sin(' + arg() + '), 2) + Math.pow(Math.cos(' + arg() + '), 2) - 1), q = [];\n'
      + 'while (true) { if (w >= ' + pick(['1', '3', '6']) + ') break; q[w] = String.fromCharCode(97 + w); w++; }\n';
    out.push("q.join('')", 'w', '1 / Math.round(Math.sin(' + arg() + ') * 1e-20)');
    return src + ends(out);
  }
  if (ARMS) {
    const head = "var a = 's', b = '', arr = ['h', 'c', 'm'], o = { k: 'v' }, G = null, getS = null;\n"
      + "String.prototype.tw = function () { return this + this; }; Number.prototype.inc = function () { return this + 1; }; String.prototype.ty = function () { return typeof this; };\n"
      + "function fz() { try { if (" + U() + ") return 'r'; a += 'n'; } finally { a += 'f'; } return 'e'; }\n"
      + "function mk() { var r = { v: 'a' }; G = r; if (" + U() + ") return r; r.v = 'b'; return r; }\n"
      + "function mc() { var s = 'a'; getS = function () { return s; }; if (" + U() + ") return; s = 'b'; }\n"
      + "var cache = {}; function cd(i) { var v = cache[i]; if (v === undefined) { v = 'c' + i; cache[i] = v; } return v; }\n"
      + "function al(p) { arguments[0] = 'Z'; return p; }\n"
      + "var tv = { toString: function () { return 'TS'; } }, pv = { valueOf: function () { return 7; } };\n"
      + "function Pc() { this.own = 1; } Pc.prototype.q = 'p1'; var pi = new Pc();\n"
      + "var ft = [function () { a += 'A'; }, function () { a += 'B'; }];\n"
      + "var t = WScript.Arguments.length, t2 = t ? 'one' : '', z = 0, cnt = 0;\n"
      + "function nz() { if (t) return 0; return -0; }\n"
      + "var tq = { valueOf: function () { return 'V'; }, toString: function () { return 'T'; } }, nq = { valueOf: function () { return 2; } };\n"
      + "var kq = { toString: function () { cnt++; return 'kq'; } };\n"
      + "var hw = { toString: function () { cnt++; a += 'h'; return 'H'; } }, ja = [];\n"
      + "function Ux(p) { this.p = p; } Ux.prototype.toString = function () { a += 'u'; return 'U'; };\n"
      + "function tg(s, x, y) { return typeof x + y + s.length; }\n"
      + "var gp = {}; Object.defineProperty(gp, 'v', { get: function () { cnt++; return 'g' + cnt; }, set: function (x) { a += x; }, enumerable: true, configurable: true });\n"
      + "function tf(p) { try { if (p.length > 40) WScript.Probe(); return p + 'f'; } catch (e) { return p; } }\n"
      + "function pg() { if (t > 3) return 'r3'; if (t2 === 'zz') return 'zz'; if (!t && t !== 0) return 'nn'; return 'pg' + t2.length; }\n"
      + "function pr(p) { " + Array.from({ length: 6 }, (_, i) => 'if (t > ' + (i + 2) + ") return p + '" + i + "'; ").join('') + "return p + 'R'; }\n"
      + Array.from({ length: Math.floor(rnd() * 6) }, (_, i) => 'if (t > ' + (i + 5) + ') WScript.Quit();\n').join('');
    return head + block(0, false, false, []) + '\n' + block(0, false, false, []) + '\n'
      + ends(['a', 'b', "arr.join(',')", 'o.k', 'o.j', 'Object.keys(o).join()', 'cd(1)', "(G ? G.v : '-')", "(getS ? getS() : '-')", "(1 / z > 0 ? 'p' : 'n')", 'cnt']);
  }
  if (EXT) {
    const head = "var a = 's', b = '', arr = ['h'], o = { k: 'v' }, keep = [], al = arr, ob = o;\n"
      + "var C = (function () { var s = 'c'; return { add: function (x) { s += x; }, get: function () { return s; } }; })();\n"
      + "function F(v) { var st = v; this.set = function (x) { st = st + x; }; this.get = function () { return st; }; }\n"
      + "function fin() { try { WScript.Probe(); } finally { a += 'F'; } }\n"
      + "function rec(n) { if (n > 0) { a += 'r'; if (" + U() + ") rec(n - 1); } }\n"
      + "function pickArg() { return arguments[1]; }\n"
      + "var G = (function () { var g = 'g'; return function () { g += 'h'; return g; }; })().bind(null);\n";
    return head + block(0, false, false, []) + '\n' + block(0, false, false, []) + '\n'
      + ends(['a', 'b', "arr.join(',')", 'o.k', 'C.get()', "keep.map(function (x) { return x.get(); }).join(',')", 'G()', "String.fromCharCode(66) + unescape('%41')", "(typeof ''.twice)"]);
  }
  return "var a = 's', b = '', arr = ['h'], o = { k: 'v' };\n" + block(0, false, false, []) + '\n' + block(0, false, false, []) + '\n'
    + ends(['a', 'b', "arr.join(',')", 'o.k']);
}
// The values the program prints, one `WScript.Echo` line each.
function ends(exprs) {
  return exprs.map((e, i) => "WScript.Echo('R" + i + ":' + " + e + ');\n').join('');
}
// The final statement written back as one string literal: the value.
function unlit(s) {
  const m = /^WScript\.Echo\(\(?'((?:[^'\\]|\\.)*)'\)?\);?$/.exec(s.trim());
  if (!m) return null;
  return m[1].replace(/\\(.)/g, (x, c) => ({ n: '\n', t: '\t', r: '\r' }[c] || c));
}

// One tree's evaluator on `src`, each of its last `outs.length` lines
// against Node's values: 'unresolved', 'right', 'unsound', 'wrong' each
// (`ks`), what it wrote (`vs`); or `k` 'throw'.
function judge(L, src, outs, outs1, log, seed) {
  const b = L.ScriptEval.makeBudget({ ms: 20000 });
  const t0 = Date.now();
  let r;
  try { r = L.JsEval.run([src], b)[0]; } catch (e) { log('THROW seed ' + seed + ' ' + (e && e.message)); return { k: 'throw' }; }
  const ms = Date.now() - t0;
  const lines = r.text.trim().split('\n').slice(-outs.length);
  const o = { ms, r, lines, vs: [], ks: [] };
  lines.forEach((line, i) => {
    const v = unlit(line);
    o.vs.push(v);
    // Right for no argument, but not for one: the value depends on what
    // the evaluator does not know, and it claimed to know it.
    o.ks.push(v === null ? 'unresolved' : v === outs[i] && outs1[i] !== outs[i] ? 'unsound' : v === outs[i] ? 'right' : 'wrong');
  });
  return o;
}

// Seeds `start` to `start + seeds - 1` through `L` (a loadLoupe()), and
// through `vs` (another tree's) when given: the counts, and each seed's
// outcome. `log` gets a line per finding.
function fuzz(L, opts) {
  const o = opts || {};
  const START = o.start || 1, SEEDS = o.seeds || 400, KEEP = o.keep || null, SHOW = !!o.show, VS = o.vs || null;
  const log = o.log || (() => {});
  BIG = !!o.big; LABELS = !!o.labels; EXT = !!o.ext; ARMS = !!o.arms; MATH = !!o.math;
  let wrong = 0, unsound = 0, resolved = 0, total = 0, slow = 0, values = 0, progsResolved = 0;
  const other = { wrong: 0, unsound: 0, resolved: 0, progsResolved: 0, worse: 0, better: 0, gained: 0, lost: 0 };
  const seeds = {};
  const bad = (k) => k === 'wrong' || k === 'unsound';
  for (let seed = START; seed < START + SEEDS; seed++) {
    rnd = rng(seed * 7919);
    const src = prog();
    const K = (src.match(/^WScript\.Echo\('R\d+:/gm) || []).length;
    // Node's values with no argument (`outs`), and with one (`outs1`):
    // the last K lines. (A program that quits or throws before them has
    // none to compare with.)
    let outs = null, outs1 = null;
    try {
      const run = (n) => {
        const lines = [];
        const ws = { Echo: (x) => lines.push(String(x)), Arguments: { length: n }, Quit: () => { throw new Error('quit'); } };
        if (EXT || ARMS) ws.Probe = () => {};
        const sandbox = { WScript: ws };
        if (MATH && n) sandbox.Math = otherMath(seed);
        vm.runInNewContext(src, sandbox, { timeout: 5000 });
        if (lines.length < K) throw new Error('fewer lines');
        return lines.slice(-K);
      };
      outs = run(0);
      outs1 = run(1);
    } catch (e) { seeds[seed] = 'node-error'; if (SHOW) log('node-error seed ' + seed + ': ' + (e && e.message) + '\n' + src); continue; }
    total++;
    const j = judge(L, src, outs, outs1, log, seed);
    if (j.k === 'throw') { seeds[seed] = 'throw'; continue; }
    if (j.ms > 3000) { slow++; log('SLOW seed ' + seed + ' ' + j.ms + ' ms'); }
    if (SHOW) log('--- seed ' + seed + '\n' + src + 'node: ' + JSON.stringify(outs) + '\neval: ' + JSON.stringify(j.vs) + (j.r.stopped ? '  (stopped: ' + j.r.stopped + ')' : ''));
    const m = VS ? judge(VS, src, outs, outs1, () => {}, seed) : null;
    seeds[seed] = j.ks.join(',') + (m && m.ks ? '/' + m.ks.join(',') : '');
    values += K;
    if (j.ks.some(k => k !== 'unresolved')) progsResolved++;
    if (m && m.ks && m.ks.some(k => k !== 'unresolved')) other.progsResolved++;
    j.ks.forEach((k, i) => {
      if (k !== 'unresolved') resolved++;
      if (k === 'unsound') { unsound++; log('UNSOUND seed ' + seed + ' R' + i + ' node(0)=' + JSON.stringify(outs[i]) + ' node(1)=' + JSON.stringify(outs1[i]) + ' eval=' + JSON.stringify(j.vs[i])); }
      if (k === 'wrong') {
        wrong++;
        if (KEEP) { fs.mkdirSync(KEEP, { recursive: true }); fs.writeFileSync(path.join(KEEP, 'wrong-' + seed + '.js'), src); }
        log('WRONG seed ' + seed + ' R' + i + ' node=' + JSON.stringify(outs[i]) + ' eval=' + JSON.stringify(j.vs[i]) + ' stopped=' + j.r.stopped + ' cut=' + (j.r.counts && j.r.counts.loopsCut));
      }
      if (m) {
        const mk = m.ks ? m.ks[i] : 'throw';
        if (mk !== 'unresolved' && mk !== 'throw') other.resolved++;
        if (mk === 'wrong') other.wrong++;
        if (mk === 'unsound') other.unsound++;
        if (bad(k) && !bad(mk)) { other.worse++; log('WORSE seed ' + seed + ' R' + i + ' (other tree: ' + mk + ')'); }
        if (!bad(k) && bad(mk)) other.better++;
        // (Right here and unresolved there, or the reverse.)
        if (k === 'right' && mk === 'unresolved') other.gained++;
        if (k === 'unresolved' && mk === 'right') other.lost++;
      }
    });
  }
  const summary = { start: START, seeds: SEEDS, big: BIG, labels: LABELS, ext: EXT, arms: ARMS, math: MATH, total, progsResolved, values, resolved, wrong, unsound, slow };
  if (VS) summary.vs = other;
  return { summary, seeds };
}

module.exports = { fuzz };

if (require.main === module) {
  const argv = process.argv.slice(2);
  const flag = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : null; };
  const nums = argv.filter((a, i) => /^\d+$/.test(a) && !/^--(?:json|keep|vs)$/.test(argv[i - 1] || ''));
  const REPO = process.env.REPO || path.resolve(__dirname, '..', '..');
  const { loadLoupe } = require(path.join(REPO, 'scripts', 'misc', 'deobf_depth.js'));
  const vsTree = flag('--vs');
  const vs = vsTree ? require(path.join(path.resolve(vsTree), 'scripts', 'misc', 'deobf_depth.js')).loadLoupe({}) : null;
  const res = fuzz(loadLoupe({}), {
    seeds: +(nums[0] || 400), start: +(nums[1] || 1), big: argv.includes('--big'), labels: argv.includes('--labels'), ext: argv.includes('--ext'), arms: argv.includes('--arms'), math: argv.includes('--math'), vs,
    keep: flag('--keep'), show: argv.includes('--show'), log: (l) => console.log(l),
  });
  console.log(JSON.stringify(res.summary));
  const out = flag('--json');
  if (out) fs.writeFileSync(out, JSON.stringify(res, null, 1));
  process.exitCode = res.summary.wrong || res.summary.unsound || (res.summary.vs && res.summary.vs.worse) ? 1 : 0;
}
