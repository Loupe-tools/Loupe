#!/usr/bin/env node
'use strict';
// js_eval_fuzz.js — differential fuzzing of the JavaScript evaluator
// (JsEval, src/decoders/jscript-obfuscation.js) against Node.
//
//   node scripts/misc/js_eval_fuzz.js                 # seeds 1..400
//   node scripts/misc/js_eval_fuzz.js 1000 1          # 1000 seeds from 1
//   node scripts/misc/js_eval_fuzz.js 200 1 --big     # loops long enough to be cut short
//   node scripts/misc/js_eval_fuzz.js 400 1 --labels  # labelled loops and blocks too
//   node scripts/misc/js_eval_fuzz.js 400 1 --json out.json   # each seed's outcome
//   node scripts/misc/js_eval_fuzz.js 1 18 --show    # one seed: the program, Node's line, the evaluator's
//   node scripts/misc/js_eval_fuzz.js 400 1 --keep dir         # write each wrong program there
//   REPO=/path/to/other/tree node scripts/misc/js_eval_fuzz.js # another tree's evaluator
//
// Each seed makes a small inert program: string and array building,
// branches, loops, `switch`, `try`, labels, functions, on
// `WScript.Arguments.length`, which the evaluator does not know. Node
// runs it (in `vm`, with that length 0) and prints the last line; the
// evaluator runs it and writes the script back. When the final
// `WScript.Echo(…)` comes back as one literal, the evaluator claims to
// know the value: it must be the value Node printed (the value holds for
// every length, so it holds for 0). "wrong" counts the seeds where it is
// not. Node also runs it with a length of 1: "unsound" counts the seeds
// where the evaluator gave Node's value for 0, but Node prints another
// for 1 (the value depends on what the evaluator does not know, and the
// evaluator was right by chance). A value the evaluator leaves
// unresolved is neither, only unresolved.
//
// Nothing here runs a sample: the programs are generated and print
// strings only.

const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');

let BIG = false, LABELS = false;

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
function block(d, inLoop, inFn, labels) {
  const n = 1 + Math.floor(rnd() * 3);
  const out = [];
  for (let i = 0; i < n; i++) out.push(stmt(d, inLoop, inFn, labels));
  return out.join(' ');
}
function prog() {
  fnN = 0; lblN = 0;
  return "var a = 's', b = '', arr = ['h'], o = { k: 'v' };\n" + block(0, false, false, []) + '\n' + block(0, false, false, [])
    + "\nWScript.Echo('R:' + a + '|' + b + '|' + arr.join(',') + '|' + o.k);\n";
}
// The final statement written back as one string literal: the value.
function unlit(s) {
  const m = /^WScript\.Echo\(\(?'((?:[^'\\]|\\.)*)'\)?\);?$/.exec(s.trim());
  if (!m) return null;
  return m[1].replace(/\\(.)/g, (x, c) => ({ n: '\n', t: '\t', r: '\r' }[c] || c));
}

// Seeds `start` to `start + seeds - 1` through `L` (a loadLoupe()):
// the counts, and each seed's outcome. `log` gets a line per finding.
function fuzz(L, opts) {
  const o = opts || {};
  const START = o.start || 1, SEEDS = o.seeds || 400, KEEP = o.keep || null, SHOW = !!o.show;
  const log = o.log || (() => {});
  BIG = !!o.big; LABELS = !!o.labels;
  let wrong = 0, unsound = 0, resolved = 0, total = 0, slow = 0;
  const seeds = {};
  for (let seed = START; seed < START + SEEDS; seed++) {
  rnd = rng(seed * 7919);
  const src = prog();
  // Node's line with no argument (`out`), and with one (`out1`).
  let out = null, out1 = null;
  try {
    const run = (n) => {
      const lines = [];
      vm.runInNewContext(src, { WScript: { Echo: (x) => lines.push(String(x)), Arguments: { length: n } } }, { timeout: 5000 });
      return lines[lines.length - 1];
    };
    out = run(0);
    out1 = run(1);
  } catch (e) { seeds[seed] = 'node-error'; continue; }
  total++;
  const b = L.ScriptEval.makeBudget({ ms: 20000 });
  const t0 = Date.now();
  let r;
  try { r = L.JsEval.run([src], b)[0]; } catch (e) { log('THROW seed ' + seed + ' ' + (e && e.message)); seeds[seed] = 'throw'; continue; }
  const ms = Date.now() - t0;
  if (ms > 3000) { slow++; log('SLOW seed ' + seed + ' ' + ms + ' ms'); }
  const v = unlit(r.text.trim().split('\n').pop());
  if (SHOW) log('--- seed ' + seed + '\n' + src + 'node: ' + out + '\neval: ' + r.text.trim().split('\n').pop() + (r.stopped ? '  (stopped: ' + r.stopped + ')' : ''));
  if (v === null) { seeds[seed] = 'unresolved'; continue; }
  resolved++;
  // Right for no argument, but not for one: the value depends on what
  // the evaluator does not know, and it claimed to know it.
  if (v === out && out1 !== out) { unsound++; seeds[seed] = 'unsound'; log('UNSOUND seed ' + seed + ' node(0)=' + JSON.stringify(out) + ' node(1)=' + JSON.stringify(out1) + ' eval=' + JSON.stringify(v)); continue; }
  if (v === out) { seeds[seed] = 'right'; continue; }
  wrong++;
  seeds[seed] = 'wrong';
  if (KEEP) { fs.mkdirSync(KEEP, { recursive: true }); fs.writeFileSync(path.join(KEEP, 'wrong-' + seed + '.js'), src); }
  log('WRONG seed ' + seed + ' node=' + JSON.stringify(out) + ' eval=' + JSON.stringify(v) + ' stopped=' + r.stopped + ' cut=' + (r.counts && r.counts.loopsCut));
  }
  return { summary: { start: START, seeds: SEEDS, big: BIG, labels: LABELS, total, resolved, wrong, unsound, slow }, seeds };
}

module.exports = { fuzz };

if (require.main === module) {
  const argv = process.argv.slice(2);
  const flag = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : null; };
  const nums = argv.filter((a, i) => /^\d+$/.test(a) && !/^--/.test(argv[i - 1] || ''));
  const REPO = process.env.REPO || path.resolve(__dirname, '..', '..');
  const { loadLoupe } = require(path.join(REPO, 'scripts', 'misc', 'deobf_depth.js'));
  const res = fuzz(loadLoupe({}), {
    seeds: +(nums[0] || 400), start: +(nums[1] || 1), big: argv.includes('--big'), labels: argv.includes('--labels'),
    keep: flag('--keep'), show: argv.includes('--show'), log: (l) => console.log(l),
  });
  console.log(JSON.stringify(res.summary));
  const out = flag('--json');
  if (out) fs.writeFileSync(out, JSON.stringify(res, null, 1));
  process.exitCode = res.summary.wrong || res.summary.unsound ? 1 : 0;
}
