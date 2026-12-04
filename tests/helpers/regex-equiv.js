'use strict';
// regex-equiv.js — does a rewritten regex match what the original matched?
//
//   node tests/helpers/regex-equiv.js '<old source>' '<new source>' [flags] [all|first|test] [count]
//
// Builds random strings from both patterns (a random walk over each
// pattern's tree: an alternative, a repeat count, a character each
// character node accepts, a capture's text for its backreference), then
// mutates them (white space and line breaks inserted, characters dropped
// or repeated, one pattern's string glued to the other's), and compares
// what the two find: every match's index, text and groups (`all`, the
// global loop), the first match (`first`) or `test` only. Prints the first
// differences and whether the new pattern passes the linear-time attack
// (tests/helpers/regex-attack.js). Deterministic (a fixed seed).

const A = require('./regex-attack.js');

function number(node, st) {
  if (node.t === 'group' && node.kind === 'cap') node.cap = ++st.n;
  if (node.t === 'alt') node.alts.forEach((a) => number(a, st));
  else if (node.t === 'seq') node.items.forEach((a) => number(a, st));
  else if (node.t === 'group' || node.t === 'quant') number(node.body, st);
}

function check(oldSrc, newSrc, flags, mode, iters, log) {
  const out = log || console.log;
  mode = mode || 'all';
  iters = iters || 20000;
  let seed = 12345;
  const rnd = (n) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
  const WS = [' ', ' ', '  ', '\t', '\n', '\r\n'];
  let caps = [];
  const gen = (node) => {
    switch (node.t) {
      case 'backref': { const m = /\\(\d+)/.exec(node.raw); return m ? (caps[+m[1]] || '') : ''; }
      case 'char': {
        const a = [...node.accepts];
        if (!a.length) return node.self || '';
        const pr = a.filter((c) => /[ -~\t\n]/.test(c));
        const pool = pr.length && rnd(8) ? pr : a;
        return pool[rnd(pool.length)];
      }
      case 'seq': return node.items.map(gen).join('');
      case 'alt': return gen(node.alts[rnd(node.alts.length)]);
      case 'group': {
        if (!(node.kind === 'cap' || node.kind === 'nc')) return '';
        const g = gen(node.body);
        if (node.cap) caps[node.cap] = g;
        return g;
      }
      case 'quant': {
        const max = Math.min(node.max, node.min + 4);
        const k = node.min + rnd(max - node.min + 1);
        let s = '';
        for (let i = 0; i < Math.min(k, 70); i++) s += gen(node.body);
        return s;
      }
      default: return '';
    }
  };
  const f = flags.replace(/[gy]/g, '');
  /* safeRegex: builtin */
  const ro = new RegExp(oldSrc, f + 'g');
  /* safeRegex: builtin */
  const rn = new RegExp(newSrc, f + 'g');
  const trees = [oldSrc, newSrc].map((s) => { const t = A.parse(s, flags); A.annotate(t, flags); number(t, { n: 0 }); return t; });
  const run = (re, s) => {
    if (mode === 'test') { re.lastIndex = 0; return String(re.test(s)); }
    const res = [];
    re.lastIndex = 0;
    let m;
    let k = 0;
    while ((m = re.exec(s)) && k++ < 50) {
      res.push(m.index + ':' + JSON.stringify([...m]));
      if (m[0] === '') re.lastIndex++;
      if (mode === 'first') break;
    }
    return res.join('|');
  };
  let diffs = 0;
  let matched = 0;
  for (let i = 0; i < iters; i++) {
    caps = [];
    let s = gen(trees[rnd(2)]);
    const nm = rnd(4);
    for (let j = 0; j < nm; j++) {
      const p = rnd(s.length + 1);
      const op = rnd(5);
      if (op === 0) s = s.slice(0, p) + WS[rnd(WS.length)] + s.slice(p);
      else if (op === 1) s = s.slice(0, p) + s.slice(p + 1 + rnd(3));
      else if (op === 2) s = s.slice(0, p) + s[rnd(s.length)] + s.slice(p);
      else if (op === 3) s = gen(trees[rnd(2)]) + s;
      else s += gen(trees[rnd(2)]);
    }
    if (rnd(3) === 0) s = 'x ' + s + ' y';
    const a = run(ro, s);
    const b = run(rn, s);
    if (a && a !== 'false') matched++;
    if (a !== b && diffs++ < 4) out('DIFF ' + JSON.stringify(s).slice(0, 200) + '\n  old ' + a.slice(0, 200) + '\n  new ' + b.slice(0, 200));
  }
  const r = A.attackRegex(newSrc, flags, {});
  out('diffs ' + diffs + ' of ' + iters + ', the old pattern matched ' + matched + ' | attack on the new: ' + (r.flagged.length ? JSON.stringify(r.flagged[0]) : 'clean'));
  return { diffs, matched, flagged: r.flagged };
}

module.exports = { check };

if (require.main === module) {
  const a = process.argv.slice(2);
  check(a[0], a[1], a[2] || '', a[3], +a[4] || 20000);
}
