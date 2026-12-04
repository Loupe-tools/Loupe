'use strict';
// Does a regular expression take (near-)linear time on long runs?
//
// The attack is derived from the pattern, not guessed. The pattern is
// parsed into a tree; for every quantifier with a large or unbounded
// maximum, the attack strings are
//
//     prefix + pump × n + suffix
//
// where `pump` is something the quantifier's body accepts (characters it
// shares with the other quantifiers of the pattern first, since two runs
// that accept the same character are what makes a backtracking engine try
// every way of splitting the run), `prefix` is a shortest string that
// takes the pattern from its start to that quantifier (once with the
// optional parts before it left out, once with each taken once: the
// pickle finder needs the `exec` before its `\s*`), and `suffix` is
// nothing or a character the quantifier refuses, so the match fails at the
// end of the run and the engine backtracks.
//
// Each attack runs the pattern as a global search over the whole string
// (`replace` with the `g` flag, `y` dropped), which is how the finders use
// it and the worst case of a single `test`. Its cost is measured at
// growing sizes (16 characters to 32 K); once it is measurable, the time
// at n against the time at n/2 says whether it grows faster than linearly
// (that ratio does not depend on how fast the machine is), and a pattern
// quadratic up to a bound (a window of 4096 scanned from every start) is
// followed to the largest size, where its cost a character is set
// against a yardstick timed on the same machine. A pattern whose time at a
// few dozen characters is already measurable is exponential and is
// reported as such without growing it further. Separately, a quantifier
// V8 may keep a backtracking entry for at every repetition is run once on
// 4.5 M characters for a `RangeError`.

// ── The pattern as a tree ─────────────────────────────────────────────────
//   { t: 'alt', alts: [seq] }    { t: 'seq', items: [node] }
//   { t: 'char', raw }           one character: a literal, class, escape or `.`
//   { t: 'group', kind, body }   kind: 'cap' | 'nc' | 'la' | 'nla' | 'lb' | 'nlb'
//   { t: 'quant', body, min, max, lazy }
//   { t: 'assert', raw }         ^ $ \b \B
//   { t: 'backref', raw }
function parse(source, flags) {
  const u = /[uv]/.test(flags);
  let i = 0;
  const s = source;
  const peek = () => s[i];
  const parseAlt = () => {
    const alts = [parseSeq()];
    while (s[i] === '|') { i++; alts.push(parseSeq()); }
    return { t: 'alt', alts };
  };
  const parseSeq = () => {
    const items = [];
    while (i < s.length && s[i] !== '|' && s[i] !== ')') {
      let atom = parseAtom();
      const q = parseQuant();
      if (q) atom = { t: 'quant', body: atom, min: q.min, max: q.max, lazy: q.lazy };
      items.push(atom);
    }
    return { t: 'seq', items };
  };
  const parseQuant = () => {
    const c = peek();
    let min, max;
    if (c === '*') { min = 0; max = Infinity; i++; }
    else if (c === '+') { min = 1; max = Infinity; i++; }
    else if (c === '?') { min = 0; max = 1; i++; }
    else if (c === '{') {
      const m = /^\{(\d+)(,(\d*))?\}/.exec(s.slice(i));
      if (!m) return null;
      min = +m[1];
      max = m[2] ? (m[3] === '' ? Infinity : +m[3]) : min;
      i += m[0].length;
    } else return null;
    let lazy = false;
    if (s[i] === '?') { lazy = true; i++; }
    return { min, max, lazy };
  };
  const parseClass = () => {
    const start = i;
    i++;
    if (s[i] === '^') i++;
    if (s[i] === ']' && !u) i++;
    let depth = 1;
    while (i < s.length && depth > 0) {
      if (s[i] === '\\') { i += 2; continue; }
      if (s[i] === '[' && /v/.test(flags)) depth++;
      if (s[i] === ']') depth--;
      i++;
    }
    return s.slice(start, i);
  };
  const parseAtom = () => {
    const c = s[i];
    if (c === '^' || c === '$') { i++; return { t: 'assert', raw: c }; }
    if (c === '.') { i++; return { t: 'char', raw: '.' }; }
    if (c === '[') return { t: 'char', raw: parseClass() };
    if (c === '(') {
      i++;
      let kind = 'cap';
      if (s[i] === '?') {
        const two = s.slice(i, i + 3);
        if (s[i + 1] === ':') { kind = 'nc'; i += 2; }
        else if (s[i + 1] === '=') { kind = 'la'; i += 2; }
        else if (s[i + 1] === '!') { kind = 'nla'; i += 2; }
        else if (two === '?<=') { kind = 'lb'; i += 3; }
        else if (two === '?<!') { kind = 'nlb'; i += 3; }
        else if (s[i + 1] === '<') { i = s.indexOf('>', i) + 1; }
        else { kind = 'nc'; i = s.indexOf(':', i) + 1; } // modifiers (?i:…)
      }
      const body = parseAlt();
      i++; // ')'
      return { t: 'group', kind, body };
    }
    if (c === '\\') {
      const d = s[i + 1];
      if (d === 'b' || d === 'B') { i += 2; return { t: 'assert', raw: '\\' + d }; }
      if (/[1-9]/.test(d)) { const m = /^\d+/.exec(s.slice(i + 1)); i += 1 + m[0].length; return { t: 'backref', raw: '\\' + m[0] }; }
      if (d === 'k' && s[i + 2] === '<') { const e = s.indexOf('>', i); const raw = s.slice(i, e + 1); i = e + 1; return { t: 'backref', raw }; }
      if (d === 'x') { const raw = s.slice(i, i + 4); i += 4; return { t: 'char', raw }; }
      if (d === 'u') {
        if (s[i + 2] === '{') { const e = s.indexOf('}', i); const raw = s.slice(i, e + 1); i = e + 1; return { t: 'char', raw }; }
        const raw = s.slice(i, i + 6);
        i += 6;
        // A surrogate pair spelt as two escapes is one character under `u`.
        if (u && /^\\u[dD][89abAB]/.test(raw) && /^\\u[dD][c-fC-F]/.test(s.slice(i, i + 6))) { const r2 = raw + s.slice(i, i + 6); i += 6; return { t: 'char', raw: r2 }; }
        return { t: 'char', raw };
      }
      if (d === 'c') { const raw = s.slice(i, i + 3); i += 3; return { t: 'char', raw }; }
      if ((d === 'p' || d === 'P') && u) { const e = s.indexOf('}', i); const raw = s.slice(i, e + 1); i = e + 1; return { t: 'char', raw }; }
      i += 2;
      return { t: 'char', raw: '\\' + d };
    }
    // A literal (a surrogate pair is one character under `u`).
    if (u && /[\ud800-\udbff]/.test(c) && /[\udc00-\udfff]/.test(s[i + 1] || '')) { i += 2; return { t: 'char', raw: c + s[i - 1] }; }
    i++;
    return { t: 'char', raw: c };
  };
  const tree = parseAlt();
  if (i < s.length) throw new Error('regex-attack: unparsed tail at ' + i + ' of /' + source + '/');
  return tree;
}

// ── Characters ────────────────────────────────────────────────────────────
// The characters an attack is made of: ASCII, NUL, and a few others that
// classes and `\s` treat specially.
const ALPHABET = (() => {
  const a = [];
  for (let c = 0; c < 128; c++) a.push(String.fromCharCode(c));
  a.push('\u00a0', '\u00e9', '\u0430', '\u2028', '\u200b', '\u201c', '\ufeff', '\u3000', '\uff41');
  return a;
})();
// Preferred witnesses: what a pattern most likely meets.
const PREFERRED = ['a', 'x', 'e', '0', '1', 'A', 'Z', '_', ' ', '-', '.', '/', '\\', '"', "'", ':', '=', '\n', '\t', '\r'];

function memberTest(raw, flags) {
  const f = flags.replace(/[gyd]/g, '');
  /* safeRegex: builtin */
  const re = new RegExp('^(?:' + raw + ')$', f);
  return (c) => re.test(c);
}

// Annotate each char node with the characters of ALPHABET it accepts.
function annotate(node, flags) {
  if (!node) return;
  if (node.t === 'char') {
    const test = memberTest(node.raw, flags);
    node.accepts = new Set(ALPHABET.filter(test));
    // A literal astral character, or a class of them, accepts none of
    // the alphabet: keep its own text as its witness.
    if (!node.accepts.size) {
      try { const m = /^\\u\{([0-9a-fA-F]+)\}$/.exec(node.raw); node.self = m ? String.fromCodePoint(parseInt(m[1], 16)) : (test(node.raw) ? node.raw : null); } catch (_) { node.self = null; }
    }
    return;
  }
  if (node.t === 'alt') for (const a of node.alts) annotate(a, flags);
  else if (node.t === 'seq') for (const a of node.items) annotate(a, flags);
  else if (node.t === 'group' || node.t === 'quant') annotate(node.body, flags);
}

function pickChar(node) {
  for (const c of PREFERRED) if (node.accepts.has(c)) return c;
  for (const c of node.accepts) return c;
  return node.self || '';
}

// A shortest string the node matches; `more` takes each optional part
// (a quantifier with minimum 0) once.
function witness(node, more) {
  switch (node.t) {
    case 'char': return pickChar(node);
    case 'seq': return node.items.map((x) => witness(x, more)).join('');
    case 'alt': {
      let best = null;
      for (const a of node.alts) { const w = witness(a, more); if (best === null || w.length < best.length) best = w; }
      return best || '';
    }
    case 'group': return (node.kind === 'cap' || node.kind === 'nc') ? witness(node.body, more) : '';
    case 'quant': {
      const k = Math.min(Math.max(node.min, more && node.max > 0 ? 1 : 0), 64);
      return witness(node.body, more).repeat(k);
    }
    default: return '';
  }
}

// Every quantifier worth pumping, with the path of nodes from the root.
function quantifiers(root) {
  const out = [];
  const walk = (node, pathNodes) => {
    const p = pathNodes.concat([node]);
    if (node.t === 'quant' && node.max >= 16) out.push({ q: node, path: p });
    if (node.t === 'alt') for (const a of node.alts) walk(a, p);
    else if (node.t === 'seq') for (const a of node.items) walk(a, p);
    else if (node.t === 'group' || node.t === 'quant') walk(node.body, p);
  };
  walk(root, []);
  return out;
}

// The text before `path[path.length-1]` on its way from the root.
function prefixOf(pathNodes, more) {
  let pre = '';
  for (let k = 0; k < pathNodes.length - 1; k++) {
    const node = pathNodes[k];
    const child = pathNodes[k + 1];
    if (node.t === 'seq') {
      for (const it of node.items) { if (it === child) break; pre += witness(it, more); }
    }
  }
  return pre;
}

// Every char node of a subtree.
function charsOf(node, out) {
  if (node.t === 'char') out.push(node);
  else if (node.t === 'alt') for (const a of node.alts) charsOf(a, out);
  else if (node.t === 'seq') for (const a of node.items) charsOf(a, out);
  else if (node.t === 'group' || node.t === 'quant') charsOf(node.body, out);
  return out;
}

// The pumps of a quantifier: strings its body matches once. For a body
// that is one character, the characters it accepts that most other
// quantified characters of the pattern also accept (and a white-space
// one, a line break and a NUL when accepted); otherwise each branch's
// witness, short and with its optional parts.
function pumpsOf(q, allQuantChars, sig) {
  const body = q.body.t === 'group' && (q.body.kind === 'cap' || q.body.kind === 'nc') ? q.body.body : q.body;
  const single = body.t === 'char' ? body : (body.t === 'alt' && body.alts.length === 1 && body.alts[0].items.length === 1 && body.alts[0].items[0].t === 'char' ? body.alts[0].items[0] : null);
  if (single) {
    const acc = [...single.accepts];
    if (!acc.length) return single.self ? [single.self] : [];
    const score = (c) => allQuantChars.reduce((n, ch) => n + (ch !== single && ch.accepts.has(c) ? 1 : 0), 0);
    const ranked = acc.map((c) => [c, score(c)]).sort((a, b) => b[1] - a[1] || PREFERRED.indexOf(b[0]) - PREFERRED.indexOf(a[0]));
    // Characters the pattern cannot tell apart (every character node, `\b`
    // and a line break treat them alike) make the same attack: one each.
    const out = [];
    const seen = new Set();
    const take = (c) => { const k = sig ? sig(c) : c; if (seen.has(k)) return; seen.add(k); out.push(c); };
    for (const [c] of ranked) { if (out.length >= 2) break; take(c); }
    for (const c of [' ', '\n', '\u0000', 'a', '0']) if (single.accepts.has(c) && out.length < 4) take(c);
    return out;
  }
  const out = new Set();
  const alts = body.t === 'alt' ? body.alts : [body];
  for (const a of alts) {
    for (const more of [false, true]) { const w = witness(a, more); if (w) out.add(w); }
  }
  return [...out].slice(0, 6);
}

// A character the quantifier's body does not accept (to make the run end
// in a failure), or null.
function breakerFor(q) {
  const chars = charsOf(q.body, []);
  const first = chars[0];
  if (!first) return null;
  for (const c of ['!', '\u0001', '#', 'x', ' ', '\n', '~', '0']) if (!chars.some((ch) => ch.accepts.has(c))) return c;
  return null;
}

// The attacks of a pattern: [{ prefix, pump, suffix, what }].
function attacksOf(source, flags) {
  const tree = parse(source, flags);
  annotate(tree, flags);
  const qs = quantifiers(tree);
  const allQuantChars = [];
  for (const { q } of qs) charsOf(q.body, allQuantChars);
  const allChars = charsOf(tree, []);
  const sig = (c) => allChars.map((ch) => (ch.accepts.has(c) ? '1' : '0')).join('') + (/\w/.test(c) ? 'w' : '-') + (/[\n\r\u2028\u2029]/.test(c) ? 'n' : '-');
  const seen = new Set();
  const out = [];
  for (const { q, path: p } of qs) {
    const pumps = pumpsOf(q, allQuantChars, sig);
    const prefixes = [...new Set([prefixOf(p, false), prefixOf(p, true)])];
    const brk = breakerFor(q);
    const suffixes = brk === null ? [''] : ['', brk];
    for (const pump of pumps) {
      // A one-character pump is known by what the pattern makes of it.
      const pk = pump.length === 1 ? '\u0004' + sig(pump) : pump;
      for (const prefix of prefixes) {
        for (const suffix of suffixes) {
          const key = prefix + '\u0000' + pk + '\u0000' + suffix;
          if (seen.has(key)) continue;
          seen.add(key);
          out.push({ prefix, pump, suffix });
        }
      }
      // The run after a character the quantifier refuses, so an
      // alternative anchored at the start (`^\s+|\s+$`) does not eat it.
      if (brk !== null) {
        const key = '\u0002' + pk + '\u0000' + prefixes[0];
        if (!seen.has(key)) { seen.add(key); out.push({ prefix: brk + prefixes[0], pump, suffix: brk }); }
      }
      // A run of the pump on lines of its own, and the prefix and the
      // pump again and again: every repetition starts a match that may
      // run to the end of the text.
      if (pump.length === 1 && pump !== '\n') {
        const key = '\u0001' + pk;
        if (!seen.has(key)) { seen.add(key); out.push({ prefix: prefixes[prefixes.length - 1], pump: pump + '\n', suffix: '' }); }
      }
      for (const p of prefixes) {
        if (!p || p.length > 64) continue;
        const key = '\u0003' + p + '\u0000' + pk;
        if (!seen.has(key)) { seen.add(key); out.push({ prefix: '', pump: p + pump, suffix: '' }); }
      }
    }
  }
  return out;
}

// ── Measuring ─────────────────────────────────────────────────────────────
const now = () => Number(process.hrtime.bigint()) / 1e6;

function globalOf(source, flags) {
  const f = flags.replace(/[gy]/g, '') + 'g';
  /* safeRegex: builtin */
  return new RegExp(source, f);
}

function build(a, n) {
  const reps = Math.max(1, Math.ceil(n / a.pump.length));
  return a.prefix + a.pump.repeat(reps) + a.suffix;
}

function timeOnce(re, text) {
  re.lastIndex = 0;
  const t = now();
  text.replace(re, '');
  return now() - t;
}
function timeMin(re, text, k) {
  let best = Infinity;
  for (let j = 0; j < k; j++) best = Math.min(best, timeOnce(re, text));
  return best;
}

// The verdict of one attack: null when the cost grows (near-)linearly, or
// { n, ms, ratio, kind } when it does not.
//   kind 'exponential': measurable at a few dozen characters
//   kind 'superlinear': time(2n) / time(n) above `ratioLimit`
// The sizes grow slowly at first, so an exponential pattern is caught
// while its time is still measurable rather than after it has hung.
const RUNGS = [16, 24, 32, 48, 64, 128, 256, 1024, 4096, 32768, 262144];
const THRESH = [2, 2, 2, 2, 2, 2, 2, 2, 3, 12, 60]; // ms at which a rung is looked at more closely
const EXP_RUNGS = 6; // up to 128 characters: time there is exponential
// The yardstick of "slow": a pattern that does a few steps a character
// and nothing else (`[\s\S]` and a lookahead that fails at every
// position), timed on the same size just before, so a slower or busier
// machine does not make a linear pattern slow.
const REF_RE = /[\s\S](?=\u0001\u0002)/g; /* safeRegex: builtin */
const refTexts = new Map();
function refMs(n) {
  if (!refTexts.has(n)) refTexts.set(n, 'abc de\tfg\n'.repeat(Math.ceil(n / 11)).slice(0, n));
  return timeMin(REF_RE, refTexts.get(n), 3);
}

function judge(re, a, opts) {
  const ratioLimit = (opts && opts.ratioLimit) || 2.8;
  // Over this many times the yardstick (about 2 µs a character on a
  // laptop) is slow: a megabyte of the attack takes seconds.
  const slowFactor = (opts && opts.slowFactor) || 1000;
  const top = (opts && opts.deep) ? RUNGS.length - 1 : RUNGS.length - 2;
  const slow = (n, t) => t > slowFactor * refMs(n) && t > slowFactor * refMs(n);
  for (let r = 0; r <= top; r++) {
    const n = RUNGS[r];
    const text = build(a, n);
    let t = timeOnce(re, text);
    if (t < THRESH[r]) continue;
    t = Math.min(t, timeMin(re, text, 2));
    if (t < THRESH[r]) continue;
    if (r < EXP_RUNGS) return { n, ms: +t.toFixed(1), ratio: null, kind: 'exponential' };
    // Half the size: a quarter of the time when the cost is quadratic.
    const th = timeMin(re, build(a, n >> 1), 3);
    const ratio = t / Math.max(th, 0.001);
    if (ratio <= ratioLimit) {
      // Linear here. Past the largest size it stays so; judge its cost
      // per character there.
      if (r === top) return slow(n, t) ? { n, ms: +t.toFixed(1), ratio: +ratio.toFixed(2), kind: 'slow' } : null;
      continue;
    }
    // Quadratic here. Quadratic up to a bound (a window of 4096 scanned
    // from every start) turns linear past it: grow while the time stays
    // small, and see whether the growth slows to linear.
    let pn = n, pt = t;
    for (let k = r + 1; k <= top; k++) {
      const n2 = RUNGS[k];
      const t2 = timeOnce(re, build(a, n2));
      const grow = n2 / pn;
      if (t2 > 150 || t2 / Math.max(pt, 0.001) > grow * Math.sqrt(grow)) return { n: n2, ms: +t2.toFixed(1), ratio: +(t2 / Math.max(pt, 0.001)).toFixed(2), kind: 'superlinear', grow };
      pn = n2; pt = t2;
    }
    return slow(pn, pt) ? { n: pn, ms: +pt.toFixed(1), ratio: null, kind: 'slow' } : null;
  }
  return null;
}

// Does the regex blow V8's backtracking stack on a long run? V8 keeps one
// or more entries per iteration of a loop it may have to undo (a group
// repeated without bound, `X{n,}` with n > 1, a capture inside a loop),
// so a run of a few million characters is tens of MB, and past 64 MB a
// RangeError. Each such quantifier's attacks run once at `n` characters
// (default: just past the finders' input cap).
const STACK_N = 4_500_000;
function stackSuspects(source, flags) {
  const tree = parse(source, flags);
  annotate(tree, flags);
  return quantifiers(tree).filter(({ q }) => q.max === Infinity && (q.min > 1 || q.body.t !== 'char'));
}
function stackProbe(re, attacks, n) {
  for (const a of attacks) {
    try { re.lastIndex = 0; build(a, n).replace(re, ''); }
    catch (e) { if (e instanceof RangeError || (e && e.name === 'RangeError')) return { prefix: a.prefix, pump: a.pump, suffix: a.suffix, kind: 'stack', n, error: e.message }; throw e; }
  }
  return null;
}

// Every finding for one pattern: [{ prefix, pump, suffix, n, ms, ratio, kind }].
function attackRegex(source, flags, opts) {
  const attacks = attacksOf(source, flags);
  if (!attacks.length) return { attacks: 0, flagged: [] };
  const re = globalOf(source, flags);
  'warm up'.replace(re, ''); build(attacks[0], 64).replace(re, '');
  const flagged = [];
  for (const a of attacks) {
    const v = judge(re, a, opts);
    if (v) { flagged.push(Object.assign({ prefix: a.prefix, pump: a.pump, suffix: a.suffix }, v)); if (!(opts && opts.all)) break; }
  }
  if (!flagged.length && !(opts && opts.noStack) && stackSuspects(source, flags).length) {
    // The attacks of the suspect quantifiers, one per pump.
    const pumps = new Set();
    for (const { q } of stackSuspects(source, flags)) for (const p of pumpsOf(q, [])) pumps.add(p);
    const byPump = new Map();
    for (const a of attacks) if (pumps.has(a.pump) && !byPump.has(a.pump)) byPump.set(a.pump, a);
    const v = stackProbe(re, [...byPump.values()], (opts && opts.stackN) || STACK_N);
    if (v) flagged.push(v);
  }
  return { attacks: attacks.length, flagged };
}

// ── Running a list ────────────────────────────────────────────────────────
// A pattern that hangs cannot be interrupted from inside its own thread,
// so the list is attacked in a worker thread; one that takes longer than
// `hangMs` is reported as a hang, the worker is replaced and the list goes
// on after it.
//   list: [{ source, flags, ... }] → Promise<[{ index, attacks, flagged, ms, hang?, error? }]>
function attackAll(list, opts) {
  const workers = Math.max(1, (opts && opts.workers) || 1);
  if (workers > 1) {
    // Interleaved shares, so the slow patterns of one file spread out.
    const shares = Array.from({ length: workers }, () => []);
    list.forEach((r, i) => shares[i % workers].push(r));
    return Promise.all(shares.map((sh) => attackAll(sh, Object.assign({}, opts, { workers: 1 })))).then((parts) => {
      const out = new Array(list.length);
      parts.forEach((res, w) => res.forEach((r, j) => { out[j * workers + w] = Object.assign({}, r, { index: j * workers + w }); }));
      return out;
    });
  }
  const { Worker } = require('node:worker_threads');
  const hangMs = (opts && opts.hangMs) || 20000;
  const results = new Array(list.length);
  const items = list.map((r) => ({ source: r.source, flags: r.flags }));
  return new Promise((resolve, reject) => {
    let next = 0;
    const start = () => {
      if (next >= items.length) { resolve(results); return; }
      const from = next;
      const w = new Worker(__filename, { workerData: { items: items.slice(from), opts: opts || {} } });
      let timer = null;
      let current = from;
      const arm = () => {
        clearTimeout(timer);
        timer = setTimeout(() => {
          results[current] = { index: current, attacks: 0, flagged: [{ kind: 'hang', n: null, ms: hangMs }], ms: hangMs, hang: true };
          next = current + 1;
          w.removeAllListeners();
          w.terminate().then(start, start);
        }, hangMs);
      };
      arm();
      w.on('message', (m) => {
        if (m.begin !== undefined) { current = from + m.begin; arm(); return; }
        const idx = from + m.index;
        results[idx] = Object.assign({ index: idx }, m.result);
        next = idx + 1;
      });
      w.on('error', (e) => { clearTimeout(timer); reject(e); });
      w.on('exit', () => { clearTimeout(timer); if (next >= items.length) resolve(results); else if (next === current || results[current]) start(); });
    };
    start();
  });
}

if (!require('node:worker_threads').isMainThread && require('node:worker_threads').workerData && require('node:worker_threads').workerData.items) {
  const { parentPort, workerData } = require('node:worker_threads');
  const { items, opts } = workerData;
  for (let k = 0; k < items.length; k++) {
    parentPort.postMessage({ begin: k });
    const t = now();
    let result;
    try { result = attackRegex(items[k].source, items[k].flags, opts); }
    catch (e) { result = { attacks: 0, flagged: [], error: String(e && e.message || e) }; }
    result.ms = Math.round(now() - t);
    parentPort.postMessage({ index: k, result });
  }
}

// The longest any attack takes at `n` characters, in ms (best of three).
function worstAt(source, flags, n) {
  const re = globalOf(source, flags);
  let worst = 0;
  for (const a of attacksOf(source, flags)) worst = Math.max(worst, timeMin(re, build(a, n), 3));
  return worst;
}

module.exports = { worstAt, annotate, parse, attacksOf, attackRegex, attackAll, judge, stackProbe, globalOf, build };
