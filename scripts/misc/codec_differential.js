#!/usr/bin/env node
'use strict';
// codec_differential.js CASES.jsonl... — Loupe's codecs against the cases
// codec_differential.py wrote (liblzma, the xz tool, or an encoder in that
// script as the oracle). Each case is decoded in several slice sizes and
// flagged when:
//   WRONG        the oracle decodes it and Loupe's output differs;
//   falseErr     the oracle decodes it and Loupe stops;
//   silentOk     the oracle stops (or does not reach the end) and Loupe
//                ends cleanly;
//   WRONGPREFIX  both stop and Loupe's output disagrees with the oracle's
//                partial output over the length both have;
//   slice        the output or the stop depends on the slice size;
//   slow         a decode takes over 3 s.
// `bothErr` (both stop, Loupe's output a prefix) is a pass. For bzip2,
// cases with a randomised block are compared as the others are and also
// counted (`randomised`: how many, `randomisedEqual`: libbzip2 decoded
// them whole and Loupe gave the same bytes); NSIS-framed crafted streams
// (no oracle) are checked against the data they were made from when
// valid, and for slice independence always. Prints the
// flagged cases and a count per class; exits 1 when any is WRONG,
// WRONGPREFIX, falseErr or slice.
//
// The codecs run in this process's global context (vm.runInThisContext),
// not the unit tests' sandbox, so the times are plain Node's. Read-only.

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const crypto = require('crypto');

const ROOT = path.resolve(__dirname, '..', '..');
vm.runInThisContext(['src/constants.js', 'src/codecs/codec-budget.js', 'src/codecs/lzma.js', 'src/codecs/filters.js', 'src/codecs/xz.js', 'src/codecs/bzip2.js']
  .map((f) => fs.readFileSync(path.join(ROOT, f), 'utf8')).join('\n;\n')
  + '\n;Object.assign(globalThis, { Lzma, Filters, Xz, Bzip2 });', { filename: 'loupe-codecs.js' });
const { Lzma, Filters, Xz, Bzip2 } = globalThis;

const PATS = [[1 << 20], [1], [7], [3, 1000, 1, 65536, 2], [1 << 30]];
const b64 = (s) => Buffer.from(s, 'base64');

// Output gathered in one growing buffer (a read of one byte is not an
// object), at most CAP bytes: a mutated bzip2 block can give 46 MB.
const CAP = 64 * 1024 * 1024;
function drain(s, sizes) {
  let buf = Buffer.alloc(1 << 16), n = 0, i = 0, c;
  while (n < CAP && (c = s.read(sizes[i++ % sizes.length])) !== null) {
    if (n + c.length > buf.length) { const nb = Buffer.alloc(Math.max(buf.length * 2, n + c.length)); buf.copy(nb, 0, 0, n); buf = nb; }
    buf.set(c, n); n += c.length;
  }
  return { out: buf.subarray(0, n), error: s.error };
}

function lzmaStream(c, inp) {
  if (c.kind === 'lzma1') return Lzma.raw(inp, { props: { lc: c.lc, lp: c.lp, pb: c.pb, dictSize: c.dict }, outSize: c.outSize != null ? c.outSize : -1 });
  if (c.kind === 'alone') return Lzma.alone(inp);
  if (c.kind === 'lzma2') return Lzma.lzma2(inp, { dictSize: c.dict });
  return Xz.decoder(inp);
}

const stats = {};
let n = 0, flagged = 0;
const flag = (cls, label, msgs) => {
  stats[cls] = (stats[cls] || 0) + 1;
  if (msgs.length) { flagged++; console.log(`#${n} ${label}\n   ${msgs.join('\n   ')}`); }
};

function checkLzma(c) {
  const inp = new Uint8Array(b64(c.inp));
  // Partial output to compare against when both stop: the xz tool's, and
  // liblzma's own a byte at a time when the generator recorded it. Each
  // keeps back or lets out a few bytes around the stop (a filter's
  // unfinished bytes, the byte being decoded): Loupe's output must agree
  // with one of them over the length both have.
  const partials = [c.out, c.pyout].filter((x) => x != null).map(b64);
  const results = PATS.map((p) => { const t0 = Date.now(); const r = drain(lzmaStream(c, inp), p); r.ms = Date.now() - t0; return r; });
  const msgs = [];
  const r0 = results[0];
  let cls;
  for (let i = 1; i < results.length; i++) {
    const r = results[i];
    if (!r.out.equals(r0.out) || JSON.stringify(r.error) !== JSON.stringify(r0.error)) {
      msgs.push(`slice-dependent (pattern ${i}): ${r.out.length} vs ${r0.out.length} bytes, ${JSON.stringify(r.error)} vs ${JSON.stringify(r0.error)}`);
      cls = 'slice';
    }
  }
  const sha = crypto.createHash('sha256').update(r0.out).digest('hex');
  if (c.err == null && c.eof) {
    if (r0.error) { msgs.push(`Loupe stops where the oracle decodes: ${JSON.stringify(r0.error)} (${r0.out.length}/${c.outLen})`); cls = cls || 'falseErr'; }
    else if (sha !== c.sha) { msgs.push(`WRONG OUTPUT: ${r0.out.length} bytes vs ${c.outLen}`); cls = 'WRONG'; }
    else cls = cls || 'ok';
  } else {
    // The oracle refuses the header itself (a .lzma dictionary size or
    // properties liblzma does not take): nothing to compare.
    const refused = /File format not recognized|not supported|Unsupported options/i.test(String(c.err || '')) && !c.outLen;
    if (!r0.error) { msgs.push(`Loupe ends cleanly where the oracle ${c.err ? 'stops: ' + c.err : 'does not reach the end'} (${r0.out.length} vs ${c.outLen})`); cls = cls || 'silentOk'; }
    else cls = cls || (refused ? 'oracleRefuses' : 'bothErr');
    const agrees = (e) => { const m = Math.min(e.length, r0.out.length); return e.subarray(0, m).equals(r0.out.subarray(0, m)); };
    if (partials.length && !refused && !partials.some(agrees)) {
      const exp = partials[0];
      let k = 0;
      while (k < r0.out.length && r0.out[k] === exp[k]) k++;
      msgs.push(`NOT A PREFIX of the oracle's output: first difference at ${k}`);
      cls = 'WRONGPREFIX';
    }
  }
  const slow = Math.max(...results.map((r) => r.ms));
  if (slow > 3000) { msgs.push(`slow: ${slow} ms`); stats.slow = (stats.slow || 0) + 1; }
  flag(cls, `${c.kind} lc${c.lc} lp${c.lp} pb${c.pb} dict ${c.dict} mutated ${c.mutated} in ${inp.length}`, msgs);
}

function checkFilter(o) {
  const U = b64(o.U), E = new Uint8Array(b64(o.E));
  const msgs = [];
  for (const [label, srcSlice, pat] of [['whole', 0, [1 << 20]], ['source of 1', 1, [1 << 20]], ['source of 7', 7, [5]], ['read 1', 0, [1]]]) {
    const src = srcSlice ? { error: null, _p: 0, read() { if (this._p >= E.length) return null; const e = Math.min(E.length, this._p + srcSlice); const c = E.slice(this._p, e); this._p = e; return c; } } : E.slice();
    const s = o.name === 'delta' ? Filters.delta(src, { distance: o.dist }, {}) : Filters[o.name](src, { start: o.start }, {});
    const r = drain(s, pat);
    if (!r.out.equals(U) || r.error) {
      let i = 0;
      while (i < U.length && r.out[i] === U[i]) i++;
      msgs.push(`${label}: ${r.out.length}/${U.length} bytes, first difference at ${i}, ${JSON.stringify(r.error)}`);
    }
  }
  flag(msgs.length ? 'WRONG' : 'ok', `${o.name} start ${o.start.toString(16)} dist ${o.dist}`, msgs);
}

function checkBcj2(o) {
  const g = (k) => new Uint8Array(b64(o[k]));
  const data = b64(o.data);
  const msgs = [];
  for (const pat of [[1 << 20], [1], [3, 7]]) {
    for (const known of [true, false]) {
      const asStream = (u) => (pat[0] === 1 ? { read: ((p) => () => (p < u.length ? u.slice(p, ++p) : null))(0), error: null } : u);
      const s = Filters.bcj2(g('m'), asStream(g('c')), asStream(g('j')), asStream(g('r')), { outSize: known ? data.length : -1 }, {});
      const r = drain(s, pat);
      // The size unknown, a jump opcode that ends the data leaves the
      // decoder no way to tell whether it has a bit: a stop after the whole
      // output is the documented answer (7z always gives the size).
      if (!known && r.out.equals(data) && r.error && /ends early/.test(r.error.message)) { stats.bcj2EndUnknown = (stats.bcj2EndUnknown || 0) + 1; continue; }
      if (!r.out.equals(data) || r.error) msgs.push(`slices ${pat} size ${known ? 'known' : 'unknown'}: ${r.out.length}/${data.length} bytes, ${JSON.stringify(r.error)}`);
    }
  }
  flag(msgs.length ? 'WRONG' : 'ok', `bcj2 ${data.length} bytes`, msgs);
}

function checkLzenc(o) {
  const d = b64(o.data), e = new Uint8Array(b64(o.enc));
  const msgs = [];
  for (const known of [true, false]) {
    if (!known && !o.marker) continue;
    for (const pat of [[1 << 20], [1], [7, 3]]) {
      const r = drain(Lzma.raw(e, { props: { lc: o.lc, lp: o.lp, pb: o.pb, dictSize: o.dict }, outSize: known ? d.length : -1 }), pat);
      if (!r.out.equals(d) || r.error) msgs.push(`size ${known ? 'known' : 'from the marker'}, slices ${pat}: ${r.out.length}/${d.length} bytes, ${JSON.stringify(r.error)}`);
    }
  }
  flag(msgs.length ? 'WRONG' : 'ok', `lzenc lc${o.lc} lp${o.lp} pb${o.pb} dict ${o.dict} marker ${o.marker}`, msgs);
}

function checkBz(c) {
  const inp = new Uint8Array(b64(c.inp));
  const open = () => (c.framing === 'nsis' ? Bzip2.nsis(inp) : Bzip2.decoder(inp));
  const results = PATS.map((p) => { const t0 = Date.now(); const r = drain(open(), p); r.ms = Date.now() - t0; return r; });
  const msgs = [];
  const r0 = results[0];
  let cls;
  for (let i = 1; i < results.length; i++) {
    const r = results[i];
    if (!r.out.equals(r0.out) || JSON.stringify(r.error) !== JSON.stringify(r0.error)) {
      msgs.push(`slice-dependent (pattern ${i}): ${r.out.length} vs ${r0.out.length} bytes, ${JSON.stringify(r.error)} vs ${JSON.stringify(r0.error)}`);
      cls = 'slice';
    }
  }
  const label = `${c.suite} ${c.framing || 'bzip2'}${c.mutated ? ' mutated' : ''} in ${inp.length}`;
  if (c.framing === 'nsis') {
    if (c.data) {
      const d = b64(c.data);
      if (r0.error || !r0.out.equals(d)) { msgs.push(`NSIS: ${r0.out.length}/${d.length} bytes, ${JSON.stringify(r0.error)}`); cls = 'WRONG'; }
      else cls = cls || 'ok';
    } else cls = cls || (r0.error ? 'nsisStops' : 'nsisEnds');
    flag(cls, label, msgs);
    return;
  }
  const sha = crypto.createHash('sha256').update(r0.out).digest('hex');
  if (c.rand) stats.randomised = (stats.randomised || 0) + 1;
  if (c.eof) {
    if (c.rand && !r0.error && sha === c.sha) stats.randomisedEqual = (stats.randomisedEqual || 0) + 1;
    if (r0.error) { msgs.push(`Loupe stops where libbzip2 decodes: ${JSON.stringify(r0.error)} (${r0.out.length}/${c.outLen})`); cls = cls || 'falseErr'; }
    else if (sha !== c.sha) { msgs.push(`WRONG OUTPUT: ${r0.out.length} bytes vs ${c.outLen}`); cls = 'WRONG'; }
    else cls = cls || 'ok';
  } else {
    if (!r0.error) { msgs.push(`Loupe ends cleanly where libbzip2 stops: ${c.err} (${r0.out.length} vs ${c.outLen})`); cls = cls || 'silentOk'; }
    else {
      cls = cls || 'bothErr';
      const kind = String(c.err).split(':')[0];
      if (kind !== r0.error.code) stats.stopKindDiffers = (stats.stopKindDiffers || 0) + 1;
    }
    const partials = [c.out, c.pyout].filter((x) => x != null).map(b64);
    const agrees = (e) => { const m = Math.min(e.length, r0.out.length); return e.subarray(0, m).equals(r0.out.subarray(0, m)); };
    if (partials.length && !partials.some(agrees)) {
      const exp = partials[0];
      let k = 0;
      while (k < r0.out.length && r0.out[k] === exp[k]) k++;
      msgs.push(`NOT A PREFIX of libbzip2's output: first difference at ${k}`);
      cls = 'WRONGPREFIX';
    }
    // What Loupe gave past what libbzip2 handed out a byte at a time (the
    // call that meets the stop keeps its output back).
    if (c.pyout != null) {
      const extra = r0.out.length - b64(c.pyout).length;
      if (extra > 0) { stats.pastPrefix = (stats.pastPrefix || 0) + 1; stats.pastPrefixMax = Math.max(stats.pastPrefixMax || 0, extra); }
    }
  }
  const slow = Math.max(...results.map((r) => r.ms));
  if (slow > 3000) { msgs.push(`slow: ${slow} ms`); stats.slow = (stats.slow || 0) + 1; }
  flag(cls, label, msgs);
}

const files = process.argv.slice(2);
if (!files.length) { console.error('usage: codec_differential.js CASES.jsonl...'); process.exit(2); }
for (const f of files) {
  for (const line of fs.readFileSync(f, 'utf8').split('\n')) {
    if (!line) continue;
    const c = JSON.parse(line);
    n++;
    if (c.suite === 'bzip2' || c.suite === 'bzcraft') checkBz(c);
    else if (c.suite === 'filter' || 'U' in c) checkFilter(c);
    else if (c.suite === 'bcj2' || 'm' in c) checkBcj2(c);
    else if (c.suite === 'lzenc' || 'enc' in c) checkLzenc(c);
    else checkLzma(c);
  }
}
console.log(`cases ${n}, flagged ${flagged}: ${JSON.stringify(stats)}`);
process.exit(['WRONG', 'WRONGPREFIX', 'falseErr', 'slice'].some((k) => stats[k]) ? 1 : 0);
