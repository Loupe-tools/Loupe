#!/usr/bin/env node
'use strict';
// bzip2_craft_cases.js SEED N > cases.jsonl
//
// bzip2 streams no encoder writes, for codec_differential.py's 'bzcraft'
// suite: blocks from the test encoder (tests/helpers/bzip2-craft.js) with
// knobs drawn at random — table and selector counts, selectors, code
// lengths, the origin pointer, run lengths no encoder writes, the
// randomised flag, CRCs, the map of byte values, symbol lists with or
// without an end, a missing end marker, several blocks and streams, bytes
// between streams — about half valid. With BZ_RNUMS (bzip2's table for
// randomised blocks, as JSON; codec_differential.py reads it from
// libbzip2) a quarter of the valid bzip2-framed blocks are randomised. One JSON line per case: { inp
// (base64), framing ('bzip2' | 'nsis'), data (base64, when the knobs keep
// it valid), rand (the randomised flag is set) }. The Python side adds
// libbzip2's answer for bzip2 framing. Deterministic for a seed.

const path = require('path');
const B = require(path.join(__dirname, '..', '..', 'tests', 'helpers', 'bzip2-craft.js'));

const seed = +process.argv[2] || 1, n = +process.argv[3] || 100;
let x = seed >>> 0 || 1;
const rnd = () => { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x / 4294967296; };
const ri = (k) => Math.floor(rnd() * k);
const pick = (a) => a[ri(a.length)];
const RNUMS = process.env.BZ_RNUMS ? JSON.parse(process.env.BZ_RNUMS) : null;

function data() {
  const kind = pick(['text', 'runs', 'noise', 'tiny', 'same']);
  if (kind === 'tiny') return Uint8Array.from({ length: 1 + ri(4) }, () => 65 + ri(3));
  if (kind === 'same') return new Uint8Array(1 + ri(3000)).fill(ri(256));
  return B.sample(kind, 1 + ri(kind === 'noise' ? 3000 : 12000), 1 + ri(1e6));
}

function block(valid) {
  const spec = {};
  const d = data();
  if (!valid && rnd() < 0.15) spec.pre = Uint8Array.from({ length: 1 + ri(40) }, () => (rnd() < 0.5 ? 65 : ri(256)));
  else spec.data = d;
  const nGroups = valid || rnd() < 0.5 ? 2 + ri(5) : ri(8);
  spec.nGroups = nGroups;
  const nsym = (spec.data ? spec.data.length : spec.pre.length) + 3;
  const nsel = Math.ceil(nsym / 50) + (rnd() < 0.3 ? ri(20) : 0);
  spec.selectors = Array.from({ length: nsel }, () => ri(Math.max(1, Math.min(6, nGroups))));
  if (valid) {
    if (RNUMS && rnd() < 0.25) spec.rand = 1;
    return spec;
  }
  const k = ri(12);
  if (k === 0) spec.nSelectors = pick([0, 1, nsel - 1, 18002, 18003, 32767]);
  else if (k === 1) spec.selectorsMtf = Array.from({ length: nsel }, () => ri(8));
  else if (k === 2) {
    const alpha = new Set(spec.data || []).size + 2 || 3;
    spec.lens = Array.from({ length: Math.max(1, Math.min(6, nGroups)) }, () => Array.from({ length: alpha }, () => (rnd() < 0.05 ? pick([0, 21]) : 1 + ri(20))));
  } else if (k === 3) spec.origPtr = pick([0, 1, ri(1 << 24), (1 << 24) - 1, nsym]);
  else if (k === 4) spec.rand = 1;
  else if (k === 5) spec.crc = ri(1 << 30);
  else if (k === 6) spec.used = Array.from({ length: ri(6) }, () => ri(256));
  else if (k === 7) spec.symbols = Array.from({ length: ri(80) }, () => ri(8));
  else if (k === 8) spec.extraBits = { n: 1 + ri(24), v: ri(1 << 24) };
  else if (k === 9) spec.startLen = pick([0, 21, 31]);
  else if (k === 10) spec.pre = Uint8Array.from({ length: 4 + ri(30) }, (_, i) => (i < 4 ? 66 : ri(256)));
  else spec.periodic = { unit: [97, 97, 97, 97, ri(256)], times: 1 + ri(3000) };
  return spec;
}

const b64 = (u) => Buffer.from(u).toString('base64');
for (let i = 0; i < n; i++) {
  const framing = rnd() < 0.2 ? 'nsis' : 'bzip2';
  const valid = rnd() < 0.45;
  const nb = 1 + ri(3);
  const blocks = Array.from({ length: nb }, () => block(valid));
  const o = { framing, level: 1 + ri(9), blocks, rNums: framing === 'bzip2' ? RNUMS : null };
  if (!valid && rnd() < 0.1) o.end = false;
  if (!valid && rnd() < 0.1) o.combined = ri(1 << 30);
  let inp;
  try { inp = B.stream(o); } catch (_) { continue; }
  if (framing === 'bzip2' && rnd() < 0.2) {
    // Another stream after it, perhaps with bytes between.
    const between = pick([[], [], [0], [0x42, 0x5A], [0x42, 0x5A, 0x68, 0x30], Array.from({ length: 1 + ri(8) }, () => ri(256))]);
    const two = B.stream({ blocks: [{ data: data() }] });
    inp = Uint8Array.from([...inp, ...between, ...two]);
  }
  const row = { suite: 'bzcraft', framing, inp: b64(inp), rand: blocks.some((b) => b.rand) };
  if (valid && framing === 'nsis') row.data = b64(Buffer.concat(blocks.map((b) => Buffer.from(b.data || B.decodePre(b.pre)))));
  process.stdout.write(JSON.stringify(row) + '\n');
}
