'use strict';
// bzip2-craft.js — a bzip2 encoder for the tests, made to write streams
// no real encoder writes. Written from the format, independently of
// src/codecs/bzip2.js: its own CRC, transform and inverse. Valid output
// decodes with Python's bz2 to the input (checked when it was written).
//
//   stream({ level, framing, blocks, end, combined, pad, rNums })  → Uint8Array
//     level     1..9, the header's block size (default 9)
//     framing   'bzip2' (default: 'BZh' + level, 48-bit markers, CRCs) or
//               'nsis' (no header, 0x31 / 0x17 bytes, no CRC, no
//               randomised bit) or 'blocks' (bzip2 framing, no header)
//     blocks    block specs (below)
//     end       false: no end marker (a stream cut short)
//     combined  the stream CRC to write (default: computed)
//   block spec (one of):
//     { data }              the bytes the block decodes to
//     { pre }               the bytes after bzip2's first run-length
//                           stage (four equal bytes, then a count): may
//                           hold counts no encoder writes
//     { last, origPtr }     the transformed block itself (any bytes)
//     { periodic: { unit, times } }   pre = unit repeated (fast for large)
//   and, to make it lie:
//     crc, rand (1: the randomised bit; with `rNums` given to stream(),
//     the block is randomised as bzip2 0.9.0 wrote it and still decodes
//     to its data), origPtr, nGroups, nSelectors
//     (the count written), selectors (group per 50 symbols), lens (per
//     group: code lengths, written as deltas, any values), symbols (the
//     symbol list to code instead of the computed one, EOB included),
//     used (the byte values the map declares), extraBits (after the block).
//   repeatBlocks(spec, n, { level, framing })  a stream of n copies of one
//               block (padded to whole bytes with unused selectors);
//               repeat(unit, n): concatenated copies (streams).
//   crc(bytes)  bzip2's CRC-32; decodePre(pre) the bytes a pre stream gives.

const BLOCK = [0x31, 0x41, 0x59, 0x26, 0x53, 0x59];
const END = [0x17, 0x72, 0x45, 0x38, 0x50, 0x90];

const TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i << 24;
    for (let k = 0; k < 8; k++) c = (c & 0x80000000) ? ((c << 1) ^ 0x04C11DB7) : (c << 1);
    t[i] = c >>> 0;
  }
  return t;
})();

function crc(bytes) {
  let c = 0xFFFFFFFF;
  for (const b of bytes) c = ((c << 8) ^ TABLE[(c >>> 24) ^ b]) >>> 0;
  return (~c) >>> 0;
}

class Bits {
  constructor() { this.out = []; this.acc = 0; this.n = 0; }
  put(n, v) {
    for (let i = n - 1; i >= 0; i--) {
      this.acc = (this.acc << 1) | ((v / Math.pow(2, i)) & 1);
      if (++this.n === 8) { this.out.push(this.acc & 0xFF); this.acc = 0; this.n = 0; }
    }
  }
  bytes(padBit) {
    while (this.n !== 0) this.put(1, padBit || 0);
    return Uint8Array.from(this.out);
  }
}

/** bzip2's first stage: runs of 4..255 equal bytes become four and a count. */
function rle1(data) {
  const out = [];
  for (let i = 0; i < data.length;) {
    let j = i;
    while (j < data.length && data[j] === data[i] && j - i < 255) j++;
    const run = j - i;
    if (run >= 4) out.push(data[i], data[i], data[i], data[i], run - 4);
    else for (let k = 0; k < run; k++) out.push(data[i]);
    i = j;
  }
  return Uint8Array.from(out);
}

/** What a pre stream decodes to, as bzip2's decoder reads it. */
function decodePre(pre) {
  const out = [];
  let prev = -1, same = 0;
  for (let i = 0; i < pre.length; i++) {
    const b = pre[i];
    if (same === 4) { for (let k = 0; k < b; k++) out.push(prev); same = 0; prev = -1; continue; }
    if (b === prev) same++; else { prev = b; same = 1; }
    out.push(b);
  }
  return Uint8Array.from(out);
}

/** The pre stream a transformed block gives (the inverse transform). */
function inverse(last, origPtr) {
  const n = last.length, cf = new Int32Array(257), t = new Int32Array(n);
  for (const b of last) cf[b + 1]++;
  for (let i = 1; i <= 256; i++) cf[i] += cf[i - 1];
  for (let i = 0; i < n; i++) t[cf[last[i]]++] = i;
  const out = new Uint8Array(n);
  let p = t[origPtr];
  for (let k = 0; k < n; k++) { out[k] = last[p]; p = t[p]; }
  return out;
}

/** CRC of what a pre stream decodes to, without holding it: `at(i)`
 *  gives pre byte i of n. Returns { crc, size }. */
function crcOfPre(at, n) {
  let c = 0xFFFFFFFF, size = 0, prev = -1, same = 0;
  const put = (b) => { c = ((c << 8) ^ TABLE[(c >>> 24) ^ b]) >>> 0; size++; };
  for (let i = 0; i < n; i++) {
    const b = at(i);
    if (same === 4) { for (let k = 0; k < b; k++) put(prev); same = 0; prev = -1; continue; }
    if (b === prev) same++; else { prev = b; same = 1; }
    put(b);
  }
  return { crc: (~c) >>> 0, size };
}

/** The Burrows-Wheeler transform of the rotations of s (prefix doubling). */
function bwt(s) {
  const n = s.length;
  let sa = Array.from({ length: n }, (_, i) => i);
  let rank = Array.from(s);
  let tmp = new Array(n);
  for (let k = 1; ; k *= 2) {
    const key = (i) => rank[(i + k) % n];
    sa.sort((a, b) => (rank[a] - rank[b]) || (key(a) - key(b)) || (a - b));
    tmp[sa[0]] = 0;
    for (let i = 1; i < n; i++) {
      const a = sa[i - 1], b = sa[i];
      tmp[b] = tmp[a] + ((rank[a] !== rank[b] || key(a) !== key(b)) ? 1 : 0);
    }
    [rank, tmp] = [tmp, rank];
    if (rank[sa[n - 1]] === n - 1 || k >= n) break;
  }
  const last = new Uint8Array(n);
  let origPtr = 0;
  for (let i = 0; i < n; i++) {
    last[i] = s[(sa[i] + n - 1) % n];
    if (sa[i] === 0) origPtr = i;
  }
  return { last, origPtr };
}

/** The transform of unit repeated `times` times: each byte of the unit's
 *  transform repeated (for a unit no shorter period divides). */
function periodicBwt(unit, times) {
  const u = bwt(unit);
  const last = new Uint8Array(unit.length * times);
  for (let i = 0; i < unit.length; i++) last.fill(u.last[i], i * times, (i + 1) * times);
  return { last, origPtr: u.origPtr * times };
}

/** Huffman code lengths for freqs, at most maxLen (bzip2 flattens and retries). */
function huffLens(freqs, maxLen) {
  let f = freqs.map((x) => Math.max(1, x));
  for (;;) {
    const nodes = f.map((w, i) => ({ w, i, depth: 0 }));
    let heap = nodes.map((x) => ({ w: x.w, leaves: [x.i] }));
    const lens = new Array(f.length).fill(0);
    while (heap.length > 1) {
      heap.sort((a, b) => a.w - b.w);
      const a = heap.shift(), b = heap.shift();
      for (const l of a.leaves.concat(b.leaves)) lens[l]++;
      heap.push({ w: a.w + b.w, leaves: a.leaves.concat(b.leaves) });
    }
    if (f.length === 1) lens[0] = 1;
    if (Math.max(...lens) <= (maxLen || 17)) return lens;
    f = f.map((x) => 1 + Math.floor(x / 2));
  }
}

/** Canonical codes, in bzip2's order: by length, then by symbol. */
function codes(lens) {
  const out = new Array(lens.length).fill(0);
  let code = 0;
  for (let l = 1; l <= 32; l++) {
    for (let i = 0; i < lens.length; i++) if (lens[i] === l) out[i] = code++;
    code *= 2;
  }
  return out;
}

/** Move-to-front of the transformed block and bzip2's zero-run coding. */
function symbolsOf(last, used) {
  const seq = [];
  for (let v = 0; v < 256; v++) if (used[v]) seq.push(v);
  const index = new Map(seq.map((v, i) => [v, i]));
  const mtf = seq.map((_, i) => i);
  const syms = [];
  let zeros = 0;
  const flush = () => {
    let r = zeros;
    while (r > 0) {
      if (r & 1) { syms.push(0); r = (r - 1) >> 1; } else { syms.push(1); r = (r - 2) >> 1; }
    }
    zeros = 0;
  };
  for (const b of last) {
    const s = index.get(b);
    const j = mtf.indexOf(s);
    if (j === 0) { zeros++; continue; }
    flush();
    syms.push(j + 1);
    mtf.splice(j, 1);
    mtf.unshift(s);
  }
  flush();
  syms.push(seq.length + 1);
  return { syms, nInUse: seq.length };
}

/** bzip2's randomising of a block's first-stage bytes: the lowest bit of
 *  the bytes at the spacings `rNums` (bzip2's table of 512) gives. Its
 *  own inverse. */
function randomise(pre, rNums) {
  const out = Uint8Array.from(pre);
  let toGo = 0, at = 0;
  for (let i = 0; i < out.length; i++) {
    if (toGo === 0) { toGo = rNums[at]; at = (at + 1) % 512; }
    if (--toGo === 1) out[i] ^= 1;
  }
  return out;
}

function writeBlock(w, spec, framing, rNums) {
  let last, origPtr, out, sum;
  if (spec.last) {
    last = Uint8Array.from(spec.last); origPtr = spec.origPtr || 0;
    if (spec.crc === undefined && origPtr < last.length) {
      const pre = inverse(last, origPtr);
      sum = crcOfPre((i) => pre[i], pre.length).crc;
    }
  } else {
    let pre;
    if (spec.periodic) {
      const unit = Uint8Array.from(spec.periodic.unit);
      const t = periodicBwt(unit, spec.periodic.times);
      last = t.last; origPtr = t.origPtr;
      sum = crcOfPre((i) => unit[i % unit.length], unit.length * spec.periodic.times).crc;
    } else {
      pre = spec.pre ? Uint8Array.from(spec.pre) : rle1(Uint8Array.from(spec.data));
      out = spec.data ? Uint8Array.from(spec.data) : decodePre(pre);
      const t = bwt(spec.rand && rNums ? randomise(pre, rNums) : pre);
      last = t.last; origPtr = t.origPtr;
    }
  }
  if (spec.origPtr !== undefined) origPtr = spec.origPtr;
  const used = new Array(256).fill(false);
  if (spec.used) for (const v of spec.used) used[v] = true;
  else for (const b of last) used[b] = true;
  const { syms: computed, nInUse } = symbolsOf(last, used);
  const syms = spec.symbols || computed;
  const alpha = nInUse + 2;
  const nGroups = spec.nGroups !== undefined ? spec.nGroups : 2;
  const groups = Math.max(1, Math.min(6, nGroups));
  const freqs = new Array(alpha).fill(0);
  for (const s of syms) if (s < alpha) freqs[s]++;
  const lens = spec.lens || Array.from({ length: groups }, () => huffLens(freqs));
  const nSel = Math.ceil(syms.length / 50);
  const selectors = spec.selectors || new Array(nSel).fill(0);

  if (framing === 'nsis') {
    w.put(8, 0x31);
  } else {
    for (const b of BLOCK) w.put(8, b);
    const c = spec.crc !== undefined ? spec.crc : (sum !== undefined ? sum : crc(out || new Uint8Array(0)));
    w.put(32, c >>> 0);
    w.put(1, spec.rand ? 1 : 0);
  }
  w.put(24, origPtr);
  // The map: 16 bits, then 16 for each range in use.
  let r16 = 0;
  for (let i = 0; i < 16; i++) for (let j = 0; j < 16; j++) if (used[i * 16 + j]) r16 |= 0x8000 >>> i;
  w.put(16, r16);
  for (let i = 0; i < 16; i++) {
    if (!(r16 & (0x8000 >>> i))) continue;
    let m = 0;
    for (let j = 0; j < 16; j++) if (used[i * 16 + j]) m |= 0x8000 >>> j;
    w.put(16, m);
  }
  w.put(3, nGroups);
  w.put(15, spec.nSelectors !== undefined ? spec.nSelectors : selectors.length);
  // Selectors, move-to-front, in unary.
  const order = Array.from({ length: 6 }, (_, i) => i);
  for (const g of (spec.selectorsMtf || selectors.map((s) => { const j = order.indexOf(s); order.splice(j, 1); order.unshift(s); return j; }))) {
    for (let k = 0; k < g; k++) w.put(1, 1);
    w.put(1, 0);
  }
  for (const L of lens) {
    let cur = spec.startLen !== undefined ? spec.startLen : L[0];
    w.put(5, cur);
    for (let i = 0; i < L.length; i++) {
      while (cur !== L[i]) {
        w.put(2, cur < L[i] ? 2 : 3);
        cur += cur < L[i] ? 1 : -1;
        if (cur < 1 || cur > 20) break;
      }
      if (cur < 1 || cur > 20) break;
      w.put(1, 0);
    }
  }
  const code = lens.map(codes);
  for (let i = 0; i < syms.length; i++) {
    const g = selectors[Math.floor(i / 50)] || 0;
    const L = lens[g] || lens[0];
    const s = syms[i];
    const len = L[s] || 1;
    w.put(len, (code[g] || code[0])[s] & ((1 << len) - 1));
  }
  if (spec.extraBits) w.put(spec.extraBits.n, spec.extraBits.v);
  return spec.crc !== undefined ? spec.crc : (sum !== undefined ? sum : crc(out || new Uint8Array(0)));
}

function stream(o) {
  const opt = o || {};
  const framing = opt.framing || 'bzip2';
  const w = new Bits();
  if (framing === 'bzip2') for (const b of [0x42, 0x5A, 0x68, 0x30 + (opt.level || 9)]) w.put(8, b);
  let combined = 0;
  for (const spec of opt.blocks || []) {
    const c = writeBlock(w, spec, framing, opt.rNums);
    combined = (((combined << 1) | (combined >>> 31)) ^ c) >>> 0;
  }
  if (opt.end !== false) {
    if (framing === 'nsis') w.put(8, 0x17);
    else {
      for (const b of END) w.put(8, b);
      w.put(32, opt.combined !== undefined ? opt.combined : combined);
    }
  }
  return w.bytes(opt.pad);
}

/** One block whose bits fill whole bytes (padded with unused one-bit
 *  selectors, which the format allows), to repeat: { bytes, crc }. */
function alignedBlock(spec, framing) {
  for (let extra = 0; extra < 8; extra++) {
    const w = new Bits();
    const nsel = Math.ceil(((spec.data || []).length + 3) / 50) + extra;
    const c = writeBlock(w, Object.assign({}, spec, { nSelectors: nsel, selectors: new Array(nsel).fill(0) }), framing || 'bzip2');
    if (w.n === 0) return { bytes: Uint8Array.from(w.out), crc: c };
  }
  throw new Error('no padding aligns this block');
}

/** A stream of `n` copies of one block: the size of `n` blocks in the
 *  time of a copy. */
function repeatBlocks(spec, n, o) {
  const opt = o || {};
  const framing = opt.framing || 'bzip2';
  const blk = alignedBlock(spec, framing);
  const head = framing === 'bzip2' ? Uint8Array.of(0x42, 0x5A, 0x68, 0x30 + (opt.level || 9)) : new Uint8Array(0);
  let combined = 0;
  if (framing === 'bzip2') for (let i = 0; i < n; i++) combined = (((combined << 1) | (combined >>> 31)) ^ blk.crc) >>> 0;
  const tail = framing === 'nsis' ? Uint8Array.of(0x17)
    : Uint8Array.of(...END, combined >>> 24, (combined >>> 16) & 0xFF, (combined >>> 8) & 0xFF, combined & 0xFF);
  const out = new Uint8Array(head.length + blk.bytes.length * n + tail.length);
  out.set(head, 0);
  for (let i = 0; i < n; i++) out.set(blk.bytes, head.length + i * blk.bytes.length);
  out.set(tail, head.length + blk.bytes.length * n);
  return out;
}

/** A block whose code lengths never end: its header, then the first
 *  table's lengths as +1, -1, +1, -1 … (two bits each) for `n` bytes, so
 *  every length stays in 1..20 and the section ends only with the input.
 *  framing 'bzip2' (default, with its 'BZh9' header) or 'nsis'. */
function endlessLengths(n, framing) {
  const w = new Bits();
  if (framing === 'nsis') w.put(8, 0x31);
  else {
    for (const b of [0x42, 0x5A, 0x68, 0x39, ...BLOCK]) w.put(8, b);
    w.put(32, 0); w.put(1, 0);
  }
  // origPtr 0; byte values 0 and 1; two tables; one selector; a first
  // length of 5, which symbol 0 keeps when the header leaves an odd bit.
  w.put(24, 0); w.put(16, 0x8000); w.put(16, 0xC000); w.put(3, 2); w.put(15, 1); w.put(1, 0); w.put(5, 5);
  if (w.n % 2) w.put(1, 0);
  for (let up = true; w.n !== 0; up = !up) w.put(2, up ? 2 : 3);
  const head = w.bytes();
  const out = new Uint8Array(head.length + n);
  out.set(head, 0);
  out.fill(0xBB, head.length);   // 10 11 10 11: +1 -1 +1 -1
  return out;
}

/** `unit` repeated `n` times (concatenated streams, or any bytes). */
function repeat(unit, n) {
  const out = new Uint8Array(unit.length * n);
  for (let i = 0; i < n; i++) out.set(unit, i * unit.length);
  return out;
}

/** Bytes a seeded generator makes: text, runs, noise, by `kind`. */
function sample(kind, n, seed) {
  let x = (seed || 1) >>> 0;
  const rnd = () => { x = (Math.imul(x, 1103515245) + 12345) >>> 0; return x >>> 16; };
  const out = new Uint8Array(n);
  const words = ['bzip2 ', 'block ', 'sort ', 'the ', 'huffman ', 'run ', 'of ', 'bytes\n'];
  for (let i = 0; i < n;) {
    if (kind === 'noise') out[i++] = rnd() & 0xFF;
    else if (kind === 'runs') { const b = rnd() & 3, l = 1 + (rnd() % 300); for (let k = 0; k < l && i < n; k++) out[i++] = 0x41 + b; }
    else { const wd = words[rnd() % words.length]; for (let k = 0; k < wd.length && i < n; k++) out[i++] = wd.charCodeAt(k); }
  }
  return out;
}

module.exports = { stream, alignedBlock, repeatBlocks, repeat, endlessLengths, randomise, crc, rle1, decodePre, inverse, crcOfPre, bwt, periodicBwt, huffLens, codes, symbolsOf, sample, Bits };
