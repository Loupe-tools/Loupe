'use strict';
// deflate-craft.js — raw deflate streams written by hand for the tests, in
// shapes a compressor does not make: a stored block, fixed-Huffman literals
// and matches (a match of any distance, into a preset history), and runs
// of empty dynamic-Huffman blocks, each of which makes the decoder build
// its code tables again (much input, no output).
//
//   const { stored, fixed, emptyDynamicThen } = require('../helpers/deflate-craft.js');
//   stored(bytes)                       one final stored block (≤ 65,535 bytes)
//   fixed([65, 66, [100, 32768]])       one final fixed block: literals, [length, distance]
//   emptyDynamicThen(n, [65])           about n bytes of empty dynamic blocks, then fixed()

class Bits {
  constructor() { this.out = []; this.acc = 0; this.n = 0; }
  // `n` bits of `v`, least significant first.
  put(v, n) {
    for (let i = 0; i < n; i++) {
      this.acc |= ((v >>> i) & 1) << this.n;
      if (++this.n === 8) { this.out.push(this.acc); this.acc = 0; this.n = 0; }
    }
  }
  // A Huffman code of `n` bits, most significant first.
  code(c, n) { for (let i = n - 1; i >= 0; i--) this.put((c >>> i) & 1, 1); }
  get length() { return this.out.length; }
  bytes() { return Buffer.from(this.n ? [...this.out, this.acc] : this.out); }
}

const LEN_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEN_EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DIST_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DIST_EXTRA = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

function fixedSym(bw, s) {
  if (s < 144) bw.code(0x30 + s, 8);
  else if (s < 256) bw.code(0x190 + s - 144, 9);
  else if (s < 280) bw.code(s - 256, 7);
  else bw.code(0xC0 + s - 280, 8);
}

function fixedMatch(bw, length, dist) {
  let i = 0;
  while (i < 28 && LEN_BASE[i + 1] <= length) i++;
  if (length === 258) i = 28;
  fixedSym(bw, 257 + i);
  if (LEN_EXTRA[i]) bw.put(length - LEN_BASE[i], LEN_EXTRA[i]);
  let j = 0;
  while (j < 29 && DIST_BASE[j + 1] <= dist) j++;
  bw.code(j, 5);
  if (DIST_EXTRA[j]) bw.put(dist - DIST_BASE[j], DIST_EXTRA[j]);
}

function fixedInto(bw, tokens) {
  bw.put(1, 1); bw.put(1, 2);
  for (const t of tokens) {
    if (Array.isArray(t)) fixedMatch(bw, t[0], t[1]);
    else fixedSym(bw, t);
  }
  fixedSym(bw, 256);
}

function fixed(tokens) {
  const bw = new Bits();
  fixedInto(bw, tokens);
  return bw.bytes();
}

function stored(data) {
  const d = Buffer.from(data);
  if (d.length > 65535) throw new Error('stored: at most 65,535 bytes');
  const h = Buffer.from([0x01, d.length & 0xFF, d.length >> 8, ~d.length & 0xFF, (~d.length >> 8) & 0xFF]);
  return Buffer.concat([h, d]);
}

// Canonical Huffman codes for code lengths `lens`.
function canonical(lens) {
  const max = Math.max(...lens);
  const count = new Array(max + 1).fill(0);
  for (const l of lens) if (l) count[l]++;
  const next = new Array(max + 1).fill(0);
  let c = 0;
  for (let b = 1; b <= max; b++) { c = (c + count[b - 1]) << 1; next[b] = c; }
  return lens.map(l => (l ? next[l]++ : 0));
}

// One empty, non-final dynamic block declaring 286 literal/length and 30
// distance codes (complete codes, written with the repeat code 16): 44
// bytes the decoder turns into full code tables, for no output.
const LIT_LENS = [...new Array(226).fill(8), ...new Array(60).fill(9)];
const LIT_CODES = canonical(LIT_LENS);
function emptyDynamic(bw) {
  bw.put(0, 1); bw.put(2, 2);
  bw.put(286 - 257, 5); bw.put(30 - 1, 5); bw.put(19 - 4, 4);
  const order = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
  const cl = { 16: 3, 8: 2, 9: 2, 5: 2, 4: 3 };
  for (const s of order) bw.put(cl[s] || 0, 3);
  const code = { 5: 0, 8: 1, 9: 2, 4: 6, 16: 7 };
  const emit = (sym, extra) => { bw.code(code[sym], cl[sym]); if (sym === 16) bw.put(extra, 2); };
  const seq = [...LIT_LENS, 4, 4, ...new Array(28).fill(5)];
  let i = 0, prev = -1;
  while (i < seq.length) {
    const L = seq[i];
    if (prev === L) {
      let run = 1;
      while (i + run < seq.length && seq[i + run] === L && run < 6) run++;
      if (run >= 3) { emit(16, run - 3); i += run; continue; }
    }
    emit(L); prev = L; i++;
  }
  bw.code(LIT_CODES[256], LIT_LENS[256]);
}

// About `n` bytes of empty dynamic blocks, then a final fixed block of
// `tokens`.
function emptyDynamicThen(n, tokens) {
  const bw = new Bits();
  while (bw.length < n) emptyDynamic(bw);
  fixedInto(bw, tokens);
  return bw.bytes();
}

module.exports = { stored, fixed, emptyDynamicThen };
