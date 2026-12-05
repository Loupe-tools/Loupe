'use strict';
// lzma-craft.js — writes LZMA streams symbol by symbol, for the hostile
// codec tests: shapes no encoder emits (a match before the data, a
// distance past the window, an end marker where none belongs, a repeated
// match on nothing). A range encoder and the LZMA model as the LZMA SDK's
// specification describes them (public domain); it only encodes what it
// is told, it does not search for matches.
//
//   const c = new LzmaCraft({ lc: 3, lp: 0, pb: 2 });
//   c.lit(0x41); c.match(0, 10); c.rep0(273); c.shortRep(); c.end();
//   const bytes = c.finish();               // range-coded stream
//   c.props(dictSize)                       // the 5 property bytes
//   c.output                                // what a decoder must produce
//   c.run(dist, n)                          // n bytes copied from dist + 1 back,
//                                           // as a match and rep0s of ≤ 273
//   RangeEncoder is exported for BCJ2's bit stream.

const IS_MATCH = 0, IS_REP = 192, IS_REP_G0 = 204, IS_REP_G1 = 216, IS_REP_G2 = 228, IS_REP0_LONG = 240;
const POS_SLOT = 432, SPEC_POS = 688, ALIGN = 803, LEN = 819, REP_LEN = 1333, LITERAL = 1847;

class RangeEncoder {
  constructor() {
    this.low = 0;          // up to 2^33, kept in a Number
    this.range = 0xFFFFFFFF;
    this.cache = 0;
    this.cacheSize = 1;
    this.out = [];
  }
  _shiftLow() {
    const lo32 = this.low % 0x100000000;
    if (lo32 < 0xFF000000 || this.low >= 0x100000000) {
      const carry = this.low >= 0x100000000 ? 1 : 0;
      let temp = this.cache;
      do {
        this.out.push((temp + carry) & 0xFF);
        temp = 0xFF;
      } while (--this.cacheSize !== 0);
      this.cache = Math.floor(lo32 / 0x1000000) & 0xFF;
    }
    this.cacheSize++;
    this.low = (lo32 % 0x1000000) * 256;
  }
  bit(probs, i, b) {
    const p = probs[i];
    const bound = (this.range >>> 11) * p;
    if (b === 0) {
      this.range = bound;
      probs[i] = p + ((2048 - p) >>> 5);
    } else {
      this.low += bound;
      this.range -= bound;
      probs[i] = p - (p >>> 5);
    }
    while (this.range < 0x1000000) { this.range *= 256; this._shiftLow(); }
  }
  direct(value, n) {
    for (let k = n - 1; k >= 0; k--) {
      this.range = this.range >>> 1;
      if (Math.floor(value / Math.pow(2, k)) & 1) this.low += this.range;
      while (this.range < 0x1000000) { this.range *= 256; this._shiftLow(); }
    }
  }
  finish() {
    for (let i = 0; i < 5; i++) this._shiftLow();
    return Uint8Array.from(this.out);
  }
}

class LzmaCraft {
  constructor(opts) {
    const o = opts || {};
    this.lc = o.lc ?? 3; this.lp = o.lp ?? 0; this.pb = o.pb ?? 2;
    this.p = new Uint16Array(LITERAL + (0x300 << (this.lc + this.lp))).fill(1024);
    this.rc = new RangeEncoder();
    this.state = 0;
    this.reps = [0, 0, 0, 0];
    // opts.ring: keep only the last `ring` bytes of output (enough for the
    // distances used), so a stream of gigabytes is built in kilobytes;
    // `output` is then null and `size` the length.
    this._ring = o.ring > 0 ? o.ring : 0;
    this._out = new Uint8Array(this._ring || 4096);
    this._n = 0;
  }
  /** What a decoder must produce (null with `ring`). */
  get output() { return this._ring ? null : this._out.subarray(0, this._n); }
  get size() { return this._n; }
  _at(i) { return i < 0 || i < this._n - this._out.length ? 0 : this._out[this._ring ? i % this._ring : i]; }
  _push(b) {
    if (this._ring) { this._out[this._n++ % this._ring] = b; return; }
    if (this._n === this._out.length) {
      const w = new Uint8Array(this._out.length * 2);
      w.set(this._out);
      this._out = w;
    }
    this._out[this._n++] = b;
  }
  props(dictSize) {
    const d = dictSize >>> 0;
    return Uint8Array.of((this.pb * 5 + this.lp) * 9 + this.lc, d & 0xFF, (d >>> 8) & 0xFF, (d >>> 16) & 0xFF, (d >>> 24) & 0xFF);
  }
  _posState() { return this._n & ((1 << this.pb) - 1); }
  _tree(base, nbits, v) {
    let m = 1;
    for (let k = nbits - 1; k >= 0; k--) {
      const b = (v >>> k) & 1;
      this.rc.bit(this.p, base + m, b);
      m = (m << 1) | b;
    }
  }
  _rtree(base, nbits, v) {
    let m = 1;
    for (let k = 0; k < nbits; k++) {
      const b = (v >>> k) & 1;
      this.rc.bit(this.p, base + m, b);
      m = (m << 1) | b;
    }
  }
  _len(base, l, ps) {
    if (l < 8) { this.rc.bit(this.p, base, 0); this._tree(base + 2 + (ps << 3), 3, l); }
    else if (l < 16) { this.rc.bit(this.p, base, 1); this.rc.bit(this.p, base + 1, 0); this._tree(base + 130 + (ps << 3), 3, l - 8); }
    else { this.rc.bit(this.p, base, 1); this.rc.bit(this.p, base + 1, 1); this._tree(base + 258, 8, l - 16); }
  }
  _dist(dist, l) {
    const ls = l < 3 ? l : 3;
    let slot;
    if (dist < 4) slot = dist;
    else {
      const n = Math.floor(Math.log2(dist));
      slot = 2 * n + (Math.floor(dist / Math.pow(2, n - 1)) & 1);
    }
    this._tree(POS_SLOT + (ls << 6), 6, slot);
    if (slot < 4) return;
    const nd = (slot >>> 1) - 1;
    const base = (2 | (slot & 1)) * Math.pow(2, nd);
    const reduce = dist - base;
    if (slot < 14) this._rtree(SPEC_POS + base - slot, nd, reduce);
    else {
      this.rc.direct(Math.floor(reduce / 16), nd - 4);
      this._rtree(ALIGN, 4, reduce % 16);
    }
  }
  _copy(dist, n) {
    for (let k = 0; k < n; k++) {
      this._push(this._at(this._n - dist - 1));
    }
  }
  lit(byte) {
    const ps = this._posState();
    this.rc.bit(this.p, IS_MATCH + (this.state << 4) + ps, 0);
    const pos = this._n;
    const prev = pos ? this._at(pos - 1) : 0;
    const base = LITERAL + 0x300 * (((pos & ((1 << this.lp) - 1)) << this.lc) + (prev >>> (8 - this.lc)));
    let sym = 1, same = this.state >= 7;
    const mb = same ? this._at(pos - this.reps[0] - 1) : 0;
    for (let k = 7; k >= 0; k--) {
      const b = (byte >>> k) & 1;
      if (same) {
        const m = (mb >>> k) & 1;
        this.rc.bit(this.p, base + ((1 + m) << 8) + sym, b);
        if (m !== b) same = false;
      } else this.rc.bit(this.p, base + sym, b);
      sym = (sym << 1) | b;
    }
    this._push(byte & 0xFF);
    this.state = this.state < 4 ? 0 : (this.state < 10 ? this.state - 3 : this.state - 6);
    return this;
  }
  /** A match of `len` (2..273) bytes at distance dist + 1. */
  match(dist, len) {
    const ps = this._posState();
    this.rc.bit(this.p, IS_MATCH + (this.state << 4) + ps, 1);
    this.rc.bit(this.p, IS_REP + this.state, 0);
    this._len(LEN, len - 2, ps);
    this._dist(dist, len - 2);
    this.reps = [dist, this.reps[0], this.reps[1], this.reps[2]];
    this.state = this.state < 7 ? 7 : 10;
    this._copy(dist, len);
    return this;
  }
  rep0(len) {
    const ps = this._posState();
    this.rc.bit(this.p, IS_MATCH + (this.state << 4) + ps, 1);
    this.rc.bit(this.p, IS_REP + this.state, 1);
    this.rc.bit(this.p, IS_REP_G0 + this.state, 0);
    this.rc.bit(this.p, IS_REP0_LONG + (this.state << 4) + ps, 1);
    this._len(REP_LEN, len - 2, ps);
    this.state = this.state < 7 ? 8 : 11;
    this._copy(this.reps[0], len);
    return this;
  }
  shortRep() {
    const ps = this._posState();
    this.rc.bit(this.p, IS_MATCH + (this.state << 4) + ps, 1);
    this.rc.bit(this.p, IS_REP + this.state, 1);
    this.rc.bit(this.p, IS_REP_G0 + this.state, 0);
    this.rc.bit(this.p, IS_REP0_LONG + (this.state << 4) + ps, 0);
    this.state = this.state < 7 ? 9 : 11;
    this._copy(this.reps[0], 1);
    return this;
  }
  /** `n` bytes copied from `dist + 1` back: one match, then rep0s. */
  run(dist, n) {
    let left = n, first = true;
    while (left >= 2) {
      const k = Math.min(273, left - (left - 273 === 1 ? 2 : 0));
      if (first) this.match(dist, k); else this.rep0(k);
      first = false;
      left -= k;
    }
    if (left === 1) { if (first) this.lit(this._at(this._n - dist - 1)); else this.shortRep(); }
    return this;
  }
  end() {
    const ps = this._posState();
    this.rc.bit(this.p, IS_MATCH + (this.state << 4) + ps, 1);
    this.rc.bit(this.p, IS_REP + this.state, 0);
    this._len(LEN, 0, ps);
    this._dist(0xFFFFFFFF, 0);
    return this;
  }
  finish() { return this.rc.finish(); }
}

module.exports = { LzmaCraft, RangeEncoder };
