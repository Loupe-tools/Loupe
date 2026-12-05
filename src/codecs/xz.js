'use strict';
// ════════════════════════════════════════════════════════════════════════════
// xz.js — the .xz container: streams, blocks, filter chains, index, checks.
//
// Written from "The .xz File Format" specification (version 1.2.1, public
// domain). Every structure is read and checked: stream header and footer
// (CRC32, flags, backward size), block headers (CRC32, sizes, filter
// flags, padding), block padding, the check of each block (CRC32, CRC64
// and SHA-256 computed; other check IDs skipped), the index (records equal
// to the blocks read, CRC32). The blocks are kept as a count and a CRC64
// of their records, as liblzma keeps a hash: constant memory per stream
// whatever its number of blocks. Concatenated streams and stream padding are
// followed; data after the last stream that is not an xz stream ends the
// output (`trailing` counts it), as Python's lzma does.
//
//   Xz.decoder(bytes, opts) → stream (codec-budget.js), with
//     checkType / checkName (of the last stream started), blocks, streams,
//     trailing.
//   Xz.isXz(bytes) → the 6-byte magic is there.
//
// Filters: LZMA2 last, before it up to three of Delta, x86, PowerPC, IA64,
// ARM, ARM-Thumb, SPARC, ARM64 (each with its start offset). RISC-V and
// unknown filter IDs stop with 'unsupported'.
// ════════════════════════════════════════════════════════════════════════════

const Xz = (() => {
  const ERR = Codecs.ERR;
  const MAGIC = [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
  const CHECK_SIZE = [0, 4, 4, 4, 8, 8, 8, 16, 16, 16, 32, 32, 32, 64, 64, 64];
  const CHECK_NAME = { 0: 'None', 1: 'CRC32', 4: 'CRC64', 10: 'SHA-256' };
  const FILTERS = { 0x03: 'Delta', 0x04: 'x86', 0x05: 'PowerPC', 0x06: 'IA64', 0x07: 'ARM', 0x08: 'ARM-Thumb', 0x09: 'SPARC', 0x0A: 'ARM64', 0x0B: 'RISC-V', 0x21: 'LZMA2' };

  function isMagicPrefix(b, at) {
    for (let i = at; i < b.length; i++) if (b[i] !== MAGIC[i - at]) return false;
    return true;
  }

  function isXz(b) {
    if (!b || b.length < 6) return false;
    for (let i = 0; i < 6; i++) if (b[i] !== MAGIC[i]) return false;
    return true;
  }

  // ── CRC64 (ECMA-182, reflected 0xC96C5795D7870F42) in two 32-bit halves ──
  const C64 = (() => {
    const lo = new Uint32Array(256), hi = new Uint32Array(256);
    const PL = 0xD7870F42, PH = 0xC96C5795;
    for (let n = 0; n < 256; n++) {
      let l = n, h = 0;
      for (let k = 0; k < 8; k++) {
        const lsb = l & 1;
        l = ((l >>> 1) | ((h & 1) << 31)) >>> 0;
        h = h >>> 1;
        if (lsb) { l = (l ^ PL) >>> 0; h = (h ^ PH) >>> 0; }
      }
      lo[n] = l; hi[n] = h;
    }
    return { lo, hi };
  })();

  class Crc64 {
    constructor() { this.l = 0xFFFFFFFF; this.h = 0xFFFFFFFF; }
    update(b) {
      let l = this.l, h = this.h;
      const TL = C64.lo, TH = C64.hi;
      for (let i = 0; i < b.length; i++) {
        const x = (l ^ b[i]) & 0xFF;
        l = (((l >>> 8) | (h << 24)) ^ TL[x]) >>> 0;
        h = ((h >>> 8) ^ TH[x]) >>> 0;
      }
      this.l = l; this.h = h;
    }
    digest() {
      const l = (~this.l) >>> 0, h = (~this.h) >>> 0;
      const out = new Uint8Array(8);
      for (let i = 0; i < 4; i++) { out[i] = (l >>> (8 * i)) & 0xFF; out[4 + i] = (h >>> (8 * i)) & 0xFF; }
      return out;
    }
  }

  class Crc32 {
    constructor() { this.c = 0; }
    update(b) { this.c = Codecs.crc32(b, 0, b.length, this.c); }
    digest() {
      const c = this.c;
      return new Uint8Array([c & 0xFF, (c >>> 8) & 0xFF, (c >>> 16) & 0xFF, (c >>> 24) & 0xFF]);
    }
  }

  // ── SHA-256 (FIPS 180-4) ─────────────────────────────────────────────────
  const K256 = new Int32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  class Sha256 {
    constructor() {
      this.h = new Int32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
      this.buf = new Uint8Array(64);
      this.n = 0;
      this.len = 0;
      this.w = new Int32Array(64);
    }
    _block(b, o) {
      const w = this.w, h = this.h;
      for (let i = 0; i < 16; i++) w[i] = (b[o + 4 * i] << 24) | (b[o + 4 * i + 1] << 16) | (b[o + 4 * i + 2] << 8) | b[o + 4 * i + 3];
      for (let i = 16; i < 64; i++) {
        const a = w[i - 15], c = w[i - 2];
        const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
        const s1 = ((c >>> 17) | (c << 15)) ^ ((c >>> 19) | (c << 13)) ^ (c >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      let A = h[0], B = h[1], C = h[2], D = h[3], E = h[4], F = h[5], G = h[6], H = h[7];
      for (let i = 0; i < 64; i++) {
        const S1 = ((E >>> 6) | (E << 26)) ^ ((E >>> 11) | (E << 21)) ^ ((E >>> 25) | (E << 7));
        const ch = (E & F) ^ (~E & G);
        const t1 = (H + S1 + ch + K256[i] + w[i]) | 0;
        const S0 = ((A >>> 2) | (A << 30)) ^ ((A >>> 13) | (A << 19)) ^ ((A >>> 22) | (A << 10));
        const mj = (A & B) ^ (A & C) ^ (B & C);
        const t2 = (S0 + mj) | 0;
        H = G; G = F; F = E; E = (D + t1) | 0; D = C; C = B; B = A; A = (t1 + t2) | 0;
      }
      h[0] = (h[0] + A) | 0; h[1] = (h[1] + B) | 0; h[2] = (h[2] + C) | 0; h[3] = (h[3] + D) | 0;
      h[4] = (h[4] + E) | 0; h[5] = (h[5] + F) | 0; h[6] = (h[6] + G) | 0; h[7] = (h[7] + H) | 0;
    }
    update(d) {
      let i = 0;
      this.len += d.length;
      if (this.n > 0) {
        while (i < d.length && this.n < 64) this.buf[this.n++] = d[i++];
        if (this.n < 64) return;
        this._block(this.buf, 0);
        this.n = 0;
      }
      for (; i + 64 <= d.length; i += 64) this._block(d, i);
      while (i < d.length) this.buf[this.n++] = d[i++];
    }
    digest() {
      const bits = this.len * 8;
      const pad = new Uint8Array(((this.n < 56) ? 56 : 120) - this.n + 8);
      pad[0] = 0x80;
      const hiBits = Math.floor(bits / 0x100000000), loBits = bits >>> 0;
      const L = pad.length;
      pad[L - 8] = (hiBits >>> 24) & 0xFF; pad[L - 7] = (hiBits >>> 16) & 0xFF; pad[L - 6] = (hiBits >>> 8) & 0xFF; pad[L - 5] = hiBits & 0xFF;
      pad[L - 4] = (loBits >>> 24) & 0xFF; pad[L - 3] = (loBits >>> 16) & 0xFF; pad[L - 2] = (loBits >>> 8) & 0xFF; pad[L - 1] = loBits & 0xFF;
      const len = this.len;
      this.update(pad);
      this.len = len;
      const out = new Uint8Array(32);
      for (let i = 0; i < 8; i++) {
        out[4 * i] = (this.h[i] >>> 24) & 0xFF; out[4 * i + 1] = (this.h[i] >>> 16) & 0xFF;
        out[4 * i + 2] = (this.h[i] >>> 8) & 0xFF; out[4 * i + 3] = this.h[i] & 0xFF;
      }
      return out;
    }
  }

  function newCheck(type) {
    if (type === 1) return new Crc32();
    if (type === 4) return new Crc64();
    if (type === 10) return new Sha256();
    return null;
  }

  /** The blocks of a stream, kept as a count and a CRC64 of their index
   *  records (each a minimal variable-length integer pair, the only way the
   *  index may write them), as liblzma keeps them: constant memory however
   *  many blocks a stream has. */
  class RecordHash {
    constructor() { this.count = 0; this._h = new Crc64(); this._buf = new Uint8Array(18); }
    add(unpadded, size) {
      let n = putVli(this._buf, 0, unpadded);
      n = putVli(this._buf, n, size);
      this._h.update(this._buf.subarray(0, n));
      this.count++;
    }
    matches(other) {
      const a = this._h.digest(), b = other.digest();
      for (let i = 0; i < 8; i++) if (a[i] !== b[i]) return false;
      return true;
    }
  }

  function putVli(buf, at, v) {
    let n = at;
    while (v >= 0x80) { buf[n++] = (v % 128) | 0x80; v = Math.floor(v / 128); }
    buf[n++] = v;
    return n;
  }

  const u32 = (b, p) => (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0;

  /** A variable-length integer: { v, n } or a string saying why not. */
  function vli(b, p, end) {
    let v = 0, mul = 1;
    for (let i = 0; i < 9; i++) {
      if (p + i >= end) return 'truncated';
      const x = b[p + i];
      v += (x & 0x7F) * mul;
      mul *= 128;
      if ((x & 0x80) === 0) {
        if (i > 0 && x === 0) return 'corrupt';
        return { v, n: i + 1 };
      }
    }
    return 'corrupt';
  }

  class XzStream extends Codecs.Stream {
    constructor(bytes, opts) {
      super(opts);
      this._b = bytes;
      this._o = opts || {};
      this._p = 0;
      this._phase = 'start';     // start | blocks | after
      this._flags = 0;
      this._records = null;      // RecordHash of the blocks read in this stream
      this._block = null;
      this.checkType = -1;
      this.checkName = '';
      this.blocks = 0;
      this.streams = 0;
      this.trailing = 0;
    }

    _err(kind, what) {
      return kind === 'truncated'
        ? this._fail(ERR.TRUNCATED, `the xz ${what} is cut short`)
        : this._fail(ERR.CORRUPT, `the xz ${what} is corrupt`);
    }

    _read(max) {
      for (;;) {
        // Each block is a new LZMA2 stream with a clock of its own: this
        // one reads the clock across them (output plus a unit per block,
        // index and stream header).
        if (!this._poll()) return null;
        if (this._block) {
          const blk = this._block;
          const c = blk.top.read(max);
          if (c !== null) {
            blk.out += c.length;
            if (blk.uncomp >= 0 && blk.out > blk.uncomp) return this._fail(ERR.CORRUPT, 'an xz block holds more than its header declares');
            if (blk.check) blk.check.update(c);
            this._took(c.length, false);
            return c;
          }
          if (blk.top.error) {
            // Out of input inside the size the header declares, with the
            // file going on: the header lies, the file is not cut short.
            const e = blk.top.error;
            if (e.code === ERR.TRUNCATED && blk.comp >= 0 && blk.dataStart + blk.comp < this._b.length) {
              return this._fail(ERR.CORRUPT, 'an xz block\'s data runs past the compressed size its header declares');
            }
            return this._failWith(e);
          }
          if (!this._finishBlock()) return null;
          continue;
        }
        if (this._phase === 'start') { if (!this._streamHeader()) return null; continue; }
        if (this._phase === 'blocks') {
          this._spent += Codecs.WORK_UNIT;
          if (this._p >= this._b.length) return this._err('truncated', 'stream');
          if (this._b[this._p] === 0) { if (!this._index()) return null; continue; }
          if (!this._blockHeader()) return null;
          continue;
        }
        // After a stream: padding, then another stream or the end.
        const b = this._b;
        let q = this._p;
        while (q < b.length && b[q] === 0) q++;
        if (q >= b.length) {
          if ((q - this._p) % 4 !== 0) return this._fail(ERR.CORRUPT, 'the xz stream padding is not a multiple of four bytes');
          return this._end();
        }
        if ((q - this._p) % 4 === 0 && isXz(b.subarray(q))) { this._p = q; this._phase = 'start'; continue; }
        // The start of another stream's magic, cut short: as xz and
        // liblzma say, the file ends inside a stream.
        if ((q - this._p) % 4 === 0 && b.length - q < MAGIC.length && isMagicPrefix(b, q)) {
          return this._err('truncated', 'stream header');
        }
        this.trailing = b.length - this._p;
        return this._end();
      }
    }

    _streamHeader() {
      const b = this._b, p = this._p;
      if (p + 12 > b.length) return this._err('truncated', 'stream header');
      if (!isXz(b.subarray(p))) return this._fail(ERR.CORRUPT, 'not an xz stream');
      if (Codecs.crc32(b, p + 6, p + 8) !== u32(b, p + 8)) return this._err('corrupt', 'stream header');
      if (b[p + 6] !== 0 || (b[p + 7] & 0xF0) !== 0) return this._fail(ERR.UNSUPPORTED, 'the xz stream uses flags this reader does not know');
      this._flags = b[p + 7];
      this.checkType = this._flags & 0x0F;
      this.checkName = CHECK_NAME[this.checkType] || `check ${this.checkType} (not verified)`;
      this._records = new RecordHash();
      this._p = p + 12;
      this._phase = 'blocks';
      this.streams++;
      return true;
    }

    _blockHeader() {
      const b = this._b, p = this._p;
      const size = (b[p] + 1) * 4;
      if (p + size > b.length) return this._err('truncated', 'block header');
      const end = p + size - 4;
      if (Codecs.crc32(b, p, end) !== u32(b, end)) return this._err('corrupt', 'block header');
      const flags = b[p + 1];
      if (flags & 0x3C) return this._fail(ERR.UNSUPPORTED, 'the xz block header uses flags this reader does not know');
      let q = p + 2;
      let comp = -1, uncomp = -1;
      if (flags & 0x40) {
        const r = vli(b, q, end);
        if (typeof r === 'string' || r.v === 0) return this._err('corrupt', 'block header');
        comp = r.v; q += r.n;
      }
      if (flags & 0x80) {
        const r = vli(b, q, end);
        if (typeof r === 'string') return this._err('corrupt', 'block header');
        uncomp = r.v; q += r.n;
      }
      const filters = [];
      const nf = (flags & 3) + 1;
      for (let i = 0; i < nf; i++) {
        const id = vli(b, q, end);
        if (typeof id === 'string') return this._err('corrupt', 'block header');
        q += id.n;
        const ps = vli(b, q, end);
        if (typeof ps === 'string' || q + ps.n + ps.v > end) return this._err('corrupt', 'block header');
        q += ps.n;
        filters.push({ id: id.v, props: b.subarray(q, q + ps.v) });
        q += ps.v;
      }
      for (; q < end; q++) if (b[q] !== 0) return this._err('corrupt', 'block header');

      const dataStart = p + size;
      const dataEnd = comp >= 0 ? Math.min(b.length, dataStart + comp) : b.length;
      const last = filters[filters.length - 1];
      if (last.id !== 0x21) return this._fail(ERR.UNSUPPORTED, `the xz block's last filter is ${FILTERS[last.id] || 'filter 0x' + last.id.toString(16)}, not LZMA2`);
      if (last.props.length !== 1 || last.props[0] > 40) return this._err('corrupt', 'LZMA2 filter properties');
      const params = { dictProp: last.props[0] };
      if (uncomp >= 0) params.maxOut = uncomp;
      const lz = Lzma.lzma2(b.subarray(dataStart, dataEnd), params, this._o);
      let top = lz;
      for (let i = filters.length - 2; i >= 0; i--) {
        const f = filters[i];
        const pr = f.props;
        if (f.id === 0x21) return this._err('corrupt', 'filter chain (LZMA2 before the last filter)');
        if (f.id === 0x03) {
          if (pr.length !== 1) return this._err('corrupt', 'Delta filter properties');
          top = Filters.delta(top, { distance: pr[0] + 1 }, this._o);
          continue;
        }
        const make = { 0x04: Filters.x86, 0x05: Filters.powerpc, 0x06: Filters.ia64, 0x07: Filters.arm, 0x08: Filters.armThumb, 0x09: Filters.sparc, 0x0A: Filters.arm64 }[f.id];
        if (!make) return this._fail(ERR.UNSUPPORTED, `the xz ${FILTERS[f.id] || 'filter 0x' + f.id.toString(16)} filter is not supported`);
        if (pr.length !== 0 && pr.length !== 4) return this._err('corrupt', 'BCJ filter properties');
        top = make(top, { start: pr.length === 4 ? u32(pr, 0) : 0 }, this._o);
      }
      this._block = { start: p, headerSize: size, dataStart, comp, uncomp, lz, top, out: 0, check: newCheck(this.checkType) };
      this.blocks++;
      return true;
    }

    _finishBlock() {
      const blk = this._block, b = this._b;
      this._block = null;
      const comp = blk.lz.consumed;
      if (blk.comp >= 0 && comp !== blk.comp) return this._err('corrupt', 'block (compressed size differs from its header)');
      if (blk.uncomp >= 0 && blk.out !== blk.uncomp) return this._err('corrupt', 'block (uncompressed size differs from its header)');
      let q = blk.dataStart + comp;
      const pad = (4 - (comp % 4)) % 4;
      if (q + pad > b.length) return this._err('truncated', 'block');
      for (let i = 0; i < pad; i++) if (b[q + i] !== 0) return this._err('corrupt', 'block padding');
      q += pad;
      const cs = CHECK_SIZE[this.checkType];
      if (q + cs > b.length) return this._err('truncated', 'block check');
      if (blk.check) {
        const d = blk.check.digest();
        for (let i = 0; i < cs; i++) {
          if (d[i] !== b[q + i]) return this._fail(ERR.CORRUPT, `the xz block's ${this.checkName} does not match its data`);
        }
      }
      this._records.add(blk.headerSize + comp + cs, blk.out);
      this._p = q + cs;
      return true;
    }

    _index() {
      const b = this._b, start = this._p;
      let q = start + 1;
      const cnt = vli(b, q, b.length);
      if (typeof cnt === 'string') return this._err(cnt, 'index');
      q += cnt.n;
      if (cnt.v !== this._records.count) return this._err('corrupt', 'index (record count differs from the blocks)');
      // The records as the index writes them, hashed as the blocks were.
      const seen = new Crc64();
      for (let i = 0; i < cnt.v; i++) {
        if ((i & 0xFFFF) === 0 && !this._work(Codecs.WORK_UNIT)) return false;
        const at = q;
        const a = vli(b, q, b.length);
        if (typeof a === 'string') return this._err(a, 'index');
        q += a.n;
        const c = vli(b, q, b.length);
        if (typeof c === 'string') return this._err(c, 'index');
        q += c.n;
        seen.update(b.subarray(at, q));
      }
      if (!this._records.matches(seen)) return this._err('corrupt', 'index (its records differ from the blocks)');
      while ((q - start) % 4 !== 0) {
        if (q >= b.length) return this._err('truncated', 'index');
        if (b[q] !== 0) return this._err('corrupt', 'index padding');
        q++;
      }
      if (q + 4 > b.length) return this._err('truncated', 'index');
      if (Codecs.crc32(b, start, q) !== u32(b, q)) return this._err('corrupt', 'index');
      const indexSize = q + 4 - start;
      q += 4;
      // Stream footer.
      if (q + 12 > b.length) return this._err('truncated', 'stream footer');
      if (Codecs.crc32(b, q + 4, q + 10) !== u32(b, q)) return this._err('corrupt', 'stream footer');
      if ((u32(b, q + 4) + 1) * 4 !== indexSize) return this._err('corrupt', 'stream footer (backward size)');
      if (b[q + 8] !== 0 || b[q + 9] !== this._flags) return this._err('corrupt', 'stream footer (flags differ from the header)');
      if (b[q + 10] !== 0x59 || b[q + 11] !== 0x5A) return this._err('corrupt', 'stream footer');
      this._p = q + 12;
      this._phase = 'after';
      return true;
    }
  }

  function decoder(bytes, opts) { return new XzStream(bytes, opts); }

  return Object.freeze({ decoder, isXz, Crc64, Sha256, CHECK_NAME });
})();

if (typeof window !== 'undefined') window.Xz = Xz;
