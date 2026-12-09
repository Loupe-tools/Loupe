'use strict';
// ════════════════════════════════════════════════════════════════════════════
// lzma.js — LZMA and LZMA2 decoders, bounded and incremental.
//
// Written from the LZMA specification and reference decoder in Igor Pavlov's
// LZMA SDK (lzma-specification.txt, LzmaSpec.cpp; public domain) and the
// LZMA2 chunk format as the .xz file format specification and the SDK's
// Lzma2Dec describe it. No code from 7-Zip's LGPL sources.
//
//   Lzma.raw(bytes, { props, outSize }, opts)    LZMA as 7z and ZIP store it:
//       props: the 5 property bytes (lc/lp/pb byte, dictionary size LE) or
//       { lc, lp, pb, dictSize }; outSize: bytes to produce, or -1 when the
//       stream ends with an end marker.
//   Lzma.alone(bytes, opts)                       the .lzma ("LZMA alone") file.
//   Lzma.lzma2(bytes, { dictProp | dictSize, outSize }, opts)   LZMA2 chunks.
//
// Each returns a stream (contract in codec-budget.js). `consumed` is how many
// input bytes the stream has used: after an LZMA2 stream ends it is where the
// next structure starts (xz blocks rely on it).
//
// Bounds: the window is min(dictionary, output size, DECODE_MAX_WINDOW); it
// starts at 4 KiB and doubles as output is produced up to 2 MiB, then takes
// its full size; a match reaching past it stops with 'window'. Output is charged
// to `opts.budget` and the clock checked every 256 KiB. Input is never read
// past its end: a symbol that needs bytes the input lacks stops the stream
// with 'truncated' before it is emitted.
// ════════════════════════════════════════════════════════════════════════════

const Lzma = (() => {
  const ERR = Codecs.ERR;

  // Probability array layout (one Uint16Array; LzmaSpec.cpp's decoders).
  const IS_MATCH = 0;              // [state << 4 | posState] 12 * 16
  const IS_REP = 192;              // [state] 12
  const IS_REP_G0 = 204;
  const IS_REP_G1 = 216;
  const IS_REP_G2 = 228;
  const IS_REP0_LONG = 240;        // [state << 4 | posState]
  const POS_SLOT = 432;            // [lenState << 6] 4 * 64
  const SPEC_POS = 688;            // 1 + kNumFullDistances - kEndPosModelIndex = 115
  const ALIGN = 803;               // 16
  const LEN = 819;                 // choice, choice2, low[16][8], mid[16][8], high[256]
  const REP_LEN = 1333;
  const LITERAL = 1847;            // 0x300 << (lc + lp)
  // The range coder's 32-bit range and code are kept in int32s; unsigned
  // order is compared with the sign bit flipped.
  const SIGN = -2147483648;

  const ST_LIMIT = 0, ST_END = 1, ST_TRUNC = 2, ST_CORRUPT = 3, ST_WINDOW = 4;

  /** { lc, lp, pb } from the properties byte, or null when it is invalid. */
  function decodePropsByte(d) {
    if (!(d >= 0 && d < 225)) return null;
    return { lc: d % 9, lp: Math.floor(d / 9) % 5, pb: Math.floor(d / 45) };
  }

  /** The 5-byte LZMA properties (7z coder props, .lzma header). */
  function parseProps(b) {
    if (!b || b.length < 5) return null;
    const p = decodePropsByte(b[0]);
    if (!p) return null;
    p.dictSize = (b[1] | (b[2] << 8) | (b[3] << 16) | (b[4] << 24)) >>> 0;
    return p;
  }

  /** LZMA2's one-byte dictionary size (7z coder props, xz filter props). */
  function lzma2DictSize(prop) {
    if (!(prop >= 0 && prop <= 40)) return -1;
    if (prop === 40) return 0xFFFFFFFF;
    return (2 | (prop & 1)) * Math.pow(2, (prop >>> 1) + 11);
  }

  // ── The decoder core: range decoder, window, LZMA state ─────────────────
  class Core {
    constructor(winSize, dictSize, outKnown) {
      this.winSize = winSize;
      this.dictSize = Math.max(4096, dictSize);
      this.outKnown = outKnown;
      this.win = null;
      this.wpos = 0;
      this.total = 0;            // bytes since the last dictionary reset
      this.p = null;
      this.lc = 0; this.lp = 0; this.pb = 0;
      this.state = 0; this.rep0 = 0; this.rep1 = 0; this.rep2 = 0; this.rep3 = 0;
      this.remLen = 0;
      this.range = 0; this.code = 0;
      this.inp = null; this.ip = 0; this.inEnd = 0;
      this.msg = '';
    }

    setProps(lc, lp, pb) {
      this.lc = lc; this.lp = lp; this.pb = pb;
      const need = LITERAL + (0x300 << (lc + lp));
      if (!this.p || this.p.length < need) this.p = new Uint16Array(need);
    }

    resetState() {
      const n = LITERAL + (0x300 << (this.lc + this.lp));
      this.p.fill(1024, 0, n);
      this.state = 0; this.rep0 = 0; this.rep1 = 0; this.rep2 = 0; this.rep3 = 0;
      this.remLen = 0;
    }

    resetDict() { this.total = 0; this.remLen = 0; }

    /** Starts the range decoder on inp[start, end). False, with `msg`, when
     *  the first bytes are not a range-coder start. */
    initRc(inp, start, end) {
      this.inp = inp; this.inEnd = end;
      if (start + 5 > end) { this.ip = end + 1; this.msg = 'the stream ends before its range coder starts'; return ST_TRUNC; }
      if (inp[start] !== 0) { this.msg = 'the range coder does not start with a zero byte'; return ST_CORRUPT; }
      this.code = (inp[start + 1] << 24) | (inp[start + 2] << 16) | (inp[start + 3] << 8) | inp[start + 4];
      this.range = -1;
      this.ip = start + 5;
      if (this.code === -1) { this.msg = 'the range coder starts in an impossible state'; return ST_CORRUPT; }
      return ST_LIMIT;
    }

    /** Makes room to write at least one byte at `wpos`. */
    room() {
      if (!this.win) {
        // 4 KiB first, grown as output comes, whatever the stream declares:
        // a stream that ends after a few bytes (an xz block of one byte, a
        // header that says 16 MiB and holds 100 bytes) costs that.
        this.win = new Uint8Array(Math.min(this.winSize, 4096));
        return;
      }
      if (this.wpos < this.win.length) return;
      if (this.win.length < this.winSize) {
        // Doubles up to 2 MiB, then the whole window: the copy never holds
        // more than the window and 2 MiB at once.
        const n = this.win.length * 2 <= (2 << 20) ? Math.min(this.winSize, this.win.length * 2) : this.winSize;
        const w = new Uint8Array(n);
        w.set(this.win);
        this.win = w;
      } else {
        this.wpos = 0;
      }
    }

    /** Copies n stored bytes (an LZMA2 uncompressed chunk) into the window. */
    putStored(src, from, n) {
      this.win.set(src.subarray(from, from + n), this.wpos);
      this.wpos += n;
      this.total += n;
    }

    _copyMatch(limit) {
      const win = this.win, winSize = this.winSize;
      let wpos = this.wpos;
      let n = this.remLen;
      if (n > limit - wpos) n = limit - wpos;
      this.remLen -= n;
      this.total += n;
      let src = wpos - this.rep0 - 1;
      if (src < 0) src += winSize;
      if (src + n <= wpos) {
        if (n > 32) { win.copyWithin(wpos, src, src + n); wpos += n; }
        else { while (n-- > 0) win[wpos++] = win[src++]; }
      } else {
        while (n-- > 0) {
          win[wpos++] = win[src++];
          if (src === winSize) src = 0;
        }
      }
      this.wpos = wpos;
    }

    /** Decodes until `wpos` reaches `limit` (≤ win.length) or the stream
     *  stops. Returns ST_*; on a stop the window holds only whole symbols. */
    run(limit, allowMarker) {
      if (this.remLen > 0) {
        this._copyMatch(limit);
        if (this.wpos >= limit) return ST_LIMIT;
      }
      const P = this.p, win = this.win, winSize = this.winSize;
      const inp = this.inp, inEnd = this.inEnd;
      const lc = this.lc, lpMask = (1 << this.lp) - 1, pbMask = (1 << this.pb) - 1;
      const dictSize = this.dictSize;
      let range = this.range, code = this.code, ip = this.ip;
      let wpos = this.wpos, total = this.total, state = this.state;
      let rep0 = this.rep0, rep1 = this.rep1, rep2 = this.rep2, rep3 = this.rep3;
      let status = ST_LIMIT;
      let i, prob, bound, bit, sym;

      while (wpos < limit) {
        const posState = total & pbMask;
        i = IS_MATCH + (state << 4) + posState;
        prob = P[i]; bound = ((range >>> 11) * prob) | 0;
        if ((code ^ SIGN) < (bound ^ SIGN)) {
          range = bound; P[i] = prob + ((2048 - prob) >>> 5);
          if ((range >>> 24) === 0) { range <<= 8; code = (code << 8) | (ip < inEnd ? inp[ip] : 0); ip++; }
          // Literal.
          const prev = total === 0 ? 0 : win[(wpos === 0 ? winSize : wpos) - 1];
          const base = LITERAL + 0x300 * (((total & lpMask) << lc) + (prev >>> (8 - lc)));
          sym = 1;
          if (state >= 7) {
            let mpos = wpos - rep0 - 1;
            if (mpos < 0) mpos += winSize;
            let mb = win[mpos];
            do {
              const mbit = (mb >>> 7) & 1;
              mb <<= 1;
              i = base + ((1 + mbit) << 8) + sym;
              prob = P[i]; bound = ((range >>> 11) * prob) | 0;
              if ((code ^ SIGN) < (bound ^ SIGN)) { range = bound; P[i] = prob + ((2048 - prob) >>> 5); bit = 0; }
              else { range = (range - bound) | 0; code = (code - bound) | 0; P[i] = prob - (prob >>> 5); bit = 1; }
              if ((range >>> 24) === 0) { range <<= 8; code = (code << 8) | (ip < inEnd ? inp[ip] : 0); ip++; }
              sym = (sym << 1) | bit;
              if (mbit !== bit) break;
            } while (sym < 0x100);
          }
          while (sym < 0x100) {
            i = base + sym;
            prob = P[i]; bound = ((range >>> 11) * prob) | 0;
            if ((code ^ SIGN) < (bound ^ SIGN)) { range = bound; P[i] = prob + ((2048 - prob) >>> 5); sym <<= 1; }
            else { range = (range - bound) | 0; code = (code - bound) | 0; P[i] = prob - (prob >>> 5); sym = (sym << 1) | 1; }
            if ((range >>> 24) === 0) { range <<= 8; code = (code << 8) | (ip < inEnd ? inp[ip] : 0); ip++; }
          }
          if (ip > inEnd) { status = ST_TRUNC; break; }
          win[wpos++] = sym & 0xFF;
          total++;
          state = state < 4 ? 0 : (state < 10 ? state - 3 : state - 6);
          continue;
        }
        range = (range - bound) | 0; code = (code - bound) | 0; P[i] = prob - (prob >>> 5);
        if ((range >>> 24) === 0) { range <<= 8; code = (code << 8) | (ip < inEnd ? inp[ip] : 0); ip++; }

        i = IS_REP + state;
        prob = P[i]; bound = ((range >>> 11) * prob) | 0;
        let lenBase, isRep;
        if ((code ^ SIGN) < (bound ^ SIGN)) {
          range = bound; P[i] = prob + ((2048 - prob) >>> 5);
          if ((range >>> 24) === 0) { range <<= 8; code = (code << 8) | (ip < inEnd ? inp[ip] : 0); ip++; }
          isRep = false;
          rep3 = rep2; rep2 = rep1; rep1 = rep0;
          lenBase = LEN;
          state = state < 7 ? 7 : 10;
        } else {
          range = (range - bound) | 0; code = (code - bound) | 0; P[i] = prob - (prob >>> 5);
          if ((range >>> 24) === 0) { range <<= 8; code = (code << 8) | (ip < inEnd ? inp[ip] : 0); ip++; }
          isRep = true;
          if (total === 0) {
            if (ip > inEnd) { status = ST_TRUNC; break; }
            this.msg = 'a repeated match before any data';
            status = ST_CORRUPT; break;
          }
          i = IS_REP_G0 + state;
          prob = P[i]; bound = ((range >>> 11) * prob) | 0;
          if ((code ^ SIGN) < (bound ^ SIGN)) {
            range = bound; P[i] = prob + ((2048 - prob) >>> 5);
            if ((range >>> 24) === 0) { range <<= 8; code = (code << 8) | (ip < inEnd ? inp[ip] : 0); ip++; }
            i = IS_REP0_LONG + (state << 4) + posState;
            prob = P[i]; bound = ((range >>> 11) * prob) | 0;
            if ((code ^ SIGN) < (bound ^ SIGN)) {
              range = bound; P[i] = prob + ((2048 - prob) >>> 5);
              if ((range >>> 24) === 0) { range <<= 8; code = (code << 8) | (ip < inEnd ? inp[ip] : 0); ip++; }
              // Short rep: one byte at rep0.
              if (ip > inEnd) { status = ST_TRUNC; break; }
              if (rep0 >= total || rep0 >= dictSize) { this.msg = 'a match reaches before the start of the data'; status = ST_CORRUPT; break; }
              if (rep0 >= winSize) { status = ST_WINDOW; break; }
              state = state < 7 ? 9 : 11;
              let mpos = wpos - rep0 - 1;
              if (mpos < 0) mpos += winSize;
              win[wpos++] = win[mpos];
              total++;
              continue;
            }
            range = (range - bound) | 0; code = (code - bound) | 0; P[i] = prob - (prob >>> 5);
            if ((range >>> 24) === 0) { range <<= 8; code = (code << 8) | (ip < inEnd ? inp[ip] : 0); ip++; }
          } else {
            range = (range - bound) | 0; code = (code - bound) | 0; P[i] = prob - (prob >>> 5);
            if ((range >>> 24) === 0) { range <<= 8; code = (code << 8) | (ip < inEnd ? inp[ip] : 0); ip++; }
            let dist;
            i = IS_REP_G1 + state;
            prob = P[i]; bound = ((range >>> 11) * prob) | 0;
            if ((code ^ SIGN) < (bound ^ SIGN)) {
              range = bound; P[i] = prob + ((2048 - prob) >>> 5);
              if ((range >>> 24) === 0) { range <<= 8; code = (code << 8) | (ip < inEnd ? inp[ip] : 0); ip++; }
              dist = rep1;
            } else {
              range = (range - bound) | 0; code = (code - bound) | 0; P[i] = prob - (prob >>> 5);
              if ((range >>> 24) === 0) { range <<= 8; code = (code << 8) | (ip < inEnd ? inp[ip] : 0); ip++; }
              i = IS_REP_G2 + state;
              prob = P[i]; bound = ((range >>> 11) * prob) | 0;
              if ((code ^ SIGN) < (bound ^ SIGN)) {
                range = bound; P[i] = prob + ((2048 - prob) >>> 5);
                if ((range >>> 24) === 0) { range <<= 8; code = (code << 8) | (ip < inEnd ? inp[ip] : 0); ip++; }
                dist = rep2;
              } else {
                range = (range - bound) | 0; code = (code - bound) | 0; P[i] = prob - (prob >>> 5);
                if ((range >>> 24) === 0) { range <<= 8; code = (code << 8) | (ip < inEnd ? inp[ip] : 0); ip++; }
                dist = rep3;
                rep3 = rep2;
              }
              rep2 = rep1;
            }
            rep1 = rep0;
            rep0 = dist;
          }
          lenBase = REP_LEN;
          state = state < 7 ? 8 : 11;
        }

        // Match length: choice → low[posState] (3 bits), choice2 → mid (3 bits), else high (8 bits).
        let len, treeBase, treeBits;
        i = lenBase;
        prob = P[i]; bound = ((range >>> 11) * prob) | 0;
        if ((code ^ SIGN) < (bound ^ SIGN)) {
          range = bound; P[i] = prob + ((2048 - prob) >>> 5);
          if ((range >>> 24) === 0) { range <<= 8; code = (code << 8) | (ip < inEnd ? inp[ip] : 0); ip++; }
          treeBase = lenBase + 2 + (posState << 3); treeBits = 3; len = 0;
        } else {
          range = (range - bound) | 0; code = (code - bound) | 0; P[i] = prob - (prob >>> 5);
          if ((range >>> 24) === 0) { range <<= 8; code = (code << 8) | (ip < inEnd ? inp[ip] : 0); ip++; }
          i = lenBase + 1;
          prob = P[i]; bound = ((range >>> 11) * prob) | 0;
          if ((code ^ SIGN) < (bound ^ SIGN)) {
            range = bound; P[i] = prob + ((2048 - prob) >>> 5);
            if ((range >>> 24) === 0) { range <<= 8; code = (code << 8) | (ip < inEnd ? inp[ip] : 0); ip++; }
            treeBase = lenBase + 130 + (posState << 3); treeBits = 3; len = 8;
          } else {
            range = (range - bound) | 0; code = (code - bound) | 0; P[i] = prob - (prob >>> 5);
            if ((range >>> 24) === 0) { range <<= 8; code = (code << 8) | (ip < inEnd ? inp[ip] : 0); ip++; }
            treeBase = lenBase + 258; treeBits = 8; len = 16;
          }
        }
        sym = 1;
        for (let k = 0; k < treeBits; k++) {
          i = treeBase + sym;
          prob = P[i]; bound = ((range >>> 11) * prob) | 0;
          if ((code ^ SIGN) < (bound ^ SIGN)) { range = bound; P[i] = prob + ((2048 - prob) >>> 5); sym <<= 1; }
          else { range = (range - bound) | 0; code = (code - bound) | 0; P[i] = prob - (prob >>> 5); sym = (sym << 1) | 1; }
          if ((range >>> 24) === 0) { range <<= 8; code = (code << 8) | (ip < inEnd ? inp[ip] : 0); ip++; }
        }
        len += sym - (1 << treeBits);

        if (!isRep) {
          // Distance: a 6-bit slot per length state, then direct and aligned bits.
          const lenState = len < 3 ? len : 3;
          treeBase = POS_SLOT + (lenState << 6);
          sym = 1;
          for (let k = 0; k < 6; k++) {
            i = treeBase + sym;
            prob = P[i]; bound = ((range >>> 11) * prob) | 0;
            if ((code ^ SIGN) < (bound ^ SIGN)) { range = bound; P[i] = prob + ((2048 - prob) >>> 5); sym <<= 1; }
            else { range = (range - bound) | 0; code = (code - bound) | 0; P[i] = prob - (prob >>> 5); sym = (sym << 1) | 1; }
            if ((range >>> 24) === 0) { range <<= 8; code = (code << 8) | (ip < inEnd ? inp[ip] : 0); ip++; }
          }
          const slot = sym - 64;
          let dist;
          if (slot < 4) {
            dist = slot;
          } else {
            const nd = (slot >>> 1) - 1;
            dist = (2 | (slot & 1)) * Math.pow(2, nd);
            let rb, m = 1, r = 0;
            if (slot < 14) {
              rb = SPEC_POS + dist - slot;
              for (let k = 0; k < nd; k++) {
                i = rb + m;
                prob = P[i]; bound = ((range >>> 11) * prob) | 0;
                if ((code ^ SIGN) < (bound ^ SIGN)) { range = bound; P[i] = prob + ((2048 - prob) >>> 5); m <<= 1; }
                else { range = (range - bound) | 0; code = (code - bound) | 0; P[i] = prob - (prob >>> 5); m = (m << 1) | 1; r |= 1 << k; }
                if ((range >>> 24) === 0) { range <<= 8; code = (code << 8) | (ip < inEnd ? inp[ip] : 0); ip++; }
              }
              dist += r;
            } else {
              let d = 0;
              for (let k = nd - 4; k > 0; k--) {
                range = range >>> 1;
                code = (code - range) | 0;
                const t = code >> 31;          // -1: code was below range
                code = (code + (range & t)) | 0;
                d = d * 2 + (t + 1);
                if ((range >>> 24) === 0) { range <<= 8; code = (code << 8) | (ip < inEnd ? inp[ip] : 0); ip++; }
              }
              for (let k = 0; k < 4; k++) {
                i = ALIGN + m;
                prob = P[i]; bound = ((range >>> 11) * prob) | 0;
                if ((code ^ SIGN) < (bound ^ SIGN)) { range = bound; P[i] = prob + ((2048 - prob) >>> 5); m <<= 1; }
                else { range = (range - bound) | 0; code = (code - bound) | 0; P[i] = prob - (prob >>> 5); m = (m << 1) | 1; r |= 1 << k; }
                if ((range >>> 24) === 0) { range <<= 8; code = (code << 8) | (ip < inEnd ? inp[ip] : 0); ip++; }
              }
              dist += d * 16 + r;
            }
          }
          if (ip > inEnd) { status = ST_TRUNC; break; }
          if (dist === 0xFFFFFFFF) {
            if (!allowMarker) { this.msg = 'an end marker where none is allowed'; status = ST_CORRUPT; break; }
            status = ST_END; break;
          }
          rep0 = dist;
        }
        if (ip > inEnd) { status = ST_TRUNC; break; }
        if (rep0 >= total || rep0 >= dictSize) { this.msg = 'a match reaches before the start of the data'; status = ST_CORRUPT; break; }
        if (rep0 >= winSize) { status = ST_WINDOW; break; }

        // Copy the match, up to the limit; the rest waits in remLen.
        let n = len + 2;
        const room = limit - wpos;
        if (n > room) { this.remLen = n - room; n = room; }
        total += n;
        let src = wpos - rep0 - 1;
        if (src < 0) src += winSize;
        if (src + n <= wpos && n > 32) {
          win.copyWithin(wpos, src, src + n);
          wpos += n;
        } else {
          while (n-- > 0) {
            win[wpos++] = win[src++];
            if (src === winSize) src = 0;
          }
        }
      }

      this.range = range; this.code = code; this.ip = ip;
      this.wpos = wpos; this.total = total; this.state = state;
      this.rep0 = rep0; this.rep1 = rep1; this.rep2 = rep2; this.rep3 = rep3;
      return status;
    }
  }

  function windowMessage(dictSize, winSize) {
    return `a match reaches past the ${Codecs.fmtSize(winSize)} window Loupe keeps (the stream declares a ${Codecs.fmtSize(dictSize)} dictionary)`;
  }

  // ── LZMA (7z coder 030101, ZIP method 14, .lzma) ─────────────────────────
  class LzmaStream extends Codecs.Stream {
    constructor(bytes, params, opts) {
      super(opts);
      const pr = params || {};
      const props = pr.props instanceof Uint8Array ? parseProps(pr.props) : pr.props;
      this._in = bytes;
      this.outSize = Number.isFinite(pr.outSize) && pr.outSize >= 0 ? pr.outSize : -1;
      this.consumed = 0;
      this._pending = null;
      this._started = false;
      if (!props || !(props.lc >= 0 && props.lc <= 8 && props.lp >= 0 && props.lp <= 4 && props.pb >= 0 && props.pb <= 4)) {
        this._fail(ERR.CORRUPT, 'LZMA properties are not valid');
        return;
      }
      this.dictSize = props.dictSize >>> 0;
      const known = this.outSize >= 0;
      this._core = new Core(Codecs.windowFor(this.dictSize, known ? this.outSize : -1, opts), this.dictSize, known);
      this._core.setProps(props.lc, props.lp, props.pb);
      this._core.resetState();
    }

    _read(max) {
      if (this._pending) return this._flushPending();
      const core = this._core;
      if (this.outSize >= 0 && this.produced >= this.outSize) return this._end();
      if (!this._started) {
        this._started = true;
        const st = core.initRc(this._in, 0, this._in.length);
        if (st !== ST_LIMIT) return this._stop(st);
      }
      let n = this._allow(max, true);
      if (!n) return null;
      const outLeft = this.outSize >= 0 ? this.outSize - this.produced : Infinity;
      core.room();
      if (n > outLeft) n = outLeft;
      if (n > core.win.length - core.wpos) n = core.win.length - core.wpos;
      const start = core.wpos;
      const st = core.run(start + n, true);
      this.consumed = Math.min(core.ip, this._in.length);
      const got = core.wpos - start;
      if (st === ST_END) {
        if (core.code !== 0) this._pending = { code: ERR.CORRUPT, message: 'the LZMA stream ends with a bad range-coder state' };
        else if (this.outSize >= 0 && this.produced + got < this.outSize) {
          this._pending = { code: ERR.CORRUPT, message: `the LZMA stream ends after ${this.produced + got} of the ${this.outSize} bytes it declares` };
        } else this._pending = { done: true };
      } else if (st !== ST_LIMIT) {
        this._pending = this._stopError(st);
      }
      if (got === 0) return this._flushPending();
      this._took(got, true);
      const out = core.win.slice(start, core.wpos);
      if (st === ST_LIMIT && this.outSize >= 0 && this.produced >= this.outSize) this._pending = this._finish();
      return out;
    }

    /** At the declared size: the stream must end there, as 7-Zip and
     *  liblzma require. The range coder is at rest (code 0), or an end
     *  marker follows; a match running past the size, or more data, is
     *  corrupt. Runs after the last slice is taken: it may write into the
     *  window. */
    _finish() {
      const core = this._core;
      if (core.remLen !== 0) return { code: ERR.CORRUPT, message: 'the LZMA stream ends inside a match at its declared size' };
      if (core.code === 0) return { done: true };
      core.room();
      const st = core.run(core.wpos + 1, true);
      this.consumed = Math.min(core.ip, this._in.length);
      if (st === ST_END && core.code === 0) return { done: true };
      if (st === ST_TRUNC) return { code: ERR.TRUNCATED, message: 'the LZMA stream is cut short at its declared size' };
      return { code: ERR.CORRUPT, message: 'the LZMA stream does not end at its declared size' };
    }

    /** A stream that declares 0 bytes ends in `_read` before its range
     *  coder starts, so it reads nothing. 7-Zip still reads its five
     *  starting bytes and checks them where its folder ends: a zero byte,
     *  then the coder at rest or an end marker; anything else, or fewer
     *  bytes, is a data error. This does that, once the stream has ended
     *  cleanly, for the 7z folder that asks whether its coder is done
     *  (sevenz-folder.js `packUse`); `consumed` then counts what it read.
     *  Null when they hold, else the error. No other caller reads the
     *  stream differently: `_read` is unchanged, and only that caller
     *  calls this. */
    endEmpty() {
      if (this._emptyEnd !== undefined) return this._emptyEnd;
      if (this._started || this.outSize !== 0 || !this.ended || this.error) return null;
      this._started = true;
      const core = this._core;
      const st = core.initRc(this._in, 0, this._in.length);
      this.consumed = Math.min(core.ip, this._in.length);
      const e = st !== ST_LIMIT ? this._stopError(st) : this._finish();
      this._emptyEnd = e.done ? null : e;
      return this._emptyEnd;
    }

    _flushPending() {
      const e = this._pending;
      this._pending = null;
      if (!e || e.done) return this._end();
      return this._fail(e.code, e.message);
    }

    _stopError(st) {
      const core = this._core;
      if (st === ST_TRUNC) return { code: ERR.TRUNCATED, message: 'the LZMA stream is cut short' };
      if (st === ST_WINDOW) return { code: ERR.WINDOW, message: windowMessage(this.dictSize, core.winSize) };
      return { code: ERR.CORRUPT, message: 'the LZMA data is corrupt: ' + (core.msg || 'bad data') };
    }

    _stop(st) { const e = this._stopError(st); return this._fail(e.code, e.message); }
  }

  function alone(bytes, opts) {
    if (!bytes || bytes.length < 13) return Codecs.failed(ERR.TRUNCATED, 'the .lzma header is cut short');
    const lo = (bytes[5] | (bytes[6] << 8) | (bytes[7] << 16) | (bytes[8] << 24)) >>> 0;
    const hi = (bytes[9] | (bytes[10] << 8) | (bytes[11] << 16) | (bytes[12] << 24)) >>> 0;
    const unknown = lo === 0xFFFFFFFF && hi === 0xFFFFFFFF;
    const outSize = unknown ? -1 : (hi >= 0x200000 ? Number.MAX_SAFE_INTEGER : hi * 0x100000000 + lo);
    const s = new LzmaStream(bytes.subarray(13), { props: bytes.subarray(0, 5), outSize }, opts);
    s.headerSize = 13;
    return s;
  }

  // ── LZMA2 (7z coder 21, xz filter 0x21) ──────────────────────────────────
  class Lzma2Stream extends Codecs.Stream {
    constructor(bytes, params, opts) {
      super(opts);
      const pr = params || {};
      this._in = bytes;
      this.outSize = Number.isFinite(pr.outSize) && pr.outSize >= 0 ? pr.outSize : -1;
      // maxOut: the stream must end (0x00) by then (an xz block's declared
      // size); outSize: stop there whatever follows (7z).
      this.maxOut = Number.isFinite(pr.maxOut) && pr.maxOut >= 0 ? pr.maxOut : -1;
      this.dictSize = Number.isFinite(pr.dictSize) ? pr.dictSize : lzma2DictSize(pr.dictProp);
      this.consumed = 0;
      this._pos = 0;                 // next control byte
      this._kind = 0;                // 0 between chunks, 1 stored, 2 LZMA
      this._left = 0;                // bytes of the chunk still to produce
      this._chunkEnd = 0;            // LZMA chunk: where its packed data ends
      this._needLevel = 0xE0;        // first chunk: dictionary reset and properties
      this._pending = null;
      if (!(this.dictSize >= 0)) { this._fail(ERR.CORRUPT, 'LZMA2 dictionary size is not valid'); return; }
      const size = this.outSize >= 0 ? this.outSize : this.maxOut;
      this._core = new Core(Codecs.windowFor(this.dictSize, size, opts), this.dictSize, size >= 0);
      this._propsSet = false;
    }

    /** One step: fills toward `max` across chunks inside the window, so
     *  a run of small chunks is one slice. Stops filling where the window
     *  would wrap (the next read goes on from there). */
    _read(max) {
      if (this._pending) { const e = this._pending; this._pending = null; return this._fail(e.code, e.message); }
      const core = this._core;
      const want = Codecs.readSize(max);
      let start = -1, got = 0;
      // After a stop or the end is set: the bytes so far (read() holds the stop).
      const give = () => (got > 0 ? core.win.slice(start, start + got) : null);
      for (;;) {
        if (got >= want) return give();
        // A declared size ends the stream there, and the stream must end
        // there: its last chunk complete and its end marker next, as 7-Zip
        // requires when it decodes to a declared size.
        if (this.outSize >= 0 && this.produced >= this.outSize) { this._finish(); return give(); }
        if (this._left === 0) {
          // A chunk header is work even when the chunk is one byte.
          if (!this._work(Codecs.WORK_UNIT)) return give();
          const r = this._nextChunk();
          if (r === 'end') {
            if (this.outSize >= 0 && this.produced < this.outSize) {
              this._fail(ERR.CORRUPT, `the LZMA2 stream ends after ${this.produced} of the ${this.outSize} bytes it declares`);
            } else this._end();
            return give();
          }
          if (r !== 'ok') return give();
          continue;
        }
        if (this.maxOut >= 0 && this.produced >= this.maxOut) {
          this._fail(ERR.CORRUPT, `the LZMA2 stream holds more than the ${this.maxOut} bytes declared for it`);
          return give();
        }
        // The window would wrap: what is gathered goes out first.
        if (got > 0 && core.wpos >= core.win.length && core.win.length >= core.winSize) return give();
        let n = this._allow(want - got, true);
        if (!n) return give();
        const outLeft = this.outSize >= 0 ? this.outSize - this.produced
          : (this.maxOut >= 0 ? this.maxOut - this.produced : Infinity);
        core.room();
        if (start < 0) start = core.wpos;
        if (n > outLeft) n = outLeft;
        if (n > this._left) n = this._left;
        if (n > core.win.length - core.wpos) n = core.win.length - core.wpos;
        const s0 = core.wpos;
        if (this._kind === 1) {
          if (this._pos + n > this._in.length) {
            const have = Math.max(0, this._in.length - this._pos);
            if (have > 0) {
              core.putStored(this._in, this._pos, have);
              this._pos += have; this._left -= have;
              this.consumed = this._pos;
              this._took(have, true);
              got += have;
            }
            this._fail(ERR.TRUNCATED, 'the LZMA2 stream is cut short');
            return give();
          }
          core.putStored(this._in, this._pos, n);
          this._pos += n;
          this._left -= n;
          this.consumed = this._pos;
          this._took(n, true);
          got += n;
          continue;
        }
        const st = core.run(s0 + n, false);
        const g = core.wpos - s0;
        this._left -= g;
        if (g > 0) { this._took(g, true); got += g; }
        if (st !== ST_LIMIT) {
          if (st === ST_TRUNC) {
            if (this._chunkEnd > this._in.length) this._fail(ERR.TRUNCATED, 'the LZMA2 stream is cut short');
            else this._fail(ERR.CORRUPT, 'an LZMA2 chunk reads past its packed size');
          } else if (st === ST_WINDOW) this._fail(ERR.WINDOW, windowMessage(this.dictSize, core.winSize));
          else this._fail(ERR.CORRUPT, 'the LZMA2 data is corrupt: ' + (core.msg || 'bad data'));
          return give();
        }
        if (this._left === 0) {
          // The chunk is complete: all its packed bytes used, the coder at rest.
          if (core.remLen !== 0) { this._fail(ERR.CORRUPT, 'an LZMA2 chunk ends inside a match'); return give(); }
          if (this._chunkEnd > this._in.length) { this._fail(ERR.TRUNCATED, 'the LZMA2 stream is cut short'); return give(); }
          if (core.ip !== this._chunkEnd || core.code !== 0) { this._fail(ERR.CORRUPT, 'an LZMA2 chunk\'s packed size does not match its data'); return give(); }
          this._pos = this._chunkEnd; this.consumed = this._pos; this._kind = 0;
        }
      }
    }

    /** At the declared size: the end marker, or a stop. */
    _finish() {
      const p = this._pos;
      if (this._left !== 0) return this._fail(ERR.CORRUPT, `the LZMA2 stream goes on past the ${this.outSize} bytes it declares`);
      if (p >= this._in.length) return this._fail(ERR.TRUNCATED, 'the LZMA2 stream is cut short before its end marker');
      if (this._in[p] !== 0) return this._fail(ERR.CORRUPT, `the LZMA2 stream goes on past the ${this.outSize} bytes it declares`);
      this._pos = p + 1;
      this.consumed = this._pos;
      return this._end();
    }

    /** Reads the next chunk header. 'ok', 'end', or null after a stop. */
    _nextChunk() {
      const b = this._in, p = this._pos, core = this._core;
      if (p >= b.length) { this._fail(ERR.TRUNCATED, 'the LZMA2 stream is cut short'); return null; }
      const c = b[p];
      if (c === 0) { this._pos = p + 1; this.consumed = this._pos; return 'end'; }
      if (c === 1 || c === 2) {
        if (c === 1) this._needLevel = 0xC0;
        else if (this._needLevel === 0xE0) { this._fail(ERR.CORRUPT, 'the first LZMA2 chunk does not reset the dictionary'); return null; }
        if (p + 3 > b.length) { this._fail(ERR.TRUNCATED, 'the LZMA2 stream is cut short'); return null; }
        if (c === 1) core.resetDict();
        this._left = ((b[p + 1] << 8) | b[p + 2]) + 1;
        this._kind = 1;
        this._pos = p + 3;
        this.consumed = this._pos;
        return 'ok';
      }
      if (c < 0x80) { this._fail(ERR.CORRUPT, `LZMA2 control byte 0x${c.toString(16)} is not valid`); return null; }
      if (c < this._needLevel) {
        this._fail(ERR.CORRUPT, this._needLevel === 0xE0
          ? 'the first LZMA2 chunk does not reset the dictionary and properties'
          : 'an LZMA2 chunk after a dictionary reset does not set new properties');
        return null;
      }
      const mode = (c >>> 5) & 3;
      const hdr = mode >= 2 ? 6 : 5;
      if (p + hdr > b.length) { this._fail(ERR.TRUNCATED, 'the LZMA2 stream is cut short'); return null; }
      this._needLevel = 0;
      const unpack = (c & 0x1F) * 65536 + ((b[p + 1] << 8) | b[p + 2]) + 1;
      const pack = ((b[p + 3] << 8) | b[p + 4]) + 1;
      if (mode === 3) core.resetDict();
      if (mode >= 2) {
        const pr = decodePropsByte(b[p + 5]);
        if (!pr || pr.lc + pr.lp > 4) { this._fail(ERR.CORRUPT, 'LZMA2 chunk properties are not valid'); return null; }
        core.setProps(pr.lc, pr.lp, pr.pb);
        this._propsSet = true;
      }
      if (!this._propsSet) { this._fail(ERR.CORRUPT, 'an LZMA2 chunk has no properties'); return null; }
      if (mode >= 1) core.resetState();
      else if (core.remLen) { this._fail(ERR.CORRUPT, 'an LZMA2 chunk continues inside a match'); return null; }
      const start = p + hdr;
      this._chunkEnd = start + pack;
      const st = core.initRc(b, start, Math.min(this._chunkEnd, b.length));
      if (st === ST_TRUNC) { this._fail(ERR.TRUNCATED, 'the LZMA2 stream is cut short'); return null; }
      if (st !== ST_LIMIT) { this._fail(ERR.CORRUPT, 'the LZMA2 data is corrupt: ' + core.msg); return null; }
      this._left = unpack;
      this._kind = 2;
      this._pos = start;
      return 'ok';
    }
  }

  function raw(bytes, params, opts) { return new LzmaStream(bytes, params, opts); }
  function lzma2(bytes, params, opts) { return new Lzma2Stream(bytes, params, opts); }

  return Object.freeze({ raw, alone, lzma2, parseProps, lzma2DictSize, decodePropsByte });
})();

if (typeof window !== 'undefined') window.Lzma = Lzma;
