'use strict';
// ════════════════════════════════════════════════════════════════════════════
// filters.js — the branch-call-jump (BCJ) filters, Delta and BCJ2, as
// decoding streams over another stream.
//
// Written from the LZMA SDK (Bra.c, Bra86.c, BraIA64.c, Bcj2.c; public
// domain), the .xz file format specification (filter IDs and properties)
// and XZ Utils' simple filters (public domain, ARM64 included). A filter
// undoes what its encoder did to machine code before compression: absolute
// branch targets back to relative.
//
//   Filters.x86(src, { start }, opts)       7z 03030103 / 04, xz 0x04
//   Filters.powerpc / ia64 / arm / armThumb / sparc / arm64   (same shape)
//   Filters.delta(src, { distance }, opts)  7z 03, xz 0x03 (distance 1..256)
//   Filters.bcj2(main, call, jump, rc, { outSize }, opts)     7z 0303011B
//
// BCJ2 is given its size by 7z; without one, a jump opcode that ends the
// data has no way to say it has no conversion bit, and the stream may stop
// as 'corrupt' after handing out all of its bytes. With one, once its
// output is whole each of its four inputs must be used up, as 7-Zip
// requires: a byte left is 'corrupt', and an input that stops as it ends
// (a coder whose checks follow its last byte) stops BCJ2 with its error.
// `src` (and BCJ2's inputs) are codec streams or Uint8Arrays. `start` is the
// optional start offset (the 4-byte property). The simple filters keep at
// most 16 bytes back until more input comes; at the end of their input the
// held bytes pass through unchanged, as the reference does. They do not
// charge the decode budget (the stream under them did); BCJ2 does not
// either, its four inputs were charged as they were decoded.
// ════════════════════════════════════════════════════════════════════════════

const Filters = (() => {
  const ERR = Codecs.ERR;

  function asStream(src, opts) {
    return src instanceof Uint8Array ? new Codecs.BytesStream(src, opts) : src;
  }

  // ── The simple filters: (buf, end, pos, st) → bytes converted ───────────
  // `pos` is the stream position of buf[0]; `st` holds a filter's state.
  // Each returns how many bytes at the front of buf[0, end) are final.

  const X86_ALLOWED = [true, true, true, false, true, false, false, false];
  const X86_BIT = [0, 1, 2, 2, 3, 3, 3, 3];
  const test86 = (b) => b === 0 || b === 0xFF;

  function x86(buf, end, pos, st) {
    if (end < 5) return 0;
    let prevMask = st.prevMask;
    let prevPos = st.prevPos;
    // Positions are 32-bit and wrap, as in the reference.
    if (((pos - prevPos) >>> 0) > 5) prevPos = (pos - 5) >>> 0;
    const limit = end - 5;
    let i = 0;
    while (i <= limit) {
      let b = buf[i];
      if (b !== 0xE8 && b !== 0xE9) { i++; continue; }
      const offset = (pos + i - prevPos) >>> 0;
      prevPos = (pos + i) >>> 0;
      if (offset > 5) prevMask = 0;
      else for (let k = 0; k < offset; k++) { prevMask &= 0x77; prevMask <<= 1; }
      b = buf[i + 4];
      if (test86(b) && X86_ALLOWED[(prevMask >>> 1) & 7] && (prevMask >>> 1) < 0x10) {
        let src = ((b << 24) | (buf[i + 3] << 16) | (buf[i + 2] << 8) | buf[i + 1]) >>> 0;
        let dest;
        for (;;) {
          dest = (src - (pos + i + 5)) >>> 0;
          if (prevMask === 0) break;
          const idx = X86_BIT[prevMask >>> 1];
          b = (dest >>> (24 - idx * 8)) & 0xFF;
          if (!test86(b)) break;
          src = (dest ^ (Math.pow(2, 32 - idx * 8) - 1)) >>> 0;
        }
        buf[i + 4] = ((dest >>> 24) & 1) ? 0xFF : 0x00;
        buf[i + 3] = (dest >>> 16) & 0xFF;
        buf[i + 2] = (dest >>> 8) & 0xFF;
        buf[i + 1] = dest & 0xFF;
        i += 5;
        prevMask = 0;
      } else {
        i++;
        prevMask |= 1;
        if (test86(b)) prevMask |= 0x10;
      }
    }
    st.prevMask = prevMask;
    st.prevPos = prevPos;
    return i;
  }

  function arm(buf, end, pos) {
    let i = 0;
    for (; i + 4 <= end; i += 4) {
      if (buf[i + 3] === 0xEB) {
        const src = ((buf[i + 2] << 16) | (buf[i + 1] << 8) | buf[i]) * 4;
        const dest = ((src - (pos + i + 8)) >>> 2) & 0xFFFFFF;
        buf[i + 2] = (dest >>> 16) & 0xFF;
        buf[i + 1] = (dest >>> 8) & 0xFF;
        buf[i] = dest & 0xFF;
      }
    }
    return i;
  }

  function armThumb(buf, end, pos) {
    let i = 0;
    for (; i + 4 <= end; i += 2) {
      if ((buf[i + 1] & 0xF8) === 0xF0 && (buf[i + 3] & 0xF8) === 0xF8) {
        const src = (((buf[i + 1] & 7) << 19) | (buf[i] << 11) | ((buf[i + 3] & 7) << 8) | buf[i + 2]) * 2;
        const dest = ((src - (pos + i + 4)) >>> 1);
        buf[i + 1] = 0xF0 | ((dest >>> 19) & 7);
        buf[i] = (dest >>> 11) & 0xFF;
        buf[i + 3] = 0xF8 | ((dest >>> 8) & 7);
        buf[i + 2] = dest & 0xFF;
        i += 2;
      }
    }
    return i;
  }

  function powerpc(buf, end, pos) {
    let i = 0;
    for (; i + 4 <= end; i += 4) {
      if ((buf[i] >>> 2) === 0x12 && (buf[i + 3] & 3) === 1) {
        const src = (((buf[i] & 3) << 24) | (buf[i + 1] << 16) | (buf[i + 2] << 8) | (buf[i + 3] & ~3)) >>> 0;
        const dest = (src - (pos + i)) >>> 0;
        buf[i] = 0x48 | ((dest >>> 24) & 3);
        buf[i + 1] = (dest >>> 16) & 0xFF;
        buf[i + 2] = (dest >>> 8) & 0xFF;
        buf[i + 3] = (buf[i + 3] & 3) | (dest & 0xFF);
      }
    }
    return i;
  }

  function sparc(buf, end, pos) {
    let i = 0;
    for (; i + 4 <= end; i += 4) {
      if ((buf[i] === 0x40 && (buf[i + 1] & 0xC0) === 0) || (buf[i] === 0x7F && (buf[i + 1] & 0xC0) === 0xC0)) {
        let src = ((buf[i] << 24) | (buf[i + 1] << 16) | (buf[i + 2] << 8) | buf[i + 3]) >>> 0;
        src = (src * 4) % 0x100000000;
        let dest = ((src - (pos + i)) >>> 0) >>> 2;
        dest = (((0 - ((dest >>> 22) & 1)) << 22) & 0x3FFFFFFF) | (dest & 0x3FFFFF) | 0x40000000;
        buf[i] = (dest >>> 24) & 0xFF;
        buf[i + 1] = (dest >>> 16) & 0xFF;
        buf[i + 2] = (dest >>> 8) & 0xFF;
        buf[i + 3] = dest & 0xFF;
      }
    }
    return i;
  }

  function arm64(buf, end, pos) {
    let i = 0;
    for (; i + 4 <= end; i += 4) {
      let instr = (buf[i] | (buf[i + 1] << 8) | (buf[i + 2] << 16) | (buf[i + 3] << 24)) >>> 0;
      const pc = (pos + i) >>> 0;
      if ((instr >>> 26) === 0x25) {
        // BL: 26-bit word offset.
        const dest = (instr - (pc >>> 2)) & 0x03FFFFFF;
        instr = (0x94000000 | dest) >>> 0;
      } else if (((instr & 0x9F000000) >>> 0) === 0x90000000) {
        // ADRP: 21-bit page offset; only the ±512 MiB range the encoder converts.
        const src = ((instr >>> 29) & 3) | ((instr >>> 3) & 0x001FFFFC);
        if (((src + 0x00020000) & 0x001C0000) !== 0) continue;
        const dest = (src - (pc >>> 12)) >>> 0;
        instr = (instr & 0x9000001F) >>> 0;
        instr = (instr | ((dest & 3) << 29) | ((dest & 0x0003FFFC) << 3) | ((0 - (dest & 0x00020000)) & 0x00E00000)) >>> 0;
      } else continue;
      buf[i] = instr & 0xFF;
      buf[i + 1] = (instr >>> 8) & 0xFF;
      buf[i + 2] = (instr >>> 16) & 0xFF;
      buf[i + 3] = (instr >>> 24) & 0xFF;
    }
    return i;
  }

  const IA64_BRANCH = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0];

  function ia64(buf, end, pos) {
    let i = 0;
    for (; i + 16 <= end; i += 16) {
      const mask = IA64_BRANCH[buf[i] & 0x1F];
      for (let slot = 0, bitPos = 5; slot < 3; slot++, bitPos += 41) {
        if (((mask >>> slot) & 1) === 0) continue;
        const bytePos = bitPos >>> 3;
        const bitRes = BigInt(bitPos & 7);
        let instr = 0n;
        for (let j = 0; j < 6; j++) instr |= BigInt(buf[i + j + bytePos]) << BigInt(8 * j);
        let norm = instr >> bitRes;
        if (((norm >> 37n) & 0xFn) === 0x5n && ((norm >> 9n) & 0x7n) === 0n) {
          let src = Number((norm >> 13n) & 0xFFFFFn);
          src |= Number((norm >> 36n) & 1n) << 20;
          src = (src * 16) >>> 0;
          const dest = ((src - (pos + i)) >>> 0) >>> 4;
          norm &= ~(0x8FFFFFn << 13n);
          norm |= BigInt(dest & 0xFFFFF) << 13n;
          norm |= BigInt(dest & 0x100000) << 16n;
          instr &= (1n << bitRes) - 1n;
          instr |= norm << bitRes;
          for (let j = 0; j < 6; j++) buf[i + j + bytePos] = Number((instr >> BigInt(8 * j)) & 0xFFn);
        }
      }
    }
    return i;
  }

  // ── A simple filter as a stream ──────────────────────────────────────────
  // _buf[_off, _final) is converted and not yet handed out; [_final, _have)
  // waits for more input; _pos is the stream position of _buf[_final].
  class SimpleStream extends Codecs.Stream {
    constructor(src, fn, lookahead, name, params, opts) {
      super(opts);
      this._src = asStream(src, opts);
      this._fn = fn;
      this._look = lookahead;
      this._name = name;
      const start = params && Number.isFinite(params.start) ? params.start >>> 0 : 0;
      this._pos = start;
      this._st = { prevMask: 0, prevPos: (start - 5) >>> 0 };
      this._buf = new Uint8Array(0);
      this._off = 0;
      this._final = 0;
      this._have = 0;
      this._eof = false;
    }

    _read(max) {
      for (;;) {
        if (this._final > this._off) {
          const n0 = this._allow(max, false);
          if (!n0) return null;
          const n = Math.min(n0, this._final - this._off);
          const out = this._buf.slice(this._off, this._off + n);
          this._off += n;
          this._took(n, false);
          return out;
        }
        if (this._eof) {
          // A stop below: the held bytes may be half an instruction whose
          // rest never came, so they are not handed out.
          if (this._src.error) return this._failWith(this._src.error);
          // The end: the bytes the filter could not finish pass through.
          if (this._have > this._final) { this._final = this._have; continue; }
          return this._end();
        }
        const c = this._src.read(Math.max(65536, Number.isFinite(max) ? max : 0));
        if (c === null) { this._eof = true; continue; }
        if (!c.length) return c;                 // nothing yet: handed up
        // Everything before _final has been handed out: keep only the rest.
        const keep = this._have - this._final;
        if (keep + c.length > this._buf.length) {
          const nb = new Uint8Array(keep + c.length + this._look);
          nb.set(this._buf.subarray(this._final, this._have));
          this._buf = nb;
        } else if (this._final > 0) {
          this._buf.copyWithin(0, this._final, this._have);
        }
        this._off = 0; this._final = 0; this._have = keep;
        this._buf.set(c, this._have);
        this._have += c.length;
        const view = this._buf.subarray(this._final, this._have);
        let k = this._fn(view, view.length, this._pos, this._st);
        if (k > view.length) k = view.length;
        this._final += k;
        this._pos = (this._pos + k) >>> 0;
      }
    }
  }

  function simple(fn, look, name) {
    return (src, params, opts) => new SimpleStream(src, fn, look, name, params, opts);
  }

  // ── Delta ────────────────────────────────────────────────────────────────
  class DeltaStream extends Codecs.Stream {
    constructor(src, params, opts) {
      super(opts);
      this._src = asStream(src, opts);
      const d = params && params.distance;
      this._dist = d;
      this._hist = new Uint8Array(256);
      this._hp = 0;
      if (!(Number.isInteger(d) && d >= 1 && d <= 256)) this._fail(ERR.CORRUPT, 'Delta distance is not valid');
    }
    _read(max) {
      const n = this._allow(max, false);
      if (!n) return null;
      const c = this._src.read(n);
      if (c === null) {
        if (this._src.error) return this._failWith(this._src.error);
        return this._end();
      }
      const h = this._hist, d = this._dist;
      let hp = this._hp;
      for (let i = 0; i < c.length; i++) {
        const v = (c[i] + h[(hp - d) & 0xFF]) & 0xFF;
        c[i] = v;
        h[hp] = v;
        hp = (hp + 1) & 0xFF;
      }
      this._hp = hp;
      this._took(c.length, false);
      return c;
    }
  }

  // ── BCJ2: x86 calls and jumps carried in three side streams ─────────────
  // Inputs: main (the code with CALL / JMP / Jcc targets taken out), call
  // (big-endian absolute CALL targets), jump (JMP / Jcc targets), rc (a
  // range-coded bit per E8 / E9 / Jcc: was this one converted).
  class Bcj2Stream extends Codecs.Stream {
    constructor(main, call, jump, rc, params, opts) {
      super(opts);
      this._main = new Codecs.Pull(asStream(main, opts));
      this._call = new Codecs.Pull(asStream(call, opts));
      this._jump = new Codecs.Pull(asStream(jump, opts));
      this._rc = new Codecs.Pull(asStream(rc, opts));
      this.outSize = params && Number.isFinite(params.outSize) && params.outSize >= 0 ? params.outSize : -1;
      this._p = new Uint16Array(258).fill(1024);
      this._prev = 0;
      this._pend = new Uint8Array(4);
      this._pendN = 0;
      this._pendAt = 0;
      this._range = 0;
      this._code = 0;
      this._init = false;
    }

    _sideError(pull, what) {
      const e = pull.error;
      if (e) return this._failWith(e);
      return this._fail(ERR.CORRUPT, `the BCJ2 ${what} stream ends early`);
    }

    /** The declared output is whole. As 7-Zip 26 requires: a converted
     *  jump's address ends inside it, each input is used up (a byte left
     *  is corrupt; an input that stops as it ends, a coder's check after
     *  its last byte, stops this stream), and the range coder's value
     *  ends at 0. */
    _finish() {
      if (this._pendN > 0) return this._fail(ERR.CORRUPT, 'a BCJ2 jump address goes on past the declared output');
      const ins = [[this._main, 'main'], [this._call, 'call'], [this._jump, 'jump'], [this._rc, 'range coder']];
      for (const [pull] of ins) if (!pull.need(1)) return new Uint8Array(0);
      for (const [pull, what] of ins) {
        if (pull.byte() >= 0) return this._fail(ERR.CORRUPT, `the BCJ2 ${what} stream goes on past the declared output`);
        if (pull.error) return this._failWith(pull.error);
      }
      if (this._code !== 0) return this._fail(ERR.CORRUPT, 'the BCJ2 range coder does not end at 0');
      return this._end();
    }

    _read(max) {
      if (this._stopAfter) {
        const st = this._stopAfter;
        this._stopAfter = null;
        return st === 'end' ? this._end() : this._failWith(st);
      }
      if (!this._init) {
        if (!this._rc.need(5)) return new Uint8Array(0);
        this._init = true;
        this._range = 0xFFFFFFFF;
        let code = 0;
        for (let k = 0; k < 5; k++) {
          const b = this._rc.byte();
          if (b < 0) return this._sideError(this._rc, 'range coder');
          if (k === 0 && b !== 0) return this._fail(ERR.CORRUPT, 'the BCJ2 range coder does not start with a 0 byte');
          code = ((code << 8) | b) >>> 0;
        }
        this._code = code;
      }
      const left = this.outSize >= 0 ? this.outSize - this.produced : Infinity;
      if (left <= 0) return this._finish();
      let n = this._allow(max, false);
      if (!n) return null;
      if (n > left) n = left;
      const out = new Uint8Array(n);
      let o = 0;
      const P = this._p;
      let prev = this._prev, range = this._range, code = this._code;
      let stop = null;
      const main = this._main;
      while (o < n) {
        if (this._pendN > 0) {
          out[o++] = this._pend[this._pendAt++];
          this._pendN--;
          continue;
        }
        // An input below with nothing yet (o.yields): stop before this
        // byte, with every input it may take in hand, and come back.
        if (main._pos >= main._buf.length && !main.need(1)) { stop = 'wait'; break; }
        const nb = main._pos < main._buf.length ? main._buf[main._pos] : -1;
        if (nb >= 0 && ((nb & 0xFE) === 0xE8 || (prev === 0x0F && (nb & 0xF0) === 0x80))
          && (!this._rc.need(1) || !(nb === 0xE8 ? this._call : this._jump).need(4))) { stop = 'wait'; break; }
        const b = main.byte();
        if (b < 0) {
          if (this._main.error) stop = this._main.error;
          else if (this.outSize >= 0) stop = { code: ERR.CORRUPT, message: 'the BCJ2 main stream ends early' };
          else stop = 'end';
          break;
        }
        out[o++] = b;
        const isJ = (b & 0xFE) === 0xE8 || (prev === 0x0F && (b & 0xF0) === 0x80);
        if (!isJ) { prev = b; continue; }
        // A jump that is the last byte still has its bit (7-Zip 26 codes
        // and reads it); a 1 there leaves its address past the output.
        const pi = b === 0xE8 ? prev : (b === 0xE9 ? 256 : 257);
        const prob = P[pi];
        const bound = (range >>> 11) * prob;
        let bit;
        if (code < bound) { range = bound; P[pi] = prob + ((2048 - prob) >>> 5); bit = 0; }
        else { range -= bound; code -= bound; P[pi] = prob - (prob >>> 5); bit = 1; }
        if (range < 16777216) {
          const rb = this._rc.byte();
          if (rb < 0) { stop = this._rc.error || { code: ERR.CORRUPT, message: 'the BCJ2 range coder stream ends early' }; break; }
          range *= 256;
          code = code * 256 + rb;
        }
        if (bit === 0) { prev = b; continue; }
        const side = b === 0xE8 ? this._call : this._jump;
        let v = 0;
        for (let k = 0; k < 4; k++) {
          const x = side.byte();
          if (x < 0) { v = -1; break; }
          v = v * 256 + x;
        }
        if (v < 0) {
          stop = side.error || { code: ERR.CORRUPT, message: `the BCJ2 ${b === 0xE8 ? 'call' : 'jump'} stream ends early` };
          break;
        }
        const dest = (v - (this.produced + o + 4)) >>> 0;
        this._pend[0] = dest & 0xFF;
        this._pend[1] = (dest >>> 8) & 0xFF;
        this._pend[2] = (dest >>> 16) & 0xFF;
        this._pend[3] = (dest >>> 24) & 0xFF;
        this._pendN = 4;
        this._pendAt = 0;
        prev = this._pend[3];
      }
      this._prev = prev; this._range = range; this._code = code;
      if (stop === 'wait') {
        this._took(o, false);
        return o ? out.subarray(0, o) : new Uint8Array(0);
      }
      if (stop) {
        if (o > 0) {
          this._took(o, false);
          this._stopAfter = stop;
          return out.subarray(0, o);
        }
        return stop === 'end' ? this._end() : this._failWith(stop);
      }
      this._took(o, false);
      return o === n ? out : out.subarray(0, o);
    }
  }

  return Object.freeze({
    x86: simple(x86, 5, 'BCJ'),
    powerpc: simple(powerpc, 4, 'PPC'),
    ia64: simple(ia64, 16, 'IA64'),
    arm: simple(arm, 4, 'ARM'),
    armThumb: simple(armThumb, 4, 'ARMT'),
    sparc: simple(sparc, 4, 'SPARC'),
    arm64: simple(arm64, 4, 'ARM64'),
    delta: (src, params, opts) => new DeltaStream(src, params, opts),
    bcj2: (main, call, jump, rc, params, opts) => new Bcj2Stream(main, call, jump, rc, params, opts),
  });
})();

if (typeof window !== 'undefined') window.Filters = Filters;
