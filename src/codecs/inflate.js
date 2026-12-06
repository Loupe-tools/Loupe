'use strict';
// ════════════════════════════════════════════════════════════════════════════
// inflate.js — raw deflate as a codec stream (codec-budget.js), over pako.
//
//   Inflate.raw(input, { outSize }, opts) → stream
//     input:   a Uint8Array, or a stream (another 7z coder's output)
//     outSize: bytes to produce, or -1 to read to the end of the deflate
//              stream
//
// pako stays the inflate (src/decompressor.js); this wraps its streaming
// `Inflate` in the pull contract so a 7z Deflate coder is bounded like the
// other codecs: the input goes in INPUT_STEP bytes at a time, so one push
// yields at most about a thousand times that (deflate's largest ratio),
// which is what a read can hold beyond its `max`; output is charged to the
// budget as it is handed out; the clock is read per 256 KiB of work, input
// bytes counted as work, so a stream of empty blocks reaches it too.
//
// Ends: at `outSize` bytes (what the deflate stream holds past it is not
// read, as 7-Zip stops a coder at its size); short of it, the deflate
// stream's end is `corrupt` and input that runs out is `truncated`. A
// data error is `corrupt` with pako's message. Without pako (a worker
// bundle that lacks it) the stream stops with `unsupported`.
// ════════════════════════════════════════════════════════════════════════════

const Inflate = (() => {
  const ERR = Codecs.ERR;
  const INPUT_STEP = 4096;

  class InflateStream extends Codecs.Stream {
    constructor(input, params, opts) {
      super(opts);
      this._in = input instanceof Uint8Array ? input : null;
      this._src = input instanceof Uint8Array ? null : input;
      this._pos = 0;
      this._outSize = params && Number.isFinite(params.outSize) && params.outSize >= 0 ? params.outSize : -1;
      this._queue = [];
      this._head = 0;           // read position in _queue[0]
      this._pending = 0;        // bytes queued
      this._status = null;      // pako's end status: 0 at the stream's end
      this._inf = null;
      this.consumed = 0;
    }

    _start() {
      if (typeof pako === 'undefined' || !pako || typeof pako.Inflate !== 'function') {
        return this._fail(ERR.UNSUPPORTED, 'Deflate is not available here (no inflater)');
      }
      const inf = new pako.Inflate({ raw: true, chunkSize: 65536 });
      inf.onData = (c) => { this._queue.push(c); this._pending += c.length; };
      inf.onEnd = (st) => { this._status = st; };
      this._inf = inf;
      return true;
    }

    /** Pushes one step of input. False when there is none left (or a stop). */
    _feed() {
      let slice;
      if (this._in) {
        if (this._pos >= this._in.length) return false;
        slice = this._in.subarray(this._pos, Math.min(this._in.length, this._pos + INPUT_STEP));
        this._pos += slice.length;
      } else {
        slice = this._src.read(INPUT_STEP);
        if (slice === null) {
          if (this._src.error) this._failWith(this._src.error);
          return false;
        }
      }
      this.consumed += slice.length;
      if (!this._work(slice.length)) return false;
      this._inf.push(slice, false);
      return true;
    }

    _read(max) {
      if (!this._inf && this._start() !== true) return null;
      const left = this._outSize >= 0 ? this._outSize - this.produced : Infinity;
      if (left <= 0) return this._end();
      while (this._pending === 0) {
        if (this._status !== null || this._inf.ended) {
          if (this._status !== 0) {
            const msg = (this._inf && this._inf.msg) || 'bad data';
            return this._fail(ERR.CORRUPT, `the Deflate data is corrupt (${msg})`);
          }
          if (this._outSize >= 0) return this._fail(ERR.CORRUPT, `the Deflate stream ends after ${this.produced} of the ${this._outSize} bytes it declares`);
          return this._end();
        }
        if (!this._feed()) {
          if (this.error) return null;
          if (this._status !== null) continue;
          return this._fail(ERR.TRUNCATED, 'the Deflate data ends before its stream does');
        }
      }
      const n = this._allow(Math.min(max, left), true);
      if (!n) return null;
      const c = this._queue[0];
      const k = Math.min(n, c.length - this._head);
      const out = c.slice(this._head, this._head + k);
      this._head += k;
      this._pending -= k;
      if (this._head >= c.length) { this._queue.shift(); this._head = 0; }
      this._took(k, true);
      return out;
    }
  }

  function raw(input, params, opts) { return new InflateStream(input, params, opts); }

  return Object.freeze({ raw });
})();

if (typeof window !== 'undefined') window.Inflate = Inflate;
