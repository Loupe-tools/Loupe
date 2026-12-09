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
// Input that has given no output (empty blocks) is work like a byte
// skipped through: as it is read, what the input read runs ahead of the
// output is charged to the budget, so a stream of empty blocks spends the
// budget as a stream of bytes would (a stream that does give output never
// runs more than about one output chunk ahead). With `opts.yields`, a
// read that has taken STARVE bytes of input with no output, or whose
// input stream has nothing yet, returns an empty array (codec-budget.js:
// nothing yet), so the reader above can hand the thread back.
//
// A stop (the input's, a data error, the input ending early, the clock)
// comes after the bytes inflated before it: pako keeps output in its chunk
// until the chunk is full, and what is in it is handed out first, as
// 7-Zip writes what its decoder gave before the error.
//
// Ends: at `outSize` bytes (what the deflate stream holds past it is not
// read, as 7-Zip stops a coder at its size); short of it, the deflate
// stream's end is `corrupt` and input that runs out is `truncated`. A
// data error is `corrupt` with pako's message. `inputEnd`, once the
// deflate stream's end has been inflated, is where it ended in the input
// (what pako left of the last step fed is past it), and `outEnd` how many
// bytes it inflated to (more than `outSize` when the stream goes on past
// it); null before. `consumed` counts the input fed, in steps.
// `findEnd()`, once the declared output is out, looks for that end: in
// what was fed, else in one more step of input (INPUT_STEP bytes, charged
// as work; what they inflate to is dropped and charged to the budget, at
// most about a thousand times that); null when the stream does not end
// there (it goes on, or what follows is not Deflate data), or the clock
// or the budget stops that step. Without pako (a worker bundle that lacks
// it) the stream stops with `unsupported`.
// ════════════════════════════════════════════════════════════════════════════

const Inflate = (() => {
  const ERR = Codecs.ERR;
  const INPUT_STEP = 4096;
  // Input one read takes with no output before it hands an empty array up
  // (with opts.yields): a few milliseconds of pako on empty blocks.
  const STARVE = 128 * 1024;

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
      this._yields = !!(opts && opts.yields);
      this._ahead = 0;          // input read ahead of the output, charged
      this._stop = null;        // a stop met, said once the queue is out
      this.consumed = 0;
      this.inputEnd = null;
      this.outEnd = null;
    }

    /** A stop met while feeding: what pako has inflated into its chunk
     *  is queued, and the stop said after it. */
    _stopAfter(err) {
      const st = this._inf && this._inf.strm;
      if (st && st.output && st.next_out > 0) {
        const part = st.output.slice(0, st.next_out);
        st.next_out = 0;
        this._queue.push(part);
        this._pending += part.length;
      }
      if (!this._stop) this._stop = err;
    }

    /** A stop set by the base class (the clock, the budget) taken back to
     *  be said after the queued bytes. */
    _defer() {
      const err = this.error;
      this.error = null;
      this.ended = false;
      this._stopAfter(err);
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

    /** Pushes one step of input: its length; 0 when there is none left
     *  (or a stop); -1 when the stream below has nothing yet. */
    _feed() {
      let slice;
      if (this._in) {
        if (this._pos >= this._in.length) return 0;
        slice = this._in.subarray(this._pos, Math.min(this._in.length, this._pos + INPUT_STEP));
        this._pos += slice.length;
      } else {
        slice = this._src.read(INPUT_STEP);
        if (slice === null) {
          if (this._src.error) this._stopAfter(Object.assign({}, this._src.error));
          return 0;
        }
        if (!slice.length) return -1;
      }
      this.consumed += slice.length;
      if (!this._work(slice.length)) { this._defer(); return 0; }
      this._inf.push(slice, false);
      if (this._status === 0 && this.inputEnd === null) this._ended();
      if (this._status !== null && this._status !== 0) {
        // A data error: what it inflated before it, then the error.
        const msg = (this._inf && this._inf.msg) || 'bad data';
        this._stopAfter({ code: ERR.CORRUPT, message: `the Deflate data is corrupt (${msg})` });
        return 0;
      }
      // Input the output has not caught up with: charged as it is read.
      const ahead = this.consumed - this.produced - this._pending;
      if (ahead > this._ahead) {
        if (this._budget && !this._budget.charge(ahead - this._ahead)) {
          this._ahead = ahead;
          this._stopAfter({ code: ERR.BUDGET, message: this._budget.reason || 'the decode budget is spent' });
          return 0;
        }
        this._ahead = ahead;
      }
      return slice.length;
    }

    _read(max) {
      if (!this._inf && this._start() !== true) return null;
      const left = this._outSize >= 0 ? this._outSize - this.produced : Infinity;
      if (left <= 0) return this._end();
      let fed = 0;
      while (this._pending === 0) {
        if (this._stop) return this._failWith(this._stop);
        if (this._status !== null || this._inf.ended) {
          if (this._status !== 0) {
            const msg = (this._inf && this._inf.msg) || 'bad data';
            return this._fail(ERR.CORRUPT, `the Deflate data is corrupt (${msg})`);
          }
          if (this._outSize >= 0) return this._fail(ERR.CORRUPT, `the Deflate stream ends after ${this.produced} of the ${this._outSize} bytes it declares`);
          return this._end();
        }
        if (this._yields && fed >= STARVE) return new Uint8Array(0);
        const k = this._feed();
        if (k < 0) return new Uint8Array(0);
        if (k === 0) {
          if (this.error) return null;
          if (this._stop || this._status !== null) continue;
          this._stopAfter({ code: ERR.TRUNCATED, message: 'the Deflate data ends before its stream does' });
          continue;
        }
        fed += k;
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

  /** The deflate stream's end reached: where it ended in the input, and
   *  how many bytes it inflated to (pako's count). */
  InflateStream.prototype._ended = function _ended() {
    const st = this._inf.strm;
    const left = st && Number.isFinite(st.avail_in) ? st.avail_in : 0;
    this.inputEnd = this.consumed - left;
    this.outEnd = st && Number.isFinite(st.total_out) ? st.total_out : null;
  };

  InflateStream.prototype.findEnd = function findEnd() {
    if (this.inputEnd !== null || this._probed || !this.ended || this.error || !this._in || !this._inf) return this.inputEnd;
    this._probed = true;
    if (this._status !== null || this._stop || this._pos >= this._in.length) return null;
    const slice = this._in.subarray(this._pos, Math.min(this._in.length, this._pos + INPUT_STEP));
    this._pos += slice.length;
    this.consumed += slice.length;
    // One step, charged as any other: its input as work, what it
    // inflates (dropped) to the budget.
    if (!this._work(slice.length)) return null;
    const budget = this._budget;
    this._inf.onData = (c) => { if (budget) budget.charge(c.length); };
    this._inf.push(slice, false);
    if (this._status === 0) this._ended();
    return this.inputEnd;
  };

  function raw(input, params, opts) { return new InflateStream(input, params, opts); }

  return Object.freeze({ raw });
})();

if (typeof window !== 'undefined') window.Inflate = Inflate;
