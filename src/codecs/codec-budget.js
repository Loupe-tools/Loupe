'use strict';
// ════════════════════════════════════════════════════════════════════════════
// codec-budget.js — what every codec in src/codecs/ shares: the stream
// contract, the per-load decode budget, the window rule, CRC32.
//
// A codec is a pull stream:
//
//   const s = Lzma.raw(bytes, { props, outSize, budget, deadline, signal });
//   let chunk;
//   while ((chunk = s.read(1 << 20)) !== null) use(chunk);   // copies, ≤ max bytes
//   if (s.error) say(s.error.code, s.error.message);          // null: ended cleanly
//
// `read(max)` returns a new Uint8Array of 1..max bytes, or null at the end or
// on a stop; `error` is then null (the stream ended as it should) or
// `{ code, message }` with code one of Codecs.ERR:
//
//   corrupt     the data contradicts the format (bad range-coder state, a
//               match before the start, a check that does not match, …)
//   truncated   the input ends before the stream does
//   window      a match reaches further back than the window Loupe keeps
//               (the stream declares a dictionary over DECODE_MAX_WINDOW)
//   budget      the load's decode budget, or the caller's cap, is spent
//   time        the caller's deadline passed, or its signal aborted
//   unsupported a method, filter, check or option the codecs do not have
//
// `max` omitted: 64 KiB. Otherwise it is floored; below 1 (or NaN) it is 1.
// A read fills toward `max` across the codec's own units (LZMA2 chunks, xz
// blocks, the slices of the stream under a filter): it returns fewer bytes
// only at the end or at a stop. A stream of a million one-byte chunks gives
// one array per read, not one per chunk. A stop met while filling is held
// back: the read returns the bytes it has, with `error` still null, and the
// next read returns null with the error.
// A stop is final: every later read() returns null with the same error. The
// bytes already returned are good (a symbol whose input ran out is never
// emitted).
//
// Nothing yet: with `opts.yields`, a stream may also return an empty array.
// It did a step of work that gave no output (Deflate reading empty blocks,
// a coder gathering the input it holds: inflate.js, sevenz-folder.js), and
// is read again. A stage over it hands an empty array up at once rather
// than reading on, so the reader at the top can give the thread back
// between steps, whatever the stage below does; readAll() reads on.
// Without `opts.yields` no stream returns one.
//
// Options every codec takes (all optional):
//   budget    a CodecBudget: output bytes are charged as they are produced
//             (decompressors charge, filters that only transform do not).
//   deadline  a Date.now() value; signal: an AbortSignal.
//   maxWindow the largest window allocated (default DECODE_MAX_WINDOW).
//
// Time is checked per unit of work, not only per output: every 256 KiB of
// work, where work is output produced plus a fixed cost for each structure
// read (an xz stream, block or index; an LZMA2 chunk; a bzip2 stream or
// block, which adds its bytes too). A file of a million
// empty blocks, or of a million one-byte blocks, reaches the clock as
// often as one of 256 MiB of output does. Inside one read() the work done
// is bounded by `max` and the structure in hand.
//
// Memory a stream holds: its window (min(declared dictionary, declared
// output, maxWindow), grown from 4 KiB as output is produced, doubling to
// 2 MiB, then its full size: never allocated ahead of output it has not
// produced, beyond that), its probability tables (≤ 28 KiB for
// LZMA2, ≤ 6 MiB for LZMA at lc + lp = 12), and, during a read, the array
// it fills (≤ max) and one slice of the stream below. A 7z folder
// (sevenz-folder.js) adds the coder outputs an LZMA coder reads whole,
// bounded across the folder by `holdCap`. bzip2 keeps no window: its block
// vector and output buffer (at most 6.8 MB, bzip2.js). These are heap bytes, not counts
// of output: how the input is cut (one-byte chunks or blocks) does not
// change them.
//
// The per-load budget is `App._decodeBudget` (a new one where
// `_archiveBudget` is: each top-level load; one per contents scan). DECODE_LOAD_BYTES of
// decoded output per load, kept or skipped through. A caller that must not
// spend what other files in the load need gives its decode a budget of its
// own with the load's as parent (`new CodecBudget(cap, { parent })`): it
// stops at whichever runs out first and charges both.
//
// Pure: no DOM, no eval, no WebAssembly. Loaded in the page and the Node
// build; usable in a worker bundle with constants.js before it.
// ════════════════════════════════════════════════════════════════════════════

class CodecBudget {
  /** `limit`: decoded bytes (default DECODE_LOAD_BYTES). `o.parent`: a
   *  budget charged too, and checked; `o.label`: what this budget is for,
   *  in its stop message ("the file list"). */
  constructor(limit, o) {
    const lim = (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS && PARSER_LIMITS.DECODE_LOAD_BYTES) || (1024 * 1024 * 1024);
    this.limit = Number.isFinite(limit) && limit >= 0 ? limit : lim;
    this.used = 0;
    this.parent = (o && o.parent) || null;
    this.label = (o && o.label) || '';
    // What a reader that sets time against work keeps across the reads
    // that draw on this budget (the cabinet reader's clock); reset with it.
    this.clock = null;
    // What the NSIS reader's script walks have taken of the load's clock
    // (src/renderers/nsis-installer.js, `scriptClock`); reset with it.
    this.scripts = null;
    // Of `used`, what readers decoded a second time (a 7z folder started
    // over): a stop for this budget says it.
    this.again = 0;
    this._resets = 0;
  }

  // Goes up with each reset of this budget or of one up its chain: what
  // was charged before one is not given back after it (`giveBack`,
  // InnerFiles.account).
  get epoch() { return this._resets + (this.parent && this.parent.epoch ? this.parent.epoch : 0); }

  reset() { this.used = 0; this.clock = null; this.scripts = null; this.again = 0; this._resets++; }

  // A lane: a budget of a reader's own over this one, with no limit of
  // its own, so it stops where this one does and says what this one says,
  // and the clocks kept at the top of the chain are this one's. It counts
  // in its own `used` (and `again`) what went through it, so a reader
  // that keeps a decoder between reads can say what each read charged
  // (InnerFiles.counted).
  lane() { return new CodecBudget(Number.MAX_SAFE_INTEGER, { parent: this }); }

  // A loan: this budget as a holder sees it, the same in all it reads and
  // charges (what it has used and left, its clocks, its epoch, what it
  // says), until `cut()`: from then on a budget of its own, with what this
  // one had left at the cut and copies of its clocks, so whatever still
  // draws on it is bounded as it was, and nothing charged or reset through
  // it reaches this one again. A reset of a loan cuts it first. The
  // contents scan puts a loan of its own budget on the App for one
  // analysis (src/app/app-inner-scan.js).
  loan() { return new CodecBudgetLoan(this); }

  // Lent: the budget a loan stands for, until it is cut (else null).
  get lent() { return null; }

  // What a run of the contents scan charged here is given back, when that
  // run is thrown away and one that starts again charges it again
  // (src/app/app-inner-scan.js): `d.used` up the chain, as `charge`
  // charged it, `d.again` of it here, and `d.ms` and `d.units` off the
  // clock at the top of the chain. Never below nothing.
  giveBack(d) {
    if (!d) return;
    const pos = (v) => (Number.isFinite(v) && v > 0 ? v : 0);
    this.again = Math.max(0, (this.again || 0) - pos(d.again));
    let top = this;
    for (let b = this; b; b = b.parent) {
      b.used = Math.max(0, b.used - pos(d.used));
      top = b;
    }
    if (top.clock && (pos(d.ms) || pos(d.units))) {
      top.clock.ms = Math.max(0, (top.clock.ms || 0) - pos(d.ms));
      top.clock.units = Math.max(0, (top.clock.units || 0) - pos(d.units));
    }
  }

  // What it has spent, and that again: a file of the contents scan whose
  // analysis a stop cut short is analysed again, on resume, under what
  // the budget had left before it (src/app/app-inner-scan.js). The clocks
  // (the cabinet reader's, the NSIS script walks') are set back in place:
  // a reader may hold one.
  snapshot() {
    const copy = (c) => (c ? Object.assign({}, c) : null);
    return { used: this.used, again: this.again, clock: copy(this.clock), scripts: copy(this.scripts) };
  }
  restore(s) {
    if (!s) return;
    this.used = s.used;
    this.again = s.again;
    for (const k of ['clock', 'scripts']) {
      if (s[k] && this[k]) Object.assign(this[k], s[k]);
      else this[k] = s[k] ? Object.assign({}, s[k]) : null;
    }
  }

  get own() { return this.used >= this.limit ? 0 : this.limit - this.used; }
  get remaining() {
    const own = this.own;
    return this.parent ? Math.min(own, this.parent.remaining) : own;
  }
  get exhausted() { return this.remaining <= 0; }
  /** Which budget ran out: 'own', 'parent' or '' (none). */
  get spentBy() {
    if (this.parent && this.parent.remaining <= 0) return 'parent';
    return this.own <= 0 ? 'own' : '';
  }

  /** Charges `n` decoded bytes (to the parent too). False once spent. */
  charge(n) {
    if (n > 0) this.used += n;
    const ok = this.parent ? this.parent.charge(n) : true;
    return ok && this.used <= this.limit;
  }

  get reason() {
    const by = this.spentBy;
    if (by === 'parent') return this.parent.reason;
    if (by !== 'own') return '';
    return this.label
      ? `${this.label} is over the ${Codecs.fmtSize(this.limit)} Loupe decodes for it`
      : `the decode budget of ${Codecs.fmtSize(this.limit)} for the opened file and everything in it is spent`;
  }
}

// `CodecBudget.loan()`. Every field the class keeps is read and written on
// the budget it stands for (`_to`), so every method of the class acts on
// that budget, exactly; `cut()` swaps `_to` for a copy of it.
class CodecBudgetLoan extends CodecBudget {
  constructor(to) {
    super();
    this._to = to;
    this._cut = false;
  }

  get lent() { return this._cut ? null : this._to; }
  get isCut() { return this._cut; }

  cut() {
    if (this._cut) return;
    const t = this._to;
    let top = t;
    while (top.parent) top = top.parent;
    const copy = (c) => (c ? Object.assign({}, c) : null);
    const c = new CodecBudget(top.limit, { label: top.label });
    // What the whole chain had left, left.
    c.used = Math.max(0, top.limit - t.remaining);
    c.again = t.again;
    c.clock = copy(top.clock);
    c.scripts = copy(top.scripts);
    // Past every epoch it was seen at: nothing charged through it before
    // the cut is given back to it after.
    c._resets = t.epoch + 1;
    this._to = c;
    this._cut = true;
  }

  reset() {
    this.cut();
    this._to.reset();
  }
}
for (const k of ['limit', 'used', 'parent', 'label', 'clock', 'scripts', 'again', '_resets']) {
  // The base constructor's own writes come before `_to` is set: dropped.
  Object.defineProperty(CodecBudgetLoan.prototype, k, {
    get() { return this._to ? this._to[k] : undefined; },
    set(v) { if (this._to) this._to[k] = v; },
    configurable: true,
  });
}

const Codecs = (() => {
  const ERR = Object.freeze({
    CORRUPT: 'corrupt', TRUNCATED: 'truncated', WINDOW: 'window',
    BUDGET: 'budget', TIME: 'time', UNSUPPORTED: 'unsupported',
  });
  const CHECK_EVERY = 256 * 1024;
  // What reading one structure (a block, a chunk, a stream header) costs
  // against CHECK_EVERY: the clock is read at least every 256 of them.
  const WORK_UNIT = 1024;
  const MAX_READ = 64 * 1024 * 1024;

  function fmtSize(n) {
    if (!Number.isFinite(n)) return String(n);
    if (n >= 1024 * 1024 * 1024 && n % (1024 * 1024 * 1024) === 0) return (n / (1024 * 1024 * 1024)) + ' GiB';
    if (n >= 1024 * 1024 && n % (1024 * 1024) === 0) return (n / (1024 * 1024)) + ' MiB';
    if (n >= 1024 && n % 1024 === 0) return (n / 1024) + ' KiB';
    return n + ' bytes';
  }

  function maxWindow(opts) {
    const lim = (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS && PARSER_LIMITS.DECODE_MAX_WINDOW) || (128 * 1024 * 1024);
    const o = opts && opts.maxWindow;
    return Number.isFinite(o) && o > 0 ? Math.min(o, 0x100000000) : lim;
  }

  /** The window kept for a stream: min(declared dictionary, declared output,
   *  the cap), at least 4 KiB. `outSize` < 0 or not finite: unknown. */
  function windowFor(dictSize, outSize, opts) {
    let w = Math.max(4096, dictSize);
    if (Number.isFinite(outSize) && outSize >= 0) w = Math.min(w, Math.max(4096, outSize));
    return Math.min(w, maxWindow(opts));
  }

  /** Base of every codec stream: the error latch, the budget, the clock. */
  class Stream {
    constructor(opts) {
      const o = opts || {};
      this.error = null;
      this.ended = false;
      this.produced = 0;
      this._budget = o.budget || null;
      this._deadline = Number.isFinite(o.deadline) && o.deadline > 0 ? o.deadline : 0;
      this._signal = o.signal || null;
      this._spent = 0;            // work done: output plus WORK_UNIT per structure
      this._nextCheck = CHECK_EVERY;
      this._held = null;          // a stop met while filling, said on the next read
    }

    /** The contract's read: fills toward `max` from `_read` (each codec's
     *  one step, 1..max bytes or null), copying into one array. */
    read(max) {
      if (this._held) {
        this.error = this._held;
        this._held = null;
        this.ended = true;
        return null;
      }
      if (this.ended) return null;
      const want = readSize(max);
      const c = this._read(want);
      if (c === null) return null;
      if (c.length === 0) return c;              // nothing yet: read again
      if (c.length >= want || this.ended) return this._hold(c);
      let buf = null, n = c.length;
      for (;;) {
        const d = this._read(want - n);
        if (d === null || d.length === 0) break;
        if (!buf || buf.length < n + d.length) {
          const nb = new Uint8Array(Math.min(want, Math.max(n + d.length, 2 * (n + d.length), 4096)));
          nb.set(buf ? buf.subarray(0, n) : c, 0);
          buf = nb;
        }
        buf.set(d, n);
        n += d.length;
        if (n >= want || this.ended) break;
      }
      if (!buf) return this._hold(c);
      return this._hold(buf.length === n ? buf : buf.slice(0, n));
    }

    /** Returns `chunk`; a stop already set is held for the next read. */
    _hold(chunk) {
      if (this.error) {
        this._held = this.error;
        this.error = null;
        this.ended = false;
      }
      return chunk;
    }

    _fail(code, message) {
      if (!this.error) this.error = { code, message };
      this.ended = true;
      return null;
    }

    /** Stops with another stream's error (keeps its code, message, method). */
    _failWith(err) {
      if (!this.error) this.error = Object.assign({}, err);
      this.ended = true;
      return null;
    }

    _end() { this.ended = true; return null; }

    /** The clock, when enough work has been done since it was last read.
     *  False, with the error set, once the deadline or the signal stops it. */
    _poll() {
      if (this._spent < this._nextCheck) return true;
      this._nextCheck = this._spent + CHECK_EVERY;
      if (this._signal && this._signal.aborted) { this._fail(ERR.TIME, 'stopped: the analysis was cancelled'); return false; }
      if (this._deadline && Date.now() > this._deadline) { this._fail(ERR.TIME, 'stopped: out of time for this file'); return false; }
      return true;
    }

    /** Records `n` units of work that produced no output (a structure
     *  read); false, with the error set, when the clock stops the stream. */
    _work(n) {
      this._spent += n;
      return this._poll();
    }

    /** How many bytes this read may produce; 0 with the error set when the
     *  budget is spent or the clock has run out. `charges`: false for a
     *  stream that only transforms bytes another stream produced. */
    _allow(max, charges) {
      if (!this._poll()) return 0;
      let n = readSize(max);
      if (charges && this._budget) {
        const left = this._budget.remaining;
        if (left <= 0) { this._fail(ERR.BUDGET, this._budget.reason || 'the decode budget is spent'); return 0; }
        if (left < n) n = left;
      }
      return n;
    }

    /** Records `n` bytes produced by this read. */
    _took(n, charges) {
      this.produced += n;
      this._spent += n;
      if (charges && this._budget) this._budget.charge(n);
    }
  }

  /** `read(max)`'s size: 64 KiB when omitted, else floor(max) in 1..64 MiB. */
  function readSize(max) {
    if (max === undefined) return 65536;
    if (!(max >= 1)) return 1;
    return max >= MAX_READ ? MAX_READ : Math.floor(max);
  }

  /** Bytes already in memory, as a stream (the Copy coder, stored data). */
  class BytesStream extends Stream {
    constructor(bytes, opts) {
      super(opts);
      this._b = bytes;
      this._p = 0;
    }
    _read(max) {
      if (this._p >= this._b.length) return this._end();
      const n = this._allow(max, false);
      if (!n) return null;
      const end = Math.min(this._b.length, this._p + n);
      const out = this._b.slice(this._p, end);
      this._took(end - this._p, false);
      this._p = end;
      return out;
    }
  }

  /** A stream that has already stopped (a header that could not be read). */
  class Failed extends Stream {
    constructor(code, message) { super(null); this._fail(code, message); }
    _read() { return null; }
  }
  function failed(code, message) { return new Failed(code, message); }

  /** Byte-at-a-time reader over a Uint8Array or a stream (BCJ2's inputs).
   *  `byte()` is -1 at the end; `error` is the source's stop, if any.
   *  `need(n)`: false when fewer than `n` bytes are in hand and the source
   *  has nothing yet (an empty read): the caller stops where it is and
   *  comes back; true otherwise (the bytes are in hand, or the source has
   *  ended and `byte()` says so). */
  class Pull {
    constructor(src, chunk) {
      this._src = src instanceof Uint8Array ? null : src;
      this._buf = src instanceof Uint8Array ? src : new Uint8Array(0);
      this._pos = 0;
      this._chunk = chunk || 65536;
      this._done = !this._src;
      this.consumed = 0;
    }
    get error() { return this._src ? this._src.error : null; }
    _fill() {
      for (;;) {
        if (this._done) return false;
        const c = this._src.read(this._chunk);
        if (c === null) { this._done = true; return false; }
        if (!c.length) continue;
        this._buf = c;
        this._pos = 0;
        return true;
      }
    }
    need(n) {
      while (this._buf.length - this._pos < n) {
        if (this._done) return true;
        const c = this._src.read(this._chunk);
        if (c === null) { this._done = true; return true; }
        if (!c.length) return false;
        const rest = this._buf.length - this._pos;
        if (rest > 0) {
          const j = new Uint8Array(rest + c.length);
          j.set(this._buf.subarray(this._pos), 0);
          j.set(c, rest);
          this._buf = j;
        } else this._buf = c;
        this._pos = 0;
      }
      return true;
    }
    byte() {
      if (this._pos >= this._buf.length && !this._fill()) return -1;
      this.consumed++;
      return this._buf[this._pos++];
    }
  }

  /** Reads a whole stream, at most `cap` bytes. `{ bytes, error }`: error is
   *  null when the stream ended within the cap; over it, `bytes` holds the
   *  first `cap` bytes, error is a 'budget' stop and `over` is true (the
   *  stream had more to give; a caller whose cap is a declared size calls
   *  that corrupt). Heap held, beside the
   *  stream's own: at most twice what it returns plus 1 MiB, at the moment
   *  of the join. Reads of 1 MiB are kept as they come; a stream that gives
   *  less per read is copied into 1 MiB pieces as it goes, so a stream of
   *  tiny reads costs bytes, not an array per read. */
  function readAll(stream, cap) {
    const limit = Number.isFinite(cap) && cap >= 0 ? cap : Infinity;
    const col = new Gather(limit);
    while (col.total < limit) {
      const c = stream.read(Math.min(Gather.STEP, limit - col.total));
      if (c === null) break;
      col.add(c);
    }
    let error = stream.error, over = false;
    if (!error && col.total >= limit && !stream.ended) {
      // Over the cap only if the stream has more to give.
      const more = moreThan(stream);
      if (more) {
        over = true;
        error = { code: ERR.BUDGET, message: `output over the cap of ${fmtSize(limit)}` };
      } else error = stream.error;
    }
    return { bytes: col.join(), error, over };
  }

  /** True when `stream` gives a byte more (one read of 1, read on past
   *  empty ones); false at its end or a stop. */
  function moreThan(stream) {
    for (;;) {
      const c = stream.read(1);
      if (c === null) return false;
      if (c.length) return true;
    }
  }

  /** Bytes gathered from a stream's reads, at most `limit`, joined at the
   *  end: reads of STEP / 16 or more are kept as they come; smaller ones
   *  are copied into STEP-sized pieces as they go, so a stream of tiny
   *  reads costs bytes, not an array per read. Holds at most twice what
   *  it returns plus STEP, at the moment of the join. */
  class Gather {
    constructor(limit) {
      this.limit = limit;
      this.total = 0;
      this.parts = [];
      this._stage = null;
      this._sn = 0;
    }
    _flush() {
      const st = this._stage;
      if (st && this._sn) this.parts.push(this._sn === st.length ? st : st.slice(0, this._sn));
      this._stage = null; this._sn = 0;
    }
    add(c) {
      const STEP = Gather.STEP;
      if (c.length >= (STEP >> 4)) { this._flush(); this.parts.push(c); this.total += c.length; return; }
      let off = 0;
      while (off < c.length) {
        if (!this._stage) { this._stage = new Uint8Array(Math.min(STEP, this.limit - this.total)); this._sn = 0; }
        const k = Math.min(this._stage.length - this._sn, c.length - off);
        this._stage.set(k === c.length ? c : c.subarray(off, off + k), this._sn);
        this._sn += k; off += k; this.total += k;
        if (this._sn === this._stage.length) this._flush();
      }
    }
    join() {
      this._flush();
      const parts = this.parts;
      this.parts = [];
      if (parts.length === 1) return parts[0];
      const bytes = new Uint8Array(this.total);
      let o = 0;
      for (const p of parts) { bytes.set(p, o); o += p.length; }
      return bytes;
    }
  }
  Gather.STEP = 1 << 20;

  /** The heap a stream holds, measured: every ArrayBuffer reachable from
   *  it through its own properties (its window and tables, the input it
   *  holds, output it has queued, and the same for the streams under it),
   *  each counted once. `skip`: a buffer the stream only points into (the
   *  archive's own bytes), not counted. A walk over the stream's objects,
   *  not its bytes: its cost is the number of objects, a few dozen. */
  function footprint(root, skip) {
    const seen = new Set(), bufs = new Set();
    const stack = [root];
    let n = 0;
    while (stack.length) {
      const v = stack.pop();
      if (!v || typeof v !== 'object' || seen.has(v)) continue;
      seen.add(v);
      if (ArrayBuffer.isView(v) || v instanceof ArrayBuffer) {
        const b = v instanceof ArrayBuffer ? v : v.buffer;
        if (b !== skip && !bufs.has(b)) { bufs.add(b); n += b.byteLength; }
        continue;
      }
      if (Array.isArray(v)) {
        for (let i = 0; i < v.length; i++) { const x = v[i]; if (x && typeof x === 'object') stack.push(x); }
        continue;
      }
      for (const k of Object.keys(v)) {
        const x = v[k];
        if (x && typeof x === 'object') stack.push(x);
      }
    }
    return n;
  }

  // CRC-32 (IEEE 802.3, reflected 0xEDB88320), as xz, 7z and ZIP use it.
  const CRC_TABLE = (() => {
    const t = new Int32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
      t[n] = c;
    }
    return t;
  })();

  /** CRC-32 of bytes[start, end), continuing from `crc` (0 to start). */
  function crc32(bytes, start, end, crc) {
    let c = ~(crc >>> 0);
    const e = end === undefined ? bytes.length : end;
    for (let i = start || 0; i < e; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xFF] ^ (c >>> 8);
    return (~c) >>> 0;
  }

  return Object.freeze({ ERR, Stream, BytesStream, Pull, Gather, readAll, moreThan, footprint, failed, crc32, windowFor, maxWindow, fmtSize, readSize, WORK_UNIT, CHECK_EVERY });
})();

if (typeof window !== 'undefined') {
  window.CodecBudget = CodecBudget;
  window.Codecs = Codecs;
}
