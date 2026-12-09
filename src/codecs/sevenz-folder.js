'use strict';
// ════════════════════════════════════════════════════════════════════════════
// sevenz-folder.js — a 7-Zip folder's coders as one stream.
//
// A 7z folder is a small graph: coders with numbered input and output
// streams, bind pairs that feed one coder's output into another's input,
// and packed streams (bytes in the archive) on the inputs nothing feeds.
// The folder's output is the one output no bind pair consumes. Layout from
// 7zFormat.txt (LZMA SDK, public domain).
//
//   SevenZFolder.open(folder, packs, opts) → stream (codec-budget.js)
//     folder: { coders: [{ id, props, nIn, nOut }], bindPairs: [[in, out]],
//               packed: [in, …], unpackSizes: [one per output] }
//             `id` a hex string ('030101') or bytes; `props` bytes.
//     packs:  Uint8Array per entry of `packed`, in that order.
//   SevenZFolder.methodName(id) → 'LZMA', 'BCJ2', 'AES', … or the hex id.
//
// Coders: Copy, LZMA, LZMA2, BZip2, Deflate (inflate.js, over pako), BCJ
// (x86), BCJ2, PPC, IA64, ARM, ARMT, SPARC, ARM64, Delta. Anything else stops the stream with 'unsupported' and
// `error.method` set to its name (AES: the archive is encrypted).
// `opts.coders` ({ name: (inputs, props, outSize, opts) → stream }) adds or
// replaces coders by method name.
//
// The whole graph is checked before anything is decoded
// (`SevenZFolder.check`): coder and stream counts, every method known,
// each input and output bound once, no loop, and what decoding it would
// hold. LZMA, LZMA2 and BZip2 read their input from bytes: when another
// coder feeds one, that coder's output (its declared size, exactly) is
// read whole first, from the first read() on (not when the folder opens),
// in steps; with `opts.yields` each step that has not finished returns an
// empty array (codec-budget.js: nothing yet), as Deflate does on input
// that gives no output, and every stage hands one up at once. When that
// coder stops, what it gave before the stop is decoded and the stop said
// after it, as 7-Zip writes what its streaming coders gave. The sum of those held outputs across the folder is at most
// `opts.holdCap` (default 64 MiB), and the windows of all its LZMA and
// LZMA2 coders at most `opts.windowTotal` (default twice the window cap):
// past either the folder stops ('budget' / 'window') before decoding.
// A coder output that feeds another is read to its declared size (more or
// less is corrupt), except under a branch filter or Delta, which reads it
// up to that size and takes a shorter one as it is; one
// with none (a size below 0, which the 7z reader gives for 2^53 bytes or
// more) stops the folder when it feeds LZMA, LZMA2, BZip2 or BCJ2 or comes
// out of BCJ2; under Copy its bytes are given, then corrupt; a filter
// reads on to its end. Each is what 7-Zip 26 does with such a size.
// `opts.maxCoders` lowers the coder limit (64).
//
// What a folder's coders read of its packed streams (a reader claims the
// bytes a decoder consumed, never the region a header gives a pack):
// `SevenZFolder.packReaders(folder)` names the coder that reads each packed
// stream, the output it declares and how much of the pack it reads
// (`reads`):
//   'size'  Copy and the filters (BCJ, ARM64, Delta, …): as many bytes as
//           they give, so their declared size (at most the pack), known
//           from the header;
//   'all'   BCJ2: each of its inputs to its end (a byte left stops it);
//   'end'   LZMA, LZMA2, BZip2, Deflate: to where their data ends, which
//           only decoding finds;
//   null    any other coder: not known.
// `opts.packUse` (an array), when given to `open`, receives for each
// packed stream k `{ size, done(), method, reads }`. `done()`, once the
// folder's stream has ended cleanly, is `{ left, over }`: how many bytes
// of the pack its coder did not read, and whether it inflated data past
// its declared size (Deflate, which stops handing out at that size);
// null when its coder does not say where it ended (it has not ended, a
// Deflate stream that does not end where its declared output does, an
// LZMA stream of no bytes whose five starting bytes do not hold, a
// caller's own coder). A coder that goes on past its declared size in
// any other way stops the folder's stream there (LZMA and LZMA2 at
// rest or at an end marker only; BZip2, Copy and the filters by the
// stage over them), which the caller sees when it reads one step past
// the folder's declared size.
//
// A BZip2 coder decodes one bzip2 stream, as 7-Zip does: bytes after it in
// its input (another stream included) are not decoded, and 7-Zip calls
// them a header error in a file list. `opts.bzip2` (an array), when
// given, receives each BZip2 coder's stream as it is made, so the caller
// can read its `trailing` once the folder is decoded. A BZip2 coder with
// properties stops the folder ('unsupported'): BZip2 takes none, and
// 7-Zip does not open it.
//
// Memory held while a folder decodes, then, is at most twice holdCap plus
// 1 MiB (a stage's pieces and their join, at the moment it is joined: in
// heap bytes, however the stage's input is cut) + windowTotal
// + the probability tables (≤ 6 MiB per LZMA coder) + 6.8 MB per
// BZip2 coder (its block vector and output buffer, bzip2.js) + one slice per stream, whatever the
// folder declares.
// ════════════════════════════════════════════════════════════════════════════

const SevenZFolder = (() => {
  const ERR = Codecs.ERR;
  const MAX_CODERS = 64;
  const DEFAULT_HOLD = 64 * 1024 * 1024;

  const METHODS = Object.freeze({
    '00': 'Copy', '03': 'Delta', '04': 'BCJ', '05': 'PPC', '06': 'IA64', '07': 'ARM', '08': 'ARMT',
    '09': 'SPARC', '0a': 'ARM64', '0b': 'RISCV', '21': 'LZMA2', '030101': 'LZMA',
    '03030103': 'BCJ', '0303011b': 'BCJ2', '03030205': 'PPC', '03030401': 'IA64', '03030501': 'ARM',
    '03030701': 'ARMT', '03030805': 'SPARC', '030401': 'PPMd', '040108': 'Deflate', '040109': 'Deflate64',
    '040202': 'BZip2', '06f10701': 'AES', '04f71101': 'zstd', '04f71102': 'Brotli', '04f71104': 'LZ4',
    '04f71105': 'LZ5', '04f71106': 'Lizard',
  });

  // A method id as 7-Zip reads it: a number, so leading zero bytes do not
  // change it ('0021' is LZMA2, no bytes at all is Copy).
  // (A table, not a string per byte: a file list reads one per coder.)
  const HEX2 = Array.from({ length: 256 }, (_, b) => b.toString(16).padStart(2, '0'));
  const hex = (id) => {
    if (typeof id === 'string') {
      let h = id.toLowerCase();
      while (h.length > 2 && h.startsWith('00')) h = h.slice(2);
      return h || '00';
    }
    const a = id || [];
    let i = 0, h = '';
    while (i < a.length - 1 && a[i] === 0) i++;
    for (; i < a.length; i++) h += HEX2[a[i] & 0xFF];
    return h || '00';
  };

  function methodName(id) {
    const h = hex(id);
    return METHODS[h] || ('method ' + (h || '(none)'));
  }

  function failed(code, message, method) {
    const s = Codecs.failed(code, message);
    if (method) s.error.method = method;
    return s;
  }

  const u32le = (p) => (p && p.length >= 4 ? (p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24)) >>> 0 : 0);

  const ONE_INPUT = new Set(['Copy', 'LZMA', 'LZMA2', 'BZip2', 'Deflate', 'BCJ', 'PPC', 'IA64', 'ARM', 'ARMT', 'SPARC', 'ARM64', 'Delta']);
  // Coders that read their input as bytes (held whole when another coder
  // feeds them); the first two keep a window as well.
  const HOLDS_INPUT = new Set(['LZMA', 'LZMA2', 'BZip2']);
  const HAS_WINDOW = new Set(['LZMA', 'LZMA2']);

  /** The window an LZMA / LZMA2 coder would keep, from its properties and
   *  declared output; -1 when its properties are not valid. */
  function windowOf(name, props, outSize, o) {
    let dict;
    if (name === 'LZMA') {
      const pr = Lzma.parseProps(props);
      if (!pr) return -1;
      dict = pr.dictSize;
    } else {
      if (!props || props.length < 1) return -1;
      dict = Lzma.lzma2DictSize(props[0]);
      if (dict < 0) return -1;
    }
    return Codecs.windowFor(dict, outSize, o);
  }

  /** Checks a folder before anything is decoded. Returns null, or the
   *  stop `{ code, message, method? }`; `info` (optional) receives
   *  `{ main, held, windows }`. */
  function check(folder, opts, info) {
    const o = opts || {};
    const coders = (folder && folder.coders) || [];
    const binds = (folder && folder.bindPairs) || [];
    const packed = (folder && folder.packed) || [];
    const sizes = (folder && folder.unpackSizes) || [];
    const maxCoders = Math.min(MAX_CODERS, Number.isFinite(o.maxCoders) && o.maxCoders >= 1 ? o.maxCoders : MAX_CODERS);
    const stop = (code, message, method) => (method ? { code, message, method } : { code, message });
    if (!coders.length || coders.length > MAX_CODERS) return stop(ERR.CORRUPT, 'the 7z folder has no coders or too many');
    if (coders.length > maxCoders) return stop(ERR.UNSUPPORTED, `the 7z folder chains ${coders.length} coders; Loupe follows at most ${maxCoders} here`);
    const outBase = [], inBase = [];
    let nIn = 0, nOut = 0;
    for (const c of coders) {
      if (!(c.nIn >= 1 && c.nIn <= MAX_CODERS && c.nOut >= 1 && c.nOut <= MAX_CODERS)) return stop(ERR.CORRUPT, 'a 7z coder has a bad stream count');
      inBase.push(nIn); outBase.push(nOut);
      nIn += c.nIn; nOut += c.nOut;
    }
    if (binds.length !== nOut - 1 || packed.length !== nIn - binds.length) return stop(ERR.CORRUPT, 'the 7z folder\'s bind pairs do not add up');
    // Methods first: an encrypted or unknown coder anywhere names the stop.
    const names = coders.map((c) => methodName(c.id));
    const custom = (n) => !!(o.coders && typeof o.coders[n] === 'function');
    if (names.includes('AES') && !custom('AES')) return stop(ERR.UNSUPPORTED, 'the data is encrypted (7z AES-256)', 'AES');
    for (let k = 0; k < coders.length; k++) {
      const n = names[k], c = coders[k];
      if (custom(n)) continue;
      if (n === 'BCJ2') {
        if (c.nIn !== 4 || c.nOut !== 1) return stop(ERR.CORRUPT, 'BCJ2 needs four inputs', n);
      } else if (!ONE_INPUT.has(n)) {
        return stop(ERR.UNSUPPORTED, `7z ${n} is not supported`, n);
      } else if (c.nIn !== 1 || c.nOut !== 1) {
        return stop(ERR.UNSUPPORTED, `7z coder ${n} with ${c.nIn} inputs and ${c.nOut} outputs is not supported`, n);
      }
      // BZip2 and Copy take no properties; 7-Zip refuses a coder that has
      // some (an unsupported feature).
      if ((n === 'BZip2' || n === 'Copy') && c.props instanceof Uint8Array && c.props.length) {
        return stop(ERR.UNSUPPORTED, `the 7z ${n} coder has ${c.props.length} bytes of properties, which ${n} does not take (7-Zip does not open it)`, n);
      }
    }
    // Each input and output bound at most once, every index in range.
    const feeder = new Array(nIn).fill(-1);        // input → the output feeding it
    const boundOut = new Uint8Array(nOut);
    for (const b of binds) {
      const [i, j] = b;
      if (!(Number.isInteger(i) && i >= 0 && i < nIn && Number.isInteger(j) && j >= 0 && j < nOut)) return stop(ERR.CORRUPT, 'a 7z bind pair names a stream that does not exist');
      if (feeder[i] >= 0 || boundOut[j]) return stop(ERR.CORRUPT, 'a 7z bind pair names a stream twice');
      feeder[i] = j; boundOut[j] = 1;
    }
    const packedAt = new Array(nIn).fill(-1);
    for (let k = 0; k < packed.length; k++) {
      const i = packed[k];
      if (!(Number.isInteger(i) && i >= 0 && i < nIn) || feeder[i] >= 0 || packedAt[i] >= 0) return stop(ERR.CORRUPT, 'a 7z packed stream index is not valid');
      packedAt[i] = k;
    }
    let main = -1;
    for (let j = 0; j < nOut; j++) if (!boundOut[j]) { main = j; break; }
    if (main < 0) return stop(ERR.CORRUPT, 'the 7z folder has no output');
    const coderOf = (j) => { for (let k = 0; k < coders.length; k++) if (j >= outBase[k] && j < outBase[k] + coders[k].nOut) return k; return -1; };
    // Walk from the output: no loop; what LZMA coders hold; their windows.
    const state = new Uint8Array(coders.length);   // 0 new, 1 on the path, 2 done
    let held = 0, windows = 0;
    const sizeOf = (j) => (Number.isFinite(sizes[j]) && sizes[j] >= 0 ? sizes[j] : -1);
    const visit = (j) => {
      const k = coderOf(j);
      if (k < 0) return stop(ERR.CORRUPT, 'a 7z bind pair names an output that does not exist');
      if (state[k] === 1) return stop(ERR.CORRUPT, 'the 7z folder\'s bind pairs form a loop');
      if (state[k] === 2) return stop(ERR.CORRUPT, 'a 7z coder feeds two streams');
      state[k] = 1;
      const n = names[k], c = coders[k];
      if (HOLDS_INPUT.has(n) && !custom(n)) {
        if (HAS_WINDOW.has(n)) {
          const w = windowOf(n, c.props instanceof Uint8Array ? c.props : new Uint8Array(0), sizeOf(j), o);
          if (w < 0) return stop(ERR.CORRUPT, `the 7z ${n} coder's properties are not valid`, n);
          windows += w;
        }
        const f = feeder[inBase[k]];
        if (f >= 0) {
          const s = sizeOf(f);
          if (s < 0) return stop(ERR.CORRUPT, 'a 7z coder\'s output has no declared size');
          held += s;
        }
      }
      for (let i = 0; i < c.nIn; i++) {
        const f = feeder[inBase[k] + i];
        if (f < 0) {
          if (packedAt[inBase[k] + i] < 0) return stop(ERR.CORRUPT, 'a 7z coder input is fed by nothing');
          continue;
        }
        // BCJ2's end rules need the size of its output and of each input
        // another coder feeds: with no size (one of 2^53 bytes or more is
        // read as none) the folder is refused, as 7-Zip 26 refuses it.
        if (sizeOf(f) < 0 && !custom(n) && (n === 'BCJ2' || names[coderOf(f)] === 'BCJ2')) {
          return stop(ERR.CORRUPT, 'a 7z coder\'s output has no declared size');
        }
        const e = visit(f);
        if (e) return e;
      }
      state[k] = 2;
      return null;
    };
    const e = visit(main);
    if (e) return e;
    if (info) { info.main = main; info.held = held; info.windows = windows; }
    const holdCap = Number.isFinite(o.holdCap) && o.holdCap >= 0 ? o.holdCap : DEFAULT_HOLD;
    if (held > holdCap) {
      return stop(ERR.BUDGET, `the 7z folder's coders would hold ${Codecs.fmtSize(held)} of intermediate output at once, over the ${Codecs.fmtSize(holdCap)} Loupe allows`);
    }
    const winTotal = Number.isFinite(o.windowTotal) && o.windowTotal > 0 ? o.windowTotal : 2 * Codecs.maxWindow(o);
    if (windows > winTotal) {
      return stop(ERR.WINDOW, `the 7z folder's decoders would keep ${Codecs.fmtSize(windows)} of windows, over the ${Codecs.fmtSize(winTotal)} Loupe allows for one folder`);
    }
    return null;
  }

  function open(folder, packs, opts) {
    const o = opts || {};
    const bad = check(folder, o);
    if (bad) return failed(bad.code, bad.message, bad.method);
    const coders = folder.coders;
    const binds = folder.bindPairs || [];
    const packed = folder.packed || [];
    const sizes = folder.unpackSizes || [];
    if (packs.length < packed.length) return failed(ERR.TRUNCATED, 'a packed stream of the 7z folder is missing');
    const inBase = [], outBase = [];
    let nIn = 0, nOut = 0;
    for (const c of coders) { inBase.push(nIn); outBase.push(nOut); nIn += c.nIn; nOut += c.nOut; }
    const boundOut = new Set(binds.map((b) => b[1]));
    let main = -1;
    for (let i = 0; i < nOut; i++) if (!boundOut.has(i)) { main = i; break; }
    const sizeOf = (idx) => (Number.isFinite(sizes[idx]) ? sizes[idx] : -1);

    // check() has ruled out loops and double bindings: a plain recursion.
    const build = (outIdx) => {
      let ci = -1;
      for (let k = 0; k < coders.length; k++) {
        if (outIdx >= outBase[k] && outIdx < outBase[k] + coders[k].nOut) { ci = k; break; }
      }
      const c = coders[ci];
      const inputs = [];
      for (let j = 0; j < c.nIn; j++) {
        const inIdx = inBase[ci] + j;
        const k = packed.indexOf(inIdx);
        if (k >= 0) { inputs.push(packs[k]); continue; }
        const bp = binds.find((b) => b[0] === inIdx);
        inputs.push({ stream: build(bp[1]), size: sizeOf(bp[1]) });
      }
      const name = methodName(c.id);
      const s = coder(c, name, inputs, sizeOf(outIdx), o);
      if (Array.isArray(o.packUse)) {
        for (let j = 0; j < c.nIn; j++) {
          const k = packed.indexOf(inBase[ci] + j);
          if (k >= 0) o.packUse[k] = packUse(name, s, packs[k].length, sizeOf(outIdx), o);
        }
      }
      return s;
    };
    return build(main);
  }

  /** What the coder `name` (its stream `s`) reads of a packed stream of
   *  `size` bytes: see the header (`opts.packUse`). */
  function packUse(name, s, size, outSize, o) {
    let done = () => null;
    // (A caller's own coder: not known.)
    if (o.coders && typeof o.coders[name] === 'function') return { size, done, method: name, reads: null };
    const reads = readsOf(name);
    const clean = () => !!(s && s.ended && !s.error);
    // Copy and a filter read as many bytes as they give: their declared
    // size (what they give past it is the stream over them's to refuse).
    if (reads === 'size') done = () => ({ left: outSize >= 0 ? Math.max(0, size - outSize) : 0, over: false });
    // BCJ2 ends cleanly only with each input used up.
    else if (reads === 'all') done = () => (clean() ? { left: 0, over: false } : null);
    // Deflate: where its stream ends (inflate.js `findEnd`), and what it
    // inflated up to there against its declared size.
    else if (name === 'Deflate') {
      done = () => {
        const e = clean() && typeof s.findEnd === 'function' ? s.findEnd() : null;
        if (e === null) return null;
        return { left: Math.max(0, size - e), over: outSize >= 0 && s.outEnd > outSize };
      };
    }
    // LZMA and LZMA2 end at their declared size only at rest (or at an end
    // marker): more data there is their own stop. BZip2 at its stream's
    // end. What they read, against the pack. An LZMA stream of no bytes
    // still holds the five bytes its range coder starts with: they are
    // read and checked here, as 7-Zip does (lzma.js `endEmpty`); when they
    // do not hold, where it ends is not known.
    else if (reads === 'end') {
      done = () => {
        if (!clean() || !Number.isFinite(s.consumed)) return null;
        if (typeof s.endEmpty === 'function' && s.endEmpty()) return null;
        return { left: Math.max(0, size - s.consumed), over: false };
      };
    }
    return { size, done, method: name, reads };
  }

  /** How much of a packed stream the coder `name` reads (see the header). */
  function readsOf(name) {
    if (name === 'Copy' || FILTERS.has(name)) return 'size';
    if (name === 'BCJ2') return 'all';
    if (name === 'LZMA' || name === 'LZMA2' || name === 'BZip2' || name === 'Deflate') return 'end';
    return null;
  }

  /** For each packed stream of `folder` (in `packed` order), the coder that
   *  reads it: `{ method, outSize, reads }` (outSize -1 when not
   *  declared; `reads` as the header says), or null when the folder's
   *  graph does not say (check() refuses it). */
  function packReaders(folder) {
    const coders = (folder && folder.coders) || [];
    const packed = (folder && folder.packed) || [];
    const sizes = (folder && folder.unpackSizes) || [];
    let nIn = 0, nOut = 0;
    const at = [];
    for (const c of coders) { at.push([nIn, nIn + (c.nIn || 0), nOut]); nIn += c.nIn || 0; nOut += c.nOut || 0; }
    return packed.map((i) => {
      const k = at.findIndex(([a, b]) => i >= a && i < b);
      if (k < 0) return null;
      const v = sizes[at[k][2]];
      const method = methodName(coders[k].id);
      return { method, outSize: Number.isFinite(v) && v >= 0 ? v : -1, reads: readsOf(method) };
    });
  }

  // What a step of Held reads from the coder under it.
  const HOLD_STEP = 256 * 1024;

  /** A coder that reads its input as bytes (LZMA, LZMA2, BZip2) fed by
   *  another coder: that coder's output, exactly its declared size
   *  (check() has bounded the sum), is gathered first, then `make(bytes)`
   *  gives the coder's stream, which this one reads through. Gathered from
   *  the first read() on, HOLD_STEP at a time; with `o.yields` a read that
   *  has not finished gathering returns an empty array after each step.
   *  When the coder under it stops (or gives more, or less, than it
   *  declares), what came before the stop is decoded and the stop said
   *  after it: 7-Zip's coders stream, and it writes what came out first. */
  class Held extends Codecs.Stream {
    constructor(input, make, o) {
      super(null);
      this._src = input.stream;
      this._size = input.size;
      this._make = make;
      this._yields = !!(o && o.yields);
      this._col = new Codecs.Gather(input.size);
      this._s = null;
      this._late = null;        // the stop of the coder under it, said last
    }
    _start(late) {
      const bytes = this._col.join();
      this._col = null;
      this._late = late || null;
      this._s = this._make(bytes);
      return true;
    }
    /** The coder's stream once its input is in: true; false while
     *  gathering (o.yields). */
    _gather() {
      const col = this._col;
      for (;;) {
        if (col.total >= this._size) {
          // Exactly its size: a byte more is corrupt.
          if (!this._src.ended) {
            const more = this._src.read(1);
            if (more !== null && !more.length) { if (this._yields) return false; continue; }
            if (more !== null) return this._start({ code: ERR.CORRUPT, message: 'a 7z coder gives more than its declared size' });
          }
          return this._start(this._src.error ? Object.assign({}, this._src.error) : null);
        }
        const c = this._src.read(Math.min(HOLD_STEP, this._size - col.total));
        if (c === null) {
          return this._start(this._src.error ? Object.assign({}, this._src.error)
            : { code: ERR.CORRUPT, message: `a 7z coder gives ${col.total} of the ${this._size} bytes it declares` });
        }
        col.add(c);
        if (this._yields && col.total < this._size) return false;
      }
    }
    _read(max) {
      if (!this._s && !this._gather()) return new Uint8Array(0);
      const c = this._s.read(max);
      if (c === null) {
        if (this._late) return this._failWith(this._late);
        return this._s.error ? this._failWith(this._s.error) : this._end();
      }
      if (c.length) this._took(c.length, false);
      return c;
    }
  }

  /** Another coder's output read as a stream: exactly its declared size.
   *  More, or less, is corrupt (7-Zip's decoder limits each coder to its
   *  size and calls a short one an error). */
  class Sized extends Codecs.Stream {
    /** `lenient`: what a filter reads, as 7-Zip 26 feeds it: an input
     *  that ends cleanly short of its declared size simply ends (more than
     *  it, or a stop, is still what it is). */
    constructor(src, size, lenient) { super(null); this._src = src; this._size = size; this._lenient = !!lenient; }
    _read(max) {
      const left = this._size - this.produced;
      if (left <= 0) {
        const more = this._src.read(1);
        if (more !== null && !more.length) return more;      // nothing yet: asked again
        if (more !== null) return this._fail(ERR.CORRUPT, 'a 7z coder gives more than its declared size');
        return this._src.error ? this._failWith(this._src.error) : this._end();
      }
      const c = this._src.read(Math.min(Codecs.readSize(max), left));
      if (c === null) {
        if (this._src.error) return this._failWith(this._src.error);
        if (this._lenient) return this._end();
        const of = Number.isFinite(this._size) ? `of the ${this._size} bytes` : 'bytes of the 2^53 or more';
        return this._fail(ERR.CORRUPT, `a 7z coder gives ${this.produced} ${of} it declares`);
      }
      this._took(c.length, false);
      return c;
    }
  }

  /** Copy over another coder's output, as 7-Zip 26 runs it: its own
   *  declared size and no more. A coder under it that breaks a rule once
   *  Copy has its bytes (it gives more, ends short of what it declares,
   *  or declares 2^53 bytes or more: `unsized`) does not stop the folder:
   *  it is noted in `opts.late` (an array, when given), which a file list
   *  reports as the header error 7-Zip reports for it. Short of its own
   *  size Copy ends: what reads it judges (a filter takes it, BCJ2 and
   *  the folder's reader count it). */
  class CopyOver extends Codecs.Stream {
    constructor(src, size, o, unsized) {
      super(null);
      this._src = src; this._size = size; this._unsized = !!unsized;
      this._late = o && Array.isArray(o.late) ? o.late : null;
    }
    _read(max) {
      const left = this._size - this.produced;
      if (left <= 0) {
        const more = this._src.read(1);
        if (more !== null && !more.length) return more;      // nothing yet: asked again
        if (this._late) {
          if (more !== null) this._late.push('a 7z coder gives more than the Copy coder over it takes');
          else if (this._src.error) this._late.push(this._src.error.message);
          else if (this._unsized) this._late.push('a 7z coder declares 2^53 bytes or more and gives fewer');
        }
        return this._end();
      }
      const c = this._src.read(Math.min(Codecs.readSize(max), left));
      if (c === null) {
        if (this._src.error) return this._failWith(this._src.error);
        return this._end();
      }
      this._took(c.length, false);
      return c;
    }
  }

  const streamOf = (input, lenient) => {
    if (input instanceof Uint8Array) return input;
    return input.size >= 0 ? new Sized(input.stream, input.size, lenient) : input.stream;
  };
  // The branch filters and Delta read what feeds them to its end: one
  // that ends cleanly short of what it declares is not an error for them
  // (7-Zip 26 opens such a folder cleanly). What the filter gives is then
  // checked by whoever reads the folder's output against its own size.
  const FILTERS = new Set(['BCJ', 'PPC', 'IA64', 'ARM', 'ARMT', 'SPARC', 'ARM64', 'Delta']);

  // A packed stream is bytes already; another coder's output is gathered.
  const held = (input, make, o) => (input instanceof Uint8Array ? make(input) : new Held(input, make, o));

  function coder(c, name, inputs, outSize, o) {
    const props = c.props instanceof Uint8Array ? c.props : new Uint8Array(0);
    if (o.coders && typeof o.coders[name] === 'function') return o.coders[name](inputs.map((x) => streamOf(x)), props, outSize, o);
    const one = streamOf(inputs[0], FILTERS.has(name));
    switch (name) {
      case 'Copy': {
        if (one instanceof Uint8Array) return new Codecs.BytesStream(outSize >= 0 ? one.subarray(0, outSize) : one, o);
        // Fed by a coder whose size is too large to count (2^53 bytes or
        // more): its bytes, then corrupt, as 7-Zip 26 lists them and calls
        // it a header error. (A filter reads on to the end of what feeds
        // it: 7-Zip 26 opens that folder whatever the size.)
        if (!(inputs[0].size >= 0)) return outSize >= 0 ? new CopyOver(inputs[0].stream, outSize, o, true) : new Sized(inputs[0].stream, Infinity);
        return outSize >= 0 ? new CopyOver(one, outSize, o, false) : one;
      }
      case 'LZMA':
        return held(inputs[0], (b) => Lzma.raw(b, { props, outSize }, o), o);
      case 'LZMA2':
        return held(inputs[0], (b) => Lzma.lzma2(b, { dictProp: props[0], outSize }, o), o);
      case 'BZip2':
        // One bzip2 stream ('BZh' and its blocks), what follows it left
        // in `trailing`. The declared size is held by the caller (Sized
        // above, or the folder's reader).
        return held(inputs[0], (b) => {
          const s = Bzip2.single(b, o);
          if (Array.isArray(o.bzip2)) o.bzip2.push(s);
          return s;
        }, o);
      case 'Deflate':
        // Its input read in steps (a stream fed by another coder included);
        // the declared size held by Inflate itself.
        if (typeof Inflate === 'undefined') return failed(ERR.UNSUPPORTED, '7z Deflate is not supported here', name);
        return Inflate.raw(one, { outSize }, o);
      case 'BCJ': return Filters.x86(one, { start: u32le(props) }, o);
      case 'PPC': return Filters.powerpc(one, { start: u32le(props) }, o);
      case 'IA64': return Filters.ia64(one, { start: u32le(props) }, o);
      case 'ARM': return Filters.arm(one, { start: u32le(props) }, o);
      case 'ARMT': return Filters.armThumb(one, { start: u32le(props) }, o);
      case 'SPARC': return Filters.sparc(one, { start: u32le(props) }, o);
      case 'ARM64': return Filters.arm64(one, { start: u32le(props) }, o);
      case 'Delta': return Filters.delta(one, { distance: (props.length ? props[0] : 0) + 1 }, o);
      case 'BCJ2': {
        const s = inputs.map((x) => streamOf(x));
        return Filters.bcj2(s[0], s[1], s[2], s[3], { outSize }, o);
      }
      default:
        return failed(ERR.UNSUPPORTED, `7z ${name} is not supported`, name);
    }
  }

  return Object.freeze({ open, check, methodName, hex, METHODS, packReaders });
})();

if (typeof window !== 'undefined') window.SevenZFolder = SevenZFolder;
