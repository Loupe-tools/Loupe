// ════════════════════════════════════════════════════════════════════════════
// Decompressor — async inflate/gunzip using DecompressionStream API, with a
// synchronous pako fallback for callers that can't `await` and for browsers
// where DecompressionStream is unavailable (e.g. old Safari).
//
// Surface area:
//   • tryDecompress(bytes, offset, format)   → async, preferred path
//   • tryAll(bytes, offset[, cap])           → async, magic-byte sniff + try
//                                              (with a cap: inflateBounded)
//   • inflateBounded(bytes, offset, format, cap) → sync pako, at most cap
//                                              bytes out, null past it
//   • inflateHead(bytes, offset, format, n)  → sync, in JS, the first n
//                                              bytes out and no more
//   • inflateCapped(bytes, offset, format, cap, stop) → sync pako, one call
//                                              as inflateSync, stopped past
//                                              cap or when stop() says so
//   • inflate(bytes, format)                 → async wrapper around tryDecompress
//   • inflateSync(bytes, format)             → NEW sync pako-only path for
//                                              renderers that run inside
//                                              analyzeForSecurity (which must
//                                              return synchronously).
//   • inflateRawBlock(src, max, dictionary)  → sync pako, one raw deflate
//                                              stream of at most max bytes,
//                                              with a preset history
//   • embeddedHeaderLength / probeEmbedded /
//     inflateEmbedded(bytes, offset, format[, cap]) → sync pako paths for a zlib or
//                                              gzip stream found inside a
//                                              larger file (see below).
// ════════════════════════════════════════════════════════════════════════════

const Decompressor = {

  /** Maximum inflated size allowed — prevents zip-bomb expansion. Uses shared PARSER_LIMITS. */
  MAX_OUTPUT: (typeof PARSER_LIMITS !== 'undefined' ? PARSER_LIMITS.MAX_UNCOMPRESSED : 50 * 1024 * 1024),

  /** Is the browser-native DecompressionStream API available? */
  _hasNativeDS: (typeof DecompressionStream !== 'undefined'),

  /** Is the vendored pako library available? Checked on each read: in the
   *  main bundle pako is a deferred vendor script that loads *after* this
   *  file, so a value captured at load time was always false and every
   *  main-thread sync inflate (npm tarball sniff, script decoders) failed. */
  get _hasPako() {
    return typeof pako !== 'undefined' && !!pako && typeof pako.inflate === 'function';
  },

  /**
   * Attempt to decompress `bytes` starting at `offset` using the given format.
   * Tries the native DecompressionStream first (zero-copy, no extra JS in
   * the hot path) and falls back to pako's synchronous inflate when the API
   * is missing OR when the native call rejects with a generic error.
   *
   * @param {Uint8Array} bytes   Full input buffer.
   * @param {number}     offset  Byte offset to start from.
   * @param {string}     format  'deflate' | 'gzip' | 'deflate-raw'
   * @returns {Promise<{success:boolean, data:Uint8Array|null, format:string}>}
   */
  async tryDecompress(bytes, offset, format) {
    const slice = bytes.subarray(offset);
    if (slice.length < 4) return { success: false, data: null, format };

    // ── Native DecompressionStream path ─────────────────────────────────
    if (Decompressor._hasNativeDS) {
      try {
        const blob = new Blob([slice]);
        const ds = new DecompressionStream(format);
        const stream = blob.stream().pipeThrough(ds);
        const reader = stream.getReader();

        const chunks = [];
        let totalLen = 0;

        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          totalLen += value.byteLength;
          if (totalLen > Decompressor.MAX_OUTPUT) {
            // Swallow the post-cancel rejection — `cancel()` returns a
            // promise that may reject if the stream errored after we
            // started cancelling, and we don't care: we're already on the
            // failure path.
            try { await reader.cancel(); } catch (_) { /* best-effort */ }
            return { success: false, data: null, format }; // zip-bomb guard
          }
          chunks.push(value);
        }

        if (totalLen === 0) {
          // Fall through to pako — empty native output on a clearly-
          // non-empty input usually means a format mismatch rather than
          // genuine empty data.
          if (!Decompressor._hasPako) return { success: false, data: null, format };
        } else {
          const out = new Uint8Array(totalLen);
          let pos = 0;
          for (const c of chunks) { out.set(c, pos); pos += c.byteLength; }
          // NOTE: we used to treat all-zero output as failure here. That
          // heuristic silently corrupted legitimate sparse / zero-padded
          // payloads. The native `DecompressionStream` already throws on
          // genuine format mismatch — if we got here without the catch
          // firing, the bytes are real, even if they're all zero.
          return { success: true, data: out, format };
        }
      } catch (_) {
        // Native path refused — fall through to pako if available.
      }
    }

    // ── pako fallback ────────────────────────────────────────────────────
    // pako throws on genuine format mismatch — we rely on the explicit
    // try/catch to detect failure rather than the legacy all-zero
    // heuristic (which silently corrupted legitimate sparse / zero-padded
    // payloads).
    if (Decompressor._hasPako) {
      try {
        const out = Decompressor._pakoInflate(slice, format);
        if (!out || out.length === 0) {
          return { success: false, data: null, format };
        }
        if (out.length > Decompressor.MAX_OUTPUT) {
          return { success: false, data: null, format };
        }
        return { success: true, data: out, format };
      } catch (_) {
        return { success: false, data: null, format };
      }
    }

    return { success: false, data: null, format };
  },

  /**
   * Try all supported decompression formats at a given offset.
   * Returns the first successful result, or null.
   * @param {Uint8Array} bytes
   * @param {number}     offset
   * @returns {Promise<{data:Uint8Array, format:string}|null>}
   */
  // Inflate `bytes` (from `offset`) as `format` ('gzip' | 'deflate' (zlib)
  // | 'deflate-raw') to at most `cap` bytes, synchronously: the input goes
  // in a kilobyte at a time and the decoder stops once the output passes
  // the cap. { data } on a clean end of stream, { over: true } past the
  // cap, null on an error or without pako. With `partial`, a stream whose
  // input ends before the stream does gives what it inflated to by then:
  // { data, cut: true } (pako holds its last output until its chunk
  // fills; it is read from the stream).
  inflateBounded(bytes, offset, format, cap, partial) {
    if (!Decompressor._hasPako) return null;
    const src = bytes.subarray(offset);
    let inf;
    try { inf = new pako.Inflate(format === 'deflate-raw' ? { raw: true } : {}); } catch (_) { return null; }
    const chunks = [];
    let n = 0, over = false, ended = false, status = null;
    inf.onData = (c) => { n += c.length; if (n > cap) over = true; else chunks.push(c); };
    inf.onEnd = (st) => { ended = true; status = st; };
    try {
      for (let i = 0; i < src.length && !ended && !over && !inf.err; i += 1024) {
        inf.push(src.subarray(i, Math.min(i + 1024, src.length)), false);
      }
    } catch (_) { return null; }
    if (over) return { over: true, data: null };
    const cut = !!partial && !ended && !inf.err;
    if (cut) {
      const st = inf.strm;
      if (st && st.output && st.avail_out > 0 && st.next_out > 0) {
        const tail = st.output.subarray(0, st.next_out);
        n += tail.length;
        if (n > cap) return { over: true, data: null };
        chunks.push(tail);
      }
    }
    if (inf.err || (ended && status !== 0) || !n) return null;
    const data = new Uint8Array(n);
    let pos = 0;
    for (const c of chunks) { data.set(c, pos); pos += c.length; }
    return cut ? { data, cut: true } : { data };
  },

  // Inflate `bytes` (from `offset`) as inflateSync does, pako's one call
  // over all of the input, so it reads what inflateSync reads: a stream
  // that ends and is followed by a byte other than 0 is read on into the
  // next one, a stream cut short gives nothing. Two stops are looked at
  // each time pako hands over a chunk of output (64 KiB, and the last
  // one): the output passes `cap` ({ over: true }), or `stop()` is true
  // ({ stopped: true }). { data } where inflateSync gives data; null
  // where it gives null (an error, a stream cut short, no output) or
  // without pako. Feeding pako its input a piece at a time would not do:
  // a second stream that starts in a later piece then reads as an error.
  inflateCapped(bytes, offset, format, cap, stop) {
    if (!Decompressor._hasPako) return null;
    const src = offset ? bytes.subarray(offset) : bytes;
    if (!src.length) return null;
    let inf;
    try { inf = new pako.Inflate(format === 'deflate-raw' ? { raw: true } : undefined); } catch (_) { return null; }
    const STOP = {};
    const chunks = [];
    let n = 0, why = '', ended = false, status = null;
    inf.onData = (c) => {
      n += c.length;
      if (n > cap) { why = 'over'; throw STOP; }
      if (stop && stop()) { why = 'stopped'; throw STOP; }
      chunks.push(c);
    };
    inf.onEnd = (st) => { ended = true; status = st; };
    try { inf.push(src); } catch (e) { if (e !== STOP) return null; }
    if (why === 'over') return { over: true, data: null };
    if (why) return { stopped: true, data: null };
    if (!ended || status !== 0 || inf.err || !n) return null;
    // One array of its own, as pako.inflate gives (a chunk is a view of
    // pako's 64 KiB buffer).
    const data = new Uint8Array(n);
    let pos = 0;
    for (const c of chunks) { data.set(c, pos); pos += c.length; }
    return { data };
  },

  // The first `n` bytes (n <= 64) that a zlib ('zlib') or raw deflate
  // ('deflate-raw') stream in `bytes` (from `offset`) gives, or null when
  // it gives fewer: it ends, fails, or its input runs out first. Decoded
  // here, without pako, and no further than those bytes need: a caller
  // looks at what a stream holds (its magic) before it pays for the
  // rest, and a look costs a microsecond or two and allocates nothing
  // but its output (a pako decoder costs several times that to set up).
  // It fails where zlib (pako) fails before giving `n` bytes: a bad
  // header, a reserved block type, stored lengths that do not match,
  // code sets that are over-subscribed or incomplete (a single code of
  // one bit excepted), a missing end-of-block code, a code or distance
  // that is not defined, a distance before the start, a wrong check
  // (Adler-32; CRC-32 and length).
  // As pako, 'zlib' takes a gzip stream too, and a stream that ends is
  // followed into the next one when a byte other than 0 follows it.
  inflateHead(bytes, offset, format, n) {
    const T = Decompressor._headTables || (Decompressor._headTables = Decompressor._makeHeadTables());
    const zlib = format === 'zlib';
    if (!zlib && format !== 'deflate-raw') return null;
    const end = bytes.length;
    const out = new Uint8Array(n);
    let pos = offset, buf = 0, cnt = 0, have = 0;
    // `bits(k)` (k <= 13): the next k bits, low bit first; -1 once the
    // input runs out.
    const bits = (k) => {
      while (cnt < k) {
        if (pos >= end) return -1;
        buf |= bytes[pos++] << cnt;
        cnt += 8;
      }
      const v = buf & ((1 << k) - 1);
      buf >>>= k; cnt -= k;
      return v;
    };
    // A symbol of the canonical code `h`, its bits read one at a time
    // (the code's first bit first) from the bit buffer, a byte loaded as
    // needed (puff's decode); -1 at the end of input, -2 for a code the
    // set does not define.
    const decode = (h) => {
      const count = h.count;
      let code = 0, first = 0, index = 0, len = 1, b = buf, left = cnt;
      for (;;) {
        while (left-- > 0) {
          code |= b & 1; b >>>= 1;
          const c = count[len];
          if (code - c < first) { buf = b; cnt = left; return h.symbol[index + (code - first)]; }
          index += c; first += c;
          first <<= 1; code <<= 1;
          if (++len > 15) return -2;
        }
        if (pos >= end) return -1;
        b = bytes[pos++]; left = 8;
      }
    };
    let start = 0; // where this zlib stream's output starts (its window)
    for (;;) {
      // A zlib header, or a gzip one (pako takes either).
      let gz = false;
      if (zlib) {
        if (pos + 2 > end) return null;
        if (bytes[pos] === 0x1F && bytes[pos + 1] === 0x8B) {
          gz = true;
          if (pos + 10 > end) return null;
          const flg = bytes[pos + 3];
          if (bytes[pos + 2] !== 8 || (flg & 0xE0)) return null;
          let p = pos + 10;
          if (flg & 4) {
            if (p + 2 > end) return null;
            p += 2 + (bytes[p] | (bytes[p + 1] << 8));
          }
          for (const f of [8, 16]) {
            if (!(flg & f)) continue;
            while (p < end && bytes[p] !== 0) p++;
            p++;
          }
          if (p > end) return null;
          if (flg & 2) {
            if (p + 2 > end) return null;
            if ((Decompressor._headCrc(T, bytes, pos, p) & 0xFFFF) !== (bytes[p] | (bytes[p + 1] << 8))) return null;
            p += 2;
          }
          pos = p;
        } else {
          const cmf = bytes[pos], flg = bytes[pos + 1];
          pos += 2;
          if (((cmf << 8) | flg) % 31 || (cmf & 0x0F) !== 8 || (cmf >> 4) > 7 || (flg & 0x20)) return null;
        }
      }
      start = have;
      let last = 0;
      while (!last) {
        last = bits(1);
        const type = bits(2);
        if (last < 0 || type < 0 || type === 3) return null;
        if (type === 0) {
          buf = 0; cnt = 0;
          if (pos + 4 > end) return null;
          const len = bytes[pos] | (bytes[pos + 1] << 8);
          if ((len ^ 0xFFFF) !== (bytes[pos + 2] | (bytes[pos + 3] << 8))) return null;
          pos += 4;
          const take = Math.min(len, n - have);
          if (pos + take > end) return null;
          for (let i = 0; i < take; i++) out[have++] = bytes[pos + i];
          if (have >= n) return out;
          pos += len;
          if (pos > end) return null;
          continue;
        }
        let lencode = T.fixedLen, distcode = T.fixedDist;
        if (type === 2) {
          const nlen = bits(5) + 257, ndist = bits(5) + 1, ncode = bits(4) + 4;
          if (nlen < 257 || ndist < 1 || ncode < 4) return null;
          if (nlen > 286 || ndist > 30) return null;
          const L = T.lengths;
          L.fill(0, 0, 19);
          for (let i = 0; i < ncode; i++) {
            const v = bits(3);
            if (v < 0) return null;
            L[T.ORDER[i]] = v;
          }
          // The code-length code: complete, or no code at all (which zlib
          // takes, and then fails on as a missing end-of-block code).
          if (Decompressor._headCode(T, T.codecode, L, 0, 19) !== 0) return null;
          let i = 0;
          while (i < nlen + ndist) {
            const sym = decode(T.codecode);
            if (sym < 0) return null;
            if (sym < 16) { L[i++] = sym; continue; }
            let len = 0, rep;
            if (sym === 16) {
              if (i === 0) return null;
              len = L[i - 1];
              rep = bits(2); if (rep < 0) return null; rep += 3;
            } else if (sym === 17) { rep = bits(3); if (rep < 0) return null; rep += 3; }
            else { rep = bits(7); if (rep < 0) return null; rep += 11; }
            if (i + rep > nlen + ndist) return null;
            while (rep--) L[i++] = len;
          }
          if (L[256] === 0) return null;
          // A set that is incomplete is refused unless it is one code of
          // one bit (zlib's rule); a set with no distance code at all is
          // taken, and fails if a distance is ever read.
          const lr = Decompressor._headCode(T, T.lencode, L, 0, nlen);
          if (lr < 0 || (lr > 0 && !Decompressor._headOneBit(T.lencode))) return null;
          const dr = Decompressor._headCode(T, T.distcode, L, nlen, ndist);
          if (dr < 0 || (dr > 0 && !Decompressor._headOneBit(T.distcode))) return null;
          lencode = T.lencode; distcode = T.distcode;
        }
        for (;;) {
          const sym = decode(lencode);
          if (sym < 0) return null;
          if (sym < 256) {
            out[have++] = sym;
            if (have >= n) return out;
            continue;
          }
          if (sym === 256) break;
          if (sym > 285) return null;
          const li = sym - 257;
          const le = bits(T.LEXT[li]);
          if (le < 0) return null;
          const len = T.LBASE[li] + le;
          const ds = decode(distcode);
          if (ds < 0 || ds > 29) return null;
          const de = bits(T.DEXT[ds]);
          if (de < 0) return null;
          const dist = T.DBASE[ds] + de;
          if (dist > have - start) return null;
          for (let k = 0; k < len; k++) {
            out[have] = out[have - dist];
            if (++have >= n) return out;
          }
        }
      }
      if (!zlib) return null;
      // The check after the last block: zlib's Adler-32 of the stream's
      // output, gzip's CRC-32 and length.
      buf = 0; cnt = 0;
      const u32 = (p, le) => (le ? (bytes[p] | (bytes[p + 1] << 8) | (bytes[p + 2] << 16) | (bytes[p + 3] << 24))
        : ((bytes[p] << 24) | (bytes[p + 1] << 16) | (bytes[p + 2] << 8) | bytes[p + 3])) >>> 0;
      if (gz) {
        if (pos + 8 > end) return null;
        if (Decompressor._headCrc(T, out, start, have) !== u32(pos, true) || u32(pos + 4, true) !== have - start) return null;
        pos += 8;
      } else {
        if (pos + 4 > end) return null;
        let s1 = 1, s2 = 0;
        for (let i = start; i < have; i++) { s1 += out[i]; s2 += s1; }
        if (((((s2 % 65521) << 16) | (s1 % 65521)) >>> 0) !== u32(pos, false)) return null;
        pos += 4;
      }
      // Another stream follows when the next byte is not 0 (pako reads
      // on into it).
      if (pos >= end || bytes[pos] === 0) return null;
    }
  },

  // The tables inflateHead decodes with, made once.
  _makeHeadTables() {
    const code = (size) => ({ count: new Uint16Array(16), symbol: new Uint16Array(size) });
    const T = {
      LBASE: Uint16Array.of(3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258),
      LEXT: Uint8Array.of(0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0),
      DBASE: Uint16Array.of(1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577),
      DEXT: Uint8Array.of(0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13),
      ORDER: Uint8Array.of(16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15),
      lengths: new Uint8Array(320), offs: new Uint16Array(16), crc: new Uint32Array(256),
      codecode: code(19), lencode: code(288), distcode: code(30),
      fixedLen: code(288), fixedDist: code(32),
    };
    for (let i = 0; i < 256; i++) {
      let c = i;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1;
      T.crc[i] = c >>> 0;
    }
    const l = new Uint8Array(288);
    l.fill(8, 0, 144); l.fill(9, 144, 256); l.fill(7, 256, 280); l.fill(8, 280, 288);
    Decompressor._headCode(T, T.fixedLen, l, 0, 288);
    Decompressor._headCode(T, T.fixedDist, new Uint8Array(32).fill(5), 0, 32);
    return T;
  },

  // Make the canonical code `h` from `num` lengths at `off`: 0 when the
  // set is complete (or holds no code), more than 0 when it is
  // incomplete, less than 0 when it is over-subscribed.
  _headCode(T, h, lengths, off, num) {
    const count = h.count;
    count.fill(0);
    for (let s = 0; s < num; s++) count[lengths[off + s]]++;
    if (count[0] === num) return 0;
    let left = 1;
    for (let len = 1; len <= 15; len++) {
      left <<= 1;
      left -= count[len];
      if (left < 0) return left;
    }
    const offs = T.offs;
    offs[1] = 0;
    for (let len = 1; len < 15; len++) offs[len + 1] = offs[len] + count[len];
    for (let s = 0; s < num; s++) if (lengths[off + s]) h.symbol[offs[lengths[off + s]]++] = s;
    return left;
  },

  // The CRC-32 of bytes[from, to).
  _headCrc(T, bytes, from, to) {
    let c = 0xFFFFFFFF;
    for (let i = from; i < to; i++) c = T.crc[(c ^ bytes[i]) & 0xFF] ^ (c >>> 8);
    return (c ^ 0xFFFFFFFF) >>> 0;
  },

  // Whether the code `h` is one code of one bit (the only incomplete set
  // zlib takes for literals, lengths and distances).
  _headOneBit(h) {
    if (h.count[1] !== 1) return false;
    for (let len = 2; len <= 15; len++) if (h.count[len]) return false;
    return true;
  },

  // Inflate one raw deflate stream that may give at most `max` bytes,
  // with `dictionary` (the output before it; pako keeps its last 32 KiB)
  // as its history: a CAB MSZIP data block. The decoder writes into one
  // buffer of max + 1 bytes and is stopped the moment that fills, so a
  // stream that would give more costs max + 1 bytes of work, never its
  // whole output. Bytes of `src` after the end of the stream are not
  // read; `left` says how many there are.
  //   { data, left }    the stream ended within `src` (data.length <= max),
  //                     `left` bytes of `src` before its end
  //   { over: true }    it gives more than `max`
  //   { short: true }   `src` ends before the stream does
  //   { error: why }    it does not inflate; `why` is pako's reason
  //   null              without pako
  inflateRawBlock(src, max, dictionary) {
    if (!Decompressor._hasPako) return null;
    const cap = Math.max(0, Math.floor(max) || 0);
    const OVER = { over: true };
    const opts = { raw: true, chunkSize: cap + 1 };
    if (dictionary && dictionary.length) opts.dictionary = dictionary;
    let inf;
    try { inf = new pako.Inflate(opts); }
    catch (e) { return { error: Decompressor.reason(e) }; }
    let data = null, status = null, msg = '', left = 0;
    // One call at the end of the stream, or one with a full buffer: the
    // stream gives more than `cap`, and throwing ends pako's push loop.
    inf.onData = (c) => { if (c.length > cap) throw OVER; data = c; };
    inf.onEnd = (st) => {
      status = st;
      msg = (inf.strm && inf.strm.msg) || '';
      left = (inf.strm && inf.strm.avail_in) || 0;
    };
    try { inf.push(src, false); }
    catch (e) {
      if (e === OVER) return OVER;
      return { error: Decompressor.reason(e) };
    }
    if (status === null) return { short: true };
    if (status !== 0) return { error: msg || ('inflate status ' + status) };
    return { data: data || new Uint8Array(0), left };
  },

  // The message of an error pako raised: its one-shot calls throw a
  // string, so `e.message` is undefined there.
  reason(e) {
    if (typeof e === 'string') return e;
    if (e && typeof e.message === 'string' && e.message) return e.message;
    return String(e);
  },

  // With `cap`, the pako path above (bounded) when pako is there; with
  // `partial` too, a gzip or zlib stream cut short gives what it had
  // ({ data, format, cut: true }).
  async tryAll(bytes, offset, cap, partial) {
    if (cap && Decompressor._hasPako) {
      const b0 = bytes[offset], b1 = bytes[offset + 1] || 0;
      const order = [];
      if (b0 === 0x1F && b1 === 0x8B) order.push(['gzip', 'gzip']);
      if (b0 === 0x78 && (b1 === 0x01 || b1 === 0x5E || b1 === 0x9C || b1 === 0xDA)) order.push(['deflate', 'zlib']);
      order.push(['deflate-raw', 'raw deflate']);
      for (const [fmt, label] of order) {
        const r = Decompressor.inflateBounded(bytes, offset, fmt, cap, partial && fmt !== 'deflate-raw');
        if (r && r.over) return null;
        if (r && r.data && (fmt !== 'deflate-raw' || r.data.length > 8)) return r.cut ? { data: r.data, format: label, cut: true } : { data: r.data, format: label };
      }
      return null;
    }
    // Detect format from magic bytes
    const b0 = bytes[offset], b1 = bytes[offset + 1] || 0;

    // Gzip: 1F 8B
    if (b0 === 0x1F && b1 === 0x8B) {
      const r = await this.tryDecompress(bytes, offset, 'gzip');
      if (r.success) return { data: r.data, format: 'gzip' };
    }

    // Zlib: 78 01/5E/9C/DA
    if (b0 === 0x78 && (b1 === 0x01 || b1 === 0x5E || b1 === 0x9C || b1 === 0xDA)) {
      const r = await this.tryDecompress(bytes, offset, 'deflate');
      if (r.success) return { data: r.data, format: 'zlib' };
    }

    // Raw deflate — try as last resort
    const r = await this.tryDecompress(bytes, offset, 'deflate-raw');
    if (r.success && r.data.length > 8) return { data: r.data, format: 'raw deflate' };

    return null;
  },

  /**
   * Inflate a known-compressed byte array with a given format.
   * @param {Uint8Array} compressedBytes
   * @param {string}     format  'deflate' | 'gzip' | 'deflate-raw'
   * @returns {Promise<Uint8Array|null>}
   */
  async inflate(compressedBytes, format) {
    const r = await this.tryDecompress(compressedBytes, 0, format);
    return r.success ? r.data : null;
  },

  /**
   * SYNCHRONOUS inflate via pako. Used by renderers that run inside
   * analyzeForSecurity (sync contract) — most notably deep PE resource
   * decompression, embedded-blob decoders, and legacy CFB streams where
   * awaiting a promise would break the caller's return path.
   *
   * Returns null if pako is unavailable, the format is unknown, the input
   * is empty, inflation fails, or the output exceeds MAX_OUTPUT.
   *
   * @param {Uint8Array} compressedBytes
   * @param {string}     format  'deflate' | 'gzip' | 'deflate-raw' | 'zlib'
   * @returns {Uint8Array|null}
   */
  inflateSync(compressedBytes, format) {
    if (!Decompressor._hasPako) return null;
    if (!compressedBytes || !compressedBytes.length) return null;
    try {
      const out = Decompressor._pakoInflate(compressedBytes, format);
      // Rely on pako's own throw to distinguish failure from genuine
      // empty / all-zero output. The legacy `out.every(b => b === 0)`
      // gate silently corrupted legitimate sparse / zero-padded payloads
      // (sparse files, freshly zero-stamped sections of binaries, etc.).
      if (!out || out.length === 0) return null;
      if (out.length > Decompressor.MAX_OUTPUT) return null;
      return out;
    } catch (_) {
      return null;
    }
  },

  // ── Embedded streams ─────────────────────────────────────────────────
  // A zlib / gzip stream found by magic bytes inside a larger file (the
  // encoded-content scan) is followed by unrelated bytes. `tryDecompress`
  // copies the whole rest of the file into a Blob per attempt and the
  // native stream then rejects the trailing bytes, which made a 32 MB
  // binary cost seconds for nothing. These helpers parse the zlib / gzip
  // header themselves, inflate the body as raw deflate (which stops at
  // the end of the stream), and check the Adler-32 / CRC-32 trailer — the
  // same checks the native stream and `pako.inflate` apply.
  //
  // `format` is 'zlib' or 'gzip'. All three need pako; callers fall back
  // to `tryAll` without it.

  // Bytes of header before the deflate data, or -1 when the header isn't
  // a plausible zlib / gzip header.
  embeddedHeaderLength(bytes, offset, format) {
    const n = bytes.length;
    if (format === 'zlib') {
      if (offset + 2 > n) return -1;
      const cmf = bytes[offset], flg = bytes[offset + 1];
      if ((cmf & 0x0F) !== 8 || (cmf >> 4) > 7) return -1;   // deflate, window <= 32K
      if (((cmf << 8) | flg) % 31 !== 0) return -1;           // header check
      if (flg & 0x20) return -1;                              // preset dictionary
      return 2;
    }
    if (format === 'gzip') {
      if (offset + 10 > n) return -1;
      if (bytes[offset] !== 0x1F || bytes[offset + 1] !== 0x8B || bytes[offset + 2] !== 8) return -1;
      const flg = bytes[offset + 3];
      if (flg & 0xE0) return -1;                              // reserved flag bits
      const xfl = bytes[offset + 8], os = bytes[offset + 9];
      if (xfl !== 0 && xfl !== 2 && xfl !== 4) return -1;
      if (os > 13 && os !== 255) return -1;
      let p = offset + 10;
      if (flg & 0x04) {                                       // FEXTRA
        if (p + 2 > n) return -1;
        p += 2 + (bytes[p] | (bytes[p + 1] << 8));
      }
      for (const bit of [0x08, 0x10]) {                       // FNAME, FCOMMENT
        if (!(flg & bit)) continue;
        const stop = Math.min(n, p + 4096);
        while (p < stop && bytes[p] !== 0) p++;
        if (p >= stop) return -1;
        p++;
      }
      if (flg & 0x02) p += 2;                                 // FHCRC
      return p < n ? p - offset : -1;
    }
    return -1;
  },

  // Inflate raw deflate from `start`, reading at most up to `endIn`.
  // { status } is 0 at a clean end of stream, < 0 on a data error, and
  // null when the input ran out first.
  _inflateRawStream(bytes, start, endIn, maxOut) {
    const inf = new pako.Inflate({ raw: true });
    const chunks = [];
    let outLen = 0, status = null, over = false;
    inf.onData = (c) => {
      outLen += c.length;
      if (outLen > maxOut) over = true; else chunks.push(c);
    };
    inf.onEnd = (st) => { status = st; };
    const end = Math.min(bytes.length, endIn);
    const STEP = 16384;   // bounds the work done past `maxOut` to one step
    for (let i = start; i < end && !inf.ended && !over; i += STEP) {
      inf.push(bytes.subarray(i, Math.min(i + STEP, end)), false);
    }
    return { status, over, chunks, outLen, consumed: inf.strm ? inf.strm.total_in : 0 };
  },

  // Cheap plausibility check: a sound header and no deflate error in the
  // first `windowBytes` of data. Random bytes fail within a few bytes.
  probeEmbedded(bytes, offset, format, windowBytes) {
    if (!Decompressor._hasPako) return true;
    const h = Decompressor.embeddedHeaderLength(bytes, offset, format);
    if (h < 0) return false;
    const start = offset + h;
    const r = Decompressor._inflateRawStream(bytes, start, start + (windowBytes || 2048), Infinity);
    return r.status === null || r.status === 0;
  },

  // Full decode with the trailer checked. Returns
  // { data, format, consumed } (consumed = stream bytes incl. header and
  // trailer), or null.
  inflateEmbedded(bytes, offset, format, cap) {
    if (!Decompressor._hasPako) return null;
    const h = Decompressor.embeddedHeaderLength(bytes, offset, format);
    if (h < 0) return null;
    const start = offset + h;
    let r;
    try {
      r = Decompressor._inflateRawStream(bytes, start, bytes.length, cap || Decompressor.MAX_OUTPUT);
    } catch (_) {
      return null;
    }
    if (r.status !== 0 || r.over || !r.outLen) return null;
    const data = new Uint8Array(r.outLen);
    let pos = 0;
    for (const c of r.chunks) { data.set(c, pos); pos += c.length; }
    const t = start + r.consumed;
    if (format === 'zlib') {
      if (t + 4 > bytes.length) return null;
      const want = ((bytes[t] << 24) | (bytes[t + 1] << 16) | (bytes[t + 2] << 8) | bytes[t + 3]) >>> 0;
      if (Decompressor._adler32(data) !== want) return null;
      return { data, format, consumed: t + 4 - offset };
    }
    if (t + 8 > bytes.length) return null;
    const crc = (bytes[t] | (bytes[t + 1] << 8) | (bytes[t + 2] << 16) | (bytes[t + 3] << 24)) >>> 0;
    const isize = (bytes[t + 4] | (bytes[t + 5] << 8) | (bytes[t + 6] << 16) | (bytes[t + 7] << 24)) >>> 0;
    if (isize !== (data.length >>> 0) || Decompressor._crc32(data) !== crc) return null;
    return { data, format, consumed: t + 8 - offset };
  },

  _adler32(data) {
    let a = 1, b = 0;
    for (let i = 0; i < data.length;) {
      const end = Math.min(data.length, i + 5552);
      for (; i < end; i++) { a += data[i]; b += a; }
      a %= 65521; b %= 65521;
    }
    return ((b << 16) | a) >>> 0;
  },

  _crcTable: null,
  _crc32(data) {
    let t = Decompressor._crcTable;
    if (!t) {
      t = Decompressor._crcTable = new Int32Array(256);
      for (let n = 0; n < 256; n++) {
        let c = n;
        for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
        t[n] = c;
      }
    }
    let crc = -1;
    for (let i = 0; i < data.length; i++) crc = t[(crc ^ data[i]) & 0xFF] ^ (crc >>> 8);
    return (crc ^ -1) >>> 0;
  },

  /**
   * Internal pako dispatcher — maps our format names to the pako call
   * that handles them. Any exception is allowed to propagate so callers
   * can decide whether to swallow or log.
   */
  _pakoInflate(bytes, format) {
    switch (format) {
      case 'gzip':
        return pako.ungzip(bytes);
      case 'deflate':
      case 'zlib':
        return pako.inflate(bytes);
      case 'deflate-raw':
        return pako.inflateRaw(bytes);
      default:
        return null;
    }
  },
};
