'use strict';
// ════════════════════════════════════════════════════════════════════════════
// bzip2.js — the bzip2 format, bounded and incremental.
//
// Written from public descriptions of the format (Joe Tsai's "BZip2
// format specification" and bzip2's own documentation: stream header,
// block and end markers, the run-length, Burrows-Wheeler, move-to-front
// and Huffman stages). Where libbzip2 1.0.8 stops on a malformed stream,
// and what it gives before, was found by running it (Python's bz2) on
// crafted streams, not from its source. NSIS's framing is as NSIS's own
// decoder reads it (Source/bzip2/decompress.c, zlib licence), checked on
// installers makensis builds. No code from bzip2, 7-Zip or NSIS, apart
// from one table of numbers: RNUMS below, from bzip2 (randtable.c), which
// de-randomises the blocks old versions of bzip2 wrote; its copyright
// notice and licence are in NOTICE beside it and in VENDORED.md.
//
//   Bzip2.decoder(bytes, opts)        a .bz2 file: one or more streams
//       ('BZh1' to 'BZh9', each followed by its blocks, an end marker and
//       the stream's CRC). Concatenated streams are followed as bzip2
//       itself follows them: the next stream starts at the byte after the
//       last one's CRC. Bytes there that are not a stream's magic end the
//       output (`trailing` counts them), as bzip2 calls them "trailing
//       garbage" and ignores them; the start of a magic cut short
//       ('B', 'BZ', 'BZh') is a stream cut short ('truncated').
//   Bzip2.single(bytes, opts)         one stream, as 7-Zip decodes a 7z
//       BZip2 coder: what follows its CRC is not read (another stream
//       included) and is counted in `trailing`.
//   Bzip2.blocks(bytes, { framing, level }, opts)   a stream that starts at
//       its first block, with no 'BZh' header:
//       framing 'nsis'   NSIS's bzip2: each block starts with the byte 0x31,
//                        the stream ends with the byte 0x17 (both read
//                        from the bit stream, not aligned), no block or
//                        stream CRC, no randomised bit; level 9 (NSIS
//                        builds its decoder with a fixed 900 KB block).
//       framing 'bzip2'  the blocks of a standard stream from its first
//                        block marker to the end marker and CRC.
//       `level` 1..9: the block size in 100 KB (default 9).
//   Bzip2.nsis(bytes, opts)           Bzip2.blocks(bytes, { framing: 'nsis' }).
//   Bzip2.isBzip2(bytes)              'BZh' + '1'..'9' and a block or end marker.
//
// Each returns a stream (contract in codec-budget.js), with `streams` and
// `blocks` (how many were started), `trailing` (bytes after the last
// stream that are not one) and `consumed` (the input up to the end of the
// last stream read: where a caller's next structure starts).
//
// What is checked: every marker, the block CRC and the stream CRC (as
// bzip2 computes them: CRC-32, most significant bit first), the table and
// selector counts (2..6 tables, at least one selector; past 18,002
// selectors the rest are read and ignored, as libbzip2 1.0.8 does), code
// lengths 1..20, run lengths (a run past 2^21 or the block size is
// corrupt), the block size the stream's header declares, the origin
// pointer against the block. The Huffman tables are decoded as canonical
// codes, as libbzip2 decodes them: an incomplete or oversubscribed table
// decodes what its codes reach, a bit pattern no code has is corrupt.
// A block of no bytes is corrupt (bzip2 never writes one, and libbzip2
// refuses it). A block that ends after four equal bytes, where their run
// length is due, gives the run libbzip2 gives (the next byte of the walk
// taken as the length) and is corrupt. A randomised block (a flag only
// bzip2 0.9.0 and older set; no encoder since writes it, libbzip2 and
// 7-Zip still decode it) is decoded: one byte of the walk in several
// hundred, at the spacings bzip2's table gives, has its lowest bit
// flipped before the run-length stage, as libbzip2 does.
//
// The bytes of a block are handed out as they are produced and its CRC is
// checked once the block is out, as libbzip2 does: a block whose CRC does
// not match has already given its bytes when the stream stops.
// Everything a block holds before it gives a byte (its Huffman data) is
// read first: a block cut short gives nothing.
//
// Bounds. Memory, per stream, whatever the input: the block's vector
// (4 bytes per byte of the block: 3.6 MB at level 9, grown from 64 KiB
// by doubling as a block needs it), the selectors (18 KB), six tables and
// their 10-bit lookups (31 KB) and an output buffer of at most 1 MiB:
// 4.8 MB held between reads once a level-9 block is in (measured). While the vector
// grows to its full size the old one (2 MiB) is live beside the new:
// 6.8 MB. A read adds the array it fills and the slices it joins into it
// (codec-budget.js): with reads of 1 MiB the most measured was 9.0 MB of
// heap and array buffers (no collection at the growth), so under 10 MiB
// per stream. Time: a block's symbols are bounded by its size (a symbol
// adds a byte, a run of k run symbols at least k, and a run past the
// block is corrupt) and by its selectors (50 symbols each); its code
// lengths are not (bzip2 sets no limit on the steps from one length to
// the next, and libbzip2 none), so they are bounded by the input. The
// clock is read per unit of work wherever a block is read: the input of
// its header and tables a byte a unit as it is read, its symbols four
// units each (the costliest, a 20-bit code read bit by bit that moves the
// 256th byte to the front, costs about what four output bytes do), its
// bytes and its output; plus a fixed cost for each block, stream header
// and end marker. A file of a million tiny blocks or empty streams, or a
// block whose code lengths never end, reaches the clock as one of a
// million output bytes does. Output is charged to the budget as it is produced:
// a block of 900 KB whose runs expand it to 46 MB costs its output, read
// by read, never more than a read's `max` at once.
// ════════════════════════════════════════════════════════════════════════════

const Bzip2 = (() => {
  const ERR = Codecs.ERR;
  const MAX_GROUPS = 6;
  const MAX_ALPHA = 258;
  const MAX_SELECTORS = 18002;
  const MAX_LEN = 20;
  const GROUP_SIZE = 50;
  const RUN_LIMIT = 2 * 1024 * 1024;
  const OUT_BUF = 1 << 20;
  const TT_START = 16384;
  // limit / base entries per table: code lengths 0..21.
  const LSTRIDE = 22;
  // Codes up to 10 bits are read through a table of 1,024 entries per
  // Huffman table (symbol << 5 | length; 0: longer, or no code), built for
  // a block with at least FAST_MIN_SEL selectors (1,000 symbols): a block
  // smaller than that reads bit by bit, so a tiny block costs its bits.
  const FAST_BITS = 10;
  const FAST_MASK = (1 << FAST_BITS) - 1;
  const FAST_MIN_SEL = 20;
  // The clock (codec-budget.js): a symbol is charged SYMBOL_WORK units, a
  // group of them as it starts; the code-length steps of a block's tables
  // charge the input they have read every LEN_STEPS steps (1 KiB).
  const SYMBOL_WORK = 4;
  const GROUP_WORK = GROUP_SIZE * SYMBOL_WORK;
  const LEN_STEPS = 4096;

  // De-randomising a block. From bzip2 1.0.8, randtable.c:
  //   Copyright (C) 1996-2019 Julian Seward <jseward@acm.org>
  //   Released under the terms of bzip2's licence, which NOTICE holds
  //   (a string, so the built files keep it: the build strips comments).
  //   The build checks it is in them, line by line against VENDORED.md
  //   ("Code from other projects in src/"; scripts/build/gates/notices.py).
  const NOTICE = [
    "RNUMS, the table below, is from bzip2 1.0.8 (randtable.c), under this licence:",
    "",
    "This program, \"bzip2\", the associated library \"libbzip2\", and all",
    "documentation, are copyright (C) 1996-2019 Julian R Seward.  All",
    "rights reserved.",
    "",
    "Redistribution and use in source and binary forms, with or without",
    "modification, are permitted provided that the following conditions",
    "are met:",
    "",
    "1. Redistributions of source code must retain the above copyright",
    "   notice, this list of conditions and the following disclaimer.",
    "",
    "2. The origin of this software must not be misrepresented; you must",
    "   not claim that you wrote the original software.  If you use this",
    "   software in a product, an acknowledgment in the product",
    "   documentation would be appreciated but is not required.",
    "",
    "3. Altered source versions must be plainly marked as such, and must",
    "   not be misrepresented as being the original software.",
    "",
    "4. The name of the author may not be used to endorse or promote",
    "   products derived from this software without specific prior written",
    "   permission.",
    "",
    "THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS",
    "OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED",
    "WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE",
    "ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY",
    "DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL",
    "DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE",
    "GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS",
    "INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,",
    "WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING",
    "NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS",
    "SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.",
  ].join('\n');
  // The spacings, in bytes of the walk, between the bytes whose lowest
  // bit is flipped; after the last, the first again.
  const RNUMS = Uint16Array.of(
    619, 720, 127, 481, 931, 816, 813, 233, 566, 247, 985, 724, 205, 454, 863, 491,
    741, 242, 949, 214, 733, 859, 335, 708, 621, 574, 73, 654, 730, 472, 419, 436,
    278, 496, 867, 210, 399, 680, 480, 51, 878, 465, 811, 169, 869, 675, 611, 697,
    867, 561, 862, 687, 507, 283, 482, 129, 807, 591, 733, 623, 150, 238, 59, 379,
    684, 877, 625, 169, 643, 105, 170, 607, 520, 932, 727, 476, 693, 425, 174, 647,
    73, 122, 335, 530, 442, 853, 695, 249, 445, 515, 909, 545, 703, 919, 874, 474,
    882, 500, 594, 612, 641, 801, 220, 162, 819, 984, 589, 513, 495, 799, 161, 604,
    958, 533, 221, 400, 386, 867, 600, 782, 382, 596, 414, 171, 516, 375, 682, 485,
    911, 276, 98, 553, 163, 354, 666, 933, 424, 341, 533, 870, 227, 730, 475, 186,
    263, 647, 537, 686, 600, 224, 469, 68, 770, 919, 190, 373, 294, 822, 808, 206,
    184, 943, 795, 384, 383, 461, 404, 758, 839, 887, 715, 67, 618, 276, 204, 918,
    873, 777, 604, 560, 951, 160, 578, 722, 79, 804, 96, 409, 713, 940, 652, 934,
    970, 447, 318, 353, 859, 672, 112, 785, 645, 863, 803, 350, 139, 93, 354, 99,
    820, 908, 609, 772, 154, 274, 580, 184, 79, 626, 630, 742, 653, 282, 762, 623,
    680, 81, 927, 626, 789, 125, 411, 521, 938, 300, 821, 78, 343, 175, 128, 250,
    170, 774, 972, 275, 999, 639, 495, 78, 352, 126, 857, 956, 358, 619, 580, 124,
    737, 594, 701, 612, 669, 112, 134, 694, 363, 992, 809, 743, 168, 974, 944, 375,
    748, 52, 600, 747, 642, 182, 862, 81, 344, 805, 988, 739, 511, 655, 814, 334,
    249, 515, 897, 955, 664, 981, 649, 113, 974, 459, 893, 228, 433, 837, 553, 268,
    926, 240, 102, 654, 459, 51, 686, 754, 806, 760, 493, 403, 415, 394, 687, 700,
    946, 670, 656, 610, 738, 392, 760, 799, 887, 653, 978, 321, 576, 617, 626, 502,
    894, 679, 243, 440, 680, 879, 194, 572, 640, 724, 926, 56, 204, 700, 707, 151,
    457, 449, 797, 195, 791, 558, 945, 679, 297, 59, 87, 824, 713, 663, 412, 693,
    342, 606, 134, 108, 571, 364, 631, 212, 174, 643, 304, 329, 343, 97, 430, 751,
    497, 314, 983, 374, 822, 928, 140, 206, 73, 263, 980, 736, 876, 478, 430, 305,
    170, 514, 364, 692, 829, 82, 855, 953, 676, 246, 369, 970, 294, 750, 807, 827,
    150, 790, 288, 923, 804, 378, 215, 828, 592, 281, 565, 555, 710, 82, 896, 831,
    547, 261, 524, 462, 293, 465, 502, 56, 661, 821, 976, 991, 658, 869, 905, 758,
    745, 193, 768, 550, 608, 933, 378, 286, 215, 979, 792, 961, 61, 688, 793, 644,
    986, 403, 106, 366, 905, 644, 372, 567, 466, 434, 645, 210, 389, 550, 919, 135,
    780, 773, 635, 389, 707, 100, 626, 958, 165, 504, 920, 176, 193, 713, 857, 265,
    203, 50, 668, 108, 645, 990, 626, 197, 510, 357, 358, 850, 858, 364, 936, 638
  );

  // bzip2's CRC-32: polynomial 0x04C11DB7, most significant bit first.
  const CRC = (() => {
    const t = new Int32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n << 24;
      for (let k = 0; k < 8; k++) c = (c & 0x80000000) ? ((c << 1) ^ 0x04C11DB7) : (c << 1);
      t[n] = c;
    }
    return t;
  })();

  function crcOf(bytes) {
    let c = -1;
    for (let i = 0; i < bytes.length; i++) c = (c << 8) ^ CRC[((c >>> 24) ^ bytes[i]) & 0xFF];
    return (~c) >>> 0;
  }

  function isMagic(b, p) {
    return p + 4 <= b.length && b[p] === 0x42 && b[p + 1] === 0x5A && b[p + 2] === 0x68 && b[p + 3] >= 0x31 && b[p + 3] <= 0x39;
  }

  function isBzip2(b) {
    if (!b || b.length < 10 || !isMagic(b, 0)) return false;
    let blk = true, fin = true;
    for (let i = 0; i < 6; i++) { blk = blk && b[4 + i] === BLOCK_MAGIC[i]; fin = fin && b[4 + i] === END_MAGIC[i]; }
    return blk || fin;
  }

  const BLOCK_MAGIC = [0x31, 0x41, 0x59, 0x26, 0x53, 0x59];   // the digits of pi
  const END_MAGIC = [0x17, 0x72, 0x45, 0x38, 0x50, 0x90];     // of the square root of pi

  const PH_HEADER = 0, PH_MARKER = 1, PH_OUTPUT = 2, PH_AFTER = 3;

  class Bzip2Stream extends Codecs.Stream {
    constructor(bytes, params, opts) {
      super(opts);
      const pr = params || {};
      this._in = bytes instanceof Uint8Array ? bytes : new Uint8Array(0);
      this._nsis = pr.framing === 'nsis';
      this._whole = !pr.framing;            // from a 'BZh' header, streams concatenated
      this._single = this._whole && !!pr.single;   // ... or one stream only
      this.level = Number.isInteger(pr.level) && pr.level >= 1 && pr.level <= 9 ? pr.level : 9;
      this.streams = 0;
      this.blocks = 0;
      this.trailing = 0;
      this.consumed = 0;
      // Bit reader: `_bb` holds `_bc` unread bits (low bits), `_p` the next
      // byte to load. Past the input, zero bytes are loaded and counted: a
      // symbol that used one is a stream cut short.
      this._p = 0; this._bb = 0; this._bc = 0;
      this._phase = this._whole ? PH_HEADER : PH_MARKER;
      this._combined = 0;
      if (!this._whole) this.streams = 1;
      // Block state.
      this._tt = null;
      this._sel = new Uint8Array(MAX_SELECTORS);
      this._lens = new Uint8Array(MAX_GROUPS * MAX_ALPHA);
      this._limit = new Int32Array(MAX_GROUPS * LSTRIDE);
      this._base = new Int32Array(MAX_GROUPS * LSTRIDE);
      this._perm = new Uint16Array(MAX_GROUPS * MAX_ALPHA);
      this._minLen = new Int32Array(MAX_GROUPS);
      this._fast = new Int32Array(MAX_GROUPS << FAST_BITS);
      this._fastBuilt = new Uint8Array(MAX_GROUPS);
      this._seq = new Uint8Array(256);
      this._mtf = new Uint8Array(256);
      this._count = new Int32Array(257);
      this._lcount = new Int32Array(LSTRIDE);
      this._lstart = new Int32Array(LSTRIDE);
      this._lfill = new Int32Array(LSTRIDE);
      this._out = null;
      // Output of the block in hand.
      this._storedCrc = 0;
      this._crc = -1;
      this._tPos = 0;
      this._left = 0;           // bytes of the block still to fetch
      this._prev = -1;          // the last byte fetched (not a run length)
      this._same = 0;           // how many equal bytes end at _prev (1..4)
      this._runLeft = 0;        // copies of _runCh still to give
      this._runCh = 0;
      this._badEnd = false;     // the block ended where a run length was due
      this._rand = false;       // the block in hand is randomised
      this._rToGo = 0;          // bytes of the walk to the next flipped one
      this._rPos = 0;           // the next entry of RNUMS
      this._inAt = 0;           // input charged to the clock up to here
    }

    // ── Bits ──────────────────────────────────────────────────────────────
    /** n (1..24) bits, or -1 when the input ends first. */
    _bits(n) {
      while (this._bc < n) {
        if (this._p >= this._in.length) return -1;
        this._bb = (this._bb << 8) | this._in[this._p++];
        this._bc += 8;
      }
      this._bc -= n;
      return (this._bb >>> this._bc) & ((1 << n) - 1);
    }

    _bytePos() { return this._p - (this._bc >> 3); }

    /** Drops the bits left in the current byte. */
    _align() { this._bc &= ~7; }

    /** Charges the input read since the last charge to the clock, a byte
     *  a unit; false, with the error set, when the clock stops the stream. */
    _inputWork() {
      const at = this._bytePos();
      if (at > this._inAt) { this._spent += at - this._inAt; this._inAt = at; }
      return this._poll();
    }

    _truncated(what) { return this._fail(ERR.TRUNCATED, `the bzip2 stream is cut short (in ${what})`); }
    _corrupt(why) { return this._fail(ERR.CORRUPT, `the bzip2 data is corrupt: ${why}`); }

    // ── The contract's step ───────────────────────────────────────────────
    _read(max) {
      // A spent budget stops the stream only where a byte is due. In the
      // output phase one always is: _emit reads the count after four equal
      // bytes with them, and the block's end is read below with its last
      // byte. Between blocks the stream may end first; _block checks the
      // budget where a block starts. What is read without a byte (markers,
      // CRCs, empty streams) is still work for the clock.
      const spent = !!this._budget && this._budget.remaining <= 0;
      const want = this._allow(max, !(spent && this._phase !== PH_OUTPUT));
      if (!want) return null;
      if (!this._out || this._out.length < Math.min(want, OUT_BUF)) this._out = new Uint8Array(Math.min(want, OUT_BUF));
      const out = this._out;
      const cap = Math.min(want, out.length);
      let got = 0;
      const give = () => (got > 0 ? out.slice(0, got) : null);
      for (;;) {
        if (got >= cap) return give();
        if (!this._poll()) return give();
        if (this._phase === PH_OUTPUT) {
          const n = this._emit(out, got, cap);
          if (n > 0) { got += n; this._took(n, true); }
          if (this._left === 0 && this._runLeft === 0) { if (!this._endBlock()) return give(); }
          continue;
        }
        if (this._phase === PH_HEADER) { if (!this._header()) return give(); continue; }
        if (this._phase === PH_MARKER) { if (!this._marker()) return give(); continue; }
        if (!this._after()) return give();
      }
    }

    /** 'BZh' and the block size, at a byte boundary. */
    _header() {
      if (!this._work(Codecs.WORK_UNIT)) return false;
      const b = this._in, p = this._bytePos();
      if (p + 4 > b.length) {
        const rest = b.length - p;
        if (rest <= 0 || (b[p] === 0x42 && (rest < 2 || b[p + 1] === 0x5A) && (rest < 3 || b[p + 2] === 0x68))) return this._truncated('its header');
        return this._fail(ERR.CORRUPT, 'not a bzip2 stream (no \'BZh\' header with a block size)');
      }
      if (!isMagic(b, p)) return this._fail(ERR.CORRUPT, 'not a bzip2 stream (no \'BZh\' header with a block size)');
      this.level = b[p + 3] - 0x30;
      this._p = p + 4; this._bb = 0; this._bc = 0;
      this._combined = 0;
      this.streams++;
      this._phase = PH_MARKER;
      return true;
    }

    /** A block marker (then the block), or the stream's end. */
    _marker() {
      if (!this._work(Codecs.WORK_UNIT)) return false;
      if (this._nsis) {
        const m = this._bits(8);
        if (m < 0) return this._truncated('a block marker');
        if (m === 0x17) { this.consumed = this._p - (this._bc >> 3); this._phase = PH_AFTER; return true; }
        if (m !== 0x31) return this._corrupt(`block marker 0x${m.toString(16)} is neither a block (0x31) nor the end (0x17)`);
        return this._block();
      }
      // Six bytes, each checked as it comes (as libbzip2 does): a wrong
      // byte is corrupt even when the rest of the marker is missing.
      let blk = true, fin = true;
      for (let i = 0; i < 6; i++) {
        const m = this._bits(8);
        if (m < 0) return this._truncated('a block marker');
        blk = blk && m === BLOCK_MAGIC[i];
        fin = fin && m === END_MAGIC[i];
        if (!blk && !fin) return this._corrupt('a block does not start with the block marker');
      }
      if (fin) {
        const c = this._bits(16), d = c < 0 ? -1 : this._bits(16);
        if (d < 0) return this._truncated('the stream CRC');
        const stored = ((c << 16) | d) >>> 0;
        if (stored !== (this._combined >>> 0)) return this._fail(ERR.CORRUPT, 'the bzip2 stream CRC does not match its blocks');
        this._align();
        this.consumed = this._bytePos();
        this._phase = PH_AFTER;
        return true;
      }
      const c = this._bits(16), d = c < 0 ? -1 : this._bits(16);
      if (d < 0) return this._truncated('a block header');
      this._storedCrc = ((c << 16) | d) >>> 0;
      const rnd = this._bits(1);
      if (rnd < 0) return this._truncated('a block header');
      this._rand = rnd === 1;
      return this._block();
    }

    /** After a stream: another stream, trailing bytes, or the end. */
    _after() {
      if (!this._whole) return this._end();
      const b = this._in, p = this.consumed;
      if (p >= b.length) return this._end();
      if (this._single) { this.trailing = b.length - p; return this._end(); }
      if (isMagic(b, p)) { this._p = p; this._bb = 0; this._bc = 0; this._phase = PH_HEADER; return true; }
      // The start of a magic, then the end of the input: a stream cut short.
      const rest = b.length - p;
      if (rest < 4 && b[p] === 0x42 && (rest < 2 || b[p + 1] === 0x5A) && (rest < 3 || b[p + 2] === 0x68)) return this._truncated('its header');
      this.trailing = rest;
      return this._end();
    }

    // ── A block: header, tables, symbols, then the vector to walk ─────────
    _block() {
      if (!this._allow(1, true)) return false;
      const nblockMax = this.level * 100000;
      const op = this._bits(24);
      if (op < 0) return this._truncated('a block header');
      const origPtr = op;
      // As libbzip2 checks it here, ten past the largest block this level
      // allows; against the block's own size once its symbols are read.
      if (origPtr > nblockMax + 10) return this._corrupt('the origin pointer is past the largest block the stream\'s level allows');
      // The map of bytes in use: 16 bits, then 16 for each set bit.
      const used16 = this._bits(16);
      if (used16 < 0) return this._truncated('a block header');
      const seq = this._seq;
      let nInUse = 0;
      for (let i = 0; i < 16; i++) {
        if (!(used16 & (0x8000 >>> i))) continue;
        const u = this._bits(16);
        if (u < 0) return this._truncated('a block header');
        for (let j = 0; j < 16; j++) if (u & (0x8000 >>> j)) seq[nInUse++] = i * 16 + j;
      }
      if (nInUse === 0) return this._corrupt('a block uses no byte values');
      const alpha = nInUse + 2;
      const nGroups = this._bits(3);
      if (nGroups < 0) return this._truncated('a block header');
      if (nGroups < 2 || nGroups > MAX_GROUPS) return this._corrupt(`a block has ${nGroups} Huffman tables (2 to 6 are allowed)`);
      let nSel = this._bits(15);
      if (nSel < 0) return this._truncated('a block header');
      if (nSel < 1) return this._corrupt('a block has no selectors');
      // Selectors, move-to-front coded in unary; past 18,002 read and dropped.
      const sel = this._sel;
      let m0 = 0, m1 = 1, m2 = 2, m3 = 3, m4 = 4, m5 = 5;
      for (let i = 0; i < nSel; i++) {
        let j = 0;
        for (;;) {
          const bit = this._bits(1);
          if (bit < 0) return this._truncated('the selectors');
          if (bit === 0) break;
          if (++j >= nGroups) return this._corrupt('a selector names a table the block does not have');
        }
        let v;
        switch (j) {
          case 0: v = m0; break;
          case 1: v = m1; m1 = m0; break;
          case 2: v = m2; m2 = m1; m1 = m0; break;
          case 3: v = m3; m3 = m2; m2 = m1; m1 = m0; break;
          case 4: v = m4; m4 = m3; m3 = m2; m2 = m1; m1 = m0; break;
          default: v = m5; m5 = m4; m4 = m3; m3 = m2; m2 = m1; m1 = m0; break;
        }
        m0 = v;
        if (i < MAX_SELECTORS) sel[i] = v;
      }
      if (nSel > MAX_SELECTORS) nSel = MAX_SELECTORS;
      // Code lengths: a 5-bit start, then a delta per symbol. A length may
      // take any number of steps (+1 -1 +1 …): the input they read is
      // charged to the clock as it goes.
      const lens = this._lens;
      let steps = 0;
      for (let t = 0; t < nGroups; t++) {
        let cur = this._bits(5);
        if (cur < 0) return this._truncated('the Huffman tables');
        const o = t * MAX_ALPHA;
        for (let i = 0; i < alpha; i++) {
          for (;;) {
            if (cur < 1 || cur > MAX_LEN) return this._corrupt(`a Huffman code length is ${cur} (1 to 20 are allowed)`);
            const bit = this._bits(1);
            if (bit < 0) return this._truncated('the Huffman tables');
            if (bit === 0) break;
            const dir = this._bits(1);
            if (dir < 0) return this._truncated('the Huffman tables');
            cur += dir === 0 ? 1 : -1;
            if (++steps === LEN_STEPS) { steps = 0; if (!this._inputWork()) return false; }
          }
          lens[o + i] = cur;
        }
        this._tables(t, alpha);
      }
      if (!this._inputWork()) return false;
      const r = this._symbols(nInUse, nSel, nblockMax);
      if (r < 0) return false;
      const nblock = r;
      if (nblock === 0) return this._corrupt('a block holds no bytes');
      if (origPtr >= nblock) return this._corrupt('the origin pointer is past the end of the block');
      // Symbols decoded (charged as they were): the block's bytes and the
      // input its symbols read are work too.
      this._spent += nblock;
      if (!this._inputWork()) return false;
      this._invert(nblock, origPtr);
      this.blocks++;
      this._phase = PH_OUTPUT;
      return true;
    }

    /** Canonical decoding tables for table t: limit[len] (the last code of
     *  each length, as a number of that many bits), base[len] (what to
     *  subtract from a code to index perm), perm (symbols in code order). */
    _tables(t, alpha) {
      const lens = this._lens, o = t * MAX_ALPHA, lo = t * LSTRIDE;
      const cnt = this._lcount;
      cnt.fill(0);
      let minLen = 32, maxLen = 0;
      for (let i = 0; i < alpha; i++) {
        const l = lens[o + i];
        cnt[l]++;
        if (l < minLen) minLen = l;
        if (l > maxLen) maxLen = l;
      }
      // perm: symbols sorted by (length, symbol); start[len] where each length begins.
      const limit = this._limit, base = this._base, perm = this._perm;
      let at = 0;
      const start = this._lstart, fill = this._lfill;
      for (let l = 1; l <= MAX_LEN; l++) { start[l] = at; fill[l] = at; at += cnt[l]; }
      for (let i = 0; i < alpha; i++) perm[o + fill[lens[o + i]]++] = i;
      // Codes of one length are consecutive, starting at twice one past
      // the last code of the length before. With an oversubscribed table
      // a length's codes can run past what that many bits hold: the
      // shorter codes then take every pattern, as in libbzip2.
      let code = 0;
      for (let l = 1; l <= MAX_LEN + 1; l++) { limit[lo + l] = -1; base[lo + l] = 0; }
      for (let l = minLen; l <= maxLen; l++) {
        // The first code of this length is `code`; its symbols start at start[l].
        base[lo + l] = code - start[l];
        code += cnt[l];
        limit[lo + l] = code - 1;
        code *= 2;
      }
      // Lengths past the longest: no code ends there (limit -1 < any code).
      this._minLen[t] = minLen;
      this._fastBuilt[t] = 0;
    }

    /** The 10-bit table of table g: each pattern whose first code (the
     *  shortest length at which it is at most that length's limit, as the
     *  bit-by-bit reading finds it) is 10 bits or less. */
    _buildFast(g) {
      const f = this._fast, fo = g << FAST_BITS, lo = g * LSTRIDE, po = g * MAX_ALPHA;
      const limit = this._limit, base = this._base, perm = this._perm;
      f.fill(0, fo, fo + (1 << FAST_BITS));
      for (let l = this._minLen[g]; l <= FAST_BITS; l++) {
        const lim = limit[lo + l];
        if (lim < 0) continue;
        // Patterns below `first` stopped at a shorter length.
        const first = 2 * (limit[lo + l - 1] + 1);
        const hi = Math.min(lim, (1 << l) - 1);
        const span = 1 << (FAST_BITS - l);
        for (let c = first; c <= hi; c++) {
          const at = fo + c * span;
          f.fill((perm[po + c - base[lo + l]] << 5) | l, at, at + span);
        }
      }
      this._fastBuilt[g] = 1;
    }

    /** The block's symbols into the vector. Returns the block size, or -1
     *  after a stop. */
    _symbols(nInUse, nSel, nblockMax) {
      const inp = this._in, end = inp.length;
      const sel = this._sel, limit = this._limit, base = this._base, perm = this._perm, minLens = this._minLen;
      const seq = this._seq, mtf = this._mtf, cnt = this._count;
      const fast = this._fast, useFast = nSel >= FAST_MIN_SEL;
      let fo = 0;
      for (let i = 0; i < 256; i++) mtf[i] = i;
      cnt.fill(0, 0, 256);
      let tt = this._tt;
      if (!tt) tt = this._tt = new Uint32Array(Math.min(TT_START, nblockMax));
      const EOB = nInUse + 1;
      let bb = this._bb, bc = this._bc, p = this._p;
      let nblock = 0, groupNo = -1, groupPos = 0;
      let lo = 0, po = 0, minLen = 0;
      let es = 0, N = 0;          // a run of RUNA / RUNB in progress: its sum and weight
      let bad = '';
      for (;;) {
        if (groupPos === 0) {
          if (++groupNo >= nSel) { bad = 'the block has more symbols than its selectors cover'; break; }
          groupPos = GROUP_SIZE;
          this._spent += GROUP_WORK;
          if (this._spent >= this._nextCheck && !this._poll()) return -1;
          const g = sel[groupNo];
          lo = g * LSTRIDE; po = g * MAX_ALPHA; minLen = minLens[g];
          if (useFast) { if (!this._fastBuilt[g]) this._buildFast(g); fo = g << FAST_BITS; }
        }
        groupPos--;
        while (bc <= 24) { bb = (bb << 8) | (p < end ? inp[p] : 0); p++; bc += 8; }
        let sym;
        const e = useFast ? fast[fo + ((bb >>> (bc - FAST_BITS)) & FAST_MASK)] : 0;
        if (e !== 0) {
          bc -= e & 31;
          sym = e >>> 5;
        } else {
          let zn = minLen;
          let zv = (bb >>> (bc - zn)) & ((1 << zn) - 1);
          while (zv > limit[lo + zn]) {
            if (++zn > MAX_LEN) { bad = 'a Huffman code is not in its table'; break; }
            zv = (bb >>> (bc - zn)) & ((1 << zn) - 1);
          }
          if (bad) break;
          bc -= zn;
          sym = perm[po + zv - base[lo + zn]];
        }
        if (p > end && (p - end) * 8 > bc) { this._bb = bb; this._bc = bc; this._p = p; return this._truncSym(); }
        if (sym <= 1) {
          // RUNA (1 × weight) or RUNB (2 × weight): a run of the front byte.
          if (N === 0) { N = 1; es = 0; }
          if (N >= RUN_LIMIT) { bad = 'a run length overflows'; break; }
          es += (sym + 1) * N;
          N *= 2;
          continue;
        }
        if (N !== 0) {
          // The run ends: es copies of the byte at the front.
          const uc = seq[mtf[0]];
          if (es > nblockMax - nblock) { bad = 'a run goes past the block size'; break; }
          if (nblock + es > tt.length) tt = this._grow(nblock + es, nblockMax);
          tt.fill(uc, nblock, nblock + es);
          cnt[uc] += es;
          nblock += es;
          N = 0;
        }
        if (sym === EOB) break;
        if (nblock >= nblockMax) { bad = 'the block is larger than the stream\'s block size'; break; }
        // Move to front: symbol s is position s - 1 of the list.
        const j = sym - 1;
        const v = mtf[j];
        if (j < 16) { for (let k = j; k > 0; k--) mtf[k] = mtf[k - 1]; } else mtf.copyWithin(1, 0, j);
        mtf[0] = v;
        const uc = seq[v];
        if (nblock >= tt.length) tt = this._grow(nblock + 1, nblockMax);
        tt[nblock++] = uc;
        cnt[uc]++;
      }
      this._bb = bb; this._bc = bc; this._p = p;
      if (bad) {
        if (p > end && (p - end) * 8 > bc) return this._truncSym();
        this._corrupt(bad);
        return -1;
      }
      this._unload();
      return nblock;
    }

    /** Gives back the zero bytes loaded past the input (unread bits). */
    _unload() {
      const end = this._in.length;
      if (this._p <= end) return;
      const fake = (this._p - end) * 8;
      this._bb = this._bb >>> fake;
      this._bc -= fake;
      this._p = end;
    }

    _truncSym() { this._truncated('a block\'s data'); return -1; }

    _grow(need, nblockMax) {
      let n = this._tt.length;
      while (n < need) n *= 2;
      const w = new Uint32Array(Math.min(nblockMax, n));
      w.set(this._tt);
      this._tt = w;
      return w;
    }

    /** The inverse Burrows-Wheeler transform: each entry's high bits get
     *  the position that follows it. */
    _invert(nblock, origPtr) {
      const tt = this._tt, cnt = this._count;
      let sum = 0;
      for (let i = 0; i < 256; i++) { const c = cnt[i]; cnt[i] = sum; sum += c; }
      for (let i = 0; i < nblock; i++) {
        const uc = tt[i] & 0xFF;
        tt[cnt[uc]++] |= i << 8;
      }
      this._tPos = tt[origPtr] >>> 8;
      this._left = nblock;
      this._prev = -1; this._same = 0;
      this._runLeft = 0; this._badEnd = false;
      this._rToGo = 0; this._rPos = 0;
      this._crc = -1;
    }

    /** In a randomised block, what the next byte of the walk is XORed
     *  with: 1 at the spacings RNUMS gives, counted from the block's first
     *  byte, else 0. */
    _randBit() {
      if (this._rToGo === 0) { this._rToGo = RNUMS[this._rPos]; this._rPos = (this._rPos + 1) & 511; }
      return --this._rToGo === 1 ? 1 : 0;
    }

    /** Gives the block's bytes into out[pos, cap): the vector walked, its
     *  runs (four equal bytes, then a count of more) expanded. A count due
     *  after four equal bytes is read even when out is full: it gives no
     *  byte itself, so a block whose last run is four bytes (count 0) ends
     *  with them, and a spent budget is not charged for what is no byte. */
    _emit(out, pos, cap) {
      const tt = this._tt;
      let p = pos;
      let crc = this._crc, tPos = this._tPos, left = this._left;
      let prev = this._prev, same = this._same, runLeft = this._runLeft;
      const rand = this._rand;
      while (p < cap || (same === 4 && runLeft === 0)) {
        if (runLeft > 0) {
          const n = Math.min(runLeft, cap - p), ch = this._runCh;
          out.fill(ch, p, p + n);
          for (let k = 0; k < n; k++) crc = (crc << 8) ^ CRC[((crc >>> 24) ^ ch) & 0xFF];
          p += n; runLeft -= n;
          continue;
        }
        if (left === 0) {
          if (same === 4 && !this._badEnd) {
            // Four equal bytes end the block where their count is due:
            // libbzip2 takes the next byte of the walk as the count, gives
            // the run and calls the block corrupt. The same here.
            // NSIS framing: NSIS's own decoder makes no such check (it
            // gives the run and goes on), and 7-Zip extracts some NSIS
            // installers whose block ends so; which of them to follow
            // there is for the NSIS reader to settle when it uses this.
            const x = tt[tPos];
            runLeft = (x & 0xFF) ^ (rand ? this._randBit() : 0);
            this._runCh = prev;
            same = 0;
            this._badEnd = true;
            continue;
          }
          break;
        }
        const x = tt[tPos];
        const b = rand ? (x & 0xFF) ^ this._randBit() : x & 0xFF;
        tPos = x >>> 8;
        left--;
        if (same === 4) {
          runLeft = b; this._runCh = prev;
          same = 0; prev = -1;
          continue;
        }
        if (b === prev) same++; else { prev = b; same = 1; }
        out[p++] = b;
        crc = (crc << 8) ^ CRC[((crc >>> 24) ^ b) & 0xFF];
      }
      this._crc = crc; this._tPos = tPos; this._left = left;
      this._prev = prev; this._same = same; this._runLeft = runLeft;
      return p - pos;
    }

    /** The block is out: its CRC, then the next marker. */
    _endBlock() {
      if (this._left !== 0 || this._runLeft !== 0) return true;
      if (this._badEnd) return this._corrupt('a block ends after four equal bytes, where their run length is due');
      if (this._same === 4) return true;    // _emit takes the run length next
      this._phase = PH_MARKER;
      if (this._nsis) return true;
      const crc = (~this._crc) >>> 0;
      if (crc !== this._storedCrc) return this._fail(ERR.CORRUPT, 'a bzip2 block\'s CRC does not match its data');
      this._combined = (((this._combined << 1) | (this._combined >>> 31)) ^ crc) >>> 0;
      return true;
    }
  }

  function decoder(bytes, opts) { return new Bzip2Stream(bytes, null, opts); }

  function single(bytes, opts) { return new Bzip2Stream(bytes, { single: true }, opts); }

  function blocks(bytes, params, opts) {
    const pr = params || {};
    const framing = pr.framing === 'bzip2' ? 'bzip2' : 'nsis';
    return new Bzip2Stream(bytes, { framing, level: pr.level }, opts);
  }

  function nsis(bytes, opts) { return blocks(bytes, { framing: 'nsis', level: 9 }, opts); }

  return Object.freeze({ decoder, single, blocks, nsis, isBzip2, crc: crcOf, NOTICE });
})();

if (typeof window !== 'undefined') window.Bzip2 = Bzip2;
