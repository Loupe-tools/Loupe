'use strict';
// ════════════════════════════════════════════════════════════════════════════
// yara-offsets.js — YARA match offsets (bytes of the scanned buffer) as
// offsets into the shown text (UTF-16 code units of `_rawText`).
//
// The scanned buffer and the text differ in four ways:
//   1. UTF-8: a character is 1 to 4 bytes and 1 or 2 code units.
//   2. The text is LF-normalised (`lfNormalize`): CR LF and a lone CR
//      are one LF.
//   3. A text decoded from the bytes (`TextDecoder`, not fatal) has no
//      leading byte-order mark, and each maximal invalid UTF-8 sequence
//      became one U+FFFD.
//   4. Some renderers scan the file's bytes with sections appended
//      (`=== RENDERED DOM TEXT ===`, …) that the text does not hold, or
//      bytes the text was not decoded from at all.
//
// `YaraOffsets.lookup(bytes, text, offsets)` walks the buffer and the text
// once, in step, as the WHATWG UTF-8 decoder reads the bytes, and stops at
// the first byte that does not give the next character of the text (4):
// offsets past that point have no place in the text. It only records the
// offsets it was asked for, so its memory is the number of offsets, and it
// stops walking once the last one is passed.
//
// An offset maps when it falls on a character boundary: before a CR LF
// pair and between its two bytes both give the LF's place. An offset
// inside a character, or past the point where the two diverge, has none.
//
// What the walk cannot tell from the bytes and the text alone, the code
// that built the buffer says (`opts`):
//   latin1  the text was read one character per byte (Latin-1), not as
//           UTF-8: the bytes C3 83 are two characters, not one, and a
//           leading EF BB BF is three characters, not a dropped mark.
//   end     the text was decoded from the first `end` bytes; what follows
//           is an appended section. A CR that is the last of those bytes
//           is a lone CR, even when the section starts with an LF (the two
//           are not a pair), and offsets past `end` have no place.
// ════════════════════════════════════════════════════════════════════════════

const YaraOffsets = Object.freeze({
  /**
   * @param {Uint8Array} bytes   the buffer YARA scanned
   * @param {string}     text    the shown text
   * @param {Iterable<number>} offsets  byte offsets to convert
   * @param {{ latin1?: boolean, end?: number }} [opts]  how the buffer
   *   holds the text (see above); without them, UTF-8 to the buffer's end
   * @returns {{ get(offset: number): (number|undefined), size: number }}
   */
  lookup(bytes, text, offsets, opts) {
    const latin1 = !!(opts && opts.latin1);
    const end = opts && Number.isInteger(opts.end) && opts.end >= 0 && opts.end < bytes.length
      ? opts.end : bytes.length;
    const want = [];
    for (const o of offsets) {
      if (Number.isInteger(o) && o >= 0 && o <= end) want.push(o);
    }
    want.sort((a, b) => a - b);
    let n = 0;
    for (let i = 0; i < want.length; i++) {
      if (i === 0 || want[i] !== want[n - 1]) want[n++] = want[i];
    }
    want.length = n;
    const at = new Float64Array(n).fill(-1);

    let k = 0;
    // Record `ci` for the wanted offset `bi`, if it is the next one.
    // Returns true once every wanted offset has been passed.
    const mark = (bi, ci) => {
      while (k < n && want[k] < bi) k++;
      if (k < n && want[k] === bi) { at[k] = ci; k++; }
      return k >= n;
    };

    // The walk reads no byte past the text's own: the CR LF step below
    // cannot take an appended section's first LF as the second half of a
    // pair.
    const len = end;
    const tlen = text.length;
    let bi = 0, ci = 0;
    // A byte-order mark the decoder dropped: the buffer starts with one
    // more U+FEFF than the text (a text encoded back keeps them all).
    // Read as Latin-1, a mark is three characters and is not dropped.
    let feff = 0;
    while (feff < tlen && text.charCodeAt(feff) === 0xFEFF) feff++;
    let boms = 0;
    while (!latin1 && boms <= feff && 3 * boms + 2 < len && bytes[3 * boms] === 0xEF
        && bytes[3 * boms + 1] === 0xBB && bytes[3 * boms + 2] === 0xBF) boms++;
    if (!latin1 && boms === feff + 1) {
      if (mark(0, 0)) return YaraOffsets._result(want, at);
      bi = 3;
    }
    while (n > 0 && bi < len && ci < tlen) {
      if (bi >= want[k] && mark(bi, ci)) break;
      // The common case first, in a tight loop: ASCII and valid two- and
      // three-byte characters, each ending at or before the next wanted
      // offset. Anything else (CR, four bytes, invalid, a difference)
      // takes the step below.
      const stop = want[k] < len ? want[k] : len;
      // Latin-1: one byte, one character.
      if (latin1) while (bi < stop && bytes[bi] === text.charCodeAt(ci)) { bi++; ci++; }
      while (!latin1 && bi < stop) {
        const b = bytes[bi];
        const c = text.charCodeAt(ci);
        if (b < 0x80) {
          if (b !== c) break;
          bi++; ci++;
        } else if (b >= 0xC2 && b <= 0xDF && bi + 1 < stop) {
          const b1 = bytes[bi + 1];
          if ((b1 & 0xC0) !== 0x80 || (((b & 0x1F) << 6) | (b1 & 0x3F)) !== c) break;
          bi += 2; ci++;
        } else if (b >= 0xE0 && b <= 0xEF && bi + 2 < stop) {
          const b1 = bytes[bi + 1], b2 = bytes[bi + 2];
          if ((b1 & 0xC0) !== 0x80 || (b2 & 0xC0) !== 0x80) break;
          const cp = ((b & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F);
          if (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF) || cp !== c) break;
          bi += 3; ci++;
        } else {
          break;
        }
      }
      if (bi >= stop || ci >= tlen) continue;
      const b = bytes[bi];
      const c = text.charCodeAt(ci);
      if (b < 0x80 || latin1) {
        if (b === c) { bi++; ci++; continue; }
        if (b === 0x0D && c === 0x0A) {
          // CR LF or a lone CR: one LF in the text.
          if (bi + 1 < len && bytes[bi + 1] === 0x0A) {
            if (mark(bi + 1, ci)) break;
            bi += 2;
          } else {
            bi++;
          }
          ci++;
          continue;
        }
        break;
      }
      // A sequence of two to four bytes, or an invalid one (U+FFFD).
      let need = 0, lo = 0x80, hi = 0xBF, cp = 0;
      if (b >= 0xC2 && b <= 0xDF) { need = 1; cp = b & 0x1F; }
      else if (b >= 0xE0 && b <= 0xEF) {
        need = 2; cp = b & 0x0F;
        if (b === 0xE0) lo = 0xA0; else if (b === 0xED) hi = 0x9F;
      } else if (b >= 0xF0 && b <= 0xF4) {
        need = 3; cp = b & 0x07;
        if (b === 0xF0) lo = 0x90; else if (b === 0xF4) hi = 0x8F;
      }
      let used = 1;
      let bad = need === 0;
      while (need > 0) {
        const nb = bi + used < len ? bytes[bi + used] : -1;
        if (nb < lo || nb > hi) { bad = true; break; }
        cp = (cp << 6) | (nb & 0x3F);
        used++; need--; lo = 0x80; hi = 0xBF;
      }
      if (bad) {
        // U+FFFD in the text; a lone surrogate there was encoded as
        // EF BF BD (TextEncoder), which is not `bad`.
        if (c !== 0xFFFD) break;
        bi += used; ci++;
      } else if (cp >= 0x10000) {
        const h = 0xD800 + ((cp - 0x10000) >> 10);
        const l = 0xDC00 + ((cp - 0x10000) & 0x3FF);
        if (c !== h || text.charCodeAt(ci + 1) !== l) break;
        bi += used; ci += 2;
      } else if (c === cp || (cp === 0xFFFD && YaraOffsets._loneSurrogate(text, ci))) {
        bi += used; ci++;
      } else {
        break;
      }
    }
    // Where the walk stopped is a boundary too: everything before it
    // matched (the end of the text, the end of the buffer, or the
    // first byte that does not give the next character).
    if (n > 0 && k < n) mark(bi, ci);
    return YaraOffsets._result(want, at);
  },

  _loneSurrogate(text, i) {
    const c = text.charCodeAt(i);
    if (c >= 0xD800 && c <= 0xDBFF) {
      const d = text.charCodeAt(i + 1);
      return !(d >= 0xDC00 && d <= 0xDFFF);
    }
    if (c >= 0xDC00 && c <= 0xDFFF) {
      const d = i > 0 ? text.charCodeAt(i - 1) : 0;
      return !(d >= 0xD800 && d <= 0xDBFF);
    }
    return false;
  },

  _result(want, at) {
    return {
      size: want.length,
      get(offset) {
        let lo = 0, hi = want.length - 1;
        while (lo <= hi) {
          const mid = (lo + hi) >> 1;
          const v = want[mid];
          if (v === offset) return at[mid] >= 0 ? at[mid] : undefined;
          if (v < offset) lo = mid + 1; else hi = mid - 1;
        }
        return undefined;
      },
    };
  },
});
