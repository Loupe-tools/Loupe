'use strict';
// ════════════════════════════════════════════════════════════════════════════
// bytes.js — fast search in Uint8Arrays.
//
// `LoupeBytes.indexOf(hay, needle, from, to)` finds `needle` (Uint8Array,
// byte array, or a string of chars <= U+00FF) in `hay[from, to)`, -1 when
// absent. Needles of 8+ bytes use Boyer-Moore-Horspool (probe every ~n
// bytes); shorter ones jump between first-byte hits with the native
// `TypedArray.indexOf`, on a view that ends where the range does (the
// native search knows no end: on the whole array it would run to the end
// of the file on every call, whatever `to` says). Both are many times
// faster than a per-byte JS loop on a large binary.
//
// Pure, no dependencies; loads before every renderer.
// ════════════════════════════════════════════════════════════════════════════

const LoupeBytes = {
  toBytes(needle) {
    if (needle instanceof Uint8Array) return needle;
    if (typeof needle === 'string') {
      const out = new Uint8Array(needle.length);
      for (let i = 0; i < needle.length; i++) out[i] = needle.charCodeAt(i) & 0xFF;
      return out;
    }
    return Uint8Array.from(needle || []);
  },

  indexOf(hay, needle, from, to) {
    const nd = LoupeBytes.toBytes(needle);
    const n = nd.length;
    const end = Math.min(to == null ? hay.length : to, hay.length);
    let i = Math.max(0, from | 0);
    if (n === 0 || end - i < n) return -1;
    const last = end - n;
    if (n >= 8) {
      // Boyer-Moore-Horspool: test the needle's last byte and skip by the
      // shift table, so a long marker is probed every ~n bytes instead of
      // at every occurrence of its first byte. Below 8 bytes the native
      // first-byte jump is faster in Chromium (its cost doesn't depend on
      // the needle length).
      const m1 = n - 1;
      const tail = nd[m1];
      const skip = LoupeBytes._skipTable(nd);
      while (i <= last) {
        const c = hay[i + m1];
        if (c === tail) {
          let j = 0;
          while (j < m1 && hay[i + j] === nd[j]) j++;
          if (j === m1) return i;
        }
        i += skip[c];
      }
      return -1;
    }
    const first = nd[0];
    // The first byte is looked for in [i, last] only.
    const view = last + 1 < hay.length && typeof hay.subarray === 'function' ? hay.subarray(0, last + 1) : hay;
    while (i <= last) {
      i = view.indexOf(first, i);
      if (i < 0 || i > last) return -1;
      let j = 1;
      while (j < n && hay[i + j] === nd[j]) j++;
      if (j === n) return i;
      i++;
    }
    return -1;
  },

  _skipTable(nd) {
    const m1 = nd.length - 1;
    const skip = new Int32Array(256).fill(nd.length);
    for (let k = 0; k < m1; k++) skip[nd[k]] = m1 - k;
    return skip;
  },

  // First index of each needle (-1 when absent); `indexOfEach(hay, ns)[k]`
  // equals `indexOf(hay, ns[k])`.
  indexOfEach(hay, needles) {
    const out = new Int32Array(needles.length);
    for (let k = 0; k < needles.length; k++) out[k] = LoupeBytes.indexOf(hay, needles[k]);
    return out;
  },

  // Latin-1 string of `bytes` (one char per byte, no decoding). Built from
  // 4 KB `fromCharCode.apply` pieces: measured fastest in both Chromium
  // and Node (32 KB pieces are 2-8x slower on large buffers).
  toLatin1(bytes) {
    const CHUNK = 4096;
    if (bytes.length <= CHUNK) return String.fromCharCode.apply(null, bytes);
    const parts = [];
    for (let i = 0; i < bytes.length; i += CHUNK) {
      parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK)));
    }
    return parts.join('');
  },

  includes(hay, needle, from, to) {
    return LoupeBytes.indexOf(hay, needle, from, to) >= 0;
  },
};
