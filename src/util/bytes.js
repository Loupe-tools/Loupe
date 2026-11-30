'use strict';
// ════════════════════════════════════════════════════════════════════════════
// bytes.js — fast search in Uint8Arrays.
//
// `LoupeBytes.indexOf(hay, needle, from, to)` finds `needle` (Uint8Array,
// byte array, or a string of chars <= U+00FF) in `hay[from, to)`. It jumps
// between occurrences of the needle's first byte with the native
// `TypedArray.indexOf`, then compares the rest, which is many times faster
// than a per-byte JS loop on a large binary. Returns -1 when absent.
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
    const first = nd[0];
    const last = end - n;
    while (i <= last) {
      i = hay.indexOf(first, i);
      if (i < 0 || i > last) return -1;
      let j = 1;
      while (j < n && hay[i + j] === nd[j]) j++;
      if (j === n) return i;
      i++;
    }
    return -1;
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
