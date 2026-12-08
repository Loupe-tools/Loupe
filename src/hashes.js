// hashes.js — Shared binary-analysis hash primitives.
//
// Loupe uses a few non-cryptographic fingerprint hashes as classic
// malware-clustering pivots. They are emitted as `IOC.HASH` entries by the
// PE / ELF / Mach-O renderers so an analyst can paste one into VT /
// Malpedia / MalwareBazaar and pull the family membership out directly.
//
// All helpers here are PURE FUNCTIONS over already-parsed inputs. None of
// them read the file more than once — the three renderers already parse
// their imports / symbols / dylibs / Rich header, and we just re-use those
// lists.
//
//   md5(bytesOrStr)              → 32-char hex MD5 of a Uint8Array or string.
//   computeImportHashFromList(items)
//                                → imphash-style MD5 over a pre-joined,
//                                  already-normalised `dll.func` / `sym`
//                                  list. Input list order matters (callers
//                                  pick imphash-faithful vs. sorted).
//   computeRichHash(bytes, danSOff, richOff, xorKey)
//                                → canonical Rich-header MD5 fingerprint
//                                  matching YARA's `pe.rich_signature.hash`
//                                  (MD5 of the de-XORed bytes from "DanS"
//                                  up to — but not including — "Rich").
//   computeSymHash(importedSymbols, dylibs)
//                                → Anomali-style Mach-O symhash: MD5 of
//                                  the ASCII-lowercased, de-duplicated,
//                                  sorted, comma-joined imported symbol
//                                  list concatenated with the sorted dylib
//                                  basenames. Mach-O's Rich-header
//                                  equivalent; clusters the exact same
//                                  toolchain output across re-signings.
//
// These helpers deliberately live outside the renderer classes so ELF and
// Mach-O can reach them without duplicating the compact MD5 that already
// ships inside pe-renderer.js. The MD5 impl here is the canonical RFC 1321
// compact form used by the imphash code — see pe-renderer.js for the long-
// form comment.

// ── MD5 ──────────────────────────────────────────────────────────────────────
function _md5Bytes(data) {
  // `data` is Uint8Array. Produces 32-char lowercase hex (RFC 1321).
  // The 64 steps are written out with the message words in locals and no
  // helper calls; full blocks are read straight from `data` and only the
  // tail is copied for padding. Several times faster than a generic loop
  // on a large file, which matters because every loaded file is hashed.
  let a0 = 0x67452301, b0 = 0xEFCDAB89 | 0, c0 = 0x98BADCFE | 0, d0 = 0x10325476;
  const blocks = (src, from, to) => {
    for (let i = from; i < to; i += 64) {
      const x0 = src[i + 0] | (src[i + 1] << 8) | (src[i + 2] << 16) | (src[i + 3] << 24);
      const x1 = src[i + 4] | (src[i + 5] << 8) | (src[i + 6] << 16) | (src[i + 7] << 24);
      const x2 = src[i + 8] | (src[i + 9] << 8) | (src[i + 10] << 16) | (src[i + 11] << 24);
      const x3 = src[i + 12] | (src[i + 13] << 8) | (src[i + 14] << 16) | (src[i + 15] << 24);
      const x4 = src[i + 16] | (src[i + 17] << 8) | (src[i + 18] << 16) | (src[i + 19] << 24);
      const x5 = src[i + 20] | (src[i + 21] << 8) | (src[i + 22] << 16) | (src[i + 23] << 24);
      const x6 = src[i + 24] | (src[i + 25] << 8) | (src[i + 26] << 16) | (src[i + 27] << 24);
      const x7 = src[i + 28] | (src[i + 29] << 8) | (src[i + 30] << 16) | (src[i + 31] << 24);
      const x8 = src[i + 32] | (src[i + 33] << 8) | (src[i + 34] << 16) | (src[i + 35] << 24);
      const x9 = src[i + 36] | (src[i + 37] << 8) | (src[i + 38] << 16) | (src[i + 39] << 24);
      const x10 = src[i + 40] | (src[i + 41] << 8) | (src[i + 42] << 16) | (src[i + 43] << 24);
      const x11 = src[i + 44] | (src[i + 45] << 8) | (src[i + 46] << 16) | (src[i + 47] << 24);
      const x12 = src[i + 48] | (src[i + 49] << 8) | (src[i + 50] << 16) | (src[i + 51] << 24);
      const x13 = src[i + 52] | (src[i + 53] << 8) | (src[i + 54] << 16) | (src[i + 55] << 24);
      const x14 = src[i + 56] | (src[i + 57] << 8) | (src[i + 58] << 16) | (src[i + 59] << 24);
      const x15 = src[i + 60] | (src[i + 61] << 8) | (src[i + 62] << 16) | (src[i + 63] << 24);
      let a = a0, b = b0, c = c0, d = d0;
      a = (a + ((b & c) | (~b & d)) + x0 + -680876936) | 0; a = (((a << 7) | (a >>> 25)) + b) | 0;
      d = (d + ((a & b) | (~a & c)) + x1 + -389564586) | 0; d = (((d << 12) | (d >>> 20)) + a) | 0;
      c = (c + ((d & a) | (~d & b)) + x2 + 606105819) | 0; c = (((c << 17) | (c >>> 15)) + d) | 0;
      b = (b + ((c & d) | (~c & a)) + x3 + -1044525330) | 0; b = (((b << 22) | (b >>> 10)) + c) | 0;
      a = (a + ((b & c) | (~b & d)) + x4 + -176418897) | 0; a = (((a << 7) | (a >>> 25)) + b) | 0;
      d = (d + ((a & b) | (~a & c)) + x5 + 1200080426) | 0; d = (((d << 12) | (d >>> 20)) + a) | 0;
      c = (c + ((d & a) | (~d & b)) + x6 + -1473231341) | 0; c = (((c << 17) | (c >>> 15)) + d) | 0;
      b = (b + ((c & d) | (~c & a)) + x7 + -45705983) | 0; b = (((b << 22) | (b >>> 10)) + c) | 0;
      a = (a + ((b & c) | (~b & d)) + x8 + 1770035416) | 0; a = (((a << 7) | (a >>> 25)) + b) | 0;
      d = (d + ((a & b) | (~a & c)) + x9 + -1958414417) | 0; d = (((d << 12) | (d >>> 20)) + a) | 0;
      c = (c + ((d & a) | (~d & b)) + x10 + -42063) | 0; c = (((c << 17) | (c >>> 15)) + d) | 0;
      b = (b + ((c & d) | (~c & a)) + x11 + -1990404162) | 0; b = (((b << 22) | (b >>> 10)) + c) | 0;
      a = (a + ((b & c) | (~b & d)) + x12 + 1804603682) | 0; a = (((a << 7) | (a >>> 25)) + b) | 0;
      d = (d + ((a & b) | (~a & c)) + x13 + -40341101) | 0; d = (((d << 12) | (d >>> 20)) + a) | 0;
      c = (c + ((d & a) | (~d & b)) + x14 + -1502002290) | 0; c = (((c << 17) | (c >>> 15)) + d) | 0;
      b = (b + ((c & d) | (~c & a)) + x15 + 1236535329) | 0; b = (((b << 22) | (b >>> 10)) + c) | 0;
      a = (a + ((b & d) | (c & ~d)) + x1 + -165796510) | 0; a = (((a << 5) | (a >>> 27)) + b) | 0;
      d = (d + ((a & c) | (b & ~c)) + x6 + -1069501632) | 0; d = (((d << 9) | (d >>> 23)) + a) | 0;
      c = (c + ((d & b) | (a & ~b)) + x11 + 643717713) | 0; c = (((c << 14) | (c >>> 18)) + d) | 0;
      b = (b + ((c & a) | (d & ~a)) + x0 + -373897302) | 0; b = (((b << 20) | (b >>> 12)) + c) | 0;
      a = (a + ((b & d) | (c & ~d)) + x5 + -701558691) | 0; a = (((a << 5) | (a >>> 27)) + b) | 0;
      d = (d + ((a & c) | (b & ~c)) + x10 + 38016083) | 0; d = (((d << 9) | (d >>> 23)) + a) | 0;
      c = (c + ((d & b) | (a & ~b)) + x15 + -660478335) | 0; c = (((c << 14) | (c >>> 18)) + d) | 0;
      b = (b + ((c & a) | (d & ~a)) + x4 + -405537848) | 0; b = (((b << 20) | (b >>> 12)) + c) | 0;
      a = (a + ((b & d) | (c & ~d)) + x9 + 568446438) | 0; a = (((a << 5) | (a >>> 27)) + b) | 0;
      d = (d + ((a & c) | (b & ~c)) + x14 + -1019803690) | 0; d = (((d << 9) | (d >>> 23)) + a) | 0;
      c = (c + ((d & b) | (a & ~b)) + x3 + -187363961) | 0; c = (((c << 14) | (c >>> 18)) + d) | 0;
      b = (b + ((c & a) | (d & ~a)) + x8 + 1163531501) | 0; b = (((b << 20) | (b >>> 12)) + c) | 0;
      a = (a + ((b & d) | (c & ~d)) + x13 + -1444681467) | 0; a = (((a << 5) | (a >>> 27)) + b) | 0;
      d = (d + ((a & c) | (b & ~c)) + x2 + -51403784) | 0; d = (((d << 9) | (d >>> 23)) + a) | 0;
      c = (c + ((d & b) | (a & ~b)) + x7 + 1735328473) | 0; c = (((c << 14) | (c >>> 18)) + d) | 0;
      b = (b + ((c & a) | (d & ~a)) + x12 + -1926607734) | 0; b = (((b << 20) | (b >>> 12)) + c) | 0;
      a = (a + (b ^ c ^ d) + x5 + -378558) | 0; a = (((a << 4) | (a >>> 28)) + b) | 0;
      d = (d + (a ^ b ^ c) + x8 + -2022574463) | 0; d = (((d << 11) | (d >>> 21)) + a) | 0;
      c = (c + (d ^ a ^ b) + x11 + 1839030562) | 0; c = (((c << 16) | (c >>> 16)) + d) | 0;
      b = (b + (c ^ d ^ a) + x14 + -35309556) | 0; b = (((b << 23) | (b >>> 9)) + c) | 0;
      a = (a + (b ^ c ^ d) + x1 + -1530992060) | 0; a = (((a << 4) | (a >>> 28)) + b) | 0;
      d = (d + (a ^ b ^ c) + x4 + 1272893353) | 0; d = (((d << 11) | (d >>> 21)) + a) | 0;
      c = (c + (d ^ a ^ b) + x7 + -155497632) | 0; c = (((c << 16) | (c >>> 16)) + d) | 0;
      b = (b + (c ^ d ^ a) + x10 + -1094730640) | 0; b = (((b << 23) | (b >>> 9)) + c) | 0;
      a = (a + (b ^ c ^ d) + x13 + 681279174) | 0; a = (((a << 4) | (a >>> 28)) + b) | 0;
      d = (d + (a ^ b ^ c) + x0 + -358537222) | 0; d = (((d << 11) | (d >>> 21)) + a) | 0;
      c = (c + (d ^ a ^ b) + x3 + -722521979) | 0; c = (((c << 16) | (c >>> 16)) + d) | 0;
      b = (b + (c ^ d ^ a) + x6 + 76029189) | 0; b = (((b << 23) | (b >>> 9)) + c) | 0;
      a = (a + (b ^ c ^ d) + x9 + -640364487) | 0; a = (((a << 4) | (a >>> 28)) + b) | 0;
      d = (d + (a ^ b ^ c) + x12 + -421815835) | 0; d = (((d << 11) | (d >>> 21)) + a) | 0;
      c = (c + (d ^ a ^ b) + x15 + 530742520) | 0; c = (((c << 16) | (c >>> 16)) + d) | 0;
      b = (b + (c ^ d ^ a) + x2 + -995338651) | 0; b = (((b << 23) | (b >>> 9)) + c) | 0;
      a = (a + (c ^ (b | ~d)) + x0 + -198630844) | 0; a = (((a << 6) | (a >>> 26)) + b) | 0;
      d = (d + (b ^ (a | ~c)) + x7 + 1126891415) | 0; d = (((d << 10) | (d >>> 22)) + a) | 0;
      c = (c + (a ^ (d | ~b)) + x14 + -1416354905) | 0; c = (((c << 15) | (c >>> 17)) + d) | 0;
      b = (b + (d ^ (c | ~a)) + x5 + -57434055) | 0; b = (((b << 21) | (b >>> 11)) + c) | 0;
      a = (a + (c ^ (b | ~d)) + x12 + 1700485571) | 0; a = (((a << 6) | (a >>> 26)) + b) | 0;
      d = (d + (b ^ (a | ~c)) + x3 + -1894986606) | 0; d = (((d << 10) | (d >>> 22)) + a) | 0;
      c = (c + (a ^ (d | ~b)) + x10 + -1051523) | 0; c = (((c << 15) | (c >>> 17)) + d) | 0;
      b = (b + (d ^ (c | ~a)) + x1 + -2054922799) | 0; b = (((b << 21) | (b >>> 11)) + c) | 0;
      a = (a + (c ^ (b | ~d)) + x8 + 1873313359) | 0; a = (((a << 6) | (a >>> 26)) + b) | 0;
      d = (d + (b ^ (a | ~c)) + x15 + -30611744) | 0; d = (((d << 10) | (d >>> 22)) + a) | 0;
      c = (c + (a ^ (d | ~b)) + x6 + -1560198380) | 0; c = (((c << 15) | (c >>> 17)) + d) | 0;
      b = (b + (d ^ (c | ~a)) + x13 + 1309151649) | 0; b = (((b << 21) | (b >>> 11)) + c) | 0;
      a = (a + (c ^ (b | ~d)) + x4 + -145523070) | 0; a = (((a << 6) | (a >>> 26)) + b) | 0;
      d = (d + (b ^ (a | ~c)) + x11 + -1120210379) | 0; d = (((d << 10) | (d >>> 22)) + a) | 0;
      c = (c + (a ^ (d | ~b)) + x2 + 718787259) | 0; c = (((c << 15) | (c >>> 17)) + d) | 0;
      b = (b + (d ^ (c | ~a)) + x9 + -343485551) | 0; b = (((b << 21) | (b >>> 11)) + c) | 0;
      a0 = (a0 + a) | 0; b0 = (b0 + b) | 0; c0 = (c0 + c) | 0; d0 = (d0 + d) | 0;
    }
  };

  const n = data.length;
  const full = n - (n % 64);
  blocks(data, 0, full);
  const tail = new Uint8Array(((n - full + 72) >>> 6) << 6);
  tail.set(data.subarray(full));
  tail[n - full] = 0x80;
  // Message length in bits, 64-bit little-endian.
  const lo = (n * 8) >>> 0, hi = Math.floor(n / 0x20000000) >>> 0;
  const L = tail.length - 8;
  for (let k = 0; k < 4; k++) { tail[L + k] = (lo >>> (k * 8)) & 0xFF; tail[L + 4 + k] = (hi >>> (k * 8)) & 0xFF; }
  blocks(tail, 0, tail.length);

  const hex = v => { let s = ''; for (let i = 0; i < 4; i++) s += ((v >>> (i * 8)) & 0xFF).toString(16).padStart(2, '0'); return s; };
  return hex(a0) + hex(b0) + hex(c0) + hex(d0);
}

// ── SHA-1 / SHA-256 in place ─────────────────────────────────────────────────
// For a buffer too large to copy: `crypto.subtle.digest` copies its input
// (Node copies it for each digest), so a large file hashed with it is held
// twice or more. These read full blocks straight from `data` and copy only
// the padded tail, as `_md5Bytes` does (~180 MB/s for SHA-256 in V8).
function _shaTail(data, full) {
  const n = data.length, rest = n - full;
  const tail = new Uint8Array(rest < 56 ? 64 : 128);
  tail.set(data.subarray(full));
  tail[rest] = 0x80;
  // Message length in bits, 64-bit big-endian.
  const hi = Math.floor(n / 0x20000000) >>> 0, lo = (n * 8) >>> 0;
  const L = tail.length;
  tail[L - 8] = hi >>> 24; tail[L - 7] = (hi >>> 16) & 0xFF; tail[L - 6] = (hi >>> 8) & 0xFF; tail[L - 5] = hi & 0xFF;
  tail[L - 4] = lo >>> 24; tail[L - 3] = (lo >>> 16) & 0xFF; tail[L - 2] = (lo >>> 8) & 0xFF; tail[L - 1] = lo & 0xFF;
  return tail;
}
const _hexWords = (H) => { let s = ''; for (let i = 0; i < H.length; i++) s += (H[i] >>> 0).toString(16).padStart(8, '0'); return s; };
const _K256 = new Int32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
function _sha256Bytes(data) {
  const H = new Int32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const W = new Int32Array(64);
  const blocks = (src, from, to) => {
    for (let p = from; p < to; p += 64) {
      for (let i = 0; i < 16; i++) { const q = p + 4 * i; W[i] = (src[q] << 24) | (src[q + 1] << 16) | (src[q + 2] << 8) | src[q + 3]; }
      for (let i = 16; i < 64; i++) {
        const w15 = W[i - 15], w2 = W[i - 2];
        const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
        const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
      }
      let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (let i = 0; i < 64; i++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const t1 = (h + S1 + ((e & f) ^ (~e & g)) + _K256[i] + W[i]) | 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
      H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
    }
  };
  const full = data.length - (data.length % 64);
  blocks(data, 0, full);
  const tail = _shaTail(data, full);
  blocks(tail, 0, tail.length);
  return _hexWords(H);
}
function _sha1Bytes(data) {
  const H = new Int32Array([0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]);
  const W = new Int32Array(80);
  const blocks = (src, from, to) => {
    for (let p = from; p < to; p += 64) {
      for (let i = 0; i < 16; i++) { const q = p + 4 * i; W[i] = (src[q] << 24) | (src[q + 1] << 16) | (src[q + 2] << 8) | src[q + 3]; }
      for (let i = 16; i < 80; i++) { const x = W[i - 3] ^ W[i - 8] ^ W[i - 14] ^ W[i - 16]; W[i] = (x << 1) | (x >>> 31); }
      let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4];
      for (let i = 0; i < 80; i++) {
        const f = i < 20 ? ((b & c) | (~b & d)) + 0x5A827999 : i < 40 ? (b ^ c ^ d) + 0x6ED9EBA1 : i < 60 ? ((b & c) | (b & d) | (c & d)) - 0x70E44324 : (b ^ c ^ d) - 0x359D3E2A;
        const t = (((a << 5) | (a >>> 27)) + f + e + W[i]) | 0;
        e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = t;
      }
      H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0; H[4] = (H[4] + e) | 0;
    }
  };
  const full = data.length - (data.length % 64);
  blocks(data, 0, full);
  const tail = _shaTail(data, full);
  blocks(tail, 0, tail.length);
  return _hexWords(H);
}

/** MD5 of a Uint8Array or ASCII-safe string. */
function md5(input) {
  if (input == null) return null;
  if (typeof input === 'string') {
    const b = new Uint8Array(input.length);
    for (let i = 0; i < input.length; i++) b[i] = input.charCodeAt(i) & 0xFF;
    return _md5Bytes(b);
  }
  if (input instanceof Uint8Array) return _md5Bytes(input);
  if (input && typeof input.length === 'number') return _md5Bytes(Uint8Array.from(input));
  return null;
}

// ── imphash-style hashes ─────────────────────────────────────────────────────
/**
 * Compute an MD5 of a list of already-normalised tokens joined by `,`.
 * Used by:
 *   • PE imphash (caller passes ['kernel32.createprocessa', …]; order matters)
 *   • ELF "Import Hash (MD5)" (caller passes sorted dedup'd dynsym names)
 *   • Mach-O "Import Hash (MD5)" (caller passes sorted dedup'd ext symbols)
 *
 * Returns `null` for an empty list so renderers can cheaply skip the metadata
 * row when there is nothing to hash.
 */
function computeImportHashFromList(items) {
  if (!Array.isArray(items) || items.length === 0) return null;
  return md5(items.join(','));
}

/**
 * Normalise a raw import entry into the imphash-faithful `dll.func` /
 * `dll.ord123` form. Works for PE `_parseImports()` output.
 */
function normalizePeImportToken(dllName, fn) {
  const dll = String(dllName || '').toLowerCase().replace(/\.(dll|ocx|sys)$/i, '');
  if (fn && fn.ordinal !== undefined && String(fn.name || '').startsWith('Ordinal #')) {
    return dll + '.ord' + fn.ordinal;
  }
  return dll + '.' + String((fn && fn.name) || '').toLowerCase();
}

/**
 * Canonical Rich-header fingerprint matching YARA's `pe.rich_signature.hash`.
 * The Rich header is an array of `(compId, buildId, count)` tuples XOR-masked
 * against a file-specific key. The hash is MD5 over the DE-XORED byte range
 * from "DanS" up to — but not including — the "Rich" marker itself.
 *
 * Accepts the three values the caller already knows from its own parse:
 *   bytes    — full file bytes
 *   danSOff  — offset of the "DanS" DWORD in the file
 *   richOff  — offset of the "Rich" DWORD in the file
 *   xorKey   — the 32-bit XOR mask (DWORD that follows "Rich")
 */
function computeRichHash(bytes, danSOff, richOff, xorKey) {
  if (!bytes || danSOff < 0 || richOff <= danSOff) return null;
  const len = richOff - danSOff;
  if (len < 16 || danSOff + len > bytes.length) return null;
  const k0 = xorKey & 0xFF;
  const k1 = (xorKey >>> 8) & 0xFF;
  const k2 = (xorKey >>> 16) & 0xFF;
  const k3 = (xorKey >>> 24) & 0xFF;
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    const mask = (i & 3) === 0 ? k0 : (i & 3) === 1 ? k1 : (i & 3) === 2 ? k2 : k3;
    out[i] = bytes[danSOff + i] ^ mask;
  }
  return _md5Bytes(out);
}

/**
 * Anomali's Mach-O symhash: MD5 of the ASCII-lowercased, de-duplicated,
 * sorted, comma-joined list of imported external-symbol names, concatenated
 * with the sorted list of dylib basenames. Clusters Mach-O samples that
 * share the same import shape independently of code-signing / re-signing.
 *
 * See: https://github.com/anomalyinnovations/Mach-O-symhash
 */
function computeSymHash(importedSymbols, dylibs) {
  const syms = (Array.isArray(importedSymbols) ? importedSymbols : [])
    .map(s => String(s || '').replace(/^_/, '').toLowerCase())
    .filter(Boolean);
  const dls = (Array.isArray(dylibs) ? dylibs : [])
    .map(d => {
      const s = String(d || '');
      const slash = s.lastIndexOf('/');
      return (slash >= 0 ? s.slice(slash + 1) : s).toLowerCase();
    })
    .filter(Boolean);
  const uniqSort = arr => [...new Set(arr)].sort();
  const a = uniqSort(syms).join(',');
  const b = uniqSort(dls).join(',');
  if (!a && !b) return null;
  return md5(a + '|' + b);
}

// ── Whole-file digests ───────────────────────────────────────────────────────
// MD5 / SHA-1 / SHA-256 of a whole ArrayBuffer, computed once and shared
// by the sidebar file hashes (`App._hashFile`) and the binary summary card.
// Cached per ArrayBuffer (weakly) when `u8` covers all of it.
//
// Buffers of HASH_WORKER_MIN_BYTES or more are hashed in the hash worker
// (`WorkerManager.runHash`): Chromium's `crypto.subtle.digest` runs on the
// calling thread and MD5 is JS, so a 96 MB binary used to cost ~1.4 s of
// main-thread time. Worker jobs are queued (the channel runs one at a
// time); any worker failure other than supersession falls back to the
// main thread. `rangeSha256` does the same for one sub-range (the PE
// overlay hash).
const HASH_WORKER_MIN_BYTES = 4 * 1024 * 1024;
const _fileDigestCache = new WeakMap();
let _hashQueue = Promise.resolve();

function _hashHex(b) {
  const v = new Uint8Array(b);
  let s = '';
  for (let i = 0; i < v.length; i++) s += v[i].toString(16).padStart(2, '0');
  return s;
}

// Run `job(u8copy)` in the hash worker after earlier jobs; null when the
// worker can't be used (caller hashes on the main thread).
function _hashInWorker(u8, opts) {
  const wm = (typeof window !== 'undefined') ? window.WorkerManager : null;
  if (u8.byteLength < HASH_WORKER_MIN_BYTES || !wm || typeof wm.runHash !== 'function'
      || !(wm.workersAvailable && wm.workersAvailable())) return null;
  // A worker on this same thread (the Node build) would only add a copy:
  // a large file is hashed in place instead (`_fileDigestsMain`).
  if (u8.byteLength >= HASH_IN_PLACE_MIN_BYTES && typeof globalThis.Worker === 'function' && typeof globalThis.Worker.sharesThread === 'function' && globalThis.Worker.sharesThread('hash')) return null;
  const run = () => {
    const copy = u8.slice().buffer;
    return wm.runHash(copy, opts);
  };
  const p = _hashQueue.then(run, run);
  _hashQueue = p.then(() => {}, () => {});
  return p;
}

function _isSuperseded(err) {
  return !!(err && err.message === 'superseded');
}

// From this size a file is hashed in place (`_sha1Bytes`, `_sha256Bytes`):
// `crypto.subtle.digest` would copy it once per digest.
const HASH_IN_PLACE_MIN_BYTES = 64 * 1024 * 1024;

function _fileDigestsMain(u8) {
  if (u8.byteLength >= HASH_IN_PLACE_MIN_BYTES) {
    return new Promise(r => setTimeout(r, 0)).then(() => ({ md5: _md5Bytes(u8), sha1: _sha1Bytes(u8), sha256: _sha256Bytes(u8) }));
  }
  return Promise.all([
    crypto.subtle.digest('SHA-1', u8),
    crypto.subtle.digest('SHA-256', u8),
    // MD5 is synchronous JS; start it after the subtle digests are queued.
    new Promise(r => setTimeout(r, 0)).then(() => _md5Bytes(u8)),
  ]).then(([s1, s256, m]) => ({ md5: m, sha1: _hashHex(s1), sha256: _hashHex(s256) }));
}

function fileDigests(u8) {
  const whole = u8.byteOffset === 0 && u8.byteLength === u8.buffer.byteLength;
  if (whole) {
    const hit = _fileDigestCache.get(u8.buffer);
    if (hit) return hit;
  }
  const viaWorker = _hashInWorker(u8, { whole: true });
  const p = viaWorker
    ? viaWorker.then(
      r => ({ md5: r.md5, sha1: r.sha1, sha256: r.sha256 }),
      err => { if (_isSuperseded(err)) throw err; return _fileDigestsMain(u8); })
    : _fileDigestsMain(u8);
  if (whole) {
    _fileDigestCache.set(u8.buffer, p);
    p.catch(() => { if (_fileDigestCache.get(u8.buffer) === p) _fileDigestCache.delete(u8.buffer); });
  }
  return p;
}

// SHA-256 hex of `u8` (any view), in the worker when large.
function rangeSha256(u8) {
  const viaWorker = _hashInWorker(u8, { ranges: [[0, u8.byteLength]] });
  const main = () => crypto.subtle.digest('SHA-256', u8).then(_hashHex);
  if (!viaWorker) return main();
  return viaWorker.then(r => r.ranges[0], err => { if (_isSuperseded(err)) throw err; return main(); });
}
