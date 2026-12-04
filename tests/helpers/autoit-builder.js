'use strict';
// ════════════════════════════════════════════════════════════════════════════
// autoit-builder.js — compiled AutoIt script data built byte by byte for the
// tests: well formed, or with whichever field a test wants to lie.
//
// Encryption is an XOR with a keystream, so the reader's own `decrypt`
// (AutoItScript.decrypt) encrypts; the examples, written by the
// independent scripts/misc/generate_autoit_examples.py and real programs,
// hold the reader to the format.
//
//   const B = require('autoit-builder.js')(AutoItScript)
//   B.literals(gen, bytes)        compressed data: every byte a literal
//   B.stream(gen, declared, fn)   compressed data whose bit stream `fn(put)`
//       writes (put(value, bits)); `declared` is the size it claims
//   B.bomb(gen, declared, steps)  one literal, then `steps` matches of
//       distance 1, each 255 bytes longer than the last code can say
//   B.fill(gen, prefix, n, o)     `prefix` as literals, then `n` bytes
//       copied from `o.dist` (default 1) back: a few kilobytes that unpack
//       to megabytes of the prefix's last `dist` bytes repeated
//       (`o.declared`: the size it claims; `o.tail`: literals after)
//   B.tokens(lines, count)        a tokenised script: lines of tokens
//       ({ kw | fn | mac | v | ufn | prop | s | dir: text }, { n: int },
//       { op: byte }, { raw: bytes }); `count` the line count it declares
//   B.entry(gen, o)               one entry: o = { name, path, data,
//       compressed, stored (the bytes as stored, default: literals(data)),
//       storedSize / size / crc (lies), keySum, times, fileKey, nameLen }
//   B.script(gen, entries, o)     the header, the entries, the trailer
//       (o = { sig, key, trailer: false, subtype })
//   B.stub(data, o)               a stand-in PE: stub strings, then data
//       (o = { strings, plain })
// ════════════════════════════════════════════════════════════════════════════

module.exports = function builder(A) {
  const concat = (parts) => {
    const n = parts.reduce((a, p) => a + p.length, 0);
    const out = new Uint8Array(n);
    let o = 0;
    for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  };
  const u32 = (v) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v >>> 0, true); return b; };
  const be32 = (v) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v >>> 0, false); return b; };
  const ascii = (s) => Uint8Array.from(s, c => c.charCodeAt(0) & 0xFF);
  const wide = (s) => { const b = new Uint8Array(s.length * 2); for (let i = 0; i < s.length; i++) { b[2 * i] = s.charCodeAt(i) & 0xFF; b[2 * i + 1] = s.charCodeAt(i) >> 8; } return b; };
  const crypt = (data, seed, gen) => A.decrypt(data, 0, data.length, seed >>> 0, gen === 'EA06' ? 'lame' : 'mt');

  function bits() {
    const out = [];
    let acc = 0, n = 0;
    const put = (v, k) => {
      for (let i = k - 1; i >= 0; i--) {
        acc = (acc << 1) | ((v >>> i) & 1);
        if (++n === 8) { out.push(acc); acc = 0; n = 0; }
      }
    };
    const done = () => { while (n) put(0, 1); if (out.length % 2) out.push(0); return Uint8Array.from(out); };
    return { put, done };
  }

  function stream(gen, declared, fn) {
    const b = bits();
    fn(b.put);
    return concat([ascii(gen), be32(declared), b.done()]);
  }

  function literals(gen, data) {
    const lit = gen === 'EA06' ? 1 : 0;
    return stream(gen, data.length, (put) => { for (const x of data) { put(lit, 1); put(x, 8); } });
  }

  function bomb(gen, declared, steps) {
    const lit = gen === 'EA06' ? 1 : 0;
    return stream(gen, declared, (put) => {
      put(lit, 1); put(0x41, 8);
      for (let s = 0; s < steps; s++) {
        put(1 - lit, 1); put(1, 15);
        put(3, 2); put(7, 3); put(31, 5); put(255, 8);
        for (let i = 0; i < 64; i++) put(255, 8);
        put(0, 8);
      }
    });
  }

  // One match of `len` (>= 3) bytes from `dist` back, its length in the
  // 2 / 3 / 5 / 8-bit steps and then repeated 8-bit steps.
  function match(put, lit, dist, len) {
    put(1 - lit, 1); put(dist, 15);
    let v = len - 3;
    if (v < 3) { put(v, 2); return; }
    put(3, 2); v -= 3;
    if (v < 7) { put(v, 3); return; }
    put(7, 3); v -= 7;
    if (v < 31) { put(v, 5); return; }
    put(31, 5); v -= 31;
    if (v < 255) { put(v, 8); return; }
    put(255, 8); v -= 255;
    while (v >= 255) { put(255, 8); v -= 255; }
    put(v, 8);
  }
  function fill(gen, prefix, n, o) {
    const opt = o || {};
    const lit = gen === 'EA06' ? 1 : 0;
    const dist = opt.dist || 1;
    const tail = opt.tail || new Uint8Array(0);
    return stream(gen, opt.declared === undefined ? prefix.length + n + tail.length : opt.declared, (put) => {
      for (const x of prefix) { put(lit, 1); put(x, 8); }
      let left = n;
      while (left > 0) {
        let len = Math.min(left, 1_000_000);
        if (left - len > 0 && left - len < 3) len -= 3;
        match(put, lit, dist, len);
        left -= len;
      }
      for (const x of tail) { put(lit, 1); put(x, 8); }
    });
  }

  const OPS = { ',': 0x40, '=': 0x41, '(': 0x47, ')': 0x48, '+': 0x49, '-': 0x4A, '&': 0x4D, '[': 0x4E, ']': 0x4F };
  function name(op, s) {
    const n = s.length;
    const out = new Uint8Array(5 + 2 * n);
    out[0] = op;
    out.set(u32(n), 1);
    for (let i = 0; i < n; i++) {
      const c = s.charCodeAt(i) ^ (n & 0xFFFF);
      out[5 + 2 * i] = c & 0xFF; out[6 + 2 * i] = c >> 8;
    }
    return out;
  }
  function tokens(lines, count) {
    const parts = [u32(count === undefined ? lines.length : count)];
    const KIND = { kw: 0x30, fn: 0x31, mac: 0x32, v: 0x33, ufn: 0x34, prop: 0x35, s: 0x36, dir: 0x37 };
    for (const line of lines) {
      for (const t of line) {
        const k = Object.keys(t)[0];
        if (KIND[k] !== undefined) parts.push(name(KIND[k], t[k]));
        else if (k === 'n') { const b = new Uint8Array(5); b[0] = 0x05; new DataView(b.buffer).setInt32(1, t.n, true); parts.push(b); }
        else if (k === 'op') parts.push(Uint8Array.of(typeof t.op === 'number' ? t.op : OPS[t.op]));
        else if (k === 'raw') parts.push(t.raw);
      }
      parts.push(Uint8Array.of(0x7F));
    }
    return concat(parts);
  }

  function entry(gen, o) {
    const g = A.GEN[gen === 'EA06' ? 'EA06' : 'EA05'];
    const enc = g.wide ? wide : ascii;
    const nm = o.name || '>>>AUTOIT SCRIPT<<<';
    const pa = o.path === undefined ? 'C:\\t\\x.au3' : o.path;
    const data = o.data || new Uint8Array(0);
    const compressed = o.compressed !== false && data.length > 0;
    const stored = o.stored || (compressed ? literals(gen, data) : data);
    const nl = o.nameLen === undefined ? nm.length : o.nameLen;
    const times = o.times || [0x01DA1234, 0x56789ABC, 0x01DA1234, 0x56789ABC];
    return concat([
      crypt(ascii('FILE'), o.fileKey === undefined ? g.file : o.fileKey, gen),
      u32(nl ^ g.nameLen), crypt(enc(nm), g.name + nm.length, gen),
      u32(pa.length ^ g.pathLen), crypt(enc(pa), g.path + pa.length, gen),
      Uint8Array.of(compressed ? 1 : 0),
      u32((o.storedSize === undefined ? stored.length : o.storedSize) ^ g.size),
      u32((o.size === undefined ? data.length : o.size) ^ g.size),
      u32((o.crc === undefined ? A.adler32(stored) : o.crc) ^ g.crc),
      ...times.map(u32),
      crypt(stored, g.data + (o.keySum || 0), gen),
    ]);
  }

  function script(gen, entries, o) {
    const opt = o || {};
    const sig = opt.sig || Uint8Array.from(A.SIG);
    const key = opt.key || new Uint8Array(16);
    const sub = opt.subtype || gen;
    return concat([sig, ascii('AU3!' + sub), key, ...entries, opt.trailer === false ? new Uint8Array(0) : ascii('AU3!' + sub)]);
  }

  // A stand-in PE: the strings of a compiled-script stub, then the data.
  // `o.strings` replaces the stub's marker string; `o.plain` leaves out
  // the interpreter's strings too (a program that is not AutoIt).
  function stub(data, o) {
    const s = (o && o.strings !== undefined) ? o.strings : 'This is a third-party compiled AutoIt script.';
    const interp = o && o.plain ? new Uint8Array(0) : wide('Software\\AutoIt v3\\AutoIt');
    const head = concat([ascii('MZ'), new Uint8Array(62), ascii(o && o.plain ? '' : s), new Uint8Array(1), interp, new Uint8Array(64)]);
    return concat([head, data || new Uint8Array(0)]);
  }

  return { concat, u32, ascii, wide, crypt, stream, literals, bomb, fill, tokens, entry, script, stub, name };
};
