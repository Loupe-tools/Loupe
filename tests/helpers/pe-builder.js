'use strict';
// ════════════════════════════════════════════════════════════════════════════
// pe-builder.js — the smallest PE32 that carries resources, an overlay, an
// Authenticode-shaped blob and a COFF symbol table, built byte by byte for
// the tests of what an executable carries (tests/unit/exe-contents.test.js).
// The program runs nothing: its entry point is a `ret`.
//
//   resources(tree)   a resource directory: tree = [{ type, names: [{ name,
//       langs: [{ lang, data }] }] }], `type` / `name` a number (an ID) or a
//       string (a named one). Returns (rva) => Buffer, laid out for the
//       section that starts at `rva`; data entries can be bent afterwards
//       (`dataEntries(buf)` lists where each one is).
//   pe({ rsrc, overlay, cert, symbols, rsrcRaw })   the program: `rsrc` a
//       resources() result (or `rsrcRaw(rva)` for a hand-made directory),
//       `overlay` bytes after the sections, `cert` the bytes the Certificate
//       Table points at (appended after the overlay; `certAt` to point it
//       elsewhere), `symbols` { count, strings } a COFF symbol table in the
//       overlay (its first symbols named by the strings), `gap` bytes between the sections that none maps,
//       `imports` { 'KERNEL32.dll': ['CreateFileW', …] } an import table and
//       `text` bytes put after it in .text (both inside its 512 bytes). Returns
//       { bytes, rsrcRva, rsrcOff, overlayAt, sectionHeaders } (where the
//       first section header is; each is 40 bytes).
//   winCert(body)   a WIN_CERTIFICATE (revision 2, PKCS#7) around `body`.
//   signedData(n, seed)   a DER PKCS#7 SignedData of about `n` bytes (the
//       OID, then an [0] holding filler): the shape Authenticode writes,
//       not a signature anyone could check, nor one Loupe's Authenticode
//       reader gets a certificate out of.
//   realSignature()   the PKCS#7 SignedData of a repo fixture's own
//       Authenticode signature (examples/pe/signed-example.dll), to its
//       DER length: a signature Loupe's reader reads.
//   der(tag, body)   one DER element.
// ════════════════════════════════════════════════════════════════════════════

const FA = 0x200;
const SA = 0x1000;
const align = (n, a) => Math.ceil(n / a) * a;

function resources(tree) {
  return (rva) => {
    // Pass 1: sizes. Root, then a directory per type, per name.
    const dirSize = (n) => 16 + 8 * n;
    let off = dirSize(tree.length);
    const typeDirs = tree.map((t) => { const o = off; off += dirSize(t.names.length); return o; });
    const nameDirs = tree.map(t => t.names.map((n) => { const o = off; off += dirSize(n.langs.length); return o; }));
    const entries = tree.map(t => t.names.map(n => n.langs.map(() => { const o = off; off += 16; return o; })));
    const strings = new Map();
    const str = (s) => {
      if (strings.has(s)) return strings.get(s);
      const o = off;
      off += 2 + 2 * s.length;
      strings.set(s, o);
      return o;
    };
    for (const t of tree) {
      if (typeof t.type === 'string') str(t.type);
      for (const n of t.names) if (typeof n.name === 'string') str(n.name);
    }
    off = align(off, 8);
    const datas = tree.map(t => t.names.map(n => n.langs.map((l) => {
      if (l.at !== undefined) return l.at;
      const o = off;
      off += align(l.data.length, 8);
      return o;
    })));
    const b = Buffer.alloc(off);
    const dir = (o, named, ids) => { b.writeUInt16LE(named, o + 12); b.writeUInt16LE(ids, o + 14); };
    const id = (k) => (typeof k === 'string' ? (0x80000000 | strings.get(k)) >>> 0 : k);
    const named = (list, key) => list.filter(x => typeof x[key] === 'string').length;
    dir(0, named(tree, 'type'), tree.length - named(tree, 'type'));
    tree.forEach((t, ti) => {
      b.writeUInt32LE(id(t.type), 16 + 8 * ti);
      b.writeUInt32LE((0x80000000 | typeDirs[ti]) >>> 0, 20 + 8 * ti);
      dir(typeDirs[ti], named(t.names, 'name'), t.names.length - named(t.names, 'name'));
      t.names.forEach((n, ni) => {
        b.writeUInt32LE(id(n.name), typeDirs[ti] + 16 + 8 * ni);
        b.writeUInt32LE((0x80000000 | nameDirs[ti][ni]) >>> 0, typeDirs[ti] + 20 + 8 * ni);
        dir(nameDirs[ti][ni], 0, n.langs.length);
        n.langs.forEach((l, li) => {
          b.writeUInt32LE(l.lang || 0, nameDirs[ti][ni] + 16 + 8 * li);
          b.writeUInt32LE(entries[ti][ni][li], nameDirs[ti][ni] + 20 + 8 * li);
          const e = entries[ti][ni][li];
          b.writeUInt32LE(l.rva !== undefined ? l.rva : rva + datas[ti][ni][li], e);
          b.writeUInt32LE(l.size !== undefined ? l.size : l.data.length, e + 4);
          if (l.at === undefined) l.data.copy(b, datas[ti][ni][li]);
        });
      });
    });
    for (const [s, o] of strings) {
      b.writeUInt16LE(s.length, o);
      for (let i = 0; i < s.length; i++) b.writeUInt16LE(s.charCodeAt(i), o + 2 + 2 * i);
    }
    return b;
  };
}

function winCert(body) {
  const len = 8 + body.length;
  const b = Buffer.alloc(align(len, 8));
  b.writeUInt32LE(len, 0);
  b.writeUInt16LE(0x0200, 4);
  b.writeUInt16LE(0x0002, 6);
  body.copy(b, 8);
  return b;
}

function pe({ rsrc, rsrcRaw, overlay, cert, certAt, symbols, gap, imports, text: textData } = {}) {
  const textRva = SA;
  const rsrcRva = 2 * SA;
  const text = Buffer.alloc(FA);
  text[0] = 0xC3;
  // The import table, in .text from byte 16: the descriptors, then each
  // DLL's name table, address table, name and hint/name entries.
  let impDir = null;
  if (imports) {
    const dlls = Object.keys(imports);
    let o = 16 + 20 * (dlls.length + 1);
    const put = (str) => { const at = o; text.write(str + '\0', at, 'latin1'); o += str.length + 1; o += o & 1; return at; };
    dlls.forEach((dll, k) => {
      const fns = imports[dll];
      const ilt = o; o += 4 * (fns.length + 1);
      const iat = o; o += 4 * (fns.length + 1);
      const name = put(dll);
      fns.forEach((fn, j) => { const hn = o; o += 2; put(fn); text.writeUInt32LE(textRva + hn, ilt + 4 * j); text.writeUInt32LE(textRva + hn, iat + 4 * j); });
      const d = 16 + 20 * k;
      text.writeUInt32LE(textRva + ilt, d);
      text.writeUInt32LE(textRva + name, d + 12);
      text.writeUInt32LE(textRva + iat, d + 16);
    });
    if (textData) { Buffer.from(textData).copy(text, o); o += textData.length; }
    if (o > FA) throw new Error('imports do not fit .text');
    impDir = [textRva + 16, 20 * (dlls.length + 1)];
  } else if (textData) Buffer.from(textData).copy(text, 16);
  const rs = rsrcRaw ? rsrcRaw(rsrcRva) : rsrc ? rsrc(rsrcRva) : null;
  const nsec = rs ? 2 : 1;
  const hdrSize = FA;
  const textOff = hdrSize;
  // Bytes between .text and .rsrc that no section maps (`gap`, padded
  // to the file alignment).
  const gapBytes = gap ? Buffer.concat([gap, Buffer.alloc(align(gap.length, FA) - gap.length)]) : Buffer.alloc(0);
  const rsrcOff = textOff + FA + gapBytes.length;
  const rsrcRawSize = rs ? align(rs.length, FA) : 0;
  const imageEnd = rsrcOff + rsrcRawSize;
  const ov = overlay || Buffer.alloc(0);
  let sym = Buffer.alloc(0);
  if (symbols) {
    const strs = Buffer.from(symbols.strings || 'symbol_name\0');
    sym = Buffer.alloc(symbols.count * 18 + 4 + strs.length);
    for (let i = 0; i < symbols.count; i++) sym.write('sym' + i, i * 18, 'latin1');
    // The first symbols are named by the strings, in order (as a linker
    // writes long names: four zero bytes, then the string's offset).
    for (let i = 0, o = 0; i < symbols.count && o < strs.length; i++) {
      sym.fill(0, i * 18, i * 18 + 8);
      sym.writeUInt32LE(4 + o, i * 18 + 4);
      const z = strs.indexOf(0, o);
      o = z < 0 ? strs.length : z + 1;
    }
    sym.writeUInt32LE(4 + strs.length, symbols.count * 18);
    strs.copy(sym, symbols.count * 18 + 4);
  }
  const certBytes = cert || Buffer.alloc(0);
  const total = imageEnd + sym.length + ov.length + certBytes.length;
  const b = Buffer.alloc(total);
  // DOS header.
  b.write('MZ', 0, 'latin1');
  b.writeUInt32LE(0x40, 0x3C);
  // PE header.
  const pe0 = 0x40;
  b.write('PE\0\0', pe0, 'latin1');
  const coff = pe0 + 4;
  b.writeUInt16LE(0x14C, coff);
  b.writeUInt16LE(nsec, coff + 2);
  if (symbols) { b.writeUInt32LE(imageEnd, coff + 8); b.writeUInt32LE(symbols.count, coff + 12); }
  b.writeUInt16LE(0xE0, coff + 16);
  b.writeUInt16LE(0x0102, coff + 18);
  const opt = coff + 20;
  b.writeUInt16LE(0x10B, opt);
  b.writeUInt32LE(FA, opt + 4);
  b.writeUInt32LE(textRva, opt + 16);       // entry point
  b.writeUInt32LE(textRva, opt + 20);       // base of code
  b.writeUInt32LE(0x400000, opt + 28);      // image base
  b.writeUInt32LE(SA, opt + 32);
  b.writeUInt32LE(FA, opt + 36);
  b.writeUInt16LE(6, opt + 40);             // OS version
  b.writeUInt16LE(6, opt + 48);             // subsystem version
  b.writeUInt32LE(rsrcRva + align(rsrcRawSize || 1, SA), opt + 56);  // size of image
  b.writeUInt32LE(hdrSize, opt + 60);
  b.writeUInt16LE(3, opt + 68);             // console
  b.writeUInt16LE(0x8140, opt + 70);        // NX, ASLR, terminal server aware
  b.writeUInt32LE(0x100000, opt + 72);
  b.writeUInt32LE(0x1000, opt + 76);
  b.writeUInt32LE(0x100000, opt + 80);
  b.writeUInt32LE(0x1000, opt + 84);
  b.writeUInt32LE(16, opt + 92);
  const dd = opt + 96;
  if (impDir) { b.writeUInt32LE(impDir[0], dd + 8); b.writeUInt32LE(impDir[1], dd + 8 + 4); }
  if (rs) { b.writeUInt32LE(rsrcRva, dd + 2 * 8); b.writeUInt32LE(rs.length, dd + 2 * 8 + 4); }
  if (cert) {
    const at = certAt !== undefined ? certAt : imageEnd + sym.length + ov.length;
    b.writeUInt32LE(at, dd + 4 * 8);
    b.writeUInt32LE(certBytes.length, dd + 4 * 8 + 4);
  }
  // Section headers.
  const sh = opt + 0xE0;
  const section = (i, name, va, vsize, raw, rawSize, chars) => {
    const o = sh + 40 * i;
    b.write(name, o, 'latin1');
    b.writeUInt32LE(vsize, o + 8);
    b.writeUInt32LE(va, o + 12);
    b.writeUInt32LE(rawSize, o + 16);
    b.writeUInt32LE(raw, o + 20);
    b.writeUInt32LE(chars, o + 36);
  };
  section(0, '.text', textRva, imports || textData ? FA : 1, textOff, FA, 0x60000020);
  if (rs) section(1, '.rsrc', rsrcRva, rs.length, rsrcOff, rsrcRawSize, 0x40000040);
  text.copy(b, textOff);
  gapBytes.copy(b, textOff + FA);
  if (rs) rs.copy(b, rsrcOff);
  sym.copy(b, imageEnd);
  ov.copy(b, imageEnd + sym.length);
  certBytes.copy(b, imageEnd + sym.length + ov.length);
  return { bytes: b, rsrcRva, rsrcOff, imageEnd, overlayAt: imageEnd + sym.length, sectionHeaders: sh };
}

function der(tag, body) {
  const n = body.length;
  const len = n < 0x80 ? Buffer.from([n]) : n < 0x100 ? Buffer.from([0x81, n]) : n < 0x10000 ? Buffer.from([0x82, n >> 8, n & 0xFF]) : Buffer.from([0x83, n >> 16, (n >> 8) & 0xFF, n & 0xFF]);
  return Buffer.concat([Buffer.from([tag]), len, body]);
}

function signedData(n, seed) {
  const fill = Buffer.alloc(Math.max(16, n - 32));
  for (let i = 0; i < fill.length; i++) fill[i] = (i * 131 + (seed || 0) * 7 + 17) & 0xFF;
  const oid = Buffer.from([0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]);
  return der(0x30, Buffer.concat([oid, der(0xA0, der(0x30, der(0x04, fill)))]));
}

function realSignature() {
  const b = require('node:fs').readFileSync(require('node:path').join(__dirname, '..', '..', 'examples', 'pe', 'signed-example.dll'));
  const lfa = b.readUInt32LE(0x3C);
  const dd = lfa + 24 + (b.readUInt16LE(lfa + 24) === 0x20B ? 112 : 96) + 4 * 8;
  const at = b.readUInt32LE(dd) + 8;
  // A SEQUENCE with a two-byte length (0x30 0x82 hi lo).
  return Buffer.from(b.subarray(at, at + 4 + b.readUInt16BE(at + 2)));
}

module.exports = { resources, pe, winCert, signedData, realSignature, der, FA, SA };
