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
//       overlay. Returns { bytes, rsrcRva, rsrcOff, overlayAt }.
//   winCert(body)   a WIN_CERTIFICATE (revision 2, PKCS#7) around `body`.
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

function pe({ rsrc, rsrcRaw, overlay, cert, certAt, symbols } = {}) {
  const textRva = SA;
  const rsrcRva = 2 * SA;
  const text = Buffer.alloc(FA);
  text[0] = 0xC3;
  const rs = rsrcRaw ? rsrcRaw(rsrcRva) : rsrc ? rsrc(rsrcRva) : null;
  const nsec = rs ? 2 : 1;
  const hdrSize = FA;
  const textOff = hdrSize;
  const rsrcOff = textOff + FA;
  const rsrcRawSize = rs ? align(rs.length, FA) : 0;
  const imageEnd = rsrcOff + rsrcRawSize;
  const ov = overlay || Buffer.alloc(0);
  let sym = Buffer.alloc(0);
  if (symbols) {
    const strs = Buffer.from(symbols.strings || 'symbol_name\0');
    sym = Buffer.alloc(symbols.count * 18 + 4 + strs.length);
    for (let i = 0; i < symbols.count; i++) sym.write('sym' + i, i * 18, 'latin1');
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
  section(0, '.text', textRva, 1, textOff, FA, 0x60000020);
  if (rs) section(1, '.rsrc', rsrcRva, rs.length, rsrcOff, rsrcRawSize, 0x40000040);
  text.copy(b, textOff);
  if (rs) rs.copy(b, rsrcOff);
  sym.copy(b, imageEnd);
  ov.copy(b, imageEnd + sym.length);
  certBytes.copy(b, imageEnd + sym.length + ov.length);
  return { bytes: b, rsrcRva, rsrcOff, imageEnd, overlayAt: imageEnd + sym.length };
}

module.exports = { resources, pe, winCert, FA, SA };
