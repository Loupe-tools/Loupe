'use strict';
// ════════════════════════════════════════════════════════════════════════════
// markup-binaries.js — small PE, ELF and Mach-O programs whose names are
// given, built byte by byte. The names are what the binary views show in
// their tables (resource types and names, the .NET metadata version, symbol,
// section and library names), so a test can put markup in them and check
// that the page shows it as text.
//
//   markup(n, word)  → a name that, written as HTML, would make an element
//                      with id `loupe-markup-<n>` and an `<img>` whose
//                      handler sets `window.__loupeMarkupRan = <n>`.
//   pe({ resources, dotnetVersion, textName }) → Uint8Array, PE32 console
//       program (xor eax, eax; ret) in a code section named `textName` (8
//       bytes at most). `resources`: [{ type, name, data }], type and
//       name a number (an id) or a string (a name), language 0x409.
//       `dotnetVersion`: a CLR header and a metadata root (Module and
//       <Module> type, tests/helpers/dotnet-builder.js) with that version.
//   elf({ sections, symbols, imports, needed }) → Uint8Array, ELF64 x86-64
//       shared object: extra sections named `sections`, `symbols` defined
//       (in .dynsym and .symtab), `imports` undefined in .dynsym, DT_NEEDED
//       `needed`.
//   macho({ dylibs, weakDylibs, symbols, imports }) → Uint8Array, Mach-O 64
//       x86-64 executable: LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB per name,
//       `symbols` defined and `imports` undefined in LC_SYMTAB.
//
// Nothing here runs: every program's code returns at once.
// scripts/misc/generate_markup_name_examples.js writes two of them to
// examples/pe/.
// ════════════════════════════════════════════════════════════════════════════

const D = require('./dotnet-builder.js');

const align = (n, a) => Math.ceil(n / a) * a;
const pad = (b, n) => Buffer.concat([b, Buffer.alloc((n - (b.length % n)) % n)]);

function markup(n, word) {
  return `${word}"'><b id=loupe-markup-${n}>${word}</b><img src=x id=loupe-markup-${n}i onerror="window.__loupeMarkupRan=${n}">`;
}

// ── PE ──────────────────────────────────────────────────────────────────────

// The resource section: a directory tree of type → name → language 0x409,
// named entries before id entries at each level, then the data entries, the
// name strings and the data.
function rsrc(resources, rva) {
  const types = [];
  for (const r of resources) {
    let t = types.find(x => x.key === r.type);
    if (!t) { t = { key: r.type, items: [] }; types.push(t); }
    t.items.push(r);
  }
  const order = (xs, key) => xs.filter(x => typeof key(x) === 'string').concat(xs.filter(x => typeof key(x) !== 'string'));
  const sortedTypes = order(types, t => t.key);
  let cur = 16 + 8 * sortedTypes.length;
  for (const t of sortedTypes) {
    t.items = order(t.items, i => i.name);
    t.dir = cur; cur += 16 + 8 * t.items.length;
    for (const it of t.items) { it.langDir = cur; cur += 16 + 8; }
  }
  for (const t of sortedTypes) for (const it of t.items) { it.entry = cur; cur += 16; }
  const strings = [];
  const strAt = new Map();
  const str = (s) => {
    if (!strAt.has(s)) {
      strAt.set(s, cur);
      const b = Buffer.alloc(2 + s.length * 2);
      b.writeUInt16LE(s.length, 0); b.write(s, 2, 'utf16le');
      strings.push({ at: cur, b }); cur += align(b.length, 2);
    }
    return strAt.get(s);
  };
  for (const t of sortedTypes) {
    if (typeof t.key === 'string') str(t.key);
    for (const it of t.items) if (typeof it.name === 'string') str(it.name);
  }
  cur = align(cur, 4);
  for (const t of sortedTypes) for (const it of t.items) { it.dataAt = cur; cur = align(cur + it.data.length, 4); }
  const b = Buffer.alloc(cur);
  const dir = (o, named, ids) => { b.writeUInt16LE(named, o + 12); b.writeUInt16LE(ids, o + 14); };
  const id = (k) => (typeof k === 'string' ? (0x80000000 | strAt.get(k)) : k) >>> 0;
  dir(0, sortedTypes.filter(t => typeof t.key === 'string').length, sortedTypes.filter(t => typeof t.key !== 'string').length);
  sortedTypes.forEach((t, i) => {
    b.writeUInt32LE(id(t.key), 16 + 8 * i); b.writeUInt32LE((0x80000000 | t.dir) >>> 0, 20 + 8 * i);
    dir(t.dir, t.items.filter(x => typeof x.name === 'string').length, t.items.filter(x => typeof x.name !== 'string').length);
    t.items.forEach((it, j) => {
      b.writeUInt32LE(id(it.name), t.dir + 16 + 8 * j); b.writeUInt32LE((0x80000000 | it.langDir) >>> 0, t.dir + 20 + 8 * j);
      dir(it.langDir, 0, 1);
      b.writeUInt32LE(0x409, it.langDir + 16); b.writeUInt32LE(it.entry, it.langDir + 20);
      b.writeUInt32LE(rva + it.dataAt, it.entry); b.writeUInt32LE(it.data.length, it.entry + 4);
      Buffer.from(it.data).copy(b, it.dataAt);
    });
  });
  for (const s of strings) s.b.copy(b, s.at);
  return b;
}

function pe({ resources, dotnetVersion, textName = '.text' } = {}) {
  const fa = 0x200, sa = 0x1000, imageBase = 0x400000;
  const dirs = new Array(16).fill(null).map(() => [0, 0]);
  // .text: the code, then (for .NET) the CLR header and the metadata root.
  let text = Buffer.from([0x31, 0xc0, 0xc3]);
  if (dotnetVersion !== undefined) {
    const md = Buffer.from(D.metadataRoot({ version: dotnetVersion }));
    const clrAt = 16, mdAt = clrAt + 72;
    const clr = Buffer.alloc(72);
    clr.writeUInt32LE(72, 0); clr.writeUInt16LE(2, 4); clr.writeUInt16LE(5, 6);
    clr.writeUInt32LE(sa + mdAt, 8); clr.writeUInt32LE(md.length, 12);
    clr.writeUInt32LE(1, 16);                     // COMIMAGE_FLAGS_ILONLY
    text = Buffer.concat([text, Buffer.alloc(clrAt - text.length), clr, md]);
    dirs[14] = [sa + clrAt, 72];
  }
  const sections = [{ name: textName, data: text, ch: 0x60000020 }];
  if (resources && resources.length) {
    const rva = sa * 2;
    const r = rsrc(resources, rva);
    sections.push({ name: '.rsrc', data: r, ch: 0x40000040 });
    dirs[2] = [rva, r.length];
  }
  let rawOff = fa;
  sections.forEach((s, i) => {
    s.rva = sa * (i + 1); s.raw = pad(s.data, fa); s.rawOff = rawOff; rawOff += s.raw.length;
  });
  const dos = Buffer.alloc(64);
  dos.write('MZ', 0, 'latin1');
  dos.writeUInt32LE(0x40, 0x3c);
  const coff = Buffer.alloc(20);
  coff.writeUInt16LE(0x14c, 0); coff.writeUInt16LE(sections.length, 2);
  coff.writeUInt32LE(0x65000000, 4); coff.writeUInt16LE(0xe0, 16); coff.writeUInt16LE(0x0102, 18);
  const opt = Buffer.alloc(0xe0);
  opt.writeUInt16LE(0x10b, 0); opt[2] = 14;
  opt.writeUInt32LE(sections[0].raw.length, 4);
  opt.writeUInt32LE(sa, 16); opt.writeUInt32LE(sa, 20);
  opt.writeUInt32LE(sections.length > 1 ? sections[1].rva : sa, 24);
  opt.writeUInt32LE(imageBase, 28); opt.writeUInt32LE(sa, 32); opt.writeUInt32LE(fa, 36);
  opt.writeUInt16LE(6, 40); opt.writeUInt16LE(6, 48);
  opt.writeUInt32LE(sa * (sections.length + 1), 56);   // SizeOfImage
  opt.writeUInt32LE(fa, 60);                           // SizeOfHeaders
  opt.writeUInt16LE(3, 68); opt.writeUInt16LE(0x8140, 70);
  opt.writeUInt32LE(0x100000, 72); opt.writeUInt32LE(0x1000, 76);
  opt.writeUInt32LE(0x100000, 80); opt.writeUInt32LE(0x1000, 84);
  opt.writeUInt32LE(16, 92);
  dirs.forEach(([rva, size], i) => { opt.writeUInt32LE(rva, 96 + 8 * i); opt.writeUInt32LE(size, 100 + 8 * i); });
  const shdrs = Buffer.concat(sections.map(s => {
    const h = Buffer.alloc(40);
    h.write(s.name, 0, 'latin1');
    h.writeUInt32LE(s.data.length, 8); h.writeUInt32LE(s.rva, 12);
    h.writeUInt32LE(s.raw.length, 16); h.writeUInt32LE(s.rawOff, 20); h.writeUInt32LE(s.ch, 36);
    return h;
  }));
  const hdr = pad(Buffer.concat([dos, Buffer.from('PE\0\0', 'latin1'), coff, opt, shdrs]), fa);
  return new Uint8Array(Buffer.concat([hdr, ...sections.map(s => s.raw)]));
}

// ── ELF ─────────────────────────────────────────────────────────────────────

function strtab(names) {
  const at = new Map();
  let b = Buffer.from([0]);
  for (const n of names) {
    if (at.has(n)) continue;
    at.set(n, b.length);
    b = Buffer.concat([b, Buffer.from(n, 'latin1'), Buffer.from([0])]);
  }
  return { bytes: b, at };
}

function elf({ sections = [], symbols = [], imports = [], needed = [] } = {}) {
  const base = 0;
  const code = Buffer.from([0x31, 0xc0, 0xc3]);
  const dynstr = strtab([...needed, ...imports, ...symbols]);
  const str = strtab(symbols);
  const sym = (name, value, size, info, shndx) => {
    const s = Buffer.alloc(24);
    s.writeUInt32LE(name, 0); s[4] = info; s.writeUInt16LE(shndx, 6);
    s.writeBigUInt64LE(BigInt(value), 8); s.writeBigUInt64LE(BigInt(size), 16);
    return s;
  };
  const shNames = ['.text', '.dynstr', '.dynsym', '.strtab', '.symtab', '.dynamic', ...sections, '.shstrtab'];
  const shstr = strtab(shNames);
  // Layout: header, two program headers, the section bodies, the section headers.
  const phnum = 2;
  let off = 64 + 56 * phnum;
  const place = (buf, al) => { off = align(off, al); const at = off; off += buf.length; return at; };
  const textOff = place(code, 16);
  const dynsym = Buffer.concat([sym(0, 0, 0, 0, 0), ...imports.map(n => sym(dynstr.at.get(n), 0, 0, 0x12, 0)),
    ...symbols.map(n => sym(dynstr.at.get(n), base + textOff, code.length, 0x12, 1))]);
  const symtab = Buffer.concat([sym(0, 0, 0, 0, 0), ...symbols.map(n => sym(str.at.get(n), base + textOff, code.length, 0x12, 1))]);
  const dyn = Buffer.concat([...needed.map(n => { const d = Buffer.alloc(16); d.writeBigInt64LE(1n, 0); d.writeBigUInt64LE(BigInt(dynstr.at.get(n)), 8); return d; }), Buffer.alloc(16)]);
  const dynstrOff = place(dynstr.bytes, 1);
  const dynsymOff = place(dynsym, 8);
  const strOff = place(str.bytes, 1);
  const symOff = place(symtab, 8);
  const dynOff = place(dyn, 8);
  const shstrOff = place(shstr.bytes, 1);
  const shOff = align(off, 8);
  const sh = (name, type, flags, o, size, link, info, al, ent) => {
    const x = Buffer.alloc(64);
    x.writeUInt32LE(shstr.at.get(name), 0); x.writeUInt32LE(type, 4); x.writeBigUInt64LE(BigInt(flags), 8);
    x.writeBigUInt64LE(BigInt(base + o), 16); x.writeBigUInt64LE(BigInt(o), 24); x.writeBigUInt64LE(BigInt(size), 32);
    x.writeUInt32LE(link, 40); x.writeUInt32LE(info, 44); x.writeBigUInt64LE(BigInt(al), 48); x.writeBigUInt64LE(BigInt(ent), 56);
    return x;
  };
  const shdrs = [
    Buffer.alloc(64),
    sh('.text', 1, 6, textOff, code.length, 0, 0, 16, 0),
    sh('.dynstr', 3, 2, dynstrOff, dynstr.bytes.length, 0, 0, 1, 0),
    sh('.dynsym', 11, 2, dynsymOff, dynsym.length, 2, 1, 8, 24),
    sh('.strtab', 3, 0, strOff, str.bytes.length, 0, 0, 1, 0),
    sh('.symtab', 2, 0, symOff, symtab.length, 4, 1, 8, 24),
    sh('.dynamic', 6, 3, dynOff, dyn.length, 2, 0, 8, 16),
    ...sections.map(n => sh(n, 1, 2, textOff, code.length, 0, 0, 1, 0)),
    sh('.shstrtab', 3, 0, shstrOff, shstr.bytes.length, 0, 0, 1, 0),
  ];
  const total = shOff + 64 * shdrs.length;
  const eh = Buffer.alloc(64);
  Buffer.from('7f454c46020101', 'hex').copy(eh, 0);
  eh.writeUInt16LE(3, 16); eh.writeUInt16LE(0x3e, 18); eh.writeUInt32LE(1, 20);
  eh.writeBigUInt64LE(BigInt(base + textOff), 24); eh.writeBigUInt64LE(64n, 32); eh.writeBigUInt64LE(BigInt(shOff), 40);
  eh.writeUInt16LE(64, 52); eh.writeUInt16LE(56, 54); eh.writeUInt16LE(phnum, 56); eh.writeUInt16LE(64, 58);
  eh.writeUInt16LE(shdrs.length, 60); eh.writeUInt16LE(shdrs.length - 1, 62);
  const ph = (type, flags, o, size, al) => {
    const p = Buffer.alloc(56);
    p.writeUInt32LE(type, 0); p.writeUInt32LE(flags, 4);
    p.writeBigUInt64LE(BigInt(o), 8); p.writeBigUInt64LE(BigInt(base + o), 16); p.writeBigUInt64LE(BigInt(base + o), 24);
    p.writeBigUInt64LE(BigInt(size), 32); p.writeBigUInt64LE(BigInt(size), 40); p.writeBigUInt64LE(BigInt(al), 48);
    return p;
  };
  const out = Buffer.alloc(total);
  eh.copy(out, 0);
  Buffer.concat([ph(1, 5, 0, total, 0x1000), ph(2, 6, dynOff, dyn.length, 8)]).copy(out, 64);
  code.copy(out, textOff); dynstr.bytes.copy(out, dynstrOff); dynsym.copy(out, dynsymOff);
  str.bytes.copy(out, strOff); symtab.copy(out, symOff); dyn.copy(out, dynOff); shstr.bytes.copy(out, shstrOff);
  Buffer.concat(shdrs).copy(out, shOff);
  return new Uint8Array(out);
}

// ── Mach-O ──────────────────────────────────────────────────────────────────

function macho({ dylibs = [], weakDylibs = [], symbols = [], imports = [] } = {}) {
  const vmBase = 0x100000000;
  const dylibCmd = (cmd, name) => {
    const nb = Buffer.concat([Buffer.from(name, 'latin1'), Buffer.from([0])]);
    const size = align(24 + nb.length, 8);
    const c = Buffer.alloc(size);
    c.writeUInt32LE(cmd, 0); c.writeUInt32LE(size, 4); c.writeUInt32LE(24, 8);
    c.writeUInt32LE(2, 12); c.writeUInt32LE(0x10000, 16); c.writeUInt32LE(0x10000, 20);
    nb.copy(c, 24);
    return c;
  };
  const libs = [...dylibs.map(n => dylibCmd(0x0c, n)), ...weakDylibs.map(n => dylibCmd(0x80000018, n))];
  const segSize = 72 + 80;
  const cmdsSize = segSize + libs.reduce((a, c) => a + c.length, 0) + 24;
  const textOff = align(32 + cmdsSize, 16);
  const code = Buffer.from([0x31, 0xc0, 0xc3]);
  const str = strtab([...symbols, ...imports]);
  const nlist = (name, type, sect, value) => {
    const n = Buffer.alloc(16);
    n.writeUInt32LE(str.at.get(name), 0); n[4] = type; n[5] = sect; n.writeBigUInt64LE(BigInt(value), 8);
    return n;
  };
  const syms = Buffer.concat([...symbols.map(n => nlist(n, 0x0f, 1, vmBase + textOff)), ...imports.map(n => nlist(n, 0x01, 0, 0))]);
  const symOff = align(textOff + code.length, 8);
  const strOff = symOff + syms.length;
  const total = strOff + str.bytes.length;
  const b = Buffer.alloc(total);
  b.writeUInt32LE(0xfeedfacf, 0); b.writeUInt32LE(0x01000007, 4); b.writeUInt32LE(3, 8); b.writeUInt32LE(2, 12);
  b.writeUInt32LE(1 + libs.length + 1, 16); b.writeUInt32LE(cmdsSize, 20); b.writeUInt32LE(0x00200085, 24);
  let o = 32;
  b.writeUInt32LE(0x19, o); b.writeUInt32LE(segSize, o + 4); b.write('__TEXT', o + 8, 'latin1');
  b.writeBigUInt64LE(BigInt(vmBase), o + 24); b.writeBigUInt64LE(BigInt(align(total, 0x1000)), o + 32);
  b.writeBigUInt64LE(0n, o + 40); b.writeBigUInt64LE(BigInt(total), o + 48);
  b.writeUInt32LE(5, o + 56); b.writeUInt32LE(5, o + 60); b.writeUInt32LE(1, o + 64);
  const s = o + 72;
  b.write('__text', s, 'latin1'); b.write('__TEXT', s + 16, 'latin1');
  b.writeBigUInt64LE(BigInt(vmBase + textOff), s + 32); b.writeBigUInt64LE(BigInt(code.length), s + 40);
  b.writeUInt32LE(textOff, s + 48); b.writeUInt32LE(4, s + 52); b.writeUInt32LE(0x80000400, s + 64);
  o += segSize;
  for (const c of libs) { c.copy(b, o); o += c.length; }
  b.writeUInt32LE(0x2, o); b.writeUInt32LE(24, o + 4); b.writeUInt32LE(symOff, o + 8);
  b.writeUInt32LE(symbols.length + imports.length, o + 12); b.writeUInt32LE(strOff, o + 16); b.writeUInt32LE(str.bytes.length, o + 20);
  code.copy(b, textOff); syms.copy(b, symOff); str.bytes.copy(b, strOff);
  return new Uint8Array(b);
}

module.exports = { markup, pe, elf, macho };
