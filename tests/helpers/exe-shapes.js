'use strict';
// ════════════════════════════════════════════════════════════════════════════
// exe-shapes.js — programs laid out byte by byte with their header fields
// set by hand, for the tests of what an executable carries
// (tests/unit/exe-contents-cases.test.js). Each puts given bytes (a repo
// fixture) where a header field, a table or a signature claims them. The
// programs run nothing: their entry point is a `ret`.
//
//   mkpe(o)     a PE32: { size, lfa = 0x40, optSize = 0xE0, sizeOfHeaders =
//       0x200, fa = 0x200, sections: [{ name, va, vsize, raw, rawSize,
//       fill }], put: [[offset, bytes]] }.
//   mkelf(o)    an ELF64 (x86-64): { size, ehsize = 64, phentsize = 56,
//       shentsize = 64, segs: [{ type, offset, filesz }], secs: [{ name,
//       type, flags, offset, size }], shoff, put }; a `.shstrtab` at 0x200.
//   mkmacho(o)  a thin Mach-O 64 (x86-64): { size, segs: [{ name, fileoff,
//       filesize }], cs: [dataoff, datasize] (LC_CODE_SIGNATURE), cmds
//       (more load commands as written, before LC_MAIN, the last),
//       sizeofcmdsExtra, put }.
//   zip(base, files)   a ZIP whose offsets start at `base`: files =
//       [{ name, data, method (0 or 8), gapAfter }] (`gapAfter`: bytes
//       written after the entry, which no record names).
//   cab(files, blocks)   a cabinet of one MSZIP folder: files = [{ name,
//       size }], blocks = [{ data (the CFDATA payload as written), out }].
// ════════════════════════════════════════════════════════════════════════════

const zlib = require('node:zlib');

function mkpe(o) {
  const lfa = o.lfa !== undefined ? o.lfa : 0x40;
  const optSize = o.optSize !== undefined ? o.optSize : 0xE0;
  const secs = o.sections || [];
  const b = Buffer.alloc(o.size);
  b.write('MZ', 0, 'latin1');
  b.writeUInt32LE(lfa, 0x3C);
  b.write('PE\0\0', lfa, 'latin1');
  const coff = lfa + 4;
  b.writeUInt16LE(0x14C, coff);
  b.writeUInt16LE(secs.length, coff + 2);
  b.writeUInt16LE(optSize, coff + 16);
  b.writeUInt16LE(0x0102, coff + 18);
  const opt = coff + 20;
  b.writeUInt16LE(0x10B, opt);
  b.writeUInt32LE(secs[0] ? secs[0].va : 0x1000, opt + 16);
  b.writeUInt32LE(0x400000, opt + 28);
  b.writeUInt32LE(0x1000, opt + 32);
  b.writeUInt32LE(o.fa || 0x200, opt + 36);
  b.writeUInt16LE(6, opt + 40);
  b.writeUInt16LE(6, opt + 48);
  let soi = 0x1000;
  for (const s of secs) soi = Math.max(soi, s.va + Math.ceil(Math.max(s.vsize, s.rawSize, 1) / 0x1000) * 0x1000);
  b.writeUInt32LE(soi, opt + 56);
  b.writeUInt32LE(o.sizeOfHeaders !== undefined ? o.sizeOfHeaders : 0x200, opt + 60);
  b.writeUInt16LE(3, opt + 68);
  b.writeUInt16LE(0x8140, opt + 70);
  b.writeUInt32LE(16, opt + 92);
  const sh = opt + optSize;
  secs.forEach((s, i) => {
    const p = sh + 40 * i;
    b.write(s.name || '.s' + i, p, 'latin1');
    b.writeUInt32LE(s.vsize >>> 0, p + 8);
    b.writeUInt32LE(s.va >>> 0, p + 12);
    b.writeUInt32LE(s.rawSize >>> 0, p + 16);
    b.writeUInt32LE(s.raw >>> 0, p + 20);
    b.writeUInt32LE(0x60000020, p + 36);
    if (s.fill !== undefined) b.fill(s.fill, s.raw, Math.min(o.size, s.raw + s.rawSize));
  });
  if (secs[0]) b[secs[0].raw] = 0xC3;
  for (const [off, buf] of o.put || []) buf.copy(b, off);
  return b;
}

function mkelf(o) {
  const names = ['', '.shstrtab'].concat((o.secs || []).map(s => s.name));
  const shstr = Buffer.from(names.join('\0') + '\0');
  const nameOff = (i) => names.slice(0, i).reduce((n, s) => n + s.length + 1, 0);
  const secs = [{ type: 0, offset: 0, size: 0, nameIdx: 0 }].concat((o.secs || []).map((s, i) => Object.assign({ nameIdx: i + 2 }, s)));
  secs.push({ type: 3, flags: 0, offset: 0x200, size: shstr.length, nameIdx: 1 });
  const shent = o.shentsize || 64;
  const phent = o.phentsize || 56;
  const b = Buffer.alloc(o.size);
  b.write('\x7fELF', 0, 'latin1');
  b[4] = 2; b[5] = 1; b[6] = 1;
  b.writeUInt16LE(2, 16);
  b.writeUInt16LE(0x3E, 18);
  b.writeUInt32LE(1, 20);
  b.writeBigUInt64LE(0x400078n, 24);
  b.writeBigUInt64LE(64n, 32);
  b.writeBigUInt64LE(BigInt(o.shoff), 40);
  b.writeUInt16LE(o.ehsize || 64, 52);
  b.writeUInt16LE(phent, 54);
  b.writeUInt16LE((o.segs || []).length, 56);
  b.writeUInt16LE(shent, 58);
  b.writeUInt16LE(secs.length, 60);
  b.writeUInt16LE(secs.length - 1, 62);
  (o.segs || []).forEach((p, i) => {
    const q = 64 + phent * i;
    b.writeUInt32LE(p.type || 1, q);
    b.writeUInt32LE(5, q + 4);
    b.writeBigUInt64LE(BigInt(p.offset), q + 8);
    b.writeBigUInt64LE(BigInt(0x400000 + p.offset), q + 16);
    b.writeBigUInt64LE(BigInt(0x400000 + p.offset), q + 24);
    b.writeBigUInt64LE(BigInt(p.filesz), q + 32);
    b.writeBigUInt64LE(BigInt(p.filesz), q + 40);
    b.writeBigUInt64LE(0x1000n, q + 48);
  });
  shstr.copy(b, 0x200);
  secs.forEach((s, i) => {
    const q = o.shoff + shent * i;
    b.writeUInt32LE(nameOff(s.nameIdx), q);
    b.writeUInt32LE(s.type, q + 4);
    b.writeBigUInt64LE(BigInt(s.flags || 0), q + 8);
    b.writeBigUInt64LE(BigInt(s.offset), q + 24);
    b.writeBigUInt64LE(BigInt(s.size), q + 32);
  });
  b[0x78] = 0xC3;
  for (const [off, buf] of o.put || []) buf.copy(b, off);
  return b;
}

function mkmacho(o) {
  const b = Buffer.alloc(o.size);
  const cmds = [];
  for (const s of o.segs || []) {
    const c = Buffer.alloc(72);
    c.writeUInt32LE(0x19, 0);
    c.writeUInt32LE(72, 4);
    c.write(s.name, 8, 'latin1');
    c.writeBigUInt64LE(BigInt(0x100000000 + s.fileoff), 24);
    c.writeBigUInt64LE(BigInt(Math.max(0x1000, s.filesize)), 32);
    c.writeBigUInt64LE(BigInt(s.fileoff), 40);
    c.writeBigUInt64LE(BigInt(s.filesize), 48);
    c.writeUInt32LE(5, 56);
    c.writeUInt32LE(5, 60);
    cmds.push(c);
  }
  if (o.cs) {
    const c = Buffer.alloc(16);
    c.writeUInt32LE(0x1D, 0);
    c.writeUInt32LE(16, 4);
    c.writeUInt32LE(o.cs[0], 8);
    c.writeUInt32LE(o.cs[1], 12);
    cmds.push(c);
  }
  for (const c of o.cmds || []) cmds.push(c);
  const main = Buffer.alloc(24);
  main.writeUInt32LE(0x80000028, 0);
  main.writeUInt32LE(24, 4);
  main.writeBigUInt64LE(0x400n, 8);
  cmds.push(main);
  const all = Buffer.concat(cmds);
  b.writeUInt32LE(0xFEEDFACF, 0);
  b.writeUInt32LE(0x01000007, 4);
  b.writeUInt32LE(3, 8);
  b.writeUInt32LE(2, 12);
  b.writeUInt32LE(cmds.length, 16);
  b.writeUInt32LE(all.length + (o.sizeofcmdsExtra || 0), 20);
  b.writeUInt32LE(0x200085, 24);
  if (0x400 < o.size) b[0x400] = 0xC3;
  all.copy(b, 32);
  for (const [off, buf] of o.put || []) buf.copy(b, off);
  return b;
}

function zip(base, files) {
  const parts = [];
  const cds = [];
  let off = base;
  for (const f of files) {
    const name = Buffer.from(f.name);
    const stored = f.method === 8 ? zlib.deflateRawSync(f.data) : f.data;
    const crc = zlib.crc32(f.data) >>> 0;
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(f.method || 0, 8);
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(stored.length, 18);
    lh.writeUInt32LE(f.data.length, 22);
    lh.writeUInt16LE(name.length, 26);
    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(f.method || 0, 10);
    cd.writeUInt32LE(crc, 16);
    cd.writeUInt32LE(stored.length, 20);
    cd.writeUInt32LE(f.data.length, 24);
    cd.writeUInt16LE(name.length, 28);
    cd.writeUInt32LE(off, 42);
    cds.push(Buffer.concat([cd, name]));
    parts.push(lh, name, stored);
    off += 30 + name.length + stored.length;
    if (f.gapAfter) { parts.push(f.gapAfter); off += f.gapAfter.length; }
  }
  const cdBuf = Buffer.concat(cds);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(off, 16);
  return Buffer.concat([...parts, cdBuf, eocd]);
}

function cab(files, blocks) {
  const names = files.map(f => Buffer.concat([Buffer.from(f.name, 'latin1'), Buffer.from([0])]));
  const hdr = 36, folder = 8;
  const fileTab = files.reduce((n, f, i) => n + 16 + names[i].length, 0);
  const coffFiles = hdr + folder;
  const dataAt = coffFiles + fileTab;
  const data = Buffer.concat(blocks.map(x => {
    const h = Buffer.alloc(8);
    h.writeUInt16LE(x.data.length, 4);
    h.writeUInt16LE(x.out, 6);
    return Buffer.concat([h, x.data]);
  }));
  const out = Buffer.alloc(dataAt + data.length);
  out.write('MSCF', 0, 'latin1');
  out.writeUInt32LE(out.length, 8);
  out.writeUInt32LE(coffFiles, 16);
  out[24] = 3; out[25] = 1;
  out.writeUInt16LE(1, 26);
  out.writeUInt16LE(files.length, 28);
  out.writeUInt32LE(dataAt, 36);
  out.writeUInt16LE(blocks.length, 40);
  out.writeUInt16LE(1, 42);
  let p = coffFiles, u = 0;
  files.forEach((f, i) => {
    out.writeUInt32LE(f.size, p);
    out.writeUInt32LE(u, p + 4);
    names[i].copy(out, p + 16);
    p += 16 + names[i].length;
    u += f.size;
  });
  data.copy(out, dataAt);
  return out;
}

module.exports = { mkpe, mkelf, mkmacho, zip, cab };
