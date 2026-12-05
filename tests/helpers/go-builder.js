'use strict';
// ════════════════════════════════════════════════════════════════════════════
// go-builder.js — Go build info, built byte by byte, and the smallest PE,
// ELF and Mach-O hosts that carry it. Used by the unit tests and by
// scripts/misc/generate_go_examples.js (no Go toolchain needed).
//
//   modText({ path, main, deps, build })   the module info as cmd/go writes
//       it: `path`, `mod`, `dep` and `=>` lines, `build` lines, framed by
//       cmd/go's 16-byte sentinels. main / deps: [path, version, sum?,
//       replace?] with replace = [path, version, sum?].
//   inlineHeader(version, mod)   a Go 1.18+ header: magic, pointer size 8,
//       flags 0x02, padding, then uvarint-prefixed version and module info
//   pointerHeader(versionVa, modVa, { ptrSize, bigEndian })  a pre-1.18
//       header: the addresses of two Go string headers
//   goString(dataVa, len, ptrSize, bigEndian)   a Go string header
//   pe(data, opts), elf(data, opts), macho(data, opts)   hosts whose data
//       section holds `data` at a 16-byte boundary; each returns { bytes,
//       dataOff, dataVa } (dataVa: the address the data section loads at).
//       opts place other bytes before it or elsewhere, or bend the
//       format's own fields (see each).
//
// The hosts run nothing: the PE's entry point returns 0, the ELF's calls
// exit(0), the Mach-O has no entry point.
// ════════════════════════════════════════════════════════════════════════════

const INFO_START = Buffer.from('3077af0c9274080241e1c107e6d618e6', 'hex');
const INFO_END = Buffer.from('f932433186182072008242104116d8f2', 'hex');
const MAGIC = Buffer.from('\xff Go buildinf:', 'latin1');

function uvarint(n) {
  const out = [];
  let v = BigInt(n);
  do {
    let b = Number(v & 0x7fn);
    v >>= 7n;
    if (v) b |= 0x80;
    out.push(b);
  } while (v);
  return Buffer.from(out);
}

function quote(s) {
  return /[\s"`]/.test(s) || s === '' ? JSON.stringify(s) : s;
}

function modText({ path, main, deps = [], build = [], raw = '' } = {}) {
  const lines = [];
  const mod = (word, m) => {
    const [p, v, sum, rep] = m;
    if (rep) {
      lines.push(word + '\t' + p + '\t' + v);
      lines.push('=>\t' + rep[0] + '\t' + rep[1] + '\t' + (rep[2] || ''));
    } else lines.push(word + '\t' + p + '\t' + v + (sum !== undefined ? '\t' + sum : ''));
  };
  if (path) lines.push('path\t' + path);
  if (main) mod('mod', main);
  for (const d of deps) mod('dep', d);
  for (const [k, v] of build) lines.push('build\t' + quote(k) + '=' + quote(v));
  const text = lines.join('\n') + (lines.length ? '\n' : '') + raw;
  return Buffer.concat([INFO_START, Buffer.from(text, 'utf8'), INFO_END]);
}

function inlineHeader(version, mod, { ptrSize = 8, flags = 0x02 } = {}) {
  const hdr = Buffer.alloc(32);
  MAGIC.copy(hdr, 0);
  hdr[14] = ptrSize;
  hdr[15] = flags;
  const v = Buffer.isBuffer(version) ? version : Buffer.from(version, 'utf8');
  const m = Buffer.isBuffer(mod) ? mod : Buffer.from(mod || '', 'utf8');
  return Buffer.concat([hdr, uvarint(v.length), v, uvarint(m.length), m]);
}

function ptr(v, size, big) {
  const b = Buffer.alloc(size);
  if (size === 4) { if (big) b.writeUInt32BE(v); else b.writeUInt32LE(v); }
  else if (big) b.writeBigUInt64BE(BigInt(v)); else b.writeBigUInt64LE(BigInt(v));
  return b;
}

function pointerHeader(versionVa, modVa, { ptrSize = 8, bigEndian = false } = {}) {
  const hdr = Buffer.alloc(16);
  MAGIC.copy(hdr, 0);
  hdr[14] = ptrSize;
  hdr[15] = bigEndian ? 1 : 0;
  return Buffer.concat([hdr, ptr(versionVa, ptrSize, bigEndian), ptr(modVa, ptrSize, bigEndian), Buffer.alloc(16 - 2 * ptrSize)]);
}

function goString(dataVa, len, ptrSize = 8, bigEndian = false) {
  return Buffer.concat([ptr(dataVa, ptrSize, bigEndian), ptr(len, ptrSize, bigEndian)]);
}

const pad = (b, n) => Buffer.concat([b, Buffer.alloc((n - (b.length % n)) % n)]);

// PE32+ console program: .text (xor eax, eax; ret) and .data holding `data`.
// Options: `lead` bytes in .data before `data`, `textExtra` bytes in .text
// at offset 16, `dataChars` the flags of .data.
function pe(data, { lead, textExtra, dataChars = 0xc0000040 } = {}) {
  const fa = 0x200, sa = 0x1000, imageBase = 0x140000000;
  const code = Buffer.from([0x31, 0xc0, 0xc3]);
  const text = pad(textExtra ? Buffer.concat([code, Buffer.alloc(13), textExtra]) : code, fa);
  const leadB = lead ? pad(Buffer.from(lead), 16) : Buffer.alloc(0);
  const body = Buffer.concat([leadB, Buffer.from(data)]);
  const dat = pad(body, fa);
  const dos = Buffer.alloc(64);
  dos.write('MZ', 0, 'latin1');
  dos.writeUInt32LE(0x40, 0x3c);
  const coff = Buffer.alloc(20);
  coff.writeUInt16LE(0x8664, 0); coff.writeUInt16LE(2, 2); coff.writeUInt16LE(0xf0, 16); coff.writeUInt16LE(0x0022, 18);
  const opt = Buffer.alloc(0xf0);
  opt.writeUInt16LE(0x20b, 0);
  opt.writeUInt32LE(text.length, 4); opt.writeUInt32LE(dat.length, 8);
  opt.writeUInt32LE(sa, 16); opt.writeUInt32LE(sa, 20);
  opt.writeBigUInt64LE(BigInt(imageBase), 24);
  opt.writeUInt32LE(sa, 32); opt.writeUInt32LE(fa, 36);
  opt.writeUInt16LE(6, 40); opt.writeUInt16LE(6, 48);
  const dataRva = 2 * sa;
  opt.writeUInt32LE(dataRva + Math.ceil(dat.length / sa) * sa, 56); // SizeOfImage
  opt.writeUInt32LE(fa, 60);                                          // SizeOfHeaders
  opt.writeUInt16LE(3, 68); opt.writeUInt16LE(0x8160, 70);
  opt.writeBigUInt64LE(0x100000n, 72); opt.writeBigUInt64LE(0x1000n, 80);
  opt.writeBigUInt64LE(0x100000n, 88); opt.writeBigUInt64LE(0x1000n, 96);
  opt.writeUInt32LE(16, 108);
  const sec = (name, vsize, rva, rawSize, rawOff, ch) => {
    const s = Buffer.alloc(40);
    s.write(name, 0, 'latin1');
    s.writeUInt32LE(vsize, 8); s.writeUInt32LE(rva, 12); s.writeUInt32LE(rawSize, 16); s.writeUInt32LE(rawOff, 20);
    s.writeUInt32LE(ch, 36);
    return s;
  };
  const secs = Buffer.concat([
    sec('.text', textExtra ? 16 + textExtra.length : 3, sa, text.length, fa, 0x60000020),
    sec('.data', body.length, dataRva, dat.length, fa + text.length, dataChars),
  ]);
  const hdr = pad(Buffer.concat([dos, Buffer.from('PE\0\0', 'latin1'), coff, opt, secs]), fa);
  const bytes = Buffer.concat([hdr, text, dat]);
  return { bytes: new Uint8Array(bytes), dataOff: fa + text.length + leadB.length, dataVa: imageBase + dataRva + leadB.length, textOff: fa };
}

// ELF64 executable, statically linked as Go links: a read-execute PT_LOAD
// (headers and .text, exit(0)), a read-write one (.go.buildinfo holding
// `data`, a page above), and PT_GNU_STACK (not executable). Options:
// `lead` bytes in the read-write segment before .go.buildinfo, `textExtra`
// bytes after the code (16-aligned), `noSection` (the section renamed
// .go.buildinfx), `stackFirst` (PT_GNU_STACK as the first program header).
function elf(data, { lead, textExtra, noSection = false, stackFirst = false } = {}) {
  const base = 0x400000;
  const code = Buffer.from('b83c00000031ff0f05', 'hex');
  const text = textExtra ? Buffer.concat([code, Buffer.alloc((16 - ((64 + 56 * 3 + code.length) % 16)) % 16), textExtra]) : code;
  const phnum = 3;
  const textOff = 64 + 56 * phnum;
  const leadB = lead ? pad(Buffer.from(lead), 16) : Buffer.alloc(0);
  const segOff = (textOff + text.length + 15) & ~15;
  const dataOff = segOff + leadB.length;
  const segVa = base + 0x1000 + segOff;
  const dataVa = segVa + leadB.length;
  const shstr = Buffer.from(noSection ? '\0.text\0.go.buildinfx\0.shstrtab\0' : '\0.text\0.go.buildinfo\0.shstrtab\0', 'latin1');
  const shstrOff = dataOff + data.length;
  const shOff = (shstrOff + shstr.length + 7) & ~7;
  const eh = Buffer.alloc(64);
  Buffer.from('7f454c46020101', 'hex').copy(eh, 0);
  eh.writeUInt16LE(2, 16); eh.writeUInt16LE(0x3e, 18); eh.writeUInt32LE(1, 20);
  eh.writeBigUInt64LE(BigInt(base + textOff), 24); eh.writeBigUInt64LE(64n, 32); eh.writeBigUInt64LE(BigInt(shOff), 40);
  eh.writeUInt16LE(64, 52); eh.writeUInt16LE(56, 54); eh.writeUInt16LE(phnum, 56); eh.writeUInt16LE(64, 58);
  eh.writeUInt16LE(4, 60); eh.writeUInt16LE(3, 62);
  const ph = (type, flags, off, va, size, align) => {
    const p = Buffer.alloc(56);
    p.writeUInt32LE(type, 0); p.writeUInt32LE(flags, 4);
    p.writeBigUInt64LE(BigInt(off), 8); p.writeBigUInt64LE(BigInt(va), 16); p.writeBigUInt64LE(BigInt(va), 24);
    p.writeBigUInt64LE(BigInt(size), 32); p.writeBigUInt64LE(BigInt(size), 40); p.writeBigUInt64LE(BigInt(align), 48);
    return p;
  };
  const loads = [ph(1, 5, 0, base, textOff + text.length, 0x1000), ph(1, 6, segOff, segVa, leadB.length + data.length, 0x1000)];
  const stack = ph(0x6474e551, 6, 0, 0, 0, 16);
  const phdrs = Buffer.concat(stackFirst ? [stack, ...loads] : [...loads, stack]);
  const sh = (name, type, flags, addr, off, size, align) => {
    const x = Buffer.alloc(64);
    x.writeUInt32LE(name, 0); x.writeUInt32LE(type, 4); x.writeBigUInt64LE(BigInt(flags), 8);
    x.writeBigUInt64LE(BigInt(addr), 16); x.writeBigUInt64LE(BigInt(off), 24); x.writeBigUInt64LE(BigInt(size), 32);
    x.writeBigUInt64LE(BigInt(align), 48);
    return x;
  };
  const shdrs = Buffer.concat([
    sh(0, 0, 0, 0, 0, 0, 0),
    sh(1, 1, 6, base + textOff, textOff, text.length, 1),
    sh(7, 1, 3, dataVa, dataOff, data.length, 16),
    sh(21, 3, 0, 0, shstrOff, shstr.length, 1),
  ]);
  const out = Buffer.alloc(shOff + shdrs.length);
  eh.copy(out, 0); phdrs.copy(out, 64); text.copy(out, textOff); leadB.copy(out, segOff); Buffer.from(data).copy(out, dataOff);
  shstr.copy(out, shstrOff); shdrs.copy(out, shOff);
  return { bytes: new Uint8Array(out), dataOff, dataVa, textOff };
}

// Mach-O 64 (arm64) executable: __TEXT (header and __text) and __DATA
// (__go_buildinfo holding `data`). Options: `lead` bytes in __DATA before
// the section, `textExtra` bytes in __TEXT at 0x1000, `noSection` (the
// section renamed __data), `secOffset` (the section's file offset field).
function macho(data, { lead, textExtra, noSection = false, secOffset } = {}) {
  const vmBase = 0x100000000;
  const segText = 72 + 80, segData = 72 + 80;
  const cmds = segText + segData;
  const textOff = (32 + cmds + 15) & ~15;
  const code = Buffer.from('c0035fd6', 'hex');               // ret
  const segOff = 0x4000;
  const leadB = lead ? pad(Buffer.from(lead), 16) : Buffer.alloc(0);
  const dataOff = segOff + leadB.length;
  const end = dataOff + ((data.length + 15) & ~15);
  const b = Buffer.alloc(end);
  b.writeUInt32LE(0xfeedfacf, 0); b.writeUInt32LE(0x0100000c, 4); b.writeUInt32LE(2, 12);
  b.writeUInt32LE(2, 16); b.writeUInt32LE(cmds, 20); b.writeUInt32LE(0x00200085, 24);
  const seg = (o, name, vm, vmsize, fileoff, filesize, prot, sectName, secAddr, secSize, secOff, align, flags) => {
    b.writeUInt32LE(0x19, o); b.writeUInt32LE(72 + 80, o + 4); b.write(name, o + 8, 'latin1');
    b.writeBigUInt64LE(BigInt(vm), o + 24); b.writeBigUInt64LE(BigInt(vmsize), o + 32);
    b.writeBigUInt64LE(BigInt(fileoff), o + 40); b.writeBigUInt64LE(BigInt(filesize), o + 48);
    b.writeUInt32LE(prot, o + 56); b.writeUInt32LE(prot, o + 60); b.writeUInt32LE(1, o + 64);
    const s = o + 72;
    b.write(sectName, s, 'latin1'); b.write(name, s + 16, 'latin1');
    b.writeBigUInt64LE(BigInt(secAddr), s + 32); b.writeBigUInt64LE(BigInt(secSize), s + 40);
    b.writeUInt32LE(secOff, s + 48); b.writeUInt32LE(align, s + 52); b.writeUInt32LE(flags, s + 64);
  };
  seg(32, '__TEXT', vmBase, segOff, 0, segOff, 5, '__text', vmBase + textOff, code.length, textOff, 2, 0x80000400);
  seg(32 + segText, '__DATA', vmBase + segOff, end - segOff, segOff, end - segOff, 3, noSection ? '__data' : '__go_buildinfo', vmBase + dataOff, data.length,
    secOffset === undefined ? dataOff : secOffset, 4, 0);
  code.copy(b, textOff);
  if (textExtra) Buffer.from(textExtra).copy(b, 0x1000);
  leadB.copy(b, segOff);
  Buffer.from(data).copy(b, dataOff);
  return { bytes: new Uint8Array(b), dataOff, dataVa: vmBase + dataOff, textOff: 0x1000 };
}

module.exports = { INFO_START, INFO_END, MAGIC, uvarint, modText, inlineHeader, pointerHeader, goString, pe, elf, macho };
