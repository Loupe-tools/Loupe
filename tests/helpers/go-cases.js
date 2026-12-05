'use strict';
// ════════════════════════════════════════════════════════════════════════════
// go-cases.js — small programs that test where Go's reader finds the build
// info, each with what `go version -m` (debug/buildinfo.Read, Go 1.27.4)
// returned for it.
//
// The `go` field of each case was recorded by running debug/buildinfo.Read
// on exactly these bytes under Go 1.27.4: { err } or { version, path, main,
// deps, settings } (counts). tests/unit/go-binary.test.js checks that Loupe
// reads the same thing, or says that Go reads none. The programs are built
// by tests/helpers/go-builder.js; nothing here runs.
//
//   cases()   [{ name, fmt ('pe' | 'elf' | 'macho'), bytes, go, loupe? }]
//             `loupe` notes where Loupe reads more than Go 1.27 and says
//             so (the Go 1.26 fallback).
// ════════════════════════════════════════════════════════════════════════════

const G = require('./go-builder.js');

const SUM = 'h1:Z5/2g0vPlXbkM2XvQBc3v2a1Nl1x+9W6u5f0Bn3D5Yc=';
const REAL_MOD = G.modText({
  path: 'example.invalid/real/cmd',
  main: ['example.invalid/real', 'v1.0.0', SUM],
  deps: [['example.invalid/dep-a', 'v0.1.0', SUM], ['example.invalid/dep-b', 'v0.2.0', SUM]],
  build: [['-compiler', 'gc'], ['vcs', 'git'], ['vcs.revision', '0123456789abcdef0123456789abcdef01234567']],
});
const REAL = G.inlineHeader('go1.22.5', REAL_MOD);
const DECOY = G.inlineHeader('go1.99.0-decoy', G.modText({ path: 'example.invalid/decoy', main: ['example.invalid/decoy', 'v9.9.9'] }));

const OK = { version: 'go1.22.5', path: 'example.invalid/real/cmd', main: 'example.invalid/real v1.0.0', deps: 2, settings: 3 };
const NOT_GO = { err: 'not a Go executable' };

// A header whose data ends right after it (the segment ends there too).
const ver = (v) => Buffer.concat([G.uvarint(Buffer.byteLength(v)), Buffer.from(v)]);
function header(flags = 0x02) {
  const h = Buffer.alloc(32);
  G.MAGIC.copy(h); h[14] = 8; h[15] = flags;
  return h;
}

// A pre-1.18 header at `va` whose string headers and text follow it.
function pointerBlob(va, mod) {
  const v = Buffer.from('go1.16.15');
  const m = Buffer.from(mod);
  const b = Buffer.alloc(96 + v.length + m.length);
  G.pointerHeader(va + 32, va + 48).copy(b, 0);
  G.goString(va + 96, v.length).copy(b, 32);
  G.goString(va + 96 + v.length, m.length).copy(b, 48);
  v.copy(b, 96);
  m.copy(b, 96 + v.length);
  return b;
}

function cases() {
  const out = [];
  const add = (name, fmt, bytes, go, loupe) => out.push({ name, fmt, bytes: new Uint8Array(bytes), go, loupe });

  for (const [fmt, build] of [['elf', G.elf], ['pe', G.pe], ['macho', G.macho]]) {
    add(fmt + '-plain', fmt, build(REAL).bytes, OK);
    // A decoy at a 16-byte boundary before the real header, outside the
    // data Go searches (in the code).
    add(fmt + '-decoy-in-code', fmt, build(REAL, { textExtra: DECOY }).bytes, OK);
    // An unaligned marker first in the data Go searches: Go loses the
    // offset and reads at the wrong address.
    const unaligned = Buffer.alloc(48); G.MAGIC.copy(unaligned, 1);
    add(fmt + '-unaligned-first', fmt, build(Buffer.concat([unaligned, REAL])).bytes, NOT_GO);
    // Module info whose length runs past the end of its segment.
    add(fmt + '-mod-past-segment', fmt, build(Buffer.concat([header(), ver('go1.22.5'), G.uvarint(4096), Buffer.from(REAL_MOD).subarray(0, 64)])).bytes, NOT_GO);
    // Module text not framed as cmd/go frames it: Go keeps none of it.
    add(fmt + '-unframed', fmt, build(Buffer.concat([header(), ver('go1.22.5'), ver('path\texample.invalid/p\nmod\tm\tv1\n'), Buffer.alloc(16)])).bytes,
      { version: 'go1.22.5', path: '', main: ' ', deps: 0, settings: 0 });
    // Module text Go cannot parse (a dep line of one column).
    const bad = G.modText({ path: 'example.invalid/p', raw: 'dep\tonly-one-column\n' });
    add(fmt + '-parse-error', fmt, build(Buffer.concat([header(), ver('go1.22.5'), G.uvarint(bad.length), bad, Buffer.alloc(16)])).bytes,
      { err: 'could not parse Go build info: line 2: expected 2 or 3 columns; got 1' });
    // An empty version.
    add(fmt + '-empty-version', fmt, build(Buffer.concat([header(), G.uvarint(0), G.uvarint(0), Buffer.alloc(16)])).bytes, NOT_GO);
    // The pre-1.18 layout.
    const va = build(Buffer.alloc(16)).dataVa;
    add(fmt + '-pointer', fmt, build(pointerBlob(va, REAL_MOD)).bytes, { version: 'go1.16.15', path: 'example.invalid/real/cmd', main: 'example.invalid/real v1.0.0', deps: 2, settings: 3 });
  }
  // ELF and Mach-O without the named section: Go 1.27 reads nothing; Go
  // 1.26 and earlier read the first writable segment, and so does Loupe,
  // saying so.
  add('elf-no-section', 'elf', G.elf(REAL, { noSection: true }).bytes, NOT_GO, 'segment');
  add('macho-no-section', 'macho', G.macho(REAL, { noSection: true }).bytes, NOT_GO, 'segment');
  // ELF: a decoy before the section in the same segment; the section
  // decides.
  add('elf-decoy-lead', 'elf', G.elf(REAL, { lead: DECOY }).bytes, OK);
  // ELF: PT_GNU_STACK (address 0, no file bytes) first: Go reads every
  // address through it, and gets nothing.
  add('elf-stack-first', 'elf', G.elf(REAL, { stackFirst: true }).bytes, NOT_GO);
  // ELF: the module length 9 bytes before the end of its segment (Go reads
  // 10 bytes for a length).
  add('elf-short-tail', 'elf', G.elf(Buffer.concat([header(), ver('go1.22.5'), G.uvarint(0)])).bytes, NOT_GO);
  // PE: .data with alignment bits other than 32 bytes: not where Go looks.
  add('pe-data-align16', 'pe', G.pe(REAL, { dataChars: 0xc0500040 }).bytes, NOT_GO);
  add('pe-data-align32', 'pe', G.pe(REAL, { dataChars: 0xc0600040 }).bytes, OK);
  // Mach-O: the section's file offset points at a decoy; Go reads by
  // address.
  { const m = G.macho(REAL, { textExtra: DECOY }); add('macho-secoffset-decoy', 'macho', G.macho(REAL, { textExtra: DECOY, secOffset: m.textOff }).bytes, OK); }
  return out;
}

module.exports = { cases, REAL, DECOY, REAL_MOD, OK, NOT_GO };
