'use strict';
// macho-risk-signals.test.js — Mach-O risk rows that depend on what kind of
// file it is. Each case is a shape that ordinary Homebrew software has:
// object files, Go programs, crypto tables in `__const`.
//
// The files are built here (header, one LC_SEGMENT_64, optional LC_SYMTAB)
// so each test changes exactly one property.

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const ctx = loadModules([
  'src/constants.js',
  'src/hashes.js',
  'src/mitre.js',
  'src/trusted-cas.js',
  'src/binary-reader.js',
  'src/renderer-helpers.js',
  'src/binary-class.js',
  'src/capabilities.js',
  'src/binary-overlay.js',
  'src/binary-strings.js',
  'src/binary-exports.js',
  'src/renderers/x509-renderer.js',
  'src/util/bytes.js',
  'src/renderers/go-binary.js',
  'src/exe-wrappers.js',
  'src/renderers/macho-renderer.js',
], { expose: ['MachoRenderer'] });

const MH_OBJECT = 1;
const MH_EXECUTE = 2;

// sections: [{ name, seg, data: Uint8Array }]; imports: ['_socket', …]
function buildMacho({ filetype, prot, sections, imports = [] }) {
  const segCmdSize = 72 + 80 * sections.length;
  const symCmdSize = imports.length ? 24 : 0;
  const headerEnd = 32 + segCmdSize + symCmdSize;
  let cursor = (headerEnd + 15) & ~15;
  const placed = sections.map(s => { const off = cursor; cursor += s.data.length; return { ...s, off }; });
  const symoff = cursor;
  const strtab = Buffer.from('\0' + imports.join('\0') + '\0', 'latin1');
  const stroff = symoff + imports.length * 16;
  const total = imports.length ? stroff + strtab.length : cursor;

  const b = new Uint8Array(total);
  const dv = new DataView(b.buffer);
  const str = (off, s) => b.set(Buffer.from(s, 'latin1').subarray(0, 16), off);
  dv.setUint32(0, 0xFEEDFACF, true);
  dv.setUint32(4, 0x0100000C, true);              // CPU_TYPE_ARM64
  dv.setUint32(12, filetype, true);
  dv.setUint32(16, imports.length ? 2 : 1, true); // ncmds
  dv.setUint32(20, segCmdSize + symCmdSize, true);

  let o = 32;
  dv.setUint32(o, 0x19, true);                    // LC_SEGMENT_64
  dv.setUint32(o + 4, segCmdSize, true);
  str(o + 8, filetype === MH_OBJECT ? '' : '__TEXT');
  dv.setBigUint64(o + 32, BigInt(total), true);   // vmsize
  dv.setBigUint64(o + 48, BigInt(total), true);   // filesize
  dv.setUint32(o + 56, prot, true);               // maxprot
  dv.setUint32(o + 60, prot, true);               // initprot
  dv.setUint32(o + 64, sections.length, true);
  placed.forEach((s, i) => {
    const so = o + 72 + i * 80;
    str(so, s.name);
    str(so + 16, s.seg);
    dv.setBigUint64(so + 40, BigInt(s.data.length), true);
    dv.setUint32(so + 48, s.off, true);
    dv.setUint32(so + 64, s.flags || 0, true);
    b.set(s.data, s.off);
  });
  o += segCmdSize;
  if (imports.length) {
    dv.setUint32(o, 0x02, true);                  // LC_SYMTAB
    dv.setUint32(o + 4, 24, true);
    dv.setUint32(o + 8, symoff, true);
    dv.setUint32(o + 12, imports.length, true);
    dv.setUint32(o + 16, stroff, true);
    dv.setUint32(o + 20, strtab.length, true);
    let strx = 1;
    imports.forEach((name, i) => {
      dv.setUint32(symoff + i * 16, strx, true);
      b[symoff + i * 16 + 4] = 0x01;              // N_EXT | N_UNDF
      strx += name.length + 1;
    });
    b.set(strtab, stroff);
  }
  return b.buffer;
}

const analyze = spec => new ctx.MachoRenderer().analyzeForSecurity(buildMacho(spec), 'sample');
const rows = (f, category) => f.riskReasons.filter(r => r.category === category);
const code = n => { const d = new Uint8Array(n); for (let i = 0; i < n; i++) d[i] = i % 7; return d; };
// Deterministic bytes with entropy close to 8 bits.
const noise = n => {
  const d = new Uint8Array(n);
  let x = 0x12345678;
  for (let i = 0; i < n; i++) { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; d[i] = x & 0xFF; }
  return d;
};

test('an object file has one rwx segment by design', () => {
  const text = [{ name: '__text', seg: '__TEXT', data: code(256), flags: 0x80000400 }];
  assert.equal(rows(analyze({ filetype: MH_OBJECT, prot: 7, sections: text }), 'segment').length, 0);
  const exe = rows(analyze({ filetype: MH_EXECUTE, prot: 7, sections: text }), 'segment');
  assert.equal(exe.length, 1);
  assert.equal(exe[0].severity, 'high');
});

test('high entropy is "packed" for code and just data for __const', () => {
  const data = analyze({ filetype: MH_EXECUTE, prot: 5, sections: [
    { name: '__text', seg: '__TEXT', data: code(4096), flags: 0x80000400 },
    { name: '__const', seg: '__TEXT', data: noise(8192) },
  ] });
  assert.equal(rows(data, 'section').map(r => r.severity).join(','), 'low');
  const packed = analyze({ filetype: MH_EXECUTE, prot: 5, sections: [
    { name: '__text', seg: '__TEXT', data: noise(8192), flags: 0x80000400 },
  ] });
  assert.equal(rows(packed, 'section').map(r => r.severity).join(','), 'medium');
});

test('socket + dup2 + exec is a reverse shell in a small C binary, not in a Go program', () => {
  const imports = ['_socket', '_connect', '_dup2', '_execve'];
  const text = { name: '__text', seg: '__TEXT', data: code(256), flags: 0x80000400 };
  const c = rows(analyze({ filetype: MH_EXECUTE, prot: 5, sections: [text], imports }), 'reverse-shell');
  assert.equal(c.map(r => r.severity).join(','), 'high');
  const go = rows(analyze({ filetype: MH_EXECUTE, prot: 5, imports, sections: [
    text, { name: '__gopclntab', seg: '__TEXT', data: code(256) },
  ] }), 'reverse-shell');
  assert.equal(go.map(r => r.severity).join(','), 'low');
});
