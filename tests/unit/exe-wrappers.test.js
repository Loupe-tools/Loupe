'use strict';
// ════════════════════════════════════════════════════════════════════════════
// exe-wrappers.test.js — which wrapper a program is (src/exe-wrappers.js),
// by where its structures sit, and what the analysis says of a payload it
// did not unpack (src/exe-contents.js, the `wrapper` facts).
//
// Each kind is built byte by byte where its own stub reads it, then:
//   • the marker at the wrong place (inside a section's data, a resource of
//     another name, past the start of the bytes after the image) names
//     nothing: a signature is not a wrapper;
//   • its header cut at every byte, and its sizes and offsets lying, never
//     throw, never name a payload outside the file, and say what is broken;
//   • two wrappers' structures in one file are both named;
//   • markers repeated over megabytes cost a bounded, linear walk;
//   • a program over its size limit is read from a bounded slice only.
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const zlib = require('node:zlib');
const crypto = require('node:crypto');
const { loadModules } = require('../helpers/load-bundle.js');
const P = require('../helpers/pe-builder.js');

const ctx = loadModules([
  'src/constants.js', 'src/hashes.js', 'src/mitre.js', 'src/trusted-cas.js', 'src/binary-reader.js',
  'src/renderer-helpers.js', 'src/binary-class.js', 'src/capabilities.js', 'src/binary-overlay.js',
  'src/binary-strings.js', 'src/binary-exports.js', 'src/renderers/x509-renderer.js', 'src/util/bytes.js',
  'src/inner-files.js', 'src/file-format.js', 'src/renderer-registry.js', 'src/renderers/go-binary.js',
  'vendor/pako.min.js', 'src/decompressor.js', 'src/util/cipher.js', 'src/renderers/python-marshal.js', 'src/renderers/python-packed.js',
  'src/renderers/autoit-script.js', 'src/renderers/dotnet-metadata.js', 'src/renderers/dotnet-resources.js', 'src/renderers/dotnet-assembly.js',
  'src/exe-wrappers.js', 'src/exe-contents.js', 'src/renderers/pe-renderer.js', 'src/renderers/elf-renderer.js', 'src/renderers/macho-renderer.js',
  'src/report-facts.js',
], { expose: ['PeRenderer', 'ElfRenderer', 'MachoRenderer', 'ExeWrappers', 'ExeContents', 'ReportFacts', 'PARSER_LIMITS'] });
const { PeRenderer, ElfRenderer, ExeWrappers, ExeContents, ReportFacts } = ctx;

const plain = (x) => JSON.parse(JSON.stringify(x === undefined ? null : x));
const ab = (b) => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
const rnd = (n, seed) => {
  const out = Buffer.alloc(n);
  for (let i = 0, k = 0; i < n; k++) {
    const h = crypto.createHash('sha256').update('w:' + (seed || 0) + ':' + k).digest();
    h.copy(out, i);
    i += h.length;
  }
  return out;
};
const crc32 = (b) => zlib.crc32(b) >>> 0;

// ── A PE32 with the sections, resources and overlay a case needs ──────────
// sections: [{ name, data, chars, vsize }] (raw data, file-aligned in
// order); `entry`: [section index, offset in it]; `rsrc`: a
// P.resources() tree, appended as a last .rsrc section; `overlay` bytes
// past the image.
const FA = 0x200, SA = 0x1000;
const align = (n, a) => Math.ceil(n / a) * a;
function mkpe(o) {
  const secs = (o.sections || [{ name: '.text', data: Buffer.from([0xC3]), chars: 0x60000020 }]).slice();
  const nsec = secs.length + (o.rsrc ? 1 : 0);
  let raw = FA, va = SA;
  const placed = secs.map((s) => {
    const rs = align(Math.max(1, s.data.length), FA);
    const p = { name: s.name, data: s.data, chars: s.chars === undefined ? 0x40000040 : s.chars, raw, rawSize: s.rawSize !== undefined ? s.rawSize : rs, va, vsize: s.vsize !== undefined ? s.vsize : Math.max(1, s.data.length) };
    raw += rs; va += align(Math.max(rs, p.vsize), SA);
    return p;
  });
  let rsrc = null;
  if (o.rsrc) {
    const buf = P.resources(o.rsrc)(va);
    rsrc = { name: '.rsrc', data: buf, chars: 0x40000040, raw, rawSize: align(buf.length, FA), va, vsize: buf.length };
    placed.push(rsrc);
    raw += rsrc.rawSize; va += align(rsrc.rawSize, SA);
  }
  const imageEnd = raw;
  const ov = o.overlay || Buffer.alloc(0);
  const b = Buffer.alloc(imageEnd + ov.length);
  b.write('MZ', 0, 'latin1');
  b.writeUInt32LE(0x40, 0x3C);
  b.write('PE\0\0', 0x40, 'latin1');
  const coff = 0x44;
  b.writeUInt16LE(0x14C, coff);
  b.writeUInt16LE(nsec, coff + 2);
  b.writeUInt16LE(0xE0, coff + 16);
  b.writeUInt16LE(0x0102, coff + 18);
  const opt = coff + 20;
  b.writeUInt16LE(0x10B, opt);
  const [ei, eo] = o.entry || [0, 0];
  b.writeUInt32LE(placed[ei].va + eo, opt + 16);
  b.writeUInt32LE(0x400000, opt + 28);
  b.writeUInt32LE(SA, opt + 32);
  b.writeUInt32LE(FA, opt + 36);
  b.writeUInt16LE(6, opt + 40);
  b.writeUInt16LE(6, opt + 48);
  b.writeUInt32LE(va, opt + 56);
  b.writeUInt32LE(FA, opt + 60);
  b.writeUInt16LE(2, opt + 68);
  b.writeUInt32LE(16, opt + 92);
  if (rsrc) { b.writeUInt32LE(rsrc.va, opt + 96 + 16); b.writeUInt32LE(rsrc.data.length, opt + 96 + 20); }
  placed.forEach((s, i) => {
    const p = opt + 0xE0 + 40 * i;
    b.write(s.name, p, 'latin1');
    b.writeUInt32LE(s.vsize, p + 8);
    b.writeUInt32LE(s.va, p + 12);
    b.writeUInt32LE(s.rawSize, p + 16);
    b.writeUInt32LE(s.rawSize ? s.raw : 0, p + 20);
    b.writeUInt32LE(s.chars, p + 36);
    if (s.rawSize) s.data.copy(b, s.raw);
  });
  ov.copy(b, imageEnd);
  return { bytes: b, imageEnd, sections: placed };
}
const code = (bytes) => ({ name: '.text', data: Buffer.from(bytes || [0xC3]), chars: 0x60000020 });
const rdata = (data, name) => ({ name: name || '.rdata', data, chars: 0x40000040 });

function analyse(bytes, name) {
  const t0 = Date.now();
  const f = new PeRenderer().analyzeForSecurity(ab(bytes), name || 'x.exe');
  f._ms = Date.now() - t0;
  return f;
}
const kinds = (f) => (f.exeInfo && f.exeInfo.wrappers || []).map(w => w.kind).sort().join(',');
const wrapper = (f, kind) => (f.exeInfo && f.exeInfo.wrappers || []).find(w => w.kind === kind);
const incomplete = (f) => (f.incomplete || []).map(x => x.severity + ' ' + x.what + ' (' + x.why + ')');
const identifyPe = (bytes) => {
  const r = new PeRenderer();
  const pe = r._parse(bytes);
  const o = r._computeOverlayStart(pe);
  return ExeWrappers.identify(bytes, pe, 'pe', { overlay: o > 0 && o < bytes.length ? [o, bytes.length] : null });
};

// ── Builders of each kind's structures ────────────────────────────────────
function nsisFirstHeader(total, hlen, flags) {
  const h = Buffer.alloc(28);
  h.writeUInt32LE(flags || 0, 0);
  h.writeUInt32LE(0xDEADBEEF, 4);
  h.write('NullsoftInst', 8, 'latin1');
  h.writeUInt32LE(hlen === undefined ? 4096 : hlen, 20);
  h.writeUInt32LE(total, 24);
  return h;
}
function nsisPayload(body) {
  const data = body || Buffer.concat([Buffer.from([0x5D, 0, 0, 0x80, 0]), rnd(2000, 'nsis')]);
  return Buffer.concat([nsisFirstHeader(28 + data.length), data]);
}
function sevenZ(size, opts) {
  const o = opts || {};
  const b = Buffer.alloc(32 + (size || 64));
  Buffer.from([0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0, 4]).copy(b, 0);
  b.writeBigUInt64LE(BigInt(o.nextOff !== undefined ? o.nextOff : (size || 64) - 8), 12);
  b.writeBigUInt64LE(BigInt(o.nextSize !== undefined ? o.nextSize : 8), 20);
  b.writeUInt32LE(o.badCrc ? 1 : crc32(b.subarray(12, 32)), 8);
  return b;
}
function rar5(opts) {
  const o = opts || {};
  const sig = Buffer.from('Rar!\x1a\x07\x01\x00', 'latin1');
  const hdr = Buffer.from([0x01, 0x00, 0x00]);          // type 1 (main), flags 0, archive flags 0
  const sz = Buffer.from([hdr.length]);
  const body = Buffer.concat([sz, hdr]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32LE(o.badCrc ? 0 : crc32(body), 0);
  return Buffer.concat([sig, crc, body, rnd(256, 'rar')]);
}
function cab(opts) {
  const o = opts || {};
  const size = o.size || 200;
  const b = Buffer.alloc(size);
  b.write('MSCF', 0, 'latin1');
  b.writeUInt32LE(o.cbCabinet !== undefined ? o.cbCabinet : size, 8);
  b.writeUInt32LE(44, 16);
  b[24] = 3; b[25] = 1;
  b.writeUInt16LE(1, 26);
  b.writeUInt16LE(1, 28);
  b.writeUInt16LE(o.method !== undefined ? o.method : 1, 36 + 6);
  return b;
}
function innoTable(v, total, off0, off1, badCrc) {
  const id = Buffer.from([0x72, 0x44, 0x6C, 0x50, 0x74, 0x53, 0xCD, 0xE6, 0xD7, 0x7B, 0x0B, 0x2A]);
  let t;
  if (v === 1) {
    t = Buffer.alloc(44);
    id.copy(t, 0);
    t.writeUInt32LE(1, 12); t.writeUInt32LE(total, 16); t.writeUInt32LE(0, 20); t.writeUInt32LE(0, 24); t.writeUInt32LE(0, 28);
    t.writeUInt32LE(off0, 32); t.writeUInt32LE(off1, 36);
    t.writeUInt32LE(badCrc ? 0 : crc32(t.subarray(0, 40)), 40);
  } else {
    t = Buffer.alloc(64);
    id.copy(t, 0);
    t.writeUInt32LE(2, 12); t.writeBigUInt64LE(BigInt(total), 16);
    t.writeBigUInt64LE(BigInt(off0), 40); t.writeBigUInt64LE(BigInt(off1), 48);
    t.writeUInt32LE(badCrc ? 0 : crc32(t.subarray(0, 60)), 60);
  }
  return t;
}
const rc = (name, data, type) => ({ type: type === undefined ? 10 : type, names: [{ name, langs: [{ lang: 1033, data }] }] });

// ── Installers ────────────────────────────────────────────────────────────

test('NSIS: the firstheader where the stub reads it; solid LZMA named', () => {
  const { bytes, imageEnd } = mkpe({ overlay: nsisPayload() });
  const f = analyse(bytes);
  assert.equal(kinds(f), 'nsis');
  const w = wrapper(f, 'nsis');
  assert.equal(w.payload.offset, imageEnd);
  assert.equal(w.payload.method, 'LZMA (solid)');
  assert.equal(w.unpacked, 'no');
  assert.ok(incomplete(f).some(x => x.startsWith('info the payload of the NSIS installer was not unpacked')), incomplete(f).join('\n'));
  // The report: one `wrapper` group.
  const facts = ReportFacts.collect(f, {});
  const g = facts.groups.filter(x => x.key === 'wrapper');
  assert.equal(g.length, 1);
  const pairs = Object.fromEntries(g[0].pairs);
  assert.equal(pairs.Kind, 'nsis');
  assert.equal(pairs.Unpacked, 'no');
  assert.ok(pairs.Payload.includes('bytes at byte ' + imageEnd));
});

test('NSIS: at the first 512-byte boundary past the image; not at any other place', () => {
  const pad = Buffer.alloc(0x100);
  const a = mkpe({ overlay: Buffer.concat([pad, nsisPayload()]) });
  // The image ends at a 512 boundary already: 0x100 in is no boundary.
  assert.equal(kinds(analyse(a.bytes)), '');
  // A firstheader inside a section's data, as an archive tool's DLL holds it.
  const b = mkpe({ sections: [code(), rdata(Buffer.concat([rnd(64, 1), nsisPayload(), rnd(64, 2)]))] });
  assert.equal(kinds(analyse(b.bytes)), '');
  // Two boundaries past: no.
  const c = mkpe({ overlay: Buffer.concat([Buffer.alloc(1024), nsisPayload()]) });
  assert.equal(kinds(analyse(c.bytes)), '');
});

test('NSIS: the firstheader cut at every byte, and lying lengths', () => {
  const { bytes, imageEnd } = mkpe({ overlay: nsisPayload() });
  for (let k = 0; k <= 40; k++) {
    const cut = bytes.subarray(0, imageEnd + k);
    const hits = identifyPe(Buffer.from(cut));
    const n = hits.find(h => h.kind === 'nsis');
    if (k < 28) assert.equal(n, undefined, 'cut at ' + k);
    if (n) {
      assert.ok(n.payload.offset + n.payload.size <= cut.length, 'payload inside the file at ' + k);
      assert.ok(n.broken, 'cut at ' + k + ' is said broken');
    }
  }
  // Flags with unknown bits; a zero header length: not NSIS.
  for (const [flags, hlen] of [[0x10, 4096], [0, 0], [0xFFFFFFFF, 4096]]) {
    const ov = Buffer.concat([nsisFirstHeader(1000, hlen, flags), rnd(1000, 3)]);
    assert.equal(kinds(analyse(mkpe({ overlay: ov }).bytes)), '', 'flags ' + flags + ' hlen ' + hlen);
  }
  // A total that runs past the file: named, broken, medium, payload clipped.
  const ov = Buffer.concat([nsisFirstHeader(0xFFFFFF00), rnd(300, 4)]);
  const f = analyse(mkpe({ overlay: ov }).bytes);
  const w = wrapper(f, 'nsis');
  assert.ok(w && w.broken);
  assert.ok(w.payload.size <= ov.length);
  assert.ok(incomplete(f).some(x => x.startsWith('medium the payload of the NSIS installer')), incomplete(f).join('\n'));
});

test('NSIS: a non-solid payload is walked block by block, within its cap', () => {
  // 1-byte blocks, far more than the walk reads: bounded.
  const blocks = [];
  const hdr = Buffer.alloc(4 + 100);
  hdr.writeUInt32LE((0x80000000 | 100) >>> 0, 0);
  blocks.push(hdr);
  for (let i = 0; i < 200000; i++) { const x = Buffer.alloc(5); x.writeUInt32LE(1, 0); blocks.push(x); }
  const data = Buffer.concat(blocks);
  const ov = Buffer.concat([nsisFirstHeader(28 + data.length, 4096), data]);
  const t0 = Date.now();
  const f = analyse(mkpe({ overlay: ov }).bytes);
  assert.equal(kinds(f), 'nsis');
  assert.match(wrapper(f, 'nsis').payload.method, /not solid/);
  assert.ok(Date.now() - t0 < 5000);
});

test('Inno Setup: the offset table in RCDATA 11111, its CRC, the version where it points', () => {
  for (const v of [1, 2]) {
    // The setup data at a known offset past the image.
    const probe = mkpe({ rsrc: [rc(11111, Buffer.alloc(64))], overlay: Buffer.alloc(16) });
    const off1 = probe.imageEnd;
    const off0 = off1 + 4096;
    const ov = Buffer.alloc(8192);
    ov.write('zlb\x1a', 0, 'latin1');
    ov.write('Inno Setup Setup Data (6.4.1) (u)', 4096, 'latin1');
    const table = innoTable(v, off1 + ov.length, off0, off1);
    const { bytes } = mkpe({ rsrc: [rc(11111, Buffer.concat([table, Buffer.alloc(64 - table.length > 0 ? 64 - table.length : 0)]))], overlay: ov });
    const f = analyse(bytes);
    assert.equal(kinds(f), 'inno', 'table version ' + v);
    const w = wrapper(f, 'inno');
    assert.equal(w.version, '6.4.1 (Unicode)');
    assert.equal(w.payload.offset, off1);
    assert.equal(f.peInfo.installerType, 'Inno Setup');
    // The CRC wrong: nothing.
    const bad = mkpe({ rsrc: [rc(11111, innoTable(v, off1 + ov.length, off0, off1, true))], overlay: ov });
    assert.equal(kinds(analyse(bad.bytes)), '', 'bad CRC, table version ' + v);
    // Offsets past the file: named, broken.
    const lie = mkpe({ rsrc: [rc(11111, innoTable(v, 0xFFFFFFF0, 0xFFFFFF00, off1))], overlay: ov });
    const fl = analyse(lie.bytes);
    assert.ok(wrapper(fl, 'inno') && wrapper(fl, 'inno').broken, 'lying offsets, version ' + v);
    assert.ok(wrapper(fl, 'inno').payload.offset + wrapper(fl, 'inno').payload.size <= lie.bytes.length);
  }
  // The table in another resource, or the "zlb" chunk signature and the
  // version string in a section: nothing.
  const t = innoTable(1, 100, 50, 60);
  assert.equal(kinds(analyse(mkpe({ rsrc: [rc(11112, t)] }).bytes)), '');
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(Buffer.concat([t, Buffer.from('zlb\x1aidska32\x1aInno Setup Setup Data (5.5.0)')]))] }).bytes)), '');
});

test('WiX Burn: the .wixburn section and a cabinet where the stub ends', () => {
  const sec = Buffer.alloc(0x40);
  const probe = mkpe({ sections: [code(), rdata(sec, '.wixburn')], overlay: Buffer.alloc(8) });
  const stub = probe.imageEnd;
  const c1 = cab({ size: 300 }), c2 = cab({ size: 500, method: 0x1503 });
  sec.writeUInt32LE(0x00F14300, 0); sec.writeUInt32LE(2, 4); sec.writeUInt32LE(stub, 24);
  sec.writeUInt32LE(1, 40); sec.writeUInt32LE(2, 44); sec.writeUInt32LE(300, 48); sec.writeUInt32LE(500, 52);
  const { bytes } = mkpe({ sections: [code(), rdata(sec, '.wixburn')], overlay: Buffer.concat([c1, c2]) });
  const f = analyse(bytes);
  assert.equal(kinds(f), 'wix-burn');
  const w = wrapper(f, 'wix-burn');
  assert.equal(w.payload.offset, stub);
  assert.equal(w.payload.size, 800);
  assert.match(w.payload.method, /UX: MSZIP; attached 1: LZX:21/);
  // A cabinet at the overlay that is Burn's is not a cabinet SFX too.
  assert.ok(!wrapper(f, 'cab-sfx'));
  // Lying: the stub size past the file; a container count of 0 or huge.
  const lie = Buffer.from(sec); lie.writeUInt32LE(0x7FFFFFFF, 24);
  const fl = analyse(mkpe({ sections: [code(), rdata(lie, '.wixburn')], overlay: Buffer.concat([c1, c2]) }).bytes);
  assert.ok(wrapper(fl, 'wix-burn').broken);
  for (const n of [0, 100000]) {
    const x = Buffer.from(sec); x.writeUInt32LE(n, 44);
    assert.ok(!wrapper(analyse(mkpe({ sections: [code(), rdata(x, '.wixburn')], overlay: Buffer.concat([c1, c2]) }).bytes), 'wix-burn'), 'count ' + n);
  }
  // ".wixburn" as a string in code: nothing.
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(Buffer.from('.wixburn\0\x00\x43\xf1\x00'))] }).bytes)), '');
});

test('Installers named at the start or end of the bytes past the image only', () => {
  const cases = [
    ['installshield', Buffer.concat([Buffer.from('InstallShield\0', 'latin1'), rnd(200, 5)])],
    ['installshield', Buffer.concat([Buffer.from('ISSetupStream\0', 'latin1'), rnd(200, 6)])],
    ['setup-factory', Buffer.concat([Buffer.from([0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7]), rnd(200, 7)])],
    ['advanced-installer', Buffer.concat([rnd(400, 8), Buffer.from('ADVINSTSFX', 'latin1'), Buffer.alloc(20)])],
    ['qt-ifw', Buffer.concat([rnd(400, 9), Buffer.from('b2d4d1991c0a63c2', 'hex')])],
  ];
  for (const [k, ov] of cases) {
    assert.equal(kinds(analyse(mkpe({ overlay: ov }).bytes)), k, k);
    // The same bytes inside a section: nothing.
    assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(ov)] }).bytes)), '', k + ' in a section');
    // Moved one byte into the overlay (start markers) / one byte off the end.
    const moved = k === 'advanced-installer' || k === 'qt-ifw' ? Buffer.concat([ov, Buffer.alloc(k === 'qt-ifw' ? 1 : 70)]) : Buffer.concat([Buffer.alloc(1), ov]);
    assert.equal(kinds(analyse(mkpe({ overlay: moved }).bytes)), '', k + ' moved');
  }
});

test('Squirrel: a ZIP in resource DATA/131; IExpress: CABINET beside RUNPROGRAM', () => {
  const zip = Buffer.concat([Buffer.from('PK\x03\x04', 'latin1'), rnd(400, 10)]);
  assert.equal(kinds(analyse(mkpe({ rsrc: [{ type: 'DATA', names: [{ name: 131, langs: [{ lang: 0, data: zip }] }] }] }).bytes)), 'squirrel');
  assert.equal(kinds(analyse(mkpe({ rsrc: [{ type: 'DATA', names: [{ name: 132, langs: [{ lang: 0, data: zip }] }] }] }).bytes)), '');
  const run = Buffer.from('setup.exe /q\0', 'latin1');
  const f = analyse(mkpe({ rsrc: [{ type: 10, names: [{ name: 'CABINET', langs: [{ lang: 0, data: cab({ method: 0x1503 }) }] }, { name: 'RUNPROGRAM', langs: [{ lang: 0, data: run }] }] }] }).bytes);
  assert.equal(kinds(f), 'iexpress');
  const w = wrapper(f, 'iexpress');
  assert.deepEqual(plain(w.info), [['Runs', 'setup.exe /q']]);
  assert.match(w.payload.method, /LZX:21/);
  // No RUNPROGRAM, or a CABINET that is no cabinet: nothing.
  assert.equal(kinds(analyse(mkpe({ rsrc: [rc('CABINET', cab())] }).bytes)), '');
  assert.equal(kinds(analyse(mkpe({ rsrc: [{ type: 10, names: [{ name: 'CABINET', langs: [{ lang: 0, data: rnd(300, 11) }] }, { name: 'RUNPROGRAM', langs: [{ lang: 0, data: run }] }] }] }).bytes)), '');
});

// ── Self-extractors ───────────────────────────────────────────────────────

test('7z SFX: a 7z whose start header CRC holds at the start of the overlay, or after its configuration', () => {
  const z = sevenZ(200);
  assert.equal(kinds(analyse(mkpe({ overlay: z }).bytes)), '7z-sfx');
  const cfg = Buffer.from(';!@Install@!UTF-8!\nRunProgram="setup.exe"\n;!@InstallEnd@!\n', 'latin1');
  const f = analyse(mkpe({ overlay: Buffer.concat([cfg, z]) }).bytes);
  assert.equal(kinds(f), '7z-sfx');
  assert.match(wrapper(f, '7z-sfx').evidence.join(' '), /configuration block/);
  // The CRC wrong; a byte before it; a configuration with no end; a 7z
  // signature inside a DLL's data: nothing.
  assert.equal(kinds(analyse(mkpe({ overlay: sevenZ(200, { badCrc: true }) }).bytes)), '');
  assert.equal(kinds(analyse(mkpe({ overlay: Buffer.concat([Buffer.alloc(1), z]) }).bytes)), '');
  assert.equal(kinds(analyse(mkpe({ overlay: Buffer.concat([Buffer.from(';!@Install@!UTF-8!\nTitle="x"\n'), Buffer.alloc(70000, 0x41), z]) }).bytes)), '');
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(Buffer.concat([z, sevenZ(64)]))] }).bytes)), '');
  // Lying sizes: past the file (and past 2^53): named, broken, inside the file.
  for (const [nextOff, nextSize] of [[1e9, 10], [2 ** 60, 10], [10, 2 ** 60]]) {
    const big = BigInt(nextOff) > 0n ? sevenZ(64, { nextOff, nextSize }) : null;
    const g = analyse(mkpe({ overlay: big }).bytes);
    const w = wrapper(g, '7z-sfx');
    assert.ok(w && w.broken, 'lying sizes ' + nextOff + ' / ' + nextSize);
    assert.ok(w.payload.offset + w.payload.size <= mkpe({ overlay: big }).bytes.length);
  }
});

test('7z SFX past a COFF symbol table at the image\'s end; nowhere else in the bytes past it', () => {
  const z = sevenZ(200);
  const sym = Buffer.alloc(18 * 3 + 4 + 12);
  sym.writeUInt32LE(4 + 12, 18 * 3);
  const probe = mkpe({ overlay: Buffer.concat([sym, z]) });
  const b = Buffer.from(probe.bytes);
  b.writeUInt32LE(probe.imageEnd, 0x44 + 8);
  b.writeUInt32LE(3, 0x44 + 12);
  const hits = identifyPe(b);
  const w = hits.find(h => h.kind === '7z-sfx');
  assert.ok(w, JSON.stringify(plain(hits)));
  assert.equal(w.payload.offset, probe.imageEnd + sym.length);
  // A string table whose size runs past the file: not a place to look.
  const c = Buffer.from(b); c.writeUInt32LE(0x7FFFFFFF, probe.imageEnd + 18 * 3);
  assert.ok(!identifyPe(c).some(h => h.kind === '7z-sfx'));
  // Without the symbol table, the same bytes: the 7z is not where a stub reads it.
  assert.ok(!identifyPe(probe.bytes).some(h => h.kind === '7z-sfx'));
});

test('RAR SFX: RAR5 with its main header CRC; RAR 4 with its CRC16', () => {
  assert.equal(kinds(analyse(mkpe({ overlay: rar5() }).bytes)), 'rar-sfx');
  assert.equal(kinds(analyse(mkpe({ overlay: rar5({ badCrc: true }) }).bytes)), '');
  const m = Buffer.alloc(13);
  m[2] = 0x73; m.writeUInt16LE(13, 5);
  m.writeUInt16LE(crc32(m.subarray(2, 13)) & 0xFFFF, 0);
  const r4 = Buffer.concat([Buffer.from('Rar!\x1a\x07\x00', 'latin1'), m, rnd(100, 12)]);
  assert.equal(kinds(analyse(mkpe({ overlay: r4 }).bytes)), 'rar-sfx');
  // A header size that runs past the file; a vint that never ends.
  const lie = rar5(); lie[12] = 0xFF; lie[13] = 0xFF; lie[14] = 0x7F;
  assert.equal(kinds(analyse(mkpe({ overlay: lie }).bytes)), '');
  const endless = Buffer.concat([Buffer.from('Rar!\x1a\x07\x01\x00', 'latin1'), Buffer.alloc(4), Buffer.alloc(64, 0xFF)]);
  assert.equal(kinds(analyse(mkpe({ overlay: endless }).bytes)), '');
});

test('Cabinet and ZIP self-extractors', () => {
  assert.equal(kinds(analyse(mkpe({ overlay: cab() }).bytes)), 'cab-sfx');
  // A header whose cabinet size is smaller than its own records: nothing.
  assert.equal(kinds(analyse(mkpe({ overlay: cab({ cbCabinet: 20 }) }).bytes)), '');
  // An appended ZIP alone (a launcher's script) is a file inside, not an SFX.
  const zip = Buffer.from('504b0304140000000000000000000000000000000000000000000100000061' + '78' + '504b01021400140000000000000000000000000000000000000000000100000000000000000000000000000061' + '504b0506000000000100010030000000210000000000', 'hex');
  assert.equal(kinds(analyse(mkpe({ overlay: zip }).bytes)), '');
});

// ── Packers ───────────────────────────────────────────────────────────────

test('Packers: section names with the entry point in them, or the code at the entry point', () => {
  // UPX: UPX0 without bytes in the file, the entry point in UPX1.
  const upx = mkpe({ sections: [{ name: 'UPX0', data: Buffer.alloc(0), rawSize: 0, vsize: 0x10000, chars: 0xE0000080 }, { name: 'UPX1', data: Buffer.from([0x60, 0xBE]), chars: 0xE0000040 }], entry: [1, 0] });
  assert.equal(kinds(analyse(upx.bytes)), 'upx');
  // The names, the entry point elsewhere: the name alone (the view's row) names no packer.
  const upxNamed = mkpe({ sections: [code(), { name: 'UPX0', data: Buffer.alloc(16), chars: 0x40000040 }, { name: 'UPX1', data: Buffer.alloc(16), chars: 0x40000040 }], entry: [0, 0] });
  const fu = analyse(upxNamed.bytes);
  assert.equal(kinds(fu), '');
  assert.ok(fu.peInfo.sections.some(s => s.packerMatch === 'UPX Packer'), 'the section-name label stays');
  // PECompact by the text in its entry code; FSG by its entry bytes.
  const pec = [0xB8, 0, 0, 0, 0, 0x50, 0x64, 0xFF, 0x35, 0, 0, 0, 0, 0x64, 0x89, 0x25, 0, 0, 0, 0, 0x33, 0xC0, 0x89, 0x08].concat([...Buffer.from('PECompact2\0')]);
  assert.equal(kinds(analyse(mkpe({ sections: [code(pec)] }).bytes)), 'pecompact');
  const fsg = [0x87, 0x25, 1, 2, 3, 4, 0x61, 0x94, 0x55, 0xA4, 0xB6, 0x80, 0xFF, 0x13];
  assert.equal(kinds(analyse(mkpe({ sections: [code(fsg)] }).bytes)), 'fsg');
  // The same bytes not at the entry point: nothing.
  assert.equal(kinds(analyse(mkpe({ sections: [code([0xC3].concat(fsg))] }).bytes)), '');
  for (const [k, names] of [['mpress', ['.MPRESS1', '.MPRESS2']], ['vmprotect', ['.vmp0', '.vmp1']], ['themida', ['.themida', '.boot']], ['enigma', ['.enigma1', '.enigma2']], ['nspack', ['.nsp0', '.nsp1']], ['aspack', ['.aspack', '.adata']], ['petite', ['.petite', '.x']]]) {
    const secs = names.map(n => ({ name: n, data: Buffer.from([0xC3]), chars: 0xE0000040 }));
    assert.equal(kinds(analyse(mkpe({ sections: secs, entry: [0, 0] }).bytes)), k, k);
    assert.equal(kinds(analyse(mkpe({ sections: [code()].concat(secs), entry: [0, 0] }).bytes)), '', k + ' with the entry point elsewhere');
  }
  // An entry point past the file, or in no section: nothing, no throw.
  const far = mkpe({ sections: [code()], entry: [0, 0x7FFFFFF0] });
  assert.equal(kinds(analyse(far.bytes)), '');
});

test('UPX in an ELF: loader info after the program headers, the pack header at the end', () => {
  const b = Buffer.alloc(0x400);
  b.write('\x7fELF', 0, 'latin1'); b[4] = 2; b[5] = 1; b[6] = 1;
  b.writeUInt16LE(2, 16); b.writeUInt16LE(0x3E, 18); b.writeUInt32LE(1, 20);
  b.writeBigUInt64LE(0x400100n, 24); b.writeBigUInt64LE(64n, 32);
  b.writeUInt16LE(64, 52); b.writeUInt16LE(56, 54); b.writeUInt16LE(1, 56);
  // PT_LOAD over the file.
  b.writeUInt32LE(1, 64); b.writeUInt32LE(5, 68); b.writeBigUInt64LE(0n, 72); b.writeBigUInt64LE(0x400000n, 80);
  b.writeBigUInt64LE(0x400n, 96); b.writeBigUInt64LE(0x400n, 104);
  // l_info at 64 + 56: checksum, "UPX!", size, version 14, format 22.
  b.write('UPX!', 124, 'latin1'); b.writeUInt16LE(0x100, 128); b[130] = 14; b[131] = 22;
  b.write('$Id: UPX 4.22 Copyright', 0x200, 'latin1');
  b.write('UPX!', 0x400 - 36, 'latin1'); b[0x400 - 32] = 14; b[0x400 - 31] = 22; b[0x400 - 30] = 8; b[0x400 - 29] = 10;
  const f = new ElfRenderer().analyzeForSecurity(ab(b), 'x');
  const w = (f.exeInfo.wrappers || []).find(x => x.kind === 'upx');
  assert.ok(w, JSON.stringify(plain(f.exeInfo.wrappers)));
  assert.equal(w.version, '4.22');
  assert.equal(w.payload.method, 'NRV2E');
  // Neither in place: nothing.
  const c = Buffer.from(b); c.fill(0, 120, 132); c.fill(0, 0x400 - 36, 0x400);
  assert.ok(!(new ElfRenderer().analyzeForSecurity(ab(c), 'x').exeInfo.wrappers || []).some(x => x.kind === 'upx'));
});

// ── Bundles ───────────────────────────────────────────────────────────────

function bunSection(len, lie) {
  const graph = Buffer.concat([rnd(len - 48, 13), Buffer.alloc(32), Buffer.from('\n---- Bun! ----\n', 'latin1')]);
  graph.writeBigUInt64LE(BigInt(len - 48), len - 48);
  const s = Buffer.alloc(8 + len);
  s.writeBigUInt64LE(BigInt(lie !== undefined ? lie : len), 0);
  graph.copy(s, 8);
  return s;
}
test('Bun: the .bun section, its length and trailer checked', () => {
  const f = analyse(mkpe({ sections: [code(), rdata(bunSection(1000), '.bun')] }).bytes);
  assert.equal(kinds(f), 'bun');
  assert.equal(wrapper(f, 'bun').payload.size, 1000);
  // A length past the section, past 2^53, short of the trailer: nothing.
  for (const lie of [5000, 2 ** 60, 999]) assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(bunSection(1000, lie), '.bun')] }).bytes)), '', 'length ' + lie);
  // Bun's trailer as a string in another section: nothing.
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(bunSection(1000))] }).bytes)), '');
});

test('Node.js SEA, nexe, Deno: their blob or trailer, each field checked', () => {
  const blob = Buffer.concat([Buffer.from([0x20, 0xDA, 0x43, 0x01]), rnd(100, 14)]);
  assert.equal(kinds(analyse(mkpe({ rsrc: [rc('NODE_SEA_BLOB', blob)] }).bytes)), 'node-sea');
  assert.equal(kinds(analyse(mkpe({ rsrc: [rc('NODE_SEA_BLOB', rnd(100, 15))] }).bytes)), '');
  const nexe = (code, res) => { const t = Buffer.alloc(16); t.writeDoubleLE(code, 0); t.writeDoubleLE(res, 8); return Buffer.concat([rnd(300, 16), Buffer.from('<nexe~~sentinel>', 'latin1'), t]); };
  assert.equal(kinds(analyse(mkpe({ overlay: nexe(200, 50) }).bytes)), 'nexe');
  for (const [c, r] of [[-1, 0], [NaN, 0], [1e12, 0], [1.5, 2], [Infinity, 0]]) assert.equal(kinds(analyse(mkpe({ overlay: nexe(c, r) }).bytes)), '', 'nexe ' + c + ' ' + r);
  const deno = (ez, meta) => { const t = Buffer.alloc(24); t.write('d3n0l4nd', 0, 'latin1'); t.writeBigUInt64BE(BigInt(ez), 8); t.writeBigUInt64BE(BigInt(meta), 16); return t; };
  const probe = mkpe({ overlay: Buffer.alloc(400) });
  const at = probe.imageEnd;
  assert.equal(kinds(analyse(mkpe({ overlay: Buffer.concat([rnd(400, 17), deno(at + 10, at + 300)]) }).bytes)), 'deno');
  for (const [ez, meta] of [[at + 300, at + 10], [0, 10], [at + 10, 2 ** 62], [10, at + 300]]) assert.equal(kinds(analyse(mkpe({ overlay: Buffer.concat([rnd(400, 18), deno(ez, meta)]) }).bytes)), '', 'deno ' + ez + ' ' + meta);
});

test('Electron: its fuse wire in a data section; pkg: its patched bootstrap pointing past the image', () => {
  const fuse = Buffer.concat([Buffer.from('dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX', 'latin1'), Buffer.from([1, 4]), Buffer.from('01r1', 'latin1')]);
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(Buffer.concat([rnd(100, 19), fuse]))] }).bytes)), 'electron');
  const bad = Buffer.from(fuse); bad[bad.length - 1] = 0x32;
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(bad)] }).bytes)), '');
  // In code, or past the image: nothing.
  assert.equal(kinds(analyse(mkpe({ sections: [code([0xC3].concat([...fuse]))] }).bytes)), '');
  assert.equal(kinds(analyse(mkpe({ overlay: fuse }).bytes)), '');
  const boot = (pos, size) => Buffer.from(`var PAYLOAD_POSITION = '${String(pos).padEnd(22)}' | 0;\n    var PAYLOAD_SIZE = '${String(size).padEnd(18)}' | 0;\n`, 'latin1');
  const probe = mkpe({ sections: [code(), rdata(boot(1, 1))], overlay: Buffer.alloc(500) });
  const past = probe.imageEnd;
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(boot(past, 400))], overlay: rnd(500, 20) }).bytes)), 'node-pkg');
  // Pointing inside the image, or unpatched placeholders: nothing.
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(boot(10, 400))], overlay: rnd(500, 20) }).bytes)), '');
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(Buffer.from("var PAYLOAD_POSITION = '// PAYLOAD_POSITION //' | 0;"))], overlay: rnd(500, 20) }).bytes)), '');
  // Past the file: named, broken, the payload clipped to the file.
  const f = analyse(mkpe({ sections: [code(), rdata(boot(past, 99999999))], overlay: rnd(500, 20) }).bytes);
  assert.ok(wrapper(f, 'node-pkg').broken);
});

test('AppImage: AI and its type in the ELF identification; the squashfs where the ELF ends', () => {
  const mk = (sq) => {
    const b = Buffer.alloc(0x180 + sq.length);
    b.write('\x7fELF', 0, 'latin1'); b[4] = 2; b[5] = 1; b[6] = 1; b[8] = 0x41; b[9] = 0x49; b[10] = 2;
    b.writeUInt16LE(2, 16); b.writeUInt16LE(0x3E, 18); b.writeUInt32LE(1, 20);
    b.writeBigUInt64LE(0x100n, 40); b.writeUInt16LE(64, 52); b.writeUInt16LE(56, 54); b.writeUInt16LE(64, 58); b.writeUInt16LE(2, 60); b.writeUInt16LE(1, 62);
    // Section 1: .shstrtab at 0xC0; the section header table ends at 0x180.
    b.write('\0.shstrtab\0', 0xC0, 'latin1');
    b.writeUInt32LE(1, 0x140); b.writeUInt32LE(3, 0x144); b.writeBigUInt64LE(0xC0n, 0x158); b.writeBigUInt64LE(11n, 0x160);
    sq.copy(b, 0x180);
    return b;
  };
  const sq = Buffer.alloc(96);
  sq.write('hsqs', 0, 'latin1'); sq.writeUInt32LE(131072, 12); sq.writeUInt16LE(6, 20); sq.writeUInt16LE(4, 28); sq.writeBigUInt64LE(96n, 40);
  const f = new ElfRenderer().analyzeForSecurity(ab(mk(sq)), 'x.AppImage');
  const w = (f.exeInfo.wrappers || []).find(x => x.kind === 'appimage');
  assert.ok(w, JSON.stringify(plain(f.exeInfo.wrappers)));
  assert.equal(w.payload.method, 'squashfs, zstd');
  const lie = Buffer.from(sq); lie.writeBigUInt64LE(2n ** 62n, 40); lie.writeUInt32LE(3, 12);
  const g = new ElfRenderer().analyzeForSecurity(ab(mk(lie)), 'x.AppImage');
  assert.ok((g.exeInfo.wrappers || []).find(x => x.kind === 'appimage').broken);
});

test('makeself: its header, the lines it skips, the archive there; bounded', () => {
  const head = '#!/bin/sh\n# This script was generated using Makeself 2.5.0\nlabel="x"\noffset=`head -n 5 "$0" | wc -c`\nexit 0\n';
  const gz = zlib.gzipSync(Buffer.from('hello'));
  const hits = ExeWrappers.identify(Buffer.concat([Buffer.from(head), gz]), null, 'script');
  assert.equal(hits.length, 1);
  assert.equal(hits[0].version, '2.5.0');
  assert.equal(hits[0].payload.offset, Buffer.byteLength(head));
  assert.equal(hits[0].payload.method, 'tar, gzip');
  // More lines than the file has; a line count of millions over 1 MiB
  // without a newline: broken, fast.
  const t0 = Date.now();
  const many = ExeWrappers.identify(Buffer.concat([Buffer.from(head.replace('head -n 5', 'head -n 9999999')), Buffer.alloc(4 * 1024 * 1024, 0x41)]), null, 'script');
  assert.ok(many[0].broken);
  assert.ok(Date.now() - t0 < 2000);
  // The phrase after the first 4 KiB, or no #!: nothing.
  assert.equal(ExeWrappers.identify(Buffer.from('#!/bin/sh\n' + ' '.repeat(5000) + head), null, 'script').length, 0);
  assert.equal(ExeWrappers.identify(Buffer.from(head.slice(2)), null, 'script').length, 0);
});

// ── Toolchains ────────────────────────────────────────────────────────────

test('Rust, Delphi, VB6: by where their marks sit', () => {
  const rustc = Buffer.from('/rustc/' + 'a'.repeat(40) + '/library/std/src/panicking.rs', 'latin1');
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(rustc)] }).bytes)), 'rust');
  assert.equal(kinds(analyse(mkpe({ sections: [code([0xC3].concat([...rustc]))] }).bytes)), '');
  assert.equal(kinds(analyse(mkpe({ overlay: rustc }).bytes)), '');
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(Buffer.from('/rustc/' + 'g'.repeat(40) + '/'))] }).bytes)), '');
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(Buffer.from('/home/u/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/clap-4.5.1/src/lib.rs'))] }).bytes)), 'rust');
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(Buffer.from('index.crates.io-1949cf8c6b5b557X/clap'))] }).bytes)), '');
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(Buffer.from('RUST_BACKTRACE\0called `Option::unwrap()` on a `None` value'))] }).bytes)), 'rust');
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(Buffer.from('RUST_BACKTRACE'))] }).bytes)), '');
  const dv = analyse(mkpe({ rsrc: [{ type: 10, names: [{ name: 'DVCLAL', langs: [{ lang: 0, data: Buffer.alloc(16, 1) }] }, { name: 'PACKAGEINFO', langs: [{ lang: 0, data: Buffer.alloc(32, 2) }] }] }] }).bytes);
  assert.equal(kinds(dv), 'delphi');
  // VB6: push <VB header>; call.
  const probe = mkpe({ sections: [code(), rdata(Buffer.alloc(64))] });
  const hdrVa = 0x400000 + probe.sections[1].va;
  const ep = [0x68, hdrVa & 0xFF, (hdrVa >> 8) & 0xFF, (hdrVa >> 16) & 0xFF, hdrVa >>> 24, 0xE8, 0, 0, 0, 0];
  assert.equal(kinds(analyse(mkpe({ sections: [code(ep), rdata(Buffer.concat([Buffer.from('VB5!'), Buffer.alloc(60)]))] }).bytes)), 'vb6');
  assert.equal(kinds(analyse(mkpe({ sections: [code(ep), rdata(Buffer.alloc(64))] }).bytes)), '');
});

test('Two wrappers in one file are both named; a toolchain under an installer stub is not', () => {
  // UPX-packed NSIS stub: both.
  const ov = nsisPayload();
  const two = mkpe({ sections: [{ name: 'UPX0', data: Buffer.alloc(0), rawSize: 0, vsize: 0x10000, chars: 0xE0000080 }, { name: 'UPX1', data: Buffer.from([0x60]), chars: 0xE0000040 }], entry: [1, 0], overlay: ov });
  assert.equal(kinds(analyse(two.bytes)), 'nsis,upx');
  // An Inno table and an NSIS firstheader: both, each from its own place.
  const rust = Buffer.from('/rustc/' + 'b'.repeat(40) + '/', 'latin1');
  const f = analyse(mkpe({ sections: [code(), rdata(rust)], overlay: nsisPayload() }).bytes);
  assert.equal(kinds(f), 'nsis', 'the stub\'s toolchain is not named');
  const order = ExeWrappers.finish([{ kind: 'go', family: 'toolchain' }, { kind: 'upx', family: 'packer' }, { kind: 'go', family: 'toolchain' }]);
  assert.deepEqual(plain(order.map(x => x.kind)), ['upx', 'go']);
});

// ── Hostile cost ──────────────────────────────────────────────────────────

test('Markers repeated over megabytes: bounded walks', () => {
  const rep = (s, n) => Buffer.alloc(n, Buffer.from(s, 'latin1'));
  const big = 24 * 1024 * 1024;
  for (const s of ['/rustc/', 'dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX\x01\x05', "var PAYLOAD_POSITION = '", 'UPX!', ';!@Install@!UTF-8!']) {
    const { bytes } = mkpe({ sections: [code(), rdata(rep(s, big))], overlay: rep(s, 1024 * 1024) });
    const t0 = Date.now();
    identifyPe(bytes);
    const ms = Date.now() - t0;
    assert.ok(ms < 3000, JSON.stringify(s) + ' took ' + ms + ' ms');
  }
});

test('Section tables whose data sections all claim one range: one walk over it', () => {
  // A Mach-O whose 64 segments each hold 255 sections over the same 16 MiB.
  const size = 16 * 1024 * 1024;
  const nseg = 64, nsec = 255;
  const cmdSize = 72 + 80 * nsec;
  const b = Buffer.alloc(size);
  b.writeUInt32LE(0xFEEDFACF, 0); b.writeUInt32LE(0x01000007, 4); b.writeUInt32LE(2, 12);
  b.writeUInt32LE(nseg, 16); b.writeUInt32LE(nseg * cmdSize, 20);
  let p = 32;
  for (let i = 0; i < nseg; i++, p += cmdSize) {
    b.writeUInt32LE(0x19, p); b.writeUInt32LE(cmdSize, p + 4); b.write('__TEXT', p + 8, 'latin1');
    b.writeBigUInt64LE(0n, p + 40); b.writeBigUInt64LE(BigInt(size), p + 48); b.writeUInt32LE(nsec, p + 64);
    for (let k = 0; k < nsec; k++) {
      const q = p + 72 + 80 * k;
      b.write('__const', q, 'latin1'); b.write('__TEXT', q + 16, 'latin1');
      b.writeBigUInt64LE(BigInt(size - 0x100000), q + 40); b.writeUInt32LE(0x100000, q + 48);
    }
  }
  // No marker in them: each walk would run to the end of the range.
  const t0 = Date.now();
  const hits = ExeWrappers.identify(b, null, 'macho', {});
  const ms = Date.now() - t0;
  assert.ok(ms < 3000, 'took ' + ms + ' ms');
  assert.deepEqual(plain(hits.map(h => h.kind)), []);
});

test('Section tables that lie: counts, offsets and sizes past the file', () => {
  const { bytes } = mkpe({ sections: [code(), rdata(Buffer.alloc(64))] });
  const b = Buffer.from(bytes);
  b.writeUInt16LE(0xFFFF, 0x46);                     // 65,535 sections
  for (let i = 0; i < 2; i++) { const p = 0x40 + 24 + 0xE0 + 40 * i; b.writeUInt32LE(0xFFFFFF00, p + 16); b.writeUInt32LE(0xFFFFFFF0, p + 20); }
  const v = ExeWrappers.headers(b, 'pe');
  assert.ok(v.sections.every(s => s.off + s.size <= b.length));
  assert.ok(v.sections.length <= 1024);
  // e_lfanew past the file; an ELF whose tables run off the end.
  const c = Buffer.from(bytes); c.writeUInt32LE(0x7FFFFFFF, 0x3C);
  assert.equal(ExeWrappers.headers(c, 'pe'), null);
  const e = Buffer.alloc(64); e.write('\x7fELF', 0, 'latin1'); e[4] = 2; e[5] = 1;
  e.writeBigUInt64LE(2n ** 62n, 32); e.writeBigUInt64LE(2n ** 62n, 40); e.writeUInt16LE(56, 54); e.writeUInt16LE(0xFFFF, 56); e.writeUInt16LE(64, 58); e.writeUInt16LE(0xFFFF, 60);
  const ve = ExeWrappers.headers(e, 'elf');
  assert.ok(ve && ve.sections.length === 0);
  assert.deepEqual(plain(ExeWrappers.identify(e, null, 'elf')), []);
});

test('A program over its size limit: its headers and wrapper only, from a bounded read', () => {
  // A Bun program whose payload is far into a large file, the rest zeros:
  // only fixed places are read.
  const size = 48 * 1024 * 1024;
  const graph = bunSection(4096);
  const { bytes } = mkpe({ sections: [code(), { name: '.bun', data: graph, chars: 0x40000040 }] });
  const big = Buffer.alloc(size);
  bytes.copy(big, 0);
  // A rustc path and a fuse wire past the head would need a walk: not read.
  Buffer.from('/rustc/' + 'c'.repeat(40) + '/', 'latin1').copy(big, size - 4096);
  const t0 = Date.now();
  const o = ExeContents.overLimit(ab(big), 'pe', { cap: 16 * 1024 * 1024 });
  const ms = Date.now() - t0;
  assert.ok(ms < 1000, 'took ' + ms + ' ms');
  const x = o.findings.exeInfo;
  assert.equal(x.overLimit.size, size);
  assert.deepEqual(plain(x.wrappers.map(w => w.kind)), ['bun']);
  assert.equal(x.wrappers[0].unpacked, 'no');
  assert.equal(o.head.byteLength, 1024 * 1024);
  const rows = (o.findings.incomplete || []).map(r => r.what);
  assert.ok(rows.some(r => r.startsWith('the PE program was not analysed')), rows.join('\n'));
  assert.ok(rows.some(r => r.startsWith('the payload of the Bun single-file program was not unpacked')), rows.join('\n'));
  // Headers that lie (sections over the whole file, an entry point past
  // it): still bounded, no throw.
  const lie = Buffer.from(big.subarray(0, 4 * 1024 * 1024));
  lie.writeUInt16LE(0xFFFF, 0x46);
  lie.writeUInt32LE(0xFFFFFFF0, 0x40 + 24 + 16);
  const p = ExeContents.overLimit(ab(lie), 'pe', { cap: 1024 });
  assert.ok(p.findings.exeInfo.overLimit);
  // Not a program at all after the magic: said, no wrapper.
  const q = ExeContents.overLimit(ab(Buffer.from('MZ' + '\0'.repeat(100))), 'pe', { cap: 10 });
  assert.deepEqual(plain(q.findings.exeInfo.wrappers), []);
  // The report says it.
  const facts = ReportFacts.collect(o.findings, {});
  assert.ok(facts.groups.some(g => g.key === 'exe.overLimit'));
});
