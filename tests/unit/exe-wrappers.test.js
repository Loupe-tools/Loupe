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

// Every named kind's rows are info: naming never moves a tier.
const notInfo = (f) => plain((f.incomplete || []).filter(x => x.severity !== 'info' && /wrapper|payload of the|structure does not read/.test(x.what)));
const elfAnalyse = (b, name) => new ElfRenderer().analyzeForSecurity(ab(b), name || 'x');
// A small ELF64 whose section header table ends at 0x180 (one .shstrtab),
// `tail` appended after it; `pad` its e_ident[8..10].
function mkelf(tail, pad) {
  const t = tail || Buffer.alloc(0);
  const b = Buffer.alloc(0x180 + t.length);
  b.write('\x7fELF', 0, 'latin1'); b[4] = 2; b[5] = 1; b[6] = 1;
  if (pad) { b[8] = pad[0]; b[9] = pad[1]; b[10] = pad[2]; }
  b.writeUInt16LE(2, 16); b.writeUInt16LE(0x3E, 18); b.writeUInt32LE(1, 20);
  b.writeBigUInt64LE(0x100n, 40); b.writeUInt16LE(64, 52); b.writeUInt16LE(56, 54); b.writeUInt16LE(64, 58); b.writeUInt16LE(2, 60); b.writeUInt16LE(1, 62);
  b.write('\0.shstrtab\0', 0xC0, 'latin1');
  b.writeUInt32LE(1, 0x140); b.writeUInt32LE(3, 0x144); b.writeBigUInt64LE(0xC0n, 0x158); b.writeBigUInt64LE(11n, 0x160);
  t.copy(b, 0x180);
  return b;
}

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
// A 7z archive: its start header, `size` bytes, the last 8 its next
// header (both CRCs right unless told).
function sevenZ(size, opts) {
  const o = opts || {};
  const n = size || 64;
  const b = Buffer.alloc(32 + n);
  Buffer.from([0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0, 4]).copy(b, 0);
  rnd(n, 'sz' + n).copy(b, 32);
  const nextOff = o.nextOff !== undefined ? o.nextOff : n - 8, nextSize = o.nextSize !== undefined ? o.nextSize : 8;
  b.writeBigUInt64LE(BigInt(nextOff), 12);
  b.writeBigUInt64LE(BigInt(nextSize), 20);
  const s = 32 + Math.min(nextOff, n), e = Math.min(b.length, s + Math.min(nextSize, n));
  b.writeUInt32LE(o.badNextCrc ? 1 : crc32(b.subarray(s, e)), 28);
  b.writeUInt32LE(o.badCrc ? 1 : crc32(b.subarray(12, 32)), 8);
  return b;
}
// RAR5: the signature, a main header, an end-of-archive header.
function rar5Header(type) {
  const body = Buffer.from([type, 0x00, 0x00]);
  const sz = Buffer.from([body.length]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32LE(crc32(Buffer.concat([sz, body])), 0);
  return Buffer.concat([crc, sz, body]);
}
function rar5(opts) {
  const o = opts || {};
  const sig = Buffer.from('Rar!\x1a\x07\x01\x00', 'latin1');
  const main = rar5Header(1);
  if (o.badCrc) main.writeUInt32LE(0, 0);
  const end = o.noEnd ? rnd(16, 'rar-end') : rar5Header(5);
  return Buffer.concat([sig, main, end, rnd(256, 'rar')]);
}
function rar4() {
  const m = Buffer.alloc(13);
  m[2] = 0x73; m.writeUInt16LE(13, 5);
  m.writeUInt16LE(crc32(m.subarray(2, 13)) & 0xFFFF, 0);
  const e = Buffer.alloc(7);
  e[2] = 0x7B; e.writeUInt16LE(0x4000, 3); e.writeUInt16LE(7, 5);
  e.writeUInt16LE(crc32(e.subarray(2, 7)) & 0xFFFF, 0);
  return Buffer.concat([Buffer.from('Rar!\x1a\x07\x00', 'latin1'), m, e, rnd(100, 12)]);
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
  b.writeUInt32LE(o.dataAt !== undefined ? o.dataAt : 80, 36);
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
// Before 5.1.5: "rDlPtS0<d>\x87eVx", the total, the setup's offset,
// [its compressed size before 4.1.6], its size, its checksum, [the
// message's offset before 4.0.0], the setup data's offset, the files'
// offset, [a CRC from 4.0.10].
function innoOldTable(digit, total, off0, off1, badCrc) {
  const lv = { 0x32: [1, 2, 10], 0x34: [4, 0, 0], 0x35: [4, 0, 3], 0x36: [4, 0, 10], 0x37: [4, 1, 6] }[digit];
  const ge = (x, y, z) => lv[0] !== x ? lv[0] > x : lv[1] !== y ? lv[1] > y : lv[2] >= z;
  const f = [total, 0];
  if (!ge(4, 1, 6)) f.push(0);
  f.push(0, 0);
  if (!ge(4, 0, 0)) f.push(0);
  f.push(off0, off1);
  const t = Buffer.alloc(12 + 4 * f.length + (ge(4, 0, 10) ? 4 : 0));
  t.write('rDlPtS0', 0, 'latin1'); t[7] = digit; Buffer.from([0x87, 0x65, 0x56, 0x78]).copy(t, 8);
  f.forEach((x, i) => t.writeUInt32LE(x, 12 + 4 * i));
  if (ge(4, 0, 10)) t.writeUInt32LE(badCrc ? 0 : crc32(t.subarray(0, t.length - 4)), t.length - 4);
  return t;
}
const rc = (name, data, type) => ({ type: type === undefined ? 10 : type, names: [{ name, langs: [{ lang: 1033, data }] }] });
// A ZIP of one stored file whose offsets count from its own start.
function zipOf(name, data) {
  const n = Buffer.from(name, 'latin1');
  const lh = Buffer.alloc(30); lh.writeUInt32LE(0x04034B50, 0); lh.writeUInt16LE(20, 4);
  lh.writeUInt32LE(crc32(data), 14); lh.writeUInt32LE(data.length, 18); lh.writeUInt32LE(data.length, 22); lh.writeUInt16LE(n.length, 26);
  const local = Buffer.concat([lh, n, data]);
  const ch = Buffer.alloc(46); ch.writeUInt32LE(0x02014B50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6);
  ch.writeUInt32LE(crc32(data), 16); ch.writeUInt32LE(data.length, 20); ch.writeUInt32LE(data.length, 24); ch.writeUInt16LE(n.length, 28);
  const cd = Buffer.concat([ch, n]);
  const eo = Buffer.alloc(22); eo.writeUInt32LE(0x06054B50, 0); eo.writeUInt16LE(1, 8); eo.writeUInt16LE(1, 10);
  eo.writeUInt32LE(cd.length, 12); eo.writeUInt32LE(local.length, 16);
  return Buffer.concat([local, cd, eo]);
}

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
  assert.equal(f.peInfo.installerType, 'NSIS');
  // The report: one `wrapper` group.
  const facts = ReportFacts.collect(f, {});
  const g = facts.groups.filter(x => x.key === 'wrapper');
  assert.equal(g.length, 1);
  const pairs = Object.fromEntries(g[0].pairs);
  assert.equal(pairs.Kind, 'nsis');
  assert.equal(pairs.Unpacked, 'no');
  assert.ok(pairs.Payload.includes('bytes at byte ' + imageEnd));
});

test('NSIS: naming it claims no bytes: the bytes past the image are listed from where they start', () => {
  const ov = nsisPayload();
  const { bytes, imageEnd } = mkpe({ overlay: ov });
  const f = analyse(bytes);
  assert.equal(kinds(f), 'nsis');
  const o = (f._innerFiles || []).filter(e => e.source === 'overlay');
  assert.equal(o.length, 1, JSON.stringify(plain((f._innerFiles || []).map(e => [e.path, e.offset, e.size]))));
  assert.equal(o[0].offset, imageEnd);
  assert.equal(o[0].size, ov.length);
  assert.ok(!f.exeInfo.contents.notListed.some(r => /wrapper/.test(JSON.stringify(r))), JSON.stringify(plain(f.exeInfo.contents.notListed)));
  // The same listing as with no identification at all.
  const saved = ctx.ExeWrappers;
  ctx.ExeWrappers = undefined;
  let bare;
  try { bare = analyse(bytes); } finally { ctx.ExeWrappers = saved; }
  const list = (x) => JSON.stringify(plain((x._innerFiles || []).map(e => [e.path, e.offset, e.size, e.source])));
  assert.equal(list(f), list(bare));
});

test('NSIS: at the overlay\'s start or a 512-byte boundary past it; not at any other place', () => {
  const pad = Buffer.alloc(0x100);
  const a = mkpe({ overlay: Buffer.concat([pad, nsisPayload()]) });
  // The image ends at a 512 boundary already: 0x100 in is no boundary.
  assert.equal(kinds(analyse(a.bytes)), '');
  // A firstheader inside a section's data, as an archive tool's DLL holds it.
  const b = mkpe({ sections: [code(), rdata(Buffer.concat([rnd(64, 1), nsisPayload(), rnd(64, 2)]))] });
  assert.equal(kinds(analyse(b.bytes)), '');
  // Two boundaries past: named there, as the stub reads every 512-byte block.
  const c = mkpe({ overlay: Buffer.concat([Buffer.alloc(1024), nsisPayload()]) });
  const fc = analyse(c.bytes);
  assert.equal(kinds(fc), 'nsis');
  assert.equal(wrapper(fc, 'nsis').payload.offset, c.imageEnd + 1024);
});

test('NSIS: the first header whose fields agree, at any 512-byte boundary to the end of the file', () => {
  // Several boundaries on, past random bytes.
  const far = mkpe({ overlay: Buffer.concat([rnd(512 * 37, 'far'), nsisPayload()]) });
  const ff = analyse(far.bytes);
  assert.equal(kinds(ff), 'nsis');
  assert.equal(wrapper(ff, 'nsis').payload.offset, far.imageEnd + 512 * 37);
  assert.ok(wrapper(ff, 'nsis').evidence[0].includes('a 512-byte boundary past the image'), wrapper(ff, 'nsis').evidence[0]);
  assert.equal(ff.peInfo.installerType, 'NSIS');
  // The bytes past the image are still listed from where they start.
  const ov = (ff._innerFiles || []).filter(e => e.source === 'overlay');
  assert.equal(ov.length, 1);
  assert.equal(ov[0].offset, far.imageEnd);
  // A signature at a boundary whose fields do not agree (a total past the
  // file, unknown flags), then a real one: the real one is the installer.
  const lies = Buffer.concat([nsisFirstHeader(0xFFFFFF00), Buffer.alloc(512 - 28), nsisFirstHeader(1000, 4096, 0x10), Buffer.alloc(512 - 28)]);
  const two = mkpe({ overlay: Buffer.concat([lies, Buffer.alloc(512 * 3), nsisPayload()]) });
  const ft = analyse(two.bytes);
  assert.equal(kinds(ft), 'nsis');
  assert.equal(wrapper(ft, 'nsis').payload.offset, two.imageEnd + 512 * 5);
  // Only the lies: nothing named, no row.
  const only = analyse(mkpe({ overlay: Buffer.concat([lies, rnd(4096, 'lies')]) }).bytes);
  assert.equal(kinds(only), '');
  assert.deepEqual(notInfo(only), []);
  // A real header off the boundaries, several blocks on: not named.
  for (const off of [1, 28, 511, 512 * 9 + 4, 512 * 9 + 256]) {
    const x = mkpe({ overlay: Buffer.concat([Buffer.alloc(off), nsisPayload()]) });
    assert.equal(kinds(analyse(x.bytes)), '', 'at ' + off);
  }
  // Cut just short of the boundary's header: not named, no throw.
  const cut = Buffer.concat([Buffer.alloc(512 * 4), nsisPayload()]);
  for (let k = 512 * 4; k <= cut.length; k += k < 512 * 4 + 64 ? 1 : 97) {
    const x = mkpe({ overlay: cut.subarray(0, k) });
    assert.equal(kinds(analyse(x.bytes)), '', 'cut at ' + k);
  }
  assert.equal(kinds(analyse(mkpe({ overlay: cut }).bytes)), 'nsis');
  // A program over its size limit: the same boundary is found in the bounded read.
  const o = ExeContents.overLimit(ab(far.bytes), 'pe', { cap: 1024 });
  assert.equal(o.findings.exeInfo.wrappers.map(w => w.kind).join(','), 'nsis');
  assert.equal(o.findings.exeInfo.wrappers[0].payload.offset, far.imageEnd + 512 * 37);
});

test('NSIS: a signature at every boundary of megabytes past the image costs one linear pass', () => {
  const blk = Buffer.alloc(512);
  nsisFirstHeader(0xFFFFFFF0).copy(blk, 0);
  const ov = Buffer.concat(Array.from({ length: 16 * 1024 }, () => blk)); // 8 MiB
  const { bytes } = mkpe({ overlay: ov });
  const t0 = Date.now();
  const hits = identifyPe(bytes);
  assert.equal(hits.find(h => h.kind === 'nsis'), undefined);
  assert.ok(Date.now() - t0 < 5000, (Date.now() - t0) + ' ms');
});

test('NSIS: the firstheader cut at every byte, and lengths that do not land, name nothing', () => {
  const ov = nsisPayload();
  const { bytes, imageEnd } = mkpe({ overlay: ov });
  for (let k = 0; k < ov.length; k += k < 64 ? 1 : 97) {
    const hits = identifyPe(Buffer.from(bytes.subarray(0, imageEnd + k)));
    assert.equal(hits.find(h => h.kind === 'nsis'), undefined, 'cut at ' + k);
  }
  // Flags with unknown bits; a zero header length: not NSIS.
  for (const [flags, hlen] of [[0x10, 4096], [0, 0], [0xFFFFFFFF, 4096]]) {
    const x = Buffer.concat([nsisFirstHeader(1000, hlen, flags), rnd(1000, 3)]);
    assert.equal(kinds(analyse(mkpe({ overlay: x }).bytes)), '', 'flags ' + flags + ' hlen ' + hlen);
  }
  // A total that runs past the file: not named, and no row.
  const lie = Buffer.concat([nsisFirstHeader(0xFFFFFF00), rnd(300, 4)]);
  const f = analyse(mkpe({ overlay: lie }).bytes);
  assert.equal(kinds(f), '');
  assert.deepEqual(notInfo(f), []);
  assert.equal(f.peInfo.installerType, null);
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
    // Offsets past the file, a total past it, a setup data offset that
    // lands on no version string: nothing, no row.
    for (const [total, o0] of [[0xFFFFFFF0, 0xFFFFFF00], [off1 + ov.length + 1, off0], [off1 + ov.length, off0 + 1]]) {
      const lie = analyse(mkpe({ rsrc: [rc(11111, innoTable(v, total, o0, off1))], overlay: ov }).bytes);
      assert.equal(kinds(lie), '', 'lying offsets, version ' + v + ': ' + total + ' ' + o0);
      assert.deepEqual(notInfo(lie), []);
    }
  }
  // The table in another resource, or the "zlb" chunk signature and the
  // version string in a section: nothing.
  const t = innoTable(1, 100, 50, 60);
  assert.equal(kinds(analyse(mkpe({ rsrc: [rc(11112, t)] }).bytes)), '');
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(Buffer.concat([t, Buffer.from('zlb\x1aidska32\x1aInno Setup Setup Data (5.5.0)')]))] }).bytes)), '');
});

test('Inno Setup before 5.1.5: the table the DOS header points at from byte 0x30', () => {
  const mk = (digit, opts) => {
    const o = opts || {};
    const probe = mkpe({ overlay: Buffer.alloc(16) });
    const at = probe.imageEnd;
    const ov = Buffer.alloc(8192);
    ov.write('zlb\x1a', 0, 'latin1');
    ov.write(o.text || 'Inno Setup Setup Data (4.2.7)', 4096, 'latin1');
    const table = innoOldTable(digit, at + ov.length + (o.longer || 0), at + 4096 + (o.shift || 0), at, o.badCrc);
    table.copy(ov, 6000);
    const b = Buffer.from(mkpe({ overlay: ov }).bytes);
    b.writeUInt32LE(0x6F6E6E49, 0x30);
    b.writeUInt32LE(at + 6000, 0x34);
    b.writeUInt32LE((~(at + 6000)) >>> 0, 0x38);
    if (o.badNot) b.writeUInt32LE(0, 0x38);
    return b;
  };
  for (const d of [0x32, 0x34, 0x35, 0x36, 0x37]) {
    const f = analyse(mk(d, { text: d === 0x32 ? 'Inno Setup Setup Data (1.3.25)' : undefined }));
    assert.equal(kinds(f), 'inno', 'loader digit ' + String.fromCharCode(d));
    assert.equal(f.peInfo.installerType, 'Inno Setup');
    assert.match(wrapper(f, 'inno').evidence.join(' '), /byte 0x30/);
  }
  assert.equal(wrapper(analyse(mk(0x36, { text: 'My Inno Setup Extensions Setup Data (3.0.6)' })), 'inno').version, '3.0.6');
  // The complement wrong, the CRC wrong (4.0.10 on), the version string
  // not where it points, the total past the file: nothing.
  assert.equal(kinds(analyse(mk(0x37, { badNot: true }))), '');
  assert.equal(kinds(analyse(mk(0x37, { badCrc: true }))), '');
  assert.equal(kinds(analyse(mk(0x35, { shift: 1 }))), '');
  assert.equal(kinds(analyse(mk(0x35, { longer: 1 }))), '');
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
  // The stub size past the file, containers past it, no cabinet where the
  // stub ends, a count of 0 or huge: nothing.
  const lies = [[24, 0x7FFFFFFF], [52, 600], [24, stub + 1], [44, 0], [44, 100000]];
  for (const [at, val] of lies) {
    const x = Buffer.from(sec); x.writeUInt32LE(val, at);
    const g = analyse(mkpe({ sections: [code(), rdata(x, '.wixburn')], overlay: Buffer.concat([c1, c2]) }).bytes);
    assert.ok(!wrapper(g, 'wix-burn'), 'field ' + at + ' = ' + val);
    assert.deepEqual(notInfo(g), []);
  }
  // ".wixburn" as a string in code: nothing.
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(Buffer.from('.wixburn\0\x00\x43\xf1\x00'))] }).bytes)), '');
});

test('InstallShield and the Qt Installer Framework: their header and a field that lands', () => {
  // InstallShield: the header, then the first file's record and its data.
  const isRec = (name, len) => { const r = Buffer.alloc(312); r.write(name, 0, 'latin1'); r.writeUInt32LE(len, 268); return r; };
  const isHdr = (sig, n) => { const h = Buffer.alloc(46); h.write(sig + '\0', 0, 'latin1'); h.writeUInt16LE(n, 14); return h; };
  const is = Buffer.concat([isHdr('InstallShield', 1), isRec('setup.exe', 100), rnd(100, 5)]);
  assert.equal(kinds(analyse(mkpe({ overlay: is }).bytes)), 'installshield');
  // The stream form: name length, flags, 2 bytes, size, 8 bytes, a flag;
  // then the UTF-16 name.
  const nm = Buffer.from('a.msi', 'utf16le');
  const sr = Buffer.alloc(24); sr.writeUInt32LE(nm.length, 0); sr.writeUInt32LE(50, 10);
  assert.equal(kinds(analyse(mkpe({ overlay: Buffer.concat([isHdr('ISSetupStream', 1), sr, nm, rnd(50, 6)]) }).bytes)), 'installshield');
  // The magic and random bytes (a count, a name, a size read from them),
  // or a first file that runs past the bytes: nothing.
  for (const ov of [Buffer.concat([Buffer.from('InstallShield\0', 'latin1'), rnd(400, 5)]), Buffer.concat([Buffer.from('ISSetupStream\0', 'latin1'), rnd(400, 6)]),
    Buffer.concat([isHdr('InstallShield', 1), isRec('setup.exe', 101), rnd(100, 5)]), Buffer.concat([isHdr('InstallShield', 0), isRec('setup.exe', 100), rnd(100, 5)])]) {
    assert.equal(kinds(analyse(mkpe({ overlay: ov }).bytes)), '');
  }
  // Qt IFW: what it appended, its size, its marker and its cookie.
  const qt = (size, marker) => { const t = Buffer.alloc(32); t.writeBigUInt64LE(1n, 0); t.writeBigUInt64LE(BigInt(size), 8); t.writeBigUInt64LE(BigInt(marker), 16); t.write('b2d4d1991c0a63c2', 24, 'hex'); return t; };
  const body = rnd(400, 9);
  const f = analyse(mkpe({ overlay: Buffer.concat([body, qt(body.length + 32, 0x12023233)]) }).bytes);
  assert.equal(kinds(f), 'qt-ifw');
  assert.equal(wrapper(f, 'qt-ifw').payload.size, body.length + 32);
  // The cookie alone; a marker of no kind; a size reaching into the image.
  for (const t of [Buffer.concat([rnd(24, 1), Buffer.from('b2d4d1991c0a63c2', 'hex')]), qt(body.length + 32, 0x12023299), qt(body.length + 33, 0x12023233)]) {
    assert.equal(kinds(analyse(mkpe({ overlay: Buffer.concat([body, t]) }).bytes)), '');
  }
  // In a section, or moved off the start / the end: nothing.
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(is)] }).bytes)), '');
  assert.equal(kinds(analyse(mkpe({ overlay: Buffer.concat([Buffer.alloc(1), is]) }).bytes)), '');
  assert.equal(kinds(analyse(mkpe({ overlay: Buffer.concat([body, qt(body.length + 32, 0x12023233), Buffer.alloc(1)]) }).bytes)), '');
});

test('A mark of a few bytes names nothing: Setup Factory, Advanced Installer', () => {
  for (const ov of [Buffer.concat([Buffer.from([0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7]), rnd(200, 7)]),
    Buffer.concat([Buffer.from([0xE0, 0xE0, 0xE1, 0xE1, 0xE2, 0xE2, 0xE3, 0xE3, 0xE4, 0xE4, 0xE5, 0xE5, 0xE6, 0xE6, 0xE7, 0xE7]), rnd(200, 7)]),
    Buffer.concat([rnd(400, 8), Buffer.from('ADVINSTSFX', 'latin1'), Buffer.alloc(20)])]) {
    const f = analyse(mkpe({ overlay: ov }).bytes);
    assert.equal(kinds(f), '');
    assert.deepEqual(notInfo(f), []);
  }
});

test('Squirrel: a ZIP in resource DATA/131; IExpress: CABINET beside RUNPROGRAM', () => {
  const zip = zipOf('Update.exe', rnd(400, 10));
  assert.equal(kinds(analyse(mkpe({ rsrc: [{ type: 'DATA', names: [{ name: 131, langs: [{ lang: 0, data: zip }] }] }] }).bytes)), 'squirrel');
  assert.equal(kinds(analyse(mkpe({ rsrc: [{ type: 'DATA', names: [{ name: 132, langs: [{ lang: 0, data: zip }] }] }] }).bytes)), '');
  // A local header's magic and noise: no ZIP, nothing.
  const fake = Buffer.concat([Buffer.from('PK\x03\x04', 'latin1'), rnd(400, 10)]);
  assert.equal(kinds(analyse(mkpe({ rsrc: [{ type: 'DATA', names: [{ name: 131, langs: [{ lang: 0, data: fake }] }] }] }).bytes)), '');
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

test('7z SFX: the first 7z start header whose CRC holds past the image, as 7-Zip\'s stub opens it; its configuration block as the stub reads it', () => {
  const z = sevenZ(200);
  assert.equal(kinds(analyse(mkpe({ overlay: z }).bytes)), '7z-sfx');
  const cfg = Buffer.from(';!@Install@!UTF-8!\nRunProgram="setup.exe"\n;!@InstallEnd@!\n', 'latin1');
  const f = analyse(mkpe({ overlay: Buffer.concat([cfg, z]) }).bytes);
  assert.equal(kinds(f), '7z-sfx');
  assert.match(wrapper(f, '7z-sfx').evidence.join(' '), /configuration block/);
  // A configuration block over 64 KiB, its end inside the file's first
  // MiB, as 7-Zip's stub reads it: read. Its end past the first MiB, or a
  // NUL byte in it: the stub refuses it, but the archive is still named.
  const big = (n) => Buffer.concat([Buffer.from(';!@Install@!UTF-8!\nTitle="', 'latin1'), Buffer.alloc(n, 0x41), Buffer.from('"\n;!@InstallEnd@!\n', 'latin1'), z]);
  assert.match(wrapper(analyse(mkpe({ overlay: big(200 * 1024) }).bytes), '7z-sfx').evidence.join(' '), /configuration block/);
  const far = analyse(mkpe({ overlay: big(1024 * 1024) }).bytes);
  assert.equal(kinds(far), '7z-sfx');
  assert.doesNotMatch(wrapper(far, '7z-sfx').evidence.join(' '), /configuration block/);
  // A start header CRC wrong; a next header CRC wrong; a 7z signature
  // inside a section's data: nothing.
  assert.equal(kinds(analyse(mkpe({ overlay: sevenZ(200, { badCrc: true }) }).bytes)), '');
  assert.equal(kinds(analyse(mkpe({ overlay: sevenZ(200, { badNextCrc: true }) }).bytes)), '');
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(Buffer.concat([z, sevenZ(64)]))] }).bytes)), '');
  // Bytes before it, a configuration block with no end before it: the
  // stub finds it all the same.
  assert.equal(kinds(analyse(mkpe({ overlay: Buffer.concat([Buffer.alloc(1), z]) }).bytes)), '7z-sfx');
  assert.equal(kinds(analyse(mkpe({ overlay: Buffer.concat([Buffer.from(';!@Install@!UTF-8!\nTitle="x"\n'), Buffer.alloc(70000, 0x41), z]) }).bytes)), '7z-sfx');
  // A start header whose CRC holds before it, its next header broken: the
  // stub opens that one, and fails (measured with 7-Zip's console SFX).
  assert.equal(kinds(analyse(mkpe({ overlay: Buffer.concat([sevenZ(64, { badNextCrc: true }), z]) }).bytes)), '');
  // One whose start header CRC does not hold is passed over.
  const g = analyse(mkpe({ overlay: Buffer.concat([sevenZ(64, { badCrc: true }), z]) }).bytes);
  assert.equal(kinds(g), '7z-sfx');
  assert.equal(wrapper(g, '7z-sfx').payload.offset, mkpe({}).imageEnd + 96);
  // A 7z inside an NSIS installer's payload is a file of that payload,
  // not a 7-Zip self-extractor; right after that payload, it is one.
  const nsisWith7z = nsisPayload(Buffer.concat([Buffer.from([0x5D, 0, 0, 0x80, 0]), rnd(500, 'n7'), z, rnd(100, 'n8')]));
  assert.equal(kinds(analyse(mkpe({ overlay: nsisWith7z }).bytes)), 'nsis');
  assert.equal(kinds(analyse(mkpe({ overlay: Buffer.concat([nsisPayload(), z]) }).bytes)), '7z-sfx,nsis');
  // A next header past the file (and past 2^53): nothing, no row.
  for (const [nextOff, nextSize] of [[1e9, 10], [2 ** 60, 10], [10, 2 ** 60]]) {
    const h = analyse(mkpe({ overlay: sevenZ(64, { nextOff, nextSize }) }).bytes);
    assert.equal(kinds(h), '', 'lying sizes ' + nextOff + ' / ' + nextSize);
    assert.deepEqual(notInfo(h), []);
  }
});

test('7z SFX: an archive that starts up to 8 MiB into the file, no further; 8 MiB of signatures cost one pass', () => {
  const z = sevenZ(200);
  const end = mkpe({}).imageEnd;
  const at = (off) => mkpe({ overlay: Buffer.concat([Buffer.alloc(off - end, 0x41), z]) }).bytes;
  assert.equal(kinds(analyse(at(8 * 1024 * 1024))), '7z-sfx');
  assert.equal(kinds(analyse(at(8 * 1024 * 1024 + 1))), '');
  // Signatures whose start header CRC does not hold, over the whole
  // reach, then the archive: one pass, under a second.
  const sig = Buffer.from([0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04]);
  const n = Math.floor((8 * 1024 * 1024 - end - 64) / sig.length);
  const many = Buffer.concat([Buffer.alloc(n * sig.length).map((_, i) => sig[i % sig.length]), Buffer.alloc(64)]);
  const t0 = Date.now();
  const f = analyse(mkpe({ overlay: Buffer.concat([many, z]) }).bytes);
  assert.equal(kinds(f), '7z-sfx');
  assert.ok(Date.now() - t0 < 5000, 'took ' + (Date.now() - t0) + ' ms');
});

test('7z SFX: the archive the stub opens is the first whose start header CRC holds from the file\'s first byte, inside the image too; only one past the image names it', () => {
  const z = sevenZ(200), y = sevenZ(64);
  const image = rdata(Buffer.concat([Buffer.alloc(40), y, Buffer.alloc(40)]));
  // One in a section, one past the image: the stub opens the first.
  const p = mkpe({ sections: [code(), image], overlay: z });
  const f = analyse(p.bytes);
  assert.equal(kinds(f), '7z-sfx');
  const w = wrapper(f, '7z-sfx');
  assert.equal(w.payload.offset, p.bytes.indexOf(y));
  assert.equal(w.payload.size, y.length);
  assert.match(w.evidence.join(' '), /inside the image, the first from the file's start .* the one 7-Zip's stub opens.*another 7z archive at byte/);
  // Its next header broken: still the one the stub opens (it then unpacks
  // nothing); its payload is the extent its start header gives.
  const yb = sevenZ(64, { badNextCrc: true });
  const q = mkpe({ sections: [code(), rdata(Buffer.concat([Buffer.alloc(40), yb, Buffer.alloc(40)]))], overlay: z });
  const g = wrapper(analyse(q.bytes), '7z-sfx');
  assert.equal(g.payload.offset, q.bytes.indexOf(yb));
  assert.match(g.evidence.join(' '), /file list does not read/);
  // A start header whose CRC does not hold, or a blank one, is passed over,
  // as the stub passes it.
  for (const bad of [sevenZ(64, { badCrc: true }), Buffer.concat([Buffer.from([0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0, 4]), Buffer.alloc(24)])]) {
    const r = mkpe({ sections: [code(), rdata(Buffer.concat([Buffer.alloc(40), bad, Buffer.alloc(40)]))], overlay: z });
    assert.equal(wrapper(analyse(r.bytes), '7z-sfx').payload.offset, r.imageEnd);
  }
  // Not widened: an archive inside the image names nothing on its own, nor
  // with one past the image whose next header is broken.
  assert.equal(kinds(analyse(mkpe({ sections: [code(), image] }).bytes)), '');
  assert.equal(kinds(analyse(mkpe({ sections: [code(), image], overlay: Buffer.concat([Buffer.alloc(16), sevenZ(64, { badNextCrc: true })]) }).bytes)), '');
  // Inside an NSIS payload, the archive that named it decides, wherever
  // the stub's lies.
  const nsisWith7z = nsisPayload(Buffer.concat([Buffer.from([0x5D, 0, 0, 0x80, 0]), rnd(500, 'n7'), z, rnd(100, 'n8')]));
  assert.equal(kinds(analyse(mkpe({ sections: [code(), image], overlay: nsisWith7z }).bytes)), 'nsis');
  // 8 MiB of signatures inside the image, the archive past it: the image
  // is searched once the bytes past it named the program, in one pass.
  const sig = Buffer.from([0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04]);
  const n = Math.floor((8 * 1024 * 1024 - 8192) / sig.length);
  const many = Buffer.alloc(n * sig.length).map((_, i) => sig[i % sig.length]);
  const t0 = Date.now();
  const big = mkpe({ sections: [code(), rdata(many)], overlay: z });
  const h = analyse(big.bytes);
  assert.equal(wrapper(h, '7z-sfx').payload.offset, big.imageEnd);
  assert.ok(Date.now() - t0 < 5000, 'took ' + (Date.now() - t0) + ' ms');
});

test('7z SFX past a COFF symbol table at the image\'s end', () => {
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
  // A string table whose size runs past the file, or no symbol table: the
  // stub searches past it all the same.
  const c = Buffer.from(b); c.writeUInt32LE(0x7FFFFFFF, probe.imageEnd + 18 * 3);
  assert.ok(identifyPe(c).some(h => h.kind === '7z-sfx'));
  assert.ok(identifyPe(probe.bytes).some(h => h.kind === '7z-sfx'));
});

test('RAR SFX: the main header and the header after it, their CRCs holding', () => {
  assert.equal(kinds(analyse(mkpe({ overlay: rar5() }).bytes)), 'rar-sfx');
  assert.equal(kinds(analyse(mkpe({ overlay: rar5({ badCrc: true }) }).bytes)), '');
  // The main header alone, noise after it: nothing.
  assert.equal(kinds(analyse(mkpe({ overlay: rar5({ noEnd: true }) }).bytes)), '');
  assert.equal(kinds(analyse(mkpe({ overlay: rar4() }).bytes)), 'rar-sfx');
  const r4 = rar4(); r4[7 + 13] ^= 1;
  assert.equal(kinds(analyse(mkpe({ overlay: r4 }).bytes)), '');
  // A header size that runs past the file; a vint that never ends.
  const lie = rar5(); lie[12] = 0xFF; lie[13] = 0xFF; lie[14] = 0x7F;
  assert.equal(kinds(analyse(mkpe({ overlay: lie }).bytes)), '');
  const endless = Buffer.concat([Buffer.from('Rar!\x1a\x07\x01\x00', 'latin1'), Buffer.alloc(4), Buffer.alloc(64, 0xFF)]);
  assert.equal(kinds(analyse(mkpe({ overlay: endless }).bytes)), '');
});

test('Cabinet and ZIP self-extractors', () => {
  assert.equal(kinds(analyse(mkpe({ overlay: cab() }).bytes)), 'cab-sfx');
  // A cabinet size smaller than its own records, past the bytes past the
  // image, a first folder whose data is outside the cabinet: nothing.
  for (const o of [{ cbCabinet: 20 }, { cbCabinet: 201 }, { dataAt: 200 }, { dataAt: 4 }]) {
    const f = analyse(mkpe({ overlay: cab(o) }).bytes);
    assert.equal(kinds(f), '', JSON.stringify(o));
    assert.deepEqual(notInfo(f), []);
  }
  // An appended ZIP alone (a launcher's script) is a file inside, not an SFX.
  assert.equal(kinds(analyse(mkpe({ overlay: zipOf('a', Buffer.from('x')) }).bytes)), '');
});

test('A ZIP self-extractor whose ZIP the ZIP readers read is unpacked, by them, with no row', () => {
  const zip = zipOf('setup.exe', rnd(600, 30));
  const { bytes, imageEnd } = mkpe({ overlay: zip });
  const parse = PeRenderer.prototype._parse;
  PeRenderer.prototype._parse = function (b) { const pe = parse.call(this, b); pe.versionInfo = { FileDescription: 'Self-extracting archive' }; return pe; };
  try {
    // As RenderRoute._readZip hands it over: the ZIP's records, claimed
    // by the ZIP readers, its members a file inside of their own.
    const claims = [{ start: imageEnd, end: imageEnd + zip.length, by: 'zip', label: 'the ZIP archive', path: '[ZIP archive at byte ' + imageEnd + ']' }];
    const f = new PeRenderer().analyzeForSecurity(ab(bytes), 'x.exe', { claims });
    const w = wrapper(f, 'zip-sfx');
    assert.ok(w, JSON.stringify(plain(f.exeInfo.wrappers)));
    assert.equal(w.unpacked, 'yes');
    assert.match(w.why, /ZIP readers/);
    assert.ok(!incomplete(f).some(x => /ZIP self-extracting/.test(x)), incomplete(f).join('\n'));
  } finally { PeRenderer.prototype._parse = parse; }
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

test('A section named after an Object member is no packer\'s', () => {
  for (const name of ['toString', 'valueOf', '__proto__', 'construc', 'hasOwnPr']) {
    assert.equal(ExeWrappers.sectionLabel(name), null, name);
    const f = analyse(mkpe({ sections: [code(), rdata(Buffer.alloc(64), name)] }).bytes);
    assert.ok(f.peInfo.sections.every(s => s.packerMatch === null), name + ': ' + JSON.stringify(plain(f.peInfo.sections.map(s => s.packerMatch))));
    assert.ok(!JSON.stringify(plain(f.externalRefs)).includes('native code'), name);
  }
  assert.equal(ExeWrappers.sectionLabel('constructor'), null);
  assert.equal(ExeWrappers.sectionLabel('UPX0'), 'UPX Packer');
});

// A UPX pack header: "UPX!", version, format, method, level, then fields,
// its checksum in its 32nd byte.
function upxPackHeader(ver, format, method, level, bad) {
  const h = Buffer.alloc(32);
  h.write('UPX!', 0, 'latin1'); h[4] = ver; h[5] = format; h[6] = method; h[7] = level;
  rnd(23, 'ph').copy(h, 8);
  let sum = 0;
  for (let i = 4; i < 31; i++) sum += h[i];
  h[31] = (sum % 251) ^ (bad ? 1 : 0);
  return h;
}
function upxElf(opts) {
  const o = opts || {};
  const b = Buffer.alloc(0x400);
  b.write('\x7fELF', 0, 'latin1'); b[4] = 2; b[5] = 1; b[6] = 1;
  b.writeUInt16LE(2, 16); b.writeUInt16LE(0x3E, 18); b.writeUInt32LE(1, 20);
  b.writeBigUInt64LE(0x400100n, 24); b.writeBigUInt64LE(64n, 32);
  b.writeUInt16LE(64, 52); b.writeUInt16LE(56, 54); b.writeUInt16LE(1, 56);
  // PT_LOAD over the file.
  b.writeUInt32LE(1, 64); b.writeUInt32LE(5, 68); b.writeBigUInt64LE(0n, 72); b.writeBigUInt64LE(0x400000n, 80);
  b.writeBigUInt64LE(0x400n, 96); b.writeBigUInt64LE(0x400n, 104);
  // l_info at 64 + 56: checksum, "UPX!", size, version 14, format 22.
  if (!o.noLinfo) { b.write('UPX!', 124, 'latin1'); b.writeUInt16LE(0x100, 128); b[130] = 14; b[131] = 22; }
  b.write('$Id: UPX 4.22 Copyright', 0x200, 'latin1');
  if (!o.noTrailer) upxPackHeader(14, o.format || 22, 8, 10, o.bad).copy(b, 0x400 - 36);
  return b;
}

test('UPX in an ELF: loader info after the program headers and the pack header at the end, both', () => {
  const f = elfAnalyse(upxElf());
  const w = (f.exeInfo.wrappers || []).find(x => x.kind === 'upx');
  assert.ok(w, JSON.stringify(plain(f.exeInfo.wrappers)));
  assert.equal(w.version, '4.22');
  assert.equal(w.payload.method, 'NRV2E');
  assert.equal(w.payload.offset, 120);
  // The trailer alone (16 or 32 bytes appended to a program), l_info
  // alone, a checksum that does not hold, a format that differs: nothing.
  for (const o of [{ noLinfo: true }, { noTrailer: true }, { bad: true }, { format: 23 }]) {
    assert.ok(!(elfAnalyse(upxElf(o)).exeInfo.wrappers || []).some(x => x.kind === 'upx'), JSON.stringify(o));
  }
  const tail = Buffer.concat([Buffer.from('UPX!\x0d\x0a\x08\x09', 'latin1'), Buffer.alloc(8)]);
  assert.equal((elfAnalyse(mkelf(tail)).exeInfo.wrappers || []).length, 0);
});

// ── Bundles ───────────────────────────────────────────────────────────────

// A .bun section: a u64 length, the graph's bytes, its offsets (the
// bytes' count, the module table's offset and length, the entry point,
// ...) and the trailer.
function bunGraph(len, o) {
  const x = o || {};
  const count = len - 48;
  const g = Buffer.concat([rnd(count, 13), Buffer.alloc(32), Buffer.from('\n---- Bun! ----\n', 'latin1')]);
  g.writeBigUInt64LE(BigInt(x.count !== undefined ? x.count : count), count);
  g.writeUInt32LE(x.mOff !== undefined ? x.mOff : 16, count + 8);
  g.writeUInt32LE(x.mLen !== undefined ? x.mLen : 64, count + 12);
  return g;
}
function bunSection(len, lie, o) {
  const s = Buffer.alloc(8 + len);
  s.writeBigUInt64LE(BigInt(lie !== undefined ? lie : len), 0);
  bunGraph(len, o).copy(s, 8);
  return s;
}
test('Bun: the .bun section, its length, offsets and trailer checked', () => {
  const f = analyse(mkpe({ sections: [code(), rdata(bunSection(1000), '.bun')] }).bytes);
  assert.equal(kinds(f), 'bun');
  assert.equal(wrapper(f, 'bun').payload.size, 1000);
  // A length past the section, past 2^53, short of the trailer: nothing.
  for (const lie of [5000, 2 ** 60, 999]) assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(bunSection(1000, lie), '.bun')] }).bytes)), '', 'length ' + lie);
  // Offsets that disagree with the graph: a byte count off by one, a
  // module table past the bytes, an empty one.
  for (const o of [{ count: 951 }, { mOff: 950, mLen: 10 }, { mLen: 0 }]) assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(bunSection(1000, undefined, o), '.bun')] }).bytes)), '', JSON.stringify(o));
  // Bun's trailer as a string in another section: nothing.
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(bunSection(1000))] }).bytes)), '');
  // An ELF with the graph appended and its length at the end: named; the
  // trailer and a length alone (24 bytes): nothing.
  const g = bunGraph(400);
  const len = Buffer.alloc(8); len.writeBigUInt64LE(BigInt(g.length + 8));
  const e = elfAnalyse(mkelf(Buffer.concat([g, len])));
  assert.deepEqual(plain((e.exeInfo.wrappers || []).map(w => w.kind)), ['bun']);
  assert.equal(e.exeInfo.wrappers[0].payload.offset, 0x180);
  const t = Buffer.concat([Buffer.from('\n---- Bun! ----\n', 'latin1'), Buffer.alloc(8)]); t.writeBigUInt64LE(64n, 16);
  assert.equal((elfAnalyse(mkelf(Buffer.concat([rnd(100, 2), t]))).exeInfo.wrappers || []).length, 0);
});

test('Node.js SEA, nexe, Deno: their blob or trailer, each field checked', () => {
  const blob = Buffer.concat([Buffer.from([0x20, 0xDA, 0x43, 0x01]), rnd(100, 14)]);
  assert.equal(kinds(analyse(mkpe({ rsrc: [rc('NODE_SEA_BLOB', blob)] }).bytes)), 'node-sea');
  assert.equal(kinds(analyse(mkpe({ rsrc: [rc('NODE_SEA_BLOB', rnd(100, 15))] }).bytes)), '');
  // nexe: code and resources from where the image ends, the sentinel, two
  // sizes.
  const nexe = (pre, c, r) => { const t = Buffer.alloc(16); t.writeDoubleLE(c, 0); t.writeDoubleLE(r, 8); return Buffer.concat([rnd(pre, 16), Buffer.from('<nexe~~sentinel>', 'latin1'), t]); };
  const fn = analyse(mkpe({ overlay: nexe(250, 200, 50) }).bytes);
  assert.equal(kinds(fn), 'nexe');
  assert.equal(wrapper(fn, 'nexe').payload.size, 250);
  for (const [c, r] of [[-1, 0], [NaN, 0], [1e12, 0], [1.5, 2], [Infinity, 0], [100, 50]]) assert.equal(kinds(analyse(mkpe({ overlay: nexe(250, c, r) }).bytes)), '', 'nexe ' + c + ' ' + r);
  // Sizes that put the payload over the program's headers: nothing.
  const all = mkpe({ overlay: Buffer.alloc(0) });
  const over = Buffer.concat([all.bytes, nexe(0, 0, 0).subarray(0, 0)]);
  const t = Buffer.alloc(16); t.writeDoubleLE(over.length, 0); t.writeDoubleLE(0, 8);
  assert.equal(kinds(analyse(Buffer.concat([over, Buffer.from('<nexe~~sentinel>', 'latin1'), t]))), '');
  // Deno: the trailer's positions land on an eszip and on its metadata.
  const deno = (ez, meta) => { const x = Buffer.alloc(24); x.write('d3n0l4nd', 0, 'latin1'); x.writeBigUInt64BE(BigInt(ez), 8); x.writeBigUInt64BE(BigInt(meta), 16); return x; };
  const probe = mkpe({ overlay: Buffer.alloc(400) });
  const at = probe.imageEnd;
  const body = Buffer.concat([Buffer.from('ESZIP2.3', 'latin1'), rnd(292, 17), Buffer.from('{"entrypoint":"x"}', 'latin1'), rnd(82, 17)]);
  assert.equal(kinds(analyse(mkpe({ overlay: Buffer.concat([body, deno(at, at + 300)]) }).bytes)), 'deno');
  for (const [ez, meta] of [[at + 300, at], [0, 10], [at, 2 ** 62], [10, at + 300], [at + 1, at + 300], [at, at + 301]]) assert.equal(kinds(analyse(mkpe({ overlay: Buffer.concat([body, deno(ez, meta)]) }).bytes)), '', 'deno ' + ez + ' ' + meta);
  // The resource Deno puts its program in, starting with its magic or
  // with anything else.
  assert.equal(kinds(analyse(mkpe({ rsrc: [rc('D3N0L4ND', Buffer.concat([Buffer.from('d3n0l4nd'), rnd(64, 1)]))] }).bytes)), 'deno');
  assert.equal(kinds(analyse(mkpe({ rsrc: [rc('D3N0L4ND', rnd(64, 1))] }).bytes)), '');
});

test('Electron: its fuse wire in a data section; pkg: its patched bootstrap pointing past the image', () => {
  const fuse = Buffer.concat([Buffer.from('dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX', 'latin1'), Buffer.from([1, 4]), Buffer.from('01r1', 'latin1')]);
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(Buffer.concat([rnd(100, 19), fuse]))] }).bytes)), 'electron');
  const bad = Buffer.from(fuse); bad[bad.length - 1] = 0x32;
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(bad)] }).bytes)), '');
  // In code, or past the image: nothing.
  assert.equal(kinds(analyse(mkpe({ sections: [code([0xC3].concat([...fuse]))] }).bytes)), '');
  assert.equal(kinds(analyse(mkpe({ overlay: fuse }).bytes)), '');
  // Across two data sections that touch: one stretch, found.
  const half = 20;
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(Buffer.concat([Buffer.alloc(FA - half), fuse.subarray(0, half)])), rdata(fuse.subarray(half), '.data2')] }).bytes)), 'electron');
  const boot = (pos, size) => Buffer.from(`var PAYLOAD_POSITION = '${String(pos).padEnd(22)}' | 0;\n    var PAYLOAD_SIZE = '${String(size).padEnd(18)}' | 0;\n`, 'latin1');
  const probe = mkpe({ sections: [code(), rdata(boot(1, 1))], overlay: Buffer.alloc(500) });
  const past = probe.imageEnd;
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(boot(past, 400))], overlay: rnd(500, 20) }).bytes)), 'node-pkg');
  // Pointing inside the image, past the file, or unpatched placeholders: nothing.
  for (const s of [boot(10, 400), boot(past, 99999999), Buffer.from("var PAYLOAD_POSITION = '// PAYLOAD_POSITION //' | 0;")]) {
    const f = analyse(mkpe({ sections: [code(), rdata(s)], overlay: rnd(500, 20) }).bytes);
    assert.equal(kinds(f), '');
    assert.deepEqual(notInfo(f), []);
  }
});

test('AppImage: AI and its type in the ELF identification, and the file system its runtime mounts', () => {
  const sq = (o) => {
    const x = o || {};
    const s = Buffer.alloc(x.size || 4096);
    s.write('hsqs', 0, 'latin1'); s.writeUInt32LE(131072, 12); s.writeUInt16LE(6, 20); s.writeUInt16LE(17, 22); s.writeUInt16LE(4, 28);
    s.writeBigUInt64LE(BigInt(x.used !== undefined ? x.used : s.length), 40);
    s.writeBigUInt64LE(3000n, 48); s.writeBigUInt64LE(x.inodes !== undefined ? BigInt(x.inodes) : 200n, 64); s.writeBigUInt64LE(1000n, 72);
    return s;
  };
  const kindsOf = (b) => (elfAnalyse(b, 'x.AppImage').exeInfo.wrappers || []).map(w => w.kind).join(',');
  const f = elfAnalyse(mkelf(sq(), [0x41, 0x49, 2]), 'x.AppImage');
  const w = (f.exeInfo.wrappers || []).find(x => x.kind === 'appimage');
  assert.ok(w, JSON.stringify(plain(f.exeInfo.wrappers)));
  assert.equal(w.payload.method, 'squashfs, zstd');
  assert.equal(w.payload.offset, 0x180);
  // The magic in a plain program's identification bytes, with no file
  // system, or one whose fields do not agree: nothing, no row, the tier
  // the program has without it.
  for (const [b, why] of [[mkelf(rnd(4096, 3), [0x41, 0x49, 1]), 'type 1, no ISO 9660'], [mkelf(rnd(4096, 3), [0x41, 0x49, 2]), 'type 2, no squashfs'],
    [mkelf(sq({ used: 2 ** 40 }), [0x41, 0x49, 2]), 'used past the file'], [mkelf(sq({ used: 2 ** 62 }), [0x41, 0x49, 2]), 'used past 2^53'],
    [mkelf(sq({ inodes: 5000 }), [0x41, 0x49, 2]), 'tables out of order']]) {
    const g = elfAnalyse(b);
    assert.equal(kindsOf(b), '', why);
    assert.deepEqual(notInfo(g), [], why);
    const bare = Buffer.from(b); bare.fill(0, 8, 11);
    assert.equal(g.risk, elfAnalyse(bare).risk, why);
  }
  // Type 1: an ISO 9660 whose primary volume descriptor reads at 32 KiB.
  const iso = Buffer.alloc(40 * 2048);
  iso[0x8000 - 0x180] = 1; iso.write('CD001', 0x8001 - 0x180, 'latin1');
  iso.writeUInt32LE(40, 0x8050 - 0x180); iso.writeUInt32BE(40, 0x8054 - 0x180); iso.writeUInt16LE(2048, 0x8080 - 0x180); iso.writeUInt16BE(2048, 0x8082 - 0x180);
  const t1 = elfAnalyse(mkelf(iso, [0x41, 0x49, 1]));
  assert.deepEqual(plain((t1.exeInfo.wrappers || []).map(x => [x.kind, x.payload.offset, x.payload.size])), [['appimage', 0, 40 * 2048]]);
  const iso2 = Buffer.from(iso); iso2.writeUInt32BE(41, 0x8054 - 0x180);
  assert.equal(kindsOf(mkelf(iso2, [0x41, 0x49, 1])), '');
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
  // without a newline; no archive where the lines end: nothing, fast.
  const t0 = Date.now();
  assert.equal(ExeWrappers.identify(Buffer.concat([Buffer.from(head.replace('head -n 5', 'head -n 9999999')), Buffer.alloc(4 * 1024 * 1024, 0x41)]), null, 'script').length, 0);
  assert.equal(ExeWrappers.identify(Buffer.concat([Buffer.from(head.replace('head -n 5', 'head -n 9999999')), Buffer.alloc(4 * 1024 * 1024, 0x0A)]), null, 'script').length, 0);
  assert.ok(Date.now() - t0 < 2000);
  assert.equal(ExeWrappers.identify(Buffer.concat([Buffer.from(head), rnd(100, 1)]), null, 'script').length, 0);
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
  assert.equal(kinds(analyse(mkpe({ rsrc: [rc('DVCLAL', Buffer.alloc(17, 1))] }).bytes)), '');
  // VB6: push <VB header>; call.
  const probe = mkpe({ sections: [code(), rdata(Buffer.alloc(64))] });
  const hdrVa = 0x400000 + probe.sections[1].va;
  const ep = [0x68, hdrVa & 0xFF, (hdrVa >> 8) & 0xFF, (hdrVa >> 16) & 0xFF, hdrVa >>> 24, 0xE8, 0, 0, 0, 0];
  assert.equal(kinds(analyse(mkpe({ sections: [code(ep), rdata(Buffer.concat([Buffer.from('VB5!'), Buffer.alloc(60)]))] }).bytes)), 'vb6');
  assert.equal(kinds(analyse(mkpe({ sections: [code(ep), rdata(Buffer.alloc(64))] }).bytes)), '');
});

test('Two wrappers in one file are both named; a name never drops another', () => {
  // UPX-packed NSIS stub: both.
  const ov = nsisPayload();
  const two = mkpe({ sections: [{ name: 'UPX0', data: Buffer.alloc(0), rawSize: 0, vsize: 0x10000, chars: 0xE0000080 }, { name: 'UPX1', data: Buffer.from([0x60]), chars: 0xE0000040 }], entry: [1, 0], overlay: ov });
  assert.equal(kinds(analyse(two.bytes)), 'nsis,upx');
  // A toolchain and an installer, a toolchain and a self-extractor: both.
  const rust = Buffer.from('/rustc/' + 'b'.repeat(40) + '/', 'latin1');
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(rust)], overlay: nsisPayload() }).bytes)), 'nsis,rust');
  assert.equal(kinds(analyse(mkpe({ sections: [code(), rdata(rust)], overlay: cab() }).bytes)), 'cab-sfx,rust');
  const order = ExeWrappers.finish([{ kind: 'go', family: 'toolchain' }, { kind: 'cab-sfx', family: 'sfx' }, { kind: 'upx', family: 'packer' }, { kind: 'go', family: 'toolchain' }]);
  assert.deepEqual(plain(order.map(x => x.kind)), ['cab-sfx', 'upx', 'go']);
});

test('A payload is printed only inside the file, never with a negative size', () => {
  // A hit whose payload runs past the file, or starts past it, as any
  // kind could hand one over: settled inside the file.
  const { bytes } = mkpe({ overlay: nsisPayload() });
  const r = new PeRenderer();
  const pe = r._parse(bytes);
  const o = r._computeOverlayStart(pe);
  const kinds0 = [
    { kind: 'nexe', family: 'bundle', label: 'x', evidence: [], payload: { offset: bytes.length - 10, size: 1e9, method: null } },
    { kind: 'deno', family: 'bundle', label: 'y', evidence: [], payload: { offset: 1e9, size: -999, method: null } },
    { kind: 'bun', family: 'bundle', label: 'z', evidence: [], payload: { offset: -5, size: 10, method: null } },
  ];
  const f = { risk: 'low', externalRefs: [], interestingStrings: [], metadata: {} };
  ExeContents.apply(f, bytes, { format: 'pe', pe, overlay: [o, bytes.length], claims: [], wrappers: kinds0 });
  const ws = f.exeInfo.wrappers;
  assert.deepEqual(plain(ws.map(w => w.payload)), [{ offset: bytes.length - 10, size: 10, method: null }, null, null]);
  for (const x of incomplete(f)) assert.ok(!/-[0-9]/.test(x), x);
  // A type 1 AppImage whose image runs a gigabyte past the file: nothing.
  const e = mkelf(Buffer.alloc(64), [0x41, 0x49, 1]);
  e.writeBigUInt64LE(0x3B9ACA00n, 0x158);
  assert.equal((elfAnalyse(e).exeInfo.wrappers || []).length, 0);
});

// ── Hostile cost ──────────────────────────────────────────────────────────

test('Markers repeated over megabytes: bounded walks', () => {
  const rep = (s, n) => Buffer.alloc(n, Buffer.from(s, 'latin1'));
  const big = 24 * 1024 * 1024;
  for (const s of ['/rustc/', 'dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX\x01\x05', "var PAYLOAD_POSITION = '", 'UPX!', ';!@Install@!UTF-8!', 'RUST_BACKTRACE', 'index.crates.io-']) {
    const { bytes } = mkpe({ sections: [code(), rdata(rep(s, big))], overlay: rep(s, 1024 * 1024) });
    const t0 = Date.now();
    identifyPe(bytes);
    const ms = Date.now() - t0;
    assert.ok(ms < 3000, JSON.stringify(s) + ' took ' + ms + ' ms');
  }
});

// A Mach-O 64 whose `nseg` segments each hold `nsec` sections, laid one
// after another over `data` bytes of zeros past the load commands (each
// section its own stretch, with a byte between two).
function machoSections(nseg, nsec, data, gap) {
  const cmdSize = 72 + 80 * nsec;
  const start = Math.ceil((32 + nseg * cmdSize) / 4096) * 4096;
  const b = Buffer.alloc(start + data);
  b.writeUInt32LE(0xFEEDFACF, 0); b.writeUInt32LE(0x01000007, 4); b.writeUInt32LE(2, 12);
  b.writeUInt32LE(nseg, 16); b.writeUInt32LE(nseg * cmdSize, 20);
  const per = Math.max(2, Math.floor(data / (nseg * nsec)));
  let p = 32, k = 0;
  for (let i = 0; i < nseg; i++, p += cmdSize) {
    b.writeUInt32LE(0x19, p); b.writeUInt32LE(cmdSize, p + 4); b.write('__DATA_CONST', p + 8, 'latin1');
    b.writeBigUInt64LE(BigInt(start), p + 40); b.writeBigUInt64LE(BigInt(data), p + 48); b.writeUInt32LE(nsec, p + 64);
    for (let s = 0; s < nsec; s++, k++) {
      const q = p + 72 + 80 * s;
      b.write('s' + k, q, 'latin1'); b.write('__DATA_CONST', q + 16, 'latin1');
      b.writeBigUInt64LE(BigInt(per - (gap ? 1 : 0)), q + 40); b.writeUInt32LE(start + k * per, q + 48);
    }
  }
  return b;
}

test('Section tables of many apart sections: one pass over the file per marker', () => {
  // 16,384 sections a byte apart over 16 MiB, no marker's first byte in
  // them (each search used to run to the end of the file).
  for (const gap of [true, false]) {
    // A plain Uint8Array, as the analysers hand over (a Buffer's own
    // indexOf is another search).
    const b = new Uint8Array(machoSections(64, 256, 16 * 1024 * 1024, gap));
    const t0 = Date.now();
    const hits = ExeWrappers.identify(b, null, 'macho', {});
    const ms = Date.now() - t0;
    assert.ok(ms < 1500, 'gap ' + gap + ': took ' + ms + ' ms');
    assert.deepEqual(plain(hits.map(h => h.kind)), []);
  }
  // The same table with a marker past every section, decoys in each: the
  // occurrences looked at are capped, the cost stays linear.
  const d = machoSections(64, 256, 4 * 1024 * 1024, true);
  for (let i = 4096; i + 40 < d.length; i += 64) d.write('dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX', i, 'latin1');
  const t1 = Date.now();
  ExeWrappers.identify(new Uint8Array(d), null, 'macho', {});
  assert.ok(Date.now() - t1 < 1500, 'decoys took ' + (Date.now() - t1) + ' ms');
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

test('Identification stops when the analysis is aborted', () => {
  const b = machoSections(4, 16, 64 * 1024, true);
  ctx.ParserWatchdog = { _activeSignal: { aborted: true } };
  try {
    assert.throws(() => ExeWrappers.identify(b, null, 'macho', {}), (e) => e && e.name === 'AbortError');
  } finally { delete ctx.ParserWatchdog; }
  assert.doesNotThrow(() => ExeWrappers.identify(b, null, 'macho', {}));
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
  // What it could not look for is said: on the row, in the facts.
  const row = (o.findings.incomplete || []).find(r => r.what.startsWith('the PE program was not analysed'));
  for (const k of ['Inno Setup 5.1.5', 'IExpress', 'Squirrel', 'Electron', 'pkg', 'Rust']) {
    assert.ok(row.why.includes(k), k + ' in: ' + row.why);
    assert.ok(x.overLimit.notLookedFor.join(', ').includes(k), k);
  }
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
  const g = facts.groups.find(gg => gg.key === 'exe.overLimit');
  assert.ok(g);
  assert.ok(Object.fromEntries(g.pairs)['Not looked for'].includes('Squirrel'));
});

test('Naming never moves a tier: every kind\'s row is info', () => {
  // A program of each kind Loupe names by structure, alone and with the
  // payload cut short: the rows say info, the tier is the bare program's.
  const progs = [
    mkpe({ overlay: nsisPayload() }).bytes, mkpe({ overlay: sevenZ(200) }).bytes, mkpe({ overlay: rar5() }).bytes, mkpe({ overlay: cab() }).bytes,
    mkpe({ sections: [code(), rdata(bunSection(1000), '.bun')] }).bytes,
  ];
  for (const b of progs) {
    const f = analyse(b);
    assert.ok(kinds(f), 'named');
    assert.deepEqual(notInfo(f), []);
    assert.ok((f.incomplete || []).every(x => x.severity === 'info'), incomplete(f).join('\n'));
  }
});
