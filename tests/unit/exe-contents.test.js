'use strict';
// ════════════════════════════════════════════════════════════════════════════
// exe-contents.test.js — what an executable carries, as files inside it
// (src/exe-contents.js): resource leaves with a file's magic, large
// RCDATA / named blobs, the bytes past the image without the signature,
// what readers claimed; and, hostile, resource trees that loop, run deep,
// list a million leaves, lie about sizes, overlap, copy the whole file or
// carry one blob under many names, names built to mislead, overlays of
// every size, the caps across sources. Silence is a failure: everything
// carried is a member or said in `exeInfo.contents.notListed`.
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { loadModules } = require('../helpers/load-bundle.js');
const P = require('../helpers/pe-builder.js');

const REPO = path.resolve(__dirname, '..', '..');
const ctx = loadModules([
  'src/constants.js', 'src/hashes.js', 'src/mitre.js', 'src/trusted-cas.js', 'src/binary-reader.js',
  'src/renderer-helpers.js', 'src/binary-class.js', 'src/capabilities.js', 'src/binary-overlay.js',
  'src/binary-strings.js', 'src/binary-exports.js', 'src/renderers/x509-renderer.js', 'src/util/bytes.js',
  'src/inner-files.js', 'src/file-format.js', 'src/renderer-registry.js', 'src/renderers/go-binary.js',
  'vendor/pako.min.js', 'src/decompressor.js', 'src/util/cipher.js', 'src/renderers/python-marshal.js', 'src/renderers/python-packed.js',
  'src/renderers/autoit-script.js', 'src/renderers/dotnet-metadata.js', 'src/renderers/dotnet-resources.js', 'src/renderers/dotnet-assembly.js',
  'src/exe-wrappers.js', 'src/exe-contents.js', 'src/renderers/pe-renderer.js', 'src/renderers/elf-renderer.js', 'src/renderers/macho-renderer.js',
  'src/report-facts.js',
], { expose: ['PeRenderer', 'ElfRenderer', 'MachoRenderer', 'ExeContents', 'PARSER_LIMITS', 'ReportFacts', 'InnerFiles'] });
const { PeRenderer, ElfRenderer, MachoRenderer, ExeContents, PARSER_LIMITS: L } = ctx;

const plain = (x) => JSON.parse(JSON.stringify(x === undefined ? null : x));
const read = (rel) => fs.readFileSync(path.join(REPO, rel));
const ab = (b) => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
const rnd = (n, seed) => {
  // Deterministic noise: SHA-256 in counter mode.
  const out = Buffer.alloc(n);
  for (let i = 0, k = 0; i < n; k++) {
    const h = crypto.createHash('sha256').update(String(seed || 0) + ':' + k).digest();
    h.copy(out, i);
    i += h.length;
  }
  return out;
};
const DROPPED = read('examples/pe/rcdata-dropper.exe');
// A MUI configuration resource as Windows reads it: signature, its own
// size, version 1.0.
const mui = (n) => { const b = Buffer.alloc(n); b.writeUInt32LE(0xFECDFECD, 0); b.writeUInt32LE(n, 4); b.writeUInt32LE(0x10000, 8); return b; };
const PNG = Buffer.concat([Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex'), Buffer.alloc(64)]);

function analyse(bytes, opts) {
  const t0 = Date.now();
  const f = new PeRenderer().analyzeForSecurity(ab(bytes), 'x.exe', opts);
  f._ms = Date.now() - t0;
  return f;
}
const paths = (f) => (f._innerFiles || []).map(e => e.path);
const said = (f) => f.exeInfo.contents.notListed;
const saidText = (f) => said(f).map(x => x.what + ' | ' + x.why).join('\n');

test('the RCDATA dropper example: the program it carries is a member, read whole', () => {
  const b = read('examples/pe/rcdata-dropper.exe');
  const f = analyse(b);
  const e = f._innerFiles.find(x => x.source === 'resource');
  assert.ok(e, 'a resource member');
  assert.equal(e.path, '[resource] RCDATA/1');
  assert.equal(e.size, 1536);
  const d = e.read();
  assert.equal(d[0], 0x4D);
  assert.equal(d[1], 0x5A);
  assert.equal(f.exeInfo.contents.listed[0].what, 'PE Executable');
  assert.deepEqual(plain(f.exeInfo.wrappers), []);
});

test('which resources are files: magic anywhere, data from 16 KiB in RCDATA / named, never icons or manifests', () => {
  const { bytes } = P.pe({ rsrc: P.resources([
    { type: 10, names: [
      { name: 101, langs: [{ lang: 0x409, data: DROPPED }] },
      { name: 'BLOB', langs: [{ lang: 0, data: rnd(20000, 1) }] },
      { name: 'SMALL', langs: [{ lang: 0, data: rnd(4000, 2) }] },
      { name: 'PICTURE', langs: [{ lang: 0, data: PNG }] },
    ] },
    { type: 'BINRES', names: [{ name: 'X64', langs: [{ lang: 0, data: Buffer.concat([DROPPED, Buffer.from('yy')]) }] }] },
    { type: 3, names: [{ name: 1, langs: [{ lang: 0, data: PNG }] }] },
    { type: 2, names: [{ name: 5, langs: [{ lang: 0, data: Buffer.concat([DROPPED, Buffer.from('x')]) }] }] },
    { type: 24, names: [{ name: 1, langs: [{ lang: 0, data: Buffer.from('<?xml version="1.0"?><assembly/>') }] }] },
    { type: 16, names: [{ name: 1, langs: [{ lang: 0, data: Buffer.concat([Buffer.from([0x8C, 0x03, 0x34, 0x00]), Buffer.alloc(900)]) }] }] },
    { type: 'MUI', names: [{ name: 1, langs: [{ lang: 0, data: mui(20000) }] }] },
  ]) });
  const f = analyse(bytes);
  assert.deepEqual(plain(paths(f).sort()), [
    '[resource] BINRES/X64', '[resource] BITMAP/5', '[resource] RCDATA/101', '[resource] RCDATA/BLOB', '[resource] RCDATA/PICTURE',
  ]);
  // Programs first.
  assert.match(paths(f)[0], /RCDATA\/101|BINRES\/X64|BITMAP\/5/);
  const blob = f.exeInfo.contents.listed.find(x => x.path.endsWith('BLOB'));
  assert.match(blob.what, /^data, entropy [67]\.\d\d$/);
  const t = saidText(f);
  assert.match(t, /1 ICON resource \| a type the loader or the user interface reads: not listed unless it holds a recognised file or ASCII or UTF-8 text/);
  assert.match(t, /1 MANIFEST resource/);
  assert.match(t, /1 VERSION resource/);
  assert.match(t, /1 smaller resource with no file's magic \| under 16,384 bytes and not text/);
  assert.match(t, /resource MUI\/1 \| MUI configuration: a structure Windows reads, not a file/);
  // Every leaf is accounted for.
  const total = 10;
  const counted = f.exeInfo.contents.listed.length + said(f).reduce((n, x) => n + (Number(/^(\d+) /.exec(x.what) ? /^(\d+) /.exec(x.what)[1] : 1)), 0);
  assert.equal(counted, total);
});

test('one blob under many names, places and languages is listed once', () => {
  const blob = rnd(30000, 3);
  const names = [];
  for (let i = 0; i < 300; i++) names.push({ name: 1000 + i, langs: [{ lang: 0, data: blob, at: undefined }] });
  // The first carries the data; the rest point at it.
  const tree = [{ type: 10, names }];
  const build = P.resources(tree);
  const { bytes, rsrcRva } = P.pe({ rsrcRaw: (rva) => {
    const b = build(rva);
    // Point every data entry at the first one's data.
    const firstRva = b.readUInt32LE(findEntries(b)[0]);
    for (const e of findEntries(b)) b.writeUInt32LE(firstRva, e);
    return b;
  } });
  void rsrcRva;
  const f = analyse(bytes);
  const res = (f._innerFiles || []).filter(e => e.source === 'resource');
  assert.equal(res.length, 1);
  // 256 names are read per type (the cap is said); 255 others are aliases.
  assert.equal(f.exeInfo.contents.listed[0].aliases, 255);
  assert.match(f.exeInfo.contents.limits.join(' '), /lists 300 resources; the first 256 were read/);
  assert.ok((f.incomplete || []).some(x => /what the program carries was read only in part/.test(x.what)));

  // The same bytes at two places: one member. Two languages with
  // different bytes: both, the language in the path.
  const twin = rnd(20000, 4);
  const g = analyse(P.pe({ rsrc: P.resources([{ type: 10, names: [
    { name: 'A', langs: [{ lang: 0x409, data: twin }, { lang: 0x407, data: Buffer.from(twin) }] },
    { name: 'B', langs: [{ lang: 0x409, data: rnd(20000, 5) }, { lang: 0x407, data: rnd(20000, 6) }] },
  ] }]) }).bytes);
  assert.deepEqual(plain(paths(g)), ['[resource] RCDATA/A', '[resource] RCDATA/B', '[resource] RCDATA/B (language 0407)']);
  assert.equal(g.exeInfo.contents.listed[0].aliases, 1);
});

// The data entries of a directory built by P.resources (each 16 bytes,
// after the directories).
function findEntries(b) {
  const out = [];
  const walk = (o, level) => {
    const n = b.readUInt16LE(o + 12) + b.readUInt16LE(o + 14);
    for (let i = 0; i < n; i++) {
      const d = b.readUInt32LE(o + 20 + 8 * i);
      if (d & 0x80000000) { if (level < 2) walk(d & 0x7FFFFFFF, level + 1); } else out.push(d);
    }
  };
  walk(0, 0);
  return out;
}

test('hostile directories: loops, a fourth level, a million declared leaves, lies about sizes', () => {
  // Every directory entry points back at the root: the walk reads three
  // levels and stops.
  const loop = (rva) => {
    const b = Buffer.alloc(64);
    b.writeUInt16LE(0, 12); b.writeUInt16LE(2, 14);
    b.writeUInt32LE(10, 16); b.writeUInt32LE(0x80000000, 20);
    b.writeUInt32LE(3, 24); b.writeUInt32LE(0x80000000, 28);
    void rva;
    return b;
  };
  let f = analyse(P.pe({ rsrcRaw: loop }).bytes);
  assert.ok(f._ms < 2000, 'loops end: ' + f._ms + ' ms');
  assert.match(saidText(f), /below the language level \| the loader does not read a fourth level/);

  // 65,535 types × 65,535 names declared in a few hundred bytes.
  const wide = () => {
    const b = Buffer.alloc(4096);
    b.writeUInt16LE(0xFFFF, 14);
    for (let i = 0; i < 128 && 16 + 8 * i + 8 <= 2048; i++) { b.writeUInt32LE(10 + i, 16 + 8 * i); b.writeUInt32LE((0x80000000 | 2048) >>> 0, 20 + 8 * i); }
    b.writeUInt16LE(0xFFFF, 2048 + 14);
    return b;
  };
  f = analyse(P.pe({ rsrcRaw: wide }).bytes);
  assert.ok(f._ms < 5000, 'a million declared leaves are bounded: ' + f._ms + ' ms');
  assert.match(f.exeInfo.contents.limits.join(' '), /65535 resource types; the first 128 were read/);
  assert.ok((f.incomplete || []).some(x => /what the program carries was read only in part/.test(x.what)));

  // Sizes past the file, data entries past the file, empty leaves: said.
  const tree = [{ type: 10, names: [
    { name: 1, langs: [{ lang: 0, data: Buffer.alloc(8), size: 0x7FFFFFF0 }] },
    { name: 2, langs: [{ lang: 0, data: Buffer.alloc(8), rva: 0x7FFFFF00 }] },
    { name: 3, langs: [{ lang: 0, data: Buffer.alloc(8), size: 0 }] },
  ] }];
  f = analyse(P.pe({ rsrc: P.resources(tree) }).bytes);
  assert.equal((f._innerFiles || []).filter(e => e.source === 'resource').length, 0);
  assert.match(saidText(f), /2 resources whose data is not one stretch of the file/);
  assert.match(saidText(f), /1 empty resource/);
});

test('a leaf over the whole file is no stretch the loader maps; one in the headers is the program itself, not analysed again', () => {
  const build = P.resources([{ type: 10, names: [{ name: 'SELF', langs: [{ lang: 0, data: Buffer.alloc(8), rva: 0 }] }, { name: 'HDR', langs: [{ lang: 0, data: Buffer.alloc(8), rva: 0, size: 0x200 }] }] }]);
  // Two passes: the file's length is known once it is built.
  const first = P.pe({ rsrc: build }).bytes.length;
  const tree = [{ type: 10, names: [
    { name: 'SELF', langs: [{ lang: 0, data: Buffer.alloc(8), rva: 0, size: first }] },
    { name: 'HDR', langs: [{ lang: 0, data: Buffer.alloc(8), rva: 0, size: 0x200 }] },
  ] }];
  const { bytes } = P.pe({ rsrc: P.resources(tree) });
  assert.equal(bytes.length, first);
  const f = analyse(bytes);
  // RVA 0 for the whole file runs from the headers into the sections:
  // in memory that is the mapped image, not one stretch of the file.
  assert.ok(!f._innerFiles.some(e => e.path.endsWith('SELF')));
  assert.match(saidText(f), /1 resource whose data is not one stretch of the file/);
  // Inside the headers: the program's own first bytes.
  const hdr = f._innerFiles.find(e => e.path.endsWith('HDR'));
  assert.ok(hdr);
  assert.equal(hdr.skip, 'depth');
  assert.match(f.exeInfo.contents.listed.find(x => x.path.endsWith('HDR')).note, /program's first byte/);
});

test('names from the file: no separators, controls, direction changes, at most 64 characters', () => {
  const names = ['../../evil', 'a\u202Eexe.txt', 'nul\u0001here', 'x'.repeat(300), '..', '\u200F'];
  const tree = [{ type: '..\\TYPE', names: names.map((n, i) => ({ name: n, langs: [{ lang: 0, data: rnd(17000, 10 + i) }] })) }];
  const f = analyse(P.pe({ rsrc: P.resources(tree) }).bytes);
  const ps = paths(f);
  assert.equal(ps.length, names.length);
  for (const p of ps) {
    assert.ok(p.startsWith('[resource] .._TYPE/'), p);
    const leaf = p.slice('[resource] .._TYPE/'.length);
    assert.ok(!/[\\/\u0000-\u001F\u200B-\u200F\u202A-\u202E]/.test(leaf), JSON.stringify(leaf));
    assert.ok(leaf.length <= 64, leaf.length);
  }
  assert.ok(ps.includes('[resource] .._TYPE/.._.._evil'));
  assert.ok(ps.includes('[resource] .._TYPE/aexe.txt'));
  assert.ok(ps.includes('[resource] .._TYPE/__'));
  assert.ok(ps.includes('[resource] .._TYPE/?'));
});

test('the overlay: every size; padding and signatures said; a header that lies about a signature', () => {
  const base = { rsrc: P.resources([{ type: 24, names: [{ name: 1, langs: [{ lang: 0, data: Buffer.from('<assembly/>') }] }] }]) };
  for (const n of [1, 15, 16, 17, 4096, 70000]) {
    const f = analyse(P.pe(Object.assign({}, base, { overlay: rnd(n, n) })).bytes);
    const ov = (f._innerFiles || []).filter(e => e.source === 'overlay');
    if (n < 16) {
      assert.equal(ov.length, 0, String(n));
      assert.match(saidText(f), /under 16 bytes: not a file/);
    } else {
      assert.deepEqual(plain(ov.map(e => [e.path, e.size])), [['[overlay]', n]], String(n));
      assert.equal(Buffer.from(ov[0].read()).equals(rnd(n, n)), true);
    }
  }
  // Zero padding: said.
  let f = analyse(P.pe(Object.assign({}, base, { overlay: Buffer.alloc(5000) })).bytes);
  assert.equal((f._innerFiles || []).filter(e => e.source === 'overlay').length, 0);
  assert.match(saidText(f), /padding \(byte 0x0 repeated\)/);
  // A signed program: the signature is not a member; data before it is.
  const sig = P.winCert(P.realSignature());
  f = analyse(P.pe(Object.assign({}, base, { overlay: rnd(2048, 8), cert: sig })).bytes);
  assert.deepEqual(plain((f._innerFiles || []).filter(e => e.source === 'overlay').map(e => e.size)), [2048]);
  assert.match(saidText(f), /the Authenticode signature \| part of the program, not a file/);
  // Only a signature: nothing listed.
  f = analyse(P.pe(Object.assign({}, base, { cert: sig })).bytes);
  assert.equal((f._innerFiles || []).filter(e => e.source === 'overlay').length, 0);
  // Bytes stapled after the signature: a member of their own.
  const built = P.pe(Object.assign({}, base, { cert: sig }));
  const tail = rnd(9000, 9);
  f = analyse(Buffer.concat([built.bytes, tail]));
  const ov = (f._innerFiles || []).filter(e => e.source === 'overlay');
  assert.deepEqual(plain(ov.map(e => e.size)), [9000]);
  // A Certificate Table that points at a payload which is no
  // WIN_CERTIFICATE does not hide it: its first 8 bytes do not read as an
  // entry's header, so it is no certificate table, for the PE analyser
  // ("not a certificate table") and for the listing alike: the program is
  // listed once, from its first byte, as the overlay it is.
  const payload = Buffer.concat([DROPPED, rnd(1000, 11)]);
  const lie = P.pe(Object.assign({}, base, { overlay: payload, cert: Buffer.alloc(0) }));
  lie.bytes.writeUInt32LE(lie.overlayAt, 0x40 + 24 + 96 + 32);
  lie.bytes.writeUInt32LE(payload.length, 0x40 + 24 + 96 + 36);
  f = analyse(lie.bytes);
  const m = (f._innerFiles || []).filter(e => e.source === 'overlay');
  assert.deepEqual(plain(m.map(e => [e.offset - lie.overlayAt, e.size])), [[0, payload.length]]);
  const what = f.exeInfo.contents.listed.map(x => x.what);
  assert.ok(!what.some(w => /certificate/.test(w)), what.join(' | '));
  // Pointed into the program's sections, or past the file's end: none.
  for (const [at, size] of [[0x200, 64], [lie.overlayAt, payload.length + 4096]]) {
    const b = Buffer.from(lie.bytes);
    b.writeUInt32LE(at, 0x40 + 24 + 96 + 32);
    b.writeUInt32LE(size, 0x40 + 24 + 96 + 36);
    const g = analyse(b);
    assert.ok(!g.exeInfo.contents.listed.some(x => /certificate/.test(x.what)), at + ': ' + g.exeInfo.contents.listed.map(x => x.what).join(' | '));
  }
});

test('the COFF symbol table and what a reader claimed are not listed again', () => {
  const extra = rnd(3000, 12);
  const { bytes, overlayAt } = P.pe({ symbols: { count: 40, strings: 'a_symbol\0another\0' }, overlay: extra });
  let f = analyse(bytes);
  const ov = (f._innerFiles || []).filter(e => e.source === 'overlay');
  assert.equal(ov.length, 1);
  assert.equal(ov[0].offset, overlayAt);
  assert.match(saidText(f), /the COFF symbol table \| part of the program/);
  // A ZIP read as ZIP readers read it (passed in by the route).
  f = analyse(bytes, { claims: [{ start: overlayAt, end: overlayAt + extra.length, by: 'zip', label: 'a ZIP archive', path: '[ZIP archive at byte 1]' }] });
  assert.equal((f._innerFiles || []).filter(e => e.source === 'overlay').length, 0);
  // It is a file inside (the route lists it): listed and counted as one.
  assert.doesNotMatch(saidText(f), /read by ZIP readers/);
  const zr = f.exeInfo.contents.listed.filter(x => x.source === 'zip');
  assert.deepEqual(JSON.parse(JSON.stringify(zr.map(x => [x.path, x.offset, x.size]))), [['[ZIP archive at byte 1]', overlayAt, extra.length]]);
  assert.equal(f.exeInfo.contents.counts.zip, 1);
});

test('the readers keep their members, tagged by source; the overlay a PyInstaller archive takes is not listed again', () => {
  const f = analyse(read('examples/pe/pyinstaller-lure.exe'));
  const py = (f._innerFiles || []).filter(e => e.source === 'python');
  assert.ok(py.length > 5);
  assert.equal((f._innerFiles || []).filter(e => e.source === 'overlay').length, 0);
  assert.match(saidText(f), /the PyInstaller archive \| read by the Python program reader/);
  assert.equal(f.exeInfo.contents.counts.python, py.length);
  const au = analyse(read('examples/pe/autoit-dropper.exe'));
  assert.ok(au._innerFiles.some(e => e.source === 'autoit'));
  assert.ok(!au._innerFiles.some(e => e.source === 'resource' && /SCRIPT/.test(e.path)));
  const dn = analyse(read('examples/pe/dotnet-loader.exe'));
  assert.ok(dn._innerFiles.length && dn._innerFiles.every(e => e.source === 'dotnet' || e.source === 'resource' || e.source === 'overlay'));
});

test('the caps: EXE_MAX_MEMBERS across sources, the archive budget', () => {
  assert.equal(L.EXE_MAX_MEMBERS, 2000);
  assert.equal(L.EXE_RESOURCE_MIN_BYTES, 16 * 1024);
  const { bytes } = P.pe({ rsrc: P.resources([{ type: 10, names: [1, 2, 3].map(i => ({ name: i, langs: [{ lang: 0, data: rnd(17000, 20 + i) }] })) }]) });
  const pe = new PeRenderer()._parse(new Uint8Array(ab(bytes)));
  // A reader listed 2,000 files before: the reader's files come first
  // (each reader knows which of its files hold the program), the list is
  // cut at 2,000 and the cut is said: these resources are what is cut.
  const f = { externalRefs: [], interestingStrings: [], metadata: {}, _innerFiles: [] };
  for (let i = 0; i < 2000; i++) f._innerFiles.push(Object.assign(ctx.InnerFiles.entry('m' + i, 1, () => new Uint8Array(1)), { source: 'python' }));
  ExeContents.apply(f, new Uint8Array(ab(bytes)), { format: 'pe', pe, overlay: null, claims: [], budget: null });
  assert.equal(f._innerFiles.length, 2000);
  assert.deepEqual(plain(f._innerFiles.slice(0, 3).map(e => e.source)), ['python', 'python', 'python']);
  assert.equal(f._innerFiles.filter(e => e.source === 'resource').length, 0);
  assert.ok(f.incomplete.some(x => /listed only in part/.test(x.what) && /2,003 files; the first 2,000/.test(x.why)));
  // An archive budget that takes one more entry.
  let left = 1;
  const budget = { consume: () => left-- > 0, reason: 'budget gone' };
  const g = { externalRefs: [], interestingStrings: [], metadata: {} };
  ExeContents.apply(g, new Uint8Array(ab(bytes)), { format: 'pe', pe, overlay: null, claims: [], budget });
  assert.equal(g._innerFiles.length, 1);
  assert.equal(g.exeInfo.contents.notListed.filter(x => /archive budget/.test(x.why)).length, 2);
  assert.ok(g.incomplete.some(x => x.why === 'budget gone'));
});

test('many large overlapping leaves: bounded time, each byte listed once', () => {
  // 512 leaves, each 8 MiB, each starting one byte after the last, over
  // one region of the resource section: one file, and 510 one-byte tails.
  const MB8 = 8 * 1024 * 1024;
  const tree = [{ type: 10, names: [{ name: 0, langs: [{ lang: 0, data: rnd(MB8 + 600, 30) }] }] }];
  for (let i = 1; i < 256; i++) tree[0].names.push({ name: i, langs: [{ lang: 0, data: Buffer.alloc(0), at: 0 }, { lang: 1, data: Buffer.alloc(0), at: 0 }] });
  const built = P.pe({ rsrcRaw: (rva) => {
    const b = P.resources(tree)(rva);
    const entries = findEntries(b);
    const blobRva = b.readUInt32LE(entries[0]);
    entries.forEach((e, i) => { b.writeUInt32LE(blobRva + i, e); b.writeUInt32LE(MB8, e + 4); });
    return b;
  } });
  const t0 = Date.now();
  const f = analyse(built.bytes);
  const ms = Date.now() - t0;
  const res = (f._innerFiles || []).filter(e => e.source === 'resource');
  assert.equal(res.length, 1);
  assert.equal(res[0].size, MB8);
  // (A one-byte tail that is zero is silent.)
  const m = /parts of resources \((\d+) stretches\) \| under 16 bytes/.exec(saidText(f));
  assert.ok(m && Number(m[1]) >= 500 && Number(m[1]) <= 510, saidText(f));
  assert.ok(ms < 20000, ms + ' ms');
  assert.ok(res[0].read().length <= L.INNER_MAX_FILE_BYTES);
});

test('ELF and Mach-O: the bytes past the image; a universal binary\'s slices said', () => {
  const elf = analyseElf(read('examples/elf/overlay-zip-elf'));
  const ov = (elf._innerFiles || []).filter(e => e.source === 'overlay');
  // The ZIP appended to it is the route's (ZipRecover); here alone, the
  // overlay is a member.
  assert.equal(ov.length, 1);
  assert.equal(elf.exeInfo.contents.listed[0].what.startsWith('Archive') || /ZIP/.test(elf.exeInfo.contents.listed[0].what), true);
  const mo = new MachoRenderer().analyzeForSecurity(ab(read('examples/macos-system/overlay-random.dylib')), 'x.dylib');
  assert.equal((mo._innerFiles || []).filter(e => e.source === 'overlay').length, 1);
  // Universal: two thin slices, data between them and after the last.
  const thin = read('examples/macos-system/overlay-random.dylib');
  const span = Math.ceil(thin.length / 0x1000) * 0x1000 + 0x2000;
  const fat = Buffer.alloc(0x1000 + span * 2 + 5000);
  fat.writeUInt32BE(0xCAFEBABE, 0);
  fat.writeUInt32BE(2, 4);
  const put = (i, cpu, off, size) => { fat.writeUInt32BE(cpu, 8 + 20 * i); fat.writeUInt32BE(off, 16 + 20 * i); fat.writeUInt32BE(size, 20 + 20 * i); fat.writeUInt32BE(12, 24 + 20 * i); };
  put(0, 0x01000007, 0x1000, thin.length);
  put(1, 0x0100000C, 0x1000 + span, thin.length);
  thin.copy(fat, 0x1000);
  thin.copy(fat, 0x1000 + span);
  // Each slice is a Mach-O for the CPU its entry names.
  fat.writeUInt32LE(0x01000007, 0x1000 + 4);
  fat.writeUInt32LE(0x0100000C, 0x1000 + span + 4);
  rnd(3000, 40).copy(fat, 0x1000 + thin.length + 100);
  rnd(5000, 41).copy(fat, fat.length - 5000);
  const u = new MachoRenderer().analyzeForSecurity(ab(fat), 'u');
  const listed = u.exeInfo.contents.listed.map(x => x.what);
  assert.ok(listed.some(w => /between slices/.test(w)), listed.join('; '));
  assert.ok(listed.some(w => /after the last slice/.test(w)), listed.join('; '));
  assert.ok(listed.some(w => /past the image of the/.test(w)), listed.join('; '));
  // The other architecture's build is a file of its own.
  const sl = u._innerFiles.filter(e => e.source === 'slice');
  assert.deepEqual(plain(sl.map(e => [e.path, e.offset, e.size])), [['[slice] ARM64 (AArch64)', 0x1000 + span, thin.length]]);
});

function analyseElf(b) { return new ElfRenderer().analyzeForSecurity(ab(b), 'x'); }

test('the report says what was listed and what was not', () => {
  const f = analyse(Buffer.concat([read('examples/pe/rcdata-dropper.exe'), Buffer.alloc(64)]));
  const facts = ctx.ReportFacts.collect(f, { size: 3072 });
  const g = facts.groups.find(x => x.key === 'exe.contents');
  assert.ok(g);
  assert.deepEqual(plain(g.pairs.slice(0, 2)), [['Files inside', 1], ['By source', 'resource 1']]);
  const t = facts.groups.find(x => x.key === 'exe.contents.listed');
  assert.equal(t.rows[0][0], '[resource] RCDATA/1');
  assert.ok(facts.groups.find(x => x.key === 'exe.contents.notListed'));
});
