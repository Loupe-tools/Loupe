'use strict';
// ════════════════════════════════════════════════════════════════════════════
// exe-contents-cases.test.js — a file a program carries is a file inside it
// from its own first byte, and gets the verdict it gets when it is opened
// alone, wherever the program's headers, tables or readers would hide it.
//
// Every case goes through the Node build (dist/loupe-mcp.js: detection, the
// analysers, the program's listing, the contents scan and the verdict) and
// embeds a repo fixture byte for byte: a script (example.vbs), a program
// (rcdata-dropper.exe) or an archive (vbs-dropper.zip, example.zip). A case
// passes when a member of the program has the fixture's SHA-256 and the
// fixture's own tier. The shapes:
//   • the order the contents scan reaches files in (an appended ZIP behind
//     hundreds of gaps between its entries, a payload behind 150 small
//     archives in the resources);
//   • a ZIP appended to a program, rated as the archive any ZIP tool opens;
//   • a cabinet whose MSZIP block refers back into the block before it
//     (read as cabinet readers read it), in a program's resources;
//   • a program's own data, to which the rules for an executable hidden in
//     another kind of file do not apply;
//   • header sizes taken at their word (SizeOfOptionalHeader, e_ehsize,
//     e_shentsize, sizeofcmds);
//   • Certificate Table entries whose headers do not read, or that follow
//     an entry no signature was read from; a code signature that is only a
//     magic and a length;
//   • text in a resource type the loader reads;
//   • a weak magic in a small piece; bytes after an AutoIt script;
//   • certificate entries whose bodies are text, or whose length bytes
//     look like gzip's magic; a walk past its cap;
//   • a Mach-O load command stretched over a file, inside and past
//     sizeofcmds; a code-signing blob inside the SuperBlob;
//   • a py2exe script resource that does not make an appended ZIP the
//     program's own; a second PYZ, and bytes inside a PYZ no module takes;
//   • the order by kind, whoever listed the file; a file a reader stores
//     compressed (its kind not known before it is read) behind more than
//     300 of the program's modules;
//   • a file written raw after a certificate entry whose header is in
//     doubt; a file whose head reads as a revision and type whose length
//     does not fit; the cap on places in doubt;
//   • a name in a Mach-O load command past the 256 bytes Loupe's reader
//     reads, of a kind it does not read; section headers past the 256 it
//     reads.
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');
const crypto = require('node:crypto');
const P = require('../helpers/pe-builder.js');
const S = require('../helpers/exe-shapes.js');
const Y = require('../helpers/python-builder.js');

const REPO = path.resolve(__dirname, '..', '..');
const BUNDLE = path.join(REPO, 'dist', 'loupe-mcp.js');
const read = (rel) => fs.readFileSync(path.join(REPO, 'examples', rel));
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const rnd = (n, seed) => {
  const out = Buffer.alloc(n);
  for (let i = 0, k = 0; i < n; k++) {
    const h = crypto.createHash('sha256').update('c:' + seed + ':' + k).digest();
    h.copy(out, i);
    i += h.length;
  }
  return out;
};

const VBS = 'windows-scripts/example.vbs';
const DROP = 'pe/rcdata-dropper.exe';
const VZIP = 'archives/vbs-dropper.zip';
const EZIP = 'archives/example.zip';
const GZ = 'archives/example.gz';
const IQY = 'office/example.iqy';
const EML = 'email/phishing-example.eml';
const SLK = 'office/example.slk';

let L, an, tmp, roots;
test.before(() => {
  assert.ok(fs.existsSync(BUNDLE), 'dist/loupe-mcp.js is missing: python3 scripts/build.py --node');
  L = require(BUNDLE);
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-exe-cases-'));
  roots = L.LoupeFiles.makeRoots([tmp]);
  an = L.LoupeAnalyser.create({ timeoutMs: 60000, memoryMb: 512 });
});
test.after(async () => {
  if (an) await an.close();
  if (tmp) fs.rmSync(tmp, { recursive: true, force: true });
});

let seq = 0;
async function analyse(bytes, name) {
  const file = path.join(tmp, `${++seq}-${name}`);
  fs.writeFileSync(file, bytes);
  const { entry } = await an.open(L.LoupeFiles.locate(roots, file), { roots });
  return entry.report.root;
}
// A fixture's tier when it is opened alone, under its own name.
const alone = new Map();
async function aloneTier(rel) {
  if (!alone.has(rel)) alone.set(rel, (await analyse(read(rel), path.basename(rel))).severity);
  return alone.get(rel);
}
const kids = (n) => (n.children || []).filter(c => c.kind === 'file');
const show = (n) => kids(n).map(c => `${c.name}:${c.severity}`).join(' | ');
const rows = (n) => (n.detections || []).map(d => `${d.severity} ${d.text}`);
// The member of `root` (at any depth) that is the fixture, byte for byte.
function memberOf(root, rel) {
  return memberWith(root, sha(read(rel)));
}
function memberWith(root, want) {
  const walk = (n) => {
    for (const c of kids(n)) {
      if (c.hashes && c.hashes.sha256 === want) return c;
      const d = walk(c);
      if (d) return d;
    }
    return null;
  };
  return walk(root);
}
// The fixture is a file inside the program from its own first byte, with
// its own tier, and the program is rated at least that.
const RANK = { low: 1, medium: 2, high: 3, critical: 4 };
async function carries(bytes, name, rel) {
  const root = await analyse(bytes, name);
  const m = memberOf(root, rel);
  assert.ok(m, `${rel} is not a file inside ${name}: ${show(root)}`);
  const want = await aloneTier(rel);
  assert.equal(m.severity, want, `${rel} inside ${name} (${m.name})`);
  assert.ok(RANK[root.severity] >= RANK[want], `${name}: ${root.severity} under ${want}`);
  return { root, m };
}
// The same for a fixture with a few bytes changed (`payload`), against
// its own tier when it is opened alone as `payloadName`.
async function carriesBytes(bytes, name, payload, payloadName) {
  const root = await analyse(bytes, name);
  const m = memberWith(root, sha(payload));
  assert.ok(m, `${payloadName} is not a file inside ${name}: ${show(root)}`);
  const want = (await analyse(payload, payloadName)).severity;
  assert.equal(m.severity, want, `${payloadName} inside ${name} (${m.name})`);
  assert.ok(RANK[root.severity] >= RANK[want], `${name}: ${root.severity} under ${want}`);
  return { root, m };
}
const plain = () => P.pe({}).bytes;

// ── 1. The order the contents scan reaches files in ─────────────────────────

test('an appended ZIP behind 310 gaps between its entries is reached first', async () => {
  const base = plain();
  const files = [{ name: 'example.vbs', data: read(VBS), method: 8 }];
  for (let i = 0; i < 310; i++) files.push({ name: 'f' + i, data: Buffer.from('ab'), gapAfter: rnd(17, i) });
  const { root } = await carries(Buffer.concat([base, S.zip(base.length, files)]), 'zip-gaps.exe', VBS);
  assert.match(kids(root)[0].name, /^\[ZIP archive at byte/);
  // The gaps are small pieces of data: the largest 64 are listed.
  assert.ok(kids(root).filter(c => /^\[overlay/.test(c.name)).length <= 64);
});

test('a payload behind 150 small archives in the resources is reached', async () => {
  const names = [];
  for (let k = 0; k < 150; k++) names.push({ name: 'F' + String(k).padStart(4, '0'), langs: [{ lang: 0x409, data: zlib.gzipSync(Buffer.from('filler ' + k)) }] });
  names.push({ name: 'Z', langs: [{ lang: 0x409, data: read(VZIP) }] });
  await carries(P.pe({ rsrc: P.resources([{ type: 10, names }]) }).bytes, 'many-gz.exe', VZIP);
});

// ── 2. A ZIP appended to a program ──────────────────────────────────────────

test('a ZIP appended to a program is rated as the archive any ZIP tool opens, names included', async () => {
  // A ZIP that holds a program under its own name: the archive rules rate
  // it by that name.
  const files = [{ name: 'example.exe', data: read('pe/example.exe'), method: 8 }];
  const zipAlone = await analyse(S.zip(0, files), 'example-in.zip');
  const base = plain();
  const root = await analyse(Buffer.concat([base, S.zip(base.length, files)]), 'pe-zip.zip');
  const z = kids(root).find(c => /^\[ZIP archive at byte/.test(c.name));
  assert.ok(z, show(root));
  assert.equal(z.severity, zipAlone.severity);
  assert.ok(RANK[root.severity] >= RANK[zipAlone.severity], root.severity + ' under ' + zipAlone.severity);
  // And the fixture's own archive, appended as it is.
  const e = await analyse(Buffer.concat([base, read(EZIP)]), 'pe-example.zip');
  assert.equal(kids(e).find(c => /^\[ZIP archive at byte/.test(c.name)).severity, await aloneTier(EZIP));
});

// ── 3. MSZIP ────────────────────────────────────────────────────────────────

test('a cabinet a program carries whose second MSZIP block refers back into the first: its file is read', async () => {
  // A full first block (32 KiB, as writers fill every block but the
  // last) that ends with the script's text, then the script itself in the
  // second block, written as references back into the first.
  const text = read(VBS);
  const one = Buffer.alloc(32768, 0x20);
  text.copy(one, one.length - text.length);
  const d1 = Buffer.concat([Buffer.from('CK'), zlib.deflateRawSync(one)]);
  const d2 = Buffer.concat([Buffer.from('CK'), zlib.deflateRawSync(text, { dictionary: one })]);
  const cab = S.cab([{ name: 'filler.txt', size: one.length }, { name: 'example.vbs', size: text.length }], [{ data: d1, out: one.length }, { data: d2, out: text.length }]);
  await carries(cab, 'backref.cab', VBS);
  const names = [{ name: 'CABINET', langs: [{ lang: 0x409, data: cab }] }];
  await carries(P.pe({ rsrc: P.resources([{ type: 10, names }]) }).bytes, 'cab-rcdata.exe', VBS);
});

// ── 4. A program's own data ─────────────────────────────────────────────────

test('a program\'s own data is not rated as an executable hidden in another kind of file; opened alone it is', async () => {
  const blob = Buffer.concat([Buffer.from('config line\n'.repeat(40)), read(DROP), Buffer.from('more config\n'.repeat(40))]);
  const root = await analyse(Buffer.concat([plain(), blob]), 'own-data.exe');
  const ov = kids(root).find(c => c.name === '[overlay]');
  assert.ok(ov, show(root));
  const hidden = /Windows executable hidden inside a document/;
  assert.ok(!rows(ov).some(r => hidden.test(r)), rows(ov).join(' | '));
  assert.notEqual(root.severity, 'critical');
  const blobAlone = await analyse(blob, 'blob.bin');
  assert.ok(rows(blobAlone).some(r => hidden.test(r)), rows(blobAlone).join(' | '));
});

// ── 5. Header sizes ─────────────────────────────────────────────────────────

test('SizeOfOptionalHeader stretched over a program: the program is listed', async () => {
  const drop = read(DROP);
  const optSize = 0xE0 + drop.length;
  const table = 0x40 + 24 + optSize;
  const hdr = Math.ceil((table + 80) / 0x200) * 0x200;
  const sections = [{ name: '.text', va: 0x1000, vsize: 0x200, raw: hdr, rawSize: 0x200, fill: 0x90 }, { name: '.data', va: 0x2000, vsize: 0x200, raw: hdr + 0x200, rawSize: 0x200, fill: 0x11 }];
  await carries(S.mkpe({ size: hdr + 0x400, optSize, sizeOfHeaders: hdr, sections, put: [[0x40 + 24 + 0xE0, drop]] }), 'optsize.exe', DROP);
});

test('ELF: e_ehsize and e_shentsize stretched over a program: the program is listed', async () => {
  const drop = read(DROP);
  const seg = [{ type: 1, offset: 0, filesz: 0x180 }];
  const text = { name: '.text', type: 1, flags: 6, offset: 0x78, size: 0x100 };
  const shoff = 0x1000;
  await carries(S.mkelf({ size: shoff + 3 * 64, ehsize: 0x7FF, segs: seg, secs: [text], shoff, put: [[shoff - drop.length, drop]] }), 'ehsize.elf', DROP);
  const shent = 64 + drop.length;
  await carries(S.mkelf({ size: 0x400 + 3 * shent, shentsize: shent, segs: seg, secs: [text], shoff: 0x400, put: [[0x400 + 64, drop]] }), 'shentsize.elf', DROP);
});

test('Mach-O: sizeofcmds stretched over a program: the program is listed', async () => {
  const drop = read(DROP);
  await carries(S.mkmacho({ size: 0x2000, segs: [{ name: '__TEXT', fileoff: 0x1000, filesize: 0x1000 }], sizeofcmdsExtra: 0xC00, put: [[0x1000 - drop.length, drop]] }), 'sizeofcmds.macho', DROP);
});

// ── 6. Certificate Table entries ────────────────────────────────────────────

function entry(len, rev, type, body) {
  const h = Buffer.alloc(8);
  h.writeUInt32LE(len >>> 0, 0);
  h.writeUInt16LE(rev, 4);
  h.writeUInt16LE(type, 6);
  return Buffer.concat([h, body]);
}
test('certificate entries after a real signature: each is listed from its body\'s first byte', async () => {
  const drop = read(DROP);
  const sig = P.winCert(P.realSignature());
  const tables = {
    'bad revision': Buffer.concat([sig, entry(8 + drop.length, 0x0300, 2, drop)]),
    'length past the table': Buffer.concat([sig, entry(0x7FFFFFF0, 0x0200, 2, drop)]),
    'length 0': Buffer.concat([sig, entry(0, 0x0200, 2, drop)]),
    'after an entry no signature was read from': Buffer.concat([sig, P.winCert(Buffer.alloc(40, 0x78)), P.winCert(drop)]),
    'raw, not an entry': Buffer.concat([sig, drop]),
  };
  for (const [what, cert] of Object.entries(tables)) {
    await carries(P.pe({ cert }).bytes, what.replace(/\W+/g, '-') + '.exe', DROP);
  }
  // The first entry's revision is 0: Loupe's Authenticode reader still
  // reads the signature in it; the entry after it is listed.
  const s0 = Buffer.from(sig);
  s0.writeUInt16LE(0, 4);
  await carries(P.pe({ cert: Buffer.concat([s0, P.winCert(drop)]) }).bytes, 'rev0.exe', DROP);
});

test('Mach-O: a code signature that is a magic and a length only covers no program after it', async () => {
  const drop = read(DROP);
  const sb = Buffer.alloc(12);
  sb.writeUInt32BE(0xFADE0CC0, 0);
  sb.writeUInt32BE(12 + drop.length, 4);
  await carries(S.mkmacho({ size: 0x1000 + 12 + drop.length, segs: [{ name: '__TEXT', fileoff: 0, filesize: 0x1000 }], cs: [0x1000, 12 + drop.length], put: [[0x1000, sb], [0x100C, drop]] }), 'superblob.macho', DROP);
});

// ── 7. Text in a resource type the loader reads ─────────────────────────────

test('a script stored as a version resource is listed', async () => {
  await carries(P.pe({ rsrc: P.resources([{ type: 16, names: [{ name: 1, langs: [{ lang: 0, data: read(VBS) }] }] }]) }).bytes, 'version.exe', VBS);
});

// ── 8. A weak magic; a reader's bytes ───────────────────────────────────────

test('48 bytes that start like an OpenPGP key are the program\'s data, not a key', async () => {
  const gap = rnd(48, 'pgp');
  gap[0] = 0x95; gap[1] = 0x04;
  const root = await analyse(Buffer.concat([plain(), gap]), 'pgp-tag.exe');
  const ov = kids(root).find(c => c.name === '[overlay]');
  assert.ok(ov, show(root));
  assert.notEqual(ov.format && ov.format.id, 'pgp');
  assert.equal(root.severity, 'low', rows(root).join(' | '));
});

test('bytes after a compiled AutoIt script are listed from their first byte', async () => {
  await carries(Buffer.concat([read('pe/autoit-legacy.exe'), read(VBS)]), 'autoit-plus.exe', VBS);
});

// ── 9. Certificate entries whose bodies are text ────────────────────────────

test('certificate entries the lengths delimit lose their header whatever their fields say: text bodies too', async () => {
  const sig = P.winCert(P.realSignature());
  for (const rel of [IQY, EML, SLK]) {
    const body = read(rel);
    const name = path.basename(rel).replace(/\W+/g, '-');
    // No signature: one entry, revision 0, type 0.
    await carries(P.pe({ cert: entry(8 + body.length, 0, 0, body) }).bytes, name + '-rev0.exe', rel);
    // After a real signature.
    await carries(P.pe({ cert: Buffer.concat([sig, entry(8 + body.length, 0, 0, body)]) }).bytes, name + '-sig-rev0.exe', rel);
  }
});

test('certificate table: text written raw after the signature, and a header whose length bytes look like gzip', async () => {
  const sig = P.winCert(P.realSignature());
  // Raw text, no entry header: listed from its own first byte.
  await carries(P.pe({ cert: Buffer.concat([sig, read(VBS)]) }).bytes, 'raw-text.exe', VBS);
  // An entry whose length field reads 1F 8B 08 08 and whose revision is
  // 0: no magic decides between the two readings, its body is listed.
  const h = Buffer.from([0x1F, 0x8B, 0x08, 0x08, 0, 0, 0, 0]);
  await carries(P.pe({ cert: Buffer.concat([sig, h, read(GZ)]) }).bytes, 'gzip-length.exe', GZ);
  // And the same as raw gzip after the signature (the reading as data).
  await carries(P.pe({ cert: Buffer.concat([sig, read(GZ)]) }).bytes, 'raw-gzip.exe', GZ);
});

test('certificate table: a walk that stops at its cap says so', async () => {
  const sig = P.winCert(P.realSignature());
  const parts = [sig];
  for (let i = 0; i < 4100; i++) parts.push(entry(8, 0x0200, 2, Buffer.alloc(0)));
  parts.push(P.winCert(read(VBS)));
  const root = await analyse(P.pe({ cert: Buffer.concat(parts) }).bytes, 'cert-cap.exe');
  assert.ok(rows(root).some(r => /more than 4,096 entries in the certificate table/.test(r)), rows(root).join(' | '));
  assert.ok(kids(root).length >= 1, show(root));
});

// ── 10. Mach-O load commands and code-signing blobs ─────────────────────────

test('Mach-O: a load command stretched over a program covers what its kind holds', async () => {
  const drop = read(DROP);
  // The header (32 bytes), the segment's command (72), then the command
  // that takes in the program; the segment starts where the commands end.
  const seg = (at) => [{ name: '__TEXT', fileoff: at, filesize: 0x100 }];
  // LC_UUID (24 bytes) whose cmdsize takes in the program, inside sizeofcmds.
  const uuid = Buffer.alloc(24 + drop.length);
  uuid.writeUInt32LE(0x1B, 0);
  uuid.writeUInt32LE(uuid.length, 4);
  drop.copy(uuid, 24);
  const end = 32 + 72 + uuid.length + 24;
  await carries(S.mkmacho({ size: end + 0x100, segs: seg(end), cmds: [uuid] }), 'lc-uuid.macho', DROP);
  // The last command (LC_MAIN, 24 bytes) whose cmdsize runs past sizeofcmds.
  const at = 32 + 72 + 24;
  const b = S.mkmacho({ size: at + drop.length + 0x100, segs: seg(at + drop.length) });
  b.writeUInt32LE(24 + drop.length, at - 24 + 4);
  drop.copy(b, at);
  await carries(b, 'lc-main.macho', DROP);
});

test('Mach-O: a code-signing blob inside the SuperBlob covers what the reader reads of it', async () => {
  const drop = read(DROP);
  for (const [magic, hdr, what] of [[0xFADE0C01, 8, 'requirements'], [0xFADE0C02, 44, 'code-directory'], [0xFADE0B01, 8, 'cms']]) {
    const blob = Buffer.alloc(hdr + drop.length);
    blob.writeUInt32BE(magic, 0);
    blob.writeUInt32BE(blob.length, 4);
    drop.copy(blob, hdr);
    const sb = Buffer.alloc(20);
    sb.writeUInt32BE(0xFADE0CC0, 0);
    sb.writeUInt32BE(20 + blob.length, 4);
    sb.writeUInt32BE(1, 8);
    sb.writeUInt32BE(20, 16);
    const cs = Buffer.concat([sb, blob]);
    await carries(S.mkmacho({ size: 0x1000 + cs.length, segs: [{ name: '__TEXT', fileoff: 0, filesize: 0x1000 }], cs: [0x1000, cs.length], put: [[0x1000, cs]] }), what + '.macho', DROP);
  }
});

// ── 11. Python readers ──────────────────────────────────────────────────────

test('a py2exe script resource alone does not make an appended ZIP the program\'s own', async () => {
  const files = [{ name: 'example.exe', data: read('pe/example.exe'), method: 8 }];
  const zipAlone = await analyse(S.zip(0, files), 'example-in.zip');
  const code = Buffer.from(Y.marshal({ list: [Y.code({ name: '<module>', filename: 'main.py' })] }, 'py311'));
  const stub = P.pe({ rsrc: P.resources([{ type: 'PYTHONSCRIPT', names: [{ name: 1, langs: [{ lang: 0, data: Buffer.from(Y.py2exeScript(code)) }] }] }]) }).bytes;
  const root = await analyse(Buffer.concat([stub, S.zip(stub.length, files)]), 'fake-py2exe.zip');
  const z = kids(root).find(c => /^\[ZIP archive at byte/.test(c.name));
  assert.ok(z, show(root));
  assert.equal(z.severity, zipAlone.severity);
  assert.ok(RANK[root.severity] >= RANK[zipAlone.severity], root.severity + ' under ' + zipAlone.severity);
});

test('PyInstaller: a second PYZ entry, and bytes inside the PYZ no module takes, are listed', async () => {
  const body = read(DROP);
  const mod = Buffer.from(Y.marshal(Y.code({ names: ['os'] }), 'py311'));
  const main = { name: 'main', type: 's', data: Y.marshal(Y.code({ names: ['app'] })), compress: true };
  const pyz = () => Buffer.from(Y.pyz([{ name: 'app', kind: 0, data: mod }], { magic: 3531 }));
  const host = (entries) => P.pe({ overlay: Buffer.from(Y.carchive(entries, { pyver: 312, lib: 'python312.dll' })) }).bytes;
  await carries(host([main, { name: 'PYZ-00.pyz', type: 'z', data: pyz() }, { name: 'PYZ-01.pyz', type: 'z', data: body }]), 'second-pyz.exe', DROP);
  const z = pyz();
  const toc = z.readInt32BE(8);
  const spliced = Buffer.concat([z.subarray(0, toc), body, z.subarray(toc)]);
  spliced.writeInt32BE(toc + body.length, 8);
  await carries(host([main, { name: 'PYZ-00.pyz', type: 'z', data: spliced }]), 'inside-pyz.exe', DROP);
});

// ── 12. The order by kind ───────────────────────────────────────────────────

test('what a program carries is reached by kind, whoever listed it', async () => {
  // One ZIP resource of 300 one-byte files, then a script: the script is
  // analysed before the archive's files use up the scan.
  const many = [];
  for (let i = 0; i < 300; i++) many.push({ name: 'f' + i, data: Buffer.from([0x41 + (i % 26)]) });
  await carries(P.pe({ rsrc: P.resources([{ type: 10, names: [{ name: 1, langs: [{ lang: 0, data: S.zip(0, many) }] }, { name: 2, langs: [{ lang: 0, data: read(VBS) }] }] }]) }).bytes, 'zip300-vbs.exe', VBS);
  // A mix of kinds and sources: the Python reader's files (a script, a
  // module, an image it stores as it is), resources (data, an archive, a
  // script, a program) and an appended ZIP.
  const png = read('images/example.png');
  const mod = Buffer.from(Y.marshal(Y.code({ names: ['os'] }), 'py311'));
  const arc = Y.carchive([
    { name: 'main', type: 's', data: Y.marshal(Y.code({ names: ['app'] })), compress: true },
    { name: 'PYZ-00.pyz', type: 'z', data: Y.pyz([{ name: 'app', kind: 0, data: mod }], { magic: 3531 }) },
    { name: 'logo.png', type: 'x', data: png },
  ], { pyver: 312, lib: 'python312.dll' });
  const rsrc = P.resources([{ type: 10, names: [
    { name: 'BLOB', langs: [{ lang: 0, data: rnd(20000, 'blob') }] },
    { name: 'GZ', langs: [{ lang: 0, data: read(GZ) }] },
    { name: 'VBS', langs: [{ lang: 0, data: read(VBS) }] },
    { name: 'EXE', langs: [{ lang: 0, data: read(DROP) }] },
  ] }]);
  const root = await analyse(P.pe({ rsrc, overlay: Buffer.from(arc) }).bytes, 'mix.exe');
  const order = kids(root).map(c => c.name);
  const at = (re) => order.findIndex(n => re.test(n));
  const pos = { main: at(/^main\.pyc$/), app: at(/^app\.pyc$/), vbs: at(/^VBS$/), exe: at(/^EXE$/), gz: at(/^GZ$/), png: at(/^logo\.png$/), blob: at(/^BLOB$/) };
  for (const [k, v] of Object.entries(pos)) assert.ok(v >= 0, k + ' missing: ' + order.join(' | '));
  // Programs and scripts (the reader's first), then the archive, then the
  // image, data last.
  assert.ok(pos.main < pos.vbs && pos.app < pos.vbs && pos.main < pos.exe, order.join(' | '));
  assert.ok(Math.max(pos.vbs, pos.exe) < pos.gz && pos.gz < pos.png && pos.png < pos.blob, order.join(' | '));
});

test('the small-piece cap keeps the largest and says what it drops above data', async () => {
  const payload = read(GZ);
  const names = [{ name: 'PAYLOAD', langs: [{ lang: 0, data: payload }] }];
  for (let k = 0; k < 64; k++) names.push({ name: 'G' + String(k).padStart(3, '0'), langs: [{ lang: 0, data: zlib.gzipSync(rnd(400, 'g' + k)) }] });
  const root = await analyse(P.pe({ rsrc: P.resources([{ type: 10, names }]) }).bytes, 'cap.exe');
  assert.ok(rows(root).some(r => /1 more pieces of gzip-compressed data under 16,384 bytes were not listed/.test(r)), rows(root).join(' | '));
});

test('a file a reader stores compressed is reached behind 320 of the program\'s modules, and behind a ZIP of 300 files', async () => {
  const mod = Buffer.from(Y.marshal(Y.code({ names: ['os'] }), 'py311'));
  const mods = [];
  for (let i = 0; i < 320; i++) mods.push({ name: 'app' + String(i).padStart(3, '0'), kind: 0, data: mod });
  const main = { name: 'main', type: 's', data: Y.marshal(Y.code({ bytecode: Uint8Array.from([108, 0]), names: ['app'] })), compress: true };
  const arc = Buffer.from(Y.carchive([main, { name: 'PYZ-00.pyz', type: 'z', data: Y.pyz(mods, { magic: 3531 }) },
    { name: 'payload.vbs', type: 'x', data: read(VBS), compress: true }], { pyver: 312, lib: 'python312.dll' }));
  await carries(P.pe({ overlay: arc }).bytes, 'pyi-320.exe', VBS);
  // A ZIP resource of 300 one-byte files (an archive, ranked after the
  // programs) in front of a smaller program.
  const many = [];
  for (let i = 0; i < 300; i++) many.push({ name: 'f' + i, data: Buffer.from([0x41 + (i % 26)]) });
  const small = Buffer.from(Y.carchive([main, { name: 'PYZ-00.pyz', type: 'z', data: Y.pyz(mods.slice(0, 1), { magic: 3531 }) },
    { name: 'payload.vbs', type: 'x', data: read(VBS), compress: true }], { pyver: 312, lib: 'python312.dll' }));
  await carries(P.pe({ rsrc: P.resources([{ type: 10, names: [{ name: 1, langs: [{ lang: 0, data: S.zip(0, many) }] }] }]), overlay: small }).bytes, 'pyi-zip300.exe', VBS);
});

// An entry whose length fits and whose revision and type read as UTF-16
// text (42 00 43 00): its header is in doubt.
function u16Entry(len) {
  const b = Buffer.alloc(len);
  b.writeUInt32LE(len, 0);
  b.writeUInt16LE(0x42, 4);
  b.writeUInt16LE(0x43, 6);
  const t = 'inert text entry. ';
  for (let i = 8; i + 1 < len; i += 2) b.writeUInt16LE(t.charCodeAt((i / 2) % t.length), i);
  return b;
}
test('certificate table: a file written raw after an entry whose header is in doubt is listed from its own first byte', async () => {
  const sig = P.winCert(P.realSignature());
  for (const rel of [IQY, EML, SLK, DROP]) {
    const name = path.basename(rel).replace(/\W+/g, '-');
    await carries(P.pe({ cert: Buffer.concat([u16Entry(0x1020), read(rel)]) }).bytes, name + '-doubt.exe', rel);
    await carries(P.pe({ cert: Buffer.concat([sig, u16Entry(0x1020), read(rel)]) }).bytes, name + '-sig-doubt.exe', rel);
  }
  // Two places in doubt in front of it, and an entry whose header reads.
  await carries(P.pe({ cert: Buffer.concat([sig, u16Entry(0x1020), entry(72, 0x0200, 2, Buffer.alloc(64, 0x41)), u16Entry(0x400), read(IQY)]) }).bytes, 'doubts.exe', IQY);
});

test('certificate table: a file whose head reads as a revision and type, with a length that does not fit, is listed from its own first byte', async () => {
  const sig = P.winCert(P.realSignature());
  // gzip's modification time, bytes 4 to 7: 00 02 02 00.
  const gz = Buffer.from(read(GZ));
  gz.writeUInt16LE(0x0200, 4);
  gz.writeUInt16LE(2, 6);
  await carriesBytes(P.pe({ cert: Buffer.concat([sig, gz]) }).bytes, 'gz-mtime.exe', gz, 'example-mtime.gz');
  // A DOS header's e_cblp 0, e_cp 0x200, e_crlc 2: a length of 0x5A4D,
  // past this table.
  const pe = Buffer.from(read(DROP));
  pe.writeUInt16LE(0, 2);
  pe.writeUInt16LE(0x0200, 4);
  pe.writeUInt16LE(2, 6);
  await carriesBytes(P.pe({ cert: Buffer.concat([sig, pe]) }).bytes, 'pe-doshdr.exe', pe, 'dropper-doshdr.exe');
});

test('certificate table: past 4 places in doubt the rest of the table is not read from each, said; the place that ends the walk still is', async () => {
  const sig = P.winCert(P.realSignature());
  const parts = [sig];
  for (let i = 0; i < 40; i++) parts.push(entry(16, 0, 0, Buffer.alloc(8, 0x2A)));
  parts.push(read(IQY));
  const { root } = await carries(P.pe({ cert: Buffer.concat(parts) }).bytes, 'doubt-cap.exe', IQY);
  assert.ok(rows(root).some(r => /more than 4 places in the certificate table where no entry's header reads/.test(r)), rows(root).join(' | '));
});

test('Mach-O: a name in a load command is covered as far as Loupe\'s reader reads it, and only for the kinds whose name it reads', async () => {
  const iqy = read(IQY);
  // The name runs to the command's end, with no NUL.
  const named = (cmd, fixed, name) => {
    const c = Buffer.alloc(fixed + name.length);
    c.writeUInt32LE(cmd, 0);
    c.writeUInt32LE(c.length, 4);
    c.writeUInt32LE(fixed, 8);
    name.copy(c, fixed);
    return c;
  };
  const host = (cmd) => S.mkmacho({ size: 0x2000, segs: [{ name: '__TEXT', fileoff: 0x1000, filesize: 0x1000 }], cmds: [cmd] });
  const path256 = Buffer.from('/usr/lib/' + 'a'.repeat(247));
  // LC_LOAD_DYLIB and LC_RPATH: 256 bytes of the name are read.
  await carries(host(named(0x0C, 24, Buffer.concat([path256, iqy]))), 'dylib-256.macho', IQY);
  await carries(host(named(0x8000001C, 12, Buffer.concat([path256, iqy]))), 'rpath-256.macho', IQY);
  // LC_SUB_FRAMEWORK and LC_LOAD_UPWARD_DYLIB: the reader reads no name.
  await carries(host(named(0x12, 12, iqy)), 'sub-framework.macho', IQY);
  await carries(host(named(0x80000023, 24, iqy)), 'upward-dylib.macho', IQY);
  // A segment that counts 257 section headers: the reader reads 256, and
  // the file is where the 257th would be.
  const seg = Buffer.alloc(72 + 80 * 256 + iqy.length);
  seg.writeUInt32LE(0x19, 0);
  seg.writeUInt32LE(seg.length, 4);
  seg.write('__DATA', 8, 'latin1');
  seg.writeUInt32LE(257, 64);
  for (let i = 0; i < 256; i++) { seg.write('__s' + i, 72 + 80 * i, 'latin1'); seg.write('__DATA', 72 + 80 * i + 16, 'latin1'); }
  iqy.copy(seg, 72 + 80 * 256);
  await carries(S.mkmacho({ size: 0x8000, segs: [{ name: '__TEXT', fileoff: 0x6000, filesize: 0x1000 }], cmds: [seg] }), 'sections-257.macho', IQY);
});

// Everything past the sections is accounted for once: only the signature
// the PE analyser reads in the table's first entry is not overlay. A
// payload beside it (before the table, in another entry, after the
// signature in its own entry, between entries, under a SEQUENCE that only
// starts like SignedData) is judged as an overlay is, as without a table.
test('certificate table: a payload beside the signature is judged as overlay, wherever it lies', async () => {
  const sig = P.winCert(P.realSignature());
  const PAY = rnd(256 * 1024, 'beside');
  const entry2 = (body, type) => { const e = P.winCert(body); e.writeUInt16LE(type, 6); return e; };
  const g = Buffer.concat([Buffer.from([0x30, 0x83]), Buffer.from([(PAY.length + 11) >> 16 & 255, (PAY.length + 11) >> 8 & 255, (PAY.length + 11) & 255]),
    Buffer.from([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]), PAY]);
  const overlayRow = (root) => (root.detections || []).find(d => d.severity === 'high' && /High-entropy overlay/.test(d.text));
  const control = await analyse(P.pe({ overlay: PAY }).bytes, 'control.exe');
  assert.ok(overlayRow(control), 'the control (no table) has the row');
  const shapes = {
    'second entry': { cert: Buffer.concat([sig, entry2(PAY, 1)]) },
    'directory past the first entry': { cert: Buffer.concat([sig, PAY]) },
    'before the table': { overlay: PAY, cert: sig },
    'between two entries': { cert: Buffer.concat([sig, PAY, sig]) },
    'after the signature in its entry': { cert: P.winCert(Buffer.concat([P.realSignature(), PAY])) },
    'a SEQUENCE and the OID, then junk': { cert: P.winCert(g) },
  };
  for (const [what, o] of Object.entries(shapes)) {
    const root = await analyse(P.pe(o).bytes, what.replace(/\W+/g, '-') + '.exe');
    assert.ok(overlayRow(root), what + ': ' + rows(root).join(' | '));
    assert.ok(RANK[root.severity] >= RANK[control.severity], what + ': ' + root.severity);
  }
  // A signed program and nothing else: no overlay row, the signature named.
  const signed = await analyse(P.pe({ cert: sig }).bytes, 'signed.exe');
  assert.ok(!overlayRow(signed), rows(signed).join(' | '));
  assert.ok(!rows(signed).some(r => /not a certificate table/.test(r)));
  // Revision 0: the Authenticode reader reads it, and so does the check.
  const s0 = Buffer.from(sig);
  s0.writeUInt16LE(0, 4);
  const r0 = await analyse(P.pe({ cert: s0 }).bytes, 'rev0-only.exe');
  assert.ok(!rows(r0).some(r => /not a certificate table/.test(r)), rows(r0).join(' | '));
  assert.ok(!overlayRow(r0));
});
