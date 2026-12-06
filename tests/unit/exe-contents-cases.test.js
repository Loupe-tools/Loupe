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
//   • a cabinet whose MSZIP block refers back into the block before it;
//   • a program's own data, to which the rules for an executable hidden in
//     another kind of file do not apply;
//   • header sizes taken at their word (SizeOfOptionalHeader, e_ehsize,
//     e_shentsize, sizeofcmds);
//   • Certificate Table entries whose headers do not read, or that follow
//     an entry no signature was read from; a code signature that is only a
//     magic and a length;
//   • text in a resource type the loader reads;
//   • a weak magic in a small piece; bytes after an AutoIt script.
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
  const want = sha(read(rel));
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

test('a cabinet whose second MSZIP block refers back into the first: could not be read, not clean', async () => {
  const text = read(VBS);
  const one = Buffer.concat([text, text]).subarray(0, 1024);
  const two = Buffer.concat([text, text]).subarray(1024);
  const d1 = Buffer.concat([Buffer.from('CK'), zlib.deflateRawSync(one)]);
  const d2 = Buffer.concat([Buffer.from('CK'), zlib.deflateRawSync(two, { dictionary: one })]);
  const cab = S.cab([{ name: 'readme.txt', size: one.length + two.length }], [{ data: d1, out: one.length }, { data: d2, out: two.length }]);
  const root = await analyse(cab, 'backref.cab');
  const drivers = ((root.verdict && root.verdict.drivers) || []).map(d => d.label);
  assert.equal(root.severity, 'medium', drivers.join(' | '));
  assert.ok(drivers.some(r => /a file inside could not be read: readme\.txt/.test(r)), drivers.join(' | '));
  assert.equal(kids(root)[0].analysis.why, 'error');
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
