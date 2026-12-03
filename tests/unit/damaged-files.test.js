'use strict';
// damaged-files.test.js — a file Loupe fails to read never comes out
// cleaner than one it read, and a damaged or ambiguous container is read
// the way the program that opens it reads it.
//
// Every case goes through the Node build (dist/loupe-mcp.js: detection, the
// analysers, YARA, the contents scan and the verdict) and is built from an
// example fixture: cut short, its central directory zeroed, data put in
// front of it, a second archive or an unlisted entry added. The original's
// verdict must survive, with the damage named; the benign twins (a
// self-extractor, Zip64, a comment with PK in it) must stay low.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const Z = require('../helpers/zip-damage.js');

const REPO = path.resolve(__dirname, '..', '..');
const BUNDLE = path.join(REPO, 'dist', 'loupe-mcp.js');
const EX = path.join(REPO, 'examples');
const read = (rel) => fs.readFileSync(path.join(EX, rel));
const RANK = { low: 1, medium: 2, high: 3, critical: 4 };

let L, an, tmp, roots;
test.before(() => {
  assert.ok(fs.existsSync(BUNDLE), 'dist/loupe-mcp.js is missing: python3 scripts/build.py --node');
  L = require(BUNDLE);
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-damaged-'));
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
  const t0 = Date.now();
  const { entry } = await an.open(L.LoupeFiles.locate(roots, file), { roots });
  const root = entry.report.root;
  const all = [];
  const walk = (n) => { for (const d of n.detections) all.push(`${d.severity} ${d.category || ''} ${d.text}`); n.children.forEach(walk); };
  walk(root);
  return {
    tier: root.severity, status: root.analysis.status, format: root.format && root.format.id, ms: Date.now() - t0,
    drivers: ((root.verdict && root.verdict.drivers) || []).map(d => `${d.severity} ${d.source} ${d.label}`),
    rows: root.detections.map(d => `${d.severity} ${d.category || ''} ${d.text}`), all, root,
  };
}
const said = (r, re) => r.rows.some(x => re.test(x)) || r.drivers.some(x => re.test(x));

// ── Cut to 60 %: the verdict survives, the damage is named ──────────────────
const CUT = [
  ['office/example.docm', 'critical', /Damaged archive/],
  ['office/xlm-macro.xlsm', 'high', /Damaged archive/],
  ['java/stealer-loader.jar', 'high', /Damaged archive/],
  ['email/example.msg', 'medium', /Analysis incomplete: the Outlook message/],
  ['windows-installers/example.msi', 'medium', /Analysis incomplete: the installer database/],
  ['office/example.doc', 'medium', /Analysis incomplete: the compound-file/],
];
for (const [rel, want, why] of CUT) {
  test(`${rel} cut to 60 %: at least ${want}, and says why`, async () => {
    const src = read(rel);
    const r = await analyse(Z.cut(src, Math.floor(src.length * 0.6)), path.basename(rel));
    assert.ok(RANK[r.tier] >= RANK[want], `${r.tier}: ${r.drivers.join(' | ')}`);
    assert.ok(said(r, why), r.rows.join(' | '));
  });
}

// ── The macro document, damaged every way ───────────────────────────────────
const docm = () => read('office/example.docm');
const DOCM_DAMAGE = {
  'end record removed': () => Z.dropEnd(docm()),
  'central directory zeroed': () => Z.zeroCentral(docm()),
};
for (const [name, make] of Object.entries(DOCM_DAMAGE)) {
  test(`docm, ${name}: still critical by its macro, detected as Word, damage named`, async () => {
    const r = await analyse(make(), 'hash-named-sample');
    assert.equal(r.tier, 'critical', r.drivers.join(' | '));
    assert.equal(r.format, 'docx');
    assert.ok(said(r, /Damaged archive/), r.rows.join(' | '));
  });
}

test('docm with a broken deflate stream in its VBA project: the lost macros are named, not cleared', async () => {
  const r = await analyse(Z.breakDeflate(docm(), 'word/vbaProject.bin'), 'broken-vba.docm');
  assert.ok(RANK[r.tier] >= RANK.medium, r.drivers.join(' | '));
  assert.ok(said(r, /Analysis incomplete: the VBA project/), r.rows.join(' | '));
});

// ── Data in front, archives after archives, hidden entries ──────────────────
test('a JAR behind a shell launcher is analysed as a JAR, whatever its name', async () => {
  const jar = read('java/stealer-loader.jar');
  const r = await analyse(Z.prepend(jar, Buffer.from('#!/bin/sh\nexec java -jar "$0" "$@"\nexit 1\n')), 'update.sh');
  assert.equal(r.format, 'jar');
  assert.equal(r.tier, 'high', r.drivers.join(' | '));
  assert.ok(said(r, /come before the ZIP archive/), r.rows.join(' | '));
});

test('a JAR appended to a program and to a PNG: the program and the image are analysed, and the JAR inside them', async () => {
  const jar = read('java/stealer-loader.jar');
  for (const [head, name] of [[read('pe/tls-callback.exe'), 'tool.exe'], [read('images/example.png'), 'photo.png']]) {
    const r = await analyse(Z.prepend(jar, head), name);
    assert.notEqual(r.format, 'jar', name);
    assert.ok(RANK[r.tier] >= RANK.high, `${name}: ${r.drivers.join(' | ')}`);
    assert.ok(r.drivers.some(d => /ZIP archive at byte/.test(d)), `${name}: ${r.drivers.join(' | ')}`);
  }
});

test('two archives one after another: the macro document 7-Zip shows is analysed too', async () => {
  const first = Z.zip([['invoice.docm', docm(), { store: true }]]);
  const last = Z.zip([['readme.txt', 'Nothing to see here.\n']]);
  const r = await analyse(Buffer.concat([first, last]), 'parcel.zip');
  assert.equal(r.tier, 'critical', r.drivers.join(' | '));
  assert.ok(said(r, /ZIP archives one after another/), r.rows.join(' | '));
});

test('a class the central directory does not list is analysed', async () => {
  const stealer = read('java/stealer-loader.jar');
  const cls = Z.central(stealer).find(x => x.name.endsWith('Collector.class'));
  const zl = require('node:zlib');
  const data = zl.inflateRawSync(stealer.subarray(cls.at + 30 + cls.nameLen + stealer.readUInt16LE(cls.at + 28), cls.at + 30 + cls.nameLen + stealer.readUInt16LE(cls.at + 28) + cls.csize));
  const r = await analyse(Z.hideEntry(read('java/example.jar'), 'com/example/sample/Collector.class', data), 'plugin.jar');
  assert.ok(RANK[r.tier] >= RANK.high, r.drivers.join(' | '));
  assert.ok(said(r, /no central-directory entry/), r.rows.join(' | '));
});

test('a corrupted macro document inside a ZIP inside an email reaches the same verdict', async () => {
  const src = docm();
  const damaged = Z.cut(src, Math.floor(src.length * 0.6));
  const zipped = Z.zip([['INV-2291.docm', damaged]]);
  const b64 = zipped.toString('base64').replace(/.{76}/g, '$&\r\n');
  const eml = ['From: billing@example.invalid', 'To: someone@example.invalid', 'Subject: Invoice', 'Date: Mon, 1 Jan 2024 00:00:00 +0000',
    'MIME-Version: 1.0', 'Content-Type: multipart/mixed; boundary="b"', '', '--b', 'Content-Type: text/plain', '', 'See attached.', '',
    '--b', 'Content-Type: application/zip; name="INV-2291.zip"', 'Content-Transfer-Encoding: base64',
    'Content-Disposition: attachment; filename="INV-2291.zip"', '', b64, '--b--', ''].join('\r\n');
  const r = await analyse(Buffer.from(eml), 'invoice.eml');
  assert.equal(r.tier, 'critical', r.drivers.join(' | '));
  assert.ok(r.all.some(x => /Damaged archive/.test(x)), 'the damage is named where it is');
});

test('a workbook whose content-types part does not inflate is read in bounded time (SheetJS would loop)', async () => {
  // Six bytes of deflate with an invalid block type: SheetJS's own inflater
  // never returns on them.
  const parts = Z.entries(read('office/example.xlsx')).map(([n, d]) =>
    (n === '[Content_Types].xml' ? [n, d, { raw: Buffer.from('9772ec656c73', 'hex') }] : [n, d]));
  const r = await analyse(Z.zip(parts), 'book.xlsx');
  assert.ok(r.ms < 20000, r.ms + ' ms');
  assert.ok(RANK[r.tier] >= RANK.medium);
  assert.ok(said(r, /does not decompress/), r.rows.join(' | '));
});

// ── Benign twins: what ordinary tools write stays low ───────────────────────
test('benign twins: a self-extractor, Zip64, data descriptors, a comment with PK, stray newline', async () => {
  const files = [['readme.txt', 'Release notes.\n'], ['data/values.csv', 'a,b\n1,2\n']];
  const cases = {
    'setup.exe': Z.prepend(Z.zip(files), read('pe/tls-callback.exe'), { absolute: true }),
    'zip64.zip': Z.zip(files, { zip64: true }),
    'stream.zip': Z.zip(files.map(f => [f[0], f[1], { descriptor: true }])),
    'comment.zip': Z.zip(files, { comment: 'Packed by PKZIP. PK PK\u0003' }),
    'newline.zip': Buffer.concat([Z.zip(files), Buffer.from('\n')]),
  };
  const base = (await analyse(read('pe/tls-callback.exe'), 'tool.exe')).tier;
  for (const [name, bytes] of Object.entries(cases)) {
    const r = await analyse(bytes, name);
    // A ZIP behind a program is medium by the YARA rule for any ZIP inside a
    // non-archive (Embedded_ZIP_In_Non_Archive), as before; nothing here
    // raises it further.
    const want = name === 'setup.exe' ? (RANK[base] > RANK.medium ? base : 'medium') : 'low';
    assert.equal(r.tier, want, `${name}: ${r.drivers.join(' | ')}`);
    assert.ok(!r.rows.some(x => /^(medium|high|critical) .*(Damaged|before the ZIP|follow the end|one after another|disagree|central-directory entry)/.test(x)), `${name}: ${r.rows.join(' | ')}`);
  }
});

// ── Principle B for every damaged ZIP-family and compound-file fixture ──────
// Cut short, each is a file Loupe reads only in part: never low.
const STRUCTURED = ['office/example.docx', 'office/example.xlsx', 'office/example.pptx', 'office/example.odt', 'office/example.ods',
  'office/example.odp', 'office/example.xls', 'office/example.ppt', 'java/example.jar', 'java/example.war', 'archives/example.zip',
  'windows-installers/example.msix', 'browser-extensions/benign-firefox.xpi'].filter(rel => fs.existsSync(path.join(EX, rel)));
for (const rel of STRUCTURED) {
  test(`${rel}, cut short: never low, never "nothing found"`, async () => {
    const src = read(rel);
    for (const frac of [0.5, 0.9]) {
      const r = await analyse(Z.cut(src, Math.floor(src.length * frac)), path.basename(rel));
      assert.ok(RANK[r.tier] >= RANK.medium, `${rel} @${frac}: ${r.tier} ${r.drivers.join(' | ')}`);
    }
  });
}
