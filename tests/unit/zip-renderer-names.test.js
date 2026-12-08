'use strict';
// zip-renderer-names.test.js — a ZIP's entry names as the archive wrote
// them. JSZip lists `../../evil.sh` as `evil.sh`; the checks on names
// (Zip Slip, executables) read the name as written, and the finding says
// what it is listed under.

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');
const ZD = require('../helpers/zip-damage.js');

const ctx = loadModules([
  'vendor/pako.min.js', 'vendor/jszip.min.js', 'src/constants.js', 'src/file-format.js',
  'src/renderer-helpers.js', 'src/decompressor.js', 'src/tar-parser.js', 'src/inner-files.js',
  'src/archive-analysis.js', 'src/renderers/zip-renderer.js',
], { expose: ['ZipRenderer', 'IOC'] });

const ab = (b) => b.buffer.slice(b.byteOffset, b.byteOffset + b.length);
async function analyse(files) {
  return new ctx.ZipRenderer().analyzeForSecurity(ab(ZD.zip(files.map(n => [n, 'x\n', { store: true }]))), 't.zip');
}
const slips = (f) => JSON.parse(JSON.stringify((f.externalRefs || []).filter(r => r.type === ctx.IOC.FILE_PATH && /Zip Slip/.test(r.note || '')).map(r => r.url + ' | ' + r.note)));

test('zip: a ../ entry is a path escape, checked as the archive wrote it', async () => {
  const f = await analyse(['../../evil.sh', 'ok.txt']);
  assert.deepEqual(slips(f), ['../../evil.sh | Zip Slip — parent-dir traversal in entry name; listed as evil.sh (CWE-22)']);
  assert.ok(f.externalRefs.some(r => /escape the archive root: \.\.\/\.\.\/evil\.sh/.test(r.url)));
  assert.equal(f.risk, 'high');
});

test('zip: every escape is named, normalised names or not', async () => {
  const f = await analyse(['../x.txt', '/abs.txt', 'C:\\win\\evil.txt', 'a/b/../../../c.txt', './dot.txt', 'a//b.txt', 'fine/ok.txt']);
  const s = slips(f).map(x => x.split(' | ')[0]).sort();
  assert.deepEqual(s, ['../x.txt', '/abs.txt', 'C:\\win\\evil.txt', 'a/b/../../../c.txt'].sort());
  assert.ok(f.externalRefs.some(r => /4 entry\/entries escape the archive root/.test(r.url)));
});

test('zip: a `..` that stays inside the archive is no escape', async () => {
  const f = await analyse(['a/b/../c.txt', 'a/../g.txt', 'a/b/../../c.txt']);
  assert.deepEqual(slips(f), []);
  assert.ok(!f.externalRefs.some(r => /Zip Slip/.test(r.url || '')));
  assert.notEqual(f.risk, 'high');
});

test('zip: hostile — a name of a million ../ stays one bounded row', async () => {
  const name = '../'.repeat(20000) + 'evil.sh';  // a ZIP name holds 65,535 bytes
  const t0 = Date.now();
  const f = await analyse([name]);
  assert.ok(Date.now() - t0 < 10000, 'time ' + (Date.now() - t0));
  const s = slips(f);
  assert.equal(s.length, 1);
  // And many entries: the per-entry rows are capped.
  const many = [];
  for (let i = 0; i < 2000; i++) many.push('../' + i + '.txt');
  const g = await analyse(many);
  assert.ok(slips(g).length <= 40);
});

// ── The formats a ZIP library reads for their own analyser ───────────────

const rr = loadModules([
  'src/constants.js', 'src/file-format.js', 'src/inner-files.js', 'src/archive-analysis.js',
  'src/zip-recover.js', 'src/render-route.js',
], { expose: ['RenderRoute', 'IOC'] });

// Read as RenderRoute.run reads a file before its analyser: the names as
// written, on the analysed file's findings.
function routed(bytes, id, via) {
  const f = { risk: 'low', externalRefs: [], interestingStrings: [] };
  const z = rr.RenderRoute._readZip({}, ab(bytes), { id, via: via || 'magic' });
  if (z) rr.RenderRoute._applyZip(f, z, id);
  return f;
}
const rrSlips = (f) => JSON.parse(JSON.stringify(f.externalRefs.filter(r => r.type === rr.IOC.FILE_PATH && /Zip Slip/.test(r.note || '')).map(r => r.url))).sort();

test('JAR, Office, MSIX and extension packages: a ../ entry is a path escape, checked as the archive wrote it', () => {
  const names = ['../x.txt', '..\\y.bat', 'a/../../b.sh', 'ok/fine.txt'];
  for (const [id, first] of [['jar', 'META-INF/MANIFEST.MF'], ['docx', 'word/document.xml'], ['xlsx', 'xl/workbook.xml'],
    ['msix', 'AppxManifest.xml'], ['browserext', 'manifest.json'], ['odt', 'mimetype']]) {
    const f = routed(ZD.zip([first].concat(names).map(n => [n, 'x\n', { store: true }])), id);
    assert.deepEqual(rrSlips(f), ['../x.txt', '..\\y.bat', 'a/../../b.sh'].sort(), id);
    assert.ok(f.externalRefs.some(r => r.type === rr.IOC.PATTERN && r.severity === 'high' && /3 entry\/entries escape the archive root/.test(r.url)), id);
    assert.equal(f.risk, 'high', id);
  }
  // A CRX: the ZIP behind its header.
  const z = ZD.zip(['manifest.json', '../evil.js'].map(n => [n, 'x\n', { store: true }]));
  const crx = Buffer.concat([Buffer.from('Cr24'), Buffer.from([3, 0, 0, 0, 0, 0, 0, 0]), z]);
  assert.deepEqual(rrSlips(routed(crx, 'browserext')), ['../evil.js']);
  // A `..` that stays inside: nothing, in any of them.
  const inside = ZD.zip(['META-INF/MANIFEST.MF', 'a/b/../c.txt', 'a/../g.txt'].map(n => [n, 'x\n', { store: true }]));
  for (const id of ['jar', 'docx', 'msix', 'browserext']) assert.deepEqual(rrSlips(routed(inside, id)), [], id);
  // A ZIP: its own analyser checks its names; nothing twice.
  assert.deepEqual(rrSlips(routed(ZD.zip(names.map(n => [n, 'x\n', { store: true }])), 'zip')), []);
  // Clean names: nothing.
  assert.deepEqual(rrSlips(routed(ZD.zip(['META-INF/MANIFEST.MF', 'a/B.class'].map(n => [n, 'x\n', { store: true }])), 'jar')), []);
});

test('JAR and Office packages: hostile — 2,000 escaping entries are one finding and 40 rows', () => {
  const many = ['word/document.xml'];
  for (let i = 0; i < 2000; i++) many.push('../' + i + '.txt');
  const t0 = Date.now();
  const f = routed(ZD.zip(many.map(n => [n, 'x\n', { store: true }])), 'docx');
  assert.ok(Date.now() - t0 < 5000);
  assert.equal(rrSlips(f).length, 40);
  assert.ok(f.externalRefs.some(r => /\+1960 more path-traversal/.test(r.url)));
});

// ── An encrypted archive's names ─────────────────────────────────────────

const enc = loadModules([
  'vendor/pako.min.js', 'vendor/jszip.min.js', 'src/constants.js', 'src/file-format.js',
  'src/renderer-helpers.js', 'src/decompressor.js', 'src/tar-parser.js', 'src/inner-files.js',
  'src/archive-analysis.js', 'src/renderers/zip-renderer.js', 'src/zip-recover.js', 'src/render-route.js',
], { expose: ['ZipRenderer', 'IOC', 'PARSER_LIMITS', 'InnerFiles'] });

async function encrypted(names, opts) {
  const files = names.map(n => [n, 'encrypted-bytes-' + n.length, Object.assign({ store: true, flags: 1 }, opts || {})]);
  return new enc.ZipRenderer().analyzeForSecurity(ab(ZD.zip(files)), 'e.zip');
}

test('encrypted ZIP: names in UTF-8 when the entry says so; one that reads differently is a finding', async () => {
  const f = await encrypted(['x\u202Etxt.exe', 'caf\u00E9.txt', 'plain.txt']);
  const listed = JSON.parse(JSON.stringify(f._innerFiles.map(e => e.path)));
  assert.ok(listed.includes('x\u202Etxt.exe'), JSON.stringify(listed));
  assert.ok(listed.includes('caf\u00E9.txt'));
  assert.ok(f.externalRefs.some(r => r.severity === 'high' && /1 file name\(s\) in the encrypted archive hold a character that changes the direction they are shown in \(U\+202E\)/.test(r.url)));
  assert.equal(f.risk, 'high');
  // Without the flag, bytes that are UTF-8 are read as UTF-8 (as JSZip
  // lists an archive it opens); others byte by byte.
  const nf = await encrypted(['y\u202Etxt.exe'], { flags: 1, noUtf8Flag: true });
  assert.ok(nf.externalRefs.some(r => /changes the direction/.test(r.url)));
  // An isolate an app wrote around a name: nothing.
  const g = await encrypted(['Chat \u2068John\u2069.txt']);
  assert.ok(!g.externalRefs.some(r => /changes the direction/.test(r.url)));
});

test('encrypted ZIP: 10,001 entries list the first 10,000 and count the rest, and the counts agree', async () => {
  const names = [];
  for (let i = 0; i <= 10000; i++) names.push('f' + String(i).padStart(5, '0') + '.txt');
  const f = await encrypted(names);
  assert.equal(f._innerFiles.length, enc.PARSER_LIMITS.MAX_ENTRIES);
  assert.ok(f.externalRefs.some(r => /^Analysis incomplete: 1 of the 10,001 files in the encrypted archive are not listed \(past the first 10,000\)$/.test(r.url)),
    JSON.stringify(f.externalRefs.map(r => r.url)).slice(0, 400));
});

test('encrypted ZIP: a member stored in the clear beside an encrypted one says why it was not unpacked', async () => {
  const z = ZD.zip([['secret.txt', 'encrypted-bytes', { store: true, flags: 1 }], ['plain.txt', 'in the clear\n', { store: true }]]);
  const f = await new enc.ZipRenderer().analyzeForSecurity(ab(z), 'e.zip');
  const why = Object.fromEntries(f._innerFiles.map(e => [e.path, e.skip]));
  assert.deepEqual(JSON.parse(JSON.stringify(why)), { 'secret.txt': 'encrypted', 'plain.txt': 'inencrypted' });
  // Not "a compression method Loupe does not unpack": it has none.
  assert.match(enc.InnerFiles.WHY.inencrypted, /^Not encrypted itself, but in an encrypted archive/);
});
