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
  const f = await analyse(['../x.txt', '/abs.txt', 'C:\\win\\evil.txt', 'a/b/../../c.txt', './dot.txt', 'a//b.txt', 'fine/ok.txt']);
  const s = slips(f).map(x => x.split(' | ')[0]).sort();
  assert.deepEqual(s, ['../x.txt', '/abs.txt', 'C:\\win\\evil.txt', 'a/b/../../c.txt'].sort());
  assert.ok(f.externalRefs.some(r => /4 entry\/entries escape the archive root/.test(r.url)));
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
