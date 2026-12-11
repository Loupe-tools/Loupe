'use strict';
// inner-files.test.js — `InnerFiles`: how a container lists the files it
// holds for the contents scan, and the capped read of a ZIP member.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const { loadModules } = require('../helpers/load-bundle.js');

const { InnerFiles, JSZip, PARSER_LIMITS } = loadModules(
  ['src/constants.js', 'vendor/jszip.min.js', 'src/inner-files.js'],
  { expose: ['InnerFiles', 'JSZip', 'PARSER_LIMITS'] });

test('entry: path, a non-negative whole size, and a read function', () => {
  const e = InnerFiles.entry('a/b.txt', 12.7, () => 'x');
  assert.equal(e.path, 'a/b.txt');
  assert.equal(e.size, 12);
  assert.equal(e.read(), 'x');
  const bad = InnerFiles.entry(null, -5, 'not a function');
  assert.equal(bad.path, '');
  assert.equal(bad.size, 0);
  assert.equal(bad.read(), null);
  assert.equal(InnerFiles.entry('x', NaN).size, 0);
});

test('unreadable and skipped: listed, never read, skipped says why', () => {
  const u = InnerFiles.unreadable('a.7z/x.exe', 10);
  assert.equal(u.path, 'a.7z/x.exe');
  assert.equal(u.size, 10);
  assert.equal(u.read(), null);
  assert.equal(u.skip, undefined);
  const s = InnerFiles.skipped('Payload', 99, 'payload');
  assert.equal(s.read(), null);
  assert.equal(s.skip, 'payload');
});

test('uniquePaths: repeats are numbered, in order', () => {
  assert.deepEqual([...InnerFiles.uniquePaths(['a.txt', 'b', 'a.txt', '', 'a.txt', null])],
    ['a.txt', 'b', 'a.txt (2)', 'file', 'a.txt (3)', 'file (2)']);
});

test('uniquePaths: a name that looks like a repeat keeps its name, and no path is given twice', () => {
  // `a (2)` is a file's own name: the repeat of `a` passes over it.
  assert.deepEqual([...InnerFiles.uniquePaths(['a', 'a', 'a (2)'])], ['a', 'a (3)', 'a (2)']);
  assert.deepEqual([...InnerFiles.uniquePaths(['a (2)', 'a', 'a', 'a (2)'])], ['a (2)', 'a', 'a (3)', 'a (2) (2)']);
  // Hostile lists: names and their numbered forms in every order. Unique,
  // each first name kept, in a number of steps linear in the list.
  let seed = 11;
  const rnd = () => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return seed / 4294967296; };
  for (let k = 0; k < 200; k++) {
    const base = ['x', 'x (2)', 'x (3)', 'x (2) (2)', 'y', 'x (10)'];
    const list = Array.from({ length: 1 + Math.floor(rnd() * 30) }, () => base[Math.floor(rnd() * base.length)]);
    const out = InnerFiles.uniquePaths(list);
    assert.equal(new Set(out).size, out.length, list.join('|'));
    const firsts = new Map();
    list.forEach((n, i) => { if (!firsts.has(n)) firsts.set(n, i); });
    for (const [n, i] of firsts) assert.equal(out[i], n, list.join('|'));
  }
  // 20,000 names that are each other's numbered forms: unique, quickly.
  const many = [];
  for (let i = 0; i < 10000; i++) many.push('n', 'n (' + (i + 2) + ')');
  const out = InnerFiles.uniquePaths(many);
  assert.equal(new Set(out).size, many.length);
});

test('fromZip: files by their JSZip paths, folders out, skip() honoured', async () => {
  const zip = new JSZip();
  zip.file('META-INF/MANIFEST.MF', 'Manifest-Version: 1.0\n');
  zip.file('com/example/A.class', 'cafebabe');
  zip.file('lib/native.so', 'ELF');
  zip.folder('empty');
  const loaded = await JSZip.loadAsync(await zip.generateAsync({ type: 'uint8array' }));
  const all = InnerFiles.fromZip(loaded);
  assert.deepEqual([...all.map(e => e.path)].sort(),
    ['META-INF/MANIFEST.MF', 'com/example/A.class', 'lib/native.so']);
  const noClasses = InnerFiles.fromZip(loaded, p => /\.class$/.test(p));
  assert.deepEqual([...noClasses.map(e => e.path)].sort(), ['META-INF/MANIFEST.MF', 'lib/native.so']);
  const so = noClasses.find(e => e.path === 'lib/native.so');
  // Not known until it is read: what a header declares is not a size.
  assert.equal(so.size, 0);
  assert.equal(Buffer.from(await so.read()).toString('latin1'), 'ELF');
  assert.equal(InnerFiles.fromZip(null).length, 0);
});

test('fromZip: a member whose declared ratio is past MAX_RATIO is listed, after the others', async () => {
  const zip = new JSZip();
  zip.file('bomb.bin', new Uint8Array(1024 * 1024), { compression: 'DEFLATE' });
  zip.file('ok.txt', 'ok');
  const loaded = await JSZip.loadAsync(await zip.generateAsync({ type: 'uint8array' }));
  const list = InnerFiles.fromZip(loaded);
  assert.deepEqual([...list.map(e => e.path)], ['ok.txt', 'bomb.bin']);
  assert.equal((await list[1].read()).length, 1024 * 1024);
});

test('maxBytes follows PARSER_LIMITS.INNER_MAX_FILE_BYTES', () => {
  assert.equal(InnerFiles.maxBytes(), PARSER_LIMITS.INNER_MAX_FILE_BYTES);
});

test('readZipEntry: a member under the cap comes back whole', async () => {
  const zip = new JSZip();
  const body = 'hello '.repeat(5000);
  zip.file('dir/hello.txt', body, { compression: 'DEFLATE' });
  const loaded = await JSZip.loadAsync(await zip.generateAsync({ type: 'uint8array' }));
  const out = await InnerFiles.readZipEntry(loaded.file('dir/hello.txt'));
  assert.equal(Buffer.from(out).toString('latin1'), body);
});

test('readZipEntry: stops once the real output passes the cap', async () => {
  const zip = new JSZip();
  // 4 MB of zeros deflates to a few KB: a small member that inflates big.
  zip.file('bomb.bin', new Uint8Array(4 * 1024 * 1024), { compression: 'DEFLATE' });
  const loaded = await JSZip.loadAsync(await zip.generateAsync({ type: 'uint8array' }));
  const entry = loaded.file('bomb.bin');
  await assert.rejects(InnerFiles.readZipEntry(entry, 64 * 1024), (e) => e.innerWhy === 'size');
  // The same member within a larger cap is read in full.
  const whole = await InnerFiles.readZipEntry(entry, 8 * 1024 * 1024);
  assert.equal(whole.length, 4 * 1024 * 1024);
});

test('readZipEntry: what it inflates is charged to the archive budget; a spent budget is a limit stop', async () => {
  const zip = new JSZip();
  zip.file('a.bin', new Uint8Array(1024 * 1024), { compression: 'DEFLATE' });
  const loaded = await JSZip.loadAsync(await zip.generateAsync({ type: 'uint8array' }));
  const entry = loaded.file('a.bin');
  // A budget with 1.5 MiB left: the first read is charged, the second
  // passes the cap while it inflates, the third is refused at once.
  let used = PARSER_LIMITS.MAX_AGGREGATE_DECOMPRESSED_BYTES - 1.5 * 1024 * 1024;
  const cap = PARSER_LIMITS.MAX_AGGREGATE_DECOMPRESSED_BYTES;
  const budget = {
    decoded(n) { used += n; return used <= cap; },
    get bytesLeft() { return Math.max(0, cap - used); },
    decodedReason: 'spent',
  };
  assert.equal((await InnerFiles.readZipEntry(entry, 0, budget)).length, 1024 * 1024);
  await assert.rejects(InnerFiles.readZipEntry(entry, 0, budget), (e) => e.innerWhy === 'limit');
  await assert.rejects(InnerFiles.readZipEntry(entry, 0, budget), (e) => e.innerWhy === 'limit');
});

test('readZipEntry: folders, missing entries and unreadable members are null', async () => {
  const zip = new JSZip();
  zip.folder('empty');
  zip.file('ok.txt', 'ok');
  const bytes = await zip.generateAsync({ type: 'uint8array' });
  const loaded = await JSZip.loadAsync(bytes);
  assert.equal(await InnerFiles.readZipEntry(loaded.files['empty/']), null);
  assert.equal(await InnerFiles.readZipEntry(null), null);
  assert.equal(await InnerFiles.readZipEntry({ dir: false }), null);
  // A member whose stream errors resolves null instead of rejecting.
  const broken = { dir: false, internalStream: () => { throw new Error('encrypted'); } };
  assert.equal(await InnerFiles.readZipEntry(broken), null);
});

test('the bundled nested example is what its generator writes', () => {
  // examples/email/invoice-zip-attachment.eml is generated; a stray edit
  // to either side shows up here as a size or content mismatch.
  const root = path.resolve(__dirname, '..', '..');
  const eml = fs.readFileSync(path.join(root, 'examples/email/invoice-zip-attachment.eml'), 'latin1');
  const b64 = eml.split('Content-Transfer-Encoding: base64\n\n')[1].split('\n--')[0].replace(/\n/g, '');
  const zipBytes = Buffer.from(b64, 'base64');
  assert.equal(zipBytes.readUInt32LE(0), 0x04034b50);
  const doc = fs.readFileSync(path.join(root, 'examples/office/macro-dropper.docm'));
  // The first member is the macro document, deflated: find it by its
  // local header and compare the inflated bytes.
  const nameLen = zipBytes.readUInt16LE(26), extraLen = zipBytes.readUInt16LE(28);
  const compSize = zipBytes.readUInt32LE(18);
  assert.equal(zipBytes.subarray(30, 30 + nameLen).toString('latin1'), 'INV-2291.docm');
  const start = 30 + nameLen + extraLen;
  assert.deepEqual(zlib.inflateRawSync(zipBytes.subarray(start, start + compSize)), doc);
});

test('codeFirst: scripts, pages and binaries before data, then media; stable', () => {
  const list = ['images/a.png', 'data.json', 'js/app.js', 'fonts/x.woff2', 'popup.html', 'lib/core.wasm', 'b.svg', 'js/b.js', 'v1.2/notes']
    .map(p => InnerFiles.entry(p, 1, () => null));
  assert.deepEqual(Array.from(InnerFiles.codeFirst(list), e => e.path),
    ['js/app.js', 'popup.html', 'lib/core.wasm', 'js/b.js', 'data.json', 'b.svg', 'v1.2/notes', 'images/a.png', 'fonts/x.woff2']);
});

test('codeFirst: what carries active content or other files ranks with code', () => {
  const carriers = ['a.docm', 'b.XLSX', 'c.pdf', 'd.rtf', 'e.lnk', 'f.msi', 'g.zip', 'h.7z', 'i.iso', 'j.eml', 'k.one', 'l.library-ms', 'm.tar.gz', 'n.appx', 'o.class'];
  for (const p of carriers) assert.equal(InnerFiles._rank(InnerFiles.entry('dir/' + p, 1, () => null)), 0, p);
  for (const p of ['readme.txt', 'data.xml', 'LICENSE', '.hidden', 'x.json']) assert.equal(InnerFiles._rank(InnerFiles.entry(p, 1, () => null)), 1, p);
  assert.equal(InnerFiles._rank(InnerFiles.entry('x.png', 1, () => null)), 2);
  // A container that knows an entry is code says so whatever its name.
  assert.equal(InnerFiles._rank(InnerFiles.entry('x.png', 1, () => null), () => true), 0);
});

test('rankCode marks the scan order and keeps the list in its own', () => {
  const list = ['a.txt', 'b.png', 'c.vbs', 'd.txt'].map(p => InnerFiles.entry(p, 1, () => null));
  const same = InnerFiles.rankCode(list);
  assert.equal(same, list);
  assert.deepEqual(list.map(e => e.path), ['a.txt', 'b.png', 'c.vbs', 'd.txt']);
  assert.deepEqual(list.map(e => e.rank), [1, 2, 0, 1]);
});
