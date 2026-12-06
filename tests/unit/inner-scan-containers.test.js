'use strict';
// inner-scan-containers.test.js — what each container lists for the
// contents scan (`findings._innerFiles`, src/inner-files.js): MSI streams,
// OneNote objects, OLE object payloads (RTF and Office), 7z members. The
// fixtures come from scripts/misc/generate_inner_scan_examples.py.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');

const ctx = loadModules(
  ['vendor/pako.min.js', 'src/constants.js', 'src/decompressor.js', 'src/codecs/codec-budget.js', 'src/codecs/lzma.js',
    'src/codecs/filters.js', 'src/codecs/xz.js', 'src/codecs/bzip2.js', 'src/codecs/sevenz-folder.js', 'src/inner-files.js',
    'src/archive-analysis.js', 'src/renderers/ole-cfb-parser.js', 'src/container-yara.js',
    'src/ole-objects.js', 'src/renderers/rtf-renderer.js', 'src/renderers/msi-renderer.js',
    'src/renderers/onenote-renderer.js', 'src/renderers/seven7-renderer.js'],
  { expose: ['RtfRenderer', 'OleObjects', 'MsiRenderer', 'OleCfbParser', 'OneNoteRenderer', 'SevenZRenderer'] },
);
const EX = path.join(__dirname, '..', '..', 'examples');
const read = rel => fs.readFileSync(path.join(EX, rel));
const ab = b => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
const DOCM = read('office/macro-dropper.docm');

test('MSI stream names decode the way Windows Installer packs them', () => {
  const r = new ctx.MsiRenderer();
  // Two characters per code unit, the first in the low six bits; one
  // character in U+4800-U+483F; U+4840 marks a table.
  const pack = (s) => {
    const D = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._';
    let out = '';
    for (let i = 0; i < s.length; i += 2) {
      out += i + 1 < s.length
        ? String.fromCharCode(0x3800 + D.indexOf(s[i]) + (D.indexOf(s[i + 1]) << 6))
        : String.fromCharCode(0x4800 + D.indexOf(s[i]));
    }
    return out;
  };
  assert.equal(r._decodeMsiStreamName(pack('Binary.CustomAction_1')), 'Binary.CustomAction_1');
  assert.equal(r._decodeMsiStreamName('\u4840' + pack('CustomAction')), 'CustomAction');
  assert.equal(r._decodeMsiTableName('\u4840' + pack('_StringPool')), '_StringPool');
});

test('MSI: carried files are listed; the embedded cabinet is the payload, not read', () => {
  const bytes = read('windows-installers/custom-action.msi');
  const r = new ctx.MsiRenderer();
  const f = r.analyzeForSecurity(ab(bytes), 'custom-action.msi');
  const list = f._innerFiles;
  assert.deepEqual([...list.map(e => e.path)], ['Binary.Setup', 'product.cab']);
  assert.equal(list[0].skip, undefined);
  assert.equal(Buffer.from(list[0].read()).toString('latin1'), read('windows-scripts/example.cmd').toString('latin1'));
  assert.equal(list[1].skip, 'payload');
  assert.equal(list[1].read(), null);
  // The table names decode, so the renderer sees the Binary table.
  assert.ok(f.externalRefs.some(x => /^Binary table — /.test(x.url || x.value || '')));
});

test('OneNote: each FileDataStoreObject is a member under its stored name', async () => {
  const bytes = read('onenote/embedded-docm.one');
  const f = await new ctx.OneNoteRenderer().analyzeForSecurity(ab(bytes), 'embedded-docm.one');
  assert.equal(f._innerFiles.length, 1);
  const e = f._innerFiles[0];
  assert.equal(e.path, 'invoice.docm');
  assert.equal(e.size, DOCM.length);
  assert.ok(Buffer.from(e.read()).equals(DOCM));
});

test('OneNote: unnamed objects get unique paths from their sniffed type', () => {
  const r = new ctx.OneNoteRenderer();
  const paths = r._innerPaths([{ sniffedExt: 'exe' }, { name: 'a.png' }, { sniffedExt: 'exe' }, { name: 'a.png' }, {}]);
  assert.deepEqual([...paths], ['object-1.exe', 'a.png', 'object-3.exe', 'a.png (2)', 'object-5.bin']);
  // An object whose bytes were not located is listed, unreadable.
  assert.equal(r._objectBytes(new Uint8Array(8), { name: 'x.lnk', size: 0 }), null);
});

test('RTF: an OLE Package payload is a member, under the packaged file name', () => {
  const text = read('office/packaged-docm.rtf').toString('latin1');
  const objs = ctx.OleObjects.fromRtf(ctx.RtfRenderer.parseObjects(text));
  const f = { risk: 'low', externalRefs: [], metadata: {} };
  ctx.OleObjects.apply(f, objs);
  assert.equal(f._innerFiles.length, 1);
  const e = f._innerFiles[0];
  assert.equal(e.path, 'invoice.docm');
  assert.equal(e.name, 'invoice.docm');
  assert.ok(Buffer.from(e.read()).equals(DOCM));
});

test('OLE payloads with one name get distinct paths, in table order', () => {
  const data = new Uint8Array([1, 2, 3]);
  const objs = [
    { payloads: [{ name: 'object.bin', data }] },
    { payloads: [{ name: 'object.bin', data }, { name: 'x.vbs', data }] },
  ];
  const paths = ctx.OleObjects.payloadPaths(objs);
  assert.deepEqual(JSON.parse(JSON.stringify(paths)), [['object.bin'], ['object.bin (2)', 'x.vbs']]);
});

test('7z: members are listed as not unpacked, so their rows say "not analysed" and why', async () => {
  const bytes = read('archives/nested-example.7z');
  const f = await new ctx.SevenZRenderer().analyzeForSecurity(ab(bytes), 'nested-example.7z');
  assert.ok(f._innerFiles.length >= 4);
  assert.ok(f._innerFiles.every(e => e.read() === null && e.skip === 'unsupported'));
  assert.ok(!f._innerFiles.some(e => e.path === 'sample-1'));   // the folder
});
