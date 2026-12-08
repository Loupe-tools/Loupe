'use strict';
// ole-objects.test.js — embedded OLE objects outside RTF: Word ObjectPool
// storages, OOXML embeddings, PowerPoint ExOleObjStg records (including
// the VBA project), \x01CompObj, and what must not count as an object.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');

const ctx = loadModules(
  ['vendor/pako.min.js', 'vendor/jszip.min.js', 'src/constants.js', 'src/decompressor.js',
    'src/renderers/ole-cfb-parser.js', 'src/vba-project.js', 'src/vba-utils.js', 'src/container-yara.js',
    'src/inner-files.js', 'src/ole-objects.js', 'src/renderers/doc-renderer.js', 'src/renderers/ppt-renderer.js'],
  { expose: ['OleObjects', 'OleCfbParser', 'DocBinaryRenderer', 'PptBinaryRenderer', 'JSZip', 'IOC'] },
);
const { OleObjects: O, OleCfbParser: P, IOC } = ctx;
const EX = path.join(__dirname, '..', '..', 'examples', 'office');
const ab = b => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
const labels = o => o.verdicts.map(v => `${v.sev}: ${v.label}`).join('\n');

test('ole-objects.doc: ObjectPool storages classified', async () => {
  const cfb = new P(ab(fs.readFileSync(path.join(EX, 'ole-objects.doc')))).parse();
  assert.equal(cfb.storageClsids.get('objectpool/_1593012345'), '0003000C-0000-0000-C000-000000000046');
  const objs = O.fromCfb(cfb);
  assert.equal(objs.length, 2);
  assert.equal(objs[0].source, 'ObjectPool/_1593012345');
  assert.equal(objs[0].className, 'Package');
  assert.deepEqual([...objs[0].payloads.map(p => p.name)], ['invoice.vbs']);
  assert.match(labels(objs[0]), /critical: packaged file "invoice\.vbs"/);
  assert.equal(objs[1].className, 'Equation.3');
  assert.match(labels(objs[1]), /FONT record with a 45-byte name/);
  // Class, CLSID and Equation Native share one verdict.
  assert.equal(objs[1].verdicts.filter(v => /Equation Editor \(EQNEDT32/.test(v.label)).length, 1);

  const f = await new ctx.DocBinaryRenderer().analyzeForSecurity(ab(fs.readFileSync(path.join(EX, 'ole-objects.doc'))));
  assert.equal(f.risk, 'critical');
  assert.ok(Buffer.from(f.augmentedBuffer).includes(Buffer.from('WScript.Echo')));
});

test('ole-objects.docx: embeddings, including an OLE2Link URL moniker', async () => {
  const zip = await ctx.JSZip.loadAsync(fs.readFileSync(path.join(EX, 'ole-objects.docx')));
  const objs = await O.fromZip(zip);
  assert.deepEqual([...objs.map(o => o.className)], ['Package', 'Equation.3', 'StdOleLink']);
  assert.deepEqual([...objs[0].payloads.map(p => p.name)], ['invoice.hta']);
  const link = objs[2];
  assert.equal(link.kind, 'linked');
  assert.equal(link.clsid, '00000300-0000-0000-C000-000000000046');
  assert.deepEqual([...link.iocs.map(i => `${i.type}|${i.value}`)], [`${IOC.URL}|http://attacker.example.invalid/payload.rtf`]);
  assert.match(labels(link), /critical: moniker fetches a remote resource/);
  const f = { risk: 'low', externalRefs: [], metadata: {} };
  const pieces = O.apply(f, objs);
  assert.equal(f.risk, 'critical');
  assert.equal(f.metadata.embeddedObjects.length, 3);
  assert.ok(pieces.length >= 3);
});

test('ole-objects.ppt: ExOleObjStg yields the VBA project and a package', async () => {
  const f = await new ctx.PptBinaryRenderer().analyzeForSecurity(ab(fs.readFileSync(path.join(EX, 'ole-objects.ppt'))));
  assert.equal(f.hasMacros, true);
  assert.deepEqual([...f.modules.map(m => m.name)], ['Module1']);
  assert.ok(f.autoExec.length);
  assert.ok(f.externalRefs.some(r => r.type === IOC.ATTACHMENT && r.url === 'update.js'));
});

test('pptStorages: uncompressed records, containers, and garbage', () => {
  const cfbBytes = fs.readFileSync(path.join(EX, 'ole-objects.doc'));
  const rec = (verInst, type, body) => {
    const h = Buffer.alloc(8); h.writeUInt16LE(verInst, 0); h.writeUInt16LE(type, 2); h.writeUInt32LE(body.length, 4);
    return Buffer.concat([h, body]);
  };
  const inner = rec(0x0000, 0x1011, cfbBytes);
  const stream = Buffer.concat([rec(0x0000, 0x0FF0, Buffer.alloc(12)), rec(0x000F, 0x03E8, inner)]);
  const out = O.pptStorages(new Uint8Array(stream));
  assert.equal(out.length, 1);
  assert.equal(out[0].data.length, cfbBytes.length);
  assert.deepEqual([...O.pptStorages(new Uint8Array(4096).fill(0xFF))], []);
});

test('fromCfb: a Word document is not itself an object; MBD storages are', () => {
  const docRoot = new Map([['worddocument', new Uint8Array(8)], ['\x01compobj', new Uint8Array(8)]]);
  assert.equal(O.fromCfb({ streams: docRoot, storageClsids: new Map(), rootClsid: '' }).length, 0);
  const xls = new Map([['workbook', new Uint8Array(8)], ['mbd0001a2b3/\x01ole', new Uint8Array(20)]]);
  const objs = O.fromCfb({ streams: xls, storageClsids: new Map(), rootClsid: '' });
  assert.equal(objs.length, 1);
  assert.equal(objs[0].source, 'MBD0001a2b3');
  assert.match(labels(objs[0]), /info: embedded OLE object/);
});

test('UNC moniker is a network-share link, not CVE-2017-0199', () => {
  const unc = '\\\\files.example.invalid\\share\\q3.xlsx';
  const s = Buffer.concat([Buffer.alloc(20), Buffer.from(unc + '\0', 'utf16le')]);
  const o = O._new(0, 'x');
  O._inspectStreams(new Map([['\x01ole', new Uint8Array(s)]]), '', o);
  assert.deepEqual([...o.iocs.map(i => i.type)], [IOC.UNC_PATH]);
  assert.match(labels(o), /^high: moniker points at a network share/);
});

test('parseCompObj: user type and ProgID', () => {
  const lp = s => { const b = Buffer.from(s + '\0', 'latin1'); const n = Buffer.alloc(4); n.writeUInt32LE(b.length); return Buffer.concat([n, b]); };
  const b = Buffer.concat([Buffer.alloc(28), lp('Microsoft Excel 97-2003 Worksheet'), lp('Biff8'), lp('Excel.Sheet.8')]);
  assert.deepEqual({ ...O.parseCompObj(new Uint8Array(b)) }, { userType: 'Microsoft Excel 97-2003 Worksheet', progId: 'Excel.Sheet.8' });
});
