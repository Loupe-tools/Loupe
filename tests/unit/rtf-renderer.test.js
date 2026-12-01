'use strict';
// rtf-renderer.test.js — \objdata decoding (Word's lenient hex reader),
// OLE 1.0 / Ole10Native parsing, and object classification on the inert
// examples/office/malicious-objects.rtf fixture.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');

const ctx = loadModules(
  ['src/constants.js', 'src/renderers/ole-cfb-parser.js', 'src/container-yara.js', 'src/ole-objects.js', 'src/renderers/rtf-renderer.js'],
  { expose: ['RtfRenderer', 'OleObjects', 'IOC'] },
);
const { RtfRenderer: R, OleObjects: O, IOC } = ctx;
const FIXTURE = path.join(__dirname, '..', '..', 'examples', 'office', 'malicious-objects.rtf');
const hexOf = u8 => Buffer.from(u8).toString('hex');

test('decodeObjdata: plain hex up to the closing brace', () => {
  const t = '{\\*\\objdata 0102\r\n0304}rest';
  const d = R.decodeObjdata(t, t.indexOf('objdata') + 7, 1024);
  assert.equal(hexOf(d.bytes), '01020304');
  assert.deepEqual([...d.obfuscation], []);
  assert.equal(t.slice(d.end), 'rest');
});

test('decodeObjdata: nested groups, control words, junk and \\bin', () => {
  const t = '\\objdata 01{\\*\\x 4142}02\\pard 03zz04\\bin2 \u00ff\u00fe05}';
  const d = R.decodeObjdata(t, 8, 1024);
  assert.equal(hexOf(d.bytes), '01020304fffe05');
  assert.deepEqual([...d.obfuscation].sort(), ['\\bin raw bytes', 'control words', 'junk characters', 'nested groups'].sort());
});

test('decodeObjdata: odd trailing nibble is dropped and reported', () => {
  const d = R.decodeObjdata('\\objdata abc}', 8, 1024);
  assert.equal(hexOf(d.bytes), 'ab');
  assert.equal(d.oddNibble, true);
});

test('decodeObjdata: output is capped', () => {
  const t = '\\objdata ' + 'ab'.repeat(200000) + '}';
  assert.equal(R.decodeObjdata(t, 8, 1000).bytes.length, 1000);
});

test('parseOle1: embedded and linked headers; garbage rejected', () => {
  const lp = s => { const b = Buffer.from(s + '\0', 'latin1'); const n = Buffer.alloc(4); n.writeUInt32LE(b.length); return Buffer.concat([n, b]); };
  const u32 = v => { const b = Buffer.alloc(4); b.writeUInt32LE(v); return b; };
  const emb = Buffer.concat([u32(0x501), u32(2), lp('Paint.Picture'), lp(''), lp(''), u32(3), Buffer.from([7, 8, 9])]);
  const e = O.parseOle1(new Uint8Array(emb));
  assert.equal(e.className, 'Paint.Picture');
  assert.equal(hexOf(e.native), '070809');
  const lnk = Buffer.concat([u32(0x501), u32(1), lp('Word.Document.8'), lp('\\\\srv.example.invalid\\share\\a.doc'), lp(''), lp(''), u32(0), u32(2)]);
  const l = O.parseOle1(new Uint8Array(lnk));
  assert.equal(l.linked, true);
  assert.equal(l.topic, '\\\\srv.example.invalid\\share\\a.doc');
  assert.equal(O.parseOle1(new Uint8Array(32).fill(0x41)), null);
});

test('parseOleNative: packaged file name, paths and contents', () => {
  const tmp = Buffer.from('C:\\Temp\\a.vbs\0', 'latin1');
  const body = Buffer.from('MsgBox 1', 'latin1');
  const b = Buffer.concat([Buffer.from([2, 0]), Buffer.from('a.vbs\0C:\\src\\a.vbs\0', 'latin1'),
    Buffer.from([0, 0, 3, 0]), Buffer.from([tmp.length, 0, 0, 0]), tmp, Buffer.from([body.length, 0, 0, 0]), body]);
  const p = O.parseOleNative(new Uint8Array(b), false);
  assert.equal(p.label, 'a.vbs');
  assert.equal(p.srcPath, 'C:\\src\\a.vbs');
  assert.equal(p.tmpPath, 'C:\\Temp\\a.vbs');
  assert.equal(Buffer.from(p.data).toString('latin1'), 'MsgBox 1');
});

test('malicious-objects.rtf: three objects classified from their data', () => {
  const text = fs.readFileSync(FIXTURE, 'latin1');
  const objs = O.fromRtf(R.parseObjects(text));
  assert.equal(objs.length, 3);
  const [pkg, eq, link] = objs;
  const labels = o => o.verdicts.map(v => `${v.sev}: ${v.label}`).join('\n');

  assert.equal(pkg.className, 'Package');
  assert.deepEqual([...pkg.payloads.map(p => p.name)], ['invoice.js']);
  assert.match(labels(pkg), /critical: packaged file "invoice\.js"/);
  assert.ok(pkg.flags.includes('objupdate'));

  assert.equal(eq.className, 'Equation.3');
  assert.equal(eq.declaredClass, 'Word.Document.8');
  assert.equal(eq.clsid, '0002CE02-0000-0000-C000-000000000046');
  assert.match(labels(eq), /objclass "Word\.Document\.8" disagrees/);
  assert.match(labels(eq), /hex obfuscated with/);
  assert.match(labels(eq), /FONT record with a \d+-byte name/);

  assert.equal(link.className, 'OLE2Link');
  assert.deepEqual([...link.iocs.map(i => i.value)], ['http://attacker.example.invalid/template.hta']);
  assert.match(labels(link), /CVE-2017-0199/);
});

test('malicious-objects.rtf: findings, IOCs and YARA input', () => {
  const buf = fs.readFileSync(FIXTURE);
  const ab = buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
  const f = new R().analyzeForSecurity(ab, 'malicious-objects.rtf');
  assert.equal(f.risk, 'critical');
  const vals = f.externalRefs.map(r => `${r.type}|${r.url}`);
  assert.ok(vals.includes(`${IOC.URL}|http://attacker.example.invalid/template.hta`));
  assert.ok(vals.includes(`${IOC.ATTACHMENT}|invoice.js`));
  assert.ok(vals.some(v => v.startsWith(`${IOC.FILE_PATH}|C:\\Users\\Public\\AppData`)));
  assert.equal(f.metadata.embeddedObjects.length, 3);
  // Raw file first, then decoded objects: the binary CLSID and packaged
  // script are visible to YARA.
  const aug = Buffer.from(f.augmentedBuffer);
  assert.equal(aug.subarray(0, buf.length).compare(buf), 0);
  assert.ok(aug.includes(Buffer.from('02ce020000000000c000000000000046', 'hex')));
  assert.ok(aug.includes(Buffer.from('WScript.Echo', 'latin1')));
});

test('benign example.rtf: no objects, no augmented buffer', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', '..', 'examples', 'office', 'example.rtf'));
  const f = new R().analyzeForSecurity(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength), 'example.rtf');
  assert.equal(f.augmentedBuffer, undefined);
  assert.equal(f.metadata.embeddedObjects, undefined);
});
