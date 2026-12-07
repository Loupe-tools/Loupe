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

// ── \'xx escapes: obfuscation is escaped ASCII, not the code page's bytes ──
// Generated RTF; every byte is inert text.

const hx = b => `\\'${b.toString(16).padStart(2, '0')}`;
const analyse = rtf => {
  const buf = Buffer.from(rtf, 'latin1');
  return new R().analyzeForSecurity(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength), 'x.rtf');
};
const hexRows = f => f.externalRefs.filter(r => /hex (obfuscation|encoding)/.test(r.url)).map(r => `${r.severity}: ${r.url}`).join('\n');
// Running text of `n` escaped characters from `bytes`, a space every 7.
const run = (n, bytes) => {
  let s = '';
  for (let k = 0; k < n; k++) s += hx(bytes[k % bytes.length]) + (k % 7 === 6 ? ' ' : '');
  return s;
};
const doc = (head, body) => `{\\rtf1\\ansi${head}\\deff0{\\fonttbl{\\f0\\fnil\\fcharset0 Tahoma;}}\\viewkind4\\uc1\n\\pard\\f0\\fs20 ${body}\\par\n}`;

test('hexEscapes: 900 accented letters in a single-byte code page are not obfuscation', () => {
  const rtf = doc('\\ansicpg1252', 'Licence ' + run(900, [0xe9, 0xe8, 0xe0, 0xe7, 0xf4, 0xfc, 0xdf]) + ' fin');
  const r = R.hexEscapes(rtf);
  assert.equal(r.total, 900);
  assert.equal(r.high, 900);
  assert.equal(r.obfuscating, 0);
  const f = analyse(rtf);
  assert.equal(hexRows(f), '');
  assert.equal(f.risk, 'low');
});

test('hexEscapes: 1200 escaped bytes of double-byte text are not obfuscation, ASCII-valued trail bytes included', () => {
  // Shift-JIS pairs whose trail byte is 0x41-0x7E (an ASCII letter's value).
  const pairs = [[0x83, 0x41], [0x83, 0x4e], [0x83, 0x7d], [0x82, 0xa0], [0x96, 0x7b], [0x8b, 0x71]];
  let body = '';
  for (let k = 0; k < 600; k++) body += pairs[k % pairs.length].map(hx).join('') + (k % 5 === 4 ? ' ' : '');
  for (const head of ['\\ansicpg932', '\\ansicpg1252{\\fonttbl{\\f1\\fnil\\fcharset128 MS PGothic;}}']) {
    const rtf = doc(head, body);
    const r = R.hexEscapes(rtf);
    assert.equal(r.total, 1200);
    assert.equal(r.dbcs, true);
    assert.equal(r.trailAscii, 500);
    assert.equal(r.obfuscating, 0);
    assert.equal(hexRows(analyse(rtf)), '');
  }
  // GBK, Big5 and Hangul code pages too.
  for (const cp of [936, 949, 950]) assert.equal(R.hexEscapes(doc(`\\ansicpg${cp}`, body)).obfuscating, 0);
});

test('hexEscapes: escaped ASCII letters are obfuscation, as before', () => {
  const letters = [...'powershell -enc http://example.invalid/'].map(c => c.charCodeAt(0));
  const high = analyse(doc('\\ansicpg1252', run(600, letters)));
  assert.equal(hexRows(high), "high: Heavy hex obfuscation — 600 ASCII characters written as \\'xx escapes");
  assert.equal(high.risk, 'high');
  const med = analyse(doc('\\ansicpg1252', run(150, letters)));
  assert.equal(hexRows(med), "medium: Moderate hex encoding — 150 ASCII characters written as \\'xx escapes");
  assert.equal(med.risk, 'medium');
  assert.equal(hexRows(analyse(doc('\\ansicpg1252', run(100, letters)))), '');
  // Digits, punctuation and RTF's own characters (\ { }) written as escapes count too.
  assert.equal(R.hexEscapes(doc('', run(120, [0x30, 0x39, 0x2e, 0x5c, 0x7b, 0x7d, 0x20]))).obfuscating, 120);
});

test('hexEscapes: a mix counts only the escaped ASCII', () => {
  const mix = doc('\\ansicpg1252', run(800, [0xe9, 0xfc]) + ' ' + run(150, [0x63, 0x6d, 0x64]));
  const r = R.hexEscapes(mix);
  assert.equal(r.total, 950);
  assert.equal(r.obfuscating, 150);
  assert.equal(hexRows(analyse(mix)), "medium: Moderate hex encoding — 150 ASCII characters written as \\'xx escapes");
  // Letters behind a high byte read as letters in a single-byte code page.
  let pairs = '';
  for (let k = 0; k < 600; k++) pairs += hx(0xe9) + hx(0x41 + (k % 26));
  const sb = R.hexEscapes(doc('\\ansicpg1252', pairs));
  assert.equal(sb.dbcs, false);
  assert.equal(sb.obfuscating, 600);
  // In a double-byte document a letter not behind a lead byte still counts.
  const db = R.hexEscapes(doc('\\ansicpg936', pairs + ' ' + run(200, [0x41])));
  assert.equal(db.obfuscating, 200);
});

test('hexEscapes: escapes inside \\objdata are left to the object rules', () => {
  const rtf = doc('', `{\\object\\objemb{\\*\\objdata 0105${run(2000, [0x41, 0x30])}0000}}` + run(50, [0x41]));
  const r = R.hexEscapes(rtf);
  assert.equal(r.inObject, 2000);
  assert.equal(r.obfuscating, 50);
  assert.equal(hexRows(analyse(rtf)), '');
});

test('hexEscapes: \\uN fallbacks, list text and control bytes are not obfuscation', () => {
  const rtf = doc('', '{\\leveltext \\\'02\\\'00.;}' + '\\u8220\\\'93 \\u61623\\\'3f '.repeat(300) + '{\\uc2\\u12354\\\'82\\\'a0}'.repeat(100));
  const r = R.hexEscapes(rtf);
  assert.equal(r.control, 2);
  assert.equal(r.fallback, 800);
  assert.equal(r.obfuscating, 0);
  // \ucN is capped at 4: an \u cannot hide hundreds of escapes behind it.
  const wide = R.hexEscapes(doc('', '\\uc1000\\u65' + run(400, [0x41])));
  assert.equal(wide.fallback, 4);
  assert.equal(wide.obfuscating, 396);
  // \ucN is scoped to its group.
  assert.equal(R.hexEscapes(doc('', '{\\uc0}\\u65' + hx(0x41) + run(10, [0x41]))).fallback, 1);
});

test('hexEscapes: hostile input', () => {
  // An escaped backslash before 'hh is text, not an escape; a cut escape is not one.
  assert.equal(R.hexEscapes("{\\rtf1 \\\\'41\\\\'42 \\'4 \\'zz \\'").total, 0);
  // \binN bytes are raw, not escapes.
  const raw = run(100, [0x41]);
  assert.equal(R.hexEscapes(`{\\rtf1 \\bin${raw.length} ${raw}}`).total, 0);
  assert.equal(R.hexEscapes(`{\\rtf1 \\bin${raw.length - 8} ${raw}}`).ascii, 2);
  assert.equal(R.hexEscapes(`{\\rtf1 \\bin99999999999 ${run(100, [0x41])}}`).total, 0);
  // Unbalanced braces and a control word cut at the end.
  assert.equal(R.hexEscapes('}}}}' + hx(0x41) + '{{{{\\objdata').ascii, 1);
  // Deep nesting: the \uc stack is bounded and the pass stays linear.
  const deep = '{'.repeat(300000) + '\\uc0\\u65' + hx(0x41) + '}'.repeat(300000);
  assert.equal(R.hexEscapes(deep).ascii, 1);
  // Megabytes of escapes, control words or plain text: one pass, linear time.
  const time = s => { const t = process.hrtime.bigint(); R.hexEscapes(s); return Number(process.hrtime.bigint() - t) / 1e6; };
  for (const unit of [hx(0x41), hx(0x83) + hx(0x41), '\\u65', '\\' + 'a'.repeat(40), 'x', '\\-', '\\\'']) {
    const small = unit.repeat(Math.ceil(500000 / unit.length)), big = unit.repeat(Math.ceil(4000000 / unit.length));
    time(small);
    const a = time(small), b = time(big);
    assert.ok(b < a * 20 + 50, `${JSON.stringify(unit)}: ${a.toFixed(1)} ms at 0.5 MB, ${b.toFixed(1)} ms at 4 MB`);
  }
});
