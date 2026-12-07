'use strict';
// format-by-content.test.js — a file is what its bytes say.
//
// Samples usually arrive named by hash. `RendererRegistry.detect()` must
// reach the same renderer for a fixture under its own name and under a
// name with no extension, and the renderers that handle two formats must
// pick the variant from the content.
//
// NAME_ONLY lists the fixtures whose format has no content signature; it
// may only shrink.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');

const ROOT = path.resolve(__dirname, '..', '..');
const HASH = '5f3c9a1e7b2d4c6f8a0b1c2d3e4f5a6b';

const ctx = loadModules([
  'src/constants.js',
  'src/file-format.js',
  'src/renderers/ole-cfb-parser.js',
  'src/text-shape.js',
  'src/renderer-registry.js',
  'src/renderers/image-renderer.js',
  'src/renderers/inf-renderer.js',
  'src/renderers/iqy-slk-renderer.js',
  'src/renderers/url-renderer.js',
  'src/renderers/wsf-renderer.js',
  'src/renderers/osascript-renderer.js',
], { expose: ['RendererRegistry', 'ImageRenderer', 'InfSctRenderer', 'IqySlkRenderer',
  'UrlShortcutRenderer', 'WsfRenderer', 'OsascriptRenderer'] });
const { RendererRegistry } = ctx;

const read = rel => fs.readFileSync(path.join(ROOT, rel));
const ab = buf => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
const detect = (rel, name) => {
  const buf = read(rel);
  return RendererRegistry.detect(RendererRegistry.makeContext({ name }, ab(buf))).id;
};
const text = rel => read(rel).toString('latin1');

// Formats recognised by extension only. Everything else must be found by
// content.
const NAME_ONLY = new Set([
  // A WebExtension ZIP without Mozilla's signature files is a ZIP with a
  // manifest.json; reading the manifest needs an inflate at detect time.
  'examples/browser-extensions/benign-firefox.xpi',
  'examples/browser-extensions/ublock-example.xpi',
  // JSON is claimed by extension on purpose; without one it opens as
  // highlighted text.
  'examples/json/array-of-objects-example.json',
  // A .webloc is a property list and opens as one.
  'examples/macos-system/example.webloc',
]);

test('every fixture reaches the same renderer when named by hash', () => {
  const expected = fs.readFileSync(path.join(ROOT, 'tests/e2e-fixtures/expected.jsonl'), 'utf8')
    .split('\n').filter(Boolean).map(l => JSON.parse(l)).filter(r => !r.timeline);
  assert.ok(expected.length > 100);
  const drift = [];
  const fixed = [];
  for (const rec of expected) {
    const byName = detect(rec.path, path.basename(rec.path));
    const byHash = detect(rec.path, HASH);
    // Script-language text (ps1, bat, py …) is `plaintext` either way; the
    // language hint is a separate sniff.
    if (byName === byHash) { if (NAME_ONLY.has(rec.path)) fixed.push(rec.path); continue; }
    if (!NAME_ONLY.has(rec.path)) drift.push(`${rec.path}: ${byName} → ${byHash}`);
  }
  assert.deepEqual(drift, [], 'format decided by the file name');
  assert.deepEqual(fixed, [], 'now detected by content: remove from NAME_ONLY');
});

test('a dot-less name is not an extension', () => {
  const pe = 'examples/pe/example.exe';
  for (const name of ['csv', 'json', 'eml', 'html', 'pdf']) assert.equal(detect(pe, name), 'pe', name);
  // Text with a format-like name and no dot falls through to the sniffers.
  const ctxFor = name => RendererRegistry.makeContext({ name }, ab(Buffer.from('hello world\n')));
  assert.equal(RendererRegistry.detect(ctxFor('html')).id, 'plaintext');
  assert.equal(ctxFor('html').ext, '');
});

test('two letters are not a magic number', () => {
  const as = (t, name) => RendererRegistry.detect(
    RendererRegistry.makeContext({ name: name || HASH }, ab(Buffer.from(t, 'latin1')))).id;
  // Mass-spectrometry exports, health data, a wish list.
  assert.equal(as('MZ,Intensity,Charge\n100.5,2000,1\n'), 'plaintext');
  assert.equal(as('BMI,weight,height\n22.1,70,178\n'), 'plaintext');
  assert.equal(as('GIFT list\n- socks\n'), 'plaintext');
  assert.equal(as('MZ,Intensity\n1,2\n', 'spectrum.csv'), 'csv');
  // The real things, including a PE cut off inside its DOS header.
  assert.equal(detect('examples/pe/example.exe', HASH), 'pe');
  assert.equal(RendererRegistry.detect(RendererRegistry.makeContext({ name: HASH },
    ab(read('examples/pe/example.exe').subarray(0, 48)))).id, 'pe');
  assert.equal(detect('examples/images/example.bmp', HASH), 'image');
  assert.equal(detect('examples/images/example.gif', HASH), 'image');
});

test('MSI: by root CLSID or packed table names, not by .msi', () => {
  assert.equal(detect('examples/windows-installers/example.msi', HASH), 'msi');
  // A Word document is OLE too and must stay a Word document.
  assert.equal(detect('examples/office/example.doc', HASH), 'doc');
});

test('email: a header block with a sender, not an HTTP capture', () => {
  const mail = name => RendererRegistry.detect(RendererRegistry.makeContext({ name },
    ab(Buffer.from('From: a@example.com\r\nTo: b@example.com\r\nSubject: hi\r\nDate: Tue, 1 Jan 2030 00:00:00 +0000\r\n\r\nbody\r\n')))).id;
  assert.equal(mail(HASH), 'eml');
  const http = RendererRegistry.detect(RendererRegistry.makeContext({ name: HASH },
    ab(Buffer.from('HTTP/1.1 200 OK\r\nDate: Tue, 1 Jan 2030 00:00:00 GMT\r\nContent-Type: text/html\r\nServer: nginx\r\n\r\n<html></html>')))).id;
  assert.notEqual(http, 'eml');
  const yaml = RendererRegistry.detect(RendererRegistry.makeContext({ name: HASH },
    ab(Buffer.from('name: build\nfrom: ubuntu\ndate: today\nsubject: x\n')))).id;
  assert.notEqual(yaml, 'eml');
});

test('renderers that handle two formats pick the variant from the content', () => {
  const { ImageRenderer, InfSctRenderer, IqySlkRenderer, UrlShortcutRenderer, WsfRenderer, OsascriptRenderer } = ctx;
  for (const [rel, kind] of [
    ['examples/images/example.png', 'png'], ['examples/images/example.jpg', 'jpg'],
    ['examples/images/example.gif', 'gif'], ['examples/images/example.bmp', 'bmp'],
    ['examples/images/example.tiff', 'tiff'], ['examples/images/example.webp', 'webp'],
    ['examples/images/example.ico', 'ico'],
  ]) {
    assert.equal(ImageRenderer.kindOf(read(rel), HASH), kind, rel);
    // The bytes win over a wrong extension.
    assert.equal(ImageRenderer.kindOf(read(rel), 'photo.xyz'), kind, rel);
  }
  assert.equal(InfSctRenderer.kindOf(text('examples/windows-scripts/example.inf'), HASH), 'inf');
  assert.equal(InfSctRenderer.kindOf(text('examples/windows-scripts/example.sct'), HASH), 'sct');
  assert.equal(IqySlkRenderer.kindOf(text('examples/office/example.iqy'), HASH), 'iqy');
  assert.equal(IqySlkRenderer.kindOf(text('examples/office/example.slk'), HASH), 'slk');
  assert.equal(WsfRenderer.kindOf(text('examples/windows-scripts/example.wsf'), HASH), 'wsf');
  assert.equal(WsfRenderer.kindOf(text('examples/windows-scripts/example.wsc'), HASH), 'wsc');
  assert.equal(UrlShortcutRenderer.kindOf(text('examples/macos-system/example.webloc'), HASH), 'webloc');
  assert.equal(UrlShortcutRenderer.kindOf('[InternetShortcut]\r\nURL=https://example.invalid/\r\n', HASH), 'url');
  const osa = new OsascriptRenderer();
  assert.equal(osa._scriptType(HASH, read('examples/macos-scripts/example.scpt')), 'scpt');
  assert.equal(osa._scriptType(HASH, read('examples/macos-scripts/example.jxa')), 'jxa');
  assert.equal(osa._scriptType(HASH, read('examples/macos-scripts/example.applescript')), 'applescript');
});

test('no delimited-text fixture is claimed by a magic number', () => {
  // The Timeline trusts `.csv` / `.tsv` / `.log` unless the registry
  // recognises the bytes by magic; a false magic would hijack a real log.
  const files = [];
  const walk = dir => {
    for (const e of fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true })) {
      const rel = dir + '/' + e.name;
      if (e.isDirectory()) walk(rel);
      else if (/\.(csv|tsv|log)$/i.test(e.name)) files.push(rel);
    }
  };
  walk('examples');
  walk('tests/e2e-fixtures');
  assert.ok(files.length >= 10);
  for (const rel of files) {
    const buf = read(rel);
    const det = RendererRegistry.detect(RendererRegistry.makeContext({ name: path.basename(rel) }, ab(buf)));
    assert.notEqual(det.via, 'magic', `${rel} claimed by ${det.id}`);
  }
});

// A one-entry Zip64 archive: the EOCD carries 0xFFFF / 0xFFFFFFFF and the
// real counts sit in the Zip64 end record, as in every MSIX package.
function zip64With(name) {
  const n = Buffer.from(name, 'latin1');
  const lfh = Buffer.alloc(30); lfh.writeUInt32LE(0x04034b50, 0);
  const cdh = Buffer.alloc(46); cdh.writeUInt32LE(0x02014b50, 0); cdh.writeUInt16LE(n.length, 28);
  const cdOff = lfh.length + n.length;
  const cd = Buffer.concat([cdh, n]);
  const rec = Buffer.alloc(56); rec.writeUInt32LE(0x06064b50, 0);
  rec.writeBigUInt64LE(1n, 24); rec.writeBigUInt64LE(1n, 32);
  rec.writeBigUInt64LE(BigInt(cd.length), 40); rec.writeBigUInt64LE(BigInt(cdOff), 48);
  const recOff = cdOff + cd.length;
  const loc = Buffer.alloc(20); loc.writeUInt32LE(0x07064b50, 0); loc.writeBigUInt64LE(BigInt(recOff), 8);
  const eocd = Buffer.alloc(22); eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0xFFFF, 8); eocd.writeUInt16LE(0xFFFF, 10);
  eocd.writeUInt32LE(0xFFFFFFFF, 12); eocd.writeUInt32LE(0xFFFFFFFF, 16);
  return Buffer.concat([lfh, n, cd, rec, loc, eocd]);
}

test('MSIX: Zip64 central directories are read, and a bundle\'s manifest is under AppxMetadata/', () => {
  const pkg = zip64With('AppxManifest.xml');
  assert.ok(RendererRegistry._scanZipCentralDir(new Uint8Array(pkg)).has('AppxManifest.xml'));
  assert.equal(RendererRegistry.detect(RendererRegistry.makeContext({ name: HASH }, ab(pkg))).id, 'msix');
  const bundle = zip64With('AppxMetadata/AppxBundleManifest.xml');
  assert.equal(RendererRegistry.detect(RendererRegistry.makeContext({ name: HASH }, ab(bundle))).id, 'msix');
});

test('a JAR is found by its Java code past the central-directory peek, or by the JARs it holds', () => {
  const { jar } = require('../helpers/java-class-builder.js');
  const many = [];
  for (let i = 0; i < 4200; i++) many.push([`assets/mod/lang/x${i}.json`, '{}']);
  const late = new Uint8Array(jar([...many, ['com/example/Mod.class', Buffer.from([0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52])]]));
  const names = RendererRegistry._scanZipCentralDir(late);
  assert.ok(!names.has('com/example/Mod.class') && names.javaPastCap, 'a class past the peek is noted');
  assert.equal(RendererRegistry.detect(RendererRegistry.makeContext({ name: 'mod.zip' }, ab(Buffer.from(late)))).id, 'jar');
  // A Fabric mod that only bundles JARs (fabric-api), a WAR of libraries.
  const jij = new Uint8Array(jar([['META-INF/jars/api-base.jar', 'PK'], ['fabric.mod.json', '{}']]));
  assert.equal(RendererRegistry.detect(RendererRegistry.makeContext({ name: 'fabric-api.zip' }, ab(Buffer.from(jij)))).id, 'jar');
  // A ZIP with a manifest and nothing Java in it stays a ZIP.
  const plain = new Uint8Array(jar([['index.html', '<p>x</p>']]));
  assert.equal(RendererRegistry.detect(RendererRegistry.makeContext({ name: 'site.zip' }, ab(Buffer.from(plain)))).id, 'zip');
});

// ── The name does not pick the format when the bytes disagree ──────────────

test('text named as a binary format is detected by its content, and the claim is kept', () => {
  const body = 'plain text with http://misnamed.example.test/a and powershell -enc SQBFAFgA\n';
  const det = (name, s) => RendererRegistry.detect(RendererRegistry.makeContext({ name }, ab(Buffer.from(s))));
  for (const ext of ['exe', 'lnk', 'pdf', 'zip', 'msi', 'evtx', 'docm', 'one', 'dll', 'pcap', 'sqlite', 'iso', 'dmg', 'wasm', 'rtf', 'doc', 'xls', 'jar', '7z']) {
    const d = det('plain.' + ext, body);
    assert.equal(d.id, 'plaintext', ext + ': ' + d.id);
    assert.ok(d.misnamed, ext + ': the claim is kept');
    assert.equal(d.misnamed.ext, ext);
  }
  // HTML named .doc: by its content, and the name's claim said.
  const h = det('page.doc', '<html><body><script>x()</script></body></html>');
  assert.equal(h.id, 'html');
  assert.equal(h.misnamed.id, 'doc');
  // Formats with a text form keep their name.
  assert.equal(det('a.json', '[\n  {"a": 1, "b": 2},\n  {"a": 3, "b": 4}\n]\n').id, 'json');
  assert.equal(det('a.reg', 'Windows Registry Editor Version 5.00\r\n').id, 'reg');
  assert.ok(!det('a.json', '{"a":1}').misnamed);
  // Binary bytes that are not the named format still go to its analyser
  // (it says what it could not read).
  const bin = Buffer.alloc(64, 0x01);
  assert.equal(RendererRegistry.detect(RendererRegistry.makeContext({ name: 'x.exe' }, ab(bin))).id, 'pe');
  // The bytes win over the name: a real program named .txt.
  const mz = read('examples/pe/example.exe');
  assert.equal(RendererRegistry.detect(RendererRegistry.makeContext({ name: 'notes.txt' }, ab(mz))).id, 'pe');
});

test('text its readers still open as the named format keeps the name: a PDF header past byte 0, an RTF {\\rt header', () => {
  const det = (name, s) => RendererRegistry.detect(RendererRegistry.makeContext({ name }, ab(Buffer.from(s))));
  const pdf = det('x.pdf', 'junk before the header\n'.repeat(20) + '%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n');
  assert.equal(pdf.id, 'pdf');
  assert.ok(!pdf.misnamed);
  // Past the first 1,024 bytes readers do not look: text.
  assert.equal(det('x.pdf', 'x'.repeat(2000) + '\n%PDF-1.7\n').id, 'plaintext');
  const rtf = det('x.rtf', '{\\rt1\\ansi {\\object\\objemb {\\*\\objdata 0105}}}');
  assert.equal(rtf.id, 'rtf');
  assert.ok(!rtf.misnamed);
});
