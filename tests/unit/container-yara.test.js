'use strict';
// container-yara.test.js — the YARA input for compressed documents: file
// bytes first, then decompressed text parts in name order, then extras.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const { ContainerYara: C } = loadModules(['src/constants.js', 'src/container-yara.js'], { expose: ['ContainerYara'] });
const text = u => Buffer.from(u).toString('latin1');

// Just enough of JSZip's shape: files[name] = { dir, _data, async() }.
function fakeZip(entries) {
  const files = {};
  for (const [name, body] of Object.entries(entries)) {
    const data = typeof body === 'string' ? Uint8Array.from(Buffer.from(body)) : body;
    files[name] = { dir: name.endsWith('/'), _data: { uncompressedSize: data.length }, async: async () => data };
  }
  return { files };
}

test('buffer: raw bytes first, then each piece after CRLF', () => {
  const raw = Uint8Array.of(0x50, 0x4B, 0x03, 0x04);
  const out = new Uint8Array(C.buffer(raw.buffer, [Uint8Array.from(Buffer.from('<a/>')), '', null, 'Sub A()']));
  assert.deepEqual(Array.from(out.subarray(0, 4)), Array.from(raw));
  assert.equal(text(out.subarray(4)), '\r\n<a/>\r\nSub A()');
  assert.equal(C.buffer(raw, ['', null]), null);
  assert.equal(C.buffer(null, ['x']), null);
});

test('textParts: XML-ish parts in name order, media and folders skipped', async () => {
  const zip = fakeZip({
    'word/document.xml': '<w:document/>',
    '[Content_Types].xml': '<Types/>',
    'word/_rels/document.xml.rels': '<Relationships/>',
    'word/media/image1.png': '\x89PNG',
    'word/vbaProject.bin': '\xD0\xCF',
    'Basic/Standard/Module1.xml': '<script:module/>',
    'mimetype': 'application/vnd.oasis.opendocument.text',
    'word/': '',
  });
  const parts = Array.from(await C.textParts(zip), text);
  assert.deepEqual(parts, ['<script:module/>', '<Types/>', 'application/vnd.oasis.opendocument.text', '<Relationships/>', '<w:document/>']);
});

test('textParts: per-part and total caps', async () => {
  const big = new Uint8Array(C.MAX_PART + 1);
  const parts = await C.textParts(fakeZip({ 'a.xml': big, 'b.xml': '<ok/>' }));
  assert.deepEqual(Array.from(parts, text), ['<ok/>']);
  assert.ok(C.MAX_TOTAL >= C.MAX_PART);
});
