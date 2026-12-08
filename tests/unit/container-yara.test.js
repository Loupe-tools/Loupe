'use strict';
// container-yara.test.js — the YARA input for compressed documents: file
// bytes first, then decompressed text parts in name order, then extras.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const { ContainerYara: C, PARSER_LIMITS } = loadModules(['vendor/pako.min.js', 'vendor/jszip.min.js', 'src/constants.js', 'src/inner-files.js', 'src/container-yara.js'],
  { expose: ['ContainerYara', 'PARSER_LIMITS'] });
const text = u => Buffer.from(u).toString('latin1');
const MiB = 1024 * 1024;

// Just enough of JSZip's shape: files[name] = { dir, _data, internalStream() },
// a stream that gives the body in 64 KiB chunks. `async()` is what a
// reader that trusts the header calls: it never resolves, as a member
// that inflates without end would not.
function stream(body, opts) {
  const o = opts || {};
  const handlers = {};
  let paused = false;
  let at = 0;
  const s = {
    on(ev, fn) { handlers[ev] = fn; return s; },
    pause() { paused = true; },
    resume() {
      const tick = () => {
        if (paused) return;
        if (o.endless || at < body.length) {
          const n = o.endless ? 64 * 1024 : Math.min(64 * 1024, body.length - at);
          handlers.data(o.endless ? new Uint8Array(n) : body.subarray(at, at + n));
          at += n;
          setImmediate(tick);
        } else if (handlers.end) handlers.end();
      };
      setImmediate(tick);
    },
  };
  return s;
}
function fakeZip(entries, opened) {
  const files = {};
  for (const [name, body] of Object.entries(entries)) {
    const endless = body === Infinity;
    const data = endless ? null : typeof body === 'string' ? Uint8Array.from(Buffer.from(body)) : body;
    files[name] = {
      dir: name.endsWith('/'),
      _data: { uncompressedSize: endless ? 1000 : data.length },
      async: () => new Promise(() => {}),
      internalStream: () => { if (opened) opened.push(name); return stream(data, { endless }); },
    };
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

test('textParts: a part that declares 1,000 bytes and never ends is read up to the cap, never whole', { timeout: 20000 }, async () => {
  const parts = await C.textParts(fakeZip({ 'a.txt': Infinity, 'b.xml': '<ok/>' }));
  assert.deepEqual(Array.from(parts, text), ['<ok/>']);
});

test('textParts: parts that unpack to more than they declare cost a budget of their own, never the parts that are what they say', { timeout: 20000 }, async () => {
  const entries = {};
  for (let i = 0; i < 100; i++) entries['p' + String(i).padStart(3, '0') + '.xml'] = Infinity;
  entries['z.xml'] = '<late/>';
  const opened = [];
  const parts = await C.textParts(fakeZip(entries, opened));
  // The part that is what it says is read, whatever came before it.
  assert.deepEqual(Array.from(parts, text), ['<late/>']);
  // Each endless part is read once up to its declared 1,000 bytes; a few
  // of them a second time, up to MAX_PART, until twice MAX_TOTAL is spent.
  assert.ok(opened.length <= 101 + Math.ceil(2 * C.MAX_TOTAL / C.MAX_PART) + 1, String(opened.length));
  assert.ok(parts.notRead > 0 && parts.notRead <= 100, String(parts.notRead));
  assert.equal(PARSER_LIMITS.MAX_CONTAINER_TEXT, C.MAX_TOTAL);
  assert.ok(C.MAX_TOTAL >= 4 * MiB);
});

test('textParts: parts that declare more than MAX_PART are tried after the others, so they cannot use up what the others are read in', async () => {
  // Two honest 20 MiB parts sorted before the document's own.
  const big = new Uint8Array(20 * MiB);
  const parts = await C.textParts(fakeZip({ 'a1.xml': big, 'a2.xml': big, 'word/document.xml': '<w:document/>', 'word/_rels/document.xml.rels': '<Relationships/>' }));
  assert.deepEqual(Array.from(parts, text), ['<Relationships/>', '<w:document/>']);
  assert.equal(parts.notRead, 0);
});

test('textParts: parts past the total are counted, and noteUnread says how many', async () => {
  const part = new Uint8Array(3 * MiB).fill(0x20);
  const entries = {};
  for (let i = 0; i < 7; i++) entries['p' + i + '.xml'] = part;
  const parts = await C.textParts(fakeZip(entries));
  // Five fit in MAX_TOTAL (16 MiB); the other two do not.
  assert.equal(parts.length, Math.floor(C.MAX_TOTAL / part.length));
  assert.equal(parts.notRead, 7 - parts.length);
  const f = { externalRefs: [] };
  C.noteUnread(f, parts);
  assert.deepEqual(Array.from(f.incomplete, x => x.severity + ': ' + x.what), ['info: 2 text parts of the package were not given to the YARA rules']);
  const g = { externalRefs: [] };
  C.noteUnread(g, await C.textParts(fakeZip({ 'a.xml': '<a/>' })));
  assert.equal(g.incomplete, undefined);
});
