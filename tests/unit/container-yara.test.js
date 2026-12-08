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

test('textParts: what a refused part inflated counts, so the reads stop after a few such parts', { timeout: 20000 }, async () => {
  const entries = {};
  for (let i = 0; i < 100; i++) entries['p' + String(i).padStart(3, '0') + '.xml'] = Infinity;
  entries['z.xml'] = '<late/>';
  const opened = [];
  const parts = await C.textParts(fakeZip(entries, opened));
  assert.equal(parts.length, 0);
  // Each read stops just past MAX_PART; twice MAX_TOTAL is spent after
  // about 2 * MAX_TOTAL / MAX_PART of them.
  assert.ok(opened.length <= Math.ceil(2 * C.MAX_TOTAL / C.MAX_PART) + 1, String(opened.length));
  assert.equal(PARSER_LIMITS.MAX_CONTAINER_TEXT, C.MAX_TOTAL);
  assert.ok(C.MAX_TOTAL >= 4 * MiB);
});
