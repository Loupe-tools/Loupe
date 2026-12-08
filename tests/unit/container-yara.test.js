'use strict';
// container-yara.test.js — the YARA input for compressed documents: file
// bytes first, then decompressed text parts in name order, then extras.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const { ContainerYara: C, PARSER_LIMITS, InnerFiles } = loadModules(['vendor/pako.min.js', 'vendor/jszip.min.js', 'src/constants.js', 'src/inner-files.js', 'src/container-yara.js'],
  { expose: ['ContainerYara', 'PARSER_LIMITS', 'InnerFiles'] });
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
// A body is a string, bytes, Infinity (endless, declares 1,000 bytes), or
// `{ body, declared }`: one of those with the size its header declares.
// `seen.total` counts what every read was given.
function fakeZip(entries, opened, seen) {
  const files = {};
  for (const [name, raw] of Object.entries(entries)) {
    const lie = raw && typeof raw === 'object' && 'declared' in raw;
    const body = lie ? raw.body : raw;
    const endless = body === Infinity;
    const data = endless ? null : typeof body === 'string' ? Uint8Array.from(Buffer.from(body)) : body;
    files[name] = {
      dir: name.endsWith('/'),
      _data: { uncompressedSize: lie ? raw.declared : endless ? 1000 : data.length },
      async: () => new Promise(() => {}),
      internalStream: () => {
        if (opened) opened.push(name);
        const st = stream(data, { endless });
        if (!seen) return st;
        const on = st.on;
        st.on = (ev, fn) => on(ev, ev === 'data' ? (c) => { seen.total += c.length; fn(c); } : fn);
        return st;
      },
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

test('textParts: parts that unpack to more than they declare are read after the parts that are what they say, under the loop\'s clock', { timeout: 20000 }, async () => {
  const entries = {};
  for (let i = 0; i < 100; i++) entries['p' + String(i).padStart(3, '0') + '.xml'] = Infinity;
  entries['z.xml'] = '<late/>';
  const opened = [];
  // The test's clock: it runs out once the 105th read has begun, whatever
  // the time.
  const clock = { signal: { get aborted() { return opened.length >= 105; } } };
  const parts = await C.textParts(fakeZip(entries, opened), null, clock);
  // The part that is what it says is read, whatever came before it.
  assert.deepEqual(Array.from(parts, text), ['<late/>']);
  // Each endless part is read once up to its declared 1,000 bytes, then a
  // second time up to MAX_PART, until the clock runs out: the read in hand
  // stops there, and no other begins.
  assert.equal(opened.length, 105);
  // None of them was given to the rules, whatever kept it out.
  assert.equal(parts.notRead, 100);
  assert.equal(parts.late, true);
  assert.equal(PARSER_LIMITS.MAX_CONTAINER_TEXT, C.MAX_TOTAL);
  assert.ok(C.MAX_TOTAL >= 4 * MiB);
});

test('textParts: parts that declare more than MAX_PART are tried after the others, so they cannot use up what the others are read in', async () => {
  // Two honest 20 MiB parts sorted before the document's own.
  const big = new Uint8Array(20 * MiB);
  const parts = await C.textParts(fakeZip({ 'a1.xml': big, 'a2.xml': big, 'word/document.xml': '<w:document/>', 'word/_rels/document.xml.rels': '<Relationships/>' }));
  assert.deepEqual(Array.from(parts, text), ['<Relationships/>', '<w:document/>']);
  // Each is past MAX_PART: counted.
  assert.equal(parts.notRead, 2);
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

test('textParts: one clock for every read, kept or not: a read stops inside when it runs out, no read begins after, and the count row says why', { timeout: 20000 }, async () => {
  // A part that is what it says, then 200 that each declare MAX_PART - 1
  // bytes and unpack without end: each read gives MAX_PART - 1 bytes and
  // is refused, then is read again in the second pass. A reader that
  // trusts the header inflates them all.
  const entries = { 'a.xml': '<w:document/>' };
  for (let i = 0; i < 200; i++) entries['p' + String(i).padStart(3, '0') + '.xml'] = { body: Infinity, declared: C.MAX_PART - 1 };
  const seen = { total: 0 };
  // The test's clock runs out once 10 MiB have been given, in the middle
  // of the third read.
  const clock = { signal: { get aborted() { return seen.total > 10 * MiB; } } };
  const parts = await C.textParts(fakeZip(entries, null, seen), null, clock);
  assert.deepEqual(Array.from(parts, text), ['<w:document/>']);
  // The read in hand stopped with the piece after the clock ran out.
  assert.ok(seen.total <= 10 * MiB + 64 * 1024, String(seen.total));
  assert.equal(parts.notRead, 200);
  const f = { externalRefs: [] };
  C.noteUnread(f, parts);
  assert.equal(f.incomplete[0].what, '200 text parts of the package were not given to the YARA rules');
  assert.match(f.incomplete[0].why, /^reading them took longer than the 2 s Loupe allows, and was stopped; Loupe reads up to 4 MiB of one text part and 16 MiB in all/);
  // Its own clock by default: PARTS_READ_MS from the start of the loop.
  assert.equal(PARSER_LIMITS.PARTS_READ_MS, 2000);
  assert.equal(C.READ_MS, 2000);
  assert.equal(C.MAX_WORK, undefined);
});

test('textParts: a clock run out before the loop reads nothing, and counts every part', async () => {
  const opened = [];
  const parts = await C.textParts(fakeZip({ 'a.xml': '<a/>', 'b.xml': '<b/>' }, opened), null, { deadline: Date.now() - 1 });
  assert.equal(parts.length, 0);
  assert.deepEqual(opened, []);
  assert.equal(parts.notRead, 2);
  assert.equal(parts.late, true);
  // Run out by nothing: no reason of time.
  const g = { externalRefs: [] };
  const big = await C.textParts(fakeZip({ 'a.xml': new Uint8Array(5 * MiB) }), null, { deadline: Date.now() + 600000 });
  C.noteUnread(g, big);
  assert.equal(big.late, false);
  assert.match(g.incomplete[0].why, /^Loupe reads up to 4 MiB of one text part and 16 MiB in all, and skips a damaged one$/);
});

test('readZipEntry: a read that gives nothing for a while is still stopped by its clock', async () => {
  // A stream that never gives a byte and never ends (a run of empty
  // deflate blocks, without end): only the clock's own look can stop it.
  let looks = 0;
  let paused = false;
  const silent = { dir: false, _data: { uncompressedSize: 10 }, internalStream: () => ({ on() { return this; }, pause() { paused = true; }, resume() {} }) };
  const clock = { signal: { get aborted() { return ++looks > 3; } } };
  await assert.rejects(InnerFiles.readZipEntry(silent, 0, null, {}, clock), (e) => e.innerWhy === 'unpacktime');
  assert.equal(looks, 4);
  assert.ok(paused);
});

test('textParts: a part refused for the room left is counted, as a part refused for any other reason', async () => {
  // Parts that are what they say fill MAX_TOTAL to 100 bytes short; then
  // a part that declares 1 byte and unpacks to 356: it does not fit.
  const full = new Uint8Array(C.MAX_PART).fill(0x20);
  const entries = { 'a1.xml': full, 'a2.xml': full, 'a3.xml': full, 'a4.xml': new Uint8Array(C.MAX_PART - 100).fill(0x20) };
  entries['p.xml'] = { body: '<x>' + 'A'.repeat(349) + '</x>', declared: 1 };
  const parts = await C.textParts(fakeZip(entries));
  assert.equal(parts.length, 4);
  assert.equal(parts.notRead, 1);
  // Damaged: counted too.
  const broken = fakeZip({ 'a.xml': '<a/>', 'b.xml': '<b/>' });
  broken.files['b.xml'].internalStream = () => { throw new Error('bad'); };
  const out = await C.textParts(broken);
  assert.deepEqual(Array.from(out, text), ['<a/>']);
  assert.equal(out.notRead, 1);
});
