'use strict';
// codecs-hostile.test.js — every hostile stream stops with a reason, inside
// its budget, and what it handed out before stopping is good.
//
// Cases: truncation at every byte (LZMA, LZMA2, xz), a range coder that
// starts wrong, a 4 GiB declared dictionary, a match past the window, a
// match before the data, an end marker inside LZMA2, LZMA2 chunks that
// skip their resets or lie about their sizes, BCJ2 with short side
// streams, xz with lying sizes, index, footer, filters and checks, 7z
// encoded headers with loops, huge counts and encryption, a 339-byte
// stream that expands to 1 GiB, a deadline and a cancelled signal. Built
// from the vectors (tests/fixtures/codecs/) and tests/helpers/lzma-craft.js.

const test = require('node:test');
const assert = require('node:assert/strict');
const V = require('../helpers/codec-vectors.js');
const { LzmaCraft, RangeEncoder } = require('../helpers/lzma-craft.js');

const ctx = V.loadCodecs(['src/archive-budget.js', 'src/inner-files.js', 'src/archive-analysis.js', 'src/renderers/seven7-renderer.js', 'src/renderers/sevenz-members.js']);
const { Codecs, CodecBudget, Lzma, Filters, Xz, SevenZFolder } = ctx;
const CODES = new Set(['corrupt', 'truncated', 'window', 'budget', 'time', 'unsupported']);

function expectStop(got, codes, label) {
  assert.ok(got.error, `${label}: should stop with a reason`);
  assert.ok(CODES.has(got.error.code), `${label}: unknown code ${got.error.code}`);
  if (codes) assert.ok([].concat(codes).includes(got.error.code), `${label}: ${got.error.code} (${got.error.message})`);
  assert.equal(typeof got.error.message, 'string');
  assert.ok(got.error.message.length > 0);
}

/** Output before a stop is a prefix of the real output. */
function prefixOf(got, full, label) {
  assert.ok(got.bytes.length <= full.length, `${label}: more output than the real stream`);
  assert.ok(Buffer.compare(got.bytes, full.subarray(0, got.bytes.length)) === 0, `${label}: output before the stop differs`);
}

// Offsets to cut at: every byte near the ends, a stride in between.
function cuts(len) {
  const out = [];
  for (let i = 0; i < len; i++) if (i < 80 || i > len - 80 || i % 13 === 0) out.push(i);
  return out;
}

test('hostile: an LZMA stream cut at any byte stops as truncated, after good bytes only', () => {
  const v = V.vec('alone-text.lzma');
  const b = V.bytesOf(v.file);
  const full = V.drain(Lzma.alone(b)).bytes;
  for (const n of cuts(b.length)) {
    const got = V.drain(Lzma.alone(b.subarray(0, n)), [4096, 1]);
    expectStop(got, ['truncated'], `cut at ${n}`);
    prefixOf(got, full, `cut at ${n}`);
  }
  // A declared size: the end comes from the size, the cut still shows.
  const k = V.vec('raw-lc0lp4pb4.lzma1');
  const kb = V.bytesOf(k.file);
  const kfull = V.drain(Lzma.raw(kb, { props: V.hex(k.props), outSize: k.size })).bytes;
  for (const n of [0, 1, 4, 5, 6, 100, kb.length - 20]) {
    const got = V.drain(Lzma.raw(kb.subarray(0, n), { props: V.hex(k.props), outSize: k.size }));
    expectStop(got, ['truncated'], `raw cut at ${n}`);
    prefixOf(got, kfull, `raw cut at ${n}`);
  }
});

test('hostile: LZMA2 and xz cut at any byte stop as truncated (or corrupt), after good bytes only', () => {
  for (const f of ['xz-check-crc64.xz', 'xz-blocks.xz', 'xz-x86.xz', 'xz-concat.xz']) {
    const b = V.bytesOf(f);
    const full = V.drain(Xz.decoder(b)).bytes;
    for (const n of cuts(b.length)) {
      const got = V.drain(Xz.decoder(b.subarray(0, n)), [65536, 3]);
      if (f === 'xz-concat.xz' && got.error === null) {
        // Cut inside the padding or exactly after the first stream: what
        // remains is the first stream, whole (or junk after it).
        assert.ok(got.bytes.length === 3000, `${f} cut at ${n}: ${got.bytes.length}`);
        continue;
      }
      expectStop(got, ['truncated', 'corrupt'], `${f} cut at ${n}`);
      prefixOf(got, full, `${f} cut at ${n}`);
    }
  }
  const v = V.vec('raw-multichunk.lzma2');
  const b = V.bytesOf(v.file);
  const full = V.drain(Lzma.lzma2(b, { dictSize: v.dictSize })).bytes;
  for (const n of [0, 1, 3, 5, 6, 7, 200, 9000, b.length - 2, b.length - 1]) {
    const got = V.drain(Lzma.lzma2(b.subarray(0, n), { dictSize: v.dictSize }));
    expectStop(got, ['truncated', 'corrupt'], `lzma2 cut at ${n}`);
    prefixOf(got, full, `lzma2 cut at ${n}`);
  }
});

test('hostile: a range coder that starts wrong, and random damage, stop or end within the budget', () => {
  const b = V.bytesOf('alone-text.lzma');
  const first = b.slice(); first[13] = 1;
  expectStop(V.drain(Lzma.alone(first)), ['corrupt'], 'first byte not zero');
  const ff = b.slice(); ff.fill(0xFF, 14, 18);
  expectStop(V.drain(Lzma.alone(ff)), ['corrupt'], 'code starts at 0xFFFFFFFF');
  const badProps = b.slice(); badProps[0] = 225;
  expectStop(V.drain(Lzma.alone(badProps)), ['corrupt'], 'properties byte 225');
  let seed = 12345;
  const rnd = () => (seed = (seed * 1103515245 + 12345) >>> 0) / 0x100000000;
  for (let t = 0; t < 150; t++) {
    const d = b.slice();
    for (let k = 0; k < 1 + (t % 4); k++) d[13 + Math.floor(rnd() * (d.length - 13))] ^= 1 << Math.floor(rnd() * 8);
    const budget = new CodecBudget(256 * 1024);
    const got = V.drain(Lzma.alone(d, { budget }), [65536, 7]);
    assert.ok(got.bytes.length <= 256 * 1024 && budget.used <= 256 * 1024, 'within the budget');
    if (got.error) assert.ok(CODES.has(got.error.code));
  }
});

test('hostile: a 4 GiB declared dictionary costs only what the data needs', () => {
  const v = V.vec('alone-text.lzma');
  const b = V.bytesOf(v.file).slice();
  b.set([0xFF, 0xFF, 0xFF, 0xFF], 1);
  const s = Lzma.alone(b);
  const got = V.drain(s);
  assert.equal(got.error, null);
  assert.equal(V.sha(got.bytes), v.sha256);
  assert.equal(s._core.winSize, ctx.PARSER_LIMITS.DECODE_MAX_WINDOW, 'the window is capped');
  assert.ok(s._core.win.length <= 1 << 20, `allocated ${s._core.win.length} for ${v.size} bytes of output`);
  // With a declared output size the window is that size.
  const c = new LzmaCraft();
  for (let i = 0; i < 100; i++) c.lit(i);
  const raw = Lzma.raw(c.finish(), { props: c.props(0xFFFFFFFF), outSize: 100 });
  assert.equal(V.drain(raw).bytes.length, 100);
  assert.equal(raw._core.win.length, 4096);
});

test('hostile: a match past the window stops as "window", naming the dictionary', () => {
  const c = new LzmaCraft();
  let x = 7;
  for (let i = 0; i < 150000; i++) { x = (x * 1103515245 + 12345) >>> 0; c.lit(x >>> 24); }
  c.match(140000, 20).lit(1).end();
  const bytes = c.finish();
  const full = Buffer.from(c.output);
  const got = V.drain(Lzma.raw(bytes, { props: c.props(1 << 20), outSize: -1 }, { maxWindow: 64 * 1024 }));
  expectStop(got, ['window'], 'far match');
  assert.match(got.error.message, /1 MiB dictionary/);
  assert.equal(got.bytes.length, 150000, 'everything before the match is handed out');
  prefixOf(got, full, 'far match');
  // The same stream with a window that holds it decodes.
  assert.equal(V.drain(Lzma.raw(bytes, { props: c.props(1 << 20), outSize: -1 })).bytes.length, full.length);
});

test('hostile: matches before the data, beyond the dictionary, and reps on nothing are corrupt', () => {
  const a = new LzmaCraft();
  a.lit(1).lit(2).match(5, 4).end();
  expectStop(V.drain(Lzma.raw(a.finish(), { props: a.props(1 << 16), outSize: -1 })), ['corrupt'], 'match before the start');
  const r = new LzmaCraft();
  r.rep0(10).end();
  expectStop(V.drain(Lzma.raw(r.finish(), { props: r.props(1 << 16), outSize: -1 })), ['corrupt'], 'rep match first');
  const s = new LzmaCraft();
  s.shortRep().end();
  expectStop(V.drain(Lzma.raw(s.finish(), { props: s.props(1 << 16), outSize: -1 })), ['corrupt'], 'short rep first');
  // Within the data but past the declared dictionary (4096 is the floor).
  const d = new LzmaCraft();
  for (let i = 0; i < 6000; i++) d.lit(i & 0xFF);
  d.match(5000, 3).end();
  expectStop(V.drain(Lzma.raw(d.finish(), { props: d.props(4096), outSize: -1 })), ['corrupt'], 'past the dictionary');
  // An end marker before a declared size.
  const e = new LzmaCraft();
  e.lit(1).lit(2).end();
  expectStop(V.drain(Lzma.raw(e.finish(), { props: e.props(1 << 16), outSize: 10 })), ['corrupt'], 'early end marker');
});

test('hostile: an LZMA stream that declares 0 bytes reads nothing; endEmpty() reads its five starting bytes as 7-Zip does, once, with a 4 KiB window whatever its dictionary', () => {
  const big = new Uint8Array([0x5D, 0xFF, 0xFF, 0xFF, 0xFF]);   // a 4 GiB dictionary
  const open = (bytes, props) => {
    const s = Lzma.raw(new Uint8Array(bytes), { props: props || big, outSize: 0 });
    const got = V.drain(s);
    // Read as every caller reads it: nothing out, nothing taken in.
    assert.equal(got.error, null);
    assert.equal(got.bytes.length, 0);
    assert.equal(s.consumed, 0);
    assert.equal(s._core.win, null);
    return s;
  };
  // What 7-Zip writes: five zero bytes; the coder at rest.
  let s = open([0, 0, 0, 0, 0]);
  assert.equal(s.endEmpty(), null);
  assert.equal(s.consumed, 5);
  assert.equal(s._core.win, null, 'a coder at rest decodes nothing');
  assert.equal(s.endEmpty(), null, 'asked again');
  // Bytes after them are the caller's to count.
  s = open([0, 0, 0, 0, 0, 0, 0x41]);
  assert.equal(s.endEmpty(), null);
  assert.equal(s.consumed, 5);
  // An end marker (7-Zip's LZMA:eos): read to its end.
  const m = new LzmaCraft();
  m.end();
  const marker = m.finish();
  s = open(marker, m.props(1 << 16));
  assert.equal(s.endEmpty(), null);
  assert.equal(s.consumed, marker.length);
  assert.equal(s._core.win.length, 4096, 'the window for the marker: 4 KiB, not the dictionary');
  // What 7-Zip 26 calls a data error (`7z t`, the stream in a BCJ2 folder).
  const lit = new LzmaCraft();
  lit.lit(0x41);
  for (const [label, bytes, code] of [
    ['a first byte not zero', [1, 0, 0, 0, 0], 'corrupt'],
    ['an impossible code', [0, 0xFF, 0xFF, 0xFF, 0xFF], 'corrupt'],
    // (Not at rest: the symbol that would end it needs bytes it lacks, or
    // is not an end marker.)
    ['a coder not at rest', [0, 0, 0, 0, 1], 'truncated'],
    ['a coder far from rest', [0, 0xFF, 0xFF, 0xFF, 0xFE], 'corrupt'],
    ['a literal where it must end', Array.from(lit.finish()), 'corrupt'],
    ['four bytes', [0, 0, 0, 0], 'truncated'],
    ['no bytes', [], 'truncated'],
  ]) {
    s = open(bytes);
    const e = s.endEmpty();
    assert.equal(e && e.code, code, label);
    assert.equal(s.endEmpty(), e, label + ': asked again');
    assert.ok(s._core.win === null || s._core.win.length <= 4096, label);
  }
  // A stream that declares bytes, or none, is not read again.
  const c = new LzmaCraft();
  c.lit(1).lit(2);
  const two = c.finish();
  s = Lzma.raw(two, { props: c.props(1 << 16), outSize: 2 });
  assert.equal(V.drain(s).bytes.length, 2);
  const used = s.consumed;
  assert.equal(s.endEmpty(), null);
  assert.equal(s.consumed, used);
  s = Lzma.raw(marker, { props: m.props(1 << 16), outSize: -1 });
  assert.equal(V.drain(s).error, null);
  assert.equal(s.endEmpty(), null);
  assert.equal(s.consumed, marker.length);
  // A .lzma file that declares 0 bytes reads as before: nothing taken in.
  const alone = new Uint8Array(13 + 5);
  alone.set(big, 0);
  const a = Lzma.alone(alone);
  assert.equal(V.drain(a).bytes.length, 0);
  assert.equal(a.consumed, 0);
});

// ── LZMA2 chunks ─────────────────────────────────────────────────────────
function lzmaChunk(control, unpack, packed, propsByte) {
  const u = unpack - 1, p = packed.length - 1;
  const h = [control | ((u >>> 16) & 0x1F), (u >>> 8) & 0xFF, u & 0xFF, (p >>> 8) & 0xFF, p & 0xFF];
  if (propsByte !== undefined) h.push(propsByte);
  return Buffer.concat([Buffer.from(h), Buffer.from(packed)]);
}
const stored = (control, data) => Buffer.concat([Buffer.from([control, ((data.length - 1) >>> 8) & 0xFF, (data.length - 1) & 0xFF]), Buffer.from(data)]);

test('hostile: LZMA2 chunks that skip their resets or lie about their sizes are corrupt', () => {
  const c = new LzmaCraft({ lc: 3, lp: 0, pb: 2 });
  for (const ch of Buffer.from('abcabcabcabc hello lzma2')) c.lit(ch);
  c.match(2, 9);
  const body = c.finish();
  const n = c.output.length;
  const good = Buffer.concat([lzmaChunk(0xE0, n, body, 0x5D), Buffer.from([0])]);
  const ok = V.drain(Lzma.lzma2(good, { dictProp: 16 }));
  assert.equal(ok.error, null);
  assert.equal(ok.bytes.toString('latin1'), Buffer.from(c.output).toString('latin1'));

  const cases = {
    'first chunk without a dictionary reset': Buffer.concat([lzmaChunk(0x80, n, body), Buffer.from([0])]),
    'first chunk resets state without properties': Buffer.concat([lzmaChunk(0xA0, n, body), Buffer.from([0])]),
    'first chunk stored without a reset': Buffer.concat([stored(0x02, Buffer.from('xyz')), Buffer.from([0])]),
    'after a stored dictionary reset, no new properties': Buffer.concat([stored(0x01, Buffer.from('xyz')), lzmaChunk(0xA0, n, body), Buffer.from([0])]),
    'a control byte in 0x03..0x7F': Buffer.concat([Buffer.from([0x05, 0, 0, 0x41]), Buffer.from([0])]),
    'lc + lp over 4': Buffer.concat([lzmaChunk(0xE0, n, body, 9 * 5 + 4 /* lc 4, lp 1 */ + 0), Buffer.from([0])]),
    'packed size one byte longer': Buffer.concat([lzmaChunk(0xE0, n, Buffer.concat([body, Buffer.from([0])]), 0x5D), Buffer.from([0])]),
    'packed size one byte shorter': Buffer.concat([lzmaChunk(0xE0, n, body.subarray(0, body.length - 1), 0x5D), Buffer.from([0])]),
    'unpacked size one byte longer': Buffer.concat([lzmaChunk(0xE0, n + 1, body, 0x5D), Buffer.from([0])]),
  };
  for (const [name, bytes] of Object.entries(cases)) {
    expectStop(V.drain(Lzma.lzma2(bytes, { dictProp: 16 })), ['corrupt', 'truncated'], name);
  }
  // An end marker inside an LZMA2 chunk.
  const m = new LzmaCraft();
  m.lit(1).lit(2).end();
  const mb = m.finish();
  expectStop(V.drain(Lzma.lzma2(Buffer.concat([lzmaChunk(0xE0, 10, mb, 0x5D), Buffer.from([0])]), { dictProp: 16 })), ['corrupt'], 'end marker in LZMA2');
  // A chunk that declares more than an xz block allows.
  expectStop(V.drain(Lzma.lzma2(good, { dictProp: 16, maxOut: 5 })), ['corrupt'], 'more than maxOut');
  // Ends before a declared size.
  expectStop(V.drain(Lzma.lzma2(good, { dictProp: 16, outSize: n + 50 })), ['corrupt'], 'short of outSize');
  expectStop(V.drain(Lzma.lzma2(good, { dictProp: 41 })), ['corrupt'], 'dictionary property 41');
});

// ── BCJ2 ─────────────────────────────────────────────────────────────────
function bcj2Inputs(bits) {
  // BCJ2's bit model: one probability per previous byte for E8, one for E9,
  // one for Jcc; the same 11-bit coder as LZMA.
  const rc = new RangeEncoder();
  const p = new Uint16Array(258).fill(1024);
  for (const [i, b] of bits) rc.bit(p, i, b);
  return rc.finish();
}

test('hostile: BCJ2 with short side streams stops as corrupt; whole ones decode', () => {
  const main = Uint8Array.of(0x90, 0xE8, 0x90, 0xE9, 0x41);
  const rc = bcj2Inputs([[0x90, 1], [256, 1]]);
  const call = Uint8Array.of(0x00, 0x00, 0x10, 0x00);   // absolute 0x1000
  const jump = Uint8Array.of(0x00, 0x00, 0x20, 0x00);
  const ok = V.drain(Filters.bcj2(main, call, jump, rc, { outSize: 13 }));
  assert.equal(ok.error, null);
  // E8 at 1: target 0x1000 - (2 + 4); E9 at 7: 0x2000 - (8 + 4).
  assert.deepEqual([...ok.bytes], [0x90, 0xE8, 0xFA, 0x0F, 0, 0, 0x90, 0xE9, 0xF4, 0x1F, 0, 0, 0x41]);
  const small = V.drain(Filters.bcj2(main, call, jump, rc, { outSize: 13 }), 1);
  assert.deepEqual([...small.bytes], [...ok.bytes]);

  const shortCall = V.drain(Filters.bcj2(main, call.subarray(0, 2), jump, rc, { outSize: 13 }));
  expectStop(shortCall, ['corrupt'], 'call stream short');
  assert.match(shortCall.error.message, /call stream ends early/);
  prefixOf(shortCall, ok.bytes, 'call stream short');
  expectStop(V.drain(Filters.bcj2(main, call, new Uint8Array(0), rc, { outSize: 13 })), ['corrupt'], 'jump stream empty');
  expectStop(V.drain(Filters.bcj2(main, call, jump, rc.subarray(0, 3), { outSize: 13 })), ['corrupt'], 'range coder short');
  expectStop(V.drain(Filters.bcj2(main.subarray(0, 3), call, jump, rc, { outSize: 13 })), ['corrupt'], 'main stream short');

  // The real archive's BCJ2 folder with each side stream's packed bytes cut.
  const v = V.vec('libarchive-7zip-bcj2-lzma1.7z');
  const b = V.bytesOf(v.file);
  const folder = {
    coders: v.coders.map((c) => ({ id: c.id, props: V.hex(c.props), nIn: c.nIn, nOut: c.nOut })),
    bindPairs: v.bindPairs, packed: v.packed, unpackSizes: v.unpackSizes,
  };
  for (let k = 0; k < v.packs.length; k++) {
    const packs = v.packs.map(([o, l], j) => b.subarray(o, o + (j === k ? Math.floor(l / 2) : l)));
    const got = V.drain(SevenZFolder.open(folder, packs));
    expectStop(got, ['truncated', 'corrupt'], `pack ${k} cut`);
  }
  expectStop(V.drain(SevenZFolder.open(folder, [])), ['truncated'], 'no packs');
});

// ── xz ───────────────────────────────────────────────────────────────────
// Recomputes the CRC32 that guards bytes [from, to) and sits at `at`.
function fixCrc(b, from, to, at) {
  const c = Codecs.crc32(b, from, to);
  b[at] = c & 0xFF; b[at + 1] = (c >>> 8) & 0xFF; b[at + 2] = (c >>> 16) & 0xFF; b[at + 3] = (c >>> 24) & 0xFF;
}

test('hostile: xz with lying headers, index, footer, filters and checks stops with a reason', () => {
  const base = V.bytesOf('xz-check-crc32.xz');
  const hdr = base.slice(); hdr[7] ^= 1;
  expectStop(V.drain(Xz.decoder(hdr)), ['corrupt'], 'stream header CRC');
  const flags = base.slice(); flags[6] = 1; fixCrc(flags, 6, 8, 8);
  expectStop(V.drain(Xz.decoder(flags)), ['unsupported'], 'unknown stream flags');

  // Block header: declare sizes that are wrong (header grown by 4 bytes).
  // xz's variable-length integers: 7 bits a byte, low first.
  const vliBytes = (v) => { const out = []; do { let x = v % 128; v = Math.floor(v / 128); if (v) x |= 0x80; out.push(x); } while (v); return out; };
  const bh = base[12];
  const withSizes = (comp, uncomp) => {
    const size = (bh + 1) * 4;
    const h = Buffer.alloc(size + 8);
    const flagsByte = (base[13] & 3) | 0x40 | 0x80;
    const parts = [flagsByte, ...vliBytes(comp), ...vliBytes(uncomp)];
    h[0] = (size + 8) / 4 - 1;
    h[1] = parts[0];
    let q = 2;
    for (const x of parts.slice(1)) h[q++] = x;
    // filter flags copied from the original header
    for (let i = 14; i < 12 + size - 4; i++) h[q++] = base[i];
    fixCrc(h, 0, size + 4, size + 4);
    return new Uint8Array(Buffer.concat([Buffer.from(base.subarray(0, 12)), h, Buffer.from(base.subarray(12 + size))]));
  };
  const real = V.drain(Xz.decoder(base)).bytes.length;
  expectStop(V.drain(Xz.decoder(withSizes(100, real))), ['corrupt'], 'compressed size lies');
  const less = V.drain(Xz.decoder(withSizes(999999, 1000)));
  expectStop(less, ['corrupt'], 'uncompressed size smaller than the data');
  assert.ok(less.bytes.length <= 1000, 'stops at the declared size');

  // Index: a record count of 2^62 (stops at once, not after 2^62 steps).
  const b2 = base.slice();
  const back = (b2[b2.length - 8] | (b2[b2.length - 7] << 8) | (b2[b2.length - 6] << 16) | (b2[b2.length - 5] << 24)) >>> 0;
  const indexAt = b2.length - 12 - (back + 1) * 4;
  const huge = Buffer.concat([Buffer.from(b2.subarray(0, indexAt + 1)), Buffer.from([0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x40])]);
  const t0 = Date.now();
  expectStop(V.drain(Xz.decoder(new Uint8Array(huge))), ['corrupt', 'truncated'], 'index count 2^62');
  assert.ok(Date.now() - t0 < 1000);
  const idx = b2.slice(); idx[indexAt + 2] ^= 0x01;
  expectStop(V.drain(Xz.decoder(idx)), ['corrupt'], 'index record differs');
  const foot = b2.slice(); foot[foot.length - 8] ^= 1; fixCrc(foot, foot.length - 8, foot.length - 2, foot.length - 12);
  expectStop(V.drain(Xz.decoder(foot)), ['corrupt'], 'backward size lies');
  const magic = b2.slice(); magic[magic.length - 1] = 0;
  expectStop(V.drain(Xz.decoder(magic)), ['corrupt'], 'footer magic');

  // A RISC-V filter (0x0B) before LZMA2, and an unknown one.
  for (const id of [0x0B, 0x33]) {
    const size = (bh + 1) * 4;
    const h = Buffer.alloc(12);
    h[0] = 2; h[1] = 0x01; h[2] = id; h[3] = 0; h[4] = 0x21; h[5] = 1; h[6] = base[17];
    fixCrc(h, 0, 8, 8);
    const f = new Uint8Array(Buffer.concat([Buffer.from(base.subarray(0, 12)), h, Buffer.from(base.subarray(12 + size))]));
    expectStop(V.drain(Xz.decoder(f)), ['unsupported'], `filter 0x${id.toString(16)}`);
  }
  // Data after the last stream that is not xz ends the output, counted.
  const trail = new Uint8Array(Buffer.concat([Buffer.from(base), Buffer.from('junk!')]));
  const ts = Xz.decoder(trail);
  assert.equal(V.drain(ts).error, null);
  assert.equal(ts.trailing, 5);
  const pad = new Uint8Array(Buffer.concat([Buffer.from(base), Buffer.alloc(3)]));
  expectStop(V.drain(Xz.decoder(pad)), ['corrupt'], 'padding not a multiple of four');
  expectStop(V.drain(Xz.decoder(new Uint8Array(0))), ['truncated'], 'empty input');
  expectStop(V.drain(Xz.decoder(V.bytesOf('alone-text.lzma'))), ['corrupt'], 'not xz');
});

// ── 7z encoded headers ───────────────────────────────────────────────────
test('hostile: 7z encoded headers with loops, huge counts, lies and encryption are said, not listed', () => {
  const R = new ctx.SevenZRenderer();
  const hdr = V.bytesOf('7z-hdr.lzma1');
  const v = V.vec('7z-hdr.lzma1');
  const lz = { id: '030101', props: v.coders[0].props, nIn: 1, nOut: 1 };
  const parse = (arc) => R._parse(arc);
  const stopOf = (arc) => { const p = parse(arc); assert.equal(p.files.length, 0); return p; };

  // A coder that feeds itself, reached from the folder's output: bind
  // pairs that name one output twice (the only way to a loop).
  const loop = { coders: [lz, lz, lz], bindPairs: [[0, 1], [1, 1]], packed: [2], unpackSizes: [v.size, v.size, v.size] };
  let p = stopOf(V.build7z([hdr], loop));
  assert.match(p.encodedHeaderDecodeError, /loop|twice/);
  assert.equal(p.encodedHeaderStop, 'corrupt');
  // A folder count of a billion in a 60-byte record: a file list is one
  // folder, and the fallback walk does not follow the count either.
  const rec = [0x17, 0x06, 0x00, 0x01, 0x09, ...V.num(hdr.length), 0x00, 0x07, 0x0B, ...V.num(1e9), 0x00, 0x01, 0x23];
  p = stopOf(V.build7z([hdr], null, { record: rec }));
  assert.match(p.encodedHeaderDecodeError, /ends early/);
  assert.equal(p.encodedHeaderStop, 'corrupt');
  // Packed data past the end of the file.
  const lie = [0x17, 0x06, 0x00, 0x01, 0x09, ...V.num(1e6), 0x00, 0x07, 0x0B, 0x01, 0x00, ...V.folderRecord(V.chain([lz], [v.size])), 0x0C, ...V.num(v.size), 0x00, 0x00];
  p = stopOf(V.build7z([hdr], null, { record: lie }));
  assert.equal(p.encodedHeaderStop, 'corrupt');
  assert.match(p.encodedHeaderDecodeError, /packed streams run past the file list/);
  // A declared header of 2^40 bytes: what decodes is listed (the stream
  // ends long before), and the stop is said.
  p = parse(V.build7z([hdr], V.chain([lz], [Math.pow(2, 40)])));
  assert.equal(p.encodedHeaderDecoded, false);
  assert.ok(['truncated', 'corrupt', 'budget'].includes(p.encodedHeaderStop), p.encodedHeaderStop);
  assert.deepEqual(p.files.map((x) => x.path), ['readme.txt', 'bin/tool.exe', 'docs/notes.md']);
  // A CRC that does not match: listed, said as damaged.
  p = parse(V.build7z([hdr], V.chain([lz], [v.size]), { crc: 12345 }));
  assert.match(p.encodedHeaderDecodeError, /CRC/);
  assert.equal(p.encodedHeaderStop, 'corrupt');
  assert.equal(p.files.length, 3);
  // AES: encrypted, named.
  p = stopOf(V.build7z([hdr], V.chain([{ id: '06f10701', props: '' }, lz], [v.size, v.size])));
  assert.equal(p.encodedHeaderStop, 'encrypted');
  assert.equal(p.hasEncryption, true);
  // PPMd: a method Loupe does not have.
  p = stopOf(V.build7z([hdr], V.chain([{ id: '030401', props: '0600100000' }], [v.size])));
  assert.equal(p.encodedHeaderStop, 'unsupported');
  assert.match(p.encodedHeaderMethods, /PPMd/);
  // The stream itself cut short.
  p = stopOf(V.build7z([hdr.subarray(0, 20)], V.chain([lz], [v.size])));
  assert.equal(p.encodedHeaderStop, 'truncated');
  // Each byte of a good record removed in turn: never a throw.
  const goodRec = [0x17, 0x06, 0x00, 0x01, 0x09, ...V.num(hdr.length), 0x00, 0x07, 0x0B, 0x01, 0x00,
    ...V.folderRecord(V.chain([lz], [v.size])), 0x0C, ...V.num(v.size), 0x00, 0x00];
  for (let i = 1; i < goodRec.length; i++) {
    const cut = goodRec.slice(0, i).concat(goodRec.slice(i + 1));
    const q = parse(V.build7z([hdr], null, { record: cut }));
    assert.ok(Array.isArray(q.files));
  }
});

test('hostile: a plain 7z header whose property size is 2^31 ends at once (fuzz regression)', () => {
  // The lenient cursor ORed bytes into a 32-bit int: 0x80000000 came out
  // negative and the property walk went backwards forever.
  const R = new ctx.SevenZRenderer();
  const rec = [0x01, 0x05, 0x01, 0x18, 0xF0, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00];
  const t0 = Date.now();
  const p = R._parse(V.build7z([new Uint8Array(4)], null, { record: rec }));
  assert.ok(Date.now() - t0 < 1000);
  assert.ok(Array.isArray(p.files));
});

test('hostile: an undecodable 7z header makes the archive incomplete, at the right severity', async () => {
  const R = new ctx.SevenZRenderer();
  const hdr = V.bytesOf('7z-hdr.lzma1');
  const v = V.vec('7z-hdr.lzma1');
  const lz = { id: '030101', props: v.coders[0].props };
  const enc = V.build7z([hdr], V.chain([{ id: '06f10701', props: '' }, lz], [v.size, v.size]));
  let f = await R.analyzeForSecurity(enc.buffer, 'a.7z');
  assert.equal(f.incomplete.length, 1);
  assert.equal(f.incomplete[0].severity, 'info');
  assert.match(f.incomplete[0].what, /encrypted/);
  const cut = V.build7z([hdr.subarray(0, 20)], V.chain([lz], [v.size]));
  f = await R.analyzeForSecurity(cut.buffer, 'b.7z');
  assert.equal(f.incomplete[0].severity, 'medium');
  const ok = V.build7z([hdr], V.chain([lz], [v.size]));
  f = await R.analyzeForSecurity(ok.buffer, 'c.7z');
  assert.ok(!f.incomplete || f.incomplete.length === 0);
  assert.equal(f.metadata['Encoded Header'], 'yes (LZMA)');
});

// ── Budgets: a bomb, a deadline, a signal ────────────────────────────────
function bombFolder() {
  const v = V.vec('bomb-1gib.lzma1x2');
  const folder = {
    coders: [{ id: '030101', props: V.hex(v.props), nIn: 1, nOut: 1 }, { id: '030101', props: V.hex(v.props), nIn: 1, nOut: 1 }],
    bindPairs: [[0, 1]], packed: [1], unpackSizes: [v.size, v.stage1Size],
  };
  return { v, folder, packs: [V.bytesOf(v.file)] };
}

test('hostile: 339 bytes that expand to 1 GiB stop at the load\'s decode budget', () => {
  const { v, folder, packs } = bombFolder();
  assert.ok(packs[0].length < 1024);
  const budget = new CodecBudget();
  const s = SevenZFolder.open(folder, packs, { budget });
  const t0 = Date.now();
  let n = 0, c;
  while ((c = s.read(4 << 20)) !== null) n += c.length;
  const ms = Date.now() - t0;
  expectStop({ error: s.error }, ['budget'], 'bomb');
  assert.ok(budget.used <= budget.limit, 'never past the budget');
  assert.equal(n + v.stage1Size, budget.used, 'both stages are charged');
  assert.ok(n < v.size, 'stopped before the end');
  assert.ok(ms < 20000, `took ${ms} ms`);
  // A caller's cap ends it sooner, and says so.
  const r = Codecs.readAll(SevenZFolder.open(folder, packs, { budget: new CodecBudget() }), 1 << 20);
  assert.equal(r.bytes.length, 1 << 20);
  assert.equal(r.error.code, 'budget');
  // An intermediate stage over what a folder may hold is refused before
  // anything is decoded.
  const held = new CodecBudget();
  expectStop(V.drain(SevenZFolder.open(folder, packs, { budget: held, holdCap: 1000 })), ['budget'], 'hold cap');
  assert.equal(held.used, 0, 'nothing decoded');
});

test('hostile: a deadline or a cancelled signal stops the stream as "time"', () => {
  const { folder, packs } = bombFolder();
  const late = V.drain(SevenZFolder.open(folder, packs, { deadline: Date.now() - 1 }), 1 << 20, 64 << 20);
  expectStop(late, ['time'], 'deadline');
  assert.ok(late.bytes.length <= (1 << 20) + 256 * 1024 + (1 << 20), 'stops at the next check');
  const ac = new AbortController();
  ac.abort();
  const cancelled = V.drain(Lzma.alone(V.bytesOf('alone-text.lzma'), { signal: ac.signal }), 1000);
  // 24 KiB is under the first check (256 KiB): the stream ends normally.
  assert.equal(cancelled.error, null);
  const big = V.drain(SevenZFolder.open(folder, packs, { signal: ac.signal }), 1 << 20, 64 << 20);
  expectStop(big, ['time'], 'signal');
});
