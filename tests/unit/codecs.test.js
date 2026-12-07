'use strict';
// codecs.test.js — the codecs in src/codecs/ decode what liblzma encodes.
//
// The vectors in tests/fixtures/codecs/ were made with Python's lzma and
// the xz command (scripts/misc/generate_codec_vectors.py); each decodes to
// the size and SHA-256 in vectors.json. LZMA in the lc / lp / pb space,
// with and without a declared size, LZMA2 with LZMA and stored chunks, xz
// with every check, every BCJ filter, Delta, a start offset, several
// blocks and two streams, 7z encoded headers through the 7z renderer, and
// BCJ2 from libarchive's test archive (checked by the archive's CRC).

const test = require('node:test');
const assert = require('node:assert/strict');
const V = require('../helpers/codec-vectors.js');

const ctx = V.loadCodecs(['src/archive-budget.js', 'src/inner-files.js', 'src/archive-analysis.js', 'src/renderers/seven7-renderer.js', 'src/renderers/sevenz-members.js']);
const { Codecs, CodecBudget, Lzma, Xz, SevenZFolder } = ctx;

function same(v, got, label) {
  assert.equal(got.error, null, `${label}: stopped (${got.error && got.error.code}: ${got.error && got.error.message})`);
  assert.equal(got.bytes.length, v.size, `${label}: size`);
  assert.equal(V.sha(got.bytes), v.sha256, `${label}: bytes differ from liblzma's`);
}

test('codecs: .lzma files decode to what liblzma wrote, in any slice size', () => {
  for (const v of V.vectors.filter((x) => x.kind === 'alone')) {
    const b = V.bytesOf(v.file);
    same(v, V.drain(Lzma.alone(b)), v.file);
    same(v, V.drain(Lzma.alone(b), [1, 7, 300, 65536]), v.file + ' (small reads)');
  }
});

test('codecs: raw LZMA across lc / lp / pb, with a declared size and with the end marker', () => {
  const rows = V.vectors.filter((x) => x.kind === 'lzma1');
  assert.ok(rows.length >= 5);
  for (const v of rows) {
    const b = V.bytesOf(v.file);
    same(v, V.drain(Lzma.raw(b, { props: V.hex(v.props), outSize: v.size })), v.file + ' (size)');
    same(v, V.drain(Lzma.raw(b, { props: V.hex(v.props), outSize: -1 }), [4096, 3]), v.file + ' (marker)');
    // The same properties as numbers.
    const p = Lzma.parseProps(V.hex(v.props));
    same(v, V.drain(Lzma.raw(b, { props: p, outSize: v.size })), v.file + ' (props object)');
  }
});

test('codecs: LZMA2 with LZMA chunks, stored chunks and the 2 MiB chunk limit', () => {
  const v = V.vec('raw-multichunk.lzma2');
  const b = V.bytesOf(v.file);
  const s = Lzma.lzma2(b, { dictSize: v.dictSize });
  same(v, V.drain(s), v.file);
  assert.equal(s.consumed, b.length, 'consumed is the whole stream, end byte included');
  same(v, V.drain(Lzma.lzma2(b, { dictSize: v.dictSize, outSize: v.size }), [65536, 1, 999]), v.file + ' (declared size)');
});

test('codecs: xz with every check, the BCJ filters, Delta, blocks and concatenated streams', () => {
  const rows = V.vectors.filter((x) => x.kind === 'xz');
  assert.ok(rows.length >= 14);
  for (const v of rows) {
    const s = Xz.decoder(V.bytesOf(v.file));
    same(v, V.drain(s, [65536, 5, 1 << 20]), v.file);
    assert.equal(s.trailing, 0);
  }
  const checks = { 'xz-check-none.xz': 'None', 'xz-check-crc32.xz': 'CRC32', 'xz-check-crc64.xz': 'CRC64', 'xz-check-sha256.xz': 'SHA-256' };
  for (const [f, name] of Object.entries(checks)) {
    const s = Xz.decoder(V.bytesOf(f));
    V.drain(s);
    assert.equal(s.checkName, name, f);
  }
  const blocks = Xz.decoder(V.bytesOf('xz-blocks.xz'));
  V.drain(blocks);
  assert.ok(blocks.blocks > 3, `several blocks (${blocks.blocks})`);
  const two = Xz.decoder(V.bytesOf('xz-concat.xz'));
  V.drain(two);
  assert.equal(two.streams, 2);
  assert.equal(Xz.isXz(V.bytesOf('xz-concat.xz')), true);
  assert.equal(Xz.isXz(V.bytesOf('alone-text.lzma')), false);
});

test('codecs: a check computed on the data is the one in the file (CRC64, SHA-256)', () => {
  // Flip one decoded byte's worth of meaning: change the stored check.
  for (const f of ['xz-check-crc32.xz', 'xz-check-crc64.xz', 'xz-check-sha256.xz']) {
    const b = V.bytesOf(f);
    // The check sits just before the index; find it from the footer's backward size.
    const back = (b[b.length - 8] | (b[b.length - 7] << 8) | (b[b.length - 6] << 16) | (b[b.length - 5] << 24)) >>> 0;
    const indexAt = b.length - 12 - (back + 1) * 4;
    const bad = b.slice();
    bad[indexAt - 1] ^= 0x01;
    const got = V.drain(Xz.decoder(bad));
    assert.equal(got.error && got.error.code, 'corrupt', f);
    assert.match(got.error.message, /does not match/);
  }
});

test('codecs: 7z folders — header chains as 7-Zip writes them, and BCJ2', () => {
  for (const v of V.vectors.filter((x) => x.kind === '7z-header')) {
    const f = V.chain(v.coders, v.coders.map(() => v.size));
    const folder = Object.assign({}, f, { coders: f.coders.map((c) => Object.assign({}, c, { props: V.hex(c.props) })) });
    same(v, V.drain(SevenZFolder.open(folder, [V.bytesOf(v.file)])), v.file);
  }
  const v = V.vec('libarchive-7zip-bcj2-lzma1.7z');
  const b = V.bytesOf(v.file);
  const folder = {
    coders: v.coders.map((c) => ({ id: c.id, props: V.hex(c.props), nIn: c.nIn, nOut: c.nOut })),
    bindPairs: v.bindPairs, packed: v.packed, unpackSizes: v.unpackSizes,
  };
  for (const slice of [1 << 20, [3, 4096, 1]]) {
    const got = V.drain(SevenZFolder.open(folder, v.packs.map(([o, l]) => b.subarray(o, o + l))), slice);
    assert.equal(got.error, null);
    let off = 0;
    for (const [size, crc] of v.subs) {
      assert.equal(Codecs.crc32(got.bytes, off, off + size), crc, 'BCJ2 output matches the archive\'s CRC');
      off += size;
    }
    assert.equal(off, got.bytes.length);
  }
  assert.equal(SevenZFolder.methodName('0303011b'), 'BCJ2');
  assert.equal(SevenZFolder.methodName(Uint8Array.of(6, 0xF1, 7, 1)), 'AES');
});

test('codecs: the 7z renderer lists a compressed header (LZMA, LZMA2, BCJ + LZMA2, Delta + LZMA)', () => {
  const inner = V.bytesOf('7z-inner-header.bin');
  for (const v of V.vectors.filter((x) => x.kind === '7z-header')) {
    const f = V.chain(v.coders, v.coders.map(() => v.size));
    const arc = V.build7z([V.bytesOf(v.file)], f, { crc: V.crc32(inner) });
    const parsed = new ctx.SevenZRenderer()._parse(arc);
    assert.equal(parsed.encodedHeaderDecodeError, undefined, `${v.file}: ${parsed.encodedHeaderDecodeError}`);
    assert.equal(parsed.encodedHeaderDecoded, true);
    assert.deepEqual(parsed.files.map((x) => x.path), ['readme.txt', 'bin/tool.exe', 'docs/notes.md']);
    assert.equal(V.sha(parsed._headerBytes), V.sha(inner));
  }
});

test('codecs: output is charged to the budget, and only by the stage that decompresses', () => {
  const v = V.vec('xz-x86.xz');
  const budget = new CodecBudget();
  const got = V.drain(Xz.decoder(V.bytesOf(v.file), { budget }));
  assert.equal(got.error, null);
  assert.equal(budget.used, v.size, 'the BCJ filter does not charge again');
  const small = new CodecBudget(1000);
  const r = Codecs.readAll(Lzma.alone(V.bytesOf('alone-text.lzma'), { budget: small }), Infinity);
  assert.equal(r.bytes.length, 1000);
  assert.equal(r.error.code, 'budget');
  assert.match(r.error.message, /decode budget/);
  assert.equal(small.exhausted, true);
  small.reset();
  assert.equal(small.remaining, 1000);
});

test('codecs: readAll stops at the caller\'s cap and says so', () => {
  const v = V.vec('alone-text.lzma');
  const r = Codecs.readAll(Lzma.alone(V.bytesOf(v.file)), 4096);
  assert.equal(r.bytes.length, 4096);
  assert.equal(r.error.code, 'budget');
  const all = Codecs.readAll(Lzma.alone(V.bytesOf(v.file)), v.size);
  assert.equal(all.error, null, 'a cap equal to the output is not exceeded');
  assert.equal(V.sha(all.bytes), v.sha256);
});

test('codecs: the window is the smallest of dictionary, output and cap', () => {
  const v = V.vec('raw-lc3lp0pb2.lzma1');
  const s = Lzma.raw(V.bytesOf(v.file), { props: V.hex(v.props), outSize: v.size });
  V.drain(s);
  assert.equal(s._core.winSize, Math.max(4096, v.size));
  assert.equal(Codecs.windowFor(0xFFFFFFFF, -1), ctx.PARSER_LIMITS.DECODE_MAX_WINDOW);
  assert.equal(Codecs.windowFor(0xFFFFFFFF, 5000), 5000);
  assert.equal(Codecs.windowFor(100, -1), 4096);
  assert.equal(ctx.PARSER_LIMITS.DECODE_MAX_WINDOW, 128 * 1024 * 1024);
  assert.equal(ctx.PARSER_LIMITS.DECODE_LOAD_BYTES, 1024 * 1024 * 1024);
});
