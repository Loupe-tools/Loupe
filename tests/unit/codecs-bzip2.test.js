'use strict';
// codecs-bzip2.test.js — src/codecs/bzip2.js decodes what libbzip2 and
// NSIS encode, in any read size, and the 7z folder reader uses it.
//
// The vectors in tests/fixtures/codecs/ come from Python's bz2, the bzip2
// command and makensis (scripts/misc/generate_codec_vectors.py). Streams
// no encoder writes come from tests/helpers/bzip2-craft.js (whose valid
// output Python's bz2 decodes to its input). Hostile cases are in
// codecs-bzip2-hostile.test.js.

const test = require('node:test');
const assert = require('node:assert/strict');
const V = require('../helpers/codec-vectors.js');
const C = require('../helpers/bzip2-craft.js');

const ctx = V.loadCodecs(['src/archive-budget.js', 'src/inner-files.js', 'src/archive-analysis.js', 'src/renderers/seven7-renderer.js', 'src/renderers/sevenz-members.js']);
const { Codecs, CodecBudget, Bzip2, SevenZFolder } = ctx;

const SLICES = [1 << 20, [1, 7, 300, 65536], [4096, 3]];

function same(v, got, label) {
  assert.equal(got.error, null, `${label}: stopped (${got.error && got.error.code}: ${got.error && got.error.message})`);
  assert.equal(got.bytes.length, v.size, `${label}: size`);
  assert.equal(V.sha(got.bytes), v.sha256, `${label}: bytes differ from libbzip2's`);
}

test('bzip2: .bz2 files decode to what libbzip2 gives, in any read size', () => {
  const rows = V.vectors.filter((x) => x.kind === 'bz2');
  assert.ok(rows.length >= 8);
  for (const v of rows) {
    const b = V.bytesOf(v.file);
    for (const slice of SLICES) {
      const s = Bzip2.decoder(b);
      same(v, V.drain(s, slice), `${v.file} ${JSON.stringify(slice)}`);
      assert.equal(s.trailing, v.trailing || 0, `${v.file}: trailing bytes`);
    }
  }
  const two = Bzip2.decoder(V.bytesOf('bz2-concat.bz2'));
  V.drain(two);
  assert.equal(two.streams, 2);
  const four = Bzip2.decoder(V.bytesOf('bz2-level1-blocks.bz2'));
  V.drain(four);
  assert.ok(four.blocks >= 4, `${four.blocks} blocks`);
  assert.equal(four.level, 1);
  const tr = Bzip2.decoder(V.bytesOf('bz2-trailing.bz2'));
  V.drain(tr);
  assert.equal(tr.consumed, V.bytesOf('bz2-trailing.bz2').length - 10, 'consumed ends where the stream does');
});

test('bzip2: NSIS\'s framing (makensis, solid): the header and both files come out', () => {
  const v = V.vec('nsis-solid.bzip2');
  assert.ok(v, 'the NSIS vectors are in vectors.json');
  const b = V.bytesOf(v.file);
  for (const slice of SLICES) {
    const s = Bzip2.nsis(b);
    const got = V.drain(s, slice);
    assert.equal(got.error, null, got.error && got.error.message);
    // The solid stream: [u32 size][bytes] for the header, then each file.
    const parts = [];
    for (let q = 0; q + 4 <= got.bytes.length;) {
      const n = got.bytes.readUInt32LE(q);
      parts.push(got.bytes.subarray(q + 4, q + 4 + n));
      q += 4 + n;
    }
    assert.equal(parts.length, 3);
    assert.equal(parts[0].length, v.headerSize);
    assert.deepEqual(parts.slice(1).map((p) => ({ size: p.length, sha256: V.sha(p) })), v.files);
    assert.ok(s.consumed <= b.length && s.consumed >= b.length - 8, `the stream ends near the data's end (${s.consumed} of ${b.length})`);
  }
});

test('bzip2: NSIS\'s framing (makensis, one stream per item): each ends where its size says', () => {
  const v = V.vec('nsis-blocks.bzip2');
  const b = V.bytesOf(v.file);
  const items = [];
  for (let p = 0; p + 4 <= b.length && items.length < 3;) {
    const w = (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0;
    const n = w & 0x7FFFFFFF;
    p += 4;
    if (w & 0x80000000) {
      const s = Bzip2.nsis(b.subarray(p, p + n));
      const got = V.drain(s, [1, 999]);
      assert.equal(got.error, null);
      assert.equal(s.consumed, n, 'the stream ends at the item\'s size');
      items.push(got.bytes);
    } else items.push(Buffer.from(b.subarray(p, p + n)));
    p += n;
  }
  assert.equal(items[0].length, v.headerSize);
  assert.deepEqual(items.slice(1).map((p) => ({ size: p.length, sha256: V.sha(p) })), v.files);
});

test('bzip2: streams the crafter writes (every table count, runs, levels) decode to their input', () => {
  const datas = [C.sample('text', 5000, 1), C.sample('runs', 20000, 2), C.sample('noise', 3000, 3), Uint8Array.of(7)];
  for (const [i, data] of datas.entries()) {
    for (const nGroups of [2, 3, 6]) {
      const nsel = Math.ceil((data.length + 2) / 50) + 2;
      const selectors = Array.from({ length: nsel }, (_, k) => (k * 7 + i) % nGroups);
      for (const framing of ['bzip2', 'nsis', 'blocks']) {
        const b = C.stream({ framing, blocks: [{ data, nGroups, selectors }] });
        const s = framing === 'bzip2' ? Bzip2.decoder(b) : Bzip2.blocks(b, { framing: framing === 'nsis' ? 'nsis' : 'bzip2' });
        const got = V.drain(s, [1, 7, 4096]);
        assert.equal(got.error, null, `${i} ${nGroups} ${framing}: ${got.error && got.error.message}`);
        assert.ok(Buffer.from(data).equals(got.bytes), `${i} ${nGroups} ${framing}`);
      }
    }
  }
  // Run lengths no encoder writes (counts above 251), a run of a full count
  // then four more, and the blocks of a level-1 stream.
  for (const pre of [[65, 65, 65, 65, 255], [65, 65, 65, 65, 255, 65, 65, 65, 65, 0, 66], [1, 2, 3, 3, 3, 3, 0, 3]]) {
    const got = V.drain(Bzip2.decoder(C.stream({ blocks: [{ pre }] })), [1, 3]);
    assert.equal(got.error, null);
    assert.ok(Buffer.from(C.decodePre(Uint8Array.from(pre))).equals(got.bytes));
  }
  const multi = [C.sample('text', 2000, 5), C.sample('noise', 700, 6), C.sample('runs', 3000, 7)];
  const got = V.drain(Bzip2.decoder(C.stream({ level: 1, blocks: multi.map((data) => ({ data })) })), [5, 65536]);
  assert.equal(got.error, null);
  assert.ok(Buffer.concat(multi.map((x) => Buffer.from(x))).equals(got.bytes));
});

test('bzip2: an oversubscribed table decodes what its codes reach, as libbzip2 does', () => {
  // EOB has the one 1-bit code; RUNA and RUNB 2-bit codes; the third
  // 2-bit code runs past two bits and is never reached. A block of runs
  // only needs the codes that exist: libbzip2 decodes it, so does Loupe.
  const b = C.stream({ blocks: [{ last: [65, 65, 65], origPtr: 0, used: [65, 66], lens: [[2, 2, 2, 1], [2, 2, 2, 1]] }] });
  const got = V.drain(Bzip2.decoder(b));
  assert.equal(got.error, null);
  assert.equal(got.bytes.toString(), 'AAA');
});

test('bzip2: the 7z folder reader takes BZip2 coders (a file list, with and without BCJ)', () => {
  const inner = V.bytesOf('7z-inner-header.bin');
  const rows = V.vectors.filter((x) => x.kind === '7z-header' && x.coders.some((c) => c.id === '040202'));
  assert.equal(rows.length, 2);
  for (const v of rows) {
    const f = V.chain(v.coders, v.coders.map(() => v.size));
    const folder = Object.assign({}, f, { coders: f.coders.map((c) => Object.assign({}, c, { props: V.hex(c.props) })) });
    same(v, V.drain(SevenZFolder.open(folder, [V.bytesOf(v.file)])), v.file);
    const arc = V.build7z([V.bytesOf(v.file)], f, { crc: V.crc32(inner) });
    const parsed = new ctx.SevenZRenderer()._parse(arc);
    assert.equal(parsed.encodedHeaderDecodeError, undefined, `${v.file}: ${parsed.encodedHeaderDecodeError}`);
    assert.equal(parsed.encodedHeaderMethods, v.coders.map((c) => SevenZFolder.methodName(c.id)).join(' + '));
    assert.deepEqual(parsed.files.map((x) => x.path), ['readme.txt', 'bin/tool.exe', 'docs/notes.md']);
  }
  assert.equal(SevenZFolder.methodName('040202'), 'BZip2');
  // A BZip2 coder fed by another coder holds that coder's output, counted.
  const v = V.vec('7z-hdr.bzip2');
  const folder = { coders: [{ id: '040202', props: new Uint8Array(0), nIn: 1, nOut: 1 }, { id: '00', props: new Uint8Array(0), nIn: 1, nOut: 1 }],
    bindPairs: [[0, 1]], packed: [1], unpackSizes: [v.size, V.bytesOf(v.file).length] };
  const info = {};
  assert.equal(SevenZFolder.check(folder, {}, info), null);
  assert.equal(info.held, V.bytesOf(v.file).length);
  assert.equal(info.windows, 0, 'bzip2 keeps no window');
  same(v, V.drain(SevenZFolder.open(folder, [V.bytesOf(v.file)])), 'BZip2 behind Copy');
  const tight = SevenZFolder.check(folder, { holdCap: 10 });
  assert.equal(tight && tight.code, 'budget');
});

test('bzip2: output is charged to the budget as it is produced; readAll stops at its cap', () => {
  const v = V.vec('bz2-level1-blocks.bz2');
  const budget = new CodecBudget();
  assert.equal(V.drain(Bzip2.decoder(V.bytesOf(v.file), { budget })).error, null);
  assert.equal(budget.used, v.size);
  const small = new CodecBudget(1000);
  const r = Codecs.readAll(Bzip2.decoder(V.bytesOf(v.file), { budget: small }), Infinity);
  assert.equal(r.bytes.length, 1000);
  assert.equal(r.error.code, 'budget');
  const cap = Codecs.readAll(Bzip2.decoder(V.bytesOf(v.file)), 4096);
  assert.equal(cap.bytes.length, 4096);
  assert.equal(cap.over, true);
  const all = Codecs.readAll(Bzip2.decoder(V.bytesOf(v.file)), v.size);
  assert.equal(all.error, null);
});

test('bzip2: isBzip2 and the CRC', () => {
  assert.equal(Bzip2.isBzip2(V.bytesOf('bz2-level9-text.bz2')), true);
  assert.equal(Bzip2.isBzip2(V.bytesOf('bz2-empty.bz2')), true);
  assert.equal(Bzip2.isBzip2(V.bytesOf('xz-concat.xz')), false);
  assert.equal(Bzip2.isBzip2(Uint8Array.from(Buffer.from('BZh0' + '1AY&SY'))), false);
  assert.equal(Bzip2.isBzip2(Uint8Array.from(Buffer.from('BZh9'))), false);
  const data = C.sample('text', 999, 9);
  assert.equal(Bzip2.crc(data), C.crc(data));
  assert.equal(Bzip2.crc(new Uint8Array(0)), 0);
});
