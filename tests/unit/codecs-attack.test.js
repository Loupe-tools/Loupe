'use strict';
// codecs-attack.test.js — what an independent review of the codecs found
// around them: the 7z file list (encoded header) and the xz container. Each
// case is built here (tests/helpers/codec-attack.js) and pins one finding:
//
//   a record of a million folders; one archive spending the file-list
//   budget its siblings need; coders checked before anything decodes,
//   with what a folder holds at once bounded; count-sized arrays and
//   quadratic records in the lenient header reader; one parse per file;
//   the clock across many short xz blocks and LZMA2 chunks; a damaged or
//   short list listed as far as it reads and said; a body that is junk;
//   an xz stream cut inside the next magic; read(max) below 1.
//
// Time and memory are measured in plain Node by codecs-cost.test.js (the
// vm sandbox here distorts both); this file pins behaviour, including
// "nothing was decoded" (a budget's `used`) where that is the proof.

const test = require('node:test');
const assert = require('node:assert/strict');
const V = require('../helpers/codec-vectors.js');
const A = require('../helpers/codec-attack.js');

const ctx = V.loadCodecs(['src/archive-budget.js', 'src/inner-files.js', 'src/archive-analysis.js', 'src/renderers/seven7-renderer.js', 'src/renderers/sevenz-members.js']);
const { Codecs, CodecBudget, Lzma, Xz, SevenZFolder, PARSER_LIMITS } = ctx;
const CAP = PARSER_LIMITS.SEVENZ_HEADER_BYTES;
const MiB = 1024 * 1024;

/** Runs fn with `window.app` holding a load budget (as the page and the
 *  contents scan do), and returns what fn returns. */
function withLoad(load, fn) {
  ctx.window.app = { _decodeBudget: load, _archiveBudget: null };
  try { return fn(); } finally { delete ctx.window.app; }
}
const parse = (bytes) => new ctx.SevenZRenderer()._parse(bytes);
const analyse = (bytes) => new ctx.SevenZRenderer().analyzeForSecurity(bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength), 'a.7z');
const LIST = A.filesHeader(['a.txt', 'evil.exe']);

// A chain of K LZMA coders over one packed stream, each stage declaring
// `stage` bytes and the last `final` (the shape of a decompression bomb).
function chain(k, stage, final, pack) {
  const props = A.hexOf(Uint8Array.of(0x5D, 0, 0, 0, 4));
  const coders = Array.from({ length: k }, () => ({ id: '030101', props, nIn: 1, nOut: 1 }));
  const folder = { coders, bindPairs: Array.from({ length: k - 1 }, (_, i) => [i, i + 1]), packed: [k - 1],
    unpackSizes: [final].concat(Array(k - 1).fill(stage)) };
  const p = pack || Uint8Array.of(0, 1, 2, 3, 4, 5);
  return A.archive([p], A.record([p], folder));
}

// ── 1. A record of a million folders ─────────────────────────────────────
test('attack: an encoded-header record of a million folders is refused at its count', () => {
  // A million Copy folders over a million empty packed streams: read as
  // 7-Zip reads them (two bytes of state a folder), refused as it refuses
  // them (a file list is one folder).
  const nf = 1000000;
  const rec = A.cat([Uint8Array.of(0x17, 0x06, 0x00, ...A.num(nf), 0x09), new Uint8Array(nf), Uint8Array.of(0x00, 0x07, 0x0B, ...A.num(nf), 0x00),
    new Uint8Array(nf * 3).map((_, i) => [0x01, 0x01, 0x00][i % 3]), Uint8Array.of(0x0C), new Uint8Array(nf).fill(1), Uint8Array.of(0, 0)]);
  const p = parse(A.archive([], rec));
  assert.equal(p.encodedHeaderStop, 'corrupt');
  assert.match(p.encodedHeaderDecodeError, /1000000 folders/);
  // The same count with one packed stream: the second folder has none.
  const one = A.cat([Uint8Array.of(0x17, 0x06, 0x00, 0x01, 0x09, 0x01, 0x00, 0x07, 0x0B, ...A.num(nf), 0x00),
    new Uint8Array(nf * 3).map((_, i) => [0x01, 0x01, 0x00][i % 3]), Uint8Array.of(0x0C), new Uint8Array(nf).fill(1), Uint8Array.of(0, 0)]);
  assert.match(parse(A.archive([Uint8Array.of(1)], one)).encodedHeaderDecodeError, /more packed streams than it has/);
  // A million pack streams before one good folder: sizes read through, the
  // list decodes.
  const z = A.lzma([LIST]);
  const folder = { coders: [{ id: '030101', props: A.hexOf(z.props), nIn: 1, nOut: 1 }], bindPairs: [], packed: [0], unpackSizes: [z.size] };
  const n = 1000000;
  const head = Uint8Array.of(0x17, 0x06, 0x00, ...A.num(n), 0x09, ...A.num(z.bytes.length));
  const r2 = A.cat([head, new Uint8Array(n - 1), Uint8Array.of(0x00, 0x07, 0x0B, 0x01, 0x00, ...V.folderRecord(folder), 0x0C, ...A.num(z.size), 0x00, 0x00)]);
  const q = parse(A.archive([z.bytes], r2));
  assert.equal(q.encodedHeaderDecoded, true, q.encodedHeaderDecodeError);
  assert.deepEqual(q.files.map((f) => f.path), ['a.txt', 'evil.exe']);
});

// ── 2. One archive must not spend its siblings' budget ───────────────────
test('attack: a file list has a decode cap of its own; a bomb beside a list leaves it readable', () => {
  const load = new CodecBudget();
  withLoad(load, () => {
    const bomb = parse(chain(20, 64 * MiB, MiB));
    assert.equal(bomb.encodedHeaderStop, 'unsupported');
    assert.match(bomb.encodedHeaderDecodeError, /20 coders/);
    assert.equal(load.used, 0, 'refused before decoding');
    const list = parse(A.encoded([LIST]).bytes);
    assert.equal(list.encodedHeaderDecoded, true);
    assert.deepEqual(list.files.map((f) => f.path), ['a.txt', 'evil.exe']);
  });
  // Two stages of 10 MiB each: 20 MiB decoded counting the stage, over the
  // cap. The decode stops at the cap, charged to the load as well.
  const inner = A.lzma([LIST, { dist: 0, len: 10 * MiB - LIST.length }]);
  const stage = A.lzma([inner.bytes, { dist: 0, len: 10 * MiB - inner.bytes.length }]);
  const props = (z) => A.hexOf(z.props);
  const folder = { coders: [{ id: '030101', props: props(inner) }, { id: '030101', props: props(stage) }].map((c) => Object.assign(c, { nIn: 1, nOut: 1 })),
    bindPairs: [[0, 1]], packed: [1], unpackSizes: [10 * MiB, 10 * MiB] };
  const two = A.archive([stage.bytes], A.record([stage.bytes], folder));
  const load2 = new CodecBudget();
  const p = withLoad(load2, () => parse(two));
  assert.equal(p.encodedHeaderStop, 'budget');
  assert.match(p.encodedHeaderDecodeError, /file list is over the 16 MiB/);
  assert.ok(load2.used <= CAP, `charged ${load2.used}`);
  assert.deepEqual(p.files.map((f) => f.path), ['a.txt', 'evil.exe'], 'the part decoded is listed');
});

test('attack: a list not read because other files spent the load\'s budget says whose, at medium', async () => {
  const load = new CodecBudget();
  load.charge(load.limit - 1000);
  const arc = A.encoded([LIST, { dist: 0, len: 5000 }]).bytes;
  const p = withLoad(load, () => parse(arc));
  assert.equal(p.encodedHeaderStop, 'budget');
  assert.match(p.encodedHeaderDecodeError, /for the opened file and everything in it is spent: other files in it used/);
  const load2 = new CodecBudget();
  load2.charge(load2.limit);
  const f = await withLoad(load2, () => analyse(arc));
  const row = f.incomplete.find((x) => /file list/.test(x.what));
  assert.equal(row.severity, 'medium');
  assert.match(row.why, /other files in it used/);
});

// ── 3. Coders checked first; what a folder holds bounded ─────────────────
test('attack: an unknown coder with 31 LZMA-fed-by-LZMA inputs is refused before anything decodes', () => {
  const k = 31;
  const lz = { id: '030101', props: V.hex('5d00000001'), nIn: 1, nOut: 1 };
  const folder = {
    coders: [{ id: 'ff', props: '', nIn: k, nOut: 1 }].concat(Array(2 * k).fill(lz)),
    bindPairs: [], packed: [], unpackSizes: [1000].concat(Array(2 * k).fill(64 * MiB)),
  };
  for (let j = 1; j <= k; j++) folder.bindPairs.push([j - 1, j]);
  for (let j = 1; j <= k; j++) folder.bindPairs.push([k + j - 1, k + j]);
  for (let j = 0; j < k; j++) folder.packed.push(2 * k + j);
  const budget = new CodecBudget();
  const s = SevenZFolder.open(folder, Array(k).fill(Uint8Array.of(0, 0, 0, 0, 0, 0)), { budget });
  assert.equal(s.read(1), null);
  assert.equal(s.error.code, 'unsupported');
  assert.equal(s.error.method, 'method ff');
  assert.equal(budget.used, 0);
  // The same inputs under a coder Loupe has (BCJ2: four of them): what the
  // LZMA coders would hold, 4 × 64 MiB, is over the folder's hold cap.
  const bcj = {
    coders: [{ id: '0303011b', props: '', nIn: 4, nOut: 1 }].concat(Array(8).fill(lz)),
    bindPairs: [[0, 1], [1, 2], [2, 3], [3, 4], [4, 5], [5, 6], [6, 7], [7, 8]], packed: [8, 9, 10, 11],
    unpackSizes: [1000].concat(Array(8).fill(64 * MiB)),
  };
  const b2 = new CodecBudget();
  const s2 = SevenZFolder.open(bcj, Array(4).fill(Uint8Array.of(0, 0, 0, 0, 0, 0)), { budget: b2 });
  assert.equal(s2.read(1), null);
  assert.equal(s2.error.code, 'budget');
  assert.match(s2.error.message, /hold 256 MiB/);
  assert.equal(b2.used, 0);
  // Windows: three LZMA inputs of a BCJ2 each declaring 128 MiB of output
  // and dictionary keep 384 MiB, over twice the window cap.
  const big = { id: '030101', props: V.hex('5d00000008'), nIn: 1, nOut: 1 };
  const win = {
    coders: [{ id: '0303011b', props: '', nIn: 4, nOut: 1 }, big, big, big],
    bindPairs: [[0, 1], [1, 2], [2, 3]], packed: [3, 4, 5, 6],
    unpackSizes: [1000, 128 * MiB, 128 * MiB, 128 * MiB],
  };
  const s3 = SevenZFolder.open(win, Array(4).fill(Uint8Array.of(0, 0, 0, 0, 0, 0)), {});
  assert.equal(s3.read(1), null);
  assert.equal(s3.error.code, 'window');
  // A coder whose output feeds two inputs.
  const twice = { coders: [{ id: '0303011b', props: '', nIn: 4, nOut: 1 }, lz], bindPairs: [[0, 1], [1, 1]], packed: [2, 3, 4], unpackSizes: [10, 10] };
  const bad = SevenZFolder.check(twice, {});
  assert.ok(bad && bad.code === 'corrupt', JSON.stringify(bad));
});

// ── 4 and 5. The lenient reader: counts, records ────────────────────────
test('attack: the plain header reader allocates by bytes, not by the counts it reads', () => {
  // A folder count of 2^40: over what 7-Zip reads as a count.
  const body = A.cat([Uint8Array.of(0x01, 0x04, 0x07, 0x0B, ...A.num(Math.pow(2, 40)), 0x01, 0x00, 0x00, 0x08, 0x0D), new Uint8Array(MiB)]);
  const p = parse(A.plain(body));
  assert.equal(p.files.length, 0);
  assert.equal(p.headerDamageKind, 'refused');
  assert.match(p.headerDamage, /larger than 7-Zip reads/);
  // 2^31 - 1 folders in a megabyte: refused at the count, before anything
  // is sized by it.
  const big = A.cat([Uint8Array.of(0x01, 0x04, 0x07, 0x0B, ...A.num(0x7FFFFFFF), 0x00), new Uint8Array(MiB)]);
  assert.match(parse(A.plain(big)).headerDamage, /ends early/);
  // A million empty padding records before two files' records: read once
  // each, and the files listed.
  const two = A.filesHeader(['x', 'y']);
  const recs = A.cat([two.subarray(0, 3), new Uint8Array(2 * 1000000).map((_, i) => (i % 2 ? 0 : 0x19)), two.subarray(3)]);
  const q = parse(A.plain(recs));
  assert.equal(q.files.length, 2);
  assert.equal(q.headerDamage, undefined);
  // A file count of 2^31 - 1 with two names: the names stop, the two are
  // listed, no more, and the list is said to be damaged.
  const nm = A.cat([[0x11], A.num(1 + 2 * 4), [0], Buffer.from('x\0y\0', 'utf16le')]);
  const lying = A.cat([Uint8Array.of(0x01, 0x05, ...A.num(0x7FFFFFFF)), nm, Uint8Array.of(0, 0)]);
  const l = parse(A.plain(lying));
  assert.deepEqual([...l.files.map((f) => f.path)], ['x', 'y']);
  assert.equal(l.headerDamageKind, 'refused');
  assert.match(l.headerDamage, /names stop after 2/);
});

test('attack: file properties are read as 7-Zip writes them (empty streams, directories, times, attributes)', () => {
  const names = ['dir', 'dir/a.txt', 'empty.txt', 'b.exe'];
  const nm = [0];
  for (const n of names) nm.push(...Buffer.from(n, 'utf16le'), 0, 0);
  const ft = (ms) => { const v = BigInt(ms) * 10000n + 116444736000000000n; const b = Buffer.alloc(8); b.writeBigUInt64LE(v); return [...b]; };
  const t1 = Date.UTC(2020, 0, 2), t2 = Date.UTC(2021, 5, 6);
  const S = require('../helpers/sevenz-craft.js');
  const s = S.copyStreams([Buffer.from('aaa'), S.MZ]);      // dir/a.txt and b.exe
  const recs = [
    0x0E, 1, 0b10100000,                 // dir and empty.txt are empty streams
    0x0F, 1, 0b01000000,                 // … of which the second is an empty file
    0x11, ...A.num(nm.length), ...nm,
    0x14, 1 + 1 + 1 + 16, 0, 0b01010000, 0, ...ft(t1), ...ft(t2),   // times for files 1 and 3
    0x15, 1 + 1 + 1 + 4, 0, 0b00010000, 0, 0x20, 0, 0, 0,           // attributes for file 3 only
  ];
  const p = parse(S.archive([s.pack], S.header({ main: s.info, numFiles: 4, records: [Uint8Array.from(recs)] })));
  assert.equal(p.headerDamage, undefined);
  const by = Object.fromEntries(p.files.map((f) => [f.path, f]));
  assert.deepEqual(Object.keys(by), names);
  assert.equal(by.dir.isDir, true);
  assert.equal(by['empty.txt'].isDir, false);
  assert.equal(by['empty.txt'].isEmpty, true);
  assert.equal(by['dir/a.txt'].mtime.getTime(), t1);
  assert.equal(by['b.exe'].mtime.getTime(), t2);
  assert.equal(by['b.exe'].isDir, false);
  assert.equal(by['dir/a.txt'].size, 3);
  assert.equal(by['b.exe'].size, 64);
});

// ── 6. One parse per file ─────────────────────────────────────────────────
test('attack: analyzeForSecurity and render share one parse (one decode, charged once)', async () => {
  const load = new CodecBudget();
  const arc = A.encoded([LIST, { dist: 0, len: 100000 }]).bytes;
  const R = new ctx.SevenZRenderer();
  const buf = arc.buffer.slice(arc.byteOffset, arc.byteOffset + arc.byteLength);
  ctx.window.app = { _decodeBudget: load, _archiveBudget: null };
  try {
    await R.analyzeForSecurity(buf, 'a.7z');
    const used = load.used;
    assert.ok(used > 100000);
    const again = R._parseShared(new Uint8Array(buf));
    assert.equal(load.used, used, 'not decoded again');
    assert.equal(again.files.length, 2);
  } finally { delete ctx.window.app; }
});

// ── 7. The clock across many short structures ───────────────────────────
test('attack: the clock is read across xz blocks and LZMA2 chunks, not only per output', () => {
  const past = Date.now() - 1;
  const one = V.drain(Xz.decoder(A.xzStoredBlocks(20000), { deadline: past }), 1 << 20);
  assert.equal(one.error && one.error.code, 'time');
  assert.ok(one.bytes.length < 1000, `${one.bytes.length} one-byte blocks before the stop`);
  const empty = V.drain(Xz.decoder(A.xzEmptyBlocks(20000), { deadline: past }), 1 << 20);
  assert.equal(empty.error && empty.error.code, 'time');
  const ac = new AbortController();
  ac.abort();
  assert.equal(V.drain(Xz.decoder(A.xzEmptyBlocks(20000), { signal: ac.signal })).error.code, 'time');
  // Without a deadline both still end, whole.
  const whole = V.drain(Xz.decoder(A.xzStoredBlocks(5000)));
  assert.equal(whole.error, null);
  assert.equal(whole.bytes.length, 5000);
  // LZMA2 of 100,000 stored chunks of one byte each.
  const n = 100000;
  const l2 = new Uint8Array(4 * n + 1);
  for (let i = 0; i < n; i++) l2.set([i ? 2 : 1, 0, 0, 0x41], 4 * i);
  const st = V.drain(Lzma.lzma2(l2, { dictProp: 0 }, { deadline: past }), 1 << 20);
  assert.equal(st.error && st.error.code, 'time');
  assert.ok(st.bytes.length <= 300000);
  assert.equal(V.drain(Lzma.lzma2(l2, { dictProp: 0 })).bytes.length, n);
});

// ── 8 and 9. A damaged, short or junk list ──────────────────────────────
test('attack: a list with a bad CRC, or one that ends early, is listed and said as damaged', async () => {
  const crc = A.encoded([LIST], { crc: 12345 }).bytes;
  let p = parse(crc);
  assert.deepEqual(p.files.map((f) => f.path), ['a.txt', 'evil.exe']);
  assert.equal(p.encodedHeaderStop, 'corrupt');
  let f = await analyse(crc);
  assert.equal(f.risk, 'high', 'evil.exe still rates');
  assert.equal(f.incomplete.find((x) => /file list/.test(x.what)).severity, 'medium');
  // An end marker before the declared size.
  const z = A.lzma([LIST]);
  const c = new (require('../helpers/lzma-craft.js').LzmaCraft)();
  for (const b of LIST) c.lit(b);
  c.end();
  const marker = c.finish();
  const folder = { coders: [{ id: '030101', props: A.hexOf(z.props), nIn: 1, nOut: 1 }], bindPairs: [], packed: [0], unpackSizes: [LIST.length + 50] };
  const short = A.archive([marker], A.record([marker], folder));
  p = parse(short);
  assert.deepEqual(p.files.map((x) => x.path), ['a.txt', 'evil.exe']);
  assert.equal(p.encodedHeaderStop, 'corrupt');
  f = await analyse(short);
  assert.equal(f.risk, 'high');
});

test('attack: a header that decodes to junk, or a plain one, is said at medium, not "nothing found"', async () => {
  // 7-Zip reads FE as the first byte of an eight-byte number, an id it does
  // not know; the bytes after it are a header error.
  const junk = Uint8Array.of(0x01, 0xFE, 0x05, 0x01, 0x11, ...Buffer.from('x'.repeat(20)));
  for (const arc of [A.encoded([junk]).bytes, A.plain(junk)]) {
    const f = await analyse(arc);
    assert.equal(f.risk, 'medium');
    assert.ok(f.externalRefs.some((x) => /7-Zip reports a header error/.test(x.url || x.value || '')), 'said');
  }
  // Names in an additional stream where there is none: 7-Zip refuses it.
  const ext = Uint8Array.of(0x01, 0x05, 0x02, 0x11, 0x02, 0x01, 0x00, 0x00, 0x00);
  const fe = await analyse(A.plain(ext));
  assert.match(fe.incomplete[0].what, /7-Zip would not open it/);
  assert.match(fe.incomplete[0].why, /additional stream/);
  assert.equal(fe.incomplete[0].severity, 'medium');
  // Benign shapes are not junk.
  const ok = await analyse(A.encoded([LIST]).bytes);
  assert.ok(!ok.incomplete || ok.incomplete.length === 0);
});

test('attack: a file list past the cap lists the part that decoded and says the rest', async () => {
  // Names first, then a 20 MiB dummy record.
  const pre = Uint8Array.from([0x01, 0x05, 2, 0x11, ...A.num(1 + 2 * (6 + 9)), 0, ...Buffer.from('a.txt\0evil.exe\0', 'utf16le'), 0x19, ...A.num(20 * MiB)]);
  const arc = A.encoded([pre, Uint8Array.of(0), { dist: 0, len: 20 * MiB }]).bytes;
  const load = new CodecBudget();
  const p = withLoad(load, () => parse(arc));
  assert.equal(p.encodedHeaderStop, 'budget');
  assert.match(p.encodedHeaderDecodeError, /over the 16 MiB Loupe decodes for a file list/);
  assert.deepEqual(p.files.map((x) => x.path), ['a.txt', 'evil.exe']);
  assert.ok(load.used <= CAP);
  const f = await analyse(arc);
  assert.equal(f.risk, 'high');
  assert.equal(f.incomplete.find((x) => /file list/.test(x.what)).severity, 'medium');
});

test('attack: every header stop but encryption is medium', async () => {
  const props = '5d00000001';
  const ppmd = V.build7z([Uint8Array.of(0, 1, 2)], V.chain([{ id: '030401', props: '0600100000' }], [10]));
  const bomb = chain(20, 64 * MiB, MiB);
  for (const arc of [ppmd, bomb, V.build7z([Uint8Array.of(0, 1)], V.chain([{ id: '030101', props }], [10]))]) {
    const f = await analyse(arc);
    assert.equal(f.incomplete[0].severity, 'medium', f.incomplete[0].why);
  }
});

// ── 10 and 11. xz's next magic; read(max) ───────────────────────────────
test('attack: an xz stream followed by a cut magic is truncated; other trailing bytes are not', () => {
  const one = A.xz([{ data: [0x01, 0x00, 0x00, 0x41, 0x00], unc: 1 }]);
  for (const k of [1, 3, 5]) {
    const cut = A.cat([one, Uint8Array.of(0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00).subarray(0, k)]);
    assert.equal(V.drain(Xz.decoder(cut)).error.code, 'truncated', `magic cut at ${k}`);
  }
  const s = Xz.decoder(A.cat([one, Uint8Array.of(1, 2, 3)]));
  assert.equal(V.drain(s).error, null);
  assert.equal(s.trailing, 3);
});

test('attack: read(max) returns 1..max bytes; max below 1 or NaN reads one byte', () => {
  const data = new Uint8Array(200000).fill(7);
  const makers = [
    () => new Codecs.BytesStream(data),
    () => Lzma.lzma2(A.cat([Uint8Array.of(1, 0xFF, 0xFF), data.subarray(0, 65536), Uint8Array.of(0)]), { dictProp: 16 }),
    () => Lzma.alone(V.bytesOf('alone-text.lzma')),
  ];
  for (const make of makers) {
    for (const max of [0, -5, NaN, 0.5]) assert.equal(make().read(max).length, 1, `read(${max})`);
    assert.equal(make().read(2.9).length <= 2, true);
    assert.ok(make().read().length <= 65536);
  }
});

test('attack: a budget with a parent stops at whichever runs out, and says whose', () => {
  const parent = new CodecBudget(1000);
  const own = new CodecBudget(400, { parent, label: 'the file list' });
  own.charge(300);
  assert.equal(parent.used, 300);
  assert.equal(own.remaining, 100);
  assert.equal(own.spentBy, '');
  parent.charge(650);
  assert.equal(own.remaining, 50);
  parent.charge(50);
  assert.equal(own.spentBy, 'parent');
  assert.match(own.reason, /for the opened file and everything in it is spent/);
  const lone = new CodecBudget(10, { label: 'the file list' });
  lone.charge(10);
  assert.equal(lone.spentBy, 'own');
  assert.match(lone.reason, /the file list is over the 10 bytes/);
});
