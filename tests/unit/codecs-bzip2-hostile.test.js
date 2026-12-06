'use strict';
// codecs-bzip2-hostile.test.js — every hostile bzip2 stream stops with a
// reason, inside its budget, with the same bytes and the same stop in any
// read size; what it gave before stopping is what libbzip2 gives.
//
// Cases: truncation at every byte (bzip2 and NSIS framing), every bit
// flipped, each structure that can lie (markers, the map of byte values,
// table and selector counts, selectors, code lengths, Huffman codes no
// table has, the origin pointer, runs that overflow or pass the block
// size, a block larger than its level, no end of block, an empty block,
// four equal bytes with no count, block and stream CRCs), randomised
// blocks, concatenated streams with bytes between them, a 79-byte stream of
// 93 MB under a budget, a deadline and a cancelled signal over thousands of
// tiny blocks and empty streams, code lengths that never end, the clock
// inside a block's symbols, and BZip2 in a 7z folder: randomised, followed
// by bytes or a second stream, or giving more or less than it declares,
// under BCJ2 with a stop after its last byte, with properties; BCJ2 with
// bytes left in an input; a folder begun past the file list's deadline. Outcomes were checked against Python's bz2
// (libbzip2 1.0.8) when the cases were written, the 7z ones against
// 7-Zip 26. What they cost in time and
// heap is measured in codecs-cost.test.js.

const test = require('node:test');
const assert = require('node:assert/strict');
const V = require('../helpers/codec-vectors.js');
const C = require('../helpers/bzip2-craft.js');

const ctx = V.loadCodecs(['src/archive-budget.js', 'src/inner-files.js', 'src/archive-analysis.js', 'src/renderers/seven7-renderer.js']);
const { CodecBudget, Bzip2, SevenZFolder, Filters } = ctx;
const { RangeEncoder } = require('../helpers/lzma-craft.js');
const CODES = new Set(['corrupt', 'truncated', 'window', 'budget', 'time', 'unsupported']);
const PATTERNS = [[1 << 20], [1], [7], [3, 1000, 1, 65536, 2]];

/** Drains a stream in every read pattern; all give the same bytes and stop. */
function every(make, label) {
  let first = null;
  for (const p of PATTERNS) {
    const got = V.drain(make(), p);
    if (got.error) {
      assert.ok(CODES.has(got.error.code), `${label}: code ${got.error.code}`);
      assert.ok(typeof got.error.message === 'string' && got.error.message.length > 0);
    }
    if (!first) { first = got; continue; }
    assert.ok(first.bytes.equals(got.bytes), `${label}: bytes depend on the read size (${JSON.stringify(p)})`);
    assert.deepEqual(got.error, first.error, `${label}: the stop depends on the read size`);
  }
  return first;
}

function stops(make, code, re, label) {
  const got = every(make, label);
  assert.ok(got.error, `${label}: should stop`);
  assert.equal(got.error.code, code, `${label}: ${got.error.code} (${got.error.message})`);
  if (re) assert.match(got.error.message, re, label);
  return got;
}

const bz = (o) => () => Bzip2.decoder(C.stream(o));

test('hostile bzip2: cut at any byte, a stream stops as truncated after its whole blocks only', () => {
  const a = C.sample('text', 2000, 1), b = C.sample('noise', 700, 2);
  for (const framing of ['bzip2', 'nsis']) {
    const full = C.stream({ framing, level: 1, blocks: [{ data: a }, { data: b }] });
    const open = (x) => (framing === 'nsis' ? Bzip2.nsis(x) : Bzip2.decoder(x));
    const whole = V.drain(open(full));
    assert.equal(whole.error, null);
    for (let n = 0; n < full.length; n++) {
      const got = V.drain(open(full.subarray(0, n)), n % 2 ? [1, 7] : [1 << 20]);
      assert.equal(got.error && got.error.code, 'truncated', `${framing} cut at ${n}: ${got.error && got.error.message}`);
      // A block gives nothing until all its data is there: the output is
      // the blocks before the cut, whole.
      assert.ok([0, a.length, a.length + b.length].includes(got.bytes.length), `${framing} cut at ${n}: ${got.bytes.length} bytes`);
      assert.ok(whole.bytes.subarray(0, got.bytes.length).equals(got.bytes), `${framing} cut at ${n}: not a prefix`);
    }
  }
  // The makensis stream, cut inside: truncated.
  const ns = V.bytesOf('nsis-solid.bzip2');
  for (const n of [0, 1, 2, 100, ns.length >> 1, ns.length - 9]) {
    assert.equal(V.drain(Bzip2.nsis(ns.subarray(0, n))).error.code, 'truncated', `nsis cut at ${n}`);
  }
});

test('hostile bzip2: any bit flipped stops with a reason or gives the same bytes, in any read size', () => {
  const data = C.sample('runs', 3000, 3);
  const full = C.stream({ blocks: [{ data, nGroups: 3, selectors: Array.from({ length: 20 }, (_, k) => k % 3) }] });
  for (let i = 0; i < full.length * 8; i++) {
    const b = full.slice();
    b[i >> 3] ^= 0x80 >> (i & 7);
    const got = every(() => Bzip2.decoder(b), `bit ${i}`);
    if (!got.error) assert.ok(Buffer.from(data).equals(got.bytes), `bit ${i}: decoded to other bytes with no stop`);
    else assert.ok(got.bytes.length <= 50 * data.length);
  }
});

test('hostile bzip2: each structure that lies stops as libbzip2 stops', () => {
  const two = [65, 66];
  const cases = [
    ['no table', { blocks: [{ data: two, nGroups: 1 }] }, /1 Huffman tables/],
    ['seven tables', { blocks: [{ data: two, nGroups: 7 }] }, /7 Huffman tables/],
    ['no selectors', { blocks: [{ data: two, nSelectors: 0, selectors: [] }] }, /no selectors/],
    ['selector past the tables', { blocks: [{ data: two, selectorsMtf: [2], nSelectors: 1 }] }, /names a table/],
    ['too few selectors', { blocks: [{ data: C.sample('text', 3000, 2), nSelectors: 1, selectors: [0] }] }, /selectors cover/],
    ['code length 0', { blocks: [{ data: two, lens: [[1, 0, 2, 3], [2, 2, 2, 2]] }] }, /length is 0/],
    ['code length 21', { blocks: [{ data: two, lens: [[20, 21, 2, 3], [2, 2, 2, 2]] }] }, /length is 21/],
    ['start length 0', { blocks: [{ data: two, startLen: 0 }] }, /length is 0/],
    ['start length 31', { blocks: [{ data: two, startLen: 31 }] }, /length is 31/],
    ['a code no table has', { blocks: [{ last: [65, 65, 65], origPtr: 0, used: [65, 66], lens: [[3, 3, 3, 3], [3, 3, 3, 3]], symbols: [0, 1], extraBits: { n: 24, v: 0xFFFFFF } }] }, /not in its table/],
    ['a code past an oversubscribed table', { blocks: [{ data: [65, 66, 65, 66, 66], lens: [[2, 2, 2, 1], [2, 2, 2, 1]] }] }, /no bytes/],
    ['no byte values', { blocks: [{ last: [65], origPtr: 0, used: [], symbols: [1] }] }, /no byte values/],
    ['an empty block', { blocks: [{ last: [65], origPtr: 0, symbols: [3], crc: 0 }] }, /no bytes/],
    ['origin pointer at the end', { blocks: [{ data: [65, 66, 67], origPtr: 3 }] }, /origin pointer/],
    ['origin pointer 2^24 - 1', { blocks: [{ data: [65, 66, 67], origPtr: 0xFFFFFF }] }, /origin pointer/],
    ['a run of 22 RUNB', { blocks: [{ last: [65], origPtr: 0, symbols: new Array(22).fill(1).concat([2]) }] }, /run length overflows/],
    ['a run past a level-1 block', { level: 1, blocks: [{ periodic: { unit: [65], times: 100001 }, crc: 0 }] }, /past the block size/],
    ['a level-1 block of 100,001 bytes', { level: 1, blocks: [{ last: C.sample('noise', 100001, 4), origPtr: 0, crc: 0 }] }, /larger than the stream's block size/],
    ['bad block CRC', { blocks: [{ data: C.sample('text', 500, 3), crc: 12345 }] }, /block's CRC/],
    ['bad stream CRC', { blocks: [{ data: C.sample('text', 500, 3) }], combined: 1 }, /stream CRC/],
  ];
  for (const [label, o, re] of cases) stops(bz(o), 'corrupt', re, label);
  // A block marker that is neither: corrupt; the end marker missing: truncated.
  const good = C.stream({ blocks: [{ data: two }] });
  const badMark = good.slice(); badMark[4] ^= 1;
  stops(() => Bzip2.decoder(badMark), 'corrupt', /block marker/, 'bad block marker');
  stops(bz({ blocks: [{ data: two }], end: false }), 'truncated', null, 'no end marker');
  // A block whose symbols never end: truncated where the input does.
  stops(bz({ blocks: [{ last: [65, 66], origPtr: 0, symbols: [2, 0, 2, 1, 2, 0], nSelectors: 100, selectors: new Array(100).fill(0) }], end: false }), 'truncated', null, 'no end of block');
  // At the level's size exactly: decodes.
  const at = every(bz({ level: 1, blocks: [{ periodic: { unit: [65, 66, 67, 68, 69], times: 20000 } }] }), 'block at its level');
  assert.equal(at.error, null);
  assert.equal(at.bytes.length, 100000);
  // More than 18,002 selectors: read, and the rest dropped (libbzip2 1.0.8).
  const sel = every(bz({ blocks: [{ data: C.sample('text', 300, 1), nSelectors: 20000, selectors: new Array(20000).fill(0) }] }), '20,000 selectors');
  assert.equal(sel.error, null);
  assert.equal(sel.bytes.length, 300);
});

test('hostile bzip2: random code lengths (oversubscribed, incomplete) decode the same through the 10-bit table', () => {
  // The table is built for blocks of 20 selectors or more; selectors past
  // the symbols are unused. The same block with few and with many
  // selectors must give the same bytes and the same stop.
  let x = 7;
  const rnd = (k) => { x = (Math.imul(x, 1103515245) + 12345) >>> 0; return (x >>> 8) % k; };
  let fastOk = 0, longest = 0;
  for (let i = 0; i < 300; i++) {
    const data = C.sample(['text', 'runs', 'noise'][i % 3], 20 + rnd(300), i + 1);
    const alpha = new Set(data).size + 2;
    const kind = i % 3;
    const lens = [0, 1].map(() => {
      if (kind === 0) return Array.from({ length: alpha }, () => 1 + rnd(rnd(4) ? 6 : 20));   // mostly oversubscribed
      // Complete codes from skewed counts (lengths up to 20), or made
      // incomplete by lengthening some.
      // Fibonacci weights, shuffled: codes up to 20 bits, past the table's 10.
      const fib = [1, 1];
      while (fib.length < alpha) fib.push(fib[fib.length - 1] + fib[fib.length - 2]);
      for (let k = fib.length - 1; k > 0; k--) { const j = rnd(k + 1); [fib[k], fib[j]] = [fib[j], fib[k]]; }
      const L = C.huffLens(fib, 20);
      longest = Math.max(longest, ...L);
      if (kind === 2) for (let k = 0; k < L.length; k++) if (L[k] < 20 && rnd(3) === 0) L[k]++;
      return L;
    });
    const syms = Math.ceil((data.length + 2) / 50);
    const run = (nsel) => V.drain(Bzip2.decoder(C.stream({ blocks: [{ data, lens, selectors: new Array(nsel).fill(0).map((_, k) => k % 2) }] })));
    const slow = run(Math.min(19, syms + 1)), fast = run(40);
    assert.ok(slow.bytes.equals(fast.bytes), `case ${i}: bytes differ (${slow.bytes.length} / ${fast.bytes.length})`);
    // A decode gone astray runs out of the fewer selectors first.
    if (!(slow.error && /selectors cover/.test(slow.error.message))) assert.deepEqual(slow.error, fast.error, `case ${i}`);
    if (!fast.error) fastOk++;
  }
  assert.ok(fastOk > 50, `some decode whole (${fastOk})`);
  assert.ok(longest > 10, `codes longer than the table (${longest} bits)`);
});

test('hostile bzip2: a block that ends on four equal bytes gives the run libbzip2 gives, then stops', () => {
  for (const pre of [[65, 65, 65, 65], [66, 65, 65, 65, 65], [1, 2, 3, 3, 3, 3]]) {
    const got = stops(bz({ blocks: [{ pre }] }), 'corrupt', /four equal bytes/, JSON.stringify(pre));
    // The four bytes, then as many again as the next byte of the walk says.
    assert.ok(got.bytes.subarray(0, pre.length).equals(Buffer.from(pre)));
    assert.ok(got.bytes.length >= pre.length && got.bytes.length <= pre.length + 255);
  }
});

test('hostile bzip2: a randomised block is decoded as libbzip2 decodes it', () => {
  // A block of fewer than 618 first-stage bytes is the same randomised or
  // not: the first flipped byte is the 618th.
  const short = every(bz({ blocks: [{ data: [65, 66], rand: 1 }] }), 'short randomised');
  assert.equal(short.error, null);
  assert.equal(short.bytes.toString(), 'AB');
  // 1,000 bytes written as if not randomised: libbzip2 flips the lowest
  // bit of byte 617, hands the block out, and the CRC does not match.
  const data = Uint8Array.from({ length: 1000 }, (_, i) => (i * 7) & 255);
  const got = stops(bz({ blocks: [{ data, rand: 1 }] }), 'corrupt', /block's CRC/, 'randomised, written plain');
  const want = Buffer.from(data); want[617] ^= 1;
  assert.ok(got.bytes.equals(want), 'byte 617 flipped, the rest as written');
  // The vector (libbzip2's streams with the flag set, CRCs made to match):
  // cut at every 37th byte, truncated with whole blocks; bits flipped in
  // the first block's header and tables and every 101st after, a stop or
  // the same bytes.
  const v = V.vec('bz2-randomised.bz2'), full = V.bytesOf(v.file);
  const whole = V.drain(Bzip2.decoder(full));
  assert.equal(whole.error, null);
  assert.equal(V.sha(whole.bytes), v.sha256);
  for (let n = 0; n < full.length; n += 37) {
    const cut = V.drain(Bzip2.decoder(full.subarray(0, n)), [1, 7]);
    assert.equal(cut.error && cut.error.code, 'truncated', `cut at ${n}`);
    assert.ok(whole.bytes.subarray(0, cut.bytes.length).equals(cut.bytes), `cut at ${n}: not a prefix`);
  }
  for (let i = 32; i < full.length * 8; i += i < 600 ? 1 : 101) {
    const b = full.slice();
    b[i >> 3] ^= 0x80 >> (i & 7);
    const r = V.drain(Bzip2.decoder(b));
    if (!r.error) assert.ok(r.bytes.equals(whole.bytes), `bit ${i}: other bytes with no stop`);
  }
});

test('hostile bzip2: a randomised block in a 7z file list is read, as 7-Zip reads it', () => {
  const inner = V.bytesOf('7z-inner-header.bin');
  const pack = C.stream({ blocks: [{ data: inner, rand: 1 }] });
  const arc = V.build7z([pack], V.chain([{ id: '040202', props: '' }], [inner.length]), { crc: V.crc32(inner) });
  const p = new ctx.SevenZRenderer()._parse(arc);
  assert.equal(p.encodedHeaderStop, undefined, p.encodedHeaderDecodeError);
  assert.equal(p.headerDamage, undefined);
  assert.ok(p.files.length > 0);
});

test('hostile bzip2: code lengths that never end reach the clock as they are read', () => {
  // +1, -1, +1 … for 8 MB: every length stays in 1..20, so only the input
  // ends the section. With no deadline: truncated, as libbzip2 says it.
  for (const framing of ['bzip2', 'nsis']) {
    const b = C.endlessLengths(8 * 1024 * 1024, framing);
    const open = (o) => (framing === 'nsis' ? Bzip2.nsis(b, o) : Bzip2.decoder(b, o));
    assert.equal(V.drain(open()).error.code, 'truncated', framing);
    // A deadline already past, or a cancelled signal: stopped inside the
    // section ('time'), not at the end of the input ('truncated').
    assert.equal(V.drain(open({ deadline: Date.now() - 1 })).error.code, 'time', `${framing}: deadline`);
    const ac = new AbortController(); ac.abort();
    assert.equal(V.drain(open({ signal: ac.signal })).error.code, 'time', `${framing}: signal`);
  }
  // In a 7z folder too.
  const inner = V.bytesOf('7z-inner-header.bin');
  const folder = V.chain([{ id: '040202', props: '' }], [inner.length]);
  const got = V.drain(SevenZFolder.open(folder, [C.endlessLengths(4 * 1024 * 1024)], { deadline: Date.now() - 1 }));
  assert.equal(got.error && got.error.code, 'time');
});

test('hostile bzip2: the clock is read inside a block\'s symbols, not only between blocks', () => {
  // 300,000 symbols, each the 256th byte of the move-to-front list. The
  // clock is read every 256 KiB of work and a symbol is 4 units: several
  // reads before the block gives a byte. Counted through a signal.
  const last = new Uint8Array(300000);
  for (let i = 0; i < last.length; i++) last[i] = i & 255;
  const b = C.stream({ blocks: [{ last, origPtr: 0 }] });
  let early = 0, s = null;
  const signal = { get aborted() { if (s && s.produced === 0) early++; return false; } };
  s = Bzip2.decoder(b, { signal });
  const got = V.drain(s);
  assert.equal(got.error, null);
  assert.ok(early >= 3, `${early} reads of the clock before the block gave a byte`);
});

test('hostile bzip2: an origin pointer up to ten past the level\'s block is read on, as libbzip2 reads it', () => {
  const two = [65, 66, 67];
  // Ten past: the block is read, then it is past the block (corrupt), or
  // the stream is cut short first (truncated).
  const p5 = C.stream({ level: 1, blocks: [{ data: two, origPtr: 100005 }] });
  stops(() => Bzip2.decoder(p5), 'corrupt', /past the end of the block/, 'origPtr 100,005');
  stops(() => Bzip2.decoder(p5.subarray(0, p5.length - 12)), 'truncated', null, 'origPtr 100,005, cut short');
  // Eleven past: corrupt at once, cut short or not.
  const p11 = C.stream({ level: 1, blocks: [{ data: two, origPtr: 100011 }] });
  stops(() => Bzip2.decoder(p11), 'corrupt', /largest block/, 'origPtr 100,011');
  stops(() => Bzip2.decoder(p11.subarray(0, p11.length - 12)), 'corrupt', /largest block/, 'origPtr 100,011, cut short');
});

test('hostile bzip2: what follows a stream: another, trailing bytes, a magic cut short, a bad stream', () => {
  const s1 = C.stream({ blocks: [{ data: [65] }] }), s2 = C.stream({ level: 1, blocks: [{ data: [66] }] });
  const cat = (...xs) => Uint8Array.from(Buffer.concat(xs.map((x) => Buffer.from(x))));
  const run = (b) => { const s = Bzip2.decoder(b); const got = V.drain(s, [1, 1 << 20]); return { got, s }; };
  let r = run(cat(s1, s2));
  assert.equal(r.got.bytes.toString(), 'AB'); assert.equal(r.s.streams, 2); assert.equal(r.got.error, null);
  // Bytes between streams that are not a magic end the output there.
  for (const junk of [[0], [0, 0, 0, 0], Buffer.from('BZh0'), Buffer.from('BZx9'), Buffer.from('garbage')]) {
    r = run(cat(s1, junk, s2));
    assert.equal(r.got.error, null, JSON.stringify(junk));
    assert.equal(r.got.bytes.toString(), 'A');
    assert.equal(r.s.trailing, junk.length + s2.length);
    assert.equal(r.s.consumed, s1.length);
  }
  // The start of a magic at the end: a stream cut short.
  for (const tail of ['B', 'BZ', 'BZh', 'BZh9']) {
    r = run(cat(s1, Buffer.from(tail)));
    assert.equal(r.got.error && r.got.error.code, 'truncated', tail);
    assert.equal(r.got.bytes.toString(), 'A');
  }
  // A second stream that does not decode stops the output with its reason.
  const bad = C.stream({ blocks: [{ data: [66], crc: 7 }] });
  r = run(cat(s1, bad));
  assert.equal(r.got.error && r.got.error.code, 'corrupt');
  // Not bzip2 at all, or nothing.
  assert.equal(run(new Uint8Array(0)).got.error.code, 'truncated');
  assert.equal(run(Uint8Array.from(Buffer.from('XYZ'))).got.error.code, 'corrupt');
  assert.equal(run(Uint8Array.from(Buffer.from('BZh0rest'))).got.error.code, 'corrupt');
  // One stream only (a 7z coder): what follows is trailing, whatever it is.
  for (const [after, label] of [[s2, 'a second stream'], [Buffer.from('BZh'), 'a magic cut short'], [[0], 'a zero']]) {
    const one = Bzip2.single(cat(s1, after));
    const got = V.drain(one, [1, 1 << 20]);
    assert.equal(got.error, null, label);
    assert.equal(got.bytes.toString(), 'A', label);
    assert.equal(one.streams, 1, label);
    assert.equal(one.trailing, after.length, label);
    assert.equal(one.consumed, s1.length, label);
  }
  // NSIS framing: a marker that is neither block nor end.
  const ns = C.stream({ framing: 'nsis', blocks: [{ data: [65] }] });
  const nb = ns.slice(); nb[0] = 0x32;
  assert.equal(V.drain(Bzip2.nsis(nb)).error.code, 'corrupt');
  assert.equal(V.drain(Bzip2.nsis(C.stream({ framing: 'nsis', blocks: [{ data: [65] }], end: false }))).error.code, 'truncated');
});

test('hostile bzip2: 79 bytes of 93 MB stop at the budget, read by read', () => {
  const bomb = C.stream({ blocks: [{ periodic: { unit: [97, 97, 97, 97, 255], times: 180000 }, crc: 0 }, { periodic: { unit: [98, 98, 98, 98, 255], times: 180000 }, crc: 0 }] });
  assert.ok(bomb.length < 100, `${bomb.length} bytes`);
  for (const p of [[1 << 20], [3, 65536]]) {
    const budget = new CodecBudget(4 * 1024 * 1024);
    const s = Bzip2.decoder(bomb, { budget });
    const got = V.drain(s, p);
    assert.equal(got.error && got.error.code, 'budget');
    assert.equal(got.bytes.length, 4 * 1024 * 1024);
    assert.equal(budget.used, 4 * 1024 * 1024);
    assert.ok(got.bytes.every((x) => x === 97));
  }
});

test('hostile bzip2: a deadline or a cancelled signal stops thousands of tiny blocks or empty streams', () => {
  const tiny = C.stream({ level: 1, blocks: Array.from({ length: 3000 }, () => ({ data: [65] })) });
  const ok = V.drain(Bzip2.decoder(tiny));
  assert.equal(ok.error, null);
  assert.equal(ok.bytes.length, 3000);
  const empty = C.stream({ blocks: [] });
  const many = new Uint8Array(empty.length * 5000);
  for (let i = 0; i < 5000; i++) many.set(empty, i * empty.length);
  const e = Bzip2.decoder(many);
  assert.equal(V.drain(e).error, null);
  assert.equal(e.streams, 5000);
  for (const [label, b] of [['tiny blocks', tiny], ['empty streams', many]]) {
    const d = Bzip2.decoder(b, { deadline: Date.now() - 1 });
    const got = V.drain(d);
    assert.equal(got.error && got.error.code, 'time', label);
    assert.ok(d.blocks + d.streams < 3000, `${label}: stopped early (${d.blocks} blocks, ${d.streams} streams)`);
    const ac = new AbortController(); ac.abort();
    assert.equal(V.drain(Bzip2.decoder(b, { signal: ac.signal })).error.code, 'time', label);
  }
});

test('hostile bzip2: in a 7z file list, what follows the bzip2 stream is said as 7-Zip says it', () => {
  // 7-Zip 26 decodes one bzip2 stream per coder. Bytes after it (another
  // stream, a magic cut short, a zero): it lists the files and reports a
  // header error. The list split over two streams: the first gives half
  // the declared size and it does not open the archive.
  const inner = V.bytesOf('7z-inner-header.bin');
  const cat = (...xs) => Uint8Array.from(Buffer.concat(xs.map((x) => Buffer.from(x))));
  const s = (d) => C.stream({ blocks: [{ data: d }] });
  const h = inner.length >> 1;
  const bz = [{ id: '040202', props: '' }], bcj = [{ id: '03030103', props: '' }].concat(bz);
  const parse = (pack, coders) => new ctx.SevenZRenderer()._parse(V.build7z([pack], V.chain(coders, coders.map(() => inner.length)), { crc: V.crc32(inner) }));
  for (const coders of [bz, bcj]) {
    const ok = parse(s(inner), coders);
    assert.equal(ok.headerDamage, undefined);
    for (const [after, n] of [[Buffer.from('GARBAGE'), '7 more bytes'], [s(Uint8Array.of(65)), '\\d+ more bytes'], [Buffer.from('BZh'), '3 more bytes'], [[0], '1 more byte$']]) {
      const p = parse(cat(s(inner), after), coders);
      assert.equal(p.encodedHeaderStop, undefined, p.encodedHeaderDecodeError);
      assert.equal(p.files.length, ok.files.length);
      assert.equal(p.headerDamageKind, 'warning');
      assert.match(p.headerDamage, new RegExp(`bzip2 stream is followed by ${n}`));
    }
    const two = parse(cat(s(inner.subarray(0, h)), s(inner.subarray(h))), coders);
    assert.equal(two.encodedHeaderStop, 'corrupt');
    assert.match(two.encodedHeaderDecodeError, new RegExp(`${h} of the ${inner.length} bytes`));
  }
});

// A file list whose folder is BCJ2 with a BZip2 coder on one of its inputs
// ('main': the list; 'rc': the range coder's five bytes, the list stored on
// main). The list has no jump opcode, so the range coder decodes no bit.
function bcj2Archive(where, bz, o) {
  const inner = V.bytesOf('7z-inner-header.bin');
  const rc = new RangeEncoder().finish();
  const coders = [{ id: '0303011b', props: '', nIn: 4, nOut: 1 }, { id: '040202', props: '', nIn: 1, nOut: 1 }];
  const none = new Uint8Array(0);
  const folder = where === 'main'
    ? { coders, bindPairs: [[0, 1]], packed: [1, 2, 3, 4], unpackSizes: [inner.length, inner.length] }
    : { coders, bindPairs: [[3, 1]], packed: [0, 1, 2, 4], unpackSizes: [inner.length, rc.length] };
  const packs = where === 'main' ? [none, none, rc, bz(inner)] : [inner, none, none, bz(rc)];
  return V.build7z(packs, folder, { crc: o && o.crc === false ? null : V.crc32(inner) });
}

test('hostile bzip2: under BCJ2, a BZip2 coder\'s stop after its last byte reaches the 7z reader', () => {
  // 7-Zip 26 does not open any of these: BCJ2 needs each input used up,
  // and a BZip2 coder's checks (block CRC, stream CRC, end marker, its
  // declared size) all come after the last byte BCJ2 takes.
  const flip = (d) => { const x = Uint8Array.from(d); x[x.length >> 1] ^= 0x20; return x; };
  const kinds = {
    'block CRC': [(d) => C.stream({ blocks: [{ data: d, crc: (C.crc(d) ^ 1) >>> 0 }] }), 'corrupt'],
    'stream CRC': [(d) => C.stream({ blocks: [{ data: d }], combined: 0x12345678 }), 'corrupt'],
    'no end marker': [(d) => C.stream({ blocks: [{ data: d }], end: false }), 'truncated'],
    'longer than declared': [(d) => C.stream({ blocks: [{ data: Uint8Array.from([...d, 1, 2, 3]) }] }), 'corrupt'],
    'bytes that fail their block CRC': [(d) => C.stream({ blocks: [{ data: flip(d), crc: C.crc(d) }] }), 'corrupt'],
  };
  for (const where of ['main', 'rc']) {
    for (const crc of [true, false]) {
      const ok = new ctx.SevenZRenderer()._parse(bcj2Archive(where, (d) => C.stream({ blocks: [{ data: d }] }), { crc }));
      assert.equal(ok.encodedHeaderStop, undefined, `${where}: ${ok.encodedHeaderDecodeError}`);
      assert.equal(ok.headerDamage, undefined);
      assert.ok(ok.files.length > 0);
      for (const [label, [bz, code]] of Object.entries(kinds)) {
        const p = new ctx.SevenZRenderer()._parse(bcj2Archive(where, bz, { crc }));
        const what = `${where}, ${label}, folder CRC ${crc}`;
        assert.equal(p.encodedHeaderStop, code, `${what}: ${p.encodedHeaderStop} (${p.encodedHeaderDecodeError})`);
      }
    }
  }
});

test('hostile 7z: BCJ2 with bytes left in any of its four inputs is corrupt, as 7-Zip refuses it', () => {
  const inner = V.bytesOf('7z-inner-header.bin');
  const rc = new RangeEncoder().finish();
  const none = new Uint8Array(0);
  const folder = { coders: [{ id: '0303011b', props: '', nIn: 4, nOut: 1 }], bindPairs: [], packed: [0, 1, 2, 3], unpackSizes: [inner.length] };
  const parse = (packs) => new ctx.SevenZRenderer()._parse(V.build7z(packs, folder, { crc: V.crc32(inner) }));
  const ok = parse([inner, none, none, rc]);
  assert.equal(ok.encodedHeaderStop, undefined, ok.encodedHeaderDecodeError);
  const more = (b, n) => Uint8Array.from([...b, ...new Uint8Array(n).fill(0x41)]);
  const cases = [['main', [more(inner, 2), none, none, rc]], ['call', [inner, more(none, 4), none, rc]],
    ['jump', [inner, none, more(none, 4), rc]], ['range coder', [inner, none, none, more(rc, 4)]]];
  for (const [what, packs] of cases) {
    const p = parse(packs);
    assert.equal(p.encodedHeaderStop, 'corrupt', `${what}: ${p.encodedHeaderDecodeError}`);
    assert.match(p.encodedHeaderDecodeError, new RegExp(`BCJ2 ${what} stream goes on`));
  }
  // At codec level, in any read size: the output, then the stop.
  for (const size of [1, 7, 1 << 20]) {
    const got = V.drain(Filters.bcj2(inner, none, none, more(rc, 1), { outSize: inner.length }), size);
    assert.ok(got.bytes.equals(Buffer.from(inner)));
    assert.equal(got.error && got.error.code, 'corrupt');
  }
});

test('hostile 7z: a folder begun after the file list\'s deadline stops for time at once', () => {
  // A stream first reads the clock after CHECK_EVERY units, which a small
  // folder never reaches: the reader looks at the deadline before each.
  const v = V.vec('7z-hdr.bzip2');
  const inner = V.bytesOf('7z-inner-header.bin');
  const arcs = [
    V.build7z([V.bytesOf(v.file)], V.chain([{ id: '040202', props: '' }], [v.size]), { crc: V.crc32(inner) }),
    bcj2Archive('main', (d) => C.stream({ blocks: [{ data: d }] })),
  ];
  for (const arc of arcs) {
    assert.equal(new ctx.SevenZRenderer()._parse(arc).encodedHeaderStop, undefined);
    const r = new ctx.SevenZRenderer();
    r._headerBudget = { load: null, budget: new CodecBudget(1 << 24), deadline: Date.now() - 1 };
    const p = r._parse(arc);
    assert.equal(p.encodedHeaderStop, 'time', p.encodedHeaderDecodeError);
  }
});

test('hostile 7z: a BZip2 coder with properties is not decoded, as 7-Zip does not open it', () => {
  const v = V.vec('7z-hdr.bzip2');
  const inner = V.bytesOf('7z-inner-header.bin');
  for (const props of ['', '09', '00000000']) {
    const arc = V.build7z([V.bytesOf(v.file)], V.chain([{ id: '040202', props }], [v.size]), { crc: V.crc32(inner) });
    const p = new ctx.SevenZRenderer()._parse(arc);
    if (!props) { assert.equal(p.encodedHeaderStop, undefined); continue; }
    assert.equal(p.encodedHeaderStop, 'unsupported', `${props}: ${p.encodedHeaderDecodeError}`);
    assert.match(p.encodedHeaderDecodeError, /BZip2 coder has \d+ bytes of properties/);
  }
});

test('hostile bzip2: in a 7z folder, BZip2 that gives more or less than declared is corrupt', () => {
  const v = V.vec('7z-hdr.bzip2');
  const inner = V.bytesOf('7z-inner-header.bin');
  const coders = [{ id: '040202', props: '' }];
  for (const [size, re] of [[v.size - 1, /more than/], [v.size + 1, /decoded to|of the/]]) {
    const arc = V.build7z([V.bytesOf(v.file)], V.chain(coders, [size]), { crc: V.crc32(inner) });
    const parsed = new ctx.SevenZRenderer()._parse(arc);
    assert.equal(parsed.encodedHeaderStop, 'corrupt', `${size}: ${parsed.encodedHeaderDecodeError}`);
    assert.match(parsed.encodedHeaderDecodeError, re);
  }
  // Behind a filter the declared size is held by the stage between them.
  const f = V.chain([{ id: '03030103', props: '' }, { id: '040202', props: '' }], [v.size, v.size - 5]);
  const folder = Object.assign({}, f, { coders: f.coders.map((c) => Object.assign({}, c, { props: V.hex(c.props) })) });
  const got = V.drain(SevenZFolder.open(folder, [V.bytesOf(v.file)]));
  assert.equal(got.error && got.error.code, 'corrupt');
  // Cut short: truncated.
  const cut = V.bytesOf(v.file).subarray(0, 50);
  assert.equal(V.drain(SevenZFolder.open(V.chain(coders, [v.size]), [cut])).error.code, 'truncated');
});
