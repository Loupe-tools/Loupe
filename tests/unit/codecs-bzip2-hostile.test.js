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
// bytes left in an input; the end of a BCJ2 stream (a jump as its last
// byte, its bit, an address past the output, the range coder's first byte
// and last value), on generated streams and on ones 7-Zip 26 wrote; a file
// list of exactly its budget, one that ends in a run of exactly four equal
// bytes, and BZip2 on each of BCJ2's inputs at its budget; a coder output
// declared at 2^53 bytes or more; a folder begun past the file list's deadline. Outcomes were checked against Python's bz2
// (libbzip2 1.0.8) when the cases were written, the 7z ones against
// 7-Zip 26. What they cost in time and
// heap is measured in codecs-cost.test.js.

const test = require('node:test');
const assert = require('node:assert/strict');
const V = require('../helpers/codec-vectors.js');
const C = require('../helpers/bzip2-craft.js');

const ctx = V.loadCodecs(['src/archive-budget.js', 'src/inner-files.js', 'src/archive-analysis.js', 'src/renderers/seven7-renderer.js', 'src/renderers/sevenz-members.js']);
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

// ── The end of a BCJ2 stream, as 7-Zip 26 writes and reads it ───────────
// Its encoder codes a bit for every jump opcode (E8, E9, 0F 8x), the last
// byte's too, and converts a jump only when its 4 address bytes fit. Its
// decoder reads that last bit and needs it 0, needs each input used up,
// the range coder's value 0 at the end and its first byte 0. Each rule
// was checked against 7-Zip 26 on archives it made and on altered ones.
function bcj2Encode(data, conv, last) {
  const rc = new RangeEncoder();
  const p = new Uint16Array(258).fill(1024);
  const main = [], call = [], jump = [];
  let prev = 0;
  for (let i = 0; i < data.length;) {
    const b = data[i++];
    main.push(b);
    const isJ = (b & 0xFE) === 0xE8 || (prev === 0x0F && (b & 0xF0) === 0x80);
    if (!isJ) { prev = b; continue; }
    const pi = b === 0xE8 ? prev : (b === 0xE9 ? 256 : 257);
    if (i === data.length && last === 'skip') break;
    if (i === data.length && last === 'bit1') { rc.bit(p, pi, 1); (b === 0xE8 ? call : jump).push(0, 0, 0, 0); break; }
    if (conv(i - 1) && i + 4 <= data.length) {
      rc.bit(p, pi, 1);
      const abs = ((data[i] | (data[i + 1] << 8) | (data[i + 2] << 16) | (data[i + 3] << 24)) + i + 4) >>> 0;
      (b === 0xE8 ? call : jump).push(abs >>> 24, (abs >>> 16) & 0xFF, (abs >>> 8) & 0xFF, abs & 0xFF);
      prev = data[i + 3];
      i += 4;
    } else {
      rc.bit(p, pi, 0);
      prev = b;
    }
  }
  return { main: Uint8Array.from(main), call: Uint8Array.from(call), jump: Uint8Array.from(jump), rc: rc.finish() };
}

/** x86-like bytes thick with jump opcodes, ending in `tail`. */
function jumpy(seed, n, tail) {
  const pick = [0xE8, 0xE9, 0x0F, 0x85, 0x80, 0x8F, 0x90, 0x41, 0x00, 0xFF];
  const out = [];
  let x = seed >>> 0;
  for (let i = 0; i < n; i++) {
    x = (Math.imul(x, 1103515245) + 12345) >>> 0;
    out.push((x >>> 28) < 10 ? pick[(x >>> 28)] : (x >>> 16) & 0xFF);
  }
  return Uint8Array.from(out.concat(tail));
}

const bcj2Of = (s, outSize) => () => Filters.bcj2(s.main, s.call, s.jump, s.rc, { outSize });
const TAILS = [[0xE8], [0xE9], [0x0F, 0x80], [0x0F, 0x85], [0x0F, 0x8F], [0xE8, 1], [0xE8, 1, 2], [0xE8, 1, 2, 3], [0x0F, 0x84, 1, 2, 3], [0x41]];

test('hostile 7z: BCJ2 data with jumps, also as its last bytes, decodes clean in any read size', () => {
  let renorm = 0;
  for (let seed = 1; seed <= 60; seed++) {
    for (const tail of TAILS) {
      const data = jumpy(seed, 40 + seed * 7, tail);
      const conv = (i) => i < data.length - 8 && ((i * 2654435761) >>> 29) < 5;
      const s = bcj2Encode(data, conv, 'bit0');
      assert.ok(s.call.length + s.jump.length > 0, 'some jumps are converted');
      const got = every(bcj2Of(s, data.length), `seed ${seed}, tail ${tail}`);
      assert.equal(got.error, null, `seed ${seed}, tail ${tail}: ${got.error && got.error.message}`);
      assert.ok(got.bytes.equals(Buffer.from(data)), `seed ${seed}, tail ${tail}`);
      // The last bit left uncoded: the same streams, or one range-coder
      // byte short (the cases a decoder that skips the bit calls corrupt).
      const skip = bcj2Encode(data, conv, 'skip');
      if (Buffer.from(skip.rc).equals(Buffer.from(s.rc))) continue;
      renorm++;
      stops(bcj2Of(skip, data.length), 'corrupt', /range coder stream ends early/, `seed ${seed}, tail ${tail}, skip`);
    }
  }
  assert.ok(renorm >= 10, `${renorm} streams need the last bit's byte`);
});

test('hostile 7z: a BCJ2 stream that ends otherwise than 7-Zip 26 ends it is corrupt', () => {
  const set = (b, i, v) => { const x = Uint8Array.from(b); x[i] = v; return x; };
  for (let seed = 1; seed <= 40; seed++) {
    for (const tail of TAILS) {
      const data = jumpy(seed, 30 + seed * 5, tail);
      const conv = (i) => i < data.length - 8 && ((i * 2654435761) >>> 29) < 5;
      const s = bcj2Encode(data, conv, 'bit0');
      const what = `seed ${seed}, tail ${tail}`;
      const bad = [
        ['range coder one byte short', Object.assign({}, s, { rc: s.rc.subarray(0, s.rc.length - 1) }), /range coder stream ends early/],
        ['range coder one byte more', Object.assign({}, s, { rc: Uint8Array.from([...s.rc, 0]) }), /range coder stream goes on/],
        ['first range-coder byte not 0', Object.assign({}, s, { rc: set(s.rc, 0, 1 << (seed % 8)) }), /does not start with a 0 byte/],
        ['range coder not 0 at its end', Object.assign({}, s, { rc: set(s.rc, s.rc.length - 1, s.rc[s.rc.length - 1] ^ (1 + seed)) }), null],
      ];
      const lastJ = tail.length === 1 ? tail[0] !== 0x41 : tail.length === 2 && tail[0] === 0x0F;
      if (lastJ) bad.push(['the last jump converted', bcj2Encode(data, conv, 'bit1'), null]);
      for (const [label, b, re] of bad) stops(bcj2Of(b, data.length), 'corrupt', re, `${what}: ${label}`);
    }
  }
  // A jump converted near the end: its 4 address bytes must fit in the
  // output. 7-Zip 26 opens k = 5 and 6, refuses 1 to 4.
  for (const op of [0xE8, 0xE9]) {
    for (let k = 1; k <= 6; k++) {
      const rc = new RangeEncoder();
      rc.bit(new Uint16Array(258).fill(1024), op === 0xE8 ? 0x41 : 256, 1);
      const side = Uint8Array.of(0, 0, 0, 0x10);
      const tail = new Uint8Array(Math.max(0, k - 5)).fill(0x41);
      const s = { main: Uint8Array.from([...new Uint8Array(24 - k).fill(0x41), op, ...tail]), rc: rc.finish(),
        call: op === 0xE8 ? side : new Uint8Array(0), jump: op === 0xE9 ? side : new Uint8Array(0) };
      const got = every(bcj2Of(s, 24), `${op.toString(16)} at ${k} from the end`);
      if (k >= 5) { assert.equal(got.error, null, `${k}: ${got.error && got.error.message}`); continue; }
      assert.equal(got.error && got.error.code, 'corrupt', `${k}`);
      assert.match(got.error.message, /jump address goes on past the declared output/);
    }
  }
});

/** The first folder of a 7z whose header is plain, decoded as a file
 *  list's folder is (SevenZRenderer._decodeFolder). */
function firstFolder(arc) {
  const R = ctx._SevenZReader;
  const dv = new DataView(arc.buffer, arc.byteOffset);
  const nho = Number(dv.getBigUint64(12, true)), nhs = Number(dv.getBigUint64(20, true));
  const hdr = arc.subarray(32 + nho, 32 + nho + nhs);
  const reader = new R({ archive: arc, rangeLimit: nho, cap: 100, decode: () => ({ stop: 'unsupported' }) });
  const c = new ctx._SevenZCursor(hdr, 0, hdr.length);
  assert.equal(c.id(), R.ID.kHeader);
  assert.equal(c.id(), R.ID.kMainStreamsInfo);
  const si = reader.readStreamsInfo(c, [], 64);
  return new ctx.SevenZRenderer()._decodeFolder(si, 0, arc, {});
}

/** The folder of a 7z whose file list is encoded (V.build7z), decoded as
 *  the file list's folder is, under a file-list budget of `cap` bytes. */
function firstFolderAt(arc, cap) {
  const R = ctx._SevenZReader;
  const dv = new DataView(arc.buffer, arc.byteOffset);
  const nho = Number(dv.getBigUint64(12, true)), nhs = Number(dv.getBigUint64(20, true));
  const hdr = arc.subarray(32 + nho, 32 + nho + nhs);
  const reader = new R({ archive: arc, rangeLimit: nho, cap: 100, decode: () => ({ stop: 'unsupported' }) });
  const c = new ctx._SevenZCursor(hdr, 0, hdr.length);
  assert.equal(c.id(), R.ID.kEncodedHeader);
  const si = reader.readStreamsInfo(c, null, 2);
  const r = new ctx.SevenZRenderer();
  r._headerBudget = { load: null, budget: new CodecBudget(cap, { label: 'the file list' }), deadline: Date.now() + 60000 };
  return r._decodeFolder(si, 0, arc, {});
}

test('hostile 7z: BCJ2 streams 7-Zip 26 wrote that end in a jump decode clean', () => {
  // tests/fixtures/codecs/README.md says how each was made.
  const x86 = [];
  for (let i = 0; i < 12; i++) {
    x86.push(0x55, 0x89, 0xE5, 0xE8);
    const rel = -x86.length - 4 + 16 * (i % 5);
    x86.push(rel & 0xFF, (rel >> 8) & 0xFF, (rel >> 16) & 0xFF, (rel >> 24) & 0xFF, 0x90, 0x90, 0xE9, 32, 0, 0, 0, 0x0F, 0x84, 8, 0, 0, 0);
  }
  x86.push(0xC3, 0x0F, 0x85);
  for (const [file, data] of [['7z-bcj2-e8x10.7z', new Uint8Array(10).fill(0xE8)], ['7z-bcj2-bzip2-e8x24.7z', new Uint8Array(24).fill(0xE8)],
    ['7z-bcj2-x86-jcc-end.7z', Uint8Array.from(x86)]]) {
    const r = firstFolder(V.bytesOf(file));
    assert.equal(r.stop, undefined, `${file}: ${r.why}`);
    assert.ok(Buffer.from(r.bytes).equals(Buffer.from(data)), file);
  }
  // A file list whose times are an additional stream in BCJ2 (24 x E8).
  const p = new ctx.SevenZRenderer()._parse(V.bytesOf('7z-bcj2-mtimes.7z'));
  assert.equal(p.headerDamage, undefined, p.headerDamage);
  assert.deepEqual(p.files.map((f) => f.path), ['a', 'b', 'c']);
});

test('hostile bzip2: a file list of exactly its budget is whole; one byte more is over it', () => {
  // The stream's end is read after its last byte: a spent budget is over
  // only when a byte is still to come.
  const inner = V.bytesOf('7z-inner-header.bin');
  const L = inner.length;
  const s = C.stream({ blocks: [{ data: inner }] });
  const two = C.stream({ blocks: [{ data: inner.subarray(0, L >> 1) }, { data: inner.subarray(L >> 1) }] });
  for (const [label, bz] of [['one block', s], ['two blocks', two]]) {
    for (const [cap, code] of [[L - 1, 'budget'], [L, null], [L + 1, null]]) {
      const got = every(() => Bzip2.decoder(bz, { budget: new CodecBudget(cap) }), `${label}, ${cap}`);
      assert.equal(got.error && got.error.code, code, `${label}, budget ${cap}: ${got.error && got.error.message}`);
      assert.equal(got.bytes.length, Math.min(cap, L));
    }
  }
  const v = V.vec('7z-hdr.bzip2');
  const arcs = [
    ['BZip2', V.build7z([V.bytesOf(v.file)], V.chain([{ id: '040202', props: '' }], [v.size]), { crc: V.crc32(inner) })],
    ['BCJ2 + BZip2', bcj2Archive('main', (d) => C.stream({ blocks: [{ data: d }] }))],
  ];
  for (const [label, arc] of arcs) {
    for (const [cap, stop] of [[L - 1, 'budget'], [L, undefined], [L + 1, undefined]]) {
      const r = new ctx.SevenZRenderer();
      r._headerBudget = { load: null, budget: new CodecBudget(cap, { label: 'the file list' }), deadline: Date.now() + 60000 };
      const p = r._parse(arc);
      assert.equal(p.encodedHeaderStop, stop, `${label}, budget ${cap}: ${p.encodedHeaderDecodeError}`);
      if (!stop) assert.equal(p.headerDamage, undefined, `${label}, budget ${cap}`);
    }
  }
});

// ── A spent budget and what gives no byte ─────────────────────────────────
// libbzip2 writes a run of exactly four equal bytes as the four and a count
// of 0. After the fourth byte that count, the block's end and the stream's
// end give no byte: a budget spent by the fourth is not over.

/** `head` then four equal bytes `b` (a run of exactly four: head must not end in b). */
const endsInFour = (head, b) => Uint8Array.from([...head, b, b, b, b]);

test('hostile bzip2: a stream whose output ends in a run of exactly four is whole at exactly its budget', () => {
  const datas = [endsInFour([], 0x61), endsInFour([0x78], 0x61), endsInFour(Buffer.from('a list'), 0),
    endsInFour([7, 7, 7, 7, 7, 7, 7, 1], 7), endsInFour(Uint8Array.from({ length: 3000 }, (_, i) => (i * 13) & 0x7F), 0xFF)];
  const cat = (...xs) => Uint8Array.from(Buffer.concat(xs.map((x) => Buffer.from(x))));
  let runs = 0;
  for (const d of datas) {
    const shapes = [
      ['one block', [{ data: d }], d],
      ['two blocks, each ending so', [{ data: d }, { data: d }], cat(d, d)],
    ];
    // Randomised: shorter than the walk's first flipped byte (the 618th).
    if (d.length < 600) shapes.push(['randomised', [{ data: d, rand: 1 }], d]);
    for (const [label, blocks, out] of shapes) {
      const bz2 = C.stream({ blocks });
      const ns = C.stream({ framing: 'nsis', blocks: blocks.map((b) => ({ data: b.data })) });
      const makers = [['decoder', (o) => Bzip2.decoder(bz2, o)], ['single', (o) => Bzip2.single(bz2, o)],
        ['two streams', (o) => Bzip2.decoder(cat(bz2, bz2), o), cat(out, out)], ['nsis', (o) => Bzip2.nsis(ns, o)]];
      for (const [how, mk, whole] of makers) {
        const want = whole || out;
        const n = want.length;
        for (const [cap, code] of [[n - 1, 'budget'], [n, null], [n + 1, null]]) {
          const what = `${d.length} bytes, ${label}, ${how}, budget ${cap}`;
          const got = every(() => mk({ budget: new CodecBudget(cap) }), what);
          assert.equal(got.error && got.error.code, code, `${what}: ${got.error && got.error.message}`);
          assert.ok(got.bytes.equals(Buffer.from(want.subarray(0, Math.min(cap, n)))), what);
          runs++;
        }
      }
    }
  }
  assert.equal(runs, (4 * 3 + 2) * 4 * 3);
  // What is consumed without a byte is still work for the clock: 200,000
  // empty streams after a spent budget are read, and a deadline already
  // past stops them.
  const d = endsInFour([1], 0);
  const many = cat(C.stream({ blocks: [{ data: d }] }), C.repeat(C.stream({ blocks: [] }), 200000));
  const free = V.drain(Bzip2.decoder(many, { budget: new CodecBudget(d.length) }));
  assert.equal(free.error, null);
  assert.ok(free.bytes.equals(Buffer.from(d)));
  const late = V.drain(Bzip2.decoder(many, { budget: new CodecBudget(d.length), deadline: Date.now() - 1 }));
  assert.equal(late.error && late.error.code, 'time');
});

/** The inner header with its last name ending in U+0101: the list then
 *  ends 01 01 00 00 00 00, a run of exactly four. */
function innerEndingInFour() {
  const inner = Uint8Array.from(V.bytesOf('7z-inner-header.bin'));
  const L = inner.length;
  assert.deepEqual([...inner.subarray(L - 6)], [0x64, 0, 0, 0, 0, 0]);
  inner[L - 6] = 1; inner[L - 5] = 1;
  return inner;
}

test('hostile bzip2: a file list that ends in a run of exactly four is whole at exactly its budget', () => {
  const inner = innerEndingInFour();
  const L = inner.length;
  const s = (d) => C.stream({ blocks: [{ data: d }] });
  const rc = new RangeEncoder().finish();
  const none = new Uint8Array(0);
  const bz = { id: '040202', props: '', nIn: 1, nOut: 1 };
  const arcs = [
    ['BZip2', V.build7z([s(inner)], V.chain([bz], [L]), { crc: V.crc32(inner) })],
    ['BCJ + BZip2', V.build7z([s(inner)], V.chain([{ id: '03030103' }, bz], [L, L]), { crc: V.crc32(inner) })],
    ['BCJ2 + BZip2', V.build7z([none, none, rc, s(inner)], { coders: [{ id: '0303011b', props: '', nIn: 4, nOut: 1 }, bz],
      bindPairs: [[0, 1]], packed: [1, 2, 3, 4], unpackSizes: [L, L] }, { crc: V.crc32(inner) })],
  ];
  for (const [label, arc] of arcs) {
    for (const [cap, stop] of [[L - 1, 'budget'], [L, undefined], [L + 1, undefined]]) {
      const r = new ctx.SevenZRenderer();
      r._headerBudget = { load: null, budget: new CodecBudget(cap, { label: 'the file list' }), deadline: Date.now() + 60000 };
      const p = r._parse(arc);
      assert.equal(p.encodedHeaderStop, stop, `${label}, budget ${cap}: ${p.encodedHeaderDecodeError}`);
      if (stop) continue;
      assert.equal(p.headerDamage, undefined, `${label}, budget ${cap}`);
      assert.deepEqual(p.files.map((f) => f.path), ['readme.txt', 'bin/tool.exe', 'docs/notes.m\u0101']);
    }
  }
});

test('hostile 7z: BZip2 on BCJ2\'s call, jump and range-coder inputs is whole at exactly its budget', () => {
  // x86-like bytes whose last converted call and jump have the absolute
  // addresses 41414141 and 42424242: the call and jump streams end in a
  // run of exactly four. The range coder's stream ends as it ends.
  const data = Array.from(jumpy(7, 300, [0x90]));
  const at = (op, abs) => { const i = data.length + 1; data.push(op, ...[0, 8, 16, 24].map((k) => (((abs - i - 4) >>> 0) >>> k) & 0xFF)); return data.length - 5; };
  const ce = at(0xE8, 0x41414141), je = at(0xE9, 0x42424242);
  data.push(0x90, 0xC3);
  const conv = (i) => i === ce || i === je || (i < 290 && ((i * 2654435761) >>> 29) < 5);
  const enc = bcj2Encode(Uint8Array.from(data), conv, 'bit0');
  const runOf4 = (b, v) => b.length > 4 && b[b.length - 5] !== v && b.subarray(b.length - 4).every((x) => x === v);
  assert.ok(runOf4(enc.call, 0x41) && runOf4(enc.jump, 0x42), 'the side streams end in a run of exactly four');
  const ins = [enc.main, enc.call, enc.jump, enc.rc];
  const bz = { id: '040202', props: '', nIn: 1, nOut: 1 };
  const B2 = { id: '0303011b', props: '', nIn: 4, nOut: 1 };
  // (A file list's folder has at most 4 coders: BZip2 on three inputs.)
  for (const which of [[1], [2], [3], [1, 2, 3], [0, 1, 3]]) {
    // BCJ2's inputs 0..3, a BZip2 coder (outputs 1..) on each of `which`.
    const folder = { coders: [B2], bindPairs: [], packed: [], unpackSizes: [data.length] };
    const packs = [];
    for (let i = 0; i < 4; i++) {
      if (!which.includes(i)) continue;
      folder.coders.push(bz);
      folder.bindPairs.push([i, folder.coders.length - 1]);
      folder.unpackSizes.push(ins[i].length);
    }
    let next = 4;
    for (let i = 0; i < 4; i++) {
      const coded = which.includes(i);
      folder.packed.push(coded ? next++ : i);
      packs.push(coded ? C.stream({ blocks: ins[i].length ? [{ data: ins[i] }] : [] }) : ins[i]);
    }
    const n = which.reduce((t, i) => t + ins[i].length, 0);
    const arc = V.build7z(packs, folder, { crc: V.crc32(Uint8Array.from(data)) });
    for (const [cap, stop] of [[n - 1, 'budget'], [n, undefined], [n + 1, undefined]]) {
      const got = firstFolderAt(arc, cap);
      assert.equal(got.stop, stop, `BZip2 on inputs ${which}, budget ${cap}: ${got.why}`);
      if (!stop) assert.ok(Buffer.from(got.bytes).equals(Buffer.from(data)), `inputs ${which}, budget ${cap}`);
    }
  }
});

test('hostile 7z: a coder output that feeds another with no usable size is read as 7-Zip 26 reads it', () => {
  // A size of 2^53 bytes or more is read as none. 7-Zip 26, on each shape
  // (as a file list's folder, sizes 2^53 - 1 to 2^64 - 1): into or out of
  // BCJ2 it does not open the archive; Copy over a coder lists the files
  // and reports a header error (Copy stops at its own size); a BCJ-type or
  // Delta filter over a coder
  // other than BCJ2 opens it cleanly, whatever that size.
  const inner = V.bytesOf('7z-inner-header.bin');
  const L = inner.length;
  const none = new Uint8Array(0), rc = new RangeEncoder().finish();
  const s = (d) => C.stream({ blocks: d.length ? [{ data: d }] : [] });
  const delta = (d) => d.map((b, i) => (b - (i ? d[i - 1] : 0)) & 0xFF);
  const one = (id, props) => ({ id, props: props || '', nIn: 1, nOut: 1 });
  const COPY = one('00'), BZ = one('040202'), DELTA = one('03', '00'), BCJ = one('03030103'), ARM = one('03030501');
  const B2 = { id: '0303011b', props: '', nIn: 4, nOut: 1 };
  const two = (outer, inner2, packs) => (size) => ({ folder: V.chain([outer, inner2], [L, size]), packs });
  const shapes = {
    'Copy over BCJ2': ['refused', (size) => ({ folder: { coders: [COPY, B2], bindPairs: [[0, 1]], packed: [1, 2, 3, 4], unpackSizes: [L, size] }, packs: [inner, none, none, rc] })],
    'BCJ over BCJ2': ['refused', (size) => ({ folder: { coders: [BCJ, B2], bindPairs: [[0, 1]], packed: [1, 2, 3, 4], unpackSizes: [L, size] }, packs: [inner, none, none, rc] })],
    'Delta over BCJ2': ['refused', (size) => ({ folder: { coders: [DELTA, B2], bindPairs: [[0, 1]], packed: [1, 2, 3, 4], unpackSizes: [L, size] }, packs: [delta(inner), none, none, rc] })],
    'BCJ2 over BZip2 (main)': ['refused', (size) => ({ folder: { coders: [B2, BZ], bindPairs: [[0, 1]], packed: [1, 2, 3, 4], unpackSizes: [L, size] }, packs: [none, none, rc, s(inner)] })],
    'BCJ2 over BZip2 (call)': ['refused', (size) => ({ folder: { coders: [B2, BZ], bindPairs: [[1, 1]], packed: [0, 2, 3, 4], unpackSizes: [L, size] }, packs: [inner, none, rc, s(none)] })],
    'BCJ2 over Copy (range coder)': ['refused', (size) => ({ folder: { coders: [B2, COPY], bindPairs: [[3, 1]], packed: [0, 1, 2, 4], unpackSizes: [L, size] }, packs: [inner, none, none, rc] })],
    'Copy over BZip2': ['listed', two(COPY, BZ, [s(inner)])],
    'Copy over Delta': ['listed', two(COPY, DELTA, [delta(inner)])],
    'Copy over BCJ': ['listed', two(COPY, BCJ, [inner])],
    'Copy over Copy': ['listed', two(COPY, COPY, [inner])],
    'BCJ over BZip2': ['clean', two(BCJ, BZ, [s(inner)])],
    'Delta over BZip2': ['clean', two(DELTA, BZ, [s(delta(inner))])],
    'ARM over Copy': ['clean', two(ARM, COPY, [inner])],
  };
  const names = ['readme.txt', 'bin/tool.exe', 'docs/notes.md'];
  for (const [label, [want, mk]] of Object.entries(shapes)) {
    // The size it really gives: read clean, as 7-Zip reads it.
    const exact = label.includes('(call)') ? 0 : label.includes('(range coder)') ? rc.length : L;
    const ok = mk(exact);
    const p0 = new ctx.SevenZRenderer()._parse(V.build7z(ok.packs, ok.folder, { crc: V.crc32(inner) }));
    assert.equal(p0.encodedHeaderStop, undefined, `${label}, exact: ${p0.encodedHeaderDecodeError}`);
    assert.deepEqual(p0.files.map((f) => f.path), names, `${label}, exact`);
    for (const size of [2n ** 53n, 2n ** 53n + 1n, 2n ** 60n, 2n ** 64n - 1n]) {
      const what = `${label}, declared ${size}`;
      const { folder, packs } = mk(size);
      const p = new ctx.SevenZRenderer()._parse(V.build7z(packs, folder, { crc: V.crc32(inner) }));
      if (want === 'clean') {
        assert.equal(p.encodedHeaderStop, undefined, `${what}: ${p.encodedHeaderDecodeError}`);
        assert.equal(p.headerDamage, undefined, what);
        assert.deepEqual(p.files.map((f) => f.path), names, what);
        continue;
      }
      if (want === 'refused') {
        assert.equal(p.encodedHeaderStop, 'corrupt', `${what}: ${p.encodedHeaderDecodeError}`);
        assert.match(p.encodedHeaderDecodeError, /coder's output has no declared size/, what);
        assert.equal(p.files.length, 0, what);
      } else {
        // Copy takes its own size and stops there; what is under it not
        // giving the 2^53 bytes it declares is the header error 7-Zip 26
        // reports (a warning: the list is read whole).
        assert.equal(p.encodedHeaderStop, undefined, `${what}: ${p.encodedHeaderDecodeError}`);
        assert.equal(p.headerDamageKind, 'warning', what);
        assert.match(p.headerDamage, /declares 2\^53 bytes or more and gives fewer/, what);
        assert.deepEqual(p.files.map((f) => f.path), names, what);
      }
    }
  }
  // The folder check alone: a size the caller does not know (-1), into or
  // out of BCJ2, is refused before anything is decoded.
  for (const [label, [want, mk]] of Object.entries(shapes)) {
    const { folder } = mk(-1);
    const bad = SevenZFolder.check(Object.assign({}, folder, { coders: folder.coders.map((c) => Object.assign({}, c, { props: V.hex(c.props) })) }));
    assert.equal(bad ? bad.code : null, want === 'refused' ? 'corrupt' : null, label);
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
