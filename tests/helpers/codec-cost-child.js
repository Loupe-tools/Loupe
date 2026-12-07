'use strict';
// codec-cost-child.js SCENARIO — time and memory of one hostile input, in
// plain Node: the codecs and the 7z renderer are run in this process's own
// global context (vm.runInThisContext), not in the unit tests' sandbox,
// whose global lookups make hot loops many times slower. Builds its input
// (tests/helpers/codec-attack.js), then runs it once and prints one JSON
// line: { ms, grewMb, ...what it found }. `grewMb` is how far the peak
// resident memory rose during the run, over the peak before it.
// codecs-cost.test.js runs each scenario in a child of its own.

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const A = require('./codec-attack.js');
const S = require('./sevenz-craft.js');
const B = require('./bzip2-craft.js');

const ROOT = path.resolve(__dirname, '..', '..');
const FILES = ['src/constants.js', 'src/archive-budget.js', 'src/inner-files.js', 'src/archive-analysis.js',
  'src/codecs/codec-budget.js', 'src/codecs/lzma.js', 'src/codecs/filters.js', 'src/codecs/xz.js',
  'src/codecs/bzip2.js', 'src/codecs/inflate.js', 'src/codecs/sevenz-folder.js', 'src/renderers/seven7-renderer.js', 'src/renderers/sevenz-members.js'];
globalThis.window = globalThis;
vm.runInThisContext(FILES.map((f) => fs.readFileSync(path.join(ROOT, f), 'utf8')).join('\n;\n')
  + '\n;Object.assign(globalThis, { SevenZRenderer, CodecBudget, Codecs, Lzma, Filters, Xz, Bzip2, SevenZFolder, PARSER_LIMITS });', { filename: 'loupe-codecs.js' });
const { SevenZRenderer, CodecBudget, Codecs, Lzma, Filters, Xz, Bzip2, SevenZFolder, PARSER_LIMITS } = globalThis;

const MiB = 1024 * 1024;
const peak = () => process.resourceUsage().maxRSS * 1024;
const held = () => { const m = process.memoryUsage(); return m.heapUsed + m.arrayBuffers; };

/** Starts watching what the codecs hold: every `period` + 1 clock polls of
 *  any stream (65,536 by default), a collection (when exposed) and a
 *  sample. Returns a function that takes a last sample and gives the peak
 *  over the start, in bytes. A collection takes milliseconds: a decode
 *  under a deadline samples less often, or the samples spend its time. */
function watchHeld(period) {
  const mask = period || 0xFFFF;
  const gc = typeof global.gc === 'function' ? global.gc : () => {};
  // Twice, here and at each sample: V8 frees a dead ArrayBuffer's memory
  // after the collection that finds it, on another thread; a second
  // collection waits for that. Otherwise the setup's garbage counts in the
  // base (hiding what the run holds) and dead slices count in a sample.
  gc(); gc();
  const base = held();
  let top = 0, calls = 0;
  const proto = Codecs.Stream.prototype;
  const poll = proto._poll;
  proto._poll = function () {
    if ((++calls & mask) === 0) { gc(); gc(); top = Math.max(top, held() - base); }
    return poll.call(this);
  };
  return () => { proto._poll = poll; gc(); gc(); return Math.max(top, held() - base); };
}

function parse(bytes) {
  const load = new CodecBudget();
  globalThis.app = { _decodeBudget: load, _archiveBudget: null };
  const top = watchHeld(0xFFFFF);
  const p = new SevenZRenderer()._parse(bytes);
  const peakHeldMb = Math.round(top() / MiB);
  return { peakHeldMb, files: p.files.length, stop: p.encodedHeaderStop || null, damage: p.headerDamage || null, kind: p.headerDamageKind || null, decoded: load.used };
}

function drain(s) {
  let n = 0, c;
  while ((c = s.read(1 << 20)) !== null) n += c.length;
  return { out: n, error: s.error && s.error.code };
}

const SCENARIOS = {
  // An encoded-header record of Copy folders (5 bytes each with its packed
  // stream and size) over as many empty packed streams, as many as the
  // file list's cap lets the record hold (3,355,439): read, then refused
  // (a file list is one folder).
  // A quarter of the record is timed in the same process, the two read in
  // turn twice and each one's faster time kept, so that a pause of the
  // machine in one read is not taken for the record's cost: the test
  // bounds the whole against the quarter, on the machine it runs on.
  'folders-cap': () => {
    // The record: 11 bytes and the count twice, then 5 bytes a folder.
    const CAP = PARSER_LIMITS.SEVENZ_HEADER_BYTES;
    const nf = Math.floor((CAP - 11 - 2 * A.num(Math.floor(CAP / 5)).length) / 5);
    const arcOf = (n) => A.archive([], A.cat([Uint8Array.of(0x17, 0x06, 0x00, ...A.num(n), 0x09), new Uint8Array(n), Uint8Array.of(0x00, 0x07, 0x0B, ...A.num(n), 0x00),
      new Uint8Array(n * 3).map((_, i) => [0x01, 0x01, 0x00][i % 3]), Uint8Array.of(0x0C), new Uint8Array(n).fill(1), Uint8Array.of(0, 0)]));
    const quarter = arcOf(Math.round(nf / 4)), arc = arcOf(nf);
    const recordBytes = arc.length - 32;
    // Timed in CPU time (this process's, all threads): other work on the
    // machine stretches the wall clock far more than it does this.
    const timed = (b) => {
      const t0 = process.hrtime.bigint(), c0 = process.cpuUsage();
      const r = parse(b);
      const c = process.cpuUsage(c0);
      r.ms = Math.round(Number(process.hrtime.bigint() - t0) / 1e6);
      r.cpuMs = Math.round((c.user + c.system) / 1000);
      return r;
    };
    return () => {
      const q = [], w = [];
      for (let k = 0; k < 2; k++) { q.push(timed(quarter)); w.push(timed(arc)); }
      const r = w[1];
      const best = (xs, key) => Math.min(...xs.map((x) => x[key]));
      return Object.assign(r, { folders: nf, recordBytes, cap: CAP, wholeMs: best(w, 'ms'), quarterMs: best(q, 'ms'),
        wholeCpuMs: best(w, 'cpuMs'), quarterCpuMs: best(q, 'cpuMs'), quarterDamage: q[1].damage });
    };
  },
  // An unknown coder with 31 inputs, each LZMA fed by an LZMA that gives
  // 64 MiB; and four such inputs under BCJ2 (a coder Loupe has).
  'inputs-31x64m': () => {
    const z = A.lzma([Uint8Array.of(0), { dist: 0, len: 64 * MiB - 1 }], 1 << 20, 4096).bytes;
    const k = 31;
    const lz = { id: '030101', props: '5d00001000', nIn: 1, nOut: 1 };
    const folder = { coders: [{ id: 'ff', props: '', nIn: k, nOut: 1 }].concat(Array(2 * k).fill(lz)),
      bindPairs: [], packed: [], unpackSizes: [1000].concat(Array(2 * k).fill(64 * MiB)) };
    for (let j = 1; j <= k; j++) folder.bindPairs.push([j - 1, j]);
    for (let j = 1; j <= k; j++) folder.bindPairs.push([k + j - 1, k + j]);
    for (let j = 0; j < k; j++) folder.packed.push(2 * k + j);
    const arc = A.archive(Array(k).fill(z), A.record(Array(k).fill(z), folder));
    const hex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
    const lzb = Object.assign({}, lz, { props: hex(lz.props) });
    const bcj = { coders: [{ id: '0303011b', props: new Uint8Array(0), nIn: 4, nOut: 1 }].concat(Array(8).fill(lzb)),
      bindPairs: [[0, 1], [1, 2], [2, 3], [3, 4], [4, 5], [5, 6], [6, 7], [7, 8]], packed: [8, 9, 10, 11],
      unpackSizes: [1000].concat(Array(8).fill(64 * MiB)) };
    return () => {
      const r = parse(arc);
      const budget = new CodecBudget();
      r.member = drain(SevenZFolder.open(bcj, Array(4).fill(z), { budget }));
      r.memberDecoded = budget.used;
      return r;
    };
  },
  // A 20 MiB plain header of 10 million empty archive properties: read to
  // the 16 MiB a file list is read to.
  'plain-20m': () => {
    const body = new Uint8Array(20 * MiB);
    body[0] = 0x01; body[1] = 0x02;
    for (let i = 2; i < body.length; i += 2) body[i] = 0x19;
    return () => parse(A.plain(body));
  },
  // A plain header: 10,000 files, then a million empty padding records.
  'records-1m': () => {
    const n = 1000000;
    const recs = A.cat([Uint8Array.of(0x01, 0x05, ...A.num(10000)), new Uint8Array(2 * n).map((_, i) => (i % 2 ? 0 : 0x19)), Uint8Array.of(0, 0)]);
    const arc = A.plain(recs);
    return () => parse(arc);
  },
  // The same, LZMA-coded in a few hundred bytes (an encoded header).
  'records-1m-encoded': () => {
    const n = 1000000;
    const arc = A.encoded([Uint8Array.of(0x01, 0x05, ...A.num(10000), 0x19, 0x00), { dist: 1, len: 2 * (n - 1) }, Uint8Array.of(0, 0)], { ring: 4096 }).bytes;
    return () => parse(arc);
  },
  // The most a file list costs: 64 MiB declared, decoded to the 16 MiB cap
  // and read through (empty archive properties, two bytes each).
  'header-at-cap': () => {
    const head = Uint8Array.of(0x01, 0x02, 0x19, 0x00);
    const arc = A.encoded([head, { dist: 1, len: 64 * MiB - head.length }], { ring: 4096 }).bytes;
    return () => parse(arc);
  },
  // A file list of 14 million bytes stored as 14 million one-byte LZMA2
  // chunks (a 56 MB archive 7-Zip opens): it costs bytes, not an array a
  // chunk.
  'onebyte-header': () => {
    const arc = S.encode(S.paddedList(14e6), { method: 'lzma2', chunk: 1 });
    return () => parse(arc);
  },
  // The same shape one stage in: LZMA fed by LZMA2 of one-byte chunks,
  // the LZMA2 stage (1 MB) held whole by the LZMA coder.
  'onebyte-stage': () => {
    const s = S.copyStreams([Uint8Array.of(1)]);
    const rnd = new Uint8Array(1 << 20);
    for (let i = 0, x = 1; i < rnd.length; i++) { x = (x * 1103515245 + 12345) >>> 0; rnd[i] = x >>> 24; }
    const hdr = S.cat([[0x01, 0x02, 0x1A], S.num(rnd.length), rnd, [0x00, 0x04], s.info, [0x05, 0x01],
      S.rec(0x11, S.namesBody(['evil.exe'])), [0x00, 0x00]]);
    const z = A.lzma([hdr], 1 << 16);
    const stage = S.lzma2Stored(z.bytes, 1);
    const folder = { coders: [{ id: '030101', props: A.hexOf(z.props), nIn: 1, nOut: 1 }, { id: '21', props: '10', nIn: 1, nOut: 1 }],
      bindPairs: [[0, 1]], packed: [1], unpackSizes: [hdr.length, z.bytes.length] };
    const arc = A.archive([s.pack, stage], A.record([stage], folder, { crc: S.crc32(hdr), packPos: s.pack.length }));
    return () => parse(arc);
  },
  // Heap held per decoded byte, for input cut as finely as each format
  // allows: heap and array buffers sampled after a collection every 65,536
  // clock polls of any stream (`node --expose-gc`), peak over the start.
  // HEAP_CASE picks the case (one per process: no other case's garbage).
  'heap-per-byte': () => {
    const n = 8 * MiB;
    const l2 = new Uint8Array(4 * n + 1);
    // Bytes under 0xE8 and no 0x0F 0x8x: nothing for BCJ2 to convert.
    for (let i = 0; i < n; i++) { l2[4 * i] = i ? 2 : 1; l2[4 * i + 3] = i % 200; }
    const xz = A.xzStoredBlocks(2000000);
    const lz2 = () => Lzma.lzma2(l2, { dictProp: 16 });
    // bzip2 cut as finely as it goes: 2 million one-byte blocks in one
    // stream, a million one-byte streams; and a run-length bomb (one byte
    // of input gives a million) read to a 64 MiB budget.
    const bzBlocks = process.env.HEAP_CASE === 'bz2-1byte-blocks' ? B.repeatBlocks({ data: [65] }, 2000000, { level: 1 }) : null;
    const bzStreams = process.env.HEAP_CASE === 'bz2-1byte-streams' ? B.repeat(B.stream({ blocks: [{ data: [66] }] }), 1000000) : null;
    const bzBomb = B.stream({ blocks: Array.from({ length: 2 }, () => ({ periodic: { unit: [97, 97, 97, 97, 255], times: 180000 } })) });
    const cases = {
      'lzma2-1byte-chunks': lz2,
      'xz-1byte-blocks': () => Xz.decoder(xz),
      'delta-over-chunks': () => Filters.delta(lz2(), { distance: 1 }),
      'bcj-over-chunks': () => Filters.x86(lz2(), {}),
      'folder-stage-chunks': () => SevenZFolder.open({ coders: [{ id: '00', props: new Uint8Array(0), nIn: 1, nOut: 1 },
        { id: '21', props: Uint8Array.of(16), nIn: 1, nOut: 1 }], bindPairs: [[0, 1]], packed: [1], unpackSizes: [n, n] }, [l2], {}),
      'bcj2-over-chunks': () => Filters.bcj2(lz2(), new Uint8Array(0), new Uint8Array(0), new Uint8Array(5), { outSize: n }),
      'bz2-1byte-blocks': () => Bzip2.decoder(bzBlocks),
      'bz2-1byte-streams': () => Bzip2.decoder(bzStreams),
      'bz2-bomb': () => Bzip2.decoder(bzBomb, { budget: new CodecBudget(64 * MiB) }),
    };
    const make = cases[process.env.HEAP_CASE];
    if (!make) throw new Error('HEAP_CASE: ' + Object.keys(cases).join(', '));
    return () => {
      const top = watchHeld();
      const r = Codecs.readAll(make(), Infinity);
      const peakHeld = top();
      return { case: process.env.HEAP_CASE, bytes: r.bytes.length, error: r.error && r.error.code, peakMb: +(peakHeld / MiB).toFixed(1), heldPerByte: +(peakHeld / Math.max(1, r.bytes.length)).toFixed(2) };
    };
  },
  // xz: a million blocks of one stored byte each, sizes not declared, with
  // a deadline 300 ms away; and 200,000 of them with none.
  'xz-1m-deadline': () => {
    const b = A.xzStoredBlocks(1000000);
    return () => drain(Xz.decoder(b, { deadline: Date.now() + 300, budget: new CodecBudget() }));
  },
  'xz-200k': () => {
    const b = A.xzStoredBlocks(200000);
    return () => drain(Xz.decoder(b, { budget: new CodecBudget() }));
  },
  // bzip2: a million one-byte blocks (23 MB), and a million empty streams
  // (14 MB), each under a deadline 300 ms away; 200,000 blocks with none.
  'bz2-1m-blocks-deadline': () => {
    const b = B.repeatBlocks({ data: [65] }, 1000000, { level: 1 });
    return () => Object.assign(drain(Bzip2.decoder(b, { deadline: Date.now() + 300, budget: new CodecBudget() })), { inMb: Math.round(b.length / MiB) });
  },
  'bz2-1m-streams-deadline': () => {
    const b = B.repeat(B.stream({ blocks: [] }), 1000000);
    return () => Object.assign(drain(Bzip2.decoder(b, { deadline: Date.now() + 300, budget: new CodecBudget() })), { inMb: Math.round(b.length / MiB) });
  },
  'bz2-200k-blocks': () => {
    const b = B.repeatBlocks({ data: [65] }, 200000, { level: 1 });
    return () => drain(Bzip2.decoder(b, { budget: new CodecBudget() }));
  },
  // The costliest block per input byte found: 900,000 symbols that each
  // move the 256th byte to the front, in 115 KB; ten of them as streams.
  'bz2-mtf-worst': () => {
    const last = new Uint8Array(900000);
    for (let i = 0; i < last.length; i++) last[i] = i & 255;
    const one = B.stream({ blocks: [{ last, origPtr: 0 }] });
    const b = B.repeat(one, 10);
    return () => {
      // A few hundred polls in all: a sample every four.
      const top = watchHeld(0x3);
      const r = drain(Bzip2.decoder(b, { budget: new CodecBudget() }));
      return Object.assign(r, { inKb: Math.round(b.length / 1024), peakHeldMb: +(top() / MiB).toFixed(1) });
    };
  },
  // A block whose code-length section never ends (+1, -1, … for 128 MB),
  // in both framings: one read() under a deadline 100 ms away.
  'bz2-lens-deadline': () => {
    const b = B.endlessLengths(128 * MiB);
    const n = B.endlessLengths(128 * MiB, 'nsis');
    const one = (s) => {
      const t0 = process.hrtime.bigint();
      const c = s.read(1 << 20);
      return { readMs: Math.round(Number(process.hrtime.bigint() - t0) / 1e6), out: c ? c.length : 0, error: s.error && s.error.code };
    };
    return () => ({
      bzip2: one(Bzip2.decoder(b, { deadline: Date.now() + 100 })),
      nsis: one(Bzip2.nsis(n, { deadline: Date.now() + 100 })),
      inMb: Math.round(b.length / MiB),
    });
  },
  // The costliest symbols found: 900,000 a block, each the 256th byte of
  // the move-to-front list and coded in 20 bits beside a 1-bit code (the
  // 10-bit lookup misses and the code is read bit by bit). Eight such
  // streams: the longest read() of 1 MiB with no deadline, and the first
  // read() under a deadline 1 ms away.
  'bz2-slow-symbols': () => {
    const last = new Uint8Array(900000);
    for (let i = 0; i < last.length; i++) last[i] = i & 255;
    const L = new Array(258).fill(20);
    L[0] = 1;
    const one = B.stream({ blocks: [{ last, origPtr: 0, lens: [L, L] }] });
    const b = B.repeat(one, 8);
    return () => {
      const timed = (s) => {
        const t0 = process.hrtime.bigint();
        const c = s.read(1 << 20);
        return { ms: Number(process.hrtime.bigint() - t0) / 1e6, c };
      };
      // A deadline on both (an hour away here): a stream's deadline field
      // holds a number past 2^31, and V8 drops optimised code once when an
      // object of the class first holds one, which is not the decoder's cost.
      const s = Bzip2.decoder(b, { budget: new CodecBudget(), deadline: Date.now() + 3600e3 });
      let maxReadMs = 0, out = 0, r;
      while ((r = timed(s)).c !== null) { out += r.c.length; maxReadMs = Math.max(maxReadMs, r.ms); }
      if (typeof global.gc === 'function') { global.gc(); global.gc(); }
      const d = Bzip2.decoder(b, { deadline: Date.now() + 1 });
      const first = timed(d);
      return { out, error: s.error && s.error.code, maxReadMs: Math.round(maxReadMs), inKb: Math.round(b.length / 1024),
        deadlineReadMs: Math.round(first.ms), deadlineOut: first.c ? first.c.length : 0, deadlineError: d.error && d.error.code };
    };
  },
  // A run-length bomb: 79 bytes, 93 MB, to a 64 MiB budget, read by read.
  'bz2-bomb': () => {
    const b = B.stream({ blocks: Array.from({ length: 2 }, () => ({ periodic: { unit: [97, 97, 97, 97, 255], times: 180000 } })) });
    return () => {
      // A few hundred polls in all: a sample every four.
      const top = watchHeld(0x3);
      const r = drain(Bzip2.decoder(b, { budget: new CodecBudget(64 * MiB) }));
      return Object.assign(r, { inBytes: b.length, peakHeldMb: +(top() / MiB).toFixed(1) });
    };
  },
};

const name = process.argv[2];
const make = SCENARIOS[name];
if (!make) { console.error('scenarios: ' + Object.keys(SCENARIOS).join(', ')); process.exit(2); }
const run = make();
const before = peak();
const t0 = process.hrtime.bigint();
const result = run();
const ms = Number(process.hrtime.bigint() - t0) / 1e6;
const grewMb = Math.max(0, peak() - before) / MiB;
process.stdout.write(JSON.stringify(Object.assign({ scenario: name, ms: Math.round(ms), grewMb: Math.round(grewMb) }, result)) + '\n');
