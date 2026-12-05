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

const ROOT = path.resolve(__dirname, '..', '..');
const FILES = ['src/constants.js', 'src/archive-budget.js', 'src/inner-files.js', 'src/archive-analysis.js',
  'src/codecs/codec-budget.js', 'src/codecs/lzma.js', 'src/codecs/filters.js', 'src/codecs/xz.js',
  'src/codecs/sevenz-folder.js', 'src/renderers/seven7-renderer.js'];
globalThis.window = globalThis;
vm.runInThisContext(FILES.map((f) => fs.readFileSync(path.join(ROOT, f), 'utf8')).join('\n;\n')
  + '\n;Object.assign(globalThis, { SevenZRenderer, CodecBudget, Xz, SevenZFolder, PARSER_LIMITS });', { filename: 'loupe-codecs.js' });
const { SevenZRenderer, CodecBudget, Xz, SevenZFolder } = globalThis;

const MiB = 1024 * 1024;
const peak = () => process.resourceUsage().maxRSS * 1024;

function parse(bytes) {
  const load = new CodecBudget();
  globalThis.app = { _decodeBudget: load, _archiveBudget: null };
  const p = new SevenZRenderer()._parse(bytes);
  return { files: p.files.length, stop: p.encodedHeaderStop || null, damage: p.headerDamage || null, decoded: load.used };
}

function drain(s) {
  let n = 0, c;
  while ((c = s.read(1 << 20)) !== null) n += c.length;
  return { out: n, error: s.error && s.error.code };
}

const SCENARIOS = {
  // An encoded-header record of a million Copy folders, 3 bytes each.
  'folders-1m': () => {
    const nf = 1000000;
    const rec = A.cat([Uint8Array.of(0x17, 0x06, 0x00, 0x01, 0x09, 0x01, 0x00, 0x07, 0x0B, ...A.num(nf), 0x00),
      new Uint8Array(nf * 3).map((_, i) => [0x01, 0x01, 0x00][i % 3]), Uint8Array.of(0x0C), new Uint8Array(nf).fill(1), Uint8Array.of(0, 0)]);
    const arc = A.archive([Uint8Array.of(1)], rec);
    return () => parse(arc);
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
  // A 16 MiB plain header: kFolder count 2^40 (external), kNumUnPackStream.
  'lenient-16m': () => {
    const body = A.cat([Uint8Array.of(0x01, 0x04, 0x07, 0x0B, ...A.num(Math.pow(2, 40)), 0x01, 0x00, 0x00, 0x08, 0x0D), new Uint8Array(16 * MiB)]);
    const arc = A.plain(body);
    return () => parse(arc);
  },
  // A plain header: 10,000 files, then a million empty kEmptyStream records.
  'records-1m': () => {
    const n = 1000000;
    const recs = A.cat([Uint8Array.of(0x01, 0x05, ...A.num(10000)), new Uint8Array(2 * n).map((_, i) => (i % 2 ? 0 : 0x0E)), Uint8Array.of(0, 0)]);
    const arc = A.plain(recs);
    return () => parse(arc);
  },
  // The same, LZMA-coded in a few hundred bytes (an encoded header).
  'records-1m-encoded': () => {
    const n = 1000000;
    const arc = A.encoded([Uint8Array.of(0x01, 0x05, ...A.num(10000), 0x0E, 0x00), { dist: 1, len: 2 * (n - 1) }, Uint8Array.of(0, 0)], { ring: 4096 }).bytes;
    return () => parse(arc);
  },
  // The most a file list costs: 64 MiB declared, decoded to the 16 MiB cap
  // and read by the lenient reader (the 2^40-folder shape above).
  'header-at-cap': () => {
    const head = Uint8Array.of(0x01, 0x04, 0x07, 0x0B, ...A.num(Math.pow(2, 40)), 0x01, 0x00, 0x00, 0x08, 0x0D, 0x00);
    const arc = A.encoded([head, { dist: 0, len: 64 * MiB - head.length }], { ring: 4096 }).bytes;
    return () => parse(arc);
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
