'use strict';
// ════════════════════════════════════════════════════════════════════════════
// targets/binary/codecs.fuzz.js
//
// Fuzz the codecs (src/codecs/): the first byte picks a decoder, the rest
// is its input. LZMA (.lzma, and raw with properties from the input),
// LZMA2, xz, each BCJ filter, Delta, BCJ2 over four slices of the input,
// and a 7-Zip archive through the 7z renderer (its encoded header goes
// through SevenZFolder). Every stream is read to its end in slices whose
// sizes also come from the input. Invariants: no throw; every chunk is
// 1..max bytes; output never passes the decode budget; a stop has a known
// code and a message, and the stream stays stopped with the same error.
// ════════════════════════════════════════════════════════════════════════════

const fs = require('node:fs');
const path = require('node:path');
const { defineFuzzTarget } = require('../../helpers/harness.js');

const CODES = new Set(['corrupt', 'truncated', 'window', 'budget', 'time', 'unsupported']);
const BUDGET = 4 * 1024 * 1024;
const MODES = ['alone', 'raw', 'lzma2', 'xz', 'filter', 'bcj2', '7z', 'delta'];

const fuzz = defineFuzzTarget({
  modules: [
    'src/constants.js',
    'src/codecs/codec-budget.js',
    'src/codecs/lzma.js',
    'src/codecs/filters.js',
    'src/codecs/xz.js',
    'src/codecs/sevenz-folder.js',
    'src/archive-budget.js',
    'src/inner-files.js',
    'src/archive-analysis.js',
    'src/renderers/seven7-renderer.js',
  ],
  expose: ['Codecs', 'CodecBudget', 'Lzma', 'Filters', 'Xz', 'SevenZFolder', 'SevenZRenderer'],

  maxBytes: 512 * 1024,
  perIterBudgetMs: 5_000,

  onIteration(ctx, data) {
    const { Codecs, CodecBudget, Lzma, Filters, Xz, SevenZRenderer } = ctx;
    if (!Lzma || !Xz || !Filters) throw new Error('harness: codecs not exposed');
    const b = data instanceof Uint8Array ? data : new Uint8Array(data);
    if (b.length < 2) return;
    const mode = MODES[b[0] % MODES.length];
    const rest = b.subarray(1);
    const budget = new CodecBudget(BUDGET);
    const opts = { budget, maxWindow: 1 << 20 };
    const slices = [1 + (b[1] % 7), 4096, 1 << 20];

    const drain = (s) => {
      let total = 0, k = 0, c;
      while ((c = s.read(slices[k % slices.length])) !== null) {
        const want = slices[k++ % slices.length];
        if (!(c instanceof Uint8Array) && !ArrayBuffer.isView(c)) throw new Error('invariant: read() returned ' + typeof c);
        if (c.length < 1 || c.length > want) throw new Error(`invariant: read(${want}) gave ${c.length} bytes`);
        total += c.length;
        if (total > BUDGET + (1 << 20)) throw new Error('invariant: output past the decode budget');
      }
      const e = s.error;
      if (e !== null) {
        if (!CODES.has(e.code) || typeof e.message !== 'string' || !e.message) throw new Error('invariant: stop ' + JSON.stringify(e));
      }
      if (s.read(16) !== null) throw new Error('invariant: data after the end');
      if (JSON.stringify(s.error) !== JSON.stringify(e)) throw new Error('invariant: the error changed after the stop');
      if (budget.used > BUDGET) throw new Error('invariant: budget overspent');
      return total;
    };

    if (mode === 'alone') drain(Lzma.alone(rest, opts));
    else if (mode === 'raw') {
      if (rest.length < 7) return;
      const outSize = rest[5] & 1 ? -1 : (rest[6] << 8) | rest[5];
      drain(Lzma.raw(rest.subarray(7), { props: rest.subarray(0, 5), outSize }, opts));
    } else if (mode === 'lzma2') drain(Lzma.lzma2(rest.subarray(1), { dictProp: rest[0] % 42 }, opts));
    else if (mode === 'xz') drain(Xz.decoder(rest, opts));
    else if (mode === 'filter') {
      const names = ['x86', 'powerpc', 'ia64', 'arm', 'armThumb', 'sparc', 'arm64'];
      const f = Filters[names[rest[0] % names.length]];
      const start = rest.length > 4 ? (rest[1] | (rest[2] << 8) | (rest[3] << 16) | (rest[4] << 24)) >>> 0 : 0;
      const n = drain(f(new Codecs.BytesStream(rest.subarray(5)), { start }, opts));
      if (n !== Math.max(0, rest.length - 5)) throw new Error('invariant: a BCJ filter changed the length');
    } else if (mode === 'delta') {
      const n = drain(Filters.delta(rest.subarray(1), { distance: 1 + rest[0] }, opts));
      if (n !== rest.length - 1) throw new Error('invariant: Delta changed the length');
    } else if (mode === 'bcj2') {
      if (rest.length < 4) return;
      const cut = (k) => Math.min(rest.length, 4 + Math.floor(rest.length * rest[k] / 256));
      const [a, c, d] = [cut(0), cut(1), cut(2)].sort((x, y) => x - y);
      const outSize = rest[3] & 1 ? -1 : (rest.length * 2);
      drain(Filters.bcj2(rest.subarray(4, a), rest.subarray(a, c), rest.subarray(c, d), rest.subarray(d), { outSize }, opts));
    } else if (mode === '7z') {
      const r = new SevenZRenderer();
      let parsed;
      try { parsed = r._parse(rest); } catch (_) { return; }  // a structure it rejects: said by analyzeForSecurity
      if (!Array.isArray(parsed.files)) throw new Error('invariant: parse result malformed');
      if (parsed.encodedHeader && !parsed.encodedHeaderDecoded && typeof parsed.encodedHeaderDecodeError !== 'string') {
        throw new Error('invariant: an undecoded header says nothing about why');
      }
    }
  },
});

// The codec vectors, each behind the mode byte that reads it.
const DIR = path.join(__dirname, '..', '..', '..', 'fixtures', 'codecs');
const seeds = [];
const add = (mode, buf) => seeds.push(Buffer.concat([Buffer.from([MODES.indexOf(mode)]), buf]));
for (const name of fs.readdirSync(DIR).sort()) {
  const buf = fs.readFileSync(path.join(DIR, name));
  if (buf.length > 64 * 1024) continue;
  if (name.endsWith('.xz')) add('xz', buf);
  else if (name.endsWith('.lzma')) add('alone', buf);
  else if (name.endsWith('.lzma2')) add('lzma2', Buffer.concat([Buffer.from([24]), buf]));
  else if (name.endsWith('.7z')) add('7z', buf);
}
{
  const code = fs.readFileSync(path.join(DIR, 'xz-x86.xz')).subarray(0, 4096);
  add('filter', Buffer.concat([Buffer.from([0, 0, 0, 0, 0]), code]));
  add('delta', Buffer.concat([Buffer.from([3]), code]));
  add('bcj2', Buffer.concat([Buffer.from([64, 128, 192, 0]), code]));
}

module.exports = { fuzz, seeds, name: 'codecs' };
