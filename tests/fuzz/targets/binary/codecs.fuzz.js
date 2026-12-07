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
// code and a message, and the stream stays stopped with the same error;
// a deadline is kept (the clock is read per unit of work); a read fills
// toward its max (a short chunk is the last one); what the codecs hold
// stays under MEMORY_MB over the iteration's start (sampled on the codecs'
// clock: heap and array buffers).
//
// Modes that amplify the input, to reach the shapes that cost: '7zrep'
// repeats a unit of the input into a header of up to 4 MiB (a million
// records, a million folders), plain or behind a Copy coder; '7zgraph'
// reads a folder graph from the input (coders, bind pairs, sizes up to
// 1 GiB, LZMA fed by LZMA) and decodes it with the real hold and window
// limits — a graph check() refuses must decode nothing; 'xzrep' repeats a
// block up to 200,000 times under a 300 ms deadline; '7zchunks' stores a
// header made from the input (up to 4 MiB) as one-byte LZMA2 chunks, the
// shape that once held an array per chunk.
//
// bzip2: 'bz2' reads the input as a .bz2 file, 'bz2blocks' as a stream
// that starts at a block (NSIS's framing or bzip2's); 'bz2rep' repeats a
// block made from the input up to 100,000 times (or the input itself as
// streams) under a 300 ms deadline; 'bz2craft' builds a block from the
// input with the test encoder (tests/helpers/bzip2-craft.js), its tables,
// selectors, origin pointer, runs and level taken from the input, so the
// structure is valid far enough to reach the stage the input breaks.
// ════════════════════════════════════════════════════════════════════════════

const fs = require('node:fs');
const path = require('node:path');
const { defineFuzzTarget } = require('../../helpers/harness.js');

const CODES = new Set(['corrupt', 'truncated', 'window', 'budget', 'time', 'unsupported']);
const BUDGET = 4 * 1024 * 1024;
const MODES = ['alone', 'raw', 'lzma2', 'xz', 'filter', 'bcj2', '7z', 'delta', '7zrep', '7zgraph', 'xzrep', '7zchunks',
  'bz2', 'bz2blocks', 'bz2rep', 'bz2craft'];
const B = require('../../../helpers/bzip2-craft.js');
const MEMORY_MB = 768;
const DEADLINE_MS = 2000;
const SLACK_MS = 1500;

// UINT64 as 7z writes it.
function num(v) {
  for (let e = 0; e <= 8; e++) {
    if (e < 8 && v >= Math.pow(2, 8 * e + 7 - e)) continue;
    const out = [((0xFF00 >> e) & 0xFF) | (e < 8 ? Math.floor(v / Math.pow(2, 8 * e)) : 0)];
    for (let i = 0; i < e; i++) out.push(Math.floor(v / Math.pow(2, 8 * i)) & 0xFF);
    return out;
  }
  return [];
}

// A 7z archive with `packed` after the signature header and `header` as
// its end header (the CRCs are not checked by the reader: left zero).
function archive7z(packed, header) {
  const out = new Uint8Array(32 + packed.length + header.length);
  out.set([0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0, 4]);
  const dv = new DataView(out.buffer);
  dv.setUint32(12, packed.length, true);
  dv.setUint32(20, header.length, true);
  out.set(packed, 32);
  out.set(header, 32 + packed.length);
  return out;
}

// `unit` repeated to `n` bytes after `head`.
function repeat(head, unit, n) {
  const out = new Uint8Array(head.length + n);
  out.set(head);
  if (unit.length) for (let o = head.length; o < out.length; o += unit.length) out.set(unit.subarray(0, Math.min(unit.length, out.length - o)), o);
  return out;
}

const fuzz = defineFuzzTarget({
  modules: [
    'src/constants.js',
    'src/codecs/codec-budget.js',
    'src/codecs/lzma.js',
    'src/codecs/filters.js',
    'src/codecs/xz.js',
    'src/codecs/bzip2.js',
    'src/codecs/inflate.js', 'src/codecs/sevenz-folder.js',
    'src/archive-budget.js',
    'src/inner-files.js',
    'src/archive-analysis.js',
    'src/renderers/seven7-renderer.js', 'src/renderers/sevenz-members.js',
  ],
  expose: ['Codecs', 'CodecBudget', 'Lzma', 'Filters', 'Xz', 'Bzip2', 'SevenZFolder', 'SevenZRenderer'],

  maxBytes: 512 * 1024,
  perIterBudgetMs: 5_000,

  onIteration(ctx, data) {
    const { Codecs, CodecBudget, Lzma, Filters, Xz } = ctx;
    if (!Lzma || !Xz || !Filters) throw new Error('harness: codecs not exposed');
    const b = data instanceof Uint8Array ? data : new Uint8Array(data);
    if (b.length < 2) return;
    const mode = MODES[b[0] % MODES.length];
    const rest = b.subarray(1);
    const budget = new CodecBudget(BUDGET);
    const t0 = Date.now();
    const opts = { budget, maxWindow: 1 << 20, deadline: t0 + DEADLINE_MS };
    const intime = (what, ms) => {
      const dt = Date.now() - t0;
      if (dt > ms + SLACK_MS) throw new Error(`invariant: ${what} ran ${dt} ms past a ${ms} ms deadline`);
    };
    const slices = [1 + (b[1] % 7), 4096, 1 << 20];

    // Memory, sampled on every stream's clock (every 4,096 polls).
    const held = () => { const m = process.memoryUsage(); return m.heapUsed + m.arrayBuffers; };
    const base = held();
    const proto = Codecs.Stream.prototype;
    const poll = proto._poll;
    let polls = 0, peak = 0;
    proto._poll = function () {
      if ((++polls & 0xFFF) === 0) peak = Math.max(peak, held() - base);
      return poll.call(this);
    };
    try {
      // The harness calls onIteration on this object.
      this._iteration(ctx, b, { mode, rest, budget, t0, opts, intime, slices });
    } finally { proto._poll = poll; }
    peak = Math.max(peak, held() - base);
    if (peak > MEMORY_MB * 1024 * 1024) throw new Error(`invariant: the codecs held ${Math.round(peak / 1048576)} MB in one iteration (${mode})`);
  },

  _iteration(ctx, b, it) {
    const { Codecs, CodecBudget, Lzma, Filters, Xz, Bzip2, SevenZRenderer, SevenZFolder } = ctx;
    const { mode, rest, budget, t0, opts, intime, slices } = it;

    const drain = (s) => {
      let total = 0, k = 0, c, short = false;
      while ((c = s.read(slices[k % slices.length])) !== null) {
        const want = slices[k++ % slices.length];
        if (!(c instanceof Uint8Array) && !ArrayBuffer.isView(c)) throw new Error('invariant: read() returned ' + typeof c);
        if (c.length < 1 || c.length > want) throw new Error(`invariant: read(${want}) gave ${c.length} bytes`);
        if (short) throw new Error('invariant: a short read was not the last (a read fills toward its max)');
        if (c.length < want) short = true;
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

    if (mode === '7zrep') {
      if (rest.length < 4) return;
      const size = Math.min(4 << 20, (1 + ((rest[1] << 8) | rest[2])) * 64);
      const k = rest[3] % Math.max(1, rest.length - 4);
      const body = repeat(rest.subarray(4, 4 + k), rest.subarray(4 + k), size);
      const R = new SevenZRenderer();
      let arc;
      if (rest[0] & 1) {
        // Behind a Copy coder: the encoded-header path, nothing decoded.
        const rec = [0x17, 0x06, 0x00, 0x01, 0x09, ...num(body.length), 0x00, 0x07, 0x0B, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0C, ...num(body.length), 0x00, 0x00];
        arc = archive7z(body, Uint8Array.from(rec));
      } else arc = archive7z(new Uint8Array(0), body);
      let parsed;
      try { parsed = R._parse(arc); } catch (_) { return; }
      if (!Array.isArray(parsed.files) || parsed.files.length > 10000) throw new Error('invariant: listing malformed or over the entry cap');
      intime('a repeated header', DEADLINE_MS);
      return;
    }
    if (mode === '7zgraph') {
      if (rest.length < 8) return;
      let at = 0;
      const next = () => rest[at++ % rest.length];
      const ids = ['00', '030101', '21', '03030103', '0303011b', '03', '0a', '06f10701', 'ff', '030401'];
      const nc = 1 + (next() % 6);
      const coders = [];
      let nIn = 0, nOut = 0;
      for (let i = 0; i < nc; i++) {
        const id = ids[next() % ids.length];
        const ni = id === '0303011b' ? 4 : (id === 'ff' ? 1 + (next() % 4) : 1);
        let props = new Uint8Array(0);
        if (id === '030101') props = Uint8Array.of(0x5D, 0, 0, next() & 0x7F, next() & 0x0F);
        else if (id === '21') props = Uint8Array.of(next() % 41);
        coders.push({ id, props, nIn: ni, nOut: 1 });
        nIn += ni; nOut += 1;
      }
      const bindPairs = [];
      for (let i = 0; i < nOut - 1; i++) bindPairs.push([next() % nIn, next() % nOut]);
      const packed = [];
      for (let i = 0; i < nIn - bindPairs.length && i < 8; i++) packed.push(next() % nIn);
      const unpackSizes = [];
      for (let i = 0; i < nOut; i++) unpackSizes.push(next() & 1 ? Math.pow(2, next() % 31) : next() * 97);
      const folder = { coders, bindPairs, packed, unpackSizes };
      const data = rest.subarray(Math.min(rest.length, 32));
      const packs = packed.map((_, i) => data.subarray(Math.floor(data.length * i / packed.length), Math.floor(data.length * (i + 1) / packed.length)));
      const gb = new CodecBudget(BUDGET);
      const gopts = { budget: gb, deadline: t0 + DEADLINE_MS };
      const refused = SevenZFolder.check(folder, gopts);
      const s = SevenZFolder.open(folder, packs, gopts);
      let c, n = 0;
      while ((c = s.read(1 << 20)) !== null) { n += c.length; if (n > 4 * BUDGET) break; }
      if (refused && gb.used !== 0) throw new Error('invariant: a refused folder decoded ' + gb.used + ' bytes');
      if (gb.used > BUDGET) throw new Error('invariant: budget overspent');
      intime('a folder graph', DEADLINE_MS);
      return;
    }
    if (mode === '7zchunks') {
      if (rest.length < 3) return;
      const size = Math.min(4 << 20, (1 + ((rest[0] << 8) | rest[1])) * 64);
      const hdr = new Uint8Array(size);
      hdr[0] = 0x01;
      hdr.set(rest.subarray(2, 2 + size - 1), 1);
      const l2 = new Uint8Array(4 * size + 1);
      for (let i = 0; i < size; i++) { l2[4 * i] = i ? 2 : 1; l2[4 * i + 3] = hdr[i]; }
      const rec = [0x17, 0x06, 0x00, 0x01, 0x09, ...num(l2.length), 0x00, 0x07, 0x0B, 0x01, 0x00, 0x21, 0x01, 24, 0x0C, ...num(size), 0x00, 0x00];
      const R = new SevenZRenderer();
      let parsed;
      try { parsed = R._parse(archive7z(l2, Uint8Array.from(rec))); } catch (_) { return; }
      if (!Array.isArray(parsed.files)) throw new Error('invariant: parse result malformed');
      intime('a header of one-byte chunks', DEADLINE_MS);
      return;
    }
    if (mode === 'xzrep') {
      if (rest.length < 4) return;
      const unit = rest.subarray(3);
      const count = Math.min(200000, 1 + ((rest[0] << 8) | rest[1]) * 4);
      const hdr = Uint8Array.of(0x02, 0x00, 0x21, 0x01, rest[2] % 41, 0, 0, 0);
      const crc = Codecs.crc32(hdr);
      const block = new Uint8Array(12 + unit.length + ((4 - (unit.length % 4)) % 4));
      block.set(hdr);
      block.set([crc & 0xFF, (crc >>> 8) & 0xFF, (crc >>> 16) & 0xFF, crc >>> 24], 8);
      block.set(unit, 12);
      const total = Math.min(4 << 20, 12 + block.length * count);
      const xz = new Uint8Array(total + 16);
      xz.set([0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00, 0x00, 0x00, 0xFF, 0x12, 0xD9, 0x41]);
      for (let o = 12; o + block.length <= total; o += block.length) xz.set(block, o);
      const ms = 300;
      const s = Xz.decoder(xz, { budget, deadline: t0 + ms });
      let c;
      while ((c = s.read(1 << 20)) !== null) { /* drain */ }
      intime('an xz of repeated blocks', ms);
      return;
    }
    if (mode === 'bz2rep') {
      if (rest.length < 4) return;
      const count = Math.min(100000, 1 + ((rest[0] << 8) | rest[1]) * 2);
      const ms = 300;
      let bytes;
      if (rest[2] & 1) {
        // A block from the input, repeated in one stream.
        const blk = B.alignedBlock({ data: rest.subarray(3, 3 + Math.min(64, rest.length - 3)) }, 'bzip2');
        bytes = new Uint8Array(4 + Math.min(4 << 20, blk.bytes.length * count));
        bytes.set([0x42, 0x5A, 0x68, 0x31 + (rest[2] >> 1) % 9]);
        for (let o = 4; o + blk.bytes.length <= bytes.length; o += blk.bytes.length) bytes.set(blk.bytes, o);
      } else {
        // The input itself, repeated (streams, if it is one).
        const unit = rest.subarray(3);
        bytes = new Uint8Array(Math.min(4 << 20, unit.length * count));
        for (let o = 0; o + unit.length <= bytes.length; o += unit.length) bytes.set(unit, o);
      }
      const s = Bzip2.decoder(bytes, { budget, deadline: t0 + ms });
      let c;
      while ((c = s.read(1 << 20)) !== null) { /* drain */ }
      if (budget.used > BUDGET) throw new Error('invariant: budget overspent');
      intime('a bzip2 of repeated blocks', ms);
      return;
    }
    if (mode === 'bz2craft') {
      if (rest.length < 12) return;
      const k = rest.subarray(0, 12), data = rest.subarray(12, 12 + 2048);
      const spec = { data: data.length ? data : Uint8Array.of(k[0]) };
      if (k[1] & 1) spec.nGroups = k[2] % 8;
      if (k[1] & 2) spec.origPtr = (k[3] << 8) | k[4];
      if (k[1] & 4) spec.nSelectors = (k[5] << 7) | (k[6] & 0x7F);
      if (k[1] & 8) {
        const alpha = new Set(spec.data).size + 2;
        spec.lens = [0, 1].map((g) => Array.from({ length: alpha }, (_, i) => 1 + ((k[7 + g] + i * k[9]) % 20)));
      }
      if (k[1] & 16) spec.rand = 1;
      if (k[1] & 32) spec.crc = (k[10] << 8) | k[11];
      if (k[1] & 64) spec.pre = data;
      const framing = ['bzip2', 'nsis', 'blocks'][k[0] % 3];
      let bytes;
      try { bytes = B.stream({ framing, level: 1 + (k[2] % 9), blocks: [spec, { data: data.subarray(0, 16) }], end: !(k[1] & 128) }); } catch (_) { return; }
      const s = framing === 'bzip2' ? Bzip2.decoder(bytes, opts) : Bzip2.blocks(bytes, { framing: framing === 'nsis' ? 'nsis' : 'bzip2' }, opts);
      drain(s);
      intime('a crafted bzip2 block', DEADLINE_MS);
      return;
    }
    if (mode === 'bz2') drain(Bzip2.decoder(rest, opts));
    else if (mode === 'bz2blocks') {
      if (rest.length < 1) return;
      drain(Bzip2.blocks(rest.subarray(1), { framing: rest[0] & 1 ? 'bzip2' : 'nsis', level: 1 + ((rest[0] >> 1) % 9) }, opts));
    } else if (mode === 'alone') drain(Lzma.alone(rest, opts));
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
    intime(mode, DEADLINE_MS);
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
  else if (name.endsWith('.bz2')) add('bz2', buf);
  else if (name.startsWith('nsis-')) add('bz2blocks', Buffer.concat([Buffer.from([0]), buf]));
}
{
  // Amplifying modes: a million empty-stream records; a run of Copy
  // folders; a graph of LZMA fed by LZMA; one-byte xz blocks.
  add('7zrep', Buffer.from([0, 0xFF, 0xFF, 3, 0x01, 0x05, 0x10, 0x0E, 0x00]));
  add('7zrep', Buffer.from([1, 0x40, 0x00, 11, 0x17, 0x06, 0x00, 0x01, 0x09, 0x01, 0x00, 0x07, 0x0B, 0xFF, 0x00, 0x01, 0x01, 0x00]));
  add('7zgraph', Buffer.from([2, 1, 1, 0x20, 0, 1, 0x7F, 0x0F, 0, 0, 1, 26, 1, 26, 1, 26, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 0, 0, 0, 0, 0, 0, 0, 0]));
  add('xzrep', Buffer.from([0xFF, 0xFF, 0, 0x01, 0x00, 0x00, 0x41, 0x00]));
  add('7zchunks', Buffer.from([0xFF, 0xFF, 0x04, 0x06, 0x00, 0x01, 0x09, 0x01, 0x00]));
  // bzip2: one-byte blocks repeated; an empty stream repeated; crafted
  // blocks with lying tables, selectors and origin pointers.
  add('bz2rep', Buffer.from([0xFF, 0xFF, 0x01, 0x41]));
  add('bz2rep', Buffer.concat([Buffer.from([0xFF, 0xFF, 0x00]), Buffer.from(B.stream({ blocks: [] }))]));
  add('bz2rep', Buffer.concat([Buffer.from([0x10, 0x00, 0x00]), Buffer.from(B.stream({ blocks: [{ data: [66] }] }))]));
  for (const flags of [0, 1, 2, 4, 8, 16, 32, 64, 128, 0x0F]) {
    add('bz2craft', Buffer.concat([Buffer.from([flags % 3, flags, 7, 0x12, 0x34, 0x40, 0x10, 3, 5, 7, 0xAB, 0xCD]), Buffer.from('bzip2 block of words, words, words')]));
  }
  add('bz2', Buffer.from(B.stream({ blocks: [{ periodic: { unit: [97, 97, 97, 97, 255], times: 180000 }, crc: 0 }] })));
}
{
  const code = fs.readFileSync(path.join(DIR, 'xz-x86.xz')).subarray(0, 4096);
  add('filter', Buffer.concat([Buffer.from([0, 0, 0, 0, 0]), code]));
  add('delta', Buffer.concat([Buffer.from([3]), code]));
  add('bcj2', Buffer.concat([Buffer.from([64, 128, 192, 0]), code]));
}

module.exports = { fuzz, seeds, name: 'codecs' };
