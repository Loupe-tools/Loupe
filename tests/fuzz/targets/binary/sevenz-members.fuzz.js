'use strict';
// ════════════════════════════════════════════════════════════════════════════
// targets/binary/sevenz-members.fuzz.js
//
// Fuzz the 7z member reader (src/renderers/sevenz-members.js) through the
// 7z renderer: the archive is analysed, then every member it lists is read
// (in order, then the first few again backwards: a solid folder restarted).
// The first byte picks the input's shape: 'raw' takes the rest as an
// archive; 'craft' builds a valid archive from it (one to three folders of
// Copy, LZMA, LZMA2, BZip2 or Deflate holding files cut from the input)
// and then changes bytes the input names (the file list, the packed data,
// or both), so a mutation reaches the member reader with a header that
// still reads.
//
// Invariants: analysis never throws; a read resolves a byte array of the
// member's listed size, or rejects with a reason (`innerWhy`) the contents
// scan knows; an unmutated crafted archive gives every file's bytes back;
// what the reads decode stays within the archive budget (lowered here to
// 8 MiB) plus one slice; an iteration ends in time.
// ════════════════════════════════════════════════════════════════════════════

const { defineFuzzTarget } = require('../../helpers/harness.js');
const { loadSeeds } = require('../../helpers/seed-corpus.js');
const S = require('../../../helpers/sevenz-craft.js');
const BZ = require('../../../helpers/bzip2-craft.js');
// The builder's own deflater (the reader under test inflates with the copy
// loaded in its context).
const PAKO = require('../../../../vendor/pako.min.js');

const WHY = new Set(['unsupported', 'encrypted', 'limit', 'unreadable', 'size']);
const BUDGET = 8 * 1024 * 1024;
const MODES = ['raw', 'craft'];

function craft(pako, rest, inflates) {
  if (rest.length < 8) return null;
  const nFolders = 1 + (rest[0] % 3);
  // Deflate only where the reader's context has its inflater (a context
  // that loads pako as a module has none: Deflate is then 'unsupported').
  const methods = ['copy', 'lzma', 'lzma2', 'bzip2'].concat(inflates ? ['deflate'] : []);
  let p = 1;
  const folders = [], files = [], datas = [];
  for (let k = 0; k < nFolders; k++) {
    const n = 1 + (rest[p++ % rest.length] % 5);
    const m = methods[rest[p++ % rest.length] % methods.length];
    const ds = [];
    for (let i = 0; i < n; i++) {
      const len = rest[p++ % rest.length] % 64;
      const start = p % rest.length;
      ds.push(Uint8Array.from(rest.subarray(start, Math.min(rest.length, start + len))));
      p += len;
    }
    const all = S.cat(ds);
    let coders, packs;
    if (m === 'copy') { coders = [{ id: '00', props: '', nIn: 1, nOut: 1 }]; packs = [all]; }
    else if (m === 'lzma') { const z = S.lzmaOf(all); coders = [{ id: '030101', props: z.props, nIn: 1, nOut: 1 }]; packs = [z.bytes]; }
    else if (m === 'lzma2') { coders = [{ id: '21', props: new Uint8Array([16]), nIn: 1, nOut: 1 }]; packs = [S.lzma2Stored(all, 1 + (rest[p++ % rest.length] % 32))]; }
    else if (m === 'bzip2') { coders = [{ id: '040202', props: '', nIn: 1, nOut: 1 }]; packs = [BZ.stream({ level: 1, blocks: all.length ? [{ data: all }] : [] })]; }
    else { coders = [{ id: '040108', props: '', nIn: 1, nOut: 1 }]; packs = [pako.deflateRaw(all)]; }
    folders.push({ coders, packed: [0], unpackSizes: [all.length], packs, streams: ds.map((d) => d.length), crcs: ds.map((d) => S.crc32(d)) });
    ds.forEach((d) => { files.push({ name: `f${files.length}.bin` }); datas.push(d); });
  }
  const arc = S.folderArc(folders, files);
  // Mutations: none, or up to 4 bytes changed at offsets the input gives.
  const edits = (rest[0] >> 2) % 5;
  for (let e = 0; e < edits; e++) {
    const at = ((rest[p++ % rest.length] << 8) | rest[p++ % rest.length]) % arc.length;
    arc[at] = rest[p++ % rest.length];
  }
  return { arc, datas: edits ? null : datas };
}

const fuzz = defineFuzzTarget({
  modules: [
    'vendor/pako.min.js',
    'src/constants.js',
    'src/codecs/codec-budget.js',
    'src/codecs/lzma.js',
    'src/codecs/filters.js',
    'src/codecs/xz.js',
    'src/codecs/bzip2.js',
    'src/codecs/inflate.js',
    'src/codecs/sevenz-folder.js',
    'src/archive-budget.js',
    'src/inner-files.js',
    'src/archive-analysis.js',
    'src/renderers/seven7-renderer.js',
    'src/renderers/sevenz-members.js',
  ],
  expose: ['SevenZRenderer', 'SevenZMembers', 'ArchiveBudget', 'CodecBudget', 'PARSER_LIMITS'],

  maxBytes: 512 * 1024,
  perIterBudgetMs: 10_000,

  async onIteration(ctx, data) {
    const { SevenZRenderer, SevenZMembers, ArchiveBudget, CodecBudget, PARSER_LIMITS } = ctx;
    if (!SevenZMembers) throw new Error('harness: SevenZMembers not exposed');
    const b = data instanceof Uint8Array ? data : new Uint8Array(data);
    if (b.length < 2) return;
    const mode = MODES[b[0] % MODES.length];
    let arc = b.subarray(1), want = null;
    if (mode === 'craft') {
      const c = craft(PAKO, b.subarray(1), typeof ctx.pako !== 'undefined' && !!ctx.pako && typeof ctx.pako.Inflate === 'function');
      if (!c) return;
      arc = c.arc; want = c.datas;
    }
    // A small archive budget, so a bomb costs the iteration little.
    ArchiveBudget._byteCap = () => BUDGET;
    SevenZMembers.limits = () => Object.assign({}, PARSER_LIMITS, { INNER_FILE_MS: 3000 });
    const app = { _archiveBudget: new ArchiveBudget(), _decodeBudget: new CodecBudget() };
    ctx.window.app = app;
    const t0 = Date.now();
    let f;
    try {
      f = await new SevenZRenderer().analyzeForSecurity(arc.buffer.slice(arc.byteOffset, arc.byteOffset + arc.byteLength), 'fuzz.7z');
    } finally { delete ctx.window.app; }
    const list = f._innerFiles || [];
    const read = async (e) => {
      try {
        const out = await e.read();
        if (!(out instanceof Uint8Array || ArrayBuffer.isView(out))) throw new Error('invariant: a member read gave ' + typeof out);
        // All of it, or the part that came out (as 7-Zip writes it), said
        // on the container.
        if (out.length > e.size) throw new Error(`invariant: ${e.path} gave ${out.length} bytes, listed ${e.size}`);
        if (out.length < e.size && !(f.incomplete || []).length) throw new Error(`invariant: ${e.path} gave ${out.length} of ${e.size} bytes and nothing says it was cut`);
        return out;
      } catch (err) {
        if (err && err.message && err.message.startsWith('invariant:')) throw err;
        if (!err || !WHY.has(err.innerWhy)) throw new Error('invariant: a member read failed without a reason: ' + (err && err.message));
        return null;
      }
    };
    for (let i = 0; i < list.length; i++) {
      const e = list[i];
      if (e.skip) continue;
      const out = await read(e);
      if (want && i < want.length && (!out || Buffer.compare(Buffer.from(out), Buffer.from(want[i])) !== 0)) {
        throw new Error(`invariant: crafted member ${e.path} did not come back whole`);
      }
    }
    for (let i = Math.min(list.length, 4) - 1; i >= 0; i--) if (!list[i].skip) await read(list[i]);
    if (app._archiveBudget.bytes > BUDGET + SevenZMembers.SLICE) throw new Error(`invariant: decoded ${app._archiveBudget.bytes} past the archive budget`);
    if (Date.now() - t0 > 9000) throw new Error('invariant: an iteration took ' + (Date.now() - t0) + ' ms');
  },
});

// The example archives, the 7z fixtures 7-Zip wrote, and crafted ones.
const seeds = loadSeeds({ dirs: ['archives'], extensions: ['7z'], perFileMaxBytes: 256 * 1024, totalMaxBytes: 512 * 1024, maxSeeds: 4 })
  .map((x) => Buffer.concat([Buffer.from([0]), x]));
{
  const fs = require('node:fs');
  const path = require('node:path');
  const dir = path.join(__dirname, '..', '..', '..', 'fixtures', 'codecs');
  for (const n of ['libarchive-7zip-bcj2-lzma1.7z', '7z-bcj2-e8x10.7z', '7z-bcj2-bzip2-e8x24.7z']) {
    try { seeds.push(Buffer.concat([Buffer.from([0]), fs.readFileSync(path.join(dir, n))])); } catch (_) { /* fixture missing */ }
  }
  for (let k = 0; k < 6; k++) {
    const body = Buffer.alloc(200);
    for (let i = 0; i < body.length; i++) body[i] = (i * 37 + k * 11) & 0xFF;
    body[0] = k < 3 ? k : k + 4 * (k - 2); body[1] = k * 3;
    seeds.push(Buffer.concat([Buffer.from([1]), body]));
  }
}

module.exports = { fuzz, seeds, name: 'sevenz-members' };
