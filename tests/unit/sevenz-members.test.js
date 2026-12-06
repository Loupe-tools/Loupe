'use strict';
// sevenz-members.test.js — the files of a 7z archive out of their folders
// (src/renderers/sevenz-members.js): bytes as 7-Zip extracts them, solid
// folders read in and out of order, and every way a hostile archive can
// try to make the reader hang, hold memory, spend past its budgets or give
// wrong bytes: truncation at every byte, lying sizes, counts and CRCs,
// bombs in each coder, thousands of members, names that are object keys,
// a name given twice, empty files and folders, an archive after junk.
// Archives are built record by record (tests/helpers/sevenz-craft.js);
// fixtures in tests/fixtures/codecs/ were made by 7-Zip.

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const V = require('../helpers/codec-vectors.js');
const S = require('../helpers/sevenz-craft.js');
const { LzmaCraft } = require('../helpers/lzma-craft.js');
const C = require('../helpers/bzip2-craft.js');

const ctx = V.loadCodecs(['vendor/pako.min.js', 'src/archive-budget.js', 'src/inner-files.js', 'src/archive-analysis.js',
  'src/renderers/seven7-renderer.js', 'src/renderers/sevenz-members.js']);
const L = ctx.PARSER_LIMITS;
const ab = (b) => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const txt = (s) => new Uint8Array(Buffer.from(s));
const pako = ctx.pako;

function budgets() {
  ctx.window.app = { _decodeBudget: new ctx.CodecBudget(), _archiveBudget: new ctx.ArchiveBudget() };
  return ctx.window.app;
}
async function analyse(bytes, name) {
  const app = budgets();
  try {
    const f = await new ctx.SevenZRenderer().analyzeForSecurity(ab(bytes), name || 'a.7z');
    return { f, app };
  } finally { delete ctx.window.app; }
}
/** Reads every listed member: [{ path, bytes | null, why, msg }]. */
async function readAll(f, order) {
  const all = f._innerFiles || [];
  const list = order ? order.map((i) => all[i]) : all;
  const out = [];
  for (const e of list) {
    if (e.skip) { out.push({ path: e.path, bytes: null, why: e.skip }); continue; }
    try {
      const b = await e.read();
      out.push({ path: e.path, bytes: b, why: b ? '' : 'null' });
    } catch (err) {
      out.push({ path: e.path, bytes: null, why: err.innerWhy || ('threw: ' + err.message), msg: err.message });
    }
  }
  return out;
}
// PARSER_LIMITS is frozen: the reader's limits and the archive budget's
// cap are replaced for the call.
const withLimits = async (over, fn) => {
  const M = ctx.SevenZMembers, B = ctx.ArchiveBudget;
  const oldL = M.limits, oldB = B._byteCap;
  M.limits = () => Object.assign({}, L, over);
  if (over.MAX_AGGREGATE_DECOMPRESSED_BYTES) B._byteCap = () => over.MAX_AGGREGATE_DECOMPRESSED_BYTES;
  try { return await fn(); } finally { M.limits = oldL; B._byteCap = oldB; }
};

// ── Builders ────────────────────────────────────────────────────────────
const LZMA = (props) => ({ id: '030101', props, nIn: 1, nOut: 1 });
const COPY = { id: '00', props: '', nIn: 1, nOut: 1 };

/** One solid folder holding `datas`, packed with `method`. */
function solid(datas, method, o) {
  const opt = o || {};
  const all = S.cat(datas);
  let coders, packs;
  if (method === 'copy') { coders = [COPY]; packs = [all]; }
  else if (method === 'lzma') { const z = S.lzmaOf(all); coders = [LZMA(z.props)]; packs = [z.bytes]; }
  else if (method === 'lzma2') { coders = [{ id: '21', props: new Uint8Array([16]), nIn: 1, nOut: 1 }]; packs = [S.lzma2Stored(all, opt.chunk || 4096)]; }
  else if (method === 'deflate') { coders = [{ id: '040108', props: '', nIn: 1, nOut: 1 }]; packs = [pako.deflateRaw(all)]; }
  else if (method === 'bzip2') { coders = [{ id: '040202', props: '', nIn: 1, nOut: 1 }]; packs = [C.stream({ level: 1, blocks: [{ data: all }] })]; }
  else throw new Error(method);
  return {
    coders, packed: [0], unpackSizes: [opt.folderSize !== undefined ? opt.folderSize : all.length], packs,
    streams: datas.map((d) => d.length), crcs: datas.map((d) => (opt.noCrc ? null : S.crc32(d))),
  };
}
const names = (n, pre) => Array.from({ length: n }, (_, i) => ({ name: `${pre || 'f'}${i}.txt` }));
const datasOf = (n, size) => Array.from({ length: n }, (_, i) => {
  const d = new Uint8Array(size || (17 + (i % 13)));
  for (let k = 0; k < d.length; k++) d[k] = (i * 31 + k * 7) & 0xFF;
  return d;
});

// ── Bytes ───────────────────────────────────────────────────────────────

test('7z members: each method gives the bytes it packed, checked against its CRC', async () => {
  const datas = datasOf(5, 300);
  for (const m of ['copy', 'lzma', 'lzma2', 'deflate', 'bzip2']) {
    const { f } = await analyse(S.folderArc([solid(datas, m)], names(5)));
    const got = await readAll(f);
    assert.deepEqual(got.map((g) => g.why), ['', '', '', '', ''], m);
    got.forEach((g, i) => assert.equal(sha(g.bytes), sha(datas[i]), `${m} ${g.path}`));
    assert.equal(f.incomplete, undefined, m);
  }
});

test('7z members: BCJ2 and the branch filters, from archives 7-Zip wrote', async () => {
  for (const name of ['libarchive-7zip-bcj2-lzma1.7z', '7z-bcj2-e8x10.7z', '7z-bcj2-mtimes.7z', '7z-bcj2-bzip2-e8x24.7z', '7z-bcj2-x86-jcc-end.7z']) {
    const { f } = await analyse(V.bytesOf(name), name);
    const got = await readAll(f);
    assert.ok(got.length > 0, name);
    for (const g of got) assert.equal(g.why, '', `${name} ${g.path}: ${g.msg}`);
  }
});

test('7z members: a 7z inside a larger buffer (after a stub) is read from its signature', async () => {
  const datas = datasOf(3, 100);
  const arc = S.folderArc([solid(datas, 'lzma')], names(3));
  const buf = S.cat([new Uint8Array(4096).fill(0x90), arc, new Uint8Array(100)]);
  budgets();
  try {
    const sub = buf.subarray(4096, 4096 + arc.length);
    const findings = { externalRefs: [] };
    const { entries } = ctx.SevenZRenderer.members(sub, 'setup.exe', findings);
    for (let i = 0; i < 3; i++) assert.equal(sha(await entries[i].read()), sha(datas[i]));
  } finally { delete ctx.window.app; }
});

// ── Solid folders: order ───────────────────────────────────────────────

test('7z members: a solid folder of thousands is decoded once in order; out of order it restarts and is charged', async () => {
  const n = 3000;
  const datas = datasOf(n);
  const total = datas.reduce((s, d) => s + d.length, 0);
  const arc = S.folderArc([solid(datas, 'lzma')], names(n));
  {
    const { f, app } = await analyse(arc);
    const t0 = Date.now();
    const got = await readAll(f);
    assert.ok(got.every((g, i) => g.why === '' && Buffer.compare(Buffer.from(g.bytes), Buffer.from(datas[i])) === 0));
    assert.equal(app._archiveBudget.bytes, total, 'each byte decoded once');
    assert.ok(Date.now() - t0 < 10000);
  }
  {
    // Backwards: every member restarts the folder. Charged each time; the
    // budget (lowered here) stops it, the rest say 'limit'.
    await withLimits({ MAX_AGGREGATE_DECOMPRESSED_BYTES: 4 * total }, async () => {
      const { f, app } = await analyse(arc);
      const order = Array.from({ length: n }, (_, i) => n - 1 - i);
      const got = await readAll(f, order);
      const ok = got.filter((g) => g.why === '');
      const limit = got.filter((g) => g.why === 'limit');
      assert.ok(ok.length > 0 && limit.length > 0, `${ok.length} read, ${limit.length} limit`);
      assert.equal(ok.length + limit.length, n);
      for (const g of ok) {
        const i = Number(g.path.slice(1, -4));
        assert.equal(sha(g.bytes), sha(datas[i]), g.path);
      }
      assert.ok(app._archiveBudget.bytes <= 4 * total, 'no read starts past the budget');
      assert.ok(f.incomplete.some((x) => /unpacked only in part/.test(x.what)));
      assert.ok(f._innerFiles[0] && ctx.SevenZMembers);
    });
  }
});

test('7z members: two reads at once are one after the other, each with its own bytes', async () => {
  const datas = datasOf(40, 500);
  const { f } = await analyse(S.folderArc([solid(datas, 'lzma2')], names(40)));
  const got = await Promise.all(f._innerFiles.slice().reverse().map((e) => e.read()));
  got.reverse().forEach((b, i) => assert.equal(sha(b), sha(datas[i])));
});

test('7z members: a member skipped for its size is decoded through, charged, to reach the next', async () => {
  const big = new Uint8Array(3 * 1024 * 1024).fill(0x41);
  const small = txt('after the big one\n');
  const { f, app } = await analyse(S.folderArc([solid([small, big, small], 'lzma2', { chunk: 65536 })], names(3)));
  const a = await f._innerFiles[0].read();
  assert.equal(Buffer.from(a).toString(), 'after the big one\n');
  // Over the per-file cap a read is a 'size' stop, before any allocation.
  await withLimits({ INNER_MAX_FILE_BYTES: 1 << 20 }, async () => {
    await assert.rejects(f._innerFiles[1].read(), (e) => e.innerWhy === 'size');
  });
  // The third is reached by decoding through the second (charged).
  const c = await f._innerFiles[2].read();
  assert.equal(Buffer.from(c).toString(), 'after the big one\n');
  assert.equal(app._archiveBudget.bytes, small.length * 2 + big.length);
});

// ── Stops ───────────────────────────────────────────────────────────────

test('7z members: AES, PPMd, zstd and RISC-V are listed and named, not read', async () => {
  const d = datasOf(2, 50);
  const folder = (id) => ({ coders: [{ id, props: '', nIn: 1, nOut: 1 }], packed: [0], unpackSizes: [100], packs: [S.cat(d)], streams: [50, 50], crcs: [null, null] });
  const { f } = await analyse(S.folderArc([folder('06f10701'), folder('030401'), folder('04f71101'), folder('0b')], names(8)));
  const why = [...f._innerFiles.map((e) => e.skip)];
  assert.deepEqual(why, ['encrypted', 'encrypted', 'unsupported', 'unsupported', 'unsupported', 'unsupported', 'unsupported', 'unsupported']);
  const row = f.incomplete.find((x) => /packed in a way Loupe does not unpack/.test(x.what));
  assert.ok(row && /PPMd \(2\)/.test(row.why) && /zstd \(2\)/.test(row.why) && /RISCV \(2\)/.test(row.why), row && row.why);
  assert.equal(row.severity, 'info');
  assert.ok(f.incomplete.some((x) => /encrypted/.test(x.what) && x.severity === 'info'));
});

test('7z members: corrupt data, a lying CRC or a short folder is unreadable, said at medium; members before it are read', async () => {
  const datas = datasOf(4, 200);
  // Lying CRC on the third.
  const s1 = solid(datas, 'lzma');
  s1.crcs[2] = (s1.crcs[2] ^ 1) >>> 0;
  let { f } = await analyse(S.folderArc([s1], names(4)));
  let got = await readAll(f);
  assert.deepEqual(got.map((g) => g.why), ['', '', 'unreadable', '']);
  assert.ok(f.incomplete.some((x) => x.severity === 'medium' && /damaged/.test(x.what) && /CRC/.test(x.why)));
  // A folder that declares more than its stream holds: the members past
  // the end are unreadable, the ones before are read.
  const s2 = solid(datas, 'copy');
  s2.packs = [S.cat(datas).subarray(0, 450)];
  ({ f } = await analyse(S.folderArc([s2], names(4))));
  got = await readAll(f);
  assert.deepEqual(got.map((g) => g.why), ['', '', 'unreadable', 'unreadable']);
  // Corrupt LZMA (bytes flipped after the start): never wrong bytes.
  const s3 = solid(datas, 'lzma');
  const p = Uint8Array.from(s3.packs[0]);
  for (let i = 40; i < p.length; i += 7) p[i] ^= 0x5A;
  s3.packs = [p];
  ({ f } = await analyse(S.folderArc([s3], names(4))));
  got = await readAll(f);
  got.forEach((g, i) => assert.ok(g.why === 'unreadable' || sha(g.bytes) === sha(datas[i]), `${g.path}: ${g.why}`));
});

test('7z members: truncation at every byte of the packed data and of the file never gives wrong bytes', async () => {
  const datas = datasOf(6, 40);
  for (const m of ['lzma', 'lzma2', 'deflate', 'bzip2', 'copy']) {
    const base = solid(datas, m);
    const full = base.packs[0];
    for (let k = 0; k < full.length; k += Math.max(1, Math.floor(full.length / 60))) {
      const s = Object.assign({}, base, { packs: [full.subarray(0, k)] });
      const { f } = await analyse(S.folderArc([s], names(6)));
      const got = await readAll(f);
      got.forEach((g, i) => assert.ok(g.why === 'unreadable' || (g.why === '' && sha(g.bytes) === sha(datas[i])), `${m} cut ${k}: ${g.path} ${g.why} ${g.msg || ''}`));
    }
  }
  // The whole file cut at every byte: a listing or a stop, never a throw.
  const arc = S.folderArc([solid(datas, 'lzma')], names(6));
  for (let k = 0; k <= arc.length; k++) {
    const { f } = await analyse(arc.subarray(0, k));
    const got = await readAll(f);
    got.forEach((g, i) => assert.ok(g.why !== '' || sha(g.bytes) === sha(datas[i]), `cut ${k}`));
    assert.ok(got.every((g) => !String(g.why).startsWith('threw') && g.why !== 'null'), `cut ${k}: ${got.map((g) => g.why)}`);
  }
});

test('7z members: lying sizes and counts', async () => {
  const datas = datasOf(4, 64);
  // Substream sizes that do not match the data (still within the folder).
  {
    const s = solid(datas, 'copy');
    const { f } = await analyse(S.folderArc([s], names(4), { sizes: [10, 100, 50] }));
    const got = await readAll(f);
    // CRCs are the true ones: the moved boundaries fail them.
    assert.ok(got.every((g) => g.why === 'unreadable'), got.map((g) => g.why).join());
  }
  // A member declared 2^53 bytes or more: listed; a read of it is a size
  // stop, never an allocation.
  {
    const s = solid([txt('x')], 'copy');
    s.unpackSizes = [2n ** 60n];
    s.streams = [1, 0];
    s.crcs = [S.crc32(txt('x')), null];
    const { f } = await analyse(S.folderArc([s], names(2), { sizes: [1] }));
    const got = await readAll(f);
    assert.equal(got[0].why, '');
    assert.equal(got[1].why, 'size');
  }
  // A folder whose declared size is a gigabyte, its stream holds 64 bytes:
  // the first member reads, the next is unreadable, nothing is allocated
  // for the declared size.
  {
    const s = solid(datas.slice(0, 1), 'copy');
    s.unpackSizes = [1 << 30];
    s.streams = [64, (1 << 30) - 64];
    s.crcs = [S.crc32(datas[0]), null];
    const { f } = await analyse(S.folderArc([s], names(2)));
    const got = await readAll(f);
    assert.equal(got[0].why, '');
    assert.equal(got[1].why, 'size');
    const e = f._innerFiles[1];
    await withLimits({ INNER_MAX_FILE_BYTES: 2 ** 31 }, async () => {
      await assert.rejects(e.read(), (err) => err.innerWhy === 'limit' || err.innerWhy === 'unreadable');
    });
  }
  // More files with data than streams: 7-Zip refuses; no member is read.
  {
    const s = solid(datas.slice(0, 2), 'copy');
    const { f } = await analyse(S.folderArc([s], names(3)));
    const got = await readAll(f);
    assert.ok(got.every((g) => g.why === 'unreadable'));
  }
});

test('7z members: bombs stop at the budget, not at the declared size', async () => {
  // 300 MiB of one byte from 44 KB of LZMA, a small member after it:
  // reaching that one would decode past the archive budget (256 MiB), so
  // it is refused before decoding.
  const BIG = 300 * 1024 * 1024;
  const after = txt('tail\n');
  const lz = new LzmaCraft({ ring: 4096 });
  lz.lit(0x41); lz.run(0, BIG - 1);
  for (const b of after) lz.lit(b);
  const folder = { coders: [LZMA(lz.props(1 << 16))], packed: [0], unpackSizes: [BIG + after.length], packs: [lz.finish()], streams: [BIG, after.length], crcs: [null, S.crc32(after)] };
  const two = [{ name: 'bomb.bin' }, { name: 'tail.txt' }];
  {
    const { f, app } = await analyse(S.folderArc([folder], two));
    const t0 = Date.now();
    const got = await readAll(f);
    // The scan would not read the first (over its per-file cap); read
    // directly it is a 'size' stop.
    assert.equal(got[0].why, 'size');
    assert.equal(got[1].why, 'limit');
    assert.ok(Date.now() - t0 < 1000, 'refused before decoding');
    assert.equal(app._archiveBudget.bytes, 0);
    assert.ok(f.incomplete.some((x) => /unpacked only in part/.test(x.what) && /256 MiB/.test(x.why)));
  }
  // Two LZMA stages (339 bytes → 151,521 → 1 GiB, made by Python's lzma):
  // the first 64 bytes read; the rest is past the budget. With a decode
  // budget just over what the member needs, the inner stage's own output
  // is what spends it: the stream stops itself ('budget' → 'limit').
  const v = V.vec('bomb-1gib.lzma1x2');
  const p = V.hex(v.props);
  const stages = { coders: [LZMA(p), LZMA(p)], bindPairs: [[0, 1]], packed: [1], unpackSizes: [v.size, v.stage1Size], packs: [V.bytesOf(v.file)], streams: [64, v.size - 128, 64], crcs: [null, null, null] };
  {
    const { f, app } = await analyse(S.folderArc([stages], names(3)));
    const got = await readAll(f);
    assert.deepEqual(got.map((g) => g.why), ['', 'size', 'limit']);
    assert.ok(app._decodeBudget.used < 2 << 20);
  }
  {
    const { f, app } = await analyse(S.folderArc([stages], names(3)));
    app._decodeBudget.limit = 100000;
    await assert.rejects(f._innerFiles[0].read(), (e) => e.innerWhy === 'limit');
  }
  // A decode budget spent by other files: 'limit' too.
  {
    const r = await analyse(S.folderArc([solid([txt('x'.repeat(1000))], 'lzma')], names(1)));
    r.app._decodeBudget.charge(r.app._decodeBudget.limit);
    await assert.rejects(r.f._innerFiles[0].read(), (err) => err.innerWhy === 'limit');
  }
  // Deflate and BZip2 holding 4 MiB for a member that declares 16 bytes:
  // exactly 16 come out.
  for (const m of ['deflate', 'bzip2']) {
    const lot = new Uint8Array(4 << 20).fill(0x42);
    const s2 = solid([lot], m);
    s2.streams = [16]; s2.unpackSizes = [16]; s2.crcs = [null];
    const r = await analyse(S.folderArc([s2], names(1)));
    const b = await r.f._innerFiles[0].read();
    assert.equal(b.length, 16, m);
    assert.ok(b.every((x) => x === 0x42), m);
  }
});

test('7z members: a read past its deadline stops with limit, and a later read starts the folder again', async () => {
  const big = new Uint8Array(1 << 20).fill(0x43);
  const { f } = await analyse(S.folderArc([solid([big, txt('z')], 'lzma2', { chunk: 65536 })], names(2)));
  // A deadline already past: the clock is read after 256 KiB of work.
  await withLimits({ INNER_FILE_MS: -1 }, async () => {
    await assert.rejects(f._innerFiles[0].read(), (e) => e.innerWhy === 'limit' && /out of time/.test(e.message));
  });
  assert.ok(f.incomplete.some((x) => /unpacked only in part/.test(x.what)));
  const a = await f._innerFiles[0].read();
  assert.equal(a.length, big.length);
  const b = await f._innerFiles[1].read();
  assert.equal(Buffer.from(b).toString(), 'z');
});

test('7z members: decoders kept between reads are bounded across archives (the oldest is dropped and restarts)', async () => {
  const d1 = datasOf(4, 1000), d2 = datasOf(4, 1000);
  const a = await analyse(S.folderArc([solid(d1, 'lzma')], names(4, 'a')));
  const b = await analyse(S.folderArc([solid(d2, 'lzma')], names(4, 'b')));
  await withLimits({ SEVENZ_LIVE_BYTES: 1 }, async () => {
    assert.equal(sha(await a.f._innerFiles[0].read()), sha(d1[0]));
    assert.equal(sha(await b.f._innerFiles[0].read()), sha(d2[0]));     // drops a's decoder
    assert.equal(sha(await a.f._innerFiles[1].read()), sha(d1[1]));     // a starts again
    assert.equal(sha(await b.f._innerFiles[1].read()), sha(d2[1]));
  });
  assert.ok(ctx.SevenZMembers._live.length <= 2);
});

// ── Listing shapes ──────────────────────────────────────────────────────

test('7z members: empty files, directories and a folder with no substreams map members to the right streams', async () => {
  const a = txt('first'), b = txt('second'), c = txt('third');
  const f1 = solid([a], 'copy');
  const empty = { coders: [COPY], packed: [0], unpackSizes: [3], packs: [txt('zzz')], streams: [], crcs: [] };
  const f3 = solid([b, c], 'lzma');
  const files = [{ name: 'd', dir: true }, { name: 'a.txt' }, { name: 'e.txt', empty: true }, { name: 'b.txt' }, { name: 'c.txt' }];
  const { f } = await analyse(S.folderArc([f1, empty, f3], files));
  assert.deepEqual([...f._innerFiles.map((e) => e.path)], ['a.txt', 'b.txt', 'c.txt']);
  const got = await readAll(f);
  assert.deepEqual(got.map((g) => Buffer.from(g.bytes).toString()), ['first', 'second', 'third']);
});

test('7z members: names that are object keys, and a name given twice, are files of their own', async () => {
  const datas = [txt('one'), txt('two'), txt('three'), txt('four')];
  const files = [{ name: '__proto__' }, { name: 'constructor' }, { name: 'evil.exe' }, { name: 'evil.exe' }];
  const { f } = await analyse(S.folderArc([solid(datas, 'copy')], files));
  assert.deepEqual([...f._innerFiles.map((e) => e.path)], ['__proto__', 'constructor', 'evil.exe', 'evil.exe (2)']);
  const got = await readAll(f);
  assert.deepEqual(got.map((g) => Buffer.from(g.bytes).toString()), ['one', 'two', 'three', 'four']);
});

test('7z members: a folder past the coder caps, or one whose windows are past the cap, is unsupported and named', async () => {
  const d = [txt('abc')];
  // Nine Copy coders in a chain: past SEVENZ_MEMBER_CODERS.
  const n = 9;
  const chain = { coders: Array.from({ length: n }, () => COPY), bindPairs: Array.from({ length: n - 1 }, (_, i) => [i, i + 1]), packed: [n - 1], unpackSizes: new Array(n).fill(3), packs: [d[0]], streams: [3], crcs: [S.crc32(d[0])] };
  const { f } = await analyse(S.folderArc([chain], names(1)));
  assert.equal(f._innerFiles[0].skip, 'unsupported');
  // Two LZMA coders each declaring a 4 GiB dictionary over 2 GiB outputs.
  const z = S.lzmaOf(d[0]);
  const props = Uint8Array.from(z.props); props[1] = 0xFF; props[2] = 0xFF; props[3] = 0xFF; props[4] = 0xFF;
  const two = { coders: [LZMA(props), LZMA(props)], bindPairs: [[0, 1]], packed: [1], unpackSizes: [2 ** 31, 2 ** 31], packs: [z.bytes], streams: [2 ** 31], crcs: [null] };
  const r = await analyse(S.folderArc([two], names(1)));
  assert.equal(r.f._innerFiles[0].skip, 'unsupported');
  assert.ok(r.f.incomplete.some((x) => /does not unpack/.test(x.what) && /LZMA/.test(x.why)));
});

test('7z members: the listing and every read of a hostile header cost bounded time and never throw', async () => {
  // Mutants of a two-folder archive's header: listing and reading each.
  const datas = datasOf(3, 30);
  const base = S.folderArc([solid(datas.slice(0, 2), 'lzma'), solid(datas.slice(2), 'copy')], names(3));
  const { body, hdr } = S.split(base);
  let seed = 7;
  const rnd = () => { seed ^= seed << 13; seed >>>= 0; seed ^= seed >>> 17; seed ^= seed << 5; seed >>>= 0; return seed / 4294967296; };
  const t0 = Date.now();
  for (let k = 0; k < 400; k++) {
    const h = Uint8Array.from(hdr);
    const edits = 1 + Math.floor(rnd() * 3);
    for (let e = 0; e < edits; e++) h[1 + Math.floor(rnd() * (h.length - 1))] = Math.floor(rnd() * 256);
    const { f } = await analyse(S.archive([body], h));
    const got = await readAll(f);
    for (const g of got) assert.ok(!String(g.why).startsWith('threw') && g.why !== 'null', `mutant ${k}: ${g.path} ${g.why}`);
  }
  assert.ok(Date.now() - t0 < 60000);
});

test('7z members: a Copy or BZip2 coder with properties is not decoded (7-Zip refuses it as an unsupported feature)', async () => {
  const d = txt('payload');
  const withProps = (id) => ({ coders: [{ id, props: '01', nIn: 1, nOut: 1 }], packed: [0], unpackSizes: [d.length], packs: [d], streams: [d.length], crcs: [S.crc32(d)] });
  for (const id of ['00', '040202']) {
    const { f } = await analyse(S.folderArc([withProps(id)], names(1)));
    assert.equal(f._innerFiles[0].skip, 'unsupported', id);
  }
});

test('7z members: stops thrown by read() name their reason (InnerFiles.stop)', () => {
  const e = ctx.InnerFiles.stop('limit', 'spent');
  assert.equal(e.innerWhy, 'limit');
  assert.equal(e.message, 'spent');
  assert.equal(ctx.InnerFiles.stop('nonsense').innerWhy, 'error');
});

test('archive budget: decoded bytes stop extraction, never a listing', () => {
  const b = new ctx.ArchiveBudget();
  assert.equal(b.decoded(L.MAX_AGGREGATE_DECOMPRESSED_BYTES), true);
  assert.equal(b.decoded(1), false);
  assert.equal(b.bytesLeft, 0);
  assert.match(b.decodedReason, /256 MiB/);
  // Listing goes on: entries only.
  assert.equal(b.consume(1, 0), true);
  assert.equal(b.exhausted, false);
});
